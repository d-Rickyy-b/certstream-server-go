# AGENTS.md

Guidance for AI coding agents working on certstream-server-go.

## Project

certstream-server-go is a drop-in replacement for Calidog's certstream server.
It watches Certificate Transparency (CT) logs, parses new certificates and
streams them as JSON to websocket clients and stream processors (Kafka, NSQ).

The project is maintained by one human in their spare time. Read and follow
the [AI usage policy](AI_POLICY.md) before you do anything. The short version
for agents is at the end of this file.

## Layout

- `cmd/certstream-server-go/` – main binary (cobra CLI: root, `validate`, `createIndex`).
- `cmd/certpicker/` – small helper to fetch a single entry from a CT log.
- `internal/certstream/` – wires everything together, starts servers, handles shutdown.
- `internal/certificatetransparency/` – log list handling, watcher and workers.
  `ct-watcher.go` (classic RFC 6962 logs), `ct-tiled.go` (static CT / tiled logs),
  `ct-parser.go` (raw entry → `models.Entry`).
- `internal/broadcast/` – `Dispatcher` fans out entries to clients. Websocket,
  Kafka and NSQ clients all implement `CertProcessor` and embed `BaseClient`.
- `internal/models/` – JSON output format sent to clients.
- `internal/web/` – HTTP/websocket server, example endpoints, IP whitelist, trusted proxies.
- `internal/config/` – config structs (viper + mapstructure), one file per section.
  `Version` lives in `internal/config/config.go`.
- `internal/metrics/` – Prometheus metrics.
- `internal/backoff/` – custom exponential backoff.
- `config.sample.yaml` – documented sample config. `config.docker.yaml` is used by the image.
- `docker/` – Dockerfiles and compose files. `.github/goreleaser.yml` builds releases.

## Commands

A `taskfile.yml` exists, but plain Go commands work everywhere:

```sh
go build ./cmd/certstream-server-go        # build
go run ./cmd/certstream-server-go           # run (needs config.yaml, see config.sample.yaml)
go test ./...                               # tests (backoff tests take ~20s)
golangci-lint run --config .golangci.yml    # lint
```

Run tests and the linter before you consider a change done. Do not leave
new lint findings behind.

## Code style

- Formatting: `gofumpt` (extra rules) and `goimports`. The linter enforces both.
- Many linters are enabled in `.golangci.yml`. Notable ones: `wsl_v5` and
  `nlreturn` (blank lines around blocks and before returns), `lll` (160 chars),
  `godot` (comments end with a period), `wrapcheck`/`err113` (wrap errors with
  `fmt.Errorf("...: %w", err)`, use sentinel errors instead of dynamic ones),
  `varnamelen` (see the allowed short names in the config).
- Use `//nolint:<linter>` only with a good reason, never a bare `//nolint`.
- Logging uses the standard `log` package. Stay consistent with it.
- Keep comments useful. Don't add comments that restate the code or describe
  what you changed.

## Things to be careful with

- **Output format is a public contract.** Clients expect the same JSON as the
  original certstream server. Don't rename, remove or retype fields in
  `internal/models/` or the parser unless that is the explicit goal.
- **Config changes** need a matching update in `config.sample.yaml` (and
  `config.docker.yaml` if relevant). Keep existing keys backwards compatible.
- **Concurrency.** The watcher runs one worker per log and the dispatcher
  broadcasts to many clients. Avoid blocking sends on shared channels and
  guard shared state. A slow client must never stall the pipeline.
- **CT index handling.** The stored index (`ct_index.json`) means "next entry
  to process". Off-by-one changes here cause skipped or duplicated certs.
- **Network in tests.** Tests must not depend on live CT logs. Use
  `httptest` servers and fixtures like the existing tiled log tests.
- **Dependencies.** Don't add new ones without a clear need. Run `go mod tidy`
  after changes to `go.mod`.

## Changelog and commits

- Add user-facing changes to the `[Unreleased]` section of `CHANGELOG.md`
  (Keep a Changelog format, issue/PR number in parentheses).
- Commit messages follow Conventional Commits, optionally with a scope like 
  `fix(static-ct):`.
- Add an `Assisted-by: <tool name>` trailer to every commit you helped write.
- Don't bump the version or edit release workflows unless asked.

## Rules for agents (from the AI policy)

- **Don't act on GitHub by yourself.** Don't open issues or pull requests,
  post comments, write reviews or reply to users. A human does that, in their
  own words.
- **Prepare work for a human to review.** Your human must be able to
  understand, explain and test every change. Keep diffs small and focused,
  and say clearly what you did and did not test.
- **Keep text short.** If you draft a PR description or commit message, keep
  it brief and factual: the problem, how to reproduce it, what changed. No
  filler, no long summaries, no emoji.
- **No AI-generated media.** Don't generate images, video or audio for this
  project.
- **No slop.** If you aren't confident a change is correct, say so instead of
  guessing.
