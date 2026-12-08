package certificatetransparency

// Where a CT log worker starts, and how its first request is made.
//
//   Resume    a worker that restarts after an error resumes at the last index it processed, not at the head.
//   Retry     a worker's first request waits a random 0-60 s (no burst of every log in the same instant), and a
//             failed first tree head is retried with backoff (Retry-After honoured) instead of ending the worker.
//   Recovery  a log resumes at its saved index only when that index is within CatchupMax of the head; with no
//             saved index it starts at the head (never at entry 0). The first start waits for a connected
//             client (at most FirstClientWait), so a resumed backlog is not broadcast to nobody.
//
// One rule decides every start position: startIndex.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/d-Rickyy-b/certstream-server-go/internal/broadcast"
	"github.com/d-Rickyy-b/certstream-server-go/internal/metrics"
)

var (
	// CatchupMax is the furthest behind the head a log is resumed; beyond it the log starts at the head
	// and the skipped count is logged. 2 million is over 2 hours of the busiest log (about 880,000 an hour).
	CatchupMax uint64 = 2_000_000

	// FirstJitterMax spreads the first request of every log over this window.
	FirstJitterMax = 60 * time.Second

	// FirstClientWait is the longest the first start waits for a connected client.
	FirstClientWait = 90 * time.Second

	// Head backoff: first wait, doubling, capped.
	headBackoffMin = 30 * time.Second
	headBackoffMax = 30 * time.Minute

	// Test seams.
	sleepFn       = sleepCtx
	jitterFn      = func(maxWait time.Duration) time.Duration { return time.Duration(rand.Int64N(int64(maxWait) + 1)) }
	clientCountFn = connectedClients
)

// startIndex is the one start-position rule. saved is the last index processed (0 = none), head the log's
// current size. It returns where to start and how many entries are skipped.
func startIndex(saved, head uint64) (start, skipped uint64) {
	switch {
	case saved == 0:
		return head, 0 // nothing saved: start at the head, never entry 0
	case saved >= head:
		return saved, 0 // a stale head must not move the worker back
	case head-saved <= CatchupMax:
		return saved, 0
	default:
		return head, head - saved
	}
}

// statusError is a non-200 answer from a log, with the wait the log asked for (Retry-After), if any.
type statusError struct {
	Status     int
	RetryAfter time.Duration
}

func (e *statusError) Error() string {
	if e.RetryAfter > 0 {
		return fmt.Sprintf("%s: unexpected status code %d (retry after %s)", ErrRequestFailed, e.Status, e.RetryAfter)
	}

	return fmt.Sprintf("%s: unexpected status code %d", ErrRequestFailed, e.Status)
}

func (e *statusError) Unwrap() error { return ErrRequestFailed }

func newStatusError(resp *http.Response) error {
	return &statusError{Status: resp.StatusCode, RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())}
}

// parseRetryAfter reads a Retry-After header: seconds, or an HTTP date. 0 when absent or unreadable.
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}

	if s, err := strconv.ParseInt(v, 10, 64); err == nil {
		if s <= 0 {
			return 0
		}

		return time.Duration(s) * time.Second
	}

	if t, err := http.ParseTime(v); err == nil && t.After(now) {
		return t.Sub(now)
	}

	return 0
}

// retryAfterOf returns the wait a log asked for in err, if any.
func retryAfterOf(err error) time.Duration {
	var se *statusError
	if errors.As(err, &se) {
		return se.RetryAfter
	}

	return 0
}

// nextHeadWait is the wait before head try number attempt (1-based): 30 s doubling to 30 min, never less
// than the log's own Retry-After, never more than the cap. Jitter is added by the caller.
func nextHeadWait(attempt int, retryAfter time.Duration) time.Duration {
	wait := headBackoffMin
	for i := 1; i < attempt && wait < headBackoffMax; i++ {
		wait *= 2
	}

	if retryAfter > wait {
		wait = retryAfter
	}

	if wait > headBackoffMax {
		wait = headBackoffMax
	}

	return wait
}

// isFatalHeadError is an error a retry cannot fix (upstream ends the worker on these too).
func isFatalHeadError(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		strings.Contains(err.Error(), "no such host")
}

// fetchHeadWithRetry asks for the head until it answers. It returns an error only when ctx ends or
// the error is fatal.
func fetchHeadWithRetry(ctx context.Context, logURL string, fetch func(context.Context) (uint64, error)) (uint64, error) {
	for attempt := 1; ; attempt++ {
		head, err := fetch(ctx)
		if err == nil {
			if attempt > 1 {
				log.Printf("Head for '%s' answered after %d tries\n", logURL, attempt)
			}

			return head, nil
		}

		if ctxErr := ctx.Err(); ctxErr != nil {
			return 0, ctxErr // stopping, not a log failure
		}

		if isFatalHeadError(err) {
			return 0, err
		}

		wait := nextHeadWait(attempt, retryAfterOf(err))
		wait += jitterFn(wait / 10)
		log.Printf("Head for '%s' failed (try %d): %s; next try in %s\n", logURL, attempt, err, wait.Round(time.Second))

		if sleepErr := sleepFn(ctx, wait); sleepErr != nil {
			return 0, sleepErr
		}
	}
}

// resolveStart fetches the head (with retry) and applies startIndex to the saved index. It records the
// start as the log's index, so a restart before the first entry still resumes here.
func resolveStart(ctx context.Context, logURL string, saved uint64, fetch func(context.Context) (uint64, error)) (uint64, error) {
	head, err := fetchHeadWithRetry(ctx, logURL, fetch)
	if err != nil {
		return 0, err
	}

	start, skipped := startIndex(saved, head)

	switch {
	case skipped > 0:
		log.Printf("Skipping ahead for '%s': saved index %d is %d entries behind the head %d (cap %d); starting at the head\n",
			logURL, saved, skipped, head, CatchupMax)
	case saved > 0:
		log.Printf("Resuming '%s' at %d (head %d, %d behind)\n", logURL, start, head, head-min(head, start))
	}

	normURL := normalizeCtlogURL(logURL)
	if metrics.Metrics.GetCTIndex(normURL) < start {
		metrics.Metrics.SetCTIndex(normURL, start)
	}

	return start, nil
}

// firstStartWait runs once per worker, before its first request: wait for a connected client (at most
// FirstClientWait), then a random 0-FirstJitterMax.
func firstStartWait(ctx context.Context, logURL string) error {
	deadline := time.Now().Add(FirstClientWait)
	for clientCountFn() == 0 && time.Now().Before(deadline) {
		if err := sleepFn(ctx, time.Second); err != nil {
			return err
		}
	}

	return sleepFn(ctx, jitterFn(FirstJitterMax))
}

// restartPause is the pause before an in-process restart: upstream's 5 s, or longer if the log asked.
func restartPause(err error) time.Duration {
	pause := 5 * time.Second
	if ra := retryAfterOf(err); ra > pause {
		pause = min(ra, headBackoffMax)
	}

	return pause
}

func connectedClients() int64 {
	if broadcast.ClientHandler == nil {
		return 0
	}

	return broadcast.ClientHandler.ClientFullCount() + broadcast.ClientHandler.ClientLiteCount() +
		broadcast.ClientHandler.ClientDomainsCount()
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}

	t := time.NewTimer(d)
	defer t.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
