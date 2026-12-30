package certificatetransparency

// Tests for the start-position rule and the first-request retry (startposition.go).

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/d-Rickyy-b/certstream-server-go/internal/metrics"
	"github.com/d-Rickyy-b/certstream-server-go/internal/models"
)

// stubWaits replaces the sleep and jitter seams for one test and records every wait asked for.
func stubWaits(t *testing.T) *[]time.Duration {
	t.Helper()

	var mu sync.Mutex
	waits := []time.Duration{}
	oldSleep, oldJitter := sleepFn, jitterFn
	sleepFn = func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		waits = append(waits, d)
		mu.Unlock()

		return ctx.Err()
	}
	jitterFn = func(time.Duration) time.Duration { return 0 }

	t.Cleanup(func() { sleepFn, jitterFn = oldSleep, oldJitter })

	return &waits
}

func TestStartIndex(t *testing.T) {
	old := CatchupMax
	CatchupMax = 1000
	t.Cleanup(func() { CatchupMax = old })

	for _, tc := range []struct {
		name                string
		saved, head         uint64
		wantStart, wantSkip uint64
	}{
		{"nothing saved: the head, never entry 0", 0, 5000, 5000, 0},
		{"restart after an error, close behind", 4500, 5000, 4500, 0},
		{"exactly at the cap", 4000, 5000, 4000, 0},
		{"beyond the cap: head, skipped counted", 3999, 5000, 5000, 1001},
		{"stale head behind the saved index", 6000, 5000, 6000, 0},
		{"saved equals head", 5000, 5000, 5000, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start, skip := startIndex(tc.saved, tc.head)
			if start != tc.wantStart || skip != tc.wantSkip {
				t.Fatalf("startIndex(%d, %d) = (%d, %d), want (%d, %d)", tc.saved, tc.head, start, skip, tc.wantStart, tc.wantSkip)
			}
		})
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 11, 28, 14, 0, 0, 0, time.UTC)
	for v, want := range map[string]time.Duration{
		"":                              0,
		"120":                           120 * time.Second,
		" 7 ":                           7 * time.Second,
		"0":                             0,
		"-5":                            0,
		"soon":                          0,
		"Sat, 28 Nov 2026 14:01:30 GMT": 90 * time.Second,
		"Sat, 28 Nov 2026 13:59:00 GMT": 0,
	} {
		if got := parseRetryAfter(v, now); got != want {
			t.Errorf("parseRetryAfter(%q) = %s, want %s", v, got, want)
		}
	}
}

func TestNextHeadWait(t *testing.T) {
	for _, tc := range []struct {
		attempt int
		ra      time.Duration
		want    time.Duration
	}{
		{1, 0, 30 * time.Second},
		{2, 0, time.Minute},
		{3, 0, 2 * time.Minute},
		{7, 0, 30 * time.Minute},              // 32 min capped
		{50, 0, 30 * time.Minute},             // never overflows
		{1, 5 * time.Minute, 5 * time.Minute}, // the log's own Retry-After wins when longer
		{1, 2 * time.Hour, 30 * time.Minute},  // but never past the cap
	} {
		if got := nextHeadWait(tc.attempt, tc.ra); got != tc.want {
			t.Errorf("nextHeadWait(%d, %s) = %s, want %s", tc.attempt, tc.ra, got, tc.want)
		}
	}
}

func TestStatusErrorKeepsUpstreamError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "42")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(srv.Close)

	_, err := NewStaticCTClient(srv.URL, srv.Client(), "test", 0).FetchCheckpoint(context.Background())
	if !errors.Is(err, ErrRequestFailed) {
		t.Fatalf("err = %v, want errors.Is ErrRequestFailed", err)
	}

	if got := retryAfterOf(err); got != 42*time.Second {
		t.Fatalf("retryAfterOf = %s, want 42s", got)
	}

	if got := restartPause(err); got != 42*time.Second {
		t.Fatalf("restartPause = %s, want 42s", got)
	}

	if got := restartPause(errors.New("timeout")); got != 5*time.Second {
		t.Fatalf("restartPause without Retry-After = %s, want upstream's 5s", got)
	}
}

// A 429 on the first checkpoint used to end the worker until the next log-list refresh.
func TestFetchHead_RetriesA429(t *testing.T) {
	waits := stubWaits(t)
	fake, _ := newFakeTiledLog(t, 5000)

	var mu sync.Mutex
	refusals := 2
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		refuse := r.URL.Path == "/checkpoint" && refusals > 0
		if refuse {
			refusals--
		}
		mu.Unlock()

		if refuse {
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusTooManyRequests)

			return
		}

		fake.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	c := NewStaticCTClient(srv.URL, srv.Client(), "test", 0)
	head, err := fetchHeadWithRetry(context.Background(), srv.URL, func(ctx context.Context) (uint64, error) {
		cp, err := c.FetchCheckpoint(ctx)
		if err != nil {
			return 0, err
		}

		return cp.Size, nil
	})
	if err != nil || head != 5000 {
		t.Fatalf("head = %d, err = %v; want 5000, nil", head, err)
	}

	// try 1: max(30 s, Retry-After 120 s) = 120 s; try 2: max(60 s, 120 s) = 120 s
	if len(*waits) != 2 || (*waits)[0] != 120*time.Second || (*waits)[1] != 120*time.Second {
		t.Fatalf("waits = %v, want [2m0s 2m0s]", *waits)
	}
}

func TestFetchHead_FatalAndCanceledStop(t *testing.T) {
	waits := stubWaits(t)

	_, err := fetchHeadWithRetry(context.Background(), "x", func(context.Context) (uint64, error) {
		return 0, errors.New("dial tcp: lookup gone.example: no such host")
	})
	if err == nil || len(*waits) != 0 {
		t.Fatalf("no such host: err = %v, waits = %v; want an error and no retry", err, *waits)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err = fetchHeadWithRetry(ctx, "x", func(context.Context) (uint64, error) { return 0, errors.New("HTTP 503") })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled: err = %v, want context.Canceled", err)
	}
}

func TestResolveStart_RecordsTheStart(t *testing.T) {
	stubWaits(t)

	url := "https://test.example/resolve-start"
	head := func(context.Context) (uint64, error) { return 5000, nil }

	start, err := resolveStart(context.Background(), url, 0, head)
	if err != nil || start != 5000 {
		t.Fatalf("no saved index: start = %d, err = %v; want 5000", start, err)
	}

	// A restart before the first entry must resume here, not at a newer head.
	if got := metrics.Metrics.GetCTIndex(normalizeCtlogURL(url)); got != 5000 {
		t.Fatalf("recorded index = %d, want 5000", got)
	}

	start, _ = resolveStart(context.Background(), url, 4200, head)
	if start != 4200 {
		t.Fatalf("saved 4200: start = %d, want 4200", start)
	}
}

// End to end: a tiled worker restarted with a saved index reads from there (before: from the head).
func TestTiledWorker_ResumesAtSavedIndex(t *testing.T) {
	stubWaits(t)

	fake, srv := newFakeTiledLog(t, 5000)
	metrics.Metrics.SetCTIndex(normalizeCtlogURL(srv.URL), 1000)

	w := &worker{
		name: "test", operatorName: "test", ctURL: srv.URL, isTiled: true,
		entryChan: make(chan models.Entry, 10000),
		ctIndex:   metrics.Metrics.GetCTIndex(normalizeCtlogURL(srv.URL)),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	go func() { _ = w.runTiledWorker(ctx) }()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && fake.tileRequests() < 16 {
		time.Sleep(20 * time.Millisecond)
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()

	// entry 1000 is in tile 3 (768-1023); tiles 0-2 hold only entries before it
	if fake.requests["/tile/data/003"] == 0 {
		t.Fatalf("tile 3 not fetched: the worker did not resume at index 1000 (requests %v)", fake.requests)
	}

	for _, p := range []string{"/tile/data/000", "/tile/data/001", "/tile/data/002"} {
		if fake.requests[p] != 0 {
			t.Fatalf("%s fetched: read before the saved index", p)
		}
	}
}

func TestFirstStartWait(t *testing.T) {
	waits := stubWaits(t)
	oldCount, oldWait, oldJitterMax := clientCountFn, FirstClientWait, FirstJitterMax
	t.Cleanup(func() { clientCountFn, FirstClientWait, FirstJitterMax = oldCount, oldWait, oldJitterMax })

	FirstJitterMax = 60 * time.Second
	jitterFn = func(maxWait time.Duration) time.Duration { return maxWait / 2 }

	calls := 0
	clientCountFn = func() int64 {
		calls++
		if calls < 3 {
			return 0
		}
		return 1
	}
	FirstClientWait = time.Minute

	if err := firstStartWait(context.Background(), "x"); err != nil {
		t.Fatal(err)
	}

	// two 1 s waits for the client, then the spread
	want := fmt.Sprint([]time.Duration{time.Second, time.Second, 30 * time.Second})
	if got := fmt.Sprint(*waits); got != want {
		t.Fatalf("waits = %s, want %s", got, want)
	}

	// no client ever (a server with no consumers): bounded by FirstClientWait
	*waits = (*waits)[:0]
	clientCountFn = func() int64 { return 0 }
	FirstClientWait = 30 * time.Millisecond
	sleepFn = func(ctx context.Context, d time.Duration) error { time.Sleep(time.Millisecond); return nil }

	done := make(chan error, 1)
	go func() { done <- firstStartWait(context.Background(), "x") }()

	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("firstStartWait did not give up waiting for a client")
	}
}
