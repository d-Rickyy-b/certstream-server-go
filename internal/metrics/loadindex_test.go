package metrics

// A bad index file must never stop the CT server.

import (
	"os"
	"path/filepath"
	"testing"
)

func loadNoPanic(t *testing.T, m *LogMetrics, path string) {
	t.Helper()

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("LoadCTIndex panicked: %v", r)
		}
	}()

	m.LoadCTIndex(path)
}

func TestLoadCTIndex_BadFilesStartEmpty(t *testing.T) {
	for name, content := range map[string]string{
		"empty file":    "",
		"damaged json":  `{"https://ct.example.com/log": 42`,
		"not an object": `[1, 2, 3]`,
		"wrong value":   `{"https://ct.example.com/log": "x"}`,
		"null":          `null`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ct_index.json")
			if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}

			m := &LogMetrics{metrics: make(CTMetrics), index: CTCertIndex{"stale": 7}}
			loadNoPanic(t, m, path)

			if len(m.index) != 0 {
				t.Fatalf("expected no saved indexes, got %v", m.index)
			}

			if _, err := os.Stat(path + ".bad"); err != nil {
				t.Fatalf("damaged file not kept as .bad: %v", err)
			}
		})
	}
}

func TestLoadCTIndex_UncreatableFileStartsEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "no-such-dir", "ct_index.json")
	m := &LogMetrics{metrics: make(CTMetrics), index: make(CTCertIndex)}
	loadNoPanic(t, m, path)

	if len(m.index) != 0 {
		t.Fatalf("expected no saved indexes, got %v", m.index)
	}
}

func TestLoadCTIndex_ValidFileStillLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ct_index.json")
	if err := os.WriteFile(path, []byte(`{"ct.example.com/log": 42}`), 0o644); err != nil {
		t.Fatal(err)
	}

	m := &LogMetrics{metrics: make(CTMetrics), index: make(CTCertIndex)}
	loadNoPanic(t, m, path)

	if got := m.GetCTIndex("ct.example.com/log"); got != 42 {
		t.Fatalf("index = %d, want 42", got)
	}
}
