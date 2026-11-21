package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// FuzzOpenVerify feeds arbitrary bytes to the audit log loader. Verify and
// Open must not panic, and a log that verified before Open must still verify
// after Open resumes it and appends a record.
func FuzzOpenVerify(f *testing.F) {
	dir := f.TempDir()
	clk := &fakeClock{t: time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)}
	l, err := Open(dir, clk)
	if err != nil {
		f.Fatal(err)
	}
	l.SetAnchorKey(anchorKey)
	for i := range 4 {
		clk.Add(time.Second)
		if err := l.Append("request", map[string]any{"cost_micros": i}); err != nil {
			f.Fatal(err)
		}
	}
	if err := l.Anchor(); err != nil {
		f.Fatal(err)
	}
	if err := l.Close(); err != nil {
		f.Fatal(err)
	}
	good, err := os.ReadFile(filepath.Join(dir, "audit-2026-11.jsonl"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add(good[:len(good)-7])
	f.Add(bytes.Replace(good, []byte(`"cost_micros":1`), []byte(`"cost_micros":9`), 1))
	f.Add([]byte(""))
	f.Add([]byte("{}\n"))
	f.Add([]byte(`{"seq":1,"ts":"x","type":"t","prev":"","hash":""}` + "\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "audit-2026-11.jsonl"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		_, verr := Verify(dir, anchorKey)
		clk := &fakeClock{t: time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)}
		l, err := Open(dir, clk)
		if err != nil {
			return // refused to resume: fine, it must only not panic
		}
		aerr := l.Append("request", map[string]any{"cost_micros": 1})
		if err := l.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		if verr == nil && aerr == nil {
			if _, err := Verify(dir, anchorKey); err != nil {
				t.Fatalf("a log that verified no longer does after resume and append: %v", err)
			}
		}
	})
}
