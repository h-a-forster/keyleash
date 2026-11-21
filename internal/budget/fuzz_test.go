package budget

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzReadFile feeds arbitrary bytes to the ledger file loader. It must not
// panic, and its repair of a torn final line must be complete: a second read
// of the repaired file finds nothing torn and the same records.
func FuzzReadFile(f *testing.F) {
	rec := `{"ts":"2026-11-01T00:00:00Z","id":"a","scopes":["global","pass:p1"],"amount_micros":5,"reserved_micros":9}`
	for _, s := range []string{
		"",
		"\n",
		rec + "\n",
		rec,
		rec + "\n" + rec[:40],
		rec + "\n{}\n" + rec + "\n",
		"  \n\t",
		`{"ts":"2026-11-01T00:00:00Z","scopes":["global"],"amount_micros":-1}` + "\n",
		`{"ts":"2026-11-01T00:00:00Z","scopes":["nope"]}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		p := filepath.Join(t.TempDir(), "ledger-2026-11.jsonl")
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		ents, _, err := readFile(p)
		if err != nil {
			t.Fatalf("first read: %v", err)
		}
		again, torn, err := readFile(p)
		if err != nil {
			t.Fatalf("second read: %v", err)
		}
		if torn != 0 {
			t.Fatalf("repaired file still has %d torn line(s)", torn)
		}
		if len(again) != len(ents) {
			t.Fatalf("second read found %d records, first %d", len(again), len(ents))
		}
		for i := range ents {
			if string(again[i].raw) != string(ents[i].raw) {
				t.Fatalf("record %d changed on re-read", i)
			}
		}
	})
}
