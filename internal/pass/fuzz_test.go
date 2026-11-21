package pass

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzParse: every accepted token is the one canonical text of its id and
// secret, so a pass cannot be presented in a second spelling.
func FuzzParse(f *testing.F) {
	secret := make([]byte, SecretBytes)
	f.Add(formatToken(strings.Repeat("a", IDLen), secret))
	f.Add(Prefix + strings.Repeat("A", TokenLen-len(Prefix)))
	f.Add("klp_")
	f.Fuzz(func(t *testing.T, token string) {
		id, secret, ok := parse(token)
		if !ok {
			return
		}
		if got := formatToken(id, secret); got != token {
			t.Fatalf("token %q re-encodes as %q", token, got)
		}
	})
}

// FuzzOpenStore feeds arbitrary bytes to the pass store loader: it must not
// panic, and a file it accepts must load again the same way.
func FuzzOpenStore(f *testing.F) {
	h := strings.Repeat("ab", 32)
	f.Add([]byte(`{"format":"keyleash-passes","version":1,"passes":[]}`))
	f.Add([]byte(`{"format":"keyleash-passes","version":1,"passes":[{"id":"0123456789","name":"","kind":"named","created":"2026-01-01T00:00:00Z","expires":"2027-01-01T00:00:00Z","providers":["*"],"secret_sha256":"` + h + `"}]}`))
	f.Add([]byte("{"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		p := filepath.Join(t.TempDir(), "passes.json")
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := OpenStore(p, newClock())
		if err != nil {
			return
		}
		n := len(s.List())
		s2, err := OpenStore(p, newClock())
		if err != nil {
			t.Fatalf("accepted once, refused on reopen: %v", err)
		}
		if len(s2.List()) != n {
			t.Fatalf("reopen found %d passes, first open %d", len(s2.List()), n)
		}
	})
}
