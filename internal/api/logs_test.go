package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTailTruncatedBoundary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.log")
	for _, tc := range []struct {
		raw, want string
		cut       bool
	}{{"a\nb\n", "a\nb", false}, {"a\nb\nc\n", "b\nc", true}, {"a\nb", "a\nb", false}, {"a\n\n", "a\n", false}, {strings.Repeat("x", 2*1024*1024), strings.Repeat("x", 1024*1024), true}} {
		if err := os.WriteFile(path, []byte(tc.raw), 0600); err != nil {
			t.Fatal(err)
		}
		got, cut, err := tailLogFile(path, 2)
		if err != nil || got != tc.want || cut != tc.cut {
			t.Fatalf("tail length=%d cut=%v err=%v", len(got), cut, err)
		}
	}
}
