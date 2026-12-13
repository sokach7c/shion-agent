package selfupdate

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUpgradeConfirmationAndRollback(t *testing.T) {
	for _, rollback := range []bool{true, false} {
		binary := filepath.Join(t.TempDir(), "shion-agent")
		if err := os.WriteFile(binary, []byte("verified-old"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(binary+".new", []byte("candidate"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := Install(binary, binary+".new"); err != nil {
			t.Fatal(err)
		}
		token, err := Pending(binary)
		if err != nil || token == "" || Finish(binary, "stale", true) == nil {
			t.Fatal("invalid pending identity", err)
		}
		if data, err := os.ReadFile(binary + ".previous"); err != nil || string(data) != "verified-old" {
			t.Fatal("missing backup", err)
		}
		if err := Finish(binary, token, rollback); err != nil {
			t.Fatal(err)
		}
		want := "candidate"
		if rollback {
			want = "verified-old"
		}
		if data, err := os.ReadFile(binary); err != nil || string(data) != want {
			t.Fatal(string(data), err)
		}
		if token, err := Pending(binary); err != nil || token != "" {
			t.Fatal(token, err)
		}
		if _, err := os.Stat(binary + ".previous"); !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
}
