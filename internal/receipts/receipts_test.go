package receipts

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestPruneReceiptsKeepsHighestIDsAndProtected(t *testing.T) {
	for _, protected := range []string{"", "1"} {
		name := "highest IDs"
		if protected != "" {
			name = "protected old ID"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for id := 1; id <= 60; id++ {
				path := filepath.Join(dir, strconv.Itoa(id)+".json")
				if err := os.WriteFile(path, []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
				// Deliberately invert the clock: the smallest ID looks newest.
				stamp := time.Unix(1700000000-int64(id), 0)
				if err := os.Chtimes(path, stamp, stamp); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(dir, "transaction.json"), []byte(`{}`), 0600); err != nil {
				t.Fatal(err)
			}
			var keep []string
			first := 11
			if protected != "" {
				keep = []string{protected}
				first = 12
			}
			if err := Prune(dir, 50, keep...); err != nil {
				t.Fatal(err)
			}
			floor, err := receiptFloor(dir)
			if err != nil || floor != uint64(first-1) {
				t.Fatal("unexpected watermark", floor, err)
			}
			count := 0
			for id := 1; id <= 60; id++ {
				_, err := os.Stat(filepath.Join(dir, strconv.Itoa(id)+".json"))
				want := id >= first || strconv.Itoa(id) == protected
				if want {
					if err != nil {
						t.Fatalf("retained ID %d missing: %v", id, err)
					}
					count++
				} else if !os.IsNotExist(err) {
					t.Fatalf("old ID %d not pruned: %v", id, err)
				}
				if want && strconv.Itoa(id) != protected && uint64(id) <= floor {
					t.Fatalf("watermark %d retired retained normal ID %d", floor, id)
				}
			}
			if count != 50 {
				t.Fatal("receipt bound exceeded", count)
			}
			if _, err := os.Stat(filepath.Join(dir, "transaction.json")); err != nil {
				t.Fatal("transaction journal pruned", err)
			}
			for _, id := range []uint64{1, floor, floor + 1, 61} {
				retired, err := Retired(dir, strconv.FormatUint(id, 10))
				if err != nil || retired != (id <= floor) {
					t.Fatal("retirement check", id, retired, err)
				}
			}
			if err := Prune(dir, 50, keep...); err != nil {
				t.Fatal(err)
			}
			after, err := receiptFloor(dir)
			if err != nil || after != floor {
				t.Fatal("watermark changed on no-op", after, err)
			}
		})
	}
}

func TestReceiptRetiredWithoutWatermark(t *testing.T) {
	retired, err := Retired(t.TempDir(), "42")
	if err != nil || retired {
		t.Fatal(retired, err)
	}
}
