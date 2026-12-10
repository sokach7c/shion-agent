// Package receipts bounds per-operation receipt files with a durable retired watermark.
package receipts

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/sokach7c/shion-agent/internal/fsutil"
)

// Retired rejects requests whose receipts have been pruned. IDs are
// controller-issued Snowflakes; the durable watermark prevents shell replay
// without retaining an unbounded collection of per-operation tombstones.
func Retired(dir, id string) (bool, error) {
	floor, err := receiptFloor(dir)
	if err != nil {
		return false, err
	}
	value, err := strconv.ParseUint(id, 10, 64)
	return value <= floor, err
}
func receiptFloor(dir string) (uint64, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "retired"))
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(string(raw), 10, 64)
}

// Prune keeps the highest Snowflake IDs and any active transaction/retry.
// Callers serialize writes. Persist the watermark BEFORE unlinking old receipts.
func Prune(dir string, limit int, protected ...string) error {
	if limit < len(protected) || limit < 1 {
		return fmt.Errorf("invalid receipt retention")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	type receiptFile struct {
		name      string
		id        uint64
		protected bool
	}
	files := make([]receiptFile, 0, len(entries))
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		number, err := strconv.ParseUint(id, 10, 64)
		if err != nil || number == 0 {
			continue
		}
		file := receiptFile{name: entry.Name(), id: number}
		for _, active := range protected {
			if id == active {
				file.protected = true
			}
		}
		files = append(files, file)
	}
	if len(files) <= limit {
		return nil
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].protected != files[j].protected {
			return files[i].protected
		}
		return files[i].id > files[j].id
	})
	floor, err := receiptFloor(dir)
	if err != nil {
		return err
	}
	for _, file := range files[limit:] {
		floor = max(floor, file.id)
	}
	if err := fsutil.WriteAtomic(filepath.Join(dir, "retired"), ".retired-*", []byte(strconv.FormatUint(floor, 10)), 0600); err != nil {
		return err
	}
	for _, file := range files[limit:] {
		if err := os.Remove(filepath.Join(dir, file.name)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return fsutil.SyncDirectory(dir)
}
