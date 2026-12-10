package main

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/sokach7c/shion-agent/internal/config"
	"github.com/sokach7c/shion-agent/internal/fsutil"
	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/managed"
)

// legacyMove is one location from the layout before state_dir.
type legacyMove struct {
	from, to string
	// critical moves carry replay or billing protection; failing them aborts startup.
	critical bool
}

// legacyLayout lists where earlier Agents kept state:
//   - GEO data and fake-site content under /etc/shion-agent (the configuration directory);
//   - managed operation state and tool state beside the Xray snapshot in <state>/xray.
func legacyLayout(paths config.Paths, legacyAssets string) ([]legacyMove, error) {
	xrayDir := filepath.Dir(paths.XrayState)
	moves := []legacyMove{
		{filepath.Join(legacyAssets, "geoip.dat"), filepath.Join(paths.Geodata, "geoip.dat"), false},
		{filepath.Join(legacyAssets, "geosite.dat"), filepath.Join(paths.Geodata, "geosite.dat"), false},
		{filepath.Join(legacyAssets, "geodata-state.json"), filepath.Join(paths.Geodata, "geodata-state.json"), false},
		{filepath.Join(xrayDir, "certificate-receipts"), filepath.Join(paths.Managed, "certificate-receipts"), true},
		{filepath.Join(xrayDir, "warp.json"), filepath.Join(paths.Managed, "warp.json"), true},
		{filepath.Join(xrayDir, "fake-sites.json"), filepath.Join(paths.Managed, "fake-sites.json"), true},
		{filepath.Join(xrayDir, "fake-sites"), filepath.Join(paths.Managed, "fake-sites"), true},
		{filepath.Join(xrayDir, "bbr-baseline.conf"), filepath.Join(paths.Tools, "bbr-baseline.conf"), false},
	}
	// Published fake-site content (and its rollback copy) moves beside each site's state.
	siteContent := filepath.Join(legacyAssets, "fake-sites")
	entries, err := os.ReadDir(siteContent)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, entry := range entries {
		name := entry.Name()
		id, previous := strings.CutSuffix(name, ".previous")
		if !entry.IsDir() || id == "" || strings.HasPrefix(id, ".") {
			continue
		}
		target := managed.FakeSiteRoot(paths.Managed, id)
		if previous {
			target += ".previous"
		}
		moves = append(moves, legacyMove{filepath.Join(siteContent, name), target, true})
	}
	return moves, nil
}

// migrateLayout moves state written by earlier Agents into paths. Each move runs
// only when the old location exists and the new one does not, so it is idempotent;
// when both exist the new location wins and the old one is left for inspection.
func migrateLayout(paths config.Paths, legacyAssets string) error {
	moves, err := legacyLayout(paths, legacyAssets)
	if err != nil {
		return fmt.Errorf("scan legacy layout: %w", err)
	}
	var failed error
	for _, move := range moves {
		if _, err := os.Lstat(move.from); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if _, err := os.Lstat(move.to); err == nil {
			slog.Warn("Legacy state left in place; new location already exists", "event", "agent.layout_migration", "from", move.from, "to", move.to)
			continue
		}
		if err := fsutil.Move(move.from, move.to); err != nil {
			slog.Error("Legacy state migration failed", "event", "agent.layout_migration", "from", move.from, "to", move.to, "critical", move.critical, "cause", logging.Cause(err))
			if move.critical {
				failed = errors.Join(failed, fmt.Errorf("migrate %s: %w", move.from, err))
			}
			continue
		}
		slog.Info("Legacy state migrated", "event", "agent.layout_migration", "from", move.from, "to", move.to)
	}
	// Leave no empty legacy content directory behind; ignore it when not empty.
	_ = os.Remove(filepath.Join(legacyAssets, "fake-sites"))
	return failed
}
