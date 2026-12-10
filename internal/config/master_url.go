package config

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

var BootID = func() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}()

func NormalizeURL(value string) string { return strings.TrimRight(strings.TrimSpace(value), "/") }
func URLDigest(value string) string {
	sum := sha256.Sum256([]byte(NormalizeURL(value)))
	return hex.EncodeToString(sum[:])
}
func ChangeMasterURL(path, target, migration, expected string) error {
	target = NormalizeURL(target)
	if !ValidMasterURL(target) {
		return fmt.Errorf("invalid master URL")
	}
	return updateFields(path, map[string]string{"master_url": target, "master_migration_id": migration}, expected)
}
func MasterStatus(c *Config) map[string]any {
	return map[string]any{"digest": URLDigest(c.MasterURL), "boot_id": BootID, "migration_id": c.MigrationID, "mode": c.ConnectionMode}
}
