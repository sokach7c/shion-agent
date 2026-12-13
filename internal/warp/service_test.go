package warp

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sokach7c/shion-agent/internal/logging"
)

func TestWarpTargetStrategies(t *testing.T) {
	service := &Service{state: &State{ClientID: "AQID"}}
	entries, err := service.BuildOutbounds()
	if err != nil {
		t.Fatal(err)
	}
	for index, strategy := range []string{"ForceIPv4v6", "ForceIPv6v4"} {
		if entries[index]["targetStrategy"] != strategy || entries[index]["settings"].(map[string]any)["domainStrategy"] != nil {
			t.Fatalf("invalid WARP strategy at %d", index)
		}
	}
}

func TestUnreadableStateBlocksRefresh(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "warp.json"), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	service := NewService(dir)
	if _, err := service.RefreshConfig(context.Background()); err == nil || !strings.Contains(err.Error(), "unreadable") {
		t.Fatal(err)
	}
	if _, err := service.EnsureRegistered(context.Background()); err == nil {
		t.Fatal("registered over corrupt state")
	}
}

func TestCredentialsRegisteredOnLoadAndSave(t *testing.T) {
	dir := t.TempDir()
	service := NewService(dir)
	state := &State{PrivateKey: base64.StdEncoding.EncodeToString(make([]byte, 32)), DeviceID: "device", PeerPubKey: base64.StdEncoding.EncodeToString(make([]byte, 32)), ClientID: "AQID", AddrV4: "172.16.0.2", PeerEndpoint: "162.159.193.10:2408", AccessToken: "access-test-value", LicenseKey: "license-test-value"}
	if err := service.saveLocked(state); err != nil {
		t.Fatal(err)
	}
	NewService(dir)
	for _, value := range []string{state.PrivateKey, state.AccessToken, state.LicenseKey} {
		if strings.Contains(logging.Redact(value), value) {
			t.Fatal("unredacted credential")
		}
	}
}
