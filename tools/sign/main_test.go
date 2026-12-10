package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSigningKeyIntegrityAndBounds(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	key, err := signingKey(base64.StdEncoding.EncodeToString(seed))
	if err != nil || len(key) != ed25519.PrivateKeySize {
		t.Fatal(err)
	}
	key[len(key)-1] ^= 1
	if _, err := signingKey(base64.StdEncoding.EncodeToString(key)); err == nil {
		t.Fatal("inconsistent public half accepted")
	}
	path := filepath.Join(t.TempDir(), "payload")
	if err := os.WriteFile(path, []byte("12345"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBounded(path, 4); err == nil {
		t.Fatal("oversized file accepted")
	}
	for _, value := range []string{"01.2.3", "1.2", "1.2.3-rc1", "../1.2.3"} {
		if validVersion(value) {
			t.Fatal(value)
		}
	}
}

func TestReleaseSignatureDomainSeparation(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	release := manifest{Version: "1.2.3", PublishedAt: time.Now().UTC(), Files: map[string]artifact{}}
	for _, arch := range []string{"amd64", "arm64"} {
		release.Files[arch] = artifact{Key: "releases/1.2.3/shion-agent-linux-" + arch + "-1.2.3", SHA256: strings.Repeat("a", 64), Size: 64}
	}
	payload, err := json.Marshal(release)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "public.key")
	manifestPath := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))), 0600); err != nil {
		t.Fatal(err)
	}
	for _, domain := range []string{releaseDomain, ""} {
		signature := ed25519.Sign(key, append([]byte(domain), payload...))
		raw, _ := json.Marshal(envelope{Payload: base64.StdEncoding.EncodeToString(payload), Signature: base64.StdEncoding.EncodeToString(signature)})
		if err := os.WriteFile(manifestPath, raw, 0600); err != nil {
			t.Fatal(err)
		}
		version, err := verifyRelease(manifestPath, keyPath)
		if domain == releaseDomain {
			if err != nil || version != "1.2.3" {
				t.Fatal(version, err)
			}
		} else if err == nil {
			t.Fatal("undomained signature accepted")
		}
	}
}
