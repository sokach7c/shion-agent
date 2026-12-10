package selfupdate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReleaseSignaturesAndArtifactBinding(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	original := publicKeyText
	publicKeyText = base64.StdEncoding.EncodeToString(public)
	t.Cleanup(func() { publicKeyText = original })
	binary := bytes.Repeat([]byte("signed-release"), 10)
	sum := sha256.Sum256(binary)
	manifest := Manifest{Version: "2.0.0", PublishedAt: time.Now().UTC(), Files: map[string]Artifact{}}
	for _, arch := range []string{"amd64", "arm64"} {
		manifest.Files[arch] = Artifact{Key: fmt.Sprintf("releases/2.0.0/shion-agent-linux-%s-2.0.0", arch), SHA256: hex.EncodeToString(sum[:]), Size: int64(len(binary))}
	}
	payload, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(data []byte) Envelope {
		return Envelope{Payload: base64.StdEncoding.EncodeToString(data), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(private, append([]byte("shion-agent-release\n"), data...)))}
	}
	envelope := sign(payload)
	if _, err := VerifyManifest(envelope); err != nil {
		t.Fatal(err)
	}
	tampered := envelope
	tampered.Payload = base64.StdEncoding.EncodeToString(bytes.Replace(payload, []byte("2.0.0"), []byte("1.0.0"), 1))
	if _, err := VerifyManifest(tampered); err == nil {
		t.Fatal("tampered manifest accepted")
	}
	wrongDomain := envelope
	wrongDomain.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(private, payload))
	if _, err := VerifyManifest(wrongDomain); err == nil {
		t.Fatal("manifest signature domain ignored")
	}
	dir := t.TempDir()
	binPath, sigPath, manifestPath, output := filepath.Join(dir, "binary"), filepath.Join(dir, "signature"), filepath.Join(dir, "manifest"), filepath.Join(dir, "verified")
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(binPath, binary)
	write(sigPath, ed25519.Sign(private, binary))
	envelopeJSON, _ := json.Marshal(envelope)
	write(manifestPath, envelopeJSON)
	if err := CopyVerifiedRelease(binPath, sigPath, manifestPath, "amd64", output); err != nil {
		t.Fatal(err)
	}
	copied, err := os.ReadFile(output)
	if err != nil || !bytes.Equal(copied, binary) {
		t.Fatal("copy mismatch", err)
	}
	if err := CopyVerifiedRelease(binPath, sigPath, manifestPath, "amd64", output); err == nil {
		t.Fatal("existing output overwritten")
	}
	binary[0] ^= 1
	write(binPath, binary)
	if err := CopyVerifiedRelease(binPath, sigPath, manifestPath, "amd64", output+"-bad"); err == nil {
		t.Fatal("artifact hash ignored")
	}
	if _, err := os.Stat(output + "-bad"); !os.IsNotExist(err) {
		t.Fatal("unverified output created", err)
	}
}
func TestRequireNewerRejectsDowngradesAndUnknownVersions(t *testing.T) {
	for _, target := range []string{"1.9.9", "2.0.0", "v3.0.0", "3.0.0-beta", "03.0.0", "3.0"} {
		if err := RequireNewer(target, "2.0.0"); err == nil {
			t.Fatal("unsafe upgrade allowed", target)
		}
	}
	for _, target := range []string{"2.0.1", "2.1.0", "3.0.0"} {
		if err := RequireNewer(target, "2.0.0"); err != nil {
			t.Fatal(target, err)
		}
	}
	if err := RequireNewer("3.0.0", "dev"); err == nil {
		t.Fatal("unknown installed version accepted")
	}
}
