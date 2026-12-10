package selfupdate

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/sokach7c/shion-agent/internal/strictjson"
)

type Envelope struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type Artifact struct {
	Key    string `json:"key"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type Manifest struct {
	Version     string              `json:"version"`
	PublishedAt time.Time           `json:"published_at"`
	Files       map[string]Artifact `json:"files"`
}

// ParseVersion accepts only canonical stable X.Y.Z versions, shared with the publisher contract.
func ParseVersion(value string) ([3]uint64, error) {
	var result [3]uint64
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return result, errors.New("version must be stable X.Y.Z")
	}
	for i, part := range parts {
		if part == "" || len(part) > 10 || (len(part) > 1 && part[0] == '0') {
			return result, errors.New("invalid version component")
		}
		for _, char := range part {
			if char < '0' || char > '9' {
				return result, errors.New("invalid version component")
			}
		}
		number, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return result, err
		}
		result[i] = number
	}
	return result, nil
}

func RequireNewer(target, current string) error {
	next, err := ParseVersion(target)
	if err != nil {
		return err
	}
	previous, err := ParseVersion(current)
	if err != nil {
		return errors.New("current version is unknown; manual migration is required")
	}
	for i := range next {
		if next[i] > previous[i] {
			return nil
		}
		if next[i] < previous[i] {
			return errors.New("online downgrade is not allowed")
		}
	}
	return errors.New("this release is already installed")
}

func VerifyManifest(envelope Envelope) (*Manifest, error) {
	if len(envelope.Payload) > 24000 || len(envelope.Signature) > 128 {
		return nil, errors.New("release manifest is too large")
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(envelope.Payload)
	if err != nil {
		return nil, errors.New("invalid manifest encoding")
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(envelope.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return nil, errors.New("invalid manifest signature encoding")
	}
	key, err := publisherKey()
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(key, append([]byte("shion-agent-release\n"), payload...), signature) {
		return nil, errors.New("release manifest signature verification failed")
	}
	var manifest Manifest
	if err := strictjson.Unmarshal(payload, &manifest); err != nil {
		return nil, errors.New("invalid release manifest")
	}
	if _, err := ParseVersion(manifest.Version); err != nil {
		return nil, err
	}
	if manifest.PublishedAt.IsZero() || len(manifest.Files) != 2 {
		return nil, errors.New("manifest requires publication time and both architectures")
	}
	for _, arch := range []string{"amd64", "arm64"} {
		file, ok := manifest.Files[arch]
		digest, err := hex.DecodeString(file.SHA256)
		if !ok || err != nil || len(digest) != sha256.Size || strings.ToLower(file.SHA256) != file.SHA256 || file.Size < 64 || file.Size > 256*1024*1024 || file.Key != fmt.Sprintf("releases/%s/shion-agent-linux-%s-%s", manifest.Version, arch, manifest.Version) {
			return nil, errors.New("invalid release artifact")
		}
	}
	return &manifest, nil
}

// CopyVerifiedRelease binds the binary and detached signature to signed version metadata.
// The output is created exclusively and only after all checks have succeeded.
func CopyVerifiedRelease(binaryPath, signaturePath, manifestPath, arch, output string) error {
	info, err := os.Stat(manifestPath)
	if err != nil || info.Size() > 32768 {
		return errors.New("invalid manifest file size")
	}
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		return err
	}
	var envelope Envelope
	if err := strictjson.Unmarshal(data, &envelope); err != nil {
		return err
	}
	manifest, err := VerifyManifest(envelope)
	if err != nil {
		return err
	}
	artifact, ok := manifest.Files[arch]
	if !ok {
		return errors.New("unsupported architecture")
	}
	file, err := os.Open(binaryPath)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil || info.Size() != artifact.Size {
		return errors.New("binary size does not match signed manifest")
	}
	binary, err := io.ReadAll(io.LimitReader(file, artifact.Size+1))
	if err != nil || int64(len(binary)) != artifact.Size {
		return errors.New("cannot read binary within signed size limit")
	}
	digest := sha256.Sum256(binary)
	if hex.EncodeToString(digest[:]) != artifact.SHA256 {
		return errors.New("binary digest does not match signed manifest")
	}
	sigFile, err := os.Open(signaturePath)
	if err != nil {
		return err
	}
	defer sigFile.Close()
	signature, err := io.ReadAll(io.LimitReader(sigFile, ed25519.SignatureSize+1))
	if err != nil {
		return err
	}
	key, err := publisherKey()
	if err != nil {
		return err
	}
	if len(signature) != ed25519.SignatureSize || !ed25519.Verify(key, binary, signature) {
		return errors.New("binary signature verification failed")
	}
	target, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := target.Write(binary)
	closeErr := target.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}
