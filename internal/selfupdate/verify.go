// Package selfupdate verifies releases against the publisher key embedded at build time.
package selfupdate

import (
	"crypto/ed25519"
	_ "embed"
	"encoding/base64"
	"errors"
	"strings"
)

//go:embed public-key.txt
var publicKeyText string

func publisherKey() (ed25519.PublicKey, error) {
	key, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(publicKeyText))
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("invalid embedded publisher key")
	}
	return ed25519.PublicKey(key), nil
}
