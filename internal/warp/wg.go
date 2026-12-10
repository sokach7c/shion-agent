// WireGuard-compatible X25519 key pair generation.
//
// WireGuard uses Curve25519 ECDH (the curve securechan uses), so
// golang.org/x/crypto/curve25519 is reused directly: the private key is 32 random
// bytes and the public key is its product with base point 9.
//
// WireGuard does not require RFC 7748 clamping of the stored key, and
// curve25519.X25519 clamps internally, so raw random bytes are sufficient.

package warp

import (
	"crypto/rand"
	"encoding/base64"
	"errors"

	"golang.org/x/crypto/curve25519"
)

// GenerateKeypair returns the private and public keys in padded standard base64,
// as wg/wg-quick print them, for the WARP registration API and the Xray
// wireguard outbound secretKey/publicKey fields.
func GenerateKeypair() (privB64, pubB64 string, err error) {
	priv := make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		return "", "", err
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv), base64.StdEncoding.EncodeToString(pub), nil
}

// reservedFromClientID decodes Cloudflare's base64 client_id (a 3-byte payload)
// into the Xray wireguard outbound `reserved` field, WARP's client identifier.
func reservedFromClientID(clientIDB64 string) ([]byte, error) {
	if clientIDB64 == "" {
		return nil, errors.New("client_id is empty")
	}
	raw, err := base64.StdEncoding.DecodeString(clientIDB64)
	if err != nil {
		// Cloudflare may omit padding.
		raw, err = base64.RawStdEncoding.DecodeString(clientIDB64)
		if err != nil {
			return nil, err
		}
	}
	// The client_id is the 3-byte identifier carried in WireGuard's reserved field.
	if len(raw) < 3 {
		return nil, errors.New("client_id decoded < 3 bytes")
	}
	out := make([]byte, 3)
	copy(out, raw[:3])
	return out, nil
}
