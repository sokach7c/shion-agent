package securechan

import (
	"encoding/base64"
	"testing"
)

// Vectors use the controller's HMAC-SHA256(token, label || keys...) wire format.
func TestShionPullProofVectors(t *testing.T) {
	master, agent := make([]byte, 32), make([]byte, 32)
	for i := range master {
		master[i], agent[i] = byte(i), byte(i+32)
	}
	for _, tc := range []struct {
		name, label, expected string
		keys                  [][]byte
	}{
		{"handshake", PullProofMaster, "qA3a1ZxH59hhRI22qEEjuVWJee23WSW8wlM2bLswlnI=", [][]byte{master}},
		{"request", PullProofRequest, "cLBjpn+FTteNTyoZtK/0ZpPiXAMQKPsoYnuvgzBsjx4=", nil},
		{"response", PullProofAgent, "h40VcE/Ds5i9EMdiw9BcHuXhiU5y3aL+bEXsnf/6/M0=", [][]byte{master, agent}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			actual := base64.StdEncoding.EncodeToString(PullProof("protocol-test-token", tc.label, tc.keys...))
			if actual != tc.expected {
				t.Fatalf("proof = %s, want %s", actual, tc.expected)
			}
		})
	}
}
