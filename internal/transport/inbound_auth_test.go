package transport

import (
	"encoding/base64"
	"net/http/httptest"
	"testing"

	"github.com/sokach7c/shion-agent/internal/securechan"
)

func TestPullAuthenticationControllerContract(t *testing.T) {
	master := make([]byte, 32)
	for i := range master {
		master[i] = byte(i)
	}
	for _, tc := range []struct {
		name, userAgent, authorization, exchange string
		want                                     bool
	}{
		{"request", "shion-agent/0.1", "Shion-Proof cLBjpn+FTteNTyoZtK/0ZpPiXAMQKPsoYnuvgzBsjx4=", "", true},
		{"handshake", "shion-agent/0.1", "Shion-Proof " + base64.StdEncoding.EncodeToString(securechan.PullProof("protocol-test-token", securechan.PullProofMaster, master, []byte("123"))), base64.StdEncoding.EncodeToString(master) + "|signature|123", true},
		{"custom agent", "other-agent/0.1", "Shion-Proof cLBjpn+FTteNTyoZtK/0ZpPiXAMQKPsoYnuvgzBsjx4=", "", true},
		{"raw token", "shion-agent/0.1", "Bearer protocol-test-token", "", false},
		{"wrong header", "shion-agent/0.1", "Other-Proof cLBjpn+FTteNTyoZtK/0ZpPiXAMQKPsoYnuvgzBsjx4=", "", false},
		{"invalid exchange", "shion-agent/0.1", "Shion-Proof qA3a1ZxH59hhRI22qEEjuVWJee23WSW8wlM2bLswlnI=", "invalid|signature", false},
		{"wrong proof domain", "shion-agent/0.1", "Shion-Proof h40VcE/Ds5i9EMdiw9BcHuXhiU5y3aL+bEXsnf/6/M0=", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/api/v1/agent/info", nil)
			r.Header.Set("User-Agent", tc.userAgent)
			r.Header.Set("Authorization", tc.authorization)
			r.Header.Set("X-Key-Exchange", tc.exchange)
			if got := pullAuthenticated("protocol-test-token", r); got != tc.want {
				t.Fatalf("authenticated = %v, want %v", got, tc.want)
			}
		})
	}
}
