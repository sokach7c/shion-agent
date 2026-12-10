package transport

import (
	"crypto/hmac"
	"encoding/base64"
	"net/http"
	"strings"

	"github.com/sokach7c/shion-agent/internal/securechan"
)

// PullAuthMiddleware authenticates controller requests on the management listener
// with an HMAC proof of the configured token, so the token itself never crosses
// the network. A handshake proof is bound to the controller's signed ephemeral
// key; encrypted requests carry a request proof and are then authenticated by the
// session in CryptoMiddleware. Verified requests are marked with Authorize,
// exactly like WS RPC calls.
func PullAuthMiddleware(token string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !pullAuthenticated(token, r) {
			rejectSilently(w)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, MaxMessageSize)
		next.ServeHTTP(w, Authorize(r))
	})
}

func pullAuthenticated(token string, r *http.Request) bool {
	if token == "" {
		return false
	}
	value, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Shion-Proof ")
	if !ok {
		return false
	}
	proof, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return false
	}
	expected := securechan.PullProof(token, securechan.PullProofRequest)
	if exchange := r.Header.Get("X-Key-Exchange"); exchange != "" {
		parts := strings.Split(exchange, "|")
		if len(parts) != 3 {
			return false
		}
		master, err := base64.StdEncoding.DecodeString(parts[0])
		if err != nil || len(master) != 32 {
			return false
		}
		expected = securechan.PullProof(token, securechan.PullProofMaster, master, []byte(parts[2]))
	}
	return hmac.Equal(proof, expected)
}
