package securechan

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// Shared with shion-api tests/test_single_node_token.py (HANDSHAKE_VECTOR_SHA256).
const handshakeVectorSHA256 = "ab140a40a6299eb84d637001c48f7497ecf00195828fdd4f814317a0cead4cee"

func TestHandshakeMessageVector(t *testing.T) {
	agent, master := make([]byte, 32), make([]byte, 32)
	for i := range agent {
		agent[i], master[i] = byte(i), byte(32+i)
	}
	sum := sha256.Sum256(HandshakeMessage(HandshakeWebSocket, agent, master))
	if got := hex.EncodeToString(sum[:]); got != handshakeVectorSHA256 {
		t.Fatalf("handshake vector %s", got)
	}
}
