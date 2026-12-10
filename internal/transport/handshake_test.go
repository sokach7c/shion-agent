package transport

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/sokach7c/shion-agent/internal/config"
	"github.com/sokach7c/shion-agent/internal/securechan"
)

func signHandshake(key ed25519.PrivateKey, channel string, agent, master []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, securechan.HandshakeMessage(channel, agent, master)))
}

// Only the v2 signature binding both ephemeral keys and the channel is accepted.
func TestHandshakeSignatureBindsAgentKeyAndChannel(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := newClient(&config.Config{MasterPublicKey: base64.StdEncoding.EncodeToString(public)}, t.TempDir()+"/instance-id")
	agentPriv, agentPub, err := securechan.GenerateEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	_, otherAgent, _ := securechan.GenerateEphemeral()
	_, master, _ := securechan.GenerateEphemeral()
	remote := base64.StdEncoding.EncodeToString(master)
	if _, err := c.deriveSession(securechan.HandshakeWebSocket, agentPriv, agentPub, remote, signHandshake(private, securechan.HandshakeWebSocket, agentPub, master)); err != nil {
		t.Fatal("valid handshake rejected", err)
	}
	for name, signature := range map[string]string{
		"legacy v1":      base64.StdEncoding.EncodeToString(ed25519.Sign(private, master)),
		"replayed":       signHandshake(private, securechan.HandshakeWebSocket, otherAgent, master),
		"other channel":  signHandshake(private, securechan.HandshakeHTTPPush, agentPub, master),
		"missing":        "",
		"not base64 sig": "!!",
	} {
		if _, err := c.deriveSession(securechan.HandshakeWebSocket, agentPriv, agentPub, remote, signature); err == nil || !strings.Contains(err.Error(), "signature") {
			t.Fatalf("%s accepted: %v", name, err)
		}
	}
}
