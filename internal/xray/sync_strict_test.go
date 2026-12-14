package xray

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sokach7c/shion-agent/internal/strictjson"
)

// Controller documents are decoded strictly: the fields the controller sends are
// all declared, and anything undeclared is a protocol error rather than ignored.
func TestPullPublicationDecodesStrictly(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "state.json"))
	t.Cleanup(func() { _ = m.Close() })
	desired := &PublicationNotice{Revision: "7", Hash: strings.Repeat("a", 64)}
	reply := func(body string) Exchange {
		return func(context.Context, []byte) ([]byte, error) { return []byte(body), nil }
	}
	if p, err := m.pullPublication(context.Background(), reply(`{"publication":null}`), desired); err != nil || p != nil {
		t.Fatal("empty publication", p, err)
	}
	if _, err := m.pullPublication(context.Background(), reply(`{"publication":null,"unexpected":1}`), desired); err == nil {
		t.Fatal("undeclared field accepted")
	}
	if _, err := m.pullPublication(context.Background(), reply(`{"publication":{"revision":"7","config_hash":"`+strings.Repeat("a", 64)+`","config":"{}","extra":true}}`), desired); err == nil {
		t.Fatal("undeclared publication field accepted")
	}
}

func TestOptionalStringSeparatesAbsentFromInvalid(t *testing.T) {
	for raw, want := range map[string]string{"": "", "null": "", `"vless"`: "vless"} {
		if got, err := optionalString([]byte(raw)); err != nil || got != want {
			t.Fatal(raw, got, err)
		}
	}
	if _, err := optionalString([]byte(`42`)); err == nil {
		t.Fatal("number accepted as string")
	}
}

// Mirrors shion-api xray/_synchronization.exchange and _commands.command_response.
func TestSyncResponseDeclaresControllerFields(t *testing.T) {
	controller := `{"authorization":null,"authorization_error":"","authorization_error_code":"","geodata":{"protocol":1,"revision":"1","geoip_url":"https://a","geosite_url":"https://b","auto_update":true,"interval_hours":24,"refresh_id":"","force":true},"acknowledged_receipt":null,"notification":{"revision":"7","config_hash":"` + strings.Repeat("a", 64) + `"},"command":{"id":"c1","action":"logs","publication":null,"service":"xray","lines":100,"operation":"tail","name":"error"}}`
	var result syncResponse
	if err := strictjson.Unmarshal([]byte(controller), &result); err != nil {
		t.Fatal(err)
	}
	if result.Command == nil || result.Command.Lines != 100 || result.Geodata == nil || !result.Geodata.Force {
		t.Fatal("decoded", result)
	}
	if strictjson.Unmarshal([]byte(`{"authorization":null,"surprise":true}`), &result) == nil {
		t.Fatal("undeclared field accepted")
	}
}

func TestSyncDeliversCommandReceiptImmediately(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "state.json"))
	t.Cleanup(func() { _ = m.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	receiptDelivered := make(chan time.Duration, 1)
	var exchanges atomic.Int32
	var commandSentAt time.Time

	done := make(chan struct{})
	go func() {
		defer close(done)
		m.Sync(ctx, SyncDeps{
			Exchange: func(_ context.Context, body []byte) ([]byte, error) {
				call := exchanges.Add(1)
				if call == 1 {
					commandSentAt = time.Now()
					return []byte(`{"command":{"id":"cmd-1","action":"operation","payload":{"kind":"fake_site","payload":{"action":"status","instance_id":"1"}}}}`), nil
				}
				var req struct {
					Receipt *struct {
						ID      string          `json:"id"`
						Success bool            `json:"success"`
						Result  json.RawMessage `json:"result"`
					} `json:"receipt"`
				}
				if err := json.Unmarshal(body, &req); err == nil && req.Receipt != nil && req.Receipt.ID == "cmd-1" {
					receiptDelivered <- time.Since(commandSentAt)
					cancel()
					return []byte(`{"acknowledged_receipt":"cmd-1"}`), nil
				}
				return []byte(`{}`), nil
			},
			Maintenance: func(fn func() error) error { return fn() },
			Operation: func(_ context.Context, _ json.RawMessage) (json.RawMessage, error) {
				return json.RawMessage(`{"status":"confirmed","running":true}`), nil
			},
		})
	}()

	select {
	case elapsed := <-receiptDelivered:
		if elapsed >= 2*time.Second {
			t.Fatalf("command receipt waited too long (%v); expected immediate delivery", elapsed)
		}
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("timed out waiting for immediate command receipt delivery")
	}
	<-done
}
