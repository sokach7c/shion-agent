package transport

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/sokach7c/shion-agent/internal/config"
)

func websocketPair(t *testing.T) (*peer, *peer, context.CancelFunc) {
	t.Helper()
	agent, master := sessionPair(t)
	incoming := make(chan *websocket.Conn, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		incoming <- conn
	}))
	t.Cleanup(server.Close)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	other := <-incoming
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); conn.Close(); other.Close() })
	p := &peer{conn: conn, session: agent, pending: make(map[string]chan syncReply), done: ctx.Done()}
	masterPeer := &peer{conn: other, session: master}
	go func() {
		for {
			msg, err := p.receive()
			if err != nil {
				cancel()
				return
			}
			p.acceptSyncReply(msg.Payload)
		}
	}()
	return p, masterPeer, cancel
}

func TestWSExchangeCorrelatesRepliesWithoutHTTP(t *testing.T) {
	p, controller, _ := websocketPair(t)
	c := newTestClient(t, &config.Config{})
	c.wsPeer = p
	var httpCalls atomic.Int32
	c.httpClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		httpCalls.Add(1)
		return nil, errors.New("unexpected HTTP")
	})
	errorsCh := make(chan error, 1)
	go func() {
		replies := make([]map[string]any, 0, 2)
		for range 2 {
			msg, err := controller.receive()
			if err != nil {
				errorsCh <- err
				return
			}
			var frame struct {
				RequestID string          `json:"request_id"`
				Data      json.RawMessage `json:"data"`
			}
			if msg.Type != "xray_sync" {
				errorsCh <- errors.New("wrong message type")
				return
			}
			if err = json.Unmarshal(msg.Payload, &frame); err != nil {
				errorsCh <- err
				return
			}
			replies = append(replies, map[string]any{"request_id": frame.RequestID, "status": 200, "data": frame.Data})
		}
		for i := len(replies) - 1; i >= 0; i-- {
			if err := controller.send("xray_sync_reply", replies[i]); err != nil {
				errorsCh <- err
				return
			}
		}
		errorsCh <- nil
	}()
	var wg sync.WaitGroup
	for _, payload := range []string{`{"state":{"revision":"one"}}`, `{"state":{"revision":"two"}}`} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			reply, err := c.ExchangeXray(context.Background(), []byte(payload))
			if err != nil || string(reply) != payload {
				t.Errorf("reply=%s err=%v", reply, err)
			}
		}()
	}
	wg.Wait()
	if err := <-errorsCh; err != nil {
		t.Fatal(err)
	}
	p.pendingMu.Lock()
	remaining := len(p.pending)
	p.pendingMu.Unlock()
	if remaining != 0 || httpCalls.Load() != 0 || c.httpSession != nil {
		t.Fatal("pending request leaked or HTTP session created")
	}
}

func TestWSWaiterTimeoutAndDisconnect(t *testing.T) {
	for _, disconnect := range []bool{false, true} {
		t.Run(map[bool]string{false: "timeout", true: "disconnect"}[disconnect], func(t *testing.T) {
			p, controller, cancel := websocketPair(t)
			ctx, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer stop()
			result := make(chan error, 1)
			go func() { _, err := p.exchangeXray(ctx, []byte(`{}`)); result <- err }()
			if _, err := controller.receive(); err != nil {
				t.Fatal(err)
			}
			_ = controller.send("xray_sync_reply", map[string]any{"request_id": "unrelated", "status": 200, "data": map[string]any{}})
			if disconnect {
				cancel()
			}
			if err := <-result; err == nil {
				t.Fatal("expected timeout/disconnect")
			}
			p.pendingMu.Lock()
			remaining := len(p.pending)
			p.pendingMu.Unlock()
			if remaining != 0 {
				t.Fatal("waiter leaked")
			}
		})
	}
}
