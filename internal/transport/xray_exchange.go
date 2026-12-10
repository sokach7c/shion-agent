package transport

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/strictjson"
)

type syncReply struct {
	RequestID string          `json:"request_id"`
	Status    int             `json:"status"`
	Data      json.RawMessage `json:"data,omitempty"`
	// Code and Error describe a failed exchange; the status alone decides the outcome.
	Code  string `json:"code,omitempty"`
	Error string `json:"error,omitempty"`
}

// Waiters belong to one authenticated connection. Never replay an ambiguous
// exchange on HTTP; the next sync cycle reconciles durable state and receipts.
func (p *peer) exchangeXray(parent context.Context, payload []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, DefaultHTTPClientTimeout)
	defer cancel()
	id := requestID()
	replies := make(chan syncReply, 1)
	p.pendingMu.Lock()
	p.pending[id] = replies
	p.pendingMu.Unlock()
	defer func() { p.pendingMu.Lock(); delete(p.pending, id); p.pendingMu.Unlock() }()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := p.send("xray_sync", map[string]any{"request_id": id, "data": json.RawMessage(payload)}); err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.done:
		return nil, fmt.Errorf("WebSocket disconnected during Xray exchange")
	case reply := <-replies:
		if reply.Status != 200 {
			return nil, logging.HTTPStatusError(reply.Status)
		}
		if len(reply.Data) == 0 || reply.Data[0] != '{' || !json.Valid(reply.Data) {
			return nil, fmt.Errorf("invalid Xray sync reply")
		}
		return reply.Data, nil
	}
}

func (p *peer) acceptSyncReply(payload json.RawMessage) {
	var reply syncReply
	if strictjson.Unmarshal(payload, &reply) != nil {
		return
	}
	p.pendingMu.Lock()
	defer p.pendingMu.Unlock()
	if waiter := p.pending[reply.RequestID]; waiter != nil {
		select {
		case waiter <- reply:
		default:
		}
	}
}
