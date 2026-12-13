package transport

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/securechan"
	"github.com/sokach7c/shion-agent/internal/version"
)

// Only negotiation is serialized. Each exchange owns the session it started
// with, so a slow report cannot block heartbeats or invalidate a newer session.
func (c *Client) encryptedHTTP(ctx context.Context, address string, payload []byte) ([]byte, error) {
	for attempt := 0; attempt < 2; attempt++ {
		session, err := c.ensureHTTPSession(ctx)
		if err != nil {
			return nil, err
		}
		data, _, invalid, err := c.exchangeHTTP(ctx, address, payload, session)
		if invalid {
			c.httpMu.Lock()
			if c.httpSession == session {
				c.httpSession = nil
			}
			c.httpMu.Unlock()
		}
		var status logging.HTTPStatusError
		if errors.As(err, &status) && int(status) == http.StatusPreconditionFailed {
			continue
		}
		return data, err
	}
	return nil, fmt.Errorf("heartbeat session expired")
}

func (c *Client) ensureHTTPSession(ctx context.Context) (*securechan.Session, error) {
	c.httpMu.Lock()
	defer c.httpMu.Unlock()
	if c.httpSession == nil {
		// The handshake travels before any session key exists, so it carries only the
		// identity the controller needs for admission; the heartbeat follows encrypted.
		handshake, _ := json.Marshal(map[string]any{"handshake": true, "instance_id": c.instanceID, "machine_id": c.machineID})
		_, session, _, err := c.exchangeHTTP(ctx, c.endpoint(PathRemoteHeartbeat, false), handshake, nil)
		if err != nil {
			return nil, err
		}
		c.httpSession = session
	}
	return c.httpSession, nil
}

// exchangeHTTP never reads or changes the shared session pointer. invalid only
// marks transport/envelope failures; business errors preserve the session.
func (c *Client) exchangeHTTP(ctx context.Context, address string, payload []byte, session *securechan.Session) (result []byte, negotiated *securechan.Session, invalid bool, resultErr error) {
	stage := "encrypt_request"
	defer func() { resultErr = logging.Stage(stage, resultErr) }()
	var private, public []byte
	var err error
	body := payload
	identity := securechan.PushIdentity(c.instanceID, c.machineID)
	_, route, _ := strings.Cut(address, "/api/v1/remote/")
	if session == nil {
		private, public, err = securechan.GenerateEphemeral()
	} else {
		body, err = session.EncryptWithAAD(payload, securechan.PushAAD(route, identity, nil))
	}
	if len(body) > MaxMessageSize {
		return nil, nil, false, fmt.Errorf("encrypted frame exceeds size limit")
	}
	if err != nil {
		return nil, nil, false, err
	}
	stage = "create_request"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(body))
	if err != nil {
		return nil, nil, false, err
	}
	req.Header.Set("User-Agent", version.UserAgent)
	binding := public
	if session == nil {
		binding = append(public, identity...)
		req.Header.Set("X-Push-Identity", identity)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Key-Exchange", base64.StdEncoding.EncodeToString(public))
	} else {
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("X-Encrypted", "1")
	}
	req.Header.Set("Authorization", securechan.HTTPProof(c.config.Token, "shion-http-push-v1", binding))
	client := c.httpClient
	if strings.HasSuffix(address, "/api/v1/remote/probe/report") {
		if _, ok := ctx.Deadline(); !ok {
			return nil, nil, false, fmt.Errorf("probe report deadline required")
		}
		scoped := *client
		scoped.Timeout = 0 // The caller owns the report ACK deadline.
		client = &scoped
	}
	stage = "send_request"
	traceCtx, trace := logging.TraceHTTP(req.Context())
	req = req.WithContext(traceCtx)
	resp, err := client.Do(req)
	if err != nil {
		traced, network := trace.Failed(err)
		logging.Failure("transport.http_request", "route", logging.Route(req.URL.Path), "cause", logging.Cause(traced), "connection", network)
		return nil, nil, true, traced
	}
	logging.Recovered("transport.http_request")
	stage = "read_response"
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxMessageSize+1))
	_ = resp.Body.Close()
	if err != nil {
		return nil, nil, true, err
	}
	if len(data) > MaxMessageSize {
		return nil, nil, true, fmt.Errorf("invalid heartbeat response size")
	}
	if resp.StatusCode == http.StatusConflict {
		var rejection struct {
			Code string `json:"error_code"`
		}
		// Peek at the error code only; error bodies carry free-form fields.
		_ = json.Unmarshal(data, &rejection)
		if strings.HasSuffix(req.URL.Path, PathRemoteHeartbeat) || rejection.Code == "token_in_use" {
			return nil, nil, true, errTokenInUse
		}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, resp.StatusCode == http.StatusPreconditionFailed, logging.HTTPStatusError(resp.StatusCode)
	}
	if session == nil {
		stage = "verify_handshake"
		// X-Key-Exchange carries "key|v1-signature" for older Agents; only the v2
		// signature in its own header is accepted.
		parts := strings.SplitN(resp.Header.Get("X-Key-Exchange"), "|", 2)
		signature := resp.Header.Get("X-Key-Exchange-Signature")
		if len(parts) != 2 || signature == "" {
			return nil, nil, true, fmt.Errorf("missing handshake response")
		}
		negotiated, err = c.deriveSession(securechan.HandshakeHTTPPush+"\n"+identity, private, public, parts[0], signature)
		return data, negotiated, err != nil, err
	}
	stage = "decrypt_response"
	if resp.Header.Get("X-Encrypted") != "1" {
		return nil, nil, true, fmt.Errorf("unencrypted heartbeat response")
	}
	data, err = session.DecryptWithAAD(data, securechan.PushAAD(route, identity, body))
	return data, nil, err != nil, err
}

// releaseHTTPSession notifies the controller when an HTTP push session closes
// cleanly (such as during uninstall or restart) so a fresh installation does
// not collide with the 45-second ownership lease.
func (c *Client) releaseHTTPSession() {
	c.httpMu.Lock()
	session := c.httpSession
	c.httpSession = nil
	c.httpMu.Unlock()
	if session == nil || c.config.MasterURL == "" || c.config.Token == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	payload, _ := json.Marshal(map[string]string{"instance_id": c.instanceID, "machine_id": c.machineID})
	_, _, _, _ = c.exchangeHTTP(ctx, c.endpoint(PathRemoteDisconnect, false), payload, session)
}
