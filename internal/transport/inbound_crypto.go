package transport

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sokach7c/shion-agent/internal/httpapi"
	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/securechan"
)

// Pull uses the signed X-Key-Exchange handshake. PullAuthMiddleware must wrap
// this middleware. The response binds the agent ephemeral key to the controller
// key with a token proof. Only one configured controller/token owns this cache.
func CryptoMiddleware(key ed25519.PublicKey, token string, next http.Handler) http.Handler {
	return cryptoMiddleware(key, token, next, time.Now)
}

func cryptoMiddleware(key ed25519.PublicKey, token string, next http.Handler, clock func() time.Time) http.Handler {
	var mu sync.Mutex
	var cached *securechan.Session
	var expires time.Time
	var previous *securechan.Session
	var previousUntil time.Time
	used := make(map[string]time.Time)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		failed := func(stage, code string, err error) {
			logging.Failure("transport.inbound_crypto", "stage", stage, "error_code", code, "operation_id", logging.Operation(r.Context()), "cause", logging.Cause(err))
		}
		if exchange := r.Header.Get("X-Key-Exchange"); exchange != "" {
			if r.Header.Get("X-Encrypted") == "1" {
				httpapi.Error(w, 400, "Handshake and encrypted request cannot be combined")
				return
			}
			// The handshake is read-only and cannot execute an unencrypted mutation.
			if r.Method != http.MethodGet || r.URL.Path != httpapi.PathAgentInfo || r.URL.RawQuery != "" {
				failed("handshake", "invalid_handshake_route", nil)
				httpapi.Error(w, 400, "Handshake requires GET /api/v1/agent/info")
				return
			}
			parts := strings.Split(exchange, "|")
			if len(parts) != 3 {
				failed("handshake", "invalid_key_exchange", nil)
				httpapi.Error(w, 400, "Invalid key exchange")
				return
			}
			master, err := base64.StdEncoding.DecodeString(parts[0])
			if err != nil || len(master) != 32 {
				failed("handshake", "invalid_ephemeral_key", err)
				httpapi.Error(w, 400, "Invalid ephemeral key")
				return
			}
			stamp, err := strconv.ParseInt(parts[2], 10, 64)
			now := clock()
			if err != nil || stamp < now.Unix()-120 || stamp > now.Unix()+30 {
				httpapi.Error(w, 403, "Expired handshake")
				return
			}
			signed := append([]byte("shion-pull-kx-v1\n"+parts[2]+"\n"), master...)
			signature, err := base64.StdEncoding.DecodeString(parts[1])
			if err != nil || !securechan.Verify(key, signed, signature) {
				failed("verify_identity", "invalid_master_signature", err)
				httpapi.Error(w, 403, "Invalid master signature")
				return
			}
			private, public, err := securechan.GenerateEphemeral()
			if err != nil {
				failed("generate_key", "key_generation_failed", err)
				httpapi.Error(w, 500, "Key generation failed")
				return
			}
			shared, err := securechan.ComputeSharedSecret(private, master)
			if err != nil {
				failed("exchange_key", "key_exchange_failed", err)
				httpapi.Error(w, 400, "Key exchange failed")
				return
			}
			session, err := securechan.DeriveSession(shared, public, master, false)
			if err != nil {
				failed("derive_session", "session_derivation_failed", err)
				httpapi.Error(w, 500, "Session derivation failed")
				return
			}
			mu.Lock()
			for k, until := range used {
				if !now.Before(until) {
					delete(used, k)
				}
			}
			if _, found := used[string(master)]; found || len(used) >= 4096 {
				mu.Unlock()
				httpapi.Error(w, 403, "Replayed handshake or handshake capacity exceeded")
				return
			}
			used[string(master)] = time.Unix(stamp+121, 0)
			previous, previousUntil = nil, expires
			if now.Before(expires) {
				previous = cached
				if grace := now.Add(30 * time.Second); grace.Before(expires) {
					previousUntil = grace
				}
			}
			cached, expires = session, now.Add(time.Hour)
			mu.Unlock()
			logging.Recovered("transport.inbound_crypto")
			proof := securechan.PullProof(token, securechan.PullProofAgent, master, public)
			w.Header().Set("X-Key-Exchange", base64.StdEncoding.EncodeToString(public)+"|"+base64.StdEncoding.EncodeToString(proof))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		if r.Header.Get("X-Encrypted") != "1" {
			failed("decrypt_request", "encrypted_request_required", nil)
			httpapi.Error(w, 403, "Encrypted request required")
			return
		}
		mu.Lock()
		session, valid := cached, clock().Before(expires)
		old := previous
		if !clock().Before(previousUntil) {
			old, previous = nil, nil
		}
		mu.Unlock()
		if session == nil || !valid {
			failed("load_session", "session_expired", nil)
			httpapi.Error(w, 412, "Session expired; renegotiate")
			return
		}
		data, err := io.ReadAll(io.LimitReader(r.Body, MaxMessageSize+1))
		if err != nil || len(data) > MaxMessageSize {
			failed("read_request", "request_read_failed_or_oversized", err)
			httpapi.Error(w, 413, "Request too large")
			return
		}
		envelope := data
		data, err = session.DecryptWithAAD(envelope, pullAAD(r, "req"))
		if err != nil && old != nil {
			data, err = old.DecryptWithAAD(envelope, pullAAD(r, "req"))
			if err == nil {
				session = old
			}
		}
		if err != nil {
			failed("decrypt_request", "decryption_failed", err)
			httpapi.Error(w, 400, "Decryption failed")
			return
		}
		logging.Recovered("transport.inbound_crypto")
		r.Body = io.NopCloser(bytes.NewReader(data))
		r.ContentLength = int64(len(data))
		r.Header.Set("Content-Type", "application/json")
		cw := &cryptoResponseWriter{ResponseWriter: w, session: session, aad: pullAAD(r, "resp"), status: 200, operationID: logging.Operation(r.Context())}
		next.ServeHTTP(cw, r)
		cw.finish()
	})
}

// HTTP fallback buffers SSE until the command finishes, as expected by the
// controller. WS delivers SSE frames live using the same handlers.
type cryptoResponseWriter struct {
	http.ResponseWriter
	session     *securechan.Session
	aad         []byte
	body        bytes.Buffer
	status      int
	wroteHeader bool
	overflow    bool
	operationID string
}

func (w *cryptoResponseWriter) WriteHeader(status int) {
	if !w.wroteHeader {
		w.status, w.wroteHeader = status, true
	}
}
func (w *cryptoResponseWriter) Write(data []byte) (int, error) {
	if w.body.Len()+len(data)+securechan.EnvelopeOverhead > MaxMessageSize {
		w.overflow = true
		return 0, io.ErrShortBuffer
	}
	w.WriteHeader(200)
	return w.body.Write(data)
}
func (w *cryptoResponseWriter) Flush() {}
func (w *cryptoResponseWriter) finish() {
	if w.overflow {
		slog.Warn("Encrypted response exceeded size limit", "event", "rpc.response", "operation_id", w.operationID, "error_code", "response_size_limit")
		w.status = 502
		w.body.Reset()
		w.body.WriteString(`{"code":"response_too_large","error":"Response too large"}`)
	}
	data, err := w.session.EncryptWithAAD(w.body.Bytes(), w.aad)
	if err != nil {
		slog.Warn("Response encryption failed", "event", "rpc.response", "operation_id", w.operationID, "stage", "encrypt_response", "cause", logging.Cause(err))
		httpapi.Error(w.ResponseWriter, 500, "Encryption failed")
		return
	}
	w.Header().Del("Content-Length")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Encrypted", "1")
	w.ResponseWriter.WriteHeader(w.status)
	if _, err := w.ResponseWriter.Write(data); err != nil {
		slog.Warn("Encrypted response delivery failed; remote receipt unknown", "event", "rpc.response", "operation_id", w.operationID, "stage", "write_response", "cause", logging.Cause(err))
	}
}

func pullAAD(r *http.Request, direction string) []byte {
	return []byte("pull-" + direction + "-v1\n" + r.Method + "\n" + r.URL.RequestURI())
}
