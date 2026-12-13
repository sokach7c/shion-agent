// Package subfetch fetches a remote subscription on behalf of the controller,
// for providers the controller cannot reach directly (region or IP allowlists).
//
// Only public destinations are dialed: every connection is pinned to its DNS
// answers and re-checked after redirects, so the node's loopback services, its
// LAN and cloud metadata endpoints are never reachable. Logs carry the host only;
// subscription paths and queries usually embed access tokens.
package subfetch

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/systeminfo"
)

const (
	DefaultTimeout  = 20 * time.Second
	MaxTimeout      = 30 * time.Second
	MaxBytes        = 10 * 1024 * 1024
	maxURLLength    = 8192
	maxUserAgent    = 128
	maxRedirects    = 5
	maxHeaderValue  = 2048
	maxEncodedBody  = 3_000_000 // keeps the RPC reply below the 4 MiB transport frame
	maxConcurrent   = 2
	EncodingGzipB64 = "gzip+base64"
)

// Response headers the controller uses for traffic info and profile naming.
var forwardedHeaders = []string{
	"subscription-userinfo",
	"content-disposition",
	"content-type",
	"profile-update-interval",
	"profile-web-page-url",
	"plan-name",
}

// Request is decoded strictly from the controller's operation payload.
type Request struct {
	URL       string `json:"url"`
	UserAgent string `json:"user_agent"`
	TimeoutMs int    `json:"timeout_ms,omitempty"`
	MaxBytes  int    `json:"max_bytes,omitempty"`
}

// Result reports either the fetched body or a stable error code; a failed fetch
// is a successful operation so the controller can classify it.
type Result struct {
	Status    int               `json:"status,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Encoding  string            `json:"encoding,omitempty"`
	Body      string            `json:"body,omitempty"`
	Size      int               `json:"size"`
	ErrorCode string            `json:"error_code,omitempty"`
}

var ErrInvalid = errors.New("invalid subscription fetch request")

// Validate rejects malformed requests before any network activity.
func (r Request) Validate() error {
	if len(r.URL) == 0 || len(r.URL) > maxURLLength || strings.ContainsAny(r.URL, "\r\n\t ") {
		return ErrInvalid
	}
	u, err := url.Parse(r.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return ErrInvalid
	}
	if len(r.UserAgent) == 0 || len(r.UserAgent) > maxUserAgent {
		return ErrInvalid
	}
	for _, ch := range r.UserAgent {
		if ch < 0x20 || ch > 0x7e {
			return ErrInvalid
		}
	}
	if r.TimeoutMs < 0 || r.MaxBytes < 0 {
		return ErrInvalid
	}
	return nil
}

// Fetcher bounds concurrent fetches; allow decides which resolved addresses may be dialed.
type Fetcher struct {
	sem   chan struct{}
	allow func(netip.Addr) bool
}

func New() *Fetcher {
	return &Fetcher{sem: make(chan struct{}, maxConcurrent), allow: func(ip netip.Addr) bool { return systeminfo.IsPublicIP(ip.Unmap()) }}
}

type failure string

func (f failure) Error() string { return string(f) }

// Fetch never returns an error for network or upstream failures; those become Result.ErrorCode.
func (f *Fetcher) Fetch(ctx context.Context, req Request) (Result, error) {
	if err := req.Validate(); err != nil {
		return Result{}, err
	}
	timeout := DefaultTimeout
	if req.TimeoutMs > 0 {
		timeout = min(time.Duration(req.TimeoutMs)*time.Millisecond, MaxTimeout)
	}
	limit := MaxBytes
	if req.MaxBytes > 0 {
		limit = min(req.MaxBytes, MaxBytes)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	select {
	case f.sem <- struct{}{}:
		defer func() { <-f.sem }()
	case <-ctx.Done():
		return Result{ErrorCode: "busy"}, nil
	}
	started := time.Now()
	result := f.fetch(ctx, req, limit)
	host := ""
	if u, err := url.Parse(req.URL); err == nil {
		host = u.Hostname()
	}
	slog.Info("Subscription fetched for controller", "event", "subscription.fetch", "host", host, "status", result.Status, "bytes", result.Size, "error_code", result.ErrorCode, "duration_ms", time.Since(started).Milliseconds())
	return result, nil
}

func (f *Fetcher) fetch(ctx context.Context, req Request, limit int) Result {
	transport := &http.Transport{
		Proxy: nil, DisableKeepAlives: true, ForceAttemptHTTP2: true,
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second, MaxResponseHeaderBytes: 64 * 1024,
	}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, failure("invalid_url")
		}
		resolveCtx, stop := context.WithTimeout(ctx, 10*time.Second)
		addresses, err := net.DefaultResolver.LookupNetIP(resolveCtx, "ip", host)
		stop()
		if err != nil || len(addresses) == 0 {
			return nil, failure("dns_failed")
		}
		for _, ip := range addresses {
			if !f.allow(ip) {
				return nil, failure("private_address")
			}
		}
		var last error
		for _, ip := range addresses {
			conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			last = err
		}
		return nil, fmt.Errorf("connect: %w", last)
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(next *http.Request, via []*http.Request) error {
		next.Header.Del("Referer")
		if len(via) > maxRedirects {
			return failure("redirect_limit")
		}
		if next.URL.Scheme != "http" && next.URL.Scheme != "https" || next.URL.User != nil {
			return failure("invalid_redirect")
		}
		if via[len(via)-1].URL.Scheme == "https" && next.URL.Scheme != "https" {
			return failure("insecure_redirect")
		}
		return nil
	}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, req.URL, nil)
	if err != nil {
		return Result{ErrorCode: "invalid_url"}
	}
	request.Header.Set("User-Agent", req.UserAgent)
	request.Header.Set("Accept", "*/*")
	response, err := client.Do(request)
	if err != nil {
		return Result{ErrorCode: errorCode(ctx, err)}
	}
	defer response.Body.Close()
	result := Result{Status: response.StatusCode, Headers: pickHeaders(response.Header)}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		result.ErrorCode = "http_status"
		return result
	}
	if response.ContentLength > int64(limit) {
		result.ErrorCode = "too_large"
		return result
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil {
		result.ErrorCode = errorCode(ctx, err)
		return result
	}
	if len(body) > limit {
		result.ErrorCode = "too_large"
		return result
	}
	encoded, err := encode(body)
	if err != nil {
		result.ErrorCode = "encode_failed"
		return result
	}
	if len(encoded) > maxEncodedBody {
		result.ErrorCode = "too_large"
		return result
	}
	result.Encoding, result.Body, result.Size = EncodingGzipB64, encoded, len(body)
	return result
}

func pickHeaders(header http.Header) map[string]string {
	out := map[string]string{}
	for _, name := range forwardedHeaders {
		if value := header.Get(name); value != "" && len(value) <= maxHeaderValue {
			out[name] = value
		}
	}
	return out
}

func encode(body []byte) (string, error) {
	var buffer bytes.Buffer
	writer, err := gzip.NewWriterLevel(&buffer, gzip.BestCompression)
	if err != nil {
		return "", err
	}
	if _, err := writer.Write(body); err != nil {
		return "", err
	}
	if err := writer.Close(); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(buffer.Bytes()), nil
}

func errorCode(ctx context.Context, err error) string {
	var known failure
	if errors.As(err, &known) {
		return string(known)
	}
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	if strings.Contains(err.Error(), "tls:") || strings.Contains(err.Error(), "x509:") {
		return "tls_failed"
	}
	slog.Debug("Subscription fetch failed", "event", "subscription.fetch", "cause", logging.Cause(err))
	return "connect_failed"
}
