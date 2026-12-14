package geodata

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/systeminfo"
)

const maxBytes = 128 * 1024 * 1024

type failure string

func (e failure) Error() string { return string(e) }

func checkedURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 4096 || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.ContainsAny(raw, "\r\n\t ") {
		return nil, failure("invalid_url")
	}
	return u, nil
}

// Pin each connection to its DNS results, including internal and local sources.
// No environment proxy or URL credentials; redirects retain URL and TLS checks.
type downloadResult struct {
	Hash         string
	NotModified  bool
	ETag         string
	LastModified string
}

func download(ctx context.Context, raw string, file *os.File, etag, modified string) (result downloadResult, resultErr error) {
	if _, err := checkedURL(raw); err != nil {
		return result, err
	}
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 20 * time.Second, MaxResponseHeaderBytes: 64 * 1024}
	sourcePolicy := &downloadPolicy{}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, failure("invalid_url")
		}
		resolveCtx, stop := context.WithTimeout(ctx, 10*time.Second)
		addresses, err := net.DefaultResolver.LookupNetIP(resolveCtx, "ip", host)
		stop()
		if err != nil {
			return nil, logging.Stage("resolve_source", err)
		}
		if len(addresses) == 0 {
			return nil, failure("dns_empty")
		}
		if err := sourcePolicy.check(addresses); err != nil {
			return nil, err
		}
		var last error
		for _, ip := range addresses {
			conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			last = err
		}
		return nil, last
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		req.Header.Del("Referer")
		if req.URL.Scheme != via[0].URL.Scheme || req.URL.Host != via[0].URL.Host {
			req.Header.Del("If-None-Match")
			req.Header.Del("If-Modified-Since")
		}
		if len(via) > 3 {
			return failure("redirect_limit")
		}
		_, err := checkedURL(req.URL.String())
		if err != nil {
			return err
		}
		if via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" {
			return failure("insecure_redirect")
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return result, failure("invalid_url")
	}
	req.Header.Set("User-Agent", "shion-agent/geodata")
	req.Header.Set("Accept-Encoding", "identity")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if modified != "" {
		req.Header.Set("If-Modified-Since", modified)
	}
	response, err := client.Do(req)
	if err != nil {
		return result, logging.Stage("download", err)
	}
	defer response.Body.Close()
	if value := response.Header.Get("ETag"); len(value) <= 512 {
		result.ETag = value
	}
	if value := response.Header.Get("Last-Modified"); len(value) <= 128 {
		if _, err := http.ParseTime(value); err == nil {
			result.LastModified = value
		}
	}
	if response.StatusCode == http.StatusNotModified {
		if response.Request.Header.Get("If-None-Match") == "" && response.Request.Header.Get("If-Modified-Since") == "" {
			return result, failure("invalid_data")
		}
		result.NotModified = true
		return result, nil
	}
	if response.StatusCode != 200 {
		return result, logging.HTTPStatusError(response.StatusCode)
	}
	if response.ContentLength > maxBytes {
		return result, failure("size_limit")
	}
	if encoding := response.Header.Get("Content-Encoding"); encoding != "" && encoding != "identity" {
		return result, failure("compressed_response")
	}
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(file, hash), io.LimitReader(response.Body, maxBytes+1))
	if err != nil {
		return result, logging.Stage("write_download", err)
	}
	if n == 0 || n > maxBytes {
		return result, failure("size_limit")
	}
	result.Hash = hex.EncodeToString(hash.Sum(nil))
	if err = file.Sync(); err != nil {
		return result, logging.Stage("persist_download", err)
	}
	return result, nil
}

func safeCode(err error) string {
	var known failure
	if errors.As(err, &known) {
		return string(known)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var status logging.HTTPStatusError
	if errors.As(err, &status) {
		return "http_status"
	}
	var path *os.PathError
	if errors.As(err, &path) {
		return "storage_failed"
	}
	return "download_failed"
}

// The first resolved destination determines whether private sources were
// explicitly configured. Public downloads stay public across every DNS lookup.
type downloadPolicy struct {
	mu                  sync.Mutex
	initialized, public bool
}

func (p *downloadPolicy) check(addresses []netip.Addr) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.initialized {
		for _, ip := range addresses {
			if systeminfo.IsPublicIP(ip.Unmap()) {
				p.public = true
			}
		}
		p.initialized = true
	}
	if p.public {
		for _, ip := range addresses {
			if !systeminfo.IsPublicIP(ip.Unmap()) {
				return failure("private_redirect")
			}
		}
	}
	return nil
}
