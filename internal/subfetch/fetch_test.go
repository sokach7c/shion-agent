package subfetch

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

const mihomo = "mihomo/1.19.24"

func TestRedirectDoesNotForwardSubscriptionReferer(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Referer") != "" {
			t.Error("redirect exposed subscription referer")
		}
		if request.URL.Path == "/next" {
			http.Redirect(writer, request, "/final", http.StatusFound)
			return
		}
		_, _ = io.WriteString(writer, "ok")
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, target.URL+"/next?token=second", http.StatusFound)
	}))
	defer source.Close()
	origin := strings.Replace(source.URL, "127.0.0.1", "localhost", 1)
	result, err := loopback().Fetch(t.Context(), Request{URL: origin + "/secret?token=first", UserAgent: mihomo})
	if err != nil || result.Status != http.StatusOK || decode(t, result) != "ok" {
		t.Fatalf("redirect failed: %v, %s", err, result.ErrorCode)
	}
}

// loopback lets tests reach httptest servers; production only dials public addresses.
func loopback() *Fetcher {
	f := New()
	f.allow = func(ip netip.Addr) bool { return ip.Unmap().IsLoopback() }
	return f
}

func decode(t *testing.T, result Result) string {
	t.Helper()
	if result.Encoding != EncodingGzipB64 {
		t.Fatalf("encoding = %q", result.Encoding)
	}
	raw, err := base64.StdEncoding.DecodeString(result.Body)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestFetchReturnsCompressedBodyAndAllowedHeaders(t *testing.T) {
	content := strings.Repeat("proxies:\n  - {name: a, type: ss}\n", 200)
	var agent string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agent = r.UserAgent()
		w.Header().Set("Subscription-Userinfo", "upload=1; download=2; total=3; expire=4")
		w.Header().Set("Profile-Update-Interval", "12")
		w.Header().Set("Set-Cookie", "secret=1")
		_, _ = io.WriteString(w, content)
	}))
	defer server.Close()

	result, err := loopback().Fetch(context.Background(), Request{URL: server.URL + "/sub?token=x", UserAgent: mihomo})
	if err != nil {
		t.Fatal(err)
	}
	if result.ErrorCode != "" || result.Status != 200 || result.Size != len(content) {
		t.Fatalf("unexpected result: %+v", result)
	}
	if agent != mihomo {
		t.Fatalf("user agent = %q", agent)
	}
	if decode(t, result) != content {
		t.Fatal("body mismatch")
	}
	if result.Headers["subscription-userinfo"] == "" || result.Headers["profile-update-interval"] != "12" {
		t.Fatalf("headers = %v", result.Headers)
	}
	if _, leaked := result.Headers["set-cookie"]; leaked {
		t.Fatal("non-allowlisted header forwarded")
	}
	if len(result.Body) >= len(content) {
		t.Fatalf("body not compressed: %d >= %d", len(result.Body), len(content))
	}
}

func TestFetchRejectsNonPublicDestinations(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("private destination dialed")
	}))
	defer server.Close()
	for _, target := range []string{server.URL, "http://localhost:1/", "http://169.254.169.254/latest/meta-data"} {
		result, err := New().Fetch(context.Background(), Request{URL: target, UserAgent: mihomo, TimeoutMs: 2000})
		if err != nil {
			t.Fatal(err)
		}
		if result.ErrorCode != "private_address" {
			t.Fatalf("%s: error code = %q", target, result.ErrorCode)
		}
	}
}

func TestFetchFailureCodes(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/forbidden":
			w.Header().Set("Subscription-Userinfo", "total=1")
			w.WriteHeader(http.StatusForbidden)
		case "/large":
			_, _ = io.WriteString(w, strings.Repeat("x", 64))
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/slow":
			time.Sleep(500 * time.Millisecond)
		}
	}))
	defer server.Close()
	fetcher := loopback()
	cases := []struct {
		request Request
		code    string
		status  int
	}{
		{Request{URL: server.URL + "/forbidden", UserAgent: mihomo}, "http_status", 403},
		{Request{URL: server.URL + "/large", UserAgent: mihomo, MaxBytes: 16}, "too_large", 200},
		{Request{URL: server.URL + "/loop", UserAgent: mihomo}, "redirect_limit", 0},
		{Request{URL: server.URL + "/slow", UserAgent: mihomo, TimeoutMs: 100}, "timeout", 0},
	}
	for _, tc := range cases {
		result, err := fetcher.Fetch(context.Background(), tc.request)
		if err != nil {
			t.Fatal(err)
		}
		if result.ErrorCode != tc.code || result.Status != tc.status || result.Body != "" {
			t.Fatalf("%s: %+v", tc.request.URL, result)
		}
	}
}

func TestValidateRejectsMalformedRequests(t *testing.T) {
	for _, request := range []Request{
		{URL: "", UserAgent: mihomo},
		{URL: "ftp://example.com/a", UserAgent: mihomo},
		{URL: "https://user:pass@example.com/a", UserAgent: mihomo},
		{URL: "https://example.com/a b", UserAgent: mihomo},
		{URL: "https://example.com/" + strings.Repeat("a", maxURLLength), UserAgent: mihomo},
		{URL: "https://example.com/a", UserAgent: ""},
		{URL: "https://example.com/a", UserAgent: "bad\nagent"},
		{URL: "https://example.com/a", UserAgent: strings.Repeat("a", maxUserAgent+1)},
		{URL: "https://example.com/a", UserAgent: mihomo, TimeoutMs: -1},
	} {
		if request.Validate() == nil {
			t.Fatalf("accepted %+v", request)
		}
		if _, err := New().Fetch(context.Background(), request); err == nil {
			t.Fatalf("fetched %+v", request)
		}
	}
}

func TestConcurrentFetchesAreBounded(t *testing.T) {
	var mu sync.Mutex
	active, peak := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		active++
		peak = max(peak, active)
		mu.Unlock()
		time.Sleep(50 * time.Millisecond)
		mu.Lock()
		active--
		mu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()
	fetcher := loopback()
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, err := fetcher.Fetch(context.Background(), Request{URL: server.URL, UserAgent: mihomo})
			if err != nil || result.ErrorCode != "" {
				t.Errorf("fetch failed: %v %+v", err, result)
			}
		}()
	}
	wg.Wait()
	if peak > maxConcurrent {
		t.Fatalf("peak concurrency %d > %d", peak, maxConcurrent)
	}
}

func TestEncodedBodyLimitStopsIncompressibleStream(t *testing.T) {
	var output encodedBody
	output.Grow(maxEncodedBody)
	if _, err := output.Write(make([]byte, maxEncodedBody)); err != nil {
		t.Fatal(err)
	}
	if _, err := output.Write([]byte{0}); err != failure("too_large") || output.Len() != maxEncodedBody {
		t.Fatal(err, output.Len())
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.CopyN(w, rand.Reader, 4<<20)
	}))
	defer server.Close()
	result, err := loopback().Fetch(t.Context(), Request{URL: server.URL, UserAgent: mihomo})
	if err != nil || result.ErrorCode != "too_large" || result.Body != "" {
		t.Fatal(err, result.ErrorCode, len(result.Body))
	}
}
