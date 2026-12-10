package systeminfo

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type ipTransport func(*http.Request) (*http.Response, error)

func (f ipTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestPublicIPContinuesAfterRetryExhaustion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		resolver := NewPublicIPResolver()
		attempts := 0
		client := &http.Client{Transport: ipTransport(func(*http.Request) (*http.Response, error) {
			attempts++
			status, body := 503, "unavailable"
			if attempts > 15 {
				status, body = 200, "1.1.1.1"
			}
			return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		done := make(chan struct{})
		go func() { resolver.refreshLoop(ctx, client, "tcp4", []string{"https://ip.test"}); close(done) }()
		select {
		case <-resolver.Changes():
			ip, _ := resolver.Snapshot()
			if ip != "1.1.1.1" || attempts != 16 {
				t.Fatal(ip, attempts)
			}
		case <-time.After(24 * time.Hour):
			t.Fatal("public IP worker stopped retrying")
		}
		cancel()
		<-done
	})
}
func TestPublicIPRetryDelayCapsAtHour(t *testing.T) {
	previous := time.Duration(0)
	for failures := 1; failures <= 100; failures++ {
		delay := publicIPRetryDelay(failures)
		if delay < previous || delay <= 0 || delay > time.Hour {
			t.Fatal(failures, delay)
		}
		previous = delay
	}
	if previous != time.Hour {
		t.Fatal(previous)
	}
}
