package systeminfo

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/version"
)

const (
	PublicIPv4RequestTimeout = 3 * time.Second
	PublicIPv6RequestTimeout = 5 * time.Second
	PublicIPRetryInterval    = 30 * time.Second
	PublicIPMaxRetries       = 3 // Additional rounds after the initial failed round.
	PublicIPRefreshInterval  = time.Hour
	PublicIPResponseLimit    = 256
)

// PublicIPResolver keeps outbound IPv4 and IPv6 discovery separate from the
// heartbeat and RPC paths. Empty/failed responses never replace a known address.
type PublicIPResolver struct {
	mu      sync.RWMutex
	ipv4    string
	ipv6    string
	changes chan struct{}
}

func NewPublicIPResolver() *PublicIPResolver {
	return &PublicIPResolver{changes: make(chan struct{}, 1)}
}

func (r *PublicIPResolver) Snapshot() (string, string) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.ipv4, r.ipv6
}

func (r *PublicIPResolver) Changes() <-chan struct{} { return r.changes }

// Run is owned by the Agent lifecycle, including pure Pull mode. Both workers
// start immediately; a missing IPv6 route must not delay a usable IPv4 address.
func (r *PublicIPResolver) Run(ctx context.Context) {
	var workers sync.WaitGroup
	workers.Add(2)
	go func() {
		defer workers.Done()
		r.probeLoop(ctx, "tcp4", PublicIPv4RequestTimeout, []string{
			"https://api4.ipify.org",
			"https://ipv4.icanhazip.com",
			"https://v4.ident.me",
		})
	}()
	go func() {
		defer workers.Done()
		r.probeLoop(ctx, "tcp6", PublicIPv6RequestTimeout, []string{
			"https://6.ipw.cn",
			"https://api6.ipify.org",
			"https://ipv6.icanhazip.com",
			"https://v6.ident.me",
		})
	}()
	workers.Wait()
}

func (r *PublicIPResolver) probeLoop(ctx context.Context, network string, timeout time.Duration, endpoints []string) {
	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		// Do not use HTTP_PROXY / HTTPS_PROXY: the result must describe this
		// machine's direct outbound address, not a configured proxy's egress.
		Proxy: nil,
		DialContext: func(ctx context.Context, _ string, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address)
		},
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		IdleConnTimeout:        PublicIPRefreshInterval,
		MaxConnsPerHost:        1,
		MaxIdleConnsPerHost:    1,
		MaxResponseHeaderBytes: 8192,
	}
	client := &http.Client{
		Transport:     transport,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	r.refreshLoop(ctx, client, network, endpoints)
}

func (r *PublicIPResolver) refreshLoop(ctx context.Context, client *http.Client, network string, endpoints []string) {
	consecutiveFailures := 0
	for ctx.Err() == nil {
		address, err := detectPublicIP(ctx, client, network, endpoints)
		// Reconnect on the next round so an old keep-alive connection cannot
		// hide a change in the machine's outbound route or NAT address.
		client.CloseIdleConnections()
		if ctx.Err() != nil {
			return
		}
		delay := PublicIPRefreshInterval
		if address == "" {
			consecutiveFailures++
			ipv4, ipv6 := r.Snapshot()
			cached := ipv4 != ""
			if network == "tcp6" {
				cached = ipv6 != ""
			}
			delay = publicIPRetryDelay(consecutiveFailures)
			// Missing IPv6 (or IPv4 on an IPv6-only host) is normal; only warn when no stack has ever succeeded or a known address stops updating.
			if !cached && (network == "tcp6" || ipv6 != "") {
				slog.Debug("Public IP unavailable", "event", "public_ip."+network, "attempts", consecutiveFailures, "cause", logging.Cause(err), "endpoints_tried", len(endpoints), "retry_in_seconds", int(delay.Seconds()))
			} else {
				logging.Failure("public_ip."+network, "cause", logging.Cause(err), "endpoints_tried", len(endpoints), "retry_in_seconds", int(delay.Seconds()), "cached_address_retained", cached)
			}
		} else {
			consecutiveFailures = 0
			logging.Recovered("public_ip." + network)
			r.update(network, address)
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func publicIPRetryDelay(failures int) time.Duration {
	delay := PublicIPRetryInterval
	for n := PublicIPMaxRetries; n < failures && delay < time.Hour; n++ {
		delay *= 2
	}
	return min(delay, time.Hour)
}

func (r *PublicIPResolver) update(network, address string) {
	r.mu.Lock()
	previous := r.ipv4
	if network == "tcp6" {
		previous = r.ipv6
		r.ipv6 = address
	} else {
		r.ipv4 = address
	}
	r.mu.Unlock()
	if previous == address {
		return
	}
	slog.Info("Public IP cache updated", "event", "public_ip.changed", "network", network, "first_address", previous == "")
	select {
	case r.changes <- struct{}{}:
	default:
	}
}

func detectPublicIP(ctx context.Context, client *http.Client, network string, endpoints []string) (string, error) {
	var lastErr error
	for i, endpoint := range endpoints {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			lastErr = err
			slog.Debug("Public IP endpoint failed", "event", "public_ip.endpoint", "network", network, "endpoint_index", i+1, "cause", logging.Cause(err))
			continue
		}
		request.Header.Set("User-Agent", version.UserAgent)
		request.Header.Set("Accept", "text/plain")
		response, err := client.Do(request)
		if err != nil {
			lastErr = err
			slog.Debug("Public IP endpoint failed", "event", "public_ip.endpoint", "network", network, "endpoint_index", i+1, "cause", logging.Cause(err))
			continue
		}
		if response.StatusCode != http.StatusOK {
			lastErr = logging.HTTPStatusError(response.StatusCode)
			slog.Debug("Public IP endpoint rejected request", "event", "public_ip.endpoint", "network", network, "endpoint_index", i+1, "cause", logging.Cause(lastErr))
			_ = response.Body.Close()
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, PublicIPResponseLimit+1))
		_ = response.Body.Close()
		if readErr != nil || len(body) > PublicIPResponseLimit {
			lastErr = readErr
			if lastErr == nil {
				lastErr = fmt.Errorf("public IP response too large")
			}
			slog.Debug("Public IP response read failed", "event", "public_ip.endpoint", "network", network, "endpoint_index", i+1, "cause", logging.Cause(lastErr))
			continue
		}
		address, err := netip.ParseAddr(strings.TrimSpace(string(body)))
		if err != nil || !IsPublicIP(address) || (network == "tcp4") != address.Is4() {
			lastErr = fmt.Errorf("invalid public IP response")
			slog.Debug("Public IP endpoint returned an invalid address", "event", "public_ip.endpoint", "network", network, "endpoint_index", i+1)
			continue
		}
		return address.String(), nil
	}
	return "", lastErr
}

var nonPublicPrefixes = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("3fff::/20"),
}

func IsPublicIP(address netip.Addr) bool {
	if !address.IsValid() || address.Zone() != "" || address.Is4In6() || !address.IsGlobalUnicast() || address.IsPrivate() {
		return false
	}
	for _, prefix := range nonPublicPrefixes {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}
