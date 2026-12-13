package probe

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/sokach7c/shion-agent/internal/systeminfo"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

func sortedKeys[T any](values map[string]T) []string {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
func tcpFailure(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "round_timeout"
	case errors.Is(err, syscall.EPERM), errors.Is(err, syscall.EACCES):
		return "permission_denied"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, syscall.ETIMEDOUT), errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return ""
	default:
		return "socket_failed"
	}
}

func probeTargets(parent context.Context, targets []Target) Snapshot {
	ctx, cancel := context.WithTimeout(parent, 25*time.Second)
	defer cancel()
	out := Snapshot{At: time.Now().UTC(), Values: map[string][]Point{}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, 10)
	for _, target := range targets {
		wg.Add(1)
		go func(t Target) {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-ctx.Done():
				return
			}
			values := probeTarget(ctx, t)
			mu.Lock()
			defer mu.Unlock()
			for k, v := range values {
				out.Values[k] = append(out.Values[k], v...)
			}
		}(target)
	}
	wg.Wait()
	return out
}
func probeTarget(ctx context.Context, target Target) map[string][]Point {
	failure := func(status, code string) map[string][]Point {
		out := map[string][]Point{}
		for _, name := range []string{"probe.sent", "probe.received", "probe.rtt"} {
			point := bad(status, code, target.Tags)
			point.At = time.Now().UTC().Format(time.RFC3339Nano)
			out[name] = []Point{point}
		}
		return out
	}
	resolveCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	addresses, err := net.DefaultResolver.LookupIP(resolveCtx, "ip4", target.Host)
	cancel()
	if err != nil || len(addresses) == 0 {
		return failure("error", "dns_failed")
	}
	ip := addresses[0]
	addr, valid := netip.AddrFromSlice(ip)
	if !valid || !systeminfo.IsPublicIP(addr.Unmap()) {
		return failure("error", "invalid_target_address")
	}
	var sent, received uint64
	var samples []Point
	for i := 0; i < 5; i++ {
		if ctx.Err() != nil {
			return failure("error", "round_timeout")
		}
		started := time.Now()
		attemptCtx, done := context.WithTimeout(ctx, 3*time.Second)
		var rtt time.Duration
		var success bool
		code := ""
		if target.Tags["engine"] == "icmp_echo" {
			rtt, success, code = icmpEcho(attemptCtx, ip, i)
		} else {
			conn, e := (&net.Dialer{}).DialContext(attemptCtx, "tcp4", net.JoinHostPort(ip.String(), "80"))
			rtt = time.Since(started)
			if e == nil {
				success = true
				_ = conn.Close()
			} else if ctx.Err() != nil {
				code = "round_timeout"
			} else {
				code = tcpFailure(e)
			}
		}
		done()
		if code != "" {
			status := "error"
			if code == "permission_denied" {
				status = "unsupported"
			}
			return failure(status, code)
		}
		sent++
		if success {
			point := good(fmt.Sprintf("%.2f", float64(rtt.Round(10*time.Microsecond).Nanoseconds())/1e6), target.Tags)
			point.At = time.Now().UTC().Format(time.RFC3339Nano)
			samples = append(samples, point)
			received++
		}
		if i < 4 {
			delay := time.Until(started.Add(time.Second))
			if delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-ctx.Done():
					timer.Stop()
					return failure("error", "round_timeout")
				case <-timer.C:
				}
			}
		}
	}
	at := time.Now().UTC().Format(time.RFC3339Nano)
	sentPoint, receivedPoint := good(integer(sent), target.Tags), good(integer(received), target.Tags)
	sentPoint.At, receivedPoint.At = at, at
	if len(samples) == 0 {
		point := bad("unavailable", "no_response", target.Tags)
		point.At = at
		samples = []Point{point}
	}
	out := map[string][]Point{"probe.sent": {sentPoint}, "probe.received": {receivedPoint}, "probe.rtt": samples}
	return out
}
func icmpEcho(ctx context.Context, ip net.IP, sequence int) (time.Duration, bool, string) {
	conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	raw := true
	if err != nil {
		raw = false
		conn, err = icmp.ListenPacket("udp4", "0.0.0.0")
	}
	if err != nil {
		return 0, false, "permission_denied"
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	payload := make([]byte, 56)
	if _, err = rand.Read(payload); err != nil {
		return 0, false, "random_failed"
	}
	echoID := int(binary.BigEndian.Uint16(payload[:2]))
	msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Code: 0, Body: &icmp.Echo{ID: echoID, Seq: sequence + 1, Data: payload}}
	data, err := msg.Marshal(nil)
	if err != nil {
		return 0, false, "encode_failed"
	}
	var address net.Addr = &net.IPAddr{IP: ip}
	if !raw {
		address = &net.UDPAddr{IP: ip}
	}
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	started := time.Now()
	if _, err = conn.WriteTo(data, address); err != nil {
		return 0, false, "send_failed"
	}
	buffer := make([]byte, 1500)
	for ctx.Err() == nil {
		n, peer, err := conn.ReadFrom(buffer)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return 0, false, ""
			}
			if ctx.Err() != nil {
				return 0, false, ""
			}
			return 0, false, "receive_failed"
		}
		addr := peer.String()
		if udp, ok := peer.(*net.UDPAddr); ok {
			addr = udp.IP.String()
		}
		if addr != ip.String() {
			continue
		}
		response, e := icmp.ParseMessage(1, buffer[:n])
		if e != nil || response.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		echo, ok := response.Body.(*icmp.Echo)
		if ok && echo.Seq == sequence+1 && bytes.Equal(echo.Data, payload) {
			return time.Since(started), true, ""
		}
	}
	return 0, false, ""
}
