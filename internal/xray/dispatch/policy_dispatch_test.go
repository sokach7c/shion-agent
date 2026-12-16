package dispatcher

import (
	"context"
	stdnet "net"
	"path/filepath"
	"testing"
	"time"

	limiter "github.com/sokach7c/shion-agent/internal/xray/policy"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type peerConn struct {
	stdnet.Conn
	remote stdnet.Addr
}

func (c peerConn) RemoteAddr() stdnet.Addr { return c.remote }

func TestPolicySourceTrustsOnlyTransportPeers(t *testing.T) {
	tcpPeer := peerConn{remote: &stdnet.TCPAddr{IP: stdnet.ParseIP("192.0.2.7"), Port: 4433}}
	spoofed := net.Destination{Address: net.ParseAddress("198.51.100.9"), Port: 1, Network: net.Network_TCP}
	for name, tc := range map[string]struct {
		inbound session.Inbound
		want    string
	}{
		"stream uses connection peer, not mux metadata": {session.Inbound{Conn: tcpPeer, Source: spoofed}, "192.0.2.7"},
		"stream without peer address":                   {session.Inbound{Conn: peerConn{}, Source: spoofed}, ""},
		"udp uses datagram peer": {session.Inbound{
			Gateway: net.Destination{Network: net.Network_UDP},
			Source:  net.Destination{Address: net.ParseAddress("203.0.113.5"), Port: 53, Network: net.Network_UDP},
		}, "203.0.113.5"},
		"udp domain source is unknown": {session.Inbound{
			Gateway: net.Destination{Network: net.Network_UDP},
			Source:  net.Destination{Address: net.ParseAddress("example.com"), Network: net.Network_UDP},
		}, ""},
		"tcp metadata without connection is unknown": {session.Inbound{Source: spoofed}, ""},
	} {
		if got := policySource(&tc.inbound); got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

func TestSnapshotInboundIdentityFreezesUserAndDisablesSplice(t *testing.T) {
	user := &protocol.MemoryUser{Email: "shion:alice"}
	original := &session.Inbound{Tag: "in", User: user}
	ctx := snapshotInboundIdentity(session.ContextWithInbound(context.Background(), original))
	snapshot := session.InboundFromContext(ctx)
	if snapshot == original || snapshot.User == user {
		t.Fatal("inbound or user shared with the handler's mutable metadata")
	}
	user.Email, original.Tag = "shion:mallory", "other"
	if snapshot.User.Email != "shion:alice" || snapshot.Tag != "in" {
		t.Fatal("snapshot changed with reused metadata", snapshot.Tag, snapshot.User.Email)
	}
	if snapshot.CanSpliceCopy != 3 || original.CanSpliceCopy != 3 {
		t.Fatal("splice must stay disabled so policy I/O wraps every byte")
	}
}

type captureHandler struct {
	outbound.Handler
	links chan *transport.Link
}

func (h captureHandler) Tag() string { return "direct" }
func (h captureHandler) Dispatch(_ context.Context, link *transport.Link) {
	h.links <- link
}

type singleOutbound struct {
	outbound.Manager
	handler outbound.Handler
}

func (m singleOutbound) GetDefaultHandler() outbound.Handler { return m.handler }
func (m singleOutbound) GetHandler(string) outbound.Handler  { return nil }

func managedPolicies(t *testing.T) (*limiter.PolicyManager, limiter.Policy) {
	t.Helper()
	pm := limiter.New(filepath.Join(t.TempDir(), "usage.db"))
	t.Cleanup(func() { pm.Stop() })
	now := time.Now().UTC()
	p := limiter.Policy{UserID: "1", UserUUID: "alice", InboundID: "2", Tag: "managed-in", Email: "shion:alice", CredentialVersion: 1, StartsAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Multiplier: 10000, Direction: "total", ResetDay: 1, ResetSequence: "0"}
	if err := pm.ApplyAuthorization([]limiter.Policy{p}, []limiter.InboundGuard{{Tag: p.Tag}}); err != nil {
		t.Fatal(err)
	}
	pm.SetLease(now.Add(time.Hour))
	return pm, p
}

func dispatchContext(tag, email string) context.Context {
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: tag, User: &protocol.MemoryUser{Email: email}})
	return session.ContextWithOutbounds(ctx, []*session.Outbound{{}})
}

type forbiddenRouter struct {
	routing.Router
	t *testing.T
}

func (r forbiddenRouter) PickRoute(routing.Context) (routing.Route, error) {
	r.t.Fatal("filtered transport peer reached routing")
	return nil, nil
}

func TestInboundFilterRejectsTransportPeerBeforeRouting(t *testing.T) {
	pm, p := managedPolicies(t)
	guard := limiter.InboundGuard{Tag: p.Tag, Route: true, IPFilter: limiter.SourceFilter{Mode: "allow", Entries: []string{"192.0.2.0/24"}}}
	if err := pm.ApplyAuthorization([]limiter.Policy{p}, []limiter.InboundGuard{guard}); err != nil {
		t.Fatal(err)
	}
	d := Dispatcher{Policies: pm, router: forbiddenRouter{t: t}}
	for _, email := range []string{p.Email, limiter.RouteIdentity} {
		ctx := dispatchContext(p.Tag, email)
		inbound := session.InboundFromContext(ctx)
		inbound.Conn = peerConn{remote: &stdnet.TCPAddr{IP: stdnet.ParseIP("198.51.100.1"), Port: 4433}}
		inbound.Source = net.TCPDestination(net.ParseAddress("192.0.2.1"), 4433)
		reader, _ := pipe.New()
		downlink, writer := pipe.New()
		d.routedDispatch(ctx, &transport.Link{Reader: reader, Writer: writer}, net.TCPDestination(net.LocalHostIP, 80))
		if _, err := downlink.ReadMultiBufferTimeout(200 * time.Millisecond); err == nil || err == buf.ErrReadTimeout {
			t.Fatalf("filtered session left open for %s: %v", email, err)
		}
	}
}

func TestRoutedDispatchDropsUnauthorizedSessions(t *testing.T) {
	pm, p := managedPolicies(t)
	handler := captureHandler{links: make(chan *transport.Link, 1)}
	d := &Dispatcher{Policies: pm, ohm: singleOutbound{handler: handler}}
	uplinkReader, uplinkWriter := pipe.New()
	downlinkReader, downlinkWriter := pipe.New()
	d.routedDispatch(dispatchContext(p.Tag, "shion:mallory"), &transport.Link{Reader: uplinkReader, Writer: downlinkWriter}, net.TCPDestination(net.LocalHostIP, 80))
	select {
	case <-handler.links:
		t.Fatal("unauthorized session reached an outbound")
	default:
	}
	// The client side observes the closed session instead of waiting for a reply.
	if _, err := downlinkReader.ReadMultiBufferTimeout(200 * time.Millisecond); err == nil || err == buf.ErrReadTimeout {
		t.Fatal("rejected session left open", err)
	}
	_ = uplinkWriter
}

func TestRoutedDispatchAccountsAuthorizedTraffic(t *testing.T) {
	pm, p := managedPolicies(t)
	handler := captureHandler{links: make(chan *transport.Link, 1)}
	d := &Dispatcher{Policies: pm, ohm: singleOutbound{handler: handler}}
	uplinkReader, uplinkWriter := pipe.New()
	_, downlinkWriter := pipe.New()
	d.routedDispatch(dispatchContext(p.Tag, p.Email), &transport.Link{Reader: uplinkReader, Writer: downlinkWriter}, net.TCPDestination(net.LocalHostIP, 80))
	var link *transport.Link
	select {
	case link = <-handler.links:
	case <-time.After(time.Second):
		t.Fatal("authorized session not dispatched")
	}
	if link.Reader == uplinkReader {
		t.Fatal("outbound received the raw link; traffic would bypass accounting")
	}
	payload := buf.New()
	payload.Write(make([]byte, 1000))
	if err := uplinkWriter.WriteMultiBuffer(buf.MultiBuffer{payload}); err != nil {
		t.Fatal(err)
	}
	mb, err := link.Reader.ReadMultiBuffer()
	if err != nil || mb.Len() != 1000 {
		t.Fatal("read through policy link", mb.Len(), err)
	}
	buf.ReleaseMulti(mb)
	var charged uint64
	for _, item := range pm.Observations() {
		if item.UserID == p.UserID {
			charged = item.Uplink + item.Downlink
		}
	}
	if charged == 0 {
		t.Fatal("authorized traffic was not accounted")
	}
}

type captureLogHandler struct {
	messages chan log.Message
}

func (h captureLogHandler) Handle(msg log.Message) {
	select {
	case h.messages <- msg:
	default:
	}
}

type noopLogHandler struct{}

func (noopLogHandler) Handle(log.Message) {}

func TestRoutedDispatchRecordsRejectedAccessLog(t *testing.T) {
	pm, p := managedPolicies(t)
	logs := captureLogHandler{messages: make(chan log.Message, 8)}
	log.RegisterHandler(logs)
	t.Cleanup(func() { log.RegisterHandler(noopLogHandler{}) })

	handler := captureHandler{links: make(chan *transport.Link, 1)}
	d := &Dispatcher{Policies: pm, ohm: singleOutbound{handler: handler}}
	access := &log.AccessMessage{From: "192.0.2.1:4433", To: "tcp:127.0.0.1:80", Status: log.AccessAccepted, Email: limiter.RouteIdentity}
	ctx := log.ContextWithAccessMessage(dispatchContext(p.Tag, limiter.RouteIdentity), access)
	uplinkReader, _ := pipe.New()
	_, downlinkWriter := pipe.New()
	d.routedDispatch(ctx, &transport.Link{Reader: uplinkReader, Writer: downlinkWriter}, net.TCPDestination(net.LocalHostIP, 80))

	if access.Status != log.AccessRejected || access.Reason == nil {
		t.Fatalf("expected rejected access log, got status=%q reason=%v", access.Status, access.Reason)
	}
	foundAccess := false
	for len(logs.messages) > 0 {
		if msg, ok := (<-logs.messages).(*log.AccessMessage); ok && msg == access {
			foundAccess = true
		}
	}
	if !foundAccess {
		t.Fatal("rejected AccessMessage was not recorded")
	}
}

func TestPassthroughPreservesSplice(t *testing.T) {
	for _, email := range []string{limiter.RouteIdentity, "unmanaged"} {
		inbound := &session.Inbound{User: &protocol.MemoryUser{Email: email}, CanSpliceCopy: 2, Conn: peerConn{}}
		ctx := snapshotInboundIdentity(session.ContextWithInbound(t.Context(), inbound))
		inbound.CanSpliceCopy = 1
		if session.InboundFromContext(ctx).CanSpliceCopy != 1 {
			t.Fatal("splice disabled for passthrough")
		}
	}
}
