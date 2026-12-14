package xray

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/xray/policy"
	"golang.org/x/crypto/curve25519"
)

func TestFailedOverlayCannotRenewAndCurrentStartRecovers(t *testing.T) {
	manager := New(filepath.Join(t.TempDir(), "state.json"))
	defer manager.Close()
	publication := publicationFor("42", `{"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}]}`)
	manager.state.Publication, manager.state.Desired = &publication, "42"
	grant := Authorization{Revision: "43", OfflineTolerance: 60, LedgerGeneration: manager.policies.Report()["generation"].(string), Configurations: map[string][]AuthorizedInbound{"42": {{Tag: "in", Protocol: "socks", Clients: []json.RawMessage{json.RawMessage(`{"email":"no-policy"}`)}}}}}
	if manager.AcceptAuthorization(t.Context(), grant) == nil {
		t.Fatal("invalid overlay accepted")
	}
	raw, _ := json.Marshal(grant)
	if manager.ConfirmManagedLease(raw) == nil || manager.Status().ErrorStage != "authorization" {
		t.Fatal(manager.Status())
	}
	publication = publicationFor("42", `{}`)
	manager.state.ErrorStage, manager.state.Error = "start", "startup_failed"
	grant.Revision, grant.Configurations = "44", map[string][]AuthorizedInbound{"42": {}}
	if err := manager.AcceptAuthorization(t.Context(), grant); err != nil {
		t.Fatal(err)
	}
	if state := manager.Status(); state.Error != "" || !state.Running || state.State != "applied" {
		t.Fatal(state)
	}
	data, err := os.ReadFile(manager.path)
	var stored snapshot
	if err != nil || json.Unmarshal(data, &stored) != nil || stored.ErrorStage != "" {
		t.Fatal(stored, err)
	}
	raw, _ = json.Marshal(grant)
	if err := manager.ConfirmManagedLease(raw); err != nil {
		t.Fatal(err)
	}
}

func TestAuthorizationSaveFailurePreservesMemoryAndGate(t *testing.T) {
	root := t.TempDir()
	m := New(filepath.Join(root, "state.json"))
	defer m.Close()
	now := time.Now().UTC()
	p := policy.Policy{UserID: "1", UserUUID: "test-user", InboundID: "2", Tag: "managed", Email: "shion:test-user", CredentialVersion: 1, StartsAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Multiplier: 10000, BillingFactor: 1, Direction: "total", ResetDay: 1, ResetSequence: "0"}
	m.state.Publication = &Publication{Revision: "1"}
	original := Authorization{Revision: "1", OfflineTolerance: 60, OfflineAction: "keep_running", LedgerGeneration: m.policies.Report()["generation"].(string), Configurations: map[string][]AuthorizedInbound{"1": {{Tag: p.Tag, Protocol: "vless", Policies: []policy.Policy{p}}}}}
	if err := m.stageAuthorization(original); err != nil {
		t.Fatal(err)
	}
	lease := m.leaseUntil
	blocker := filepath.Join(root, "file")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	m.path = filepath.Join(blocker, "state.json")
	rejected := original
	rejected.Revision = "2"
	rejected.OfflineAction = "stop"
	rejected.Configurations = map[string][]AuthorizedInbound{"1": {}}
	rejected.ClientTraffic = &policy.ClientTrafficPolicy{Limit: 1, Percent: 100, ResetDay: 1}
	if err := m.stageAuthorization(rejected); err == nil {
		t.Fatal("save unexpectedly succeeded")
	}
	if m.state.Authorization.Revision != "1" || m.leaseUntil != lease || m.offline || !m.policies.KeepOffline() {
		t.Fatal("failed authorization changed memory")
	}
	session, err := m.policies.Open(context.Background(), p.Tag, p.Email, "192.0.2.1", func() {})
	if err != nil {
		t.Fatal("failed authorization revoked existing policy", err)
	}
	session.Close()
}

func TestSocksAnonymousBaseIsDenied(t *testing.T) {
	canonical, _, err := parseConfigCanonical([]byte(`{"inbounds":[{"tag":"socks","protocol":"socks","port":1080,"settings":{"auth":"noauth"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	_, denied, _, guards, err := overlayAuthorization(canonical, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(denied)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Inbounds []struct {
			Settings struct {
				Auth     string              `json:"auth"`
				Accounts []map[string]string `json:"accounts"`
			} `json:"settings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(guards) != 1 || doc.Inbounds[0].Settings.Auth != "password" || len(doc.Inbounds[0].Settings.Accounts) != 1 {
		t.Fatal("anonymous SOCKS survived overlay")
	}
}

func TestInboundFilterAuthorizationValidation(t *testing.T) {
	m, _ := geoXray(t)
	pub := publicationFor("1", `{"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}]}`)
	m.state.Publication = &pub
	canonical, _, err := parseConfigCanonical([]byte(pub.Config))
	if err != nil {
		t.Fatal(err)
	}
	invalid := AuthorizedInbound{Tag: "in", Protocol: "socks", IPFilter: policy.SourceFilter{Mode: "allow"}}
	grant := Authorization{Revision: "3", OfflineTolerance: 60, LedgerGeneration: m.policies.Report()["generation"].(string),
		Configurations: map[string][]AuthorizedInbound{"1": {}, "2": {invalid}}}
	if err := m.stageAuthorization(grant); err == nil || m.state.Authorization != nil {
		t.Fatal("accepted invalid filter for pending revision")
	}
	grant.Configurations = map[string][]AuthorizedInbound{"1": {invalid}}
	if err := m.stageAuthorization(grant); err == nil || m.state.Authorization != nil {
		t.Fatal("accepted invalid filter for active revision")
	}
	if _, _, _, _, err := overlayAuthorization(canonical, "1", &grant); err == nil {
		t.Fatal("overlay accepted invalid filter")
	}
	grant.Configurations["1"][0].IPFilter.Entries = []string{"geoip:missing"}
	if err := m.stageAuthorization(grant); err != nil {
		t.Fatal(err)
	}
	if !m.desiredGeodataKinds()["geoip"] || m.AuthorizationReport()["source_geoip_pending"] != true {
		t.Fatal("missing inbound GeoIP demand or pending status")
	}
	_, _, _, guards, err := overlayAuthorization(canonical, "1", &grant)
	if err != nil || len(guards) != 1 || guards[0].IPFilter.Mode != "allow" {
		t.Fatal(guards, err)
	}
}

func testRealityKeyPair(t *testing.T) (string, string) {
	t.Helper()
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		t.Fatal(err)
	}
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(priv[:]), base64.RawURLEncoding.EncodeToString(pub)
}

func freeLocalPort(t *testing.T, network string) int {
	t.Helper()
	if network == "udp" {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := pc.LocalAddr().(*net.UDPAddr).Port
		pc.Close()
		return port
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func startLocalTLS13Target(t *testing.T, serverName string) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: serverName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{serverName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func TestOverlayPreservesRealityOutboundAndTransports(t *testing.T) {
	priv, pub := testRealityKeyPair(t)
	raw := fmt.Sprintf(`{
		"inbounds": [
			{
				"tag": "in-reality",
				"listen": "127.0.0.1",
				"port": 14431,
				"protocol": "vless",
				"settings": {"clients": [], "decryption": "none"},
				"streamSettings": {
					"network": "tcp",
					"security": "reality",
					"realitySettings": {
						"show": false,
						"xver": 0,
						"target": "example.org:443",
						"serverNames": ["example.org"],
						"privateKey": %q,
						"shortIds": ["0123456789abcdef"]
					}
				}
			},
			{
				"tag": "in-xhttp",
				"listen": "127.0.0.1",
				"port": 14432,
				"protocol": "vless",
				"settings": {"clients": [], "decryption": "none"},
				"streamSettings": {
					"network": "xhttp",
					"xhttpSettings": {"path": "/xh", "mode": "auto"},
					"security": "reality",
					"realitySettings": {
						"show": false,
						"xver": 0,
						"target": "example.org:443",
						"serverNames": ["example.org"],
						"privateKey": %q,
						"shortIds": ["0123456789abcdef"]
					}
				}
			},
			{
				"tag": "in-kcp",
				"listen": "127.0.0.1",
				"port": 14433,
				"protocol": "vmess",
				"settings": {"clients": []},
				"streamSettings": {"network": "kcp", "kcpSettings": {}, "security": "none"}
			}
		],
		"outbounds": [
			{"tag": "direct", "protocol": "freedom", "settings": {}},
			{
				"tag": "out-reality",
				"protocol": "vless",
				"settings": {"address": "127.0.0.1", "port": 14431, "id": "550e8400-e29b-41d4-a716-446655440000", "encryption": "none", "flow": "xtls-rprx-vision"},
				"streamSettings": {
					"network": "tcp",
					"security": "reality",
					"realitySettings": {"serverName": "example.org", "publicKey": %q, "shortId": "0123456789abcdef", "fingerprint": "chrome", "spiderX": "/"}
				}
			},
			{
				"tag": "out-xhttp",
				"protocol": "vless",
				"settings": {"address": "127.0.0.1", "port": 14432, "id": "550e8400-e29b-41d4-a716-446655440000", "encryption": "none"},
				"streamSettings": {
					"network": "xhttp",
					"xhttpSettings": {"path": "/xh", "mode": "auto"},
					"security": "reality",
					"realitySettings": {"serverName": "example.org", "publicKey": %q, "shortId": "0123456789abcdef", "fingerprint": "chrome", "spiderX": "/"}
				}
			},
			{
				"tag": "out-kcp",
				"protocol": "vmess",
				"settings": {"address": "127.0.0.1", "port": 14433, "id": "550e8400-e29b-41d4-a716-446655440000", "security": "auto"},
				"streamSettings": {"network": "kcp", "kcpSettings": {}, "security": "none"}
			}
		]
	}`, priv, priv, pub, pub)

	if _, _, err := build([]byte(raw)); err != nil {
		t.Fatalf("build failed on REALITY/XHTTP/KCP config: %v", err)
	}
	canonical, _, err := prepareCanonical([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	grant := Authorization{
		Revision:         "10",
		OfflineTolerance: 60,
		Configurations: map[string][]AuthorizedInbound{
			"1": {
				{Key: "1:r", Tag: "in-reality", Protocol: "vless", RouteClient: json.RawMessage(`{"id":"550e8400-e29b-41d4-a716-446655440000","email":"shion-route","flow":"xtls-rprx-vision"}`)},
				{Key: "1:x", Tag: "in-xhttp", Protocol: "vless", RouteClient: json.RawMessage(`{"id":"550e8400-e29b-41d4-a716-446655440000","email":"shion-route"}`)},
				{Key: "1:k", Tag: "in-kcp", Protocol: "vmess", RouteClient: json.RawMessage(`{"id":"550e8400-e29b-41d4-a716-446655440000","email":"shion-route"}`)},
			},
		},
	}
	_, candidate, _, guards, err := overlayAuthorization(canonical, "1", &grant)
	if err != nil {
		t.Fatal(err)
	}
	if len(guards) != 3 {
		t.Fatalf("unexpected guards: %+v", guards)
	}
	if _, err := candidate.Build(); err != nil {
		t.Fatalf("candidate.Build failed after overlayAuthorization: %v", err)
	}
}

func TestCrossNodeRouteOnlyInboundForwarding(t *testing.T) {
	t.Cleanup(func() {
		logging.ConfigSecrets([]byte(`{}`))
		logging.CommitConfigSecrets()
		logging.ConfigSecrets([]byte(`{}`))
		logging.CommitConfigSecrets()
	})
	dir := t.TempDir()
	priv, pub := testRealityKeyPair(t)
	realityTarget := startLocalTLS13Target(t, "reality.local")

	const (
		routeUUID     = "550e8400-e29b-41d4-a716-446655440000"
		ssServerKey   = "AAAAAAAAAAAAAAAAAAAAAA=="
		ssRouteKey    = "BBBBBBBBBBBBBBBBBBBBBB=="
		entryUser     = "shion-alice"
		entryPass     = "entry-secret-password"
		shortID       = "0123456789abcdef"
		realityServer = "reality.local"
	)

	type hopSpec struct {
		name      string
		protocol  string
		inPort    int
		echoPort  int
		routeAuth string
	}
	hops := []hopSpec{
		{name: "reality", protocol: "vless", inPort: freeLocalPort(t, "tcp"), routeAuth: fmt.Sprintf(`{"id":%q,"email":"shion-route","flow":"xtls-rprx-vision"}`, routeUUID)},
		{name: "reality-mlkem", protocol: "vless", inPort: freeLocalPort(t, "tcp"), routeAuth: fmt.Sprintf(`{"id":%q,"email":"shion-route","flow":"xtls-rprx-vision"}`, routeUUID)},
		{name: "xhttp", protocol: "vless", inPort: freeLocalPort(t, "tcp"), routeAuth: fmt.Sprintf(`{"id":%q,"email":"shion-route"}`, routeUUID)},
		{name: "ss2022", protocol: "shadowsocks", inPort: freeLocalPort(t, "tcp"), routeAuth: fmt.Sprintf(`{"password":%q,"email":"shion-route"}`, ssRouteKey)},
		{name: "ws", protocol: "vmess", inPort: freeLocalPort(t, "tcp"), routeAuth: fmt.Sprintf(`{"id":%q,"email":"shion-route"}`, routeUUID)},
	}

	for i := range hops {
		name := hops[i].name
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		hops[i].echoPort = ln.Addr().(*net.TCPAddr).Port
		mux := http.NewServeMux()
		mux.HandleFunc("/ping", func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, "pong:%s", name)
		})
		srv := &http.Server{Handler: mux}
		go srv.Serve(ln)
		t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })
	}

	portA := freeLocalPort(t, "tcp")
	cfgB := fmt.Sprintf(`{
		"inbounds": [
			{"tag":"in-reality","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[],"decryption":"none"},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"show":false,"xver":0,"requireMlkem":false,"target":%q,"serverNames":[%q],"privateKey":%q,"shortIds":[%q]}}},
			{"tag":"in-reality-mlkem","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[],"decryption":"none"},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"show":false,"xver":0,"requireMlkem":true,"target":%q,"serverNames":[%q],"privateKey":%q,"shortIds":[%q]}}},
			{"tag":"in-xhttp","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[],"decryption":"none"},"streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/xh","mode":"auto"},"security":"reality","realitySettings":{"show":false,"xver":0,"requireMlkem":false,"target":%q,"serverNames":[%q],"privateKey":%q,"shortIds":[%q]}}},
			{"tag":"in-ss2022","listen":"127.0.0.1","port":%d,"protocol":"shadowsocks","settings":{"method":"2022-blake3-aes-128-gcm","password":%q,"network":"tcp","clients":[]}},
			{"tag":"in-ws","listen":"127.0.0.1","port":%d,"protocol":"vmess","settings":{"clients":[]},"streamSettings":{"network":"ws","wsSettings":{"path":"/ws","host":"relay.local"},"security":"none"}}
		],
		"outbounds": [{"tag":"direct","protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"]}]}}]
	}`,
		hops[0].inPort, realityTarget, realityServer, priv, shortID,
		hops[1].inPort, realityTarget, realityServer, priv, shortID,
		hops[2].inPort, realityTarget, realityServer, priv, shortID,
		hops[3].inPort, ssServerKey,
		hops[4].inPort,
	)

	cfgA := fmt.Sprintf(`{
		"inbounds": [{"tag":"in-a","listen":"127.0.0.1","port":%d,"protocol":"mixed","settings":{"auth":"password","accounts":[],"udp":false}}],
		"outbounds": [
			{"tag":"direct","protocol":"freedom","settings":{}},
			{"tag":"out-reality","protocol":"vless","settings":{"address":"127.0.0.1","port":%d,"id":%q,"encryption":"none","flow":"xtls-rprx-vision"},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":%q,"publicKey":%q,"shortId":%q,"fingerprint":"chrome","spiderX":"/"}}},
			{"tag":"out-reality-mlkem","protocol":"vless","settings":{"address":"127.0.0.1","port":%d,"id":%q,"encryption":"none","flow":"xtls-rprx-vision"},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":%q,"publicKey":%q,"shortId":%q,"fingerprint":"chrome","spiderX":"/"}}},
			{"tag":"out-xhttp","protocol":"vless","settings":{"address":"127.0.0.1","port":%d,"id":%q,"encryption":"none"},"streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/xh","mode":"auto"},"security":"reality","realitySettings":{"serverName":%q,"publicKey":%q,"shortId":%q,"fingerprint":"chrome","spiderX":"/"}}},
			{"tag":"out-ss2022","protocol":"shadowsocks","settings":{"address":"127.0.0.1","port":%d,"method":"2022-blake3-aes-128-gcm","password":%q}},
			{"tag":"out-ws","protocol":"vmess","settings":{"address":"127.0.0.1","port":%d,"id":%q,"security":"auto"},"streamSettings":{"network":"ws","wsSettings":{"path":"/ws","host":"relay.local"},"security":"none"}}
		],
		"routing": {
			"domainStrategy": "AsIs",
			"rules": [
				{"inboundTag":["in-a"],"port":"%d","outboundTag":"out-reality"},
				{"inboundTag":["in-a"],"port":"%d","outboundTag":"out-reality-mlkem"},
				{"inboundTag":["in-a"],"port":"%d","outboundTag":"out-xhttp"},
				{"inboundTag":["in-a"],"port":"%d","outboundTag":"out-ss2022"},
				{"inboundTag":["in-a"],"port":"%d","outboundTag":"out-ws"}
			]
		}
	}`,
		portA,
		hops[0].inPort, routeUUID, realityServer, pub, shortID,
		hops[1].inPort, routeUUID, realityServer, pub, shortID,
		hops[2].inPort, routeUUID, realityServer, pub, shortID,
		hops[3].inPort, ssServerKey+":"+ssRouteKey,
		hops[4].inPort, routeUUID,
		hops[0].echoPort, hops[1].echoPort, hops[2].echoPort, hops[3].echoPort, hops[4].echoPort,
	)

	mA := New(filepath.Join(dir, "node-a", "state.json"))
	defer mA.Close()
	mB := New(filepath.Join(dir, "node-b", "state.json"))
	defer mB.Close()

	genA := mA.policies.Report()["generation"].(string)
	genB := mB.policies.Report()["generation"].(string)
	pubA := publicationFor("100", cfgA)
	pubB := publicationFor("200", cfgB)

	// Start Node B with zero plan users and no route_client yet.
	emptyEntriesB := make([]AuthorizedInbound, 0, len(hops))
	routeEntriesB := make([]AuthorizedInbound, 0, len(hops))
	for _, h := range hops {
		emptyEntriesB = append(emptyEntriesB, AuthorizedInbound{Key: "b:" + h.name, Tag: "in-" + h.name, Protocol: h.protocol})
		routeEntriesB = append(routeEntriesB, AuthorizedInbound{Key: "b:" + h.name, Tag: "in-" + h.name, Protocol: h.protocol, RouteClient: json.RawMessage(h.routeAuth)})
	}
	if err := mB.AcceptAuthorization(t.Context(), Authorization{
		Revision: "201", OfflineTolerance: 300, LedgerGeneration: genB,
		Configurations: map[string][]AuthorizedInbound{"200": emptyEntriesB},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := mB.Apply(t.Context(), pubB); err != nil {
		t.Fatal(err)
	}
	// Hot-update Node B authorization to add route_client (still zero plan users).
	if err := mB.AcceptAuthorization(t.Context(), Authorization{
		Revision: "202", OfflineTolerance: 300, LedgerGeneration: genB,
		Configurations: map[string][]AuthorizedInbound{"200": routeEntriesB},
	}); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	entryPolicy := policy.Policy{
		UserID: "1", UserUUID: "alice", InboundID: "10", Tag: "in-a", Email: entryUser,
		CredentialVersion: 1, StartsAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour),
		Multiplier: 10000, BillingFactor: 1, Direction: "total", ResetDay: 1, ResetSequence: "0",
	}
	if err := mA.AcceptAuthorization(t.Context(), Authorization{
		Revision: "101", OfflineTolerance: 300, LedgerGeneration: genA,
		Configurations: map[string][]AuthorizedInbound{
			"100": {{
				Key: "a:in-a", Tag: "in-a", Protocol: "mixed",
				Clients:  []json.RawMessage{json.RawMessage(fmt.Sprintf(`{"user":%q,"pass":%q,"email":%q}`, entryUser, entryPass, entryUser))},
				Policies: []policy.Policy{entryPolicy},
			}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := mA.Apply(t.Context(), pubA); err != nil {
		t.Fatal(err)
	}

	proxyURL := &url.URL{
		Scheme: "http",
		User:   url.UserPassword(entryUser, entryPass),
		Host:   fmt.Sprintf("127.0.0.1:%d", portA),
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   5 * time.Second,
	}

	for _, h := range hops {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/ping", h.echoPort), nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s: routed request failed: %v", h.name, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "pong:"+h.name {
			t.Fatalf("%s: got status=%d body=%q, want 200 pong:%s", h.name, resp.StatusCode, string(body), h.name)
		}
	}

	// Revoking route_client on Node B must block subsequent routed traffic.
	if err := mB.AcceptAuthorization(t.Context(), Authorization{
		Revision: "203", OfflineTolerance: 300, LedgerGeneration: genB,
		Configurations: map[string][]AuthorizedInbound{"200": emptyEntriesB},
	}); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/ping", hops[3].echoPort), nil)
	if resp, err := client.Do(req); err == nil {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK && string(body) == "pong:ss2022" {
			t.Fatal("revoked route_client still forwarded traffic")
		}
	}
}
