// WARP registration state, its persistence and the Xray outbound JSON built from it.
//
// Each Agent keeps one state file (warp.json) in the directory given to NewService.
// Installing registers with Cloudflare, persists the state and builds the
// warp-v4/warp-v6 outbounds.

package warp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/sokach7c/shion-agent/internal/fsutil"
	"github.com/sokach7c/shion-agent/internal/logging"
)

// State is the credential and configuration persisted in warp.json. The private
// key and access token are secrets; the file is mode 0600.
type State struct {
	PrivateKey    string    `json:"private_key"`  // base64
	PublicKey     string    `json:"public_key"`   // base64
	DeviceID      string    `json:"device_id"`    // assigned by Cloudflare
	AccessToken   string    `json:"access_token"` // assigned by Cloudflare; Bearer credential
	LicenseActive bool      `json:"license_active"`
	LicenseKey    string    `json:"license_key,omitempty"` // WARP+ license; empty for the free tier
	ClientID      string    `json:"client_id"`             // base64; the first 3 bytes form `reserved`
	AddrV4        string    `json:"addr_v4,omitempty"`     // e.g. 172.16.0.2, without prefix
	AddrV6        string    `json:"addr_v6,omitempty"`     // e.g. 2606:4700:110:xxxx::xxxx
	PeerPubKey    string    `json:"peer_public_key"`       // Cloudflare WireGuard server public key
	PeerEndpoint  string    `json:"peer_endpoint"`         // e.g. 162.159.193.10:2408
	RegisteredAt  time.Time `json:"registered_at"`
}

// Service caches the state and its persistence path; it is safe for concurrent use.
type Service struct {
	client    *http.Client
	mu        sync.RWMutex
	path      string // warp.json path
	loadError error
	state     *State // nil while unregistered
}

// NewService loads any persisted state from dir.
// Missing files represent unregistered accounts; unreadable state blocks registration.
func NewService(workDir string, clients ...*http.Client) *Service {
	client := defaultHTTPClient
	if len(clients) > 0 && clients[0] != nil {
		client = clients[0]
	}
	s := &Service{client: client, path: filepath.Join(workDir, "warp.json")}
	if err := s.load(); err != nil && !os.IsNotExist(err) {
		s.loadError = fmt.Errorf("warp state is unreadable")
	}
	return s
}

// State returns a deep copy of the state, or nil while unregistered.
func (s *Service) State() *State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.loadError != nil {
		return nil
	}
	if s.state == nil {
		return nil
	}
	cp := *s.state
	return &cp
}

// EnsureRegistered is idempotent: it returns the cached state, or generates a key
// pair, registers with Cloudflare and persists the result.
func (s *Service) EnsureRegistered(ctx context.Context) (*State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.loadError != nil {
		return nil, s.loadError
	}
	if s.state != nil && s.state.DeviceID != "" {
		cp := *s.state
		return &cp, nil
	}

	privB64, pubB64, err := GenerateKeypair()
	if err != nil {
		return nil, fmt.Errorf("warp: generate keypair: %w", err)
	}
	resp, err := s.Register(ctx, pubB64)
	if err != nil {
		return nil, fmt.Errorf("warp: register: %w", err)
	}

	st := &State{
		PrivateKey:    privB64,
		PublicKey:     pubB64,
		DeviceID:      resp.ID,
		AccessToken:   resp.Token,
		LicenseKey:    resp.Account.License,
		LicenseActive: resp.Account.AccountType == "unlimited",
		ClientID:      resp.Config.ClientID,
		AddrV4:        resp.Config.Interface.Addresses.V4,
		AddrV6:        resp.Config.Interface.Addresses.V6,
		PeerPubKey:    firstPeerPubKey(resp),
		PeerEndpoint:  firstPeerEndpoint(resp),
		RegisteredAt:  time.Now(),
	}
	if err := s.saveLocked(st); err != nil {
		return nil, err
	}
	s.state = st
	cp := *st
	return &cp, nil
}

// RefreshConfig fetches the current configuration, e.g. after a WARP+ upgrade.
// It keeps the key pair and only updates addresses and peer data.
func (s *Service) RefreshConfig(ctx context.Context) (*State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refreshLocked(ctx)
}
func (s *Service) refreshLocked(ctx context.Context) (*State, error) {
	if s.loadError != nil {
		return nil, s.loadError
	}
	if s.state == nil || s.state.DeviceID == "" {
		return nil, errors.New("warp: not registered")
	}
	resp, err := s.GetConfig(ctx, s.state.DeviceID, s.state.AccessToken)
	if err != nil {
		return nil, fmt.Errorf("warp: get config: %w", err)
	}
	st := *s.state
	st.LicenseKey = resp.Account.License
	st.LicenseActive = resp.Account.AccountType == "unlimited"
	st.ClientID = resp.Config.ClientID
	st.AddrV4 = resp.Config.Interface.Addresses.V4
	st.AddrV6 = resp.Config.Interface.Addresses.V6
	st.PeerPubKey = firstPeerPubKey(resp)
	st.PeerEndpoint = firstPeerEndpoint(resp)
	if err := s.saveLocked(&st); err != nil {
		return nil, err
	}
	logging.RegisterSecrets(st.PrivateKey, st.AccessToken, st.LicenseKey)
	s.state = &st
	cp := st
	return &cp, nil
}

// SetLicense applies a WARP+ license and refreshes the configuration, since
// Cloudflare may change the peer.
func (s *Service) SetLicense(ctx context.Context, license string) (*State, error) {
	logging.RegisterSecrets(license)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadError != nil {
		return nil, s.loadError
	}
	if s.state == nil {
		return nil, errors.New("warp: not registered")
	}
	if err := s.UpdateLicense(ctx, s.state.DeviceID, s.state.AccessToken, license); err != nil {
		return nil, fmt.Errorf("warp license update failed")
	}
	return s.refreshLocked(ctx)
}

// Uninstall unregisters the device and removes the local state file.
// Remote deletion must be confirmed before local credentials are removed.
func (s *Service) Uninstall(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadError != nil {
		return s.loadError
	}
	if s.state == nil {
		return nil
	}
	if err := s.Delete(ctx, s.state.DeviceID, s.state.AccessToken); err != nil {
		return fmt.Errorf("warp deregistration not confirmed")
	}
	if err := os.Remove(s.path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("warp: remove state file: %w", err)
	}
	s.state = nil
	return nil
}

// BuildOutbounds returns the warp-v4 and warp-v6 outbounds; they differ only in
// tag and domainStrategy.
func (s *Service) BuildOutbounds() ([]map[string]any, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.state == nil {
		return nil, errors.New("warp: not registered")
	}
	reserved, err := reservedFromClientID(s.state.ClientID)
	if err != nil {
		return nil, fmt.Errorf("warp: reserved: %w", err)
	}
	// [3]byte becomes a JSON number array, the form xray-core accepts.
	reservedInts := []int{int(reserved[0]), int(reserved[1]), int(reserved[2])}

	address := []string{}
	if s.state.AddrV4 != "" {
		address = append(address, s.state.AddrV4+"/32")
	}
	if s.state.AddrV6 != "" {
		address = append(address, s.state.AddrV6+"/128")
	}

	// Each call builds fresh maps: a shallow copy would share settings, and setting
	// the v4 domainStrategy would leak into v6.
	//
	// domainStrategy belongs in settings, the wireguard outbound field; at the
	// outbound root Xray ignores it and traffic would mix IPv4 and IPv6.
	build := func(tag, domainStrategy string) map[string]any {
		return map[string]any{
			"tag":      tag,
			"protocol": "wireguard",
			"settings": map[string]any{
				"secretKey": s.state.PrivateKey,
				"address":   address,
				"peers": []map[string]any{
					{
						"publicKey": s.state.PeerPubKey,
						"endpoint":  s.state.PeerEndpoint,
					},
				},
				"reserved": reservedInts,
				// 1420 is the WireGuard default and the value WARP recommends.
				"mtu":            1420,
				"noKernelTun":    true,
				"domainStrategy": domainStrategy,
			},
		}
	}

	return []map[string]any{
		build("warp-v4", "ForceIPv4v6"),
		build("warp-v6", "ForceIPv6v4"),
	}, nil
}

// Persistence.

func (s *Service) load() error {
	info, err := os.Lstat(s.path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > 1024*1024 {
		return fmt.Errorf("invalid warp state file")
	}
	if err = os.Chmod(s.path, 0600); err != nil {
		return err
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return err
	}
	if err := validateState(&st); err != nil {
		return err
	}
	s.mu.Lock()
	logging.RegisterSecrets(st.PrivateKey, st.AccessToken, st.LicenseKey)
	s.state = &st
	s.mu.Unlock()
	return nil
}

func (s *Service) saveLocked(st *State) error {
	logging.RegisterSecrets(st.PrivateKey, st.AccessToken, st.LicenseKey)
	if err := validateState(st); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("warp: mkdir state dir: %w", err)
	}
	return fsutil.WriteAtomic(s.path, ".warp-*", data, 0600)
}

// ---------- helpers ----------

func firstPeerPubKey(r *RegisterResp) string {
	if len(r.Config.Peers) > 0 {
		return r.Config.Peers[0].PublicKey
	}
	return ""
}

func firstPeerEndpoint(r *RegisterResp) string {
	if len(r.Config.Peers) > 0 {
		return r.Config.Peers[0].Endpoint.Host
	}
	return ""
}

func validateState(st *State) error {
	key, err := base64.StdEncoding.DecodeString(st.PrivateKey)
	if err != nil || len(key) != 32 || st.DeviceID == "" || st.AccessToken == "" {
		return fmt.Errorf("invalid warp credentials")
	}
	peer, err := base64.StdEncoding.DecodeString(st.PeerPubKey)
	if err != nil || len(peer) != 32 {
		return fmt.Errorf("invalid warp peer")
	}
	if _, err := reservedFromClientID(st.ClientID); err != nil {
		return err
	}
	if st.AddrV4 == "" && st.AddrV6 == "" {
		return fmt.Errorf("missing warp address")
	}
	if st.AddrV4 != "" && net.ParseIP(st.AddrV4) == nil || st.AddrV6 != "" && net.ParseIP(st.AddrV6) == nil {
		return fmt.Errorf("invalid warp address")
	}
	if _, _, err := net.SplitHostPort(st.PeerEndpoint); err != nil {
		return fmt.Errorf("invalid warp endpoint")
	}
	return nil
}

func (s *Service) LoadError() error { s.mu.RLock(); defer s.mu.RUnlock(); return s.loadError }
