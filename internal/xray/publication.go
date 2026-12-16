package xray

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/sokach7c/shion-agent/internal/geodata"
)

type PublicationNotice struct {
	Revision string `json:"revision"`
	Hash     string `json:"config_hash"`
}

func decompressConfig(data []byte) (string, error) {
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	defer reader.Close()
	plain, err := io.ReadAll(io.LimitReader(reader, MaxConfigBytes+1))
	if err != nil {
		return "", err
	}
	if len(plain) > MaxConfigBytes {
		return "", fmt.Errorf("invalid configuration size")
	}
	return string(plain), nil
}

// Notify queues an immutable target, never an execution. Repeated notices are safe.
func (m *Manager) Notify(notice PublicationNotice) error {
	target, err := revision(notice.Revision)
	hash, hashErr := hex.DecodeString(notice.Hash)
	if err != nil || hashErr != nil || len(hash) != 32 || hex.EncodeToString(hash) != notice.Hash {
		return fmt.Errorf("invalid publication notification")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	retired, _ := revision(m.state.Retired)
	desired, _ := revision(m.state.Desired)
	if target <= retired || target < desired {
		return nil
	}
	if target == desired {
		var received *Publication
		if m.state.Pending != nil {
			received = m.state.Pending
		} else {
			received = m.state.Publication
		}
		if received != nil && received.Revision == notice.Revision && received.Hash != notice.Hash {
			return fmt.Errorf("publication is immutable")
		}
		// Unknown outcomes can be retried idempotently with the same immutable
		// target. Keep explicit failures until the controller publishes a fix.
		if pending := m.state.Pending; pending != nil && pending.Revision == notice.Revision && pending.Hash == notice.Hash && m.state.PendingStage == "unknown" {
			previous := m.state
			m.state.PendingStage, m.state.Error = "received", ""
			m.state.ErrorStage, m.state.ErrorDetail = "", ""
			if err := m.save(); err != nil {
				m.state = previous
				return err
			}
			m.WakeSync()
		}
		return nil
	}
	if m.notice != nil {
		queued, _ := revision(m.notice.Revision)
		if target < queued {
			return nil
		}
		if target == queued {
			if m.notice.Hash != notice.Hash {
				return fmt.Errorf("publication is immutable")
			}
			return nil
		}
	}
	m.notice = &notice
	m.WakeSync()
	return nil
}

func (m *Manager) nextNotice() *PublicationNotice {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.notice == nil {
		return nil
	}
	copy := *m.notice
	return &copy
}

// requirements inspects routing/DNS tokens only; credentials and other settings
// must not accidentally introduce a GEO dependency. It matches the controller extractor.
func requirements(config string) (geodata.Requirements, error) {
	var document map[string]any
	if json.Unmarshal([]byte(config), &document) != nil || document == nil {
		return nil, fmt.Errorf("invalid configuration")
	}
	found := map[string]map[string]bool{}
	visit := func(value any) {
		values, _ := value.([]any)
		if scalar, ok := value.(string); ok {
			for _, part := range strings.Split(scalar, ",") {
				values = append(values, part)
			}
		}
		for _, item := range values {
			text, _ := item.(string)
			token := strings.TrimLeft(text, "!")
			for _, kind := range []string{"geoip", "geosite"} {
				for _, prefix := range []string{kind + ":", "ext:" + kind + ".dat:", "ext-ip:" + kind + ".dat:", "ext-domain:" + kind + ".dat:", "ext-site:" + kind + ".dat:"} {
					if tail, ok := strings.CutPrefix(token, prefix); ok {
						code, _, _ := strings.Cut(strings.TrimLeft(tail, "!"), "@")
						if code != "" {
							if found[kind] == nil {
								found[kind] = map[string]bool{}
							}
							found[kind][strings.ToUpper(code)] = true
						}
						break
					}
				}
			}
		}
	}
	routing, _ := document["routing"].(map[string]any)
	rules, _ := routing["rules"].([]any)
	for _, raw := range rules {
		rule, _ := raw.(map[string]any)
		for _, key := range []string{"domain", "domains", "ip", "source", "sourceIP", "localIP"} {
			visit(rule[key])
		}
	}
	dns, _ := document["dns"].(map[string]any)
	hosts, _ := dns["hosts"].(map[string]any)
	for host := range hosts {
		visit([]any{host})
	}
	servers, _ := dns["servers"].([]any)
	for _, raw := range servers {
		server, _ := raw.(map[string]any)
		for _, key := range []string{"domains", "expectedIPs", "expectIPs", "unexpectedIPs"} {
			visit(server[key])
		}
	}
	result := geodata.Requirements{}
	for kind, codes := range found {
		for code := range codes {
			result[kind] = append(result[kind], code)
		}
		sort.Strings(result[kind])
	}
	return result, nil
}

func (m *Manager) receivePublication(p Publication) error {
	defer m.syncGeodataDemand()
	if err := validate(p); err != nil {
		return err
	}
	if _, err := p.requirements(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closing || m.fault == "snapshot_invalid" {
		return fmt.Errorf("snapshot unavailable")
	}
	target, _ := revision(p.Revision)
	desired, _ := revision(m.state.Desired)
	retired, _ := revision(m.state.Retired)
	if target <= retired || target < desired {
		return fmt.Errorf("superseded publication")
	}
	if m.notice != nil && m.notice.Revision != p.Revision {
		return fmt.Errorf("superseded publication")
	}
	if target == desired {
		return nil
	}
	// Authorization has its own revision and is refreshed while resources download.
	p.Authorization = nil
	old := m.state
	m.state.Desired, m.state.Pending = p.Revision, &p
	m.state.PendingStage, m.state.PendingSince = "received", time.Now().UTC()
	m.state.Error = ""
	m.state.ErrorStage, m.state.ErrorDetail = "", ""
	if err := m.save(); err != nil {
		// Receipt persistence is idempotent and has not changed the core. Keep the
		// notice so it can be fetched/persisted again before any execution starts.
		m.state = old
		return err
	}
	m.fault, m.notice = "", nil
	return nil
}

func (m *Manager) hasPendingPublication() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pendingReadyLocked()
}

func (m *Manager) pendingReadyLocked() bool {
	return m.state.Pending != nil && (m.state.PendingStage == "received" || m.state.PendingStage == "waiting_resources")
}

func (m *Manager) processPublication(ctx context.Context) error {
	if m.geodata != nil {
		return m.geodata.WithResources(func() error { return m.applyPending(ctx) })
	}
	return m.applyPending(ctx)
}

func (m *Manager) applyPending(ctx context.Context) error {
	m.mu.Lock()
	p := m.state.Pending
	if !m.pendingReadyLocked() {
		m.mu.Unlock()
		return nil
	}
	target, _ := revision(p.Revision)
	retired, _ := revision(m.state.Retired)
	if target <= retired || m.notice != nil && m.notice.Revision != p.Revision {
		m.mu.Unlock()
		return nil
	}
	needed, err := p.requirements()
	if err == nil && len(needed) > 0 {
		if m.geodata == nil {
			err = fmt.Errorf("geodata_source_missing")
		} else {
			err = m.geodata.Required(needed)
		}
	}
	if err != nil {
		code := configurationErrorCode(err, "invalid_config")
		if err.Error() == "geoip_missing" || err.Error() == "geosite_missing" {
			if time.Since(m.state.PendingSince) < 5*time.Minute {
				if m.state.PendingStage != "waiting_resources" {
					slog.Warn("Xray publication waiting for GEO data", "event", "geodata.waiting", "revision", p.Revision, "error_code", code)
					m.state.PendingStage = "waiting_resources"
					err = m.save()
				} else {
					err = nil
				}
				m.mu.Unlock()
				return err
			}
			code = "geodata_wait_timeout"
		}
		if code != "invalid_config" {
			slog.Warn("Xray publication failed due to GEO data", "event", "geodata.required_failed", "revision", p.Revision, "error_code", code, "detail", configurationErrorDetail(err))
		}
		m.state.PendingStage, m.state.Error = "failed", code
		m.state.ErrorStage, m.state.ErrorDetail = "geodata", configurationErrorDetail(err)
		if code == "invalid_config" {
			m.state.ErrorStage = "build"
		}
		saveErr := m.save()
		m.mu.Unlock()
		if saveErr != nil {
			return saveErr
		}
		return fmt.Errorf("%s", code)
	}
	if m.state.Authorization == nil || m.offline || !m.policies.Healthy() {
		m.mu.Unlock()
		return nil
	}
	// The durable execution fence precedes all core mutations. A restart in this
	// phase is reconciled against the persisted revision and digest after restart.
	m.state.PendingStage = "applying"
	if err := m.save(); err != nil {
		m.state.PendingStage, m.state.Error = "unknown", "snapshot_write_failed"
		m.state.ErrorStage, m.state.ErrorDetail = "apply", configurationErrorDetail(err)
		m.mu.Unlock()
		return err
	}
	m.mu.Unlock()
	_, applyErr := m.Apply(ctx, *p)
	m.mu.Lock()
	defer m.mu.Unlock()
	if applyErr == nil {
		return nil
	} // Apply committed the final cache/stage atomically.
	unknown := m.state.PendingStage == "unknown"
	m.state.PendingStage = "failed"
	if m.state.Error == "" {
		m.state.Error = configurationErrorCode(applyErr, "apply_failed")
		m.state.ErrorStage, m.state.ErrorDetail = "apply", configurationErrorDetail(applyErr)
	}
	if unknown || ctx.Err() != nil || m.fault == "snapshot_write_failed" || m.state.Error == "application_interrupted" {
		m.state.PendingStage = "unknown"
	}
	if err := m.save(); err != nil {
		m.state.PendingStage, m.state.Error = "unknown", "snapshot_write_failed"
		m.state.ErrorStage, m.state.ErrorDetail = "apply", configurationErrorDetail(err)
		return err
	}
	return applyErr
}
