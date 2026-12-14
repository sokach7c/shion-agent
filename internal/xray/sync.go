package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/sokach7c/shion-agent/internal/geodata"
	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/maintenance"
	"github.com/sokach7c/shion-agent/internal/strictjson"
	"github.com/sokach7c/shion-agent/internal/xray/policy"
)

// Exchange uses the Agent's authenticated encrypted transport. Core work runs
// after the transport releases its session lock, independently of heartbeats.
type Exchange func(context.Context, []byte) ([]byte, error)
type Maintenance func(func() error) error

// SyncDeps are the controller-facing capabilities of the synchronization loop.
type SyncDeps struct {
	Exchange    Exchange
	Maintenance Maintenance
	Diagnostics func(ctx context.Context, service string, lines int, action, name string) (json.RawMessage, error)
	// Operation executes managed operations delivered as controller commands.
	Operation func(context.Context, json.RawMessage) (json.RawMessage, error)
}

// WakeSync coalesces notifications. The authoritative target and configuration
// are fetched over the authenticated channel; notification acceptance is not an apply receipt.
func (m *Manager) WakeSync() {
	select {
	case m.syncWake <- struct{}{}:
	default:
	}
}

func (m *Manager) pullPublication(ctx context.Context, exchange Exchange, desired *PublicationNotice) (*Publication, error) {
	if _, err := revision(desired.Revision); err != nil {
		return nil, err
	}
	request, _ := json.Marshal(map[string]string{"revision": desired.Revision})
	attempt, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	response, err := exchange(attempt, request)
	if err != nil {
		return nil, err
	}
	var result struct {
		Publication *Publication `json:"publication"`
	}
	if err := strictjson.Unmarshal(response, &result); err != nil {
		return nil, err
	}
	if result.Publication == nil {
		return nil, nil
	} // Target changed or maintenance is in progress.
	if result.Publication.Revision != desired.Revision || result.Publication.Hash != desired.Hash {
		return nil, fmt.Errorf("configuration digest mismatch")
	}
	if err := validate(*result.Publication); err != nil {
		return nil, err
	}
	return result.Publication, nil
}

// syncResponse is the controller's reply to an Agent sync; every field it sends is declared.
type syncResponse struct {
	Geodata            *geodata.Config  `json:"geodata"`
	LedgerRecovery     *policy.Recovery `json:"ledger_recovery"`
	AuthorizationError string           `json:"authorization_error"`
	// AuthorizationErrorCode is diagnostic only; the free-form error decides handling.
	AuthorizationErrorCode string             `json:"authorization_error_code"`
	Authorization          *Authorization     `json:"authorization"`
	AcknowledgedReceipt    string             `json:"acknowledged_receipt"`
	Notification           *PublicationNotice `json:"notification"`
	Command                *struct {
		ID          string          `json:"id"`
		Revision    string          `json:"revision"`
		Payload     json.RawMessage `json:"payload"`
		Action      string          `json:"action"`
		Publication *Publication    `json:"publication"`
		Service     string          `json:"service"`
		Lines       int             `json:"lines"`
		Operation   string          `json:"operation"`
		Name        string          `json:"name"`
	} `json:"command"`
}

func (m *Manager) Sync(ctx context.Context, deps SyncDeps) {
	exchange, guard, diagnostics := deps.Exchange, deps.Maintenance, deps.Diagnostics
	var lastCommandID string
	var receipt *struct {
		ID      string          `json:"id"`
		Success bool            `json:"success"`
		Result  json.RawMessage `json:"result,omitempty"`
	}
	for ctx.Err() == nil {
		state := m.Status()
		if state.Error != "" {
			// Failures survive restart in the snapshot; emit their current state
			// even when no new publication is delivered. Never replay the target.
			logging.Failure("xray.runtime", "error_code", logging.Label(state.Error), "state", state.State, "desired_revision", state.Desired, "applied_revision", state.Applied, "running", state.Running, "stopped", state.Stopped, "offline_protection", state.OfflineProtection)
		} else {
			logging.Recovered("xray.runtime")
		}
		request, _ := json.Marshal(map[string]any{"state": state, "receipt": receipt, "usage": m.AuthorizationReport(), "geodata_needed": sortedKinds(m.desiredGeodataKinds())})
		attempt, cancel := context.WithTimeout(ctx, 20*time.Second)
		started := time.Now()
		response, err := exchange(attempt, request)
		slog.Debug("Xray sync exchange", "event", "xray.sync", "duration_ms", time.Since(started).Milliseconds(), "response_bytes", len(response))
		cancel()
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			logging.Failure("xray.sync", "stage", "exchange", "cause", logging.Cause(err), "duration_ms", time.Since(started).Milliseconds(), "retry_in_seconds", 5)
		}
		commandCompleted := false
		if err == nil {
			var result syncResponse
			if err := strictjson.Unmarshal(response, &result); err != nil {
				logging.Failure("xray.sync", "stage", "decode_response", "cause", logging.Cause(err), "response_bytes", len(response))
			} else {
				logging.Recovered("xray.sync")
				if result.Geodata != nil && m.geodata != nil {
					if err := m.geodata.Configure(*result.Geodata); err != nil {
						logging.Failure("geodata.config", "cause", logging.Cause(err))
					} else {
						logging.Recovered("geodata.config")
					}
				}
				if result.LedgerRecovery != nil {
					if err := guard(func() error { return m.RecoverLedger(ctx, *result.LedgerRecovery) }); err != nil {
						logging.Failure("billing.recovery_request", "cause", logging.Cause(err))
					} else {
						logging.Recovered("billing.recovery_request")
					}
				}
				if result.AuthorizationError != "" {
					// This is a controller-side authorization/ledger rejection, not
					// a transport failure. Its free-form text must not enter logs.
					logging.Failure("authorization.sync", "stage", "controller_validation", "error_code", "controller_authorization_rejected", "action_required", "check_controller_authorization_and_usage", "ledger_healthy", m.policies.Healthy(), "ledger_health", m.policies.HealthReason(), "core_state", m.Status().State)
				}
				if result.Authorization != nil {
					stage := "maintenance_guard"
					err := guard(func() error {
						stage = "accept_authorization"
						return m.AcceptAuthorization(ctx, *result.Authorization)
					})
					applyErr := err
					if errors.Is(err, maintenance.ErrBusy) {
						grant, _ := json.Marshal(result.Authorization)
						err = m.ConfirmManagedLease(grant)
					}
					if err != nil {
						logging.Failure("authorization.apply", "stage", stage, "cause", logging.Cause(applyErr), "lease_confirmation_cause", logging.Cause(err), "revision", result.Authorization.Revision, "configurations", len(result.Authorization.Configurations), "ledger_healthy", m.policies.Healthy(), "ledger_health", m.policies.HealthReason())
					} else {
						logging.Recovered("authorization.apply")
						if result.AuthorizationError == "" {
							logging.Recovered("authorization.sync")
						}
						if applyErr != nil {
							slog.Debug("Existing authorization lease confirmed during maintenance", "event", "authorization.lease", "cause", logging.Cause(applyErr))
						}
					}
				}
				if receipt != nil && result.AcknowledgedReceipt == receipt.ID {
					receipt = nil
				}
				if result.Command != nil && lastCommandID != result.Command.ID {
					command := result.Command
					lastCommandID = command.ID
					commandStarted := time.Now()
					slog.Debug("Controller operation received", "event", "controller.command", "request_id", command.ID, "action", command.Action)
					var output json.RawMessage
					var err error
					if command.Action == "operation" && deps.Operation != nil {
						output, err = deps.Operation(ctx, command.Payload)
					} else {
						err = guard(func() error {
							if command.Action == "retire" {
								state, err := m.RetirePublication(ctx, command.Revision)
								if err == nil {
									output, _ = json.Marshal(state)
								}
								return err
							}
							if command.Action == "logs" {
								var err error
								output, err = diagnostics(ctx, command.Service, command.Lines, command.Operation, command.Name)
								return err
							}
							if command.Action == "validate" {
								if command.Publication == nil {
									return fmt.Errorf("missing configuration")
								}
								return m.Validate(*command.Publication)
							}
							_, err := m.Control(ctx, command.Action)
							return err
						})
					}
					level := slog.LevelDebug
					if err != nil {
						level = slog.LevelWarn
					}
					slog.Log(ctx, level, "Controller operation completed; receipt queued", "event", "controller.command", "request_id", command.ID, "action", command.Action, "success", err == nil, "cause", logging.Cause(err), "duration_ms", time.Since(commandStarted).Milliseconds())
					receipt = &struct {
						ID      string          `json:"id"`
						Success bool            `json:"success"`
						Result  json.RawMessage `json:"result,omitempty"`
					}{command.ID, err == nil, output}
					commandCompleted = true

				}
				if result.Notification != nil {
					if err := m.Notify(*result.Notification); err != nil {
						logging.Failure("xray.notification", "cause", logging.Cause(err))
					}
				}
				if notice := m.nextNotice(); notice != nil {
					publication, err := m.pullPublication(ctx, exchange, notice)
					if err == nil && publication != nil {
						err = m.receivePublication(*publication)
					}
					if err != nil {
						logging.Failure("xray.pull", "cause", logging.Cause(err), "revision", notice.Revision)
					} else {
						logging.Recovered("xray.pull")
					}
				}
				if err := m.requestGeodata(ctx, exchange); err != nil {
					logging.Failure("geodata.config", "stage", "request", "cause", logging.Cause(err))
				}
				if err := guard(func() error { return m.processPublication(ctx) }); err != nil {
					logging.Failure("xray.publication", "cause", logging.Cause(err))
				} else {
					logging.Recovered("xray.publication")
				}

			}
		}
		if commandCompleted && ctx.Err() == nil {
			continue
		}
		timer := time.NewTimer(5 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-m.syncWake:
			timer.Stop()
		case <-timer.C:
		}
	}
}

// Reuse the caller's authenticated Exchange (including the existing WS session).
func (m *Manager) requestGeodata(ctx context.Context, exchange Exchange) error {
	kinds := m.desiredGeodataKinds()
	if m.geodata == nil || !m.geodata.NeedsConfig(kinds) {
		return nil
	}
	request, _ := json.Marshal(map[string]any{"geodata_request": map[string]any{"kinds": sortedKinds(kinds)}})
	attempt, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	response, err := exchange(attempt, request)
	if err != nil {
		return err
	}
	var result struct {
		Geodata *geodata.Config `json:"geodata"`
	}
	if err := strictjson.Unmarshal(response, &result); err != nil {
		return err
	}
	if result.Geodata != nil {
		return m.geodata.Configure(*result.Geodata)
	}
	return nil
}
