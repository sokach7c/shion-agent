package managed

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/sokach7c/shion-agent/internal/certificates"
	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/strictjson"
	"github.com/sokach7c/shion-agent/internal/subfetch"
	"github.com/sokach7c/shion-agent/internal/tools"
)

// request combines the operation from the RPC route with its JSON payload.
type request struct {
	Kind    string          `json:"kind"`
	Payload json.RawMessage `json:"payload"`
}

// operation is a controller request parsed once by its kind.
type operation struct {
	kind, action, id string
	// Only certificate jobs cache receipts and reject conflicting request digests.
	digest            [32]byte
	mutating, receipt bool
	// concurrent operations do not wait behind other operations.
	concurrent bool
	run        func(context.Context) (any, error)
}

type parser func(s *Service, raw, payload json.RawMessage) (operation, error)

var parsers = map[string]parser{
	"geodata":             parseGeodata,
	"fake_site":           parseFakeSite,
	"certificate":         parseCertificate,
	"certificate_receipt": parseCertificateReceipt,
	"warp":                parseWarp,
	"source_ips":          parseSourceIPs,
	"tool":                parseTool,
	"subscription_fetch":  parseSubscriptionFetch,
}

func SupportedKind(kind string) bool {
	_, ok := parsers[kind]
	return ok
}

func (s *Service) parse(raw json.RawMessage) (operation, error) {
	var q request
	if len(raw) > 4*1024*1024 || strictjson.Unmarshal(raw, &q) != nil {
		return operation{}, fmt.Errorf("invalid operation")
	}
	parse, ok := parsers[q.Kind]
	if !ok {
		return operation{}, fmt.Errorf("unsupported operation kind")
	}
	op, err := parse(s, raw, q.Payload)
	if err != nil {
		return operation{}, err
	}
	op.kind = q.Kind
	if (op.mutating || op.receipt) && !validID.MatchString(op.id) {
		return operation{}, fmt.Errorf("invalid operation ID")
	}
	return op, nil
}

type actionRequest struct {
	ID     string `json:"id"`
	Action string `json:"action"`
}

func parseGeodata(s *Service, raw, payload json.RawMessage) (operation, error) {
	var p struct {
		Action string          `json:"action"`
		Force  bool            `json:"force,omitempty"`
		Config json.RawMessage `json:"config,omitempty"`
	}
	if strictjson.Unmarshal(payload, &p) != nil || p.Action != "configure" {
		return operation{}, fmt.Errorf("invalid GEO operation")
	}
	if s.deps.Geodata == nil {
		return operation{}, fmt.Errorf("GEO manager unavailable")
	}
	return operation{
		action: p.Action, digest: sha256.Sum256(raw),
		run: func(ctx context.Context) (any, error) { return s.deps.Geodata(ctx, payload) },
	}, nil
}

func parseFakeSite(s *Service, _, payload json.RawMessage) (operation, error) {
	var p fakeRequest
	if strictjson.Unmarshal(payload, &p) != nil || s.FakeSite == nil || !validID.MatchString(p.InstanceID) || !slices.Contains([]string{"status", "deploy", "configure", "start", "stop", "remove"}, p.Action) {
		return operation{}, fmt.Errorf("invalid website request")
	}
	return operation{
		action: p.Action, id: p.ID, mutating: p.Action != "status",
		run: func(ctx context.Context) (any, error) { return s.FakeSite.operation(ctx, p) },
	}, nil
}

func parseCertificate(s *Service, raw, payload json.RawMessage) (operation, error) {
	var p certificates.Request
	if strictjson.Unmarshal(payload, &p) != nil {
		return operation{}, fmt.Errorf("invalid certificate request")
	}
	return operation{
		action: "deploy", id: p.ID, digest: sha256.Sum256(raw), mutating: true,
		run: func(ctx context.Context) (any, error) { return s.deployCertificate(ctx, p), nil },
	}, nil
}

func parseCertificateReceipt(s *Service, _, payload json.RawMessage) (operation, error) {
	var p actionRequest
	if strictjson.Unmarshal(payload, &p) != nil {
		return operation{}, fmt.Errorf("invalid receipt request")
	}
	return operation{
		action: "receipt", id: p.ID, receipt: true,
		run: func(context.Context) (any, error) { return s.Certificates.Receipt(p.ID) },
	}, nil
}

func parseWarp(s *Service, _, payload json.RawMessage) (operation, error) {
	var p warpRequest
	if strictjson.Unmarshal(payload, &p) != nil || !validID.MatchString(p.ID) || len(p.License) > 512 || !slices.Contains([]string{"status", "register", "refresh", "license", "unregister"}, p.Action) {
		return operation{}, fmt.Errorf("invalid WARP request")
	}
	return operation{
		action: p.Action, id: p.ID, mutating: p.Action != "status",
		run: func(ctx context.Context) (any, error) { return s.warpOperation(ctx, p) },
	}, nil
}

func parseSourceIPs(s *Service, _, payload json.RawMessage) (operation, error) {
	if s.deps.SourceBindings == nil {
		return operation{}, fmt.Errorf("source bindings unavailable")
	}
	return operation{
		action: "bindings", concurrent: true,
		run: func(ctx context.Context) (any, error) { return s.deps.SourceBindings(ctx, payload) },
	}, nil
}

func parseTool(s *Service, _, payload json.RawMessage) (operation, error) {
	var p tools.Request
	if strictjson.Unmarshal(payload, &p) != nil || s.Tools == nil || !slices.Contains([]string{"inspect", "run", "status", "cancel"}, p.Action) {
		return operation{}, fmt.Errorf("invalid tool request")
	}
	return operation{
		action: p.Action, id: p.ID, concurrent: true,
		run: func(ctx context.Context) (any, error) {
			res, err := s.Tools.Handle(ctx, p)
			if err != nil {
				if errors.Is(err, tools.ErrInvalid) {
					return nil, requestError{err}
				}
				return nil, err
			}
			return res, nil
		},
	}, nil
}

// parseSubscriptionFetch fetches a remote subscription for the controller; it is
// read-only and runs concurrently with other operations (bounded inside subfetch).
func parseSubscriptionFetch(s *Service, _, payload json.RawMessage) (operation, error) {
	var p subfetch.Request
	if strictjson.Unmarshal(payload, &p) != nil || s.SubFetch == nil || p.Validate() != nil {
		return operation{}, fmt.Errorf("invalid subscription fetch request")
	}
	return operation{
		action: "fetch", concurrent: true,
		run: func(ctx context.Context) (any, error) { return s.SubFetch.Fetch(ctx, p) },
	}, nil
}

// deployCertificate always returns a receipt: an error after files were touched
// is reported as an unconfirmed outcome, never as a clean failure.
func (s *Service) deployCertificate(ctx context.Context, p certificates.Request) certificates.Result {
	reload := func() (bool, error) {
		if s.deps.Reload == nil {
			return false, nil
		}
		return s.deps.Reload(ctx)
	}
	r, err := s.Certificates.Deploy(ctx, p, reload)
	if err == nil {
		return r
	}
	slog.Warn("Certificate deployment returned an error; preserving receipt outcome", "event", "certificate.deploy", "operation_id", p.ID, "cause", logging.Cause(err), "file_status", r.FileStatus, "reload_status", r.ReloadStatus, "command_status", r.CommandStatus)
	if r.Status == "failed" && (r.FileStatus == "pending" || r.FileStatus == "rolled_back") {
		if r.Error == "" {
			r.Error = "deployment_rejected"
		}
	} else {
		r.Status = "unknown"
		if r.Error == "" {
			r.Error = "deployment_unconfirmed"
		}
	}
	return r
}
