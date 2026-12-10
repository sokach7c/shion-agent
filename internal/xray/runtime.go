package xray

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"

	"github.com/sokach7c/shion-agent/internal/logging"
	dispatcher "github.com/sokach7c/shion-agent/internal/xray/dispatch"
	"github.com/xtls/xray-core/core"
	feature_inbound "github.com/xtls/xray-core/features/inbound"
	feature_outbound "github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/infra/conf"
)

func guard(fn func() error) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			logging.Panic("xray.panic", "summary", logging.PanicSummary(recovered))
			err = fmt.Errorf("core operation failed")
		}
	}()
	return fn()
}
func (e *Manager) startInstance(cfg *conf.Config, pb *core.Config) error {
	var instance *core.Instance
	err := guard(func() error { var err error; instance, err = core.New(pb); return err })
	if err != nil {
		return logging.Stage("core_create", err)
	}
	d, ok := instance.GetFeature(dispatcher.Type()).(*dispatcher.Dispatcher)
	if !ok {
		_ = guard(instance.Close)
		return fmt.Errorf("policy dispatcher unavailable")
	}
	d.Policies = e.policies
	if err = guard(instance.Start); err != nil {
		if closeErr := guard(instance.Close); closeErr != nil {
			e.instance = instance
			return logging.Stage("core_start_and_cleanup", errors.Join(err, closeErr))
		}
		return logging.Stage("core_start", err)
	}
	e.instance = instance
	e.resetMetricEpoch()
	e.runtimeConfig = cfg
	return nil
}
func (e *Manager) closeInstance() error {
	if e.instance != nil {
		if err := guard(e.instance.Close); err != nil {
			return logging.Stage("core_close", err)
		}
	}
	e.instance = nil
	e.runtimeConfig = nil
	return nil
}
func (e *Manager) restoreRuntime(cfg *conf.Config) error {
	if err := e.closeInstance(); err != nil {
		return err
	}
	if cfg == nil {
		return nil
	}
	pb, err := cfg.Build()
	if err != nil {
		return err
	}
	injectPolicyDispatcher(pb)
	return e.startInstance(cfg, pb)
}
func (e *Manager) applyConfig(ctx context.Context, candidate *conf.Config, pb *core.Config) (rebuilt bool, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			logging.Panic("xray.panic", "summary", logging.PanicSummary(recovered))
			err = fmt.Errorf("xray config application panicked")
		}
	}()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if e.instance == nil {
		return false, e.startInstance(candidate, pb)
	}
	if requiresRestart(e.runtimeConfig, candidate) {
		slog.Debug("Core rebuild required: global configuration, default outbound or ordering changed", "event", "xray.diff")
		if err := e.closeInstance(); err != nil {
			return false, err
		}
		return true, e.startInstance(candidate, pb)
	}
	slog.Debug("Applying handler differences", "event", "xray.diff", "inbounds", len(candidate.InboundConfigs), "outbounds", len(candidate.OutboundConfigs))
	e.resetMetricEpoch()
	previous := e.runtimeConfig
	for _, inbound := range previous.InboundConfigs {
		found := false
		for _, next := range candidate.InboundConfigs {
			if inbound.Tag == next.Tag && reflect.DeepEqual(inbound, next) {
				found = true
				break
			}
		}
		if !found {
			if err := e.removeInbound(ctx, inbound.Tag); err != nil {
				return false, logging.Stage("remove_inbound", err)
			}
		}
	}
	for i, inbound := range candidate.InboundConfigs {
		found := false
		for _, old := range previous.InboundConfigs {
			if inbound.Tag == old.Tag && reflect.DeepEqual(inbound, old) {
				found = true
				break
			}
		}
		if !found {
			if err := e.addInbound(ctx, pb.Inbound[i]); err != nil {
				return false, logging.Stage(fmt.Sprintf("add_inbound_%d", i), err)
			}
		}
	}
	for _, outbound := range previous.OutboundConfigs {
		found := false
		for _, next := range candidate.OutboundConfigs {
			if outbound.Tag == next.Tag && reflect.DeepEqual(outbound, next) {
				found = true
				break
			}
		}
		if !found {
			if err := e.removeOutbound(ctx, outbound.Tag); err != nil {
				return false, logging.Stage("remove_outbound", err)
			}
		}
	}
	for i, outbound := range candidate.OutboundConfigs {
		found := false
		for _, old := range previous.OutboundConfigs {
			if outbound.Tag == old.Tag && reflect.DeepEqual(outbound, old) {
				found = true
				break
			}
		}
		if !found {
			if err := e.addOutbound(ctx, pb.Outbound[i]); err != nil {
				return false, logging.Stage(fmt.Sprintf("add_outbound_%d", i), err)
			}
		}
	}
	return false, nil
}

func requiresRestart(previous, candidate *conf.Config) bool {
	if previous == nil {
		return true
	}
	oldGlobal, newGlobal := *previous, *candidate
	oldGlobal.InboundConfigs, oldGlobal.OutboundConfigs = nil, nil
	newGlobal.InboundConfigs, newGlobal.OutboundConfigs = nil, nil
	if !reflect.DeepEqual(oldGlobal, newGlobal) {
		return true
	}
	// The first outbound is the default handler. Dynamic additions are appended;
	// replacing an earlier handler or reordering requires an instance rebuild.
	if len(previous.OutboundConfigs) == 0 || len(candidate.OutboundConfigs) == 0 {
		return !reflect.DeepEqual(previous.OutboundConfigs, candidate.OutboundConfigs)
	}
	if !reflect.DeepEqual(previous.OutboundConfigs[0], candidate.OutboundConfigs[0]) {
		return true
	}
	var expected []string
	for _, old := range previous.OutboundConfigs {
		for _, next := range candidate.OutboundConfigs {
			if old.Tag == next.Tag && reflect.DeepEqual(old, next) {
				expected = append(expected, old.Tag)
				break
			}
		}
	}
	for _, next := range candidate.OutboundConfigs {
		found := false
		for _, old := range previous.OutboundConfigs {
			if next.Tag == old.Tag && reflect.DeepEqual(next, old) {
				found = true
				break
			}
		}
		if !found {
			expected = append(expected, next.Tag)
		}
	}
	for i, next := range candidate.OutboundConfigs {
		if expected[i] != next.Tag {
			return true
		}
	}
	return false
}
func (e *Manager) addInbound(ctx context.Context, cfg *core.InboundHandlerConfig) error {
	object, err := core.CreateObject(e.instance, cfg)
	if err != nil {
		return err
	}
	handler, ok := object.(feature_inbound.Handler)
	if !ok {
		return fmt.Errorf("created object is not an inbound handler")
	}
	manager := e.instance.GetFeature(feature_inbound.ManagerType()).(feature_inbound.Manager)
	if err := manager.AddHandler(ctx, handler); err != nil {
		return errors.Join(err, handler.Close())
	}
	return nil
}

func (e *Manager) removeInbound(ctx context.Context, tag string) error {
	manager := e.instance.GetFeature(feature_inbound.ManagerType()).(feature_inbound.Manager)
	return manager.RemoveHandler(ctx, tag)
}

func (e *Manager) addOutbound(ctx context.Context, cfg *core.OutboundHandlerConfig) error {
	object, err := core.CreateObject(e.instance, cfg)
	if err != nil {
		return err
	}
	handler, ok := object.(feature_outbound.Handler)
	if !ok {
		return fmt.Errorf("created object is not an outbound handler")
	}
	manager := e.instance.GetFeature(feature_outbound.ManagerType()).(feature_outbound.Manager)
	if err := manager.AddHandler(ctx, handler); err != nil {
		return errors.Join(err, handler.Close())
	}
	return nil
}

func (e *Manager) removeOutbound(ctx context.Context, tag string) error {
	manager := e.instance.GetFeature(feature_outbound.ManagerType()).(feature_outbound.Manager)
	return manager.RemoveHandler(ctx, tag)
}
