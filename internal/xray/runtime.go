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
func (e *Manager) applyConfig(ctx context.Context, candidate *conf.Config, pb *core.Config) (method string, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			logging.Panic("xray.panic", "summary", logging.PanicSummary(recovered))
			err = fmt.Errorf("xray config application panicked")
		}
	}()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if e.instance == nil {
		return "restart", e.startInstance(candidate, pb)
	}
	previous := e.runtimeConfig
	var keptOut map[string]bool
	if previous != nil {
		keptOut = unchangedHandlers(previous.OutboundConfigs, candidate.OutboundConfigs, func(c conf.OutboundDetourConfig) string { return c.Tag })
	}
	if requiresRestart(previous, candidate, keptOut) {
		slog.Debug("Core rebuild required: global configuration, default outbound or ordering changed", "event", "xray.diff")
		if err := e.closeInstance(); err != nil {
			return "", err
		}
		return "restart", e.startInstance(candidate, pb)
	}
	slog.Debug("Applying handler differences", "event", "xray.diff", "inbounds", len(candidate.InboundConfigs), "outbounds", len(candidate.OutboundConfigs))
	keptIn := unchangedHandlers(previous.InboundConfigs, candidate.InboundConfigs, func(c conf.InboundDetourConfig) string { return c.Tag })
	if len(keptIn) == len(previous.InboundConfigs) && len(keptIn) == len(candidate.InboundConfigs) && len(keptOut) == len(previous.OutboundConfigs) && len(keptOut) == len(candidate.OutboundConfigs) {
		return "noop", nil
	}
	oldByTag := make(map[string]conf.InboundDetourConfig, len(previous.InboundConfigs))
	for _, inbound := range previous.InboundConfigs {
		oldByTag[inbound.Tag] = inbound
	}
	for i, inbound := range candidate.InboundConfigs {
		old, exists := oldByTag[inbound.Tag]
		if !exists || keptIn[inbound.Tag] || !onlyUsersChanged(old, inbound) {
			continue
		}
		updated, err := e.updateUsers(ctx, old, inbound, pb.Inbound[i])
		if err != nil {
			return "", logging.Stage("update_inbound_users", err)
		}
		if updated {
			keptIn[inbound.Tag] = true
		}
	}
	if len(keptIn) == len(previous.InboundConfigs) && len(keptIn) == len(candidate.InboundConfigs) && len(keptOut) == len(previous.OutboundConfigs) && len(keptOut) == len(candidate.OutboundConfigs) {
		return "hot_update", nil
	}
	e.resetMetricEpoch()
	for _, inbound := range previous.InboundConfigs {
		if !keptIn[inbound.Tag] {
			if err := e.removeInbound(ctx, inbound.Tag); err != nil {
				return "", logging.Stage("remove_inbound", err)
			}
		}
	}
	for i, inbound := range candidate.InboundConfigs {
		if !keptIn[inbound.Tag] {
			if err := e.addInbound(ctx, pb.Inbound[i]); err != nil {
				return "", logging.Stage(fmt.Sprintf("add_inbound_%d", i), err)
			}
		}
	}
	for _, outbound := range previous.OutboundConfigs {
		if !keptOut[outbound.Tag] {
			if err := e.removeOutbound(ctx, outbound.Tag); err != nil {
				return "", logging.Stage("remove_outbound", err)
			}
		}
	}
	for i, outbound := range candidate.OutboundConfigs {
		if !keptOut[outbound.Tag] {
			if err := e.addOutbound(ctx, pb.Outbound[i]); err != nil {
				return "", logging.Stage(fmt.Sprintf("add_outbound_%d", i), err)
			}
		}
	}
	return "hot_update", nil
}

func unchangedHandlers[T any](old, next []T, tag func(T) string) map[string]bool {
	byTag := make(map[string]*T, len(old))
	for i := range old {
		byTag[tag(old[i])] = &old[i]
	}
	kept := make(map[string]bool, len(next))
	for i := range next {
		name := tag(next[i])
		if prev := byTag[name]; prev != nil && reflect.DeepEqual(*prev, next[i]) {
			kept[name] = true
		}
	}
	return kept
}

func requiresRestart(previous, candidate *conf.Config, kept map[string]bool) bool {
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
	if previous.OutboundConfigs[0].Tag != candidate.OutboundConfigs[0].Tag || !kept[previous.OutboundConfigs[0].Tag] {
		return true
	}
	expected := make([]string, 0, len(candidate.OutboundConfigs))
	for _, old := range previous.OutboundConfigs {
		if kept[old.Tag] {
			expected = append(expected, old.Tag)
		}
	}
	for _, next := range candidate.OutboundConfigs {
		if !kept[next.Tag] {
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
