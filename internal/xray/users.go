package xray

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy"
)

func onlyUsersChanged(old, next conf.InboundDetourConfig) bool {
	if !guardedProtocol(next.Protocol) || accountProtocol(next.Protocol) || old.Settings == nil || next.Settings == nil {
		return false
	}
	var before, after map[string]json.RawMessage
	if json.Unmarshal(*old.Settings, &before) != nil || json.Unmarshal(*next.Settings, &after) != nil {
		return false
	}
	old.Settings, next.Settings = nil, nil
	for _, key := range []string{"clients", "users"} {
		delete(before, key)
		delete(after, key)
	}
	return reflect.DeepEqual(old, next) && reflect.DeepEqual(before, after)
}

func credentialsByEmail(settings *json.RawMessage) (map[string]json.RawMessage, bool) {
	var lists struct{ Clients, Users []json.RawMessage }
	if json.Unmarshal(*settings, &lists) != nil {
		return nil, false
	}
	if lists.Clients != nil {
		lists.Users = lists.Clients
	}
	users := make(map[string]json.RawMessage, len(lists.Users))
	for _, raw := range lists.Users {
		var identity struct{ Email string }
		if json.Unmarshal(raw, &identity) != nil || identity.Email == "" || users[identity.Email] != nil {
			return nil, false
		}
		users[identity.Email] = raw
	}
	return users, true
}

// Use the core's already-built accounts, including its protocol-specific key
// conversions. Any failed mutation propagates to the existing runtime rollback.
func (e *Manager) updateUsers(ctx context.Context, old, next conf.InboundDetourConfig, pb *core.InboundHandlerConfig) (bool, error) {
	manager := e.instance.GetFeature(inbound.ManagerType()).(inbound.Manager)
	handler, err := manager.GetHandler(ctx, next.Tag)
	if err != nil {
		return false, err
	}
	getter, ok := handler.(proxy.GetInbound)
	if !ok {
		return false, nil
	}
	users, ok := getter.GetInbound().(proxy.UserManager)
	if !ok {
		return false, nil
	}
	config, err := pb.ProxySettings.GetInstance()
	if err != nil {
		return false, err
	}
	var accounts []*protocol.User
	switch typed := config.(type) {
	case interface{ GetUsers() []*protocol.User }:
		accounts = typed.GetUsers()
	case interface{ GetUser() []*protocol.User }: // VMess
		accounts = typed.GetUser()
	default:
		return false, nil
	}
	before, ok := credentialsByEmail(old.Settings)
	if !ok {
		return false, nil
	}
	after, ok := credentialsByEmail(next.Settings)
	if !ok || len(after) != len(accounts) {
		return false, nil
	}
	var additions []*protocol.MemoryUser
	for _, account := range accounts {
		if after[account.Email] == nil {
			return false, fmt.Errorf("inbound user identity mismatch")
		}
		if bytes.Equal(before[account.Email], after[account.Email]) {
			continue
		}
		user, err := account.ToMemoryUser()
		if err != nil {
			return false, err
		}
		additions = append(additions, user)
	}
	for email, prior := range before {
		if !bytes.Equal(prior, after[email]) {
			if err := users.RemoveUser(ctx, email); err != nil {
				return false, err
			}
		}
	}
	for _, user := range additions {
		if err := users.AddUser(ctx, user); err != nil {
			return false, err
		}
	}
	return true, nil
}
