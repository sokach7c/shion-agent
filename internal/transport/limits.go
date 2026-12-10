package transport

import "time"

// Controller endpoints.
const (
	PathRemoteWebSocket  = "/api/v1/remote/ws"
	PathRemoteHeartbeat  = "/api/v1/remote/heartbeat"
	PathRemoteDisconnect = "/api/v1/remote/disconnect"
)

const MaxMessageSize = 4 * 1024 * 1024

const (
	DefaultHTTPClientTimeout   = 25 * time.Second
	WebSocketHandshakeTimeout  = 10 * time.Second
	WebSocketReadDeadline      = 10 * time.Second
	WebSocketWriteDeadline     = 10 * time.Second
	WebSocketHeartbeatInterval = 30 * time.Second
	WebSocketIdleDeadline      = 90 * time.Second
	ReconnectBaseBackoff       = 5 * time.Second
	TokenConflictBaseBackoff   = 15 * time.Second
	ReconnectMaxBackoff        = 5 * time.Minute
)
