package transport

import "time"

// Controller endpoints.
const (
	PathRemoteWebSocket = "/api/v1/remote/ws"
)

const MaxMessageSize = 4 * 1024 * 1024

const (
	ExchangeTimeout            = 25 * time.Second
	WebSocketHandshakeTimeout  = 10 * time.Second
	WebSocketReadDeadline      = 10 * time.Second
	WebSocketWriteDeadline     = 10 * time.Second
	WebSocketHeartbeatInterval = 30 * time.Second
	WebSocketIdleDeadline      = 90 * time.Second
	ReconnectBaseBackoff       = 5 * time.Second
	ReconnectMaxBackoff        = 5 * time.Minute
)
