// Package httpapi defines the Agent's JSON response contract.
package httpapi

import (
	"encoding/json"
	"net/http"
)

func ErrorCode(status int) string {
	switch status {
	case 400, 422:
		return "invalid_request"
	case 401:
		return "unauthorized"
	case 404:
		return "not_found"
	case 405:
		return "method_not_allowed"
	case 409:
		return "operation_conflict"
	case 412:
		return "session_expired"
	case 413:
		return "payload_too_large"
	case 503:
		return "unavailable"
	default:
		return "agent_error"
	}
}

// JSON preserves domain data while ensuring every error has a stable code.
func JSON(w http.ResponseWriter, status int, data any) {
	if status >= 400 {
		switch value := data.(type) {
		case map[string]string:
			if value["code"] == "" {
				value["code"] = ErrorCode(status)
			}
		case map[string]any:
			if value["code"] == nil {
				value["code"] = ErrorCode(status)
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func Error(w http.ResponseWriter, status int, message string) {
	JSON(w, status, map[string]string{"code": ErrorCode(status), "error": message})
}

// Route is one authenticated management endpoint contributed by a domain package.
type Route struct {
	Method, Path string
	Handler      http.HandlerFunc
	// Exclusive routes run under the maintenance gate.
	Exclusive bool
}
