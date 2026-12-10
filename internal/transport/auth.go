package transport

import (
	"context"
	"net/http"

	"github.com/sokach7c/shion-agent/internal/httpapi"
)

type authenticatedKey struct{}

// Authorize marks a request as coming from the authenticated controller. Only
// the Pull proof middleware and the WS RPC dispatcher, which runs inside an
// authenticated encrypted session, create such requests.
func Authorize(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), authenticatedKey{}, true))
}

// Authenticated reports whether Authorize marked the request.
func Authenticated(r *http.Request) bool {
	ok, _ := r.Context().Value(authenticatedKey{}).(bool)
	return ok
}

// rejectSilently closes unauthenticated connections without revealing the agent.
func rejectSilently(w http.ResponseWriter) {
	if hijacker, ok := w.(http.Hijacker); ok {
		if conn, _, err := hijacker.Hijack(); err == nil {
			_ = conn.Close()
			return
		}
	}
	httpapi.Error(w, http.StatusUnauthorized, "Unauthorized")
}
