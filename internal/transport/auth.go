package transport

import (
	"context"
	"net/http"
)

type authenticatedKey struct{}

// Authorize marks an in-process request dispatched by the authenticated WebSocket.
func Authorize(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), authenticatedKey{}, true))
}

// Authenticated reports whether Authorize marked the request.
func Authenticated(r *http.Request) bool {
	ok, _ := r.Context().Value(authenticatedKey{}).(bool)
	return ok
}
