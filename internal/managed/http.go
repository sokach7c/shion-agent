package managed

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/sokach7c/shion-agent/internal/httpapi"
	"github.com/sokach7c/shion-agent/internal/logging"
)

// Routes carry the operation kind in the path; request bodies contain only the
// operation's parameters. Mutations take the maintenance gate in Dispatch.
func (s *Service) Routes() []httpapi.Route {
	return []httpapi.Route{{Method: http.MethodPost, Path: "/api/v1/operations/{kind}", Handler: s.handleOperation}}
}

func (s *Service) handleOperation(w http.ResponseWriter, r *http.Request) {
	kind := r.PathValue("kind")
	if !SupportedKind(kind) {
		httpapi.Error(w, http.StatusNotFound, "Unknown operation kind")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4*1024*1024))
	if err != nil || !json.Valid(body) {
		httpapi.Error(w, http.StatusBadRequest, "Invalid operation payload")
		return
	}
	raw, err := json.Marshal(request{Kind: kind, Payload: body})
	if err != nil {
		httpapi.Error(w, http.StatusBadRequest, "Invalid operation payload")
		return
	}
	result, err := s.Dispatch(r.Context(), raw)
	if err != nil {
		slog.Warn("Managed operation rejected", "event", "managed.request", "kind", kind, "cause", logging.Cause(err))
		var invalid requestError
		if errors.As(err, &invalid) {
			httpapi.Error(w, http.StatusBadRequest, "Invalid operation parameters")
		} else {
			httpapi.Error(w, http.StatusConflict, "Operation unavailable")
		}
		return
	}
	httpapi.JSON(w, http.StatusOK, result)
}
