// Package api serves the Agent management endpoints shared by HTTP Pull and WS RPC.
package api

import (
	"errors"
	"net/http"
	"sort"
	"strings"

	"github.com/sokach7c/shion-agent/internal/config"
	"github.com/sokach7c/shion-agent/internal/httpapi"
	"github.com/sokach7c/shion-agent/internal/maintenance"
	"github.com/sokach7c/shion-agent/internal/systeminfo"
	"github.com/sokach7c/shion-agent/internal/transport"
)

// Deps are fixed at construction; every field except Config and Gate is optional.
type Deps struct {
	Config     *config.Config
	ConfigPath string
	Gate       *maintenance.Gate
	SystemInfo func() map[string]any
	// XrayLogStatus reports which Xray logs are currently being written.
	XrayLogStatus func() map[string]bool
	// Routes are the domain endpoints (Xray, operations, probe) mounted beside the Agent's own.
	Routes []httpapi.Route
	// Restart drains every service and re-executes the Agent binary.
	Restart func()
}

type Handler struct {
	config        *config.Config
	configPath    string
	logPath       string
	gate          *maintenance.Gate
	systemInfo    func() map[string]any
	xrayLogStatus func() map[string]bool
	routes        []httpapi.Route
	restart       func()
}

func New(d Deps) *Handler {
	if d.SystemInfo == nil {
		d.SystemInfo = systeminfo.Info
	}
	return &Handler{
		config: d.Config, configPath: d.ConfigPath, logPath: d.Config.LogPath, gate: d.Gate,
		systemInfo: d.SystemInfo, xrayLogStatus: d.XrayLogStatus,
		routes: d.Routes, restart: d.Restart,
	}
}

func (h *Handler) agentRoutes() []httpapi.Route {
	return []httpapi.Route{
		{Method: http.MethodGet, Path: httpapi.PathAgentInfo, Handler: h.handleAgentInfo},
		{Method: http.MethodGet, Path: httpapi.PathLog, Handler: h.HandleLogs},
		{Method: http.MethodGet, Path: httpapi.PathLogFiles, Handler: h.HandleLogFiles},
		{Method: http.MethodPost, Path: httpapi.PathLogCleanup, Handler: h.handleLogFilesAction},
		{Method: http.MethodGet, Path: httpapi.PathAgentMasterURL, Handler: h.HandleMasterStatus},
		// Migration answers idempotent retries after commit; upgrade acquires its own maintenance gate.
		{Method: http.MethodPost, Path: httpapi.PathAgentMasterURL, Handler: h.HandleAgentMasterURL},
		{Method: http.MethodPost, Path: httpapi.PathAgentUpgrade, Handler: h.HandleAgentUpgrade},
	}
}

// Register mounts every route behind the controller authentication check.
func (h *Handler) Register(mux *http.ServeMux) {
	methods := make(map[string][]string)
	for _, route := range append(h.agentRoutes(), h.routes...) {
		methods[route.Path] = append(methods[route.Path], route.Method)
		mux.HandleFunc(route.Method+" "+route.Path, h.guard(route))
	}
	for path, allowed := range methods {
		sort.Strings(allowed)
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if !transport.Authenticated(r) {
				httpapi.Error(w, http.StatusUnauthorized, "Unauthorized")
				return
			}
			w.Header().Set("Allow", strings.Join(allowed, ", "))
			httpapi.Error(w, http.StatusMethodNotAllowed, "Method not allowed")
		})
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !transport.Authenticated(r) {
			httpapi.Error(w, http.StatusUnauthorized, "Unauthorized")
			return
		}
		httpapi.Error(w, http.StatusNotFound, "Route not found")
	})
}

func (h *Handler) guard(route httpapi.Route) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !transport.Authenticated(r) {
			httpapi.Error(w, http.StatusUnauthorized, "Unauthorized")
			return
		}
		if route.Exclusive {
			release, err := h.gate.Acquire()
			if err != nil {
				writeGateError(w, err)
				return
			}
			defer release()
		}
		route.Handler(w, r)
	}
}

func writeGateError(w http.ResponseWriter, err error) {
	if errors.Is(err, maintenance.ErrRestartPending) {
		httpapi.Error(w, http.StatusConflict, "Agent restart pending")
		return
	}
	httpapi.Error(w, http.StatusConflict, "Agent maintenance operation in progress")
}

func (h *Handler) handleAgentInfo(w http.ResponseWriter, _ *http.Request) {
	httpapi.JSON(w, http.StatusOK, h.systemInfo())
}
