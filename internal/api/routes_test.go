package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sokach7c/shion-agent/internal/config"
	"github.com/sokach7c/shion-agent/internal/maintenance"
	"github.com/sokach7c/shion-agent/internal/managed"
	"github.com/sokach7c/shion-agent/internal/transport"
	"github.com/sokach7c/shion-agent/internal/xray"
)

func TestManagementRoutesAndValidationContract(t *testing.T) {
	routes := append((&xray.Manager{}).Routes(), managed.New(t.TempDir(), managed.Deps{}).Routes()...)
	h := New(Deps{Config: &config.Config{Token: "token", LogPath: t.TempDir() + "/shion.log"}, Gate: &maintenance.Gate{}, Routes: routes})
	mux := http.NewServeMux()
	h.Register(mux)
	call := func(method, path, body string, auth bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if auth {
			req = transport.Authorize(req)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w
	}
	for _, route := range []struct{ method, path string }{
		{"GET", "/api/v1/health"}, {"GET", "/api/v1/agent/nics"}, {"POST", "/api/v1/agent/port"}, {"POST", "/api/v1/agent/uninstall"},
		{"POST", "/api/v1/xray/managed"}, {"POST", "/api/v1/xray/geodata"}, {"GET", "/api/v1/log"}, {"POST", "/api/v1/logs/files"},
	} {
		if response := call(route.method, route.path, `{}`, true); response.Code != 404 && response.Code != 405 {
			t.Errorf("old route remains: %s %s -> %d", route.method, route.path, response.Code)
		}
	}
	for _, route := range []struct{ method, path string }{
		{"GET", "/api/v1/logs/files"}, {"POST", "/api/v1/logs/files/cleanup"}, {"POST", "/api/v1/operations/geodata"}, {"POST", "/api/v1/xray/validate"},
	} {
		response := call(route.method, route.path, `{}`, false)
		var result map[string]any
		_ = json.Unmarshal(response.Body.Bytes(), &result)
		if response.Code != 401 || result["code"] != "unauthorized" {
			t.Errorf("missing shared auth: %s", route.path)
		}
	}
	invalid := `{"inbounds":"invalid"}`
	hash := sha256.Sum256([]byte(invalid))
	payload, _ := json.Marshal(xray.Publication{Revision: "1", Hash: hex.EncodeToString(hash[:]), Config: invalid})
	response := call("POST", "/api/v1/xray/validate", string(payload), true)
	var validation map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &validation); err != nil {
		t.Fatal(err)
	}
	if response.Code != 200 || validation["valid"] != false || validation["error"] != "configuration validation failed" {
		t.Fatalf("validation: %d %s", response.Code, response.Body.String())
	}
	response = call("POST", "/api/v1/xray/validate", `{"unknown":true}`, true)
	if response.Code != 400 || !strings.Contains(response.Body.String(), `"code":"invalid_request"`) {
		t.Fatalf("malformed publication: %d %s", response.Code, response.Body.String())
	}
	response = call("GET", "/api/v1/logs/files", "", true)
	if response.Code != 200 || strings.Contains(response.Body.String(), `"success"`) {
		t.Fatalf("log response: %s", response.Body.String())
	}
	response = call("POST", "/api/v1/operations/lease", `{}`, true)
	if response.Code != 404 {
		t.Fatal("lease operation still exists")
	}
}
