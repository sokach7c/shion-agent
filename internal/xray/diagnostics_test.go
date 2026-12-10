package xray

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unicode"
)

func TestConfigurationDiagnosis(t *testing.T) {
	cases := []struct {
		name         string
		err          error
		code, detail string
	}{
		{"port", &net.OpError{Op: "listen", Addr: &net.TCPAddr{Port: 443}, Err: syscall.EADDRINUSE}, "port_in_use", ":443"},
		{"permission", fmt.Errorf("listen tcp :80: bind: %w", syscall.EACCES), "port_permission_denied", ":80"},
		{"address", fmt.Errorf("listen tcp :8443: %w", syscall.EADDRNOTAVAIL), "listen_address_invalid", ":8443"},
		{"certificate", &os.PathError{Op: "open", Path: "/private/tenant/server.pem", Err: os.ErrNotExist}, "cert_file_missing", "server.pem"},
		{"tls", errors.New("tls: private key does not match public key"), "cert_invalid", "不匹配"},
		{"geoip", &os.PathError{Path: "/private/geoip.dat", Err: os.ErrNotExist}, "geoip_missing", "geoip.dat"},
		{"geosite", &os.PathError{Path: "/private/geosite.dat", Err: os.ErrNotExist}, "geosite_missing", "geosite.dat"},
		{"category", errors.New("geodata_category_missing: cn"), "geodata_category_missing", "cn"},
		{"category_not_found_named", errors.New("failed to load geosite: list not found: ads"), "geodata_category_missing", "ads"},
		{"category_not_found_plain", errors.New("country not found in geoip.dat"), "geodata_category_missing", "GEO 数据缺少引用的分类"},
		{"source", errors.New("geodata_source_missing"), "geodata_source_missing", "来源"},
		{"unknown", errors.New("password=secret https://s3.test/archive?signature=private"), "invalid_config", "检查 Agent 日志"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := configurationErrorCode(tc.err, "invalid_config"); got != tc.code {
				t.Fatalf("code=%s", got)
			}
			detail := configurationErrorDetail(tc.err)
			if !strings.Contains(detail, tc.detail) || strings.Contains(detail, "：not") || strings.Contains(detail, "/private/") || strings.Contains(detail, "signature") || strings.Contains(detail, "secret") {
				t.Fatalf("unsafe/wrong detail: %s", detail)
			}
		})
	}
}

func TestConfigurationDetailRedactsAndBounds(t *testing.T) {
	for _, name := range []string{"550e8400-e29b-41d4-a716-446655440000.pem", "password=secret\nfile.pem", strings.Repeat("长", 300) + ".pem"} {
		detail := configurationErrorDetail(&os.PathError{Path: "/private/" + name, Err: os.ErrNotExist})
		if len([]rune(detail)) > 200 || strings.Contains(detail, "550e8400") || strings.Contains(detail, "secret") || strings.ContainsFunc(detail, unicode.IsControl) {
			t.Fatalf("unsafe detail: %s", detail)
		}
	}
}

func TestFailureDiagnosisPersistsAndClears(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "state.json"))
	defer m.Close()
	m.offline = false
	cause := fmt.Errorf("listen tcp :443: %w", syscall.EADDRINUSE)
	state, err := m.failure("apply", configurationErrorCode(cause, "apply_failed"), cause)
	if err == nil || state.ErrorStage != "apply" || !strings.Contains(state.ErrorDetail, ":443") {
		t.Fatalf("missing diagnosis: %+v", state)
	}
	content, err := os.ReadFile(m.path)
	if err != nil {
		t.Fatal(err)
	}
	var saved snapshot
	if err = json.Unmarshal(content, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.ErrorDetail != state.ErrorDetail || saved.ErrorStage != "apply" {
		t.Fatalf("snapshot: %+v", saved)
	}
	p := publicationFor("42", `{}`)
	p.Authorization = &Authorization{Revision: "43", OfflineTolerance: 60, LedgerGeneration: m.policies.Report()["generation"].(string), Configurations: map[string][]AuthorizedInbound{"42": {}}}
	state, err = m.Apply(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if state.Error != "" || state.ErrorDetail != "" || state.ErrorStage != "" {
		t.Fatalf("stale diagnosis: %+v", state)
	}
}

func TestValidateReturnsSafeDiagnosis(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "state.json"))
	defer m.Close()
	config := `{"inbounds":[{"tag":"tls-inbound","port":443,"protocol":"http","settings":{},"streamSettings":{"security":"tls","tlsSettings":{"certificates":[{"certificateFile":"/missing/private/server.pem","keyFile":"/missing/private/server.key"}]}}}]}`
	data, err := json.Marshal(publicationFor("42", config))
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	m.handleValidate(response, httptest.NewRequest(http.MethodPost, "/api/v1/xray/validate", bytes.NewReader(data)))
	var result struct {
		Valid  bool   `json:"valid"`
		Code   string `json:"error_code"`
		Detail string `json:"detail"`
	}
	if err = json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Valid || result.Code != "cert_file_missing" || !strings.Contains(result.Detail, "server.pem") || strings.Contains(result.Detail, "/missing/") {
		t.Fatalf("validation diagnosis: %+v", result)
	}
}
