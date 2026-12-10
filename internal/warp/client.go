// client.go — Cloudflare WARP API HTTP client。
//
// Client calls the Cloudflare client registration API directly, without the wgcf
// binary. The API requires the `CF-Client-Version: a-6.30-3596` header.
//
// Endpoints:
//   - Register: POST /reg (register a new WARP device)
//   - GetConfig: GET /reg/{device_id} (full WireGuard peer configuration)
//   - UpdateLicense: PUT /reg/{device_id}/account (upgrade to WARP+)
//   - Delete: DELETE /reg/{device_id} (unregister the device)

package warp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

const (
	warpAPIBase   = "https://api.cloudflareclient.com/v0a4005"
	warpClientVer = "a-6.30-3596"
)

var defaultHTTPClient = &http.Client{Transport: &http.Transport{Proxy: nil, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 20 * time.Second, IdleConnTimeout: 30 * time.Second}, Timeout: 30 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}

// RegisterResp holds the registration response fields the Agent uses.
type RegisterResp struct {
	ID      string `json:"id"`    // device_id
	Token   string `json:"token"` // access_token
	Account struct {
		License     string `json:"license"`
		AccountType string `json:"account_type"`
	} `json:"account"`
	Config struct {
		ClientID  string `json:"client_id"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
		Peers []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				Host string `json:"host"`
			} `json:"endpoint"`
		} `json:"peers"`
	} `json:"config"`
}

// Register registers a new WARP device for publicKey. Cloudflare assigns the
// IPv4/IPv6 addresses, the peer and the client_id.
func (s *Service) Register(ctx context.Context, publicKey string) (*RegisterResp, error) {
	hostname, _ := os.Hostname()
	body, _ := json.Marshal(map[string]any{
		"key":   publicKey,
		"tos":   time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"type":  "PC",
		"model": "shion-agent",
		"name":  hostname,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, warpAPIBase+"/reg", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("CF-Client-Version", warpClientVer)
	req.Header.Set("Content-Type", "application/json")

	respBody, err := s.doRequest(req)
	if err != nil {
		return nil, err
	}
	var out RegisterResp
	if err := json.Unmarshal(respBody, &out); err != nil {
		return nil, fmt.Errorf("decode register response: %w", err)
	}
	if out.ID == "" || out.Token == "" {
		return nil, errors.New("warp register: missing id or token in response")
	}
	return &out, nil
}

// GetConfig fetches the registered device's full configuration, refreshing peer data.
func (s *Service) GetConfig(ctx context.Context, deviceID, accessToken string) (*RegisterResp, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("%s/reg/%s", warpAPIBase, deviceID), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("CF-Client-Version", warpClientVer)

	respBody, err := s.doRequest(req)
	if err != nil {
		return nil, err
	}
	var out RegisterResp
	if err := json.Unmarshal(respBody, &out); err != nil {
		return nil, fmt.Errorf("decode config response: %w", err)
	}
	return &out, nil
}

// UpdateLicense upgrades to WARP+ with a license from the 1.1.1.1 app. Cloudflare
// may change the peer or quota afterwards, so callers refresh with GetConfig.
func (s *Service) UpdateLicense(ctx context.Context, deviceID, accessToken, license string) error {
	body, _ := json.Marshal(map[string]string{"license": license})
	req, err := http.NewRequestWithContext(ctx, http.MethodPut,
		fmt.Sprintf("%s/reg/%s/account", warpAPIBase, deviceID), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("CF-Client-Version", warpClientVer)

	if _, err := s.doRequest(req); err != nil {
		return err
	}
	return nil
}

// Delete unregisters the device; its device_id cannot be reused and a new Register is required.
func (s *Service) Delete(ctx context.Context, deviceID, accessToken string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete,
		fmt.Sprintf("%s/reg/%s", warpAPIBase, deviceID), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("CF-Client-Version", warpClientVer)

	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// 204 is expected; 404 means the device is already gone, which also succeeds.
	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNotFound {
		return nil
	}
	return APIError{Status: resp.StatusCode}
}

func (s *Service) doRequest(req *http.Request) ([]byte, error) {
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024+1))
	if err != nil {
		return nil, err
	}
	if len(body) > 1024*1024 {
		return nil, fmt.Errorf("warp response too large")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, APIError{Status: resp.StatusCode}
	}
	return body, nil
}

// APIError carries only the HTTP status, never the Cloudflare response body.
type APIError struct{ Status int }

func (e APIError) Error() string { return fmt.Sprintf("warp API returned status %d", e.Status) }

func (e APIError) HTTPStatusCode() int { return e.Status }
