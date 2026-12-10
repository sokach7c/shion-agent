package xray

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unicode"

	"github.com/sokach7c/shion-agent/internal/logging"
)

var diagnosticPort = regexp.MustCompile(`:([0-9]{1,5})\b`)
var diagnosticCategory = regexp.MustCompile(`(?:geodata_category_missing:\s*|(?i:(?:country|category|list)\s*(?:[:=]|not\s+found\s*[:=]?)\s*))["']?([A-Za-z0-9_@.-]{1,80})`)
var diagnosticQuotedCategory = regexp.MustCompile(`(?i:(?:country|category|list)\s+(?:code\s+)?["']([A-Za-z0-9_@.-]{1,80})["']\s+not\s+found)`)
var diagnosticUUID = regexp.MustCompile(`(?i)\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b`)

func extractCategory(text string) string {
	for _, re := range []*regexp.Regexp{diagnosticCategory, diagnosticQuotedCategory} {
		if match := re.FindStringSubmatch(text); match != nil {
			switch strings.ToLower(match[1]) {
			case "not", "in", "from", "is", "for", "of", "the":
				continue
			}
			return match[1]
		}
	}
	return ""
}

func configurationErrorCode(err error, fallback string) string {
	if err == nil {
		return fallback
	}
	text := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, syscall.EADDRINUSE) || strings.Contains(text, "address already in use"):
		return "port_in_use"
	case errors.Is(err, syscall.EADDRNOTAVAIL) || strings.Contains(text, "cannot assign requested address"):
		return "listen_address_invalid"
	}
	var op *net.OpError
	if (errors.As(err, &op) && (op.Op == "listen" || op.Op == "bind") || strings.Contains(text, "bind:") || strings.Contains(text, "listen") && diagnosticPort.MatchString(text)) && (errors.Is(err, syscall.EACCES) || strings.Contains(text, "permission denied")) {
		return "port_permission_denied"
	}
	var path *os.PathError
	if errors.Is(err, os.ErrNotExist) && errors.As(err, &path) {
		switch filepath.Base(path.Path) {
		case "geoip.dat":
			return "geoip_missing"
		case "geosite.dat":
			return "geosite_missing"
		}
		switch strings.ToLower(filepath.Ext(path.Path)) {
		case ".pem", ".crt", ".key":
			return "cert_file_missing"
		}
	}
	for _, code := range []string{"geodata_category_missing", "geodata_source_missing", "geoip_missing", "geosite_missing"} {
		if strings.Contains(text, code) {
			return code
		}
	}
	if strings.Contains(text, "list not found") || strings.Contains(text, "country not found") {
		return "geodata_category_missing"
	}
	if strings.Contains(text, "tls:") || strings.Contains(text, "x509:") || strings.Contains(text, "failed to parse certificate") || strings.Contains(text, "failed to parse private key") || strings.Contains(text, "failed to parse key") || strings.Contains(text, "private key does not match") {
		return "cert_invalid"
	}
	return fallback
}

// Only code-specific locating data crosses the API boundary; never return raw config errors.
func configurationErrorDetail(err error) string {
	if err == nil {
		return ""
	}
	code := configurationErrorCode(err, "")
	detail := "配置操作失败，请检查 Agent 日志"
	switch code {
	case "port_in_use", "port_permission_denied", "listen_address_invalid":
		detail = map[string]string{"port_in_use": "监听端口已被占用", "port_permission_denied": "没有监听端口的权限", "listen_address_invalid": "监听地址未分配给当前节点"}[code]
		if port := diagnosticPort.FindString(err.Error()); port != "" {
			detail += "（端口 " + port + "）"
		}
	case "cert_file_missing":
		var path *os.PathError
		if errors.As(err, &path) {
			detail = "证书文件不存在：" + filepath.Base(path.Path)
		}
	case "cert_invalid":
		detail = "TLS 证书或私钥无法解析，或证书与私钥不匹配"
	case "geoip_missing":
		detail = "缺少 geoip.dat"
	case "geosite_missing":
		detail = "缺少 geosite.dat"
	case "geodata_source_missing":
		detail = "所需 GEO 数据未配置下载来源"
	case "geodata_category_missing":
		detail = "GEO 数据缺少引用的分类"
		if cat := extractCategory(err.Error()); cat != "" {
			detail += "：" + cat
		}
	}
	detail = diagnosticUUID.ReplaceAllString(logging.Redact(detail), "[redacted]")
	detail = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, detail)
	runes := []rune(strings.Join(strings.Fields(detail), " "))
	if len(runes) > 200 {
		runes = runes[:200]
	}
	return string(runes)
}
