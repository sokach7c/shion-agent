package config

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/sokach7c/shion-agent/internal/fsutil"
	"github.com/sokach7c/shion-agent/internal/securechan"
	"gopkg.in/yaml.v3"
)

const (
	DefaultPath        = "/etc/shion-agent/config.yml"
	DefaultLogPath     = "/var/log/shion-agent/shion-agent.log"
	DefaultListenPort  = "23889"
	DefaultStateDir    = "/var/lib/shion-agent"
	ConnectionModeAuto = "auto"
	// LegacyAssetDir held GEO data and fake-site content before state_dir; read only for migration.
	LegacyAssetDir = "/etc/shion-agent"
)

// DefaultCertificatePaths are the directories controller certificate deployments may write into.
// The first two are the controller defaults for managed and website certificates.
var DefaultCertificatePaths = []string{
	"/etc/shion-agent/certs",
	"/etc/shion-agent/website-certificates",
	"/etc/ssl",
	"/etc/nginx",
	"/etc/caddy",
	"/etc/haproxy",
	"/usr/local/etc",
}

// Config is loaded from YAML only and is immutable at runtime.
type Config struct {
	MasterURL       string `yaml:"master_url"`
	MigrationID     string `yaml:"master_migration_id,omitempty"`
	Token           string `yaml:"token"`
	ConnectionMode  string `yaml:"connection_mode"`
	ListenPort      string `yaml:"listen_port"`
	MasterPublicKey string `yaml:"master_public_key"`
	LogPath         string `yaml:"log_path"`
	LogLevel        string `yaml:"log_level"`
	HidePortOnWS    *bool  `yaml:"hide_port_on_ws"`
	// ToolsEnabled gates every controller-dispatched shell execution: tool scripts and
	// certificate post-deployment commands. File deployment itself is unaffected.
	ToolsEnabled *bool `yaml:"tools_enabled"`
	// StateDir holds all mutable Agent state (Xray snapshot and ledger, GEO data, managed operations).
	StateDir string `yaml:"state_dir"`
	// CertificatePaths replaces DefaultCertificatePaths when set; deployments outside them are rejected.
	CertificatePaths []string `yaml:"certificate_paths"`
}

// Paths are the state locations derived from StateDir.
type Paths struct {
	State      string
	XrayState  string
	Geodata    string
	Managed    string
	Tools      string
	InstanceID string
}

func (c *Config) Paths() Paths {
	root := c.StateDir
	if root == "" {
		root = DefaultStateDir
	}
	return Paths{
		State:      root,
		XrayState:  filepath.Join(root, "xray", "state.json"),
		Geodata:    filepath.Join(root, "geodata"),
		Managed:    filepath.Join(root, "managed"),
		Tools:      filepath.Join(root, "tools"),
		InstanceID: filepath.Join(root, "instance-id"),
	}
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("invalid YAML configuration")
	}
	return &cfg, nil
}

func (c *Config) ApplyDefaults() {
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	if c.ConnectionMode == "" {
		c.ConnectionMode = ConnectionModeAuto
	}
	if c.ListenPort == "" {
		c.ListenPort = DefaultListenPort
	}
	if c.LogPath == "" {
		c.LogPath = DefaultLogPath
	}
	if c.HidePortOnWS == nil {
		value := true
		c.HidePortOnWS = &value
	}
	if c.ToolsEnabled == nil {
		value := true
		c.ToolsEnabled = &value
	}
	if c.StateDir == "" {
		c.StateDir = DefaultStateDir
	}
	if len(c.CertificatePaths) == 0 {
		c.CertificatePaths = slices.Clone(DefaultCertificatePaths)
	}
}

// cleanAbsolute accepts canonical absolute paths other than the filesystem root.
func cleanAbsolute(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/"
}

func (c *Config) Validate() error {
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("log_level must be debug, info, warn or error")
	}
	switch c.ConnectionMode {
	case "auto", "websocket", "http", "pull":
	default:
		return fmt.Errorf("connection_mode must be auto, websocket, http or pull")
	}
	port, err := strconv.Atoi(c.ListenPort)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("listen_port must be between 1 and 65535")
	}
	if c.MasterURL != "" && !ValidMasterURL(c.MasterURL) {
		return fmt.Errorf("invalid master_url")
	}
	if c.MasterPublicKey != "" {
		if _, err := securechan.ParsePublicKey(c.MasterPublicKey); err != nil {
			return fmt.Errorf("invalid master_public_key")
		}
	}
	if c.StateDir != "" && !cleanAbsolute(c.StateDir) {
		return fmt.Errorf("state_dir must be a clean absolute path other than /")
	}
	for _, path := range c.CertificatePaths {
		if !cleanAbsolute(path) {
			return fmt.Errorf("certificate_paths entries must be clean absolute paths other than /")
		}
	}
	return nil
}

func ValidMasterURL(value string) bool {
	u, err := url.Parse(value)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if strings.ContainsAny(value, "\r\n\t ") {
		return false
	}
	if u.Port() != "" {
		n, err := strconv.Atoi(u.Port())
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	return true
}

// FileMu serializes local configuration edits. Only the requested root key is
// updated; CLI overrides and unrelated YAML keys are never written back.
var FileMu sync.Mutex

func updateFields(path string, fields map[string]string, expected string) error {
	if path == "" {
		return fmt.Errorf("a YAML configuration file is required")
	}
	for key := range fields {
		if key != "master_url" && key != "master_migration_id" {
			return fmt.Errorf("unsupported configuration field")
		}
	}
	FileMu.Lock()
	defer FileMu.Unlock()
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return fmt.Errorf("configuration lock unavailable")
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("configuration is being edited; retry later")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)

	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("invalid YAML configuration")
	}
	if len(document.Content) == 0 {
		document.Kind = yaml.DocumentNode
		document.Content = []*yaml.Node{{Kind: yaml.MappingNode}}
	}
	root := document.Content[0]
	if root.Kind != yaml.MappingNode {
		return fmt.Errorf("configuration must be a YAML mapping")
	}
	if expected != "" {
		var current Config
		if yaml.Unmarshal(data, &current) != nil || URLDigest(current.MasterURL) != expected {
			return fmt.Errorf("configuration changed")
		}
	}
	for key, value := range fields {
		found := false
		for i := 0; i < len(root.Content); i += 2 {
			if root.Content[i].Value == key {
				root.Content[i+1].Kind = yaml.ScalarNode
				root.Content[i+1].Tag, root.Content[i+1].Value = "!!str", value
				root.Content[i+1].Content = nil
				found = true
				break
			}
		}
		if !found {
			root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value})
		}
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return err
	}
	return fsutil.WriteAtomic(path, ".shion-agent-*.yaml", encoded, 0600)
}
