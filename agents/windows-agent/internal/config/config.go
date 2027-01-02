// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

// Package config handles non-secret agent configuration, filesystem paths,
// and strict SEC-22 transport URL/TLS validation.
package config

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

const (
	DefaultWindowsDataDir  = `C:\ProgramData\FamilyMCP`
	DefaultPipeName        = `\\.\pipe\FamilyMCP-Agent-IPC-v1`
	DefaultWSPath          = "/ws/agent"
	DefaultTimezone        = "Asia/Ho_Chi_Minh"
	DefaultHeartbeatSec    = 30
	DefaultIdleSec         = 120
	DefaultGitHubRepo      = "vitinhthanhphat-png/family-mcp-portal"
	DefaultAutoUpdateHours = 6
	EnvDataDir             = "FMP_AGENT_DATA_DIR"
)

var (
	// ErrInvalidURL indicates a malformed or unsupported server/WebSocket URL.
	ErrInvalidURL = errors.New("invalid server url")
	// ErrTLSRequired indicates plaintext HTTP/WS was requested for a non-LAN/non-loopback host (SEC-22).
	ErrTLSRequired = errors.New("tls required (https/wss) for public or non-lan hosts")
	// ErrInvalidGitHubRepo indicates a malformed owner/repo string for OTA updates.
	ErrInvalidGitHubRepo = errors.New("invalid github repo (expected owner/repo)")
	// ErrUnsafeConfigPath indicates a symlink or NTFS reparse point on dataDir or config.json.
	ErrUnsafeConfigPath = errors.New("unsafe config path (symlink or reparse point rejected)")

	githubRepoRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
)

// AgentConfig holds non-secret operational settings stored in config.json.
// The agent token (fmp_ag_*) is NEVER stored in AgentConfig; it is encrypted via DPAPI in credentials.dpapi.
type AgentConfig struct {
	ServerURL               string `json:"server_url"`
	EndpointID              string `json:"endpoint_id"`
	ChildID                 string `json:"child_id"`
	WSPath                  string `json:"ws_path"`
	ProtocolVersion         int    `json:"protocol_version"`
	HeartbeatIntervalSec    int    `json:"heartbeat_interval_sec"`
	IdleThresholdSec        int    `json:"idle_threshold_sec"`
	Timezone                string `json:"timezone"`
	PipeName                string `json:"pipe_name"`
	GitHubRepo              string `json:"github_repo,omitempty"`
	AutoUpdateEnabled       *bool  `json:"auto_update_enabled,omitempty"`
	AutoUpdateIntervalHours int    `json:"auto_update_interval_hours,omitempty"`
}

// IsAutoUpdateEnabled returns true unless auto_update_enabled is explicitly set to false.
func (c AgentConfig) IsAutoUpdateEnabled() bool {
	if c.AutoUpdateEnabled == nil {
		return true
	}
	return *c.AutoUpdateEnabled
}

// ValidateGitHubRepo validates an "owner/repo" string against path traversal and unexpected characters.
func ValidateGitHubRepo(repo string) error {
	cleaned := strings.TrimSpace(repo)
	if cleaned == "" || strings.Contains(cleaned, "..") || !githubRepoRE.MatchString(cleaned) {
		return fmt.Errorf("%w: %q", ErrInvalidGitHubRepo, repo)
	}
	return nil
}

// DefaultConfig returns sane defaults for a newly paired Windows agent.
func DefaultConfig() AgentConfig {
	autoUpd := true
	return AgentConfig{
		WSPath:                  DefaultWSPath,
		ProtocolVersion:         1,
		HeartbeatIntervalSec:    DefaultHeartbeatSec,
		IdleThresholdSec:        DefaultIdleSec,
		Timezone:                DefaultTimezone,
		PipeName:                DefaultPipeName,
		GitHubRepo:              DefaultGitHubRepo,
		AutoUpdateEnabled:       &autoUpd,
		AutoUpdateIntervalHours: DefaultAutoUpdateHours,
	}
}

// ResolveDataDir determines the agent state directory, honoring FMP_AGENT_DATA_DIR for tests/dev.
func ResolveDataDir(override string) string {
	return ResolveDataDirSecure(override, false)
}

// ResolveDataDirSecure determines the agent state directory. When elevatedOrSystem is true
// (Administrator or NT AUTHORITY\SYSTEM), FMP_AGENT_DATA_DIR is strictly ignored to prevent
// local privilege escalation via user-level environment poisoning.
func ResolveDataDirSecure(override string, elevatedOrSystem bool) string {
	if trimmed := strings.TrimSpace(override); trimmed != "" {
		return trimmed
	}
	if !elevatedOrSystem {
		if env := strings.TrimSpace(os.Getenv(EnvDataDir)); env != "" {
			return env
		}
	}
	if runtime.GOOS == "windows" {
		return DefaultWindowsDataDir
	}
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Join(dir, "FamilyMCP")
	}
	return filepath.Join(os.TempDir(), "FamilyMCP")
}

// ConfigPath returns the path to config.json inside dataDir.
func ConfigPath(dataDir string) string {
	return filepath.Join(dataDir, "config.json")
}

// CredentialsPath returns the path to DPAPI-protected credentials.dpapi inside dataDir.
func CredentialsPath(dataDir string) string {
	return filepath.Join(dataDir, "credentials.dpapi")
}

// StatePath returns the path to the HMAC-authenticated offline state cache inside dataDir.
func StatePath(dataDir string) string {
	return filepath.Join(dataDir, "state.bin")
}

// Load reads and validates AgentConfig from dataDir/config.json.
func Load(dataDir string) (AgentConfig, error) {
	cfg := DefaultConfig()
	cfgPath := ConfigPath(dataDir)
	if isSymlinkOrReparse(dataDir) || isSymlinkOrReparse(cfgPath) {
		return cfg, ErrUnsafeConfigPath
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config.json: %w", err)
	}
	cfg.ApplyDefaults()
	if cfg.ServerURL != "" {
		if _, err := ValidateServerURL(cfg.ServerURL); err != nil {
			return cfg, err
		}
	}
	if err := ValidateGitHubRepo(cfg.GitHubRepo); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// Save writes AgentConfig atomically to dataDir/config.json.
func Save(dataDir string, cfg AgentConfig) error {
	cfg.ApplyDefaults()
	if cfg.ServerURL != "" {
		if _, err := ValidateServerURL(cfg.ServerURL); err != nil {
			return err
		}
	}
	if err := ValidateGitHubRepo(cfg.GitHubRepo); err != nil {
		return err
	}
	if isSymlinkOrReparse(dataDir) || isSymlinkOrReparse(ConfigPath(dataDir)) {
		return ErrUnsafeConfigPath
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	dst := ConfigPath(dataDir)
	tmpFile, err := os.CreateTemp(dataDir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	tmp := tmpFile.Name()
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("sync temp config: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close temp config: %w", err)
	}
	_ = os.Chmod(tmp, 0o600)
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit config: %w", err)
	}
	return nil
}

// ApplyDefaults fills missing optional fields on cfg.
func (c *AgentConfig) ApplyDefaults() {
	if strings.TrimSpace(c.WSPath) == "" {
		c.WSPath = DefaultWSPath
	}
	if c.ProtocolVersion <= 0 {
		c.ProtocolVersion = 1
	}
	if c.HeartbeatIntervalSec < 5 {
		c.HeartbeatIntervalSec = DefaultHeartbeatSec
	}
	if c.IdleThresholdSec < 15 {
		c.IdleThresholdSec = DefaultIdleSec
	}
	if strings.TrimSpace(c.Timezone) == "" {
		c.Timezone = DefaultTimezone
	}
	if strings.TrimSpace(c.PipeName) == "" {
		c.PipeName = DefaultPipeName
	}
	if strings.TrimSpace(c.GitHubRepo) == "" {
		c.GitHubRepo = DefaultGitHubRepo
	}
	if c.AutoUpdateIntervalHours <= 0 {
		c.AutoUpdateIntervalHours = DefaultAutoUpdateHours
	} else if c.AutoUpdateIntervalHours > 168 {
		c.AutoUpdateIntervalHours = 168
	}
}

// NewTLSConfig constructs the strict TLS configuration required by SEC-22.
// InsecureSkipVerify is NEVER enabled.
func NewTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: false,
	}
}

// ValidateServerURL enforces SEC-22 for HTTP(S) portal URLs:
//   - https:// is allowed for any valid host.
//   - http:// is allowed ONLY for RFC1918 LAN IPs (10/8, 172.16/12, 192.168/16),
//     loopback (127.0.0.0/8, ::1, localhost), or single-label local test hostnames.
//   - Userinfo credentials and query strings are rejected.
func ValidateServerURL(raw string) (*url.URL, error) {
	return validateURLWithSchemes(raw, "http", "https")
}

// ValidateWebSocketURL enforces SEC-22 for WS(S) agent URLs:
//   - wss:// is allowed for any valid host.
//   - ws:// is allowed ONLY for RFC1918 LAN IPs, loopback, or single-label local hostnames.
//   - Query strings (such as ?token=...) are strictly rejected per SEC-22.
func ValidateWebSocketURL(raw string) (*url.URL, error) {
	u, err := validateURLWithSchemes(raw, "ws", "wss")
	if err != nil {
		return nil, err
	}
	if u.RawQuery != "" {
		return nil, fmt.Errorf("%w: query parameters are forbidden on agent websocket url", ErrInvalidURL)
	}
	return u, nil
}

// BuildWebSocketURL derives a validated ws:// or wss:// URL from a base portal HTTP(S) URL and wsPath.
func BuildWebSocketURL(serverURL, wsPath string) (string, error) {
	u, err := ValidateServerURL(serverURL)
	if err != nil {
		return "", err
	}
	wsScheme := "wss"
	if strings.EqualFold(u.Scheme, "http") {
		wsScheme = "ws"
	}
	path := strings.TrimSpace(wsPath)
	if path == "" {
		path = DefaultWSPath
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	// Strip any query/fragment so tokens can never leak into URLs.
	wsURL := &url.URL{
		Scheme: wsScheme,
		Host:   u.Host,
		Path:   path,
	}
	if _, err := ValidateWebSocketURL(wsURL.String()); err != nil {
		return "", err
	}
	return wsURL.String(), nil
}

func validateURLWithSchemes(raw, plainScheme, tlsScheme string) (*url.URL, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return nil, fmt.Errorf("%w: empty url", ErrInvalidURL)
	}
	u, err := url.Parse(cleaned)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidURL, err)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: embedded userinfo is not allowed", ErrInvalidURL)
	}
	if u.RawQuery != "" {
		return nil, fmt.Errorf("%w: query parameters are not allowed", ErrInvalidURL)
	}
	if u.Fragment != "" {
		return nil, fmt.Errorf("%w: url fragments are not allowed", ErrInvalidURL)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("%w: missing host", ErrInvalidURL)
	}

	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case tlsScheme:
		return u, nil
	case plainScheme:
		if !IsPlaintextAllowedHost(host) {
			return nil, fmt.Errorf("%w: host %q requires %s://", ErrTLSRequired, host, tlsScheme)
		}
		return u, nil
	default:
		return nil, fmt.Errorf("%w: unsupported scheme %q", ErrInvalidURL, u.Scheme)
	}
}

// IsPlaintextAllowedHost reports whether host is eligible for plaintext http:// or ws://
// under SEC-22: RFC1918 LAN IPv4, loopback IP, "localhost", or a non-numeric single-label LAN host.
func IsPlaintextAllowedHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsLoopback() {
			return true
		}
		return isRFC1918IPv4(ip)
	}
	// Reject any IPv6 literal with colons or FQDN containing dots.
	if strings.ContainsAny(h, ".:/") {
		return false
	}
	return isValidSingleLabelHost(h)
}

func isRFC1918IPv4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	switch {
	case v4[0] == 10:
		return true
	case v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31:
		return true
	case v4[0] == 192 && v4[1] == 168:
		return true
	default:
		return false
	}
}

func isValidSingleLabelHost(label string) bool {
	if len(label) == 0 || len(label) > 63 {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	// Reject pure decimal or 0x-prefixed hex strings that could obfuscate public IPv4 addresses.
	allDigits := true
	for i := 0; i < len(label); i++ {
		c := label[i]
		isDigit := c >= '0' && c <= '9'
		isAlpha := c >= 'a' && c <= 'z'
		if !isDigit && !isAlpha && c != '-' {
			return false
		}
		if !isDigit {
			allDigits = false
		}
	}
	if allDigits {
		return false
	}
	if strings.HasPrefix(label, "0x") {
		return false
	}
	return true
}
