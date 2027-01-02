// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

package config

import (
	"errors"
	"testing"
)

func TestValidateServerURL_SEC22(t *testing.T) {
	allowed := []string{
		"http://127.0.0.1:8080",
		"http://localhost:8080",
		"http://[::1]:8080",
		"http://10.0.0.5:8080",
		"http://172.16.0.10:8080",
		"http://172.31.255.254:8080",
		"http://192.168.1.50:8080",
		"http://zimaos:8080",
		"http://portal-lan:8080",
		"https://portal.example.com",
		"https://8.8.8.8:8443",
		"https://family.techsharevn.com",
	}
	for _, raw := range allowed {
		if _, err := ValidateServerURL(raw); err != nil {
			t.Errorf("expected allowed URL %q, got error: %v", raw, err)
		}
	}

	tlsRequired := []string{
		"http://portal.example.com",
		"http://8.8.8.8:8080",
		"http://1.1.1.1",
		"http://172.15.0.1:8080",
		"http://172.32.0.1:8080",
		"http://192.169.1.1:8080",
		"http://100.64.0.1:8080",
		"http://169.254.169.254",
		"http://2130706433:8080",   // integer-obfuscated IP
		"http://0x7f000001:8080",   // hex-obfuscated IP
		"http://myhost.local:8080", // multi-label non-TLS
		"http://[2001:db8::1]:8080",
	}
	for _, raw := range tlsRequired {
		_, err := ValidateServerURL(raw)
		if !errors.Is(err, ErrTLSRequired) {
			t.Errorf("expected ErrTLSRequired for %q, got: %v", raw, err)
		}
	}
}

func TestValidateWebSocketURL_RejectsQueryAndPublicPlaintext(t *testing.T) {
	if _, err := ValidateWebSocketURL("wss://portal.example.com/ws/agent?token=fmp_ag_secret"); !errors.Is(err, ErrInvalidURL) {
		t.Fatalf("expected query token URL rejection, got: %v", err)
	}
	if _, err := ValidateWebSocketURL("ws://portal.example.com/ws/agent"); !errors.Is(err, ErrTLSRequired) {
		t.Fatalf("expected ErrTLSRequired for public ws://, got: %v", err)
	}
	if _, err := ValidateWebSocketURL("ws://192.168.1.10:8080/ws/agent"); err != nil {
		t.Fatalf("expected LAN ws:// allowed, got: %v", err)
	}
	if _, err := ValidateWebSocketURL("wss://portal.example.com/ws/agent"); err != nil {
		t.Fatalf("expected public wss:// allowed, got: %v", err)
	}
}

func TestValidateServerURL_RejectsQueryAndFragment_MED02(t *testing.T) {
	rejected := []string{
		"https://portal.example.com?foo=bar",
		"https://portal.example.com/path?token=abc",
		"http://192.168.1.10:8080?x=1",
		"https://portal.example.com#section",
		"http://127.0.0.1:8080/#frag",
		"wss://portal.example.com/ws/agent#frag",
	}
	for _, raw := range rejected {
		var err error
		if raw[0] == 'w' {
			_, err = ValidateWebSocketURL(raw)
		} else {
			_, err = ValidateServerURL(raw)
		}
		if !errors.Is(err, ErrInvalidURL) {
			t.Errorf("expected ErrInvalidURL for %q, got: %v", raw, err)
		}
	}
}

func TestBuildWebSocketURL(t *testing.T) {
	got, err := BuildWebSocketURL("https://portal.example.com:8443", "/ws/agent")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "wss://portal.example.com:8443/ws/agent" {
		t.Fatalf("unexpected ws url: %s", got)
	}

	gotLAN, err := BuildWebSocketURL("http://192.168.1.5:8080", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotLAN != "ws://192.168.1.5:8080/ws/agent" {
		t.Fatalf("unexpected lan ws url: %s", gotLAN)
	}
}

func TestNewTLSConfigNeverSkipsVerify(t *testing.T) {
	tc := NewTLSConfig()
	if tc.InsecureSkipVerify {
		t.Fatal("SEC-22 violation: InsecureSkipVerify must never be true")
	}
}

func TestSaveAndLoadConfig(t *testing.T) {
	dir := t.TempDir()
	in := DefaultConfig()
	in.ServerURL = "https://portal.example.com"
	in.EndpointID = "ep_123"
	in.ChildID = "chd_456"

	if err := Save(dir, in); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	out, err := Load(dir)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if out.ServerURL != in.ServerURL || out.EndpointID != in.EndpointID || out.ChildID != in.ChildID {
		t.Fatalf("config roundtrip mismatch: got %+v want %+v", out, in)
	}
	if out.GitHubRepo != DefaultGitHubRepo || !out.IsAutoUpdateEnabled() || out.AutoUpdateIntervalHours != DefaultAutoUpdateHours {
		t.Fatalf("unexpected OTA defaults: %+v", out)
	}
}

func TestValidateGitHubRepoAndAutoUpdateBounds(t *testing.T) {
	if err := ValidateGitHubRepo("vitinhthanhphat-png/family-mcp-portal"); err != nil {
		t.Fatalf("expected valid repo, got %v", err)
	}
	for _, bad := range []string{"", "onlyowner", "../evil/repo", "a/b/c", "bad repo/name", "a/.."} {
		if err := ValidateGitHubRepo(bad); !errors.Is(err, ErrInvalidGitHubRepo) {
			t.Errorf("expected ErrInvalidGitHubRepo for %q, got %v", bad, err)
		}
	}

	disabled := false
	cfg := DefaultConfig()
	cfg.AutoUpdateEnabled = &disabled
	cfg.AutoUpdateIntervalHours = 999
	cfg.ApplyDefaults()
	if cfg.IsAutoUpdateEnabled() {
		t.Fatal("expected IsAutoUpdateEnabled() == false")
	}
	if cfg.AutoUpdateIntervalHours != 168 {
		t.Fatalf("expected interval clamped to 168, got %d", cfg.AutoUpdateIntervalHours)
	}
	cfg.AutoUpdateIntervalHours = 0
	cfg.ApplyDefaults()
	if cfg.AutoUpdateIntervalHours != DefaultAutoUpdateHours {
		t.Fatalf("expected interval default %d, got %d", DefaultAutoUpdateHours, cfg.AutoUpdateIntervalHours)
	}
}

func TestResolveDataDirSecure_IgnoresEnvWhenElevated(t *testing.T) {
	poisonDir := t.TempDir()
	explicitDir := t.TempDir()
	t.Setenv(EnvDataDir, poisonDir)

	// Unprivileged caller still honors FMP_AGENT_DATA_DIR for tests/dev.
	if got := ResolveDataDirSecure("", false); got != poisonDir {
		t.Fatalf("expected unprivileged ResolveDataDirSecure to return env %q, got %q", poisonDir, got)
	}
	// Elevated/SYSTEM caller MUST ignore FMP_AGENT_DATA_DIR completely.
	if got := ResolveDataDirSecure("", true); got == poisonDir {
		t.Fatalf("SECURITY VIOLATION: elevated ResolveDataDirSecure honored FMP_AGENT_DATA_DIR=%q", poisonDir)
	}
	// Explicit --data-dir override still wins.
	if got := ResolveDataDirSecure(explicitDir, true); got != explicitDir {
		t.Fatalf("expected explicit override %q, got %q", explicitDir, got)
	}
}
