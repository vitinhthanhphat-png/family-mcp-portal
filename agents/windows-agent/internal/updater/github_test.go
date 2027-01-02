// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateDownloadURL(t *testing.T) {
	okURLs := []string{
		"https://api.github.com/repos/vitinhthanhphat-png/family-mcp-portal/releases/latest",
		"https://github.com/vitinhthanhphat-png/family-mcp-portal/releases/download/v0.3.2/fmp-agent-windows-amd64.exe",
		"https://objects.githubusercontent.com/github-production-release-asset/123",
		"https://release-assets.githubusercontent.com/abc",
	}
	for _, u := range okURLs {
		if _, err := ValidateDownloadURL(u); err != nil {
			t.Errorf("expected allowed URL %q, got %v", u, err)
		}
	}

	badURLs := []string{
		"",
		"http://github.com/owner/repo/releases/download/v0.3.2/a.exe",
		"http://api.github.com/repos/a/b/releases/latest",
		"https://evil.example.com/a.exe",
		"https://github.com.evil.com/a.exe",
		"https://user:pass@github.com/a.exe",
		"https://127.0.0.1/a.exe",
		"https://codeload.github.com/a/b/tar.gz/v1",
		"https://github.com:8443/a.exe",
	}
	for _, u := range badURLs {
		if _, err := ValidateDownloadURL(u); !errors.Is(err, ErrDisallowedHost) {
			t.Errorf("expected ErrDisallowedHost for %q, got %v", u, err)
		}
	}
}

func TestClientRedirectBlocksDisallowedHost(t *testing.T) {
	cli, err := NewClient(DefaultGitHubRepo)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example.com/malware.exe", http.StatusFound)
	}))
	defer srv.Close()

	cli.allowTestHost = false
	cli.apiBaseURL = srv.URL
	// Even CheckLatest rejects non-allowlisted base URL before hitting network.
	if _, err := cli.CheckLatest(context.Background(), "0.3.1"); !errors.Is(err, ErrDisallowedHost) {
		t.Fatalf("expected ErrDisallowedHost on non-GitHub base URL, got %v", err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://evil.example.com/malware.exe", nil)
	if err := cli.checkRedirect(req, []*http.Request{{}}); !errors.Is(err, ErrDisallowedHost) {
		t.Fatalf("expected checkRedirect to reject evil host, got %v", err)
	}
	if err := cli.checkRedirect(req, make([]*http.Request, MaxRedirects)); !errors.Is(err, ErrDisallowedHost) {
		t.Fatalf("expected checkRedirect to reject > MaxRedirects, got %v", err)
	}

	// Cross-repo github.com asset path must be rejected even on allowlisted host.
	if _, err := cli.validateReleaseAssetURL("https://github.com/attacker/evil/releases/download/v9.9.9/fmp-agent-windows-amd64.exe"); !errors.Is(err, ErrDisallowedHost) {
		t.Fatalf("expected validateReleaseAssetURL to reject foreign repo path, got %v", err)
	}
	if _, err := cli.validateReleaseAssetURL("https://github.com/" + DefaultGitHubRepo + "/releases/download/v0.3.2/fmp-agent-windows-amd64.exe"); err != nil {
		t.Fatalf("expected validateReleaseAssetURL to allow official repo path, got %v", err)
	}
	// Cross-host redirect must strip Authorization and Cookie headers.
	origReq, _ := http.NewRequest(http.MethodGet, "https://api.github.com/repos/a/b/releases/latest", nil)
	nextReq, _ := http.NewRequest(http.MethodGet, "https://objects.githubusercontent.com/asset/1", nil)
	nextReq.Header.Set("Authorization", "Bearer secret")
	nextReq.Header.Set("Cookie", "sid=secret")
	if err := cli.checkRedirect(nextReq, []*http.Request{origReq}); err != nil {
		t.Fatalf("expected redirect to allowed CDN host, got %v", err)
	}
	if nextReq.Header.Get("Authorization") != "" || nextReq.Header.Get("Cookie") != "" {
		t.Fatal("expected Authorization/Cookie stripped on cross-host redirect")
	}
}

func TestClientCheckAndDownloadAndApply_EndToEnd(t *testing.T) {
	dir := t.TempDir()
	curExe := filepath.Join(dir, "fmp-agent.exe")
	if err := os.WriteFile(curExe, []byte("old-binary-v0.3.1"), 0o600); err != nil {
		t.Fatal(err)
	}

	newPayload := []byte("verified-binary-v0.3.2")
	sum := sha256.Sum256(newPayload)
	goodHash := hex.EncodeToString(sum[:])

	var tag string
	var manifest string
	var binData []byte

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/" + DefaultGitHubRepo + "/releases/latest":
			base := "http://" + r.Host
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: tag,
				HTMLURL: base + "/release",
				Assets: []githubAsset{
					{Name: "fmp-agent-windows-amd64.exe", BrowserDownloadURL: base + "/dl/amd64.exe"},
					{Name: SumsAssetName, BrowserDownloadURL: base + "/dl/SHA256SUMS"},
				},
			})
		case "/dl/SHA256SUMS":
			_, _ = w.Write([]byte(manifest))
		case "/dl/amd64.exe":
			_, _ = w.Write(binData)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cli, err := NewClient(DefaultGitHubRepo)
	if err != nil {
		t.Fatal(err)
	}
	cli.apiBaseURL = srv.URL
	cli.allowTestHost = true
	cli.goarch = "amd64"
	cli.selfTestFn = func(context.Context, string) error { return nil }

	// 1. Downgrade/equal version reports UpdateAvailable=false and does not touch curExe.
	tag = "v0.3.0"
	manifest = goodHash + "  fmp-agent-windows-amd64.exe\n"
	binData = newPayload
	out, err := cli.DownloadAndApply(context.Background(), curExe, "0.3.1")
	if err != nil || out.Updated {
		t.Fatalf("expected no-op for older release, got out=%+v err=%v", out, err)
	}

	// 2. Bad SHA-256 aborts cleanly and leaves curExe untouched (no leftover staging files).
	tag = "v0.3.2"
	manifest = strings.Repeat("0", 64) + "  fmp-agent-windows-amd64.exe\n"
	if _, err := cli.DownloadAndApply(context.Background(), curExe, "0.3.1"); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch, got %v", err)
	}
	gotOld, _ := os.ReadFile(curExe)
	if string(gotOld) != "old-binary-v0.3.1" {
		t.Fatalf("curExe modified despite bad hash: %q", string(gotOld))
	}

	// 3. Valid upgrade replaces curExe and leaves .old backup.
	manifest = goodHash + "  fmp-agent-windows-amd64.exe\n"
	out, err = cli.DownloadAndApply(context.Background(), curExe, "0.3.1")
	if err != nil || !out.Updated || out.TargetVersion != "v0.3.2" {
		t.Fatalf("expected successful update, got out=%+v err=%v", out, err)
	}
	gotNew, _ := os.ReadFile(curExe)
	gotBak, _ := os.ReadFile(curExe + ".old")
	if string(gotNew) != "verified-binary-v0.3.2" || string(gotBak) != "old-binary-v0.3.1" {
		t.Fatalf("unexpected binary swap: cur=%q old=%q", string(gotNew), string(gotBak))
	}

	// 4. Stale staging cleanup removes .fmp-update-*.exe and *.failed while preserving .old.
	stale := filepath.Join(dir, ".fmp-update-123.exe")
	failed := curExe + ".failed"
	_ = os.WriteFile(stale, []byte("tmp"), 0o600)
	_ = os.WriteFile(failed, []byte("tmp"), 0o600)
	CleanupStaleStagingFiles(curExe)
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("stale staging file was not cleaned up")
	}
	if _, err := os.Stat(failed); !os.IsNotExist(err) {
		t.Fatal("failed file was not cleaned up")
	}
	if _, err := os.Stat(curExe + ".old"); err != nil {
		t.Fatal("CleanupStaleStagingFiles must preserve .old for rollback")
	}
}

func TestRollback(t *testing.T) {
	dir := t.TempDir()
	curExe := filepath.Join(dir, "fmp-agent.exe")
	bakExe := curExe + ".old"

	// Missing .old returns ErrNoBackupAvailable.
	if err := Rollback(context.Background(), curExe, nil); !errors.Is(err, ErrNoBackupAvailable) {
		t.Fatalf("expected ErrNoBackupAvailable, got %v", err)
	}

	_ = os.WriteFile(curExe, []byte("bad-v0.3.2"), 0o600)
	_ = os.WriteFile(bakExe, []byte("good-v0.3.1"), 0o600)

	// Failing selftest leaves curExe untouched.
	err := Rollback(context.Background(), curExe, func(context.Context, string) error {
		return fmt.Errorf("boom: %w", ErrSelfTestFailed)
	})
	if !errors.Is(err, ErrSelfTestFailed) {
		t.Fatalf("expected ErrSelfTestFailed, got %v", err)
	}
	got, _ := os.ReadFile(curExe)
	if string(got) != "bad-v0.3.2" {
		t.Fatalf("curExe modified despite failed rollback selftest: %q", string(got))
	}

	// Passing selftest restores .old -> curExe and deletes .failed.
	if err := Rollback(context.Background(), curExe, func(context.Context, string) error { return nil }); err != nil {
		t.Fatalf("Rollback failed: %v", err)
	}
	got, _ = os.ReadFile(curExe)
	if string(got) != "good-v0.3.1" {
		t.Fatalf("expected restored v0.3.1, got %q", string(got))
	}
	if _, err := os.Stat(curExe + ".failed"); !os.IsNotExist(err) {
		t.Fatal("expected .failed removed after successful rollback")
	}
}
