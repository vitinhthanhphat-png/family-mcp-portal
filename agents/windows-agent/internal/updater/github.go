// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

package updater

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const (
	SumsAssetName       = "SHA256SUMS"
	MaxReleaseMetaBytes = 2 << 20  // 2 MB
	MaxSumsBytes        = 1 << 20  // 1 MB
	MaxBinaryBytes      = 32 << 20 // 32 MB
	MaxRedirects        = 5
)

// DefaultGitHubRepo is a var (not const) so forks can override strictly at build time via -ldflags,
// never from untrusted runtime config files.
var DefaultGitHubRepo = "vitinhthanhphat-png/family-mcp-portal"

var (
	ErrInvalidRepo         = errors.New("invalid github repository")
	ErrDisallowedHost      = errors.New("download host not in GitHub allowlist or non-HTTPS")
	ErrReleaseMissingAsset = errors.New("release is missing required asset or SHA256SUMS")
	ErrUnsupportedArch     = errors.New("unsupported architecture for windows agent update")
	ErrResponseTooLarge    = errors.New("download response exceeded byte ceiling")

	AllowedDownloadHosts = map[string]struct{}{
		"github.com":                           {},
		"api.github.com":                       {},
		"objects.githubusercontent.com":        {},
		"release-assets.githubusercontent.com": {},
	}

	repoRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
)

// CheckResult describes the outcome of checking GitHub Releases for a newer Windows Agent.
type CheckResult struct {
	CurrentVersion  string `json:"current_version"`
	LatestVersion   string `json:"latest_version"`
	UpdateAvailable bool   `json:"update_available"`
	ReleaseURL      string `json:"release_url"`
	AssetName       string `json:"asset_name"`
	AssetURL        string `json:"asset_url,omitempty"`
	SumsURL         string `json:"sums_url,omitempty"`
}

// UpdateOutcome describes the outcome of DownloadAndApply.
type UpdateOutcome struct {
	Updated        bool   `json:"updated"`
	CurrentVersion string `json:"current_version"`
	TargetVersion  string `json:"target_version"`
	ReleaseURL     string `json:"release_url,omitempty"`
}

// Client checks and applies SHA-256 verified Windows Agent OTA updates from GitHub Releases.
type Client struct {
	repo          string
	apiBaseURL    string
	httpCli       *http.Client
	goarch        string
	selfTestFn    SelfTestFunc
	allowTestHost bool
}

// NewClient constructs a hardened GitHub Releases OTA updater client for repo ("owner/repo").
func NewClient(repo string) (*Client, error) {
	cleaned := strings.TrimSpace(repo)
	if cleaned == "" || strings.Contains(cleaned, "..") || !repoRE.MatchString(cleaned) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidRepo, repo)
	}
	c := &Client{
		repo:       cleaned,
		apiBaseURL: "https://api.github.com",
		goarch:     runtime.GOARCH,
	}
	c.httpCli = &http.Client{
		Timeout: 120 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: false,
			},
			ResponseHeaderTimeout: 20 * time.Second,
		},
		CheckRedirect: c.checkRedirect,
	}
	return c, nil
}

func (c *Client) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= MaxRedirects {
		return fmt.Errorf("%w: exceeded %d redirects", ErrDisallowedHost, MaxRedirects)
	}
	if !c.allowTestHost {
		if _, err := ValidateDownloadURL(req.URL.String()); err != nil {
			return err
		}
	}
	// Strip sensitive headers when crossing hosts during redirect.
	if len(via) > 0 && via[0] != nil && via[0].URL != nil {
		prevHost := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(via[len(via)-1].URL.Hostname())), ".")
		nextHost := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(req.URL.Hostname())), ".")
		if prevHost != nextHost {
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
		}
	}
	return nil
}

// ValidateDownloadURL strictly enforces HTTPS (port 443 only), no opaque URLs, no embedded credentials,
// and strict GitHub host allowlist.
func ValidateDownloadURL(raw string) (*url.URL, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return nil, fmt.Errorf("%w: empty url", ErrDisallowedHost)
	}
	u, err := url.Parse(cleaned)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDisallowedHost, err)
	}
	if u.Opaque != "" {
		return nil, fmt.Errorf("%w: opaque url forbidden", ErrDisallowedHost)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("%w: https required", ErrDisallowedHost)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: embedded credentials forbidden", ErrDisallowedHost)
	}
	if p := u.Port(); p != "" && p != "443" {
		return nil, fmt.Errorf("%w: non-443 port %q", ErrDisallowedHost, p)
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	if _, ok := AllowedDownloadHosts[host]; !ok {
		return nil, fmt.Errorf("%w: host %q", ErrDisallowedHost, host)
	}
	return u, nil
}

func (c *Client) validateReleaseAssetURL(raw string) (*url.URL, error) {
	u, err := ValidateDownloadURL(raw)
	if err != nil {
		return nil, err
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	if host == "github.com" {
		wantPrefix := "/" + strings.ToLower(c.repo) + "/releases/download/"
		if !strings.HasPrefix(strings.ToLower(u.Path), wantPrefix) {
			return nil, fmt.Errorf("%w: github.com asset path outside %s", ErrDisallowedHost, wantPrefix)
		}
	}
	return u, nil
}

// AssetNameForArch maps GOARCH to the published Windows release executable filename.
func AssetNameForArch(goarch string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(goarch)) {
	case "amd64":
		return "fmp-agent-windows-amd64.exe", nil
	case "arm64":
		return "fmp-agent-windows-arm64.exe", nil
	default:
		return "", fmt.Errorf("%w: %q", ErrUnsupportedArch, goarch)
	}
}

type githubRelease struct {
	TagName string        `json:"tag_name"`
	HTMLURL string        `json:"html_url"`
	Assets  []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// CheckLatest queries GitHub Releases for the latest release and validates asset URLs & semver.
func (c *Client) CheckLatest(ctx context.Context, currentVersion string) (CheckResult, error) {
	assetName, err := AssetNameForArch(c.goarch)
	if err != nil {
		return CheckResult{}, err
	}

	metaURL := strings.TrimRight(c.apiBaseURL, "/") + "/repos/" + c.repo + "/releases/latest"
	if !c.allowTestHost {
		if _, err := ValidateDownloadURL(metaURL); err != nil {
			return CheckResult{}, err
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metaURL, nil)
	if err != nil {
		return CheckResult{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "FamilyMCP-WinAgent/"+strings.TrimSpace(currentVersion))

	body, err := c.doBoundedRead(req, MaxReleaseMetaBytes)
	if err != nil {
		return CheckResult{}, fmt.Errorf("check latest release: %w", err)
	}

	var rel githubRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return CheckResult{}, fmt.Errorf("decode release metadata: %w", err)
	}

	latest := strings.TrimSpace(rel.TagName)
	res := CheckResult{
		CurrentVersion: strings.TrimSpace(currentVersion),
		LatestVersion:  latest,
		ReleaseURL:     strings.TrimSpace(rel.HTMLURL),
		AssetName:      assetName,
	}

	for _, a := range rel.Assets {
		name := strings.TrimSpace(a.Name)
		dl := strings.TrimSpace(a.BrowserDownloadURL)
		if strings.EqualFold(name, assetName) {
			res.AssetURL = dl
		} else if name == SumsAssetName {
			res.SumsURL = dl
		}
	}

	cmp, err := CompareSemver(latest, currentVersion)
	if err != nil {
		return res, fmt.Errorf("compare versions (%q vs %q): %w", latest, currentVersion, err)
	}
	res.UpdateAvailable = cmp > 0

	if res.UpdateAvailable {
		if res.AssetURL == "" || res.SumsURL == "" {
			return res, fmt.Errorf("%w: need %s and %s in %s", ErrReleaseMissingAsset, assetName, SumsAssetName, latest)
		}
		if !c.allowTestHost {
			if _, err := c.validateReleaseAssetURL(res.AssetURL); err != nil {
				return res, err
			}
			if _, err := c.validateReleaseAssetURL(res.SumsURL); err != nil {
				return res, err
			}
		}
	}
	return res, nil
}

// DownloadAndApply checks for a newer release, downloads SHA256SUMS + binary strictly into
// filepath.Dir(currentExe), verifies SHA-256 + semver + --selftest, and atomically replaces currentExe.
func (c *Client) DownloadAndApply(ctx context.Context, currentExe, currentVersion string) (UpdateOutcome, error) {
	res, err := c.CheckLatest(ctx, currentVersion)
	if err != nil {
		return UpdateOutcome{CurrentVersion: currentVersion}, err
	}
	if !res.UpdateAvailable {
		return UpdateOutcome{
			Updated:        false,
			CurrentVersion: res.CurrentVersion,
			TargetVersion:  res.LatestVersion,
			ReleaseURL:     res.ReleaseURL,
		}, nil
	}

	curAbs, err := filepath.Abs(filepath.Clean(currentExe))
	if err != nil {
		return UpdateOutcome{CurrentVersion: currentVersion}, fmt.Errorf("%w: %v", ErrUnsafeCandidatePath, err)
	}
	installDir := filepath.Dir(curAbs)
	if isSymlinkOrReparse(installDir) {
		return UpdateOutcome{CurrentVersion: currentVersion}, fmt.Errorf("%w: install dir is symlink/reparse point", ErrUnsafeCandidatePath)
	}

	// 1. Download and parse SHA256SUMS.
	sumsReq, err := http.NewRequestWithContext(ctx, http.MethodGet, res.SumsURL, nil)
	if err != nil {
		return UpdateOutcome{CurrentVersion: currentVersion}, err
	}
	sumsReq.Header.Set("User-Agent", "FamilyMCP-WinAgent/"+strings.TrimSpace(currentVersion))
	sumsBytes, err := c.doBoundedRead(sumsReq, MaxSumsBytes)
	if err != nil {
		return UpdateOutcome{CurrentVersion: currentVersion}, fmt.Errorf("download %s: %w", SumsAssetName, err)
	}
	expectedSHA, err := ParseSHA256SUMS(string(sumsBytes), res.AssetName)
	if err != nil {
		return UpdateOutcome{CurrentVersion: currentVersion}, err
	}

	// 2. Stream candidate binary strictly inside installDir (NEVER %TEMP%).
	tmpFile, err := os.CreateTemp(installDir, ".fmp-update-*.exe")
	if err != nil {
		return UpdateOutcome{CurrentVersion: currentVersion}, fmt.Errorf("create staging file in %s: %w", installDir, err)
	}
	stagingPath := tmpFile.Name()
	keepFile := false
	defer func() {
		if !keepFile {
			_ = os.Remove(stagingPath)
		}
	}()

	binReq, err := http.NewRequestWithContext(ctx, http.MethodGet, res.AssetURL, nil)
	if err != nil {
		_ = tmpFile.Close()
		return UpdateOutcome{CurrentVersion: currentVersion}, err
	}
	binReq.Header.Set("User-Agent", "FamilyMCP-WinAgent/"+strings.TrimSpace(currentVersion))

	if err := c.downloadToFile(binReq, tmpFile, MaxBinaryBytes); err != nil {
		_ = tmpFile.Close()
		return UpdateOutcome{CurrentVersion: currentVersion}, fmt.Errorf("download %s: %w", res.AssetName, err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return UpdateOutcome{CurrentVersion: currentVersion}, fmt.Errorf("sync staging binary: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return UpdateOutcome{CurrentVersion: currentVersion}, fmt.Errorf("close staging binary: %w", err)
	}

	// 3. Constant-time SHA-256 + anti-downgrade + --selftest + atomic MoveFileExW + ACL reset.
	if err := StageAndReplaceWithOptions(ctx, curAbs, stagingPath, expectedSHA, UpdateOptions{
		CurrentVersion:   currentVersion,
		CandidateVersion: res.LatestVersion,
		SelfTestFn:       c.selfTestFn,
	}); err != nil {
		return UpdateOutcome{CurrentVersion: currentVersion, TargetVersion: res.LatestVersion}, err
	}
	keepFile = true // Moved into curAbs; do not delete.
	return UpdateOutcome{
		Updated:        true,
		CurrentVersion: currentVersion,
		TargetVersion:  res.LatestVersion,
		ReleaseURL:     res.ReleaseURL,
	}, nil
}

func (c *Client) doBoundedRead(req *http.Request, maxBytes int64) ([]byte, error) {
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected http status %d", resp.StatusCode)
	}
	if resp.ContentLength > maxBytes {
		return nil, fmt.Errorf("%w: content-length=%d max=%d", ErrResponseTooLarge, resp.ContentLength, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: max=%d", ErrResponseTooLarge, maxBytes)
	}
	return data, nil
}

func (c *Client) downloadToFile(req *http.Request, dst *os.File, maxBytes int64) error {
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected http status %d", resp.StatusCode)
	}
	if resp.ContentLength > maxBytes {
		return fmt.Errorf("%w: content-length=%d max=%d", ErrResponseTooLarge, resp.ContentLength, maxBytes)
	}
	n, err := io.Copy(dst, io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return err
	}
	if n == 0 {
		return errors.New("downloaded binary is empty")
	}
	if n > maxBytes {
		return fmt.Errorf("%w: max=%d", ErrResponseTooLarge, maxBytes)
	}
	return nil
}
