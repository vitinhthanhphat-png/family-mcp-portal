# Family MCP Portal — Windows Service Agent (`fmp-agent`)

> **License:** MIT (`Copyright (c) 2026 TechshareVN`) — Clean-Room Go `1.25.0` implementation (`CGO_ENABLED=0`).
> **Third-Party Dependencies (Permissive Only):**
> - `golang.org/x/sys` — BSD-3-Clause
> - `github.com/coder/websocket` — ISC
> - Go Standard Library (`time/tzdata` embedded for offline `Asia/Ho_Chi_Minh` evaluation)

## Architecture: Single-Binary Dual-Mode (Session 0 Isolation Safe)

A single static Windows binary (`fmp-agent.exe`, zero CGO, ~8 MB) handles both Windows session boundaries cleanly:

1. **`fmp-agent.exe --service` (Session 0 · `NT AUTHORITY\SYSTEM`)**
   - Connects outbound to Family MCP Portal (`/ws/agent`, protocol v1) via `Authorization: Bearer fmp_ag_*` and `X-Agent-Protocol: 1` (never `?token=` in URL).
   - Enforces **SEC-22 TLS policy**: allows plaintext `http://`/`ws://` ONLY for RFC1918 LAN IPs (`10.x`, `172.16-31.x`, `192.168.x`), loopback (`127.0.0.1`, `::1`, `localhost`), or single-label LAN hostnames; mandates `https://`/`wss://` for all public hosts, blocks redirects (`ErrUseLastResponse`), rejects query/fragment URLs, and never uses `InsecureSkipVerify`.
   - Evaluates daily quotas, midnight-crossing schedules (`Asia/Ho_Chi_Minh`), and deterministic precedence rules (`manual_mode=study` strictly below bedtime & quota exhaustion) identically to `app/parental/policy_engine.py` (**12/12 shared Golden Test Vectors** in `tests/fixtures/policy_vectors.json`).
   - Verifies incoming `policy_sync` (`policy_hmac` + monotonic `policy_version` + monotonic `server_utc_epoch`) and `command` (`cmd_hmac`) signatures in constant time.
   - Persists credentials using **Windows DPAPI** (automatically re-sealed to **SYSTEM user-scope** on service start) and offline state/usage cache (up to 1,440 buffered 1-minute deltas) with **HMAC-SHA256 + SYSTEM DPAPI + protected NTFS ACLs** inside `C:\ProgramData\FamilyMCP\`.
   - Protects against BIOS/OS clock rollbacks using a **Monotonic Clock** (`GetTickCount64` + server UTC anchor + authoritative server sync); drift `> 120s` triggers `clock_skew_detected` while enforcement continues on trusted monotonic time.
   - Enforces screen lock via `WTSDisconnectSession` (`wtsapi32.dll`), verifies PID/image/session (`SessionID > 0`, never Session 0) before terminating blocked apps, protects all critical Windows system processes, and implements a **SEC-23 closed 6-action command allowlist** (`lock_now`, `unlock_until`, `kill_app`, `toast`, `sync_policy`, `check_update`) with LRU-256 anti-replay and **ZERO arbitrary shell execution**.
   - **End-to-End OTA Self-Update (`v0.3.2`):** Periodically (default every 6h for release builds, or on demand via Portal button **⬇️ Cập nhật** / `--update`) checks GitHub Releases over HTTPS allowlisted hosts, verifies `SHA256SUMS` in constant time, enforces strict semver anti-downgrade, stages strictly inside `filepath.Dir(currentExe)` (never `%TEMP%`), runs `--selftest`, swaps via `MoveFileExW`, resets NTFS ACLs, keeps `fmp-agent.exe.old` for `--rollback`, and triggers clean Windows SCM recovery restart.
   - Supervises `--ui-helper` in active Session 1+ over a persistent `FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED` Named Pipe (`\\.\pipe\FamilyMCP-Agent-IPC-v1`, hardened DACL `0x0012019b` without `FILE_CREATE_PIPE_INSTANCE`, fail-closed peer & SYSTEM server verification, non-blocking toast channel), alerts `ui_helper_killed` and respawns within `< 2s`.

2. **`fmp-agent.exe --ui-helper` (Session 1+ Interactive User Desktop)**
   - Reads active foreground executable name via `GetForegroundWindow` + `QueryFullProcessImageNameW` (**SEC-24 Privacy**: transmits ONLY sanitized `.exe` basename — never `window_title` or screenshots) and idle duration via `GetLastInputInfo` (ignores `FMP_AGENT_DATA_DIR`, always dials hardcoded `DefaultPipeName`).
   - Displays native Windows countdown notifications (5 min / 1 min remaining) without invoking PowerShell.

## Build & Test (with Clean-Room PE Icon, Version Info & Manifest)

```powershell
# Run static checks and all unit + 12/12 Golden Policy Vector tests
go vet ./...
$env:GOOS = "windows"; go vet ./...; Remove-Item Env:GOOS
go test -count=1 -v ./...

# Generate pure-Go Windows PE resources (icon, VS_VERSIONINFO, manifest — 0 extra deps)
go run ./cmd/genwinres -version 0.3.2 -out ./cmd/fmp-agent

# Build clean static Windows amd64 binary (CGO_ENABLED=0)
$env:CGO_ENABLED = "0"
$env:GOOS = "windows"
$env:GOARCH = "amd64"
go build -trimpath -ldflags="-s -w -X main.version=0.3.2" -o build\fmp-agent-windows-amd64.exe .\cmd\fmp-agent
Remove-Item Env:CGO_ENABLED,Env:GOOS,Env:GOARCH
Remove-Item .\cmd\fmp-agent\rsrc_windows_*.syso -Force

# Verify version, embedded metadata, and self-test
.\build\fmp-agent-windows-amd64.exe --version
.\build\fmp-agent-windows-amd64.exe --selftest
(Get-Item .\build\fmp-agent-windows-amd64.exe).VersionInfo | Format-List CompanyName,FileDescription,ProductName,FileVersion,ProductVersion,OriginalFilename,LegalCopyright
```

## Installation & Maintenance (Administrator PowerShell)

```powershell
# Install (rejects NTFS junctions, locks ACLs, verifies SHA256SUMS + --selftest inside InstallDir, pairs via --code-stdin)
.\packaging\install-windows-agent.ps1 `
    -BinaryPath .\fmp-agent-windows-amd64.exe `
    -Sha256SumsPath .\SHA256SUMS `
    -ServerUrl "https://portal.example.com" `
    -PairingCode "A7K9-M2X4"

# Check / apply OTA update manually or roll back to fmp-agent.exe.old
& "C:\Program Files\FamilyMCP\fmp-agent.exe" --check-update
& "C:\Program Files\FamilyMCP\fmp-agent.exe" --update
Restart-Service FamilyMCPAgent

& "C:\Program Files\FamilyMCP\fmp-agent.exe" --rollback
Restart-Service FamilyMCPAgent
```

## Operational Notes

- **Windows Standard User Recommended:** Ensure the child's Windows login account is a **Standard User** (not a member of `Administrators`). If the agent detects an interactive Administrator session (`IsInteractiveUserAdmin` with UAC split-token support), it emits an `admin_user_detected` alert to the parent via Portal/Telegram.
- **Windows Defender & SmartScreen:** Binaries are built cleanly with `-trimpath`, embed clean PE metadata/icon/manifest via `cmd/genwinres`, and are **never packed with UPX**. Unsigned open-source Go executables may still trigger occasional heuristic warnings on fresh machines; `install-windows-agent.ps1` asks for explicit parental confirmation before adding a file-scoped Defender exclusion (default: No).
