# Family MCP Portal — Windows Service Agent (`fmp-agent`)

> **License:** MIT (`Copyright (c) 2026 TechshareVN`) — Clean-Room Go implementation (`CGO_ENABLED=0`).
> **Third-Party Dependencies (Permissive Only):**
> - `golang.org/x/sys` — BSD-3-Clause
> - `github.com/coder/websocket` — ISC
> - Go Standard Library (`time/tzdata` embedded for offline `Asia/Ho_Chi_Minh` evaluation)

## Architecture: Single-Binary Dual-Mode (Session 0 Isolation Safe)

A single static Windows binary (`fmp-agent.exe`, zero CGO, ~10 MB) handles both Windows session boundaries cleanly:

1. **`fmp-agent.exe --service` (Session 0 · `NT AUTHORITY\SYSTEM`)**
   - Connects outbound to Family MCP Portal (`/ws/agent`, protocol v1) via `Authorization: Bearer fmp_ag_*` and `X-Agent-Protocol: 1` (never `?token=` in URL).
   - Enforces **SEC-22 TLS policy**: allows plaintext `http://`/`ws://` ONLY for RFC1918 LAN IPs (`10.x`, `172.16-31.x`, `192.168.x`), loopback (`127.0.0.1`, `::1`, `localhost`), or single-label LAN hostnames; mandates `https://`/`wss://` for all public hosts and never uses `InsecureSkipVerify`.
   - Evaluates daily quotas, midnight-crossing schedules (`Asia/Ho_Chi_Minh`), and precedence rules identically to `app/parental/policy_engine.py` (10/10 shared Golden Test Vectors in `tests/fixtures/policy_vectors.json`).
   - Verifies incoming `policy_sync` signatures (`policy_hmac`) in constant time and enforces monotonic `policy_version`.
   - Persists credentials using **Windows DPAPI (`CRYPTPROTECT_LOCAL_MACHINE`)** and offline state/usage cache (up to 1,440 buffered 1-minute deltas) with **HMAC-SHA256 + DPAPI** inside `C:\ProgramData\FamilyMCP\`.
   - Protects against BIOS/OS clock rollbacks using a **Monotonic Clock** (`GetTickCount64` + server UTC anchor + persisted high-water mark); drift `> 120s` triggers `clock_skew_detected` while enforcement continues on trusted monotonic time.
   - Enforces screen lock via `WTSDisconnectSession` (`wtsapi32.dll`), protects all critical Windows system processes (`explorer.exe`, `svchost.exe`, `csrss.exe`, `winlogon.exe`, `lsass.exe`, `services.exe`, `smss.exe`, `dwm.exe`, `fmp-agent.exe`), and implements a **SEC-23 closed 5-action command allowlist** (`lock_now`, `unlock_until`, `kill_app`, `toast`, `sync_policy`) with LRU-256 anti-replay and **ZERO arbitrary shell execution**.
   - Supervises `--ui-helper` in active Session 1+ over a DACL + PID-verified Named Pipe (`\\.\pipe\FamilyMCP-Agent-IPC-v1`), alerts `ui_helper_killed` and respawns within `< 2s`, and falls back seamlessly to `WTSEnumerateProcessesW`.

2. **`fmp-agent.exe --ui-helper` (Session 1+ Interactive User Desktop)**
   - Reads active foreground executable name via `GetForegroundWindow` + `QueryFullProcessImageNameW` (**SEC-24 Privacy**: transmits ONLY sanitized `.exe` basename — never `window_title` or screenshots) and idle duration via `GetLastInputInfo` (pauses quota deduction when idle `>= 120s`).
   - Displays native Windows countdown notifications (5 min / 1 min remaining) without invoking PowerShell.

## Build & Test

```powershell
# Run static checks and all unit + 10/10 Golden Policy Vector tests
go vet ./...
go test -v ./...

# Build clean static Windows amd64 binary (CGO_ENABLED=0)
$env:CGO_ENABLED = "0"
$env:GOOS = "windows"
$env:GOARCH = "amd64"
go build -trimpath -ldflags="-s -w -X main.version=0.3.0" -o build\fmp-agent-windows-amd64.exe .\cmd\fmp-agent

# Verify self-test and version
.\build\fmp-agent-windows-amd64.exe --version
.\build\fmp-agent-windows-amd64.exe --selftest
```

## Installation (Administrator PowerShell)

```powershell
# Verify SHA256SUMS, harden C:\ProgramData\FamilyMCP ACLs, pair, and register service
.\packaging\install-windows-agent.ps1 `
    -BinaryPath .\fmp-agent-windows-amd64.exe `
    -Sha256SumsPath .\SHA256SUMS `
    -ServerUrl "https://portal.example.com" `
    -PairingCode "A7K9-M2X4"
```

## Operational Notes

- **Windows Standard User Recommended:** Ensure the child's Windows login account is a **Standard User** (not a member of `Administrators`). If the agent detects an interactive Administrator session (`IsInteractiveUserAdmin` with UAC split-token support), it emits an `admin_user_detected` alert to the parent via Portal/Telegram.
- **Windows Defender & SmartScreen:** Binaries are built cleanly with `-trimpath` and **never packed with UPX**. Unsigned open-source Go executables may still trigger occasional heuristic warnings on fresh machines; `install-windows-agent.ps1` asks for explicit parental confirmation before adding a Defender exclusion (default: No).
