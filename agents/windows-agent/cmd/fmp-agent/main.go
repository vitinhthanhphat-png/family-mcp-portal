// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

// Command fmp-agent is the Single-Binary Dual-Mode Windows Parental Control Agent:
//   - --service   : Session 0 NT AUTHORITY\SYSTEM service (WSS, quota, enforcer, DPAPI cache)
//   - --ui-helper : Session 1+ Interactive Desktop helper (foreground .exe, idle, toast over Named Pipe)
//   - --pair      : Pair device with Family MCP Portal (/api/agent/pair) and seal token with DPAPI
//   - --install   : Register Windows Service + SCM recovery actions
//   - --uninstall : Stop and remove Windows Service
//   - --selftest  : Run built-in deterministic integrity & security checks (exit 0 on pass)
//   - --version   : Print version and protocol info
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/clock"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/config"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/enforcer"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/ipc"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/protocol"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/quota"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/service"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/storage"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/transport"
)

// version is injected at release build time via -ldflags="-X main.version=0.3.0".
var version = "0.3.0-dev"

func main() {
	var (
		modeService   = flag.Bool("service", false, "Run as Windows Service (Session 0 SYSTEM)")
		modeUIHelper  = flag.Bool("ui-helper", false, "Run as interactive desktop UI helper (Session 1+)")
		modePair      = flag.Bool("pair", false, "Pair this Windows endpoint with Family MCP Portal")
		modeInstall   = flag.Bool("install", false, "Install Windows Service (requires Administrator)")
		modeUninstall = flag.Bool("uninstall", false, "Uninstall Windows Service (requires Administrator)")
		modeSelfTest  = flag.Bool("selftest", false, "Run deterministic self-test and exit")
		modeVersion   = flag.Bool("version", false, "Print version information and exit")

		flagServer    = flag.String("server", "", "Portal base URL for --pair (https:// for public hosts; http:// allowed on RFC1918 LAN)")
		flagCode      = flag.String("code", "", "8-character pairing code from Family MCP Portal (e.g. A7K9-M2X4)")
		flagCodeStdin = flag.Bool("code-stdin", false, "Read pairing code from stdin (prevents exposing code in process command line)")
		flagDataDir   = flag.String("data-dir", "", "Override state directory (default C:\\ProgramData\\FamilyMCP)")
	)
	flag.Parse()

	if *modeVersion {
		fmt.Printf("fmp-agent %s (protocol=v%d %s/%s cgo=0)\n", version, protocol.ProtocolVersion, runtime.GOOS, runtime.GOARCH)
		return
	}

	if *modeSelfTest {
		if err := runSelfTest(); err != nil {
			fmt.Fprintf(os.Stderr, "fmp-agent selftest FAILED: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("fmp-agent selftest ok (version=%s protocol=v%d)\n", version, protocol.ProtocolVersion)
		return
	}

	dataDir := config.ResolveDataDir(*flagDataDir)

	switch {
	case *modePair:
		pairingCode := *flagCode
		if *flagCodeStdin {
			rawCode, err := io.ReadAll(io.LimitReader(os.Stdin, 256))
			if err != nil {
				fmt.Fprintf(os.Stderr, "pair failed: read --code-stdin: %v\n", err)
				os.Exit(1)
			}
			pairingCode = strings.TrimSpace(string(rawCode))
		}
		if err := runPair(dataDir, *flagServer, pairingCode); err != nil {
			fmt.Fprintf(os.Stderr, "pair failed: %v\n", err)
			os.Exit(1)
		}
	case *modeInstall:
		exe, err := os.Executable()
		if err != nil {
			fmt.Fprintf(os.Stderr, "resolve executable: %v\n", err)
			os.Exit(1)
		}
		if err := service.InstallService(exe); err != nil {
			fmt.Fprintf(os.Stderr, "install failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Installed Windows service %s (%s)\n", service.ServiceName, exe)
	case *modeUninstall:
		if err := service.UninstallService(); err != nil {
			fmt.Fprintf(os.Stderr, "uninstall failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Uninstalled Windows service %s\n", service.ServiceName)
	case *modeUIHelper:
		if err := service.RunUIHelper(dataDir); err != nil {
			fmt.Fprintf(os.Stderr, "ui-helper exited with error: %v\n", err)
			os.Exit(1)
		}
	case *modeService:
		if err := service.RunService(dataDir, version); err != nil {
			fmt.Fprintf(os.Stderr, "service exited with error: %v\n", err)
			os.Exit(1)
		}
	default:
		flag.Usage()
		os.Exit(2)
	}
}

func runPair(dataDir, serverURL, pairingCode string) error {
	serverURL = strings.TrimSpace(serverURL)
	pairingCode = strings.TrimSpace(pairingCode)
	if serverURL == "" || pairingCode == "" {
		return errors.New("--server and (--code or --code-stdin) are required for --pair")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	hostName, _ := os.Hostname()
	osInfo := fmt.Sprintf("%s/%s (%s)", runtime.GOOS, runtime.GOARCH, hostName)

	resp, err := transport.Pair(ctx, serverURL, protocol.PairRequest{
		PairingCode:  pairingCode,
		Platform:     protocol.PlatformWindows,
		OSInfo:       osInfo,
		AgentVersion: version,
	})
	if err != nil {
		return err
	}

	cfg := config.DefaultConfig()
	cfg.ServerURL = serverURL
	cfg.EndpointID = resp.EndpointID
	cfg.ChildID = resp.ChildID
	cfg.WSPath = resp.WSPath
	cfg.ProtocolVersion = resp.ProtocolVersion

	if err := config.Save(dataDir, cfg); err != nil {
		return fmt.Errorf("save config: %w", err)
	}
	if err := storage.SaveCredentials(dataDir, storage.Credentials{AgentToken: resp.AgentToken}); err != nil {
		return fmt.Errorf("seal credentials via DPAPI: %w", err)
	}
	storage.HardenDataDir(dataDir)

	fmt.Printf("Paired successfully! endpoint_id=%s child_id=%s data_dir=%s\n", resp.EndpointID, resp.ChildID, dataDir)
	return nil
}

// runSelfTest verifies core cryptographic, policy, anti-rollback, and SEC-22/23 invariants offline.
func runSelfTest() error {
	// 1. SEC-22: Public plaintext URL MUST be rejected; LAN URL allowed; query/fragment rejected.
	if _, err := config.ValidateServerURL("http://public.example.com"); !errors.Is(err, config.ErrTLSRequired) {
		return errors.New("SEC-22 check failed: public http:// was not rejected")
	}
	if _, err := config.ValidateServerURL("https://portal.example.com?leak=1"); !errors.Is(err, config.ErrInvalidURL) {
		return errors.New("MED-02 check failed: query string URL was not rejected")
	}
	if _, err := config.ValidateServerURL("http://192.168.1.10:8080"); err != nil {
		return fmt.Errorf("SEC-22 LAN check failed: %w", err)
	}
	if strings.Contains(ipc.PipeDACL, "GRGW") {
		return errors.New("CRIT-02 check failed: PipeDACL must not grant GRGW")
	}

	// 2. SEC-23: Closed action enum & protected system process allowlist.
	if protocol.IsAllowedAction("powershell") || protocol.IsAllowedAction("exec_cmd") {
		return errors.New("SEC-23 check failed: shell action allowed")
	}
	for _, sysProc := range []string{"explorer.exe", "svchost.exe", "csrss.exe", "winlogon.exe", "lsass.exe", "fmp-agent.exe"} {
		if !enforcer.IsProtectedProcess(sysProc) {
			return fmt.Errorf("protected process allowlist missing %s", sysProc)
		}
	}

	// 3. Policy evaluator parity check (midnight crossing in Asia/Ho_Chi_Minh).
	nowUTC, _ := quota.ParseUTCISO("2026-12-28T23:29:00+00:00") // 06:29 VN Tuesday (bedtime started Monday 21:30)
	ev := quota.Evaluate(quota.EvaluationInput{
		Child:  quota.ChildState{ID: "chd_selftest"},
		Policy: &quota.Policy{DailyLimitMinutes: quota.IntPtr(60), WeekendLimitMinutes: quota.IntPtr(120), SchoolDaysMask: "1,2,3,4,5"},
		Schedules: []quota.Schedule{{
			Label:     "Giờ ngủ",
			Kind:      "bedtime",
			DaysMask:  "1",
			StartHHMM: "21:30",
			EndHHMM:   "06:30",
			Action:    "block_all",
			Enabled:   quota.BoolPtr(true),
		}},
		NowUTC:   nowUTC,
		Timezone: quota.DefaultTimezone,
	})
	if ev.EffectiveMode != "sleep" || ev.NetworkAction != "block_all" || ev.DateLocal != "2026-12-29" {
		return fmt.Errorf("policy evaluator check failed: %+v", ev)
	}

	// 4. Policy HMAC verification sanity check.
	tok := "fmp_ag_selftest_token"
	sample := map[string]any{"policy_version": int64(1), "effective_mode": "free"}
	raw, _ := json.Marshal(sample)
	sig, err := protocol.ComputePolicyHMAC(raw, tok, false)
	if err != nil {
		return err
	}
	sample["policy_hmac"] = sig
	signed, _ := json.Marshal(sample)
	if _, err := protocol.VerifyPolicySync(signed, tok, 1); err != nil {
		return fmt.Errorf("policy_hmac verification check failed: %w", err)
	}

	// 5. Monotonic anti-rollback clock check.
	mono := int64(1000)
	wall := time.Unix(1798468200, 0).UTC()
	clk := clock.New(
		clock.WithMonoSource(func() int64 { return mono }),
		clock.WithWallSource(func() time.Time { return wall }),
	)
	clk.SyncServer(1798468200)
	mono += 60_000
	wall = time.Unix(1798468200-3600, 0).UTC()
	if st := clk.CheckSkew(); !st.Detected || st.TrustedUTCSec != 1798468260 {
		return fmt.Errorf("monotonic clock anti-rollback check failed: %+v", st)
	}

	return nil
}
