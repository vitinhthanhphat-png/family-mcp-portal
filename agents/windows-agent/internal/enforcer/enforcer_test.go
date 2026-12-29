// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

package enforcer

import (
	"context"
	"strings"
	"testing"

	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/protocol"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/quota"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/winapi"
)

type fakeProcMgr struct {
	procs      []winapi.ProcessInfo
	killedPIDs []uint32
	sessionID  uint32
	hasSession bool
}

func (f *fakeProcMgr) ListProcesses() ([]winapi.ProcessInfo, error) { return f.procs, nil }
func (f *fakeProcMgr) KillProcess(pid uint32) error {
	f.killedPIDs = append(f.killedPIDs, pid)
	return nil
}
func (f *fakeProcMgr) ActiveConsoleSessionID() (uint32, bool) { return f.sessionID, f.hasSession }

type fakeLocker struct {
	disconnectedSessions []uint32
}

func (f *fakeLocker) DisconnectSession(sessionID uint32) error {
	f.disconnectedSessions = append(f.disconnectedSessions, sessionID)
	return nil
}

type fakeToast struct {
	title          string
	message        string
	canRequestTime bool
}

type fakeNotifier struct {
	toasts []fakeToast
}

func (f *fakeNotifier) Notify(title, message string, canRequestTime bool) error {
	f.toasts = append(f.toasts, fakeToast{title: title, message: message, canRequestTime: canRequestTime})
	return nil
}

func TestEnforcer_RejectsArbitraryShellCommands_SEC23(t *testing.T) {
	pm := &fakeProcMgr{sessionID: 1, hasSession: true}
	locker := &fakeLocker{}
	notifier := &fakeNotifier{}
	enf := New(pm, locker, notifier, Hooks{})

	now := int64(1798468200)
	badActions := []string{"exec_cmd", "powershell", "cmd", "bash", "run_shell", "eval", "download_and_run"}
	for i, action := range badActions {
		ack := enf.ExecuteCommand(context.Background(), protocol.CommandPayload{
			CmdID:           "cmd_bad_" + action,
			Action:          action,
			IssuedUTCEpoch:  now,
			ExpiresUTCEpoch: now + 60,
			Params:          map[string]any{"cmd": "whoami"},
		}, now)
		if ack.OK {
			t.Fatalf("case %d (%s): SEC-23 violation — forbidden command succeeded!", i, action)
		}
		if ack.Detail != "unsupported_action" {
			t.Fatalf("case %d (%s): expected detail=unsupported_action, got %q", i, action, ack.Detail)
		}
	}
	if len(pm.killedPIDs) != 0 || len(locker.disconnectedSessions) != 0 || len(notifier.toasts) != 0 {
		t.Fatal("rejected commands must have zero side effects")
	}
}

func TestEnforcer_ProtectsAllCriticalSystemProcesses(t *testing.T) {
	protectedNames := []string{
		"explorer.exe",
		"svchost.exe",
		"csrss.exe",
		"winlogon.exe",
		"lsass.exe",
		"services.exe",
		"smss.exe",
		"dwm.exe",
		"fmp-agent.exe",
		`C:\Windows\System32\SVCHOST.EXE`,
		`C:\Windows\EXPLORER.EXE`,
	}

	procs := make([]winapi.ProcessInfo, 0, len(protectedNames)+1)
	for idx, n := range protectedNames {
		procs = append(procs, winapi.ProcessInfo{PID: uint32(100 + idx), SessionID: 1, Name: n})
	}
	procs = append(procs, winapi.ProcessInfo{PID: 9999, SessionID: 1, Name: "RobloxPlayerBeta.exe"})

	pm := &fakeProcMgr{procs: procs, sessionID: 1, hasSession: true}
	enf := New(pm, &fakeLocker{}, &fakeNotifier{}, Hooks{})
	now := int64(1798468200)

	for _, name := range protectedNames {
		ack := enf.ExecuteCommand(context.Background(), protocol.CommandPayload{
			CmdID:           "cmd_kill_" + name,
			Action:          protocol.ActionKillApp,
			IssuedUTCEpoch:  now,
			ExpiresUTCEpoch: now + 60,
			Params:          map[string]any{"app_name": name},
		}, now)
		if ack.OK {
			t.Fatalf("CRITICAL: kill_app succeeded on protected process %q!", name)
		}
		if !strings.Contains(ack.Detail, "protected_system_process") {
			t.Fatalf("expected protected_system_process error for %q, got %q", name, ack.Detail)
		}
	}
	if len(pm.killedPIDs) != 0 {
		t.Fatalf("expected zero protected processes terminated, got PIDs: %v", pm.killedPIDs)
	}

	// Non-protected game process MUST be terminated cleanly.
	ack := enf.ExecuteCommand(context.Background(), protocol.CommandPayload{
		CmdID:           "cmd_kill_roblox",
		Action:          protocol.ActionKillApp,
		IssuedUTCEpoch:  now,
		ExpiresUTCEpoch: now + 60,
		Params:          map[string]any{"app_name": "RobloxPlayerBeta.exe"},
	}, now)
	if !ack.OK || ack.Detail != "killed=1" {
		t.Fatalf("expected RobloxPlayerBeta.exe terminated, got %+v", ack)
	}
	if len(pm.killedPIDs) != 1 || pm.killedPIDs[0] != 9999 {
		t.Fatalf("unexpected killed PIDs: %v", pm.killedPIDs)
	}
}

func TestEnforcer_LocksSessionOnQuotaExceededAndSleep(t *testing.T) {
	pm := &fakeProcMgr{
		procs: []winapi.ProcessInfo{
			{PID: 500, SessionID: 1, Name: "explorer.exe"},
			{PID: 777, SessionID: 1, Name: "Minecraft.exe"},
		},
		sessionID:  2,
		hasSession: true,
	}
	locker := &fakeLocker{}
	notifier := &fakeNotifier{}
	enf := New(pm, locker, notifier, Hooks{})
	now := int64(1798468200)

	pol := &quota.Policy{
		EnforcementMode:   "hard",
		BlockedApps:       []string{"minecraft.exe", "explorer.exe"}, // explorer.exe must still be protected!
		WarnBeforeMinutes: 5,
	}

	// 1. 4 minutes remaining -> sends 5-minute warning toast, does NOT lock yet.
	err := enf.ApplyEvaluation(quota.Evaluation{
		DateLocal:        "2026-12-28",
		EffectiveMode:    "free",
		RemainingSeconds: 240,
	}, pol, now)
	if err != nil {
		t.Fatalf("ApplyEvaluation(free) failed: %v", err)
	}
	if len(locker.disconnectedSessions) != 0 {
		t.Fatal("must not lock while time remains")
	}
	if len(notifier.toasts) != 1 || !notifier.toasts[0].canRequestTime {
		t.Fatalf("expected 5-min warning toast with request button, got %+v", notifier.toasts)
	}

	// 2. Quota exhausted -> kills Minecraft.exe (NOT explorer.exe) and disconnects session 2!
	err = enf.ApplyEvaluation(quota.Evaluation{
		DateLocal:        "2026-12-28",
		EffectiveMode:    "quota_exceeded",
		RemainingSeconds: 0,
		ReasonVI:         "Đã dùng hết thời lượng cho phép hôm nay.",
	}, pol, now+300)
	if err != nil {
		t.Fatalf("ApplyEvaluation(quota_exceeded) failed: %v", err)
	}
	if len(locker.disconnectedSessions) != 1 || locker.disconnectedSessions[0] != 2 {
		t.Fatalf("expected WTSDisconnectSession(2), got %v", locker.disconnectedSessions)
	}
	for _, pid := range pm.killedPIDs {
		if pid == 500 {
			t.Fatal("explorer.exe (PID 500) must NEVER be killed")
		}
	}
	foundMinecraft := false
	for _, pid := range pm.killedPIDs {
		if pid == 777 {
			foundMinecraft = true
		}
	}
	if !foundMinecraft {
		t.Fatalf("expected Minecraft.exe (PID 777) killed, got %v", pm.killedPIDs)
	}
}

func TestEnforcer_LockNowCommandAndReplayProtection(t *testing.T) {
	pm := &fakeProcMgr{sessionID: 1, hasSession: true}
	locker := &fakeLocker{}
	enf := New(pm, locker, &fakeNotifier{}, Hooks{})
	now := int64(1798468200)

	cmd := protocol.CommandPayload{
		CmdID:           "cmd_lock_1",
		Action:          protocol.ActionLockNow,
		IssuedUTCEpoch:  now,
		ExpiresUTCEpoch: now + 60,
	}
	ack1 := enf.ExecuteCommand(context.Background(), cmd, now)
	if !ack1.OK || len(locker.disconnectedSessions) != 1 {
		t.Fatalf("expected lock_now to succeed once, got %+v", ack1)
	}
	ack2 := enf.ExecuteCommand(context.Background(), cmd, now+1)
	if ack2.OK || ack2.Detail != "duplicate_cmd_id" {
		t.Fatalf("expected replay rejection, got %+v", ack2)
	}
	if len(locker.disconnectedSessions) != 1 {
		t.Fatalf("replayed command must not execute twice")
	}
}
