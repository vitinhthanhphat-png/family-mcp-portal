// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

// Package enforcer executes strictly bounded parental enforcement actions:
// WTSDisconnectSession locking, protected system-process allowlisting,
// closed-enum command dispatch (SEC-23 Anti-RCE), and quota warning toasts.
package enforcer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/protocol"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/quota"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/winapi"
)

var (
	// ErrProtectedProcess is returned when any policy or command attempts to terminate a critical OS/agent process.
	ErrProtectedProcess = errors.New("protected_system_process")
	// ErrInvalidAppName indicates an empty or unsafe application name in kill_app.
	ErrInvalidAppName = errors.New("invalid_app_name")
	// ErrNoActiveSession indicates no interactive user session is currently attached to lock.
	ErrNoActiveSession = errors.New("no_active_session")
)

// ProtectedSystemProcesses is the immutable allowlist of critical Windows kernel/desktop
// and Family MCP agent processes that can NEVER be terminated by policy or remote command.
var ProtectedSystemProcesses = map[string]struct{}{
	"explorer.exe":  {},
	"svchost.exe":   {},
	"csrss.exe":     {},
	"winlogon.exe":  {},
	"lsass.exe":     {},
	"services.exe":  {},
	"smss.exe":      {},
	"dwm.exe":       {},
	"fmp-agent.exe": {},
	"system":        {},
	"wininit.exe":   {},
	"ntoskrnl.exe":  {},
	"lsaiso.exe":    {},
	"sihost.exe":    {},
	"registry":      {},
	"idle":          {},
}

// IsProtectedProcess reports whether name (which may include paths or mixed casing)
// matches a protected Windows system process or the agent binary itself.
func IsProtectedProcess(name string) bool {
	cleaned := protocol.SanitizeAppName(name)
	if cleaned == "" {
		return true
	}
	_, protected := ProtectedSystemProcesses[cleaned]
	return protected
}

// ProcessManager abstracts OS process enumeration & termination for unit testing.
type ProcessManager interface {
	ListProcesses() ([]winapi.ProcessInfo, error)
	KillProcess(pid uint32) error
	ActiveConsoleSessionID() (uint32, bool)
}

// VerifiedProcessKiller optionally enforces PID/image/session verification before terminating
// a process to defeat PID-reuse TOCTOU races and protect Session 0 services (MED-01).
type VerifiedProcessKiller interface {
	KillVerifiedProcess(pid uint32, expectedExe string, sessionID uint32) error
}

// ScreenLocker abstracts Windows session locking (WTSDisconnectSession).
type ScreenLocker interface {
	DisconnectSession(sessionID uint32) error
}

// Notifier abstracts user-facing toast notifications (Session 1+ UI helper / WTSSendMessage).
type Notifier interface {
	Notify(title, message string, canRequestTime bool) error
}

// OSProcessManager implements ProcessManager and VerifiedProcessKiller using winapi LazyDLL bindings.
type OSProcessManager struct{}

func (OSProcessManager) ListProcesses() ([]winapi.ProcessInfo, error) {
	return winapi.EnumerateProcesses()
}

func (OSProcessManager) KillProcess(pid uint32) error {
	return winapi.TerminatePID(pid)
}

func (OSProcessManager) KillVerifiedProcess(pid uint32, expectedExe string, sessionID uint32) error {
	if IsProtectedProcess(expectedExe) {
		return fmt.Errorf("%w: %s", ErrProtectedProcess, expectedExe)
	}
	return winapi.TerminateVerifiedPID(pid, expectedExe, sessionID)
}

func (OSProcessManager) ActiveConsoleSessionID() (uint32, bool) {
	return winapi.ActiveConsoleSessionID()
}

// OSScreenLocker implements ScreenLocker using WTSDisconnectSession.
type OSScreenLocker struct{}

func (OSScreenLocker) DisconnectSession(sessionID uint32) error {
	return winapi.DisconnectSession(sessionID)
}

// OSNotifier implements Notifier via WTSSendMessageW when no UI helper pipe is connected.
type OSNotifier struct {
	ProcMgr ProcessManager
}

func (n OSNotifier) Notify(title, message string, _ bool) error {
	pm := n.ProcMgr
	if pm == nil {
		pm = OSProcessManager{}
	}
	sid, ok := pm.ActiveConsoleSessionID()
	if !ok {
		return nil
	}
	return winapi.ShowSessionNotification(sid, title, message)
}

// Hooks carries optional runtime callbacks invoked by closed-enum commands.
type Hooks struct {
	OnUnlockUntil   func(untilUTCEpoch int64)
	OnSyncRequested func()
	OnCheckUpdate   func()
}

// Enforcer applies evaluated policies and executes validated closed-enum commands.
type Enforcer struct {
	mu       sync.Mutex
	procMgr  ProcessManager
	locker   ScreenLocker
	notifier Notifier
	guard    *protocol.CommandGuard
	hooks    Hooks
	ownPID   uint32
	toastSem chan struct{}

	enforcementState string
	lastWarnDate     string
	warned5Min       bool
	warned1Min       bool
	unlockUntilUTC   int64
}

// New constructs an Enforcer with injected platform interfaces and an LRU-256 CommandGuard.
func New(pm ProcessManager, locker ScreenLocker, notifier Notifier, hooks Hooks) *Enforcer {
	if pm == nil {
		pm = OSProcessManager{}
	}
	if locker == nil {
		locker = OSScreenLocker{}
	}
	if notifier == nil {
		notifier = OSNotifier{ProcMgr: pm}
	}
	return &Enforcer{
		procMgr:          pm,
		locker:           locker,
		notifier:         notifier,
		guard:            protocol.NewCommandGuard(protocol.DefaultCommandCacheCap),
		hooks:            hooks,
		ownPID:           uint32(os.Getpid()),
		toastSem:         make(chan struct{}, 8),
		enforcementState: "free",
	}
}

// State returns the current enforcement_state string reported in heartbeats.
func (e *Enforcer) State() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.enforcementState
}

// UnlockUntilUTC returns the active local temporary unlock epoch (0 if none).
func (e *Enforcer) UnlockUntilUTC() int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.unlockUntilUTC
}

// ExecuteCommand validates SEC-23 closed-enum action, expiry, and LRU-256 anti-replay,
// then executes ONLY one of the 5 allowed actions. There is ZERO arbitrary shell execution.
func (e *Enforcer) ExecuteCommand(_ context.Context, cmd protocol.CommandPayload, trustedNowUTC int64) protocol.CommandAckPayload {
	appliedAt := time.Unix(trustedNowUTC, 0).UTC().Format(time.RFC3339)

	if err := e.guard.ValidateAndRecord(cmd, trustedNowUTC); err != nil {
		return protocol.CommandAckPayload{
			CmdID:     cmd.CmdID,
			Action:    cmd.Action,
			OK:        false,
			AppliedAt: appliedAt,
			Detail:    err.Error(),
		}
	}

	switch cmd.Action {
	case protocol.ActionLockNow:
		if err := e.LockActiveSession(); err != nil {
			if errors.Is(err, ErrNoActiveSession) {
				// No interactive user logged on; treat as effectively locked.
				e.setState("locked")
				return protocol.CommandAckPayload{
					CmdID:     cmd.CmdID,
					Action:    cmd.Action,
					OK:        true,
					AppliedAt: appliedAt,
					Detail:    "no_active_console_session",
				}
			}
			return protocol.CommandAckPayload{
				CmdID:     cmd.CmdID,
				Action:    cmd.Action,
				OK:        false,
				AppliedAt: appliedAt,
				Detail:    err.Error(),
			}
		}
		e.setState("locked")
		return protocol.CommandAckPayload{
			CmdID:     cmd.CmdID,
			Action:    cmd.Action,
			OK:        true,
			AppliedAt: appliedAt,
			Detail:    "session_disconnected",
		}

	case protocol.ActionUnlockUntil:
		untilEpoch := extractInt64Param(cmd.Params, "until_utc_epoch")
		if untilEpoch <= trustedNowUTC {
			for _, k := range []string{"until", "until_iso"} {
				if rawISO := extractStringParam(cmd.Params, k); rawISO != "" {
					if parsed, ok := quota.ParseUTCISO(rawISO); ok {
						untilEpoch = parsed.Unix()
						break
					}
				}
			}
		}
		if untilEpoch <= trustedNowUTC {
			minutes := extractInt64Param(cmd.Params, "minutes")
			if minutes <= 0 {
				minutes = 15
			}
			if minutes > 1440 {
				minutes = 1440
			}
			untilEpoch = trustedNowUTC + minutes*60
		}
		// Cap temporary unlock to 24h maximum for safety.
		if untilEpoch > trustedNowUTC+86400 {
			untilEpoch = trustedNowUTC + 86400
		}
		e.mu.Lock()
		e.unlockUntilUTC = untilEpoch
		e.enforcementState = "free"
		cb := e.hooks.OnUnlockUntil
		e.mu.Unlock()
		if cb != nil {
			cb(untilEpoch)
		}
		return protocol.CommandAckPayload{
			CmdID:     cmd.CmdID,
			Action:    cmd.Action,
			OK:        true,
			AppliedAt: appliedAt,
			Detail:    fmt.Sprintf("unlocked_until=%d", untilEpoch),
		}

	case protocol.ActionKillApp:
		appName := extractStringParam(cmd.Params, "app_name")
		if appName == "" {
			appName = extractStringParam(cmd.Params, "process_name")
		}
		killed, err := e.KillAppByName(appName)
		if err != nil {
			return protocol.CommandAckPayload{
				CmdID:     cmd.CmdID,
				Action:    cmd.Action,
				OK:        false,
				AppliedAt: appliedAt,
				Detail:    err.Error(),
			}
		}
		return protocol.CommandAckPayload{
			CmdID:     cmd.CmdID,
			Action:    cmd.Action,
			OK:        true,
			AppliedAt: appliedAt,
			Detail:    fmt.Sprintf("killed=%d", killed),
		}

	case protocol.ActionToast:
		title := extractStringParam(cmd.Params, "title")
		if title == "" {
			title = "Thông báo từ Phụ huynh"
		}
		msg := extractStringParam(cmd.Params, "message")
		if msg == "" {
			msg = "Vui lòng kiểm tra thời gian sử dụng máy tính."
		}
		title = protocol.TruncateUTF8(title, 128)
		msg = protocol.TruncateUTF8(msg, 512)
		canReq := extractBoolParam(cmd.Params, "can_request_time")
		e.notifyAsync(title, msg, canReq)
		return protocol.CommandAckPayload{
			CmdID:     cmd.CmdID,
			Action:    cmd.Action,
			OK:        true,
			AppliedAt: appliedAt,
			Detail:    "toast_sent",
		}

	case protocol.ActionSyncPolicy:
		if e.hooks.OnSyncRequested != nil {
			e.hooks.OnSyncRequested()
		}
		return protocol.CommandAckPayload{
			CmdID:     cmd.CmdID,
			Action:    cmd.Action,
			OK:        true,
			AppliedAt: appliedAt,
			Detail:    "sync_triggered",
		}

	case protocol.ActionCheckUpdate:
		if e.hooks.OnCheckUpdate != nil {
			e.hooks.OnCheckUpdate()
		}
		return protocol.CommandAckPayload{
			CmdID:     cmd.CmdID,
			Action:    cmd.Action,
			OK:        true,
			AppliedAt: appliedAt,
			Detail:    "update_check_triggered",
		}

	default:
		// Unreachable because CommandGuard already validates the closed allowlist.
		return protocol.CommandAckPayload{
			CmdID:     cmd.CmdID,
			Action:    cmd.Action,
			OK:        false,
			AppliedAt: appliedAt,
			Detail:    protocol.ErrUnsupportedAction.Error(),
		}
	}
}

// LockActiveSession disconnects the active Windows console session via WTSDisconnectSession.
func (e *Enforcer) LockActiveSession() error {
	sid, ok := e.procMgr.ActiveConsoleSessionID()
	if !ok {
		return ErrNoActiveSession
	}
	return e.locker.DisconnectSession(sid)
}

// KillAppByName terminates all running instances of targetApp unless protected by the system allowlist.
func (e *Enforcer) KillAppByName(targetApp string) (int, error) {
	target := protocol.SanitizeAppName(targetApp)
	if target == "" {
		return 0, ErrInvalidAppName
	}
	if IsProtectedProcess(target) {
		return 0, fmt.Errorf("%w: %s", ErrProtectedProcess, target)
	}
	procs, err := e.procMgr.ListProcesses()
	if err != nil {
		return 0, err
	}
	killed := 0
	for _, p := range procs {
		// MED-01: Never terminate PID 0/4, our own process, or any Session 0 system service.
		if p.PID == 0 || p.PID == 4 || p.PID == e.ownPID || p.SessionID == 0 {
			continue
		}
		name := protocol.SanitizeAppName(p.Name)
		if name == target && !IsProtectedProcess(name) {
			if err := e.killProcessVerified(p.PID, name, p.SessionID); err == nil {
				killed++
			}
		}
	}
	return killed, nil
}

// KillBlockedApps terminates any running process matching blockedApps while strictly skipping
// ProtectedSystemProcesses, Session 0 services, and policy allowedAlways executables.
func (e *Enforcer) KillBlockedApps(blockedApps, allowedAlways []string) (int, error) {
	if len(blockedApps) == 0 {
		return 0, nil
	}
	allowedSet := make(map[string]struct{}, len(allowedAlways))
	for _, a := range allowedAlways {
		if clean := protocol.SanitizeAppName(a); clean != "" {
			allowedSet[clean] = struct{}{}
		}
	}
	blockedSet := make(map[string]struct{}, len(blockedApps))
	for _, b := range blockedApps {
		clean := protocol.SanitizeAppName(b)
		if clean == "" || IsProtectedProcess(clean) {
			continue
		}
		if _, always := allowedSet[clean]; always {
			continue
		}
		blockedSet[clean] = struct{}{}
	}
	if len(blockedSet) == 0 {
		return 0, nil
	}

	procs, err := e.procMgr.ListProcesses()
	if err != nil {
		return 0, err
	}
	killed := 0
	for _, p := range procs {
		// MED-01: Never terminate PID 0/4, our own process, or any Session 0 system service.
		if p.PID == 0 || p.PID == 4 || p.PID == e.ownPID || p.SessionID == 0 {
			continue
		}
		name := protocol.SanitizeAppName(p.Name)
		if _, match := blockedSet[name]; match && !IsProtectedProcess(name) {
			if err := e.killProcessVerified(p.PID, name, p.SessionID); err == nil {
				killed++
			}
		}
	}
	return killed, nil
}

func (e *Enforcer) killProcessVerified(pid uint32, expectedExe string, sessionID uint32) error {
	if vk, ok := e.procMgr.(VerifiedProcessKiller); ok {
		return vk.KillVerifiedProcess(pid, expectedExe, sessionID)
	}
	return e.procMgr.KillProcess(pid)
}

// ApplyEvaluation enforces the computed PolicyEvaluation against the active Windows desktop.
func (e *Enforcer) ApplyEvaluation(eval quota.Evaluation, pol *quota.Policy, trustedNowUTC int64) error {
	e.mu.Lock()
	// Local temporary unlock override from unlock_until command.
	if e.unlockUntilUTC > 0 && trustedNowUTC < e.unlockUntilUTC {
		e.enforcementState = "free"
		e.mu.Unlock()
		return nil
	}
	if e.lastWarnDate != eval.DateLocal {
		e.lastWarnDate = eval.DateLocal
		e.warned5Min = false
		e.warned1Min = false
	}
	e.mu.Unlock()

	mode := "hard"
	var blockedApps, allowedAlways []string
	warnBeforeMin := 5
	if pol != nil {
		if m := strings.ToLower(strings.TrimSpace(pol.EnforcementMode)); m != "" {
			mode = m
		}
		blockedApps = pol.BlockedApps
		allowedAlways = pol.AllowedAppsAlways
		if pol.WarnBeforeMinutes > 0 {
			warnBeforeMin = pol.WarnBeforeMinutes
		}
	}

	e.setState(eval.EffectiveMode)

	// Monitor mode: observe telemetry only, never kill or lock.
	if mode == "monitor" {
		return nil
	}

	// Countdown warnings before quota exhaustion while still in free mode.
	if eval.EffectiveMode == "free" && eval.RemainingSeconds > 0 {
		e.maybeSendQuotaWarnings(eval.RemainingSeconds, warnBeforeMin)
		if mode == "hard" && len(blockedApps) > 0 {
			_, _ = e.KillBlockedApps(blockedApps, allowedAlways)
		}
		return nil
	}

	switch eval.EffectiveMode {
	case "locked", "sleep":
		if mode == "soft_warn" {
			e.notifyAsync("Family MCP", eval.ReasonVI, false)
			return nil
		}
		if err := e.LockActiveSession(); err != nil && !errors.Is(err, ErrNoActiveSession) {
			return err
		}
		return nil

	case "quota_exceeded":
		if mode == "soft_warn" {
			e.notifyAsync("Hết giờ sử dụng hôm nay", eval.ReasonVI, true)
			return nil
		}
		// Hard enforcement: close blocked entertainment apps, lock interactive session FIRST (HIGH-07),
		// then dispatch toast asynchronously so a slow/blocked UI helper can NEVER delay locking.
		if len(blockedApps) > 0 {
			_, _ = e.KillBlockedApps(blockedApps, allowedAlways)
		}
		lockErr := e.LockActiveSession()
		e.notifyAsync("Hết giờ sử dụng hôm nay", eval.ReasonVI, true)
		if lockErr != nil && !errors.Is(lockErr, ErrNoActiveSession) {
			return lockErr
		}
		return nil

	case "study":
		if mode == "soft_warn" {
			e.notifyAsync("Chế độ Giờ học", eval.ReasonVI, false)
			return nil
		}
		if len(blockedApps) > 0 {
			_, _ = e.KillBlockedApps(blockedApps, allowedAlways)
		}
		return nil
	}
	return nil
}

// notifyAsync dispatches toast notifications without ever blocking enforcement or WS loops (HIGH-07).
func (e *Enforcer) notifyAsync(title, message string, canRequestTime bool) {
	if e.notifier == nil {
		return
	}
	select {
	case e.toastSem <- struct{}{}:
		go func() {
			defer func() { <-e.toastSem }()
			_ = e.notifier.Notify(title, message, canRequestTime)
		}()
	default:
		// Bounded concurrency guard: drop redundant toast if notifier workers are saturated.
	}
}

func (e *Enforcer) maybeSendQuotaWarnings(remainingSec int, warnBeforeMin int) {
	e.mu.Lock()
	send5 := false
	send1 := false
	if remainingSec <= 60 && !e.warned1Min {
		e.warned1Min = true
		e.warned5Min = true
		send1 = true
	} else if remainingSec <= warnBeforeMin*60 && !e.warned5Min {
		e.warned5Min = true
		send5 = true
	}
	e.mu.Unlock()

	if send1 {
		e.notifyAsync(
			"Sắp hết giờ (còn 1 phút)",
			"Máy tính sẽ khóa sau 1 phút. Hãy lưu bài làm hoặc bấm Xin thêm 15 phút.",
			true,
		)
	} else if send5 {
		e.notifyAsync(
			fmt.Sprintf("Sắp hết giờ (còn %d phút)", warnBeforeMin),
			fmt.Sprintf("Còn %d phút sử dụng hôm nay. Bé có thể bấm Xin thêm 15 phút nếu cần.", warnBeforeMin),
			true,
		)
	}
}

func (e *Enforcer) setState(state string) {
	e.mu.Lock()
	e.enforcementState = state
	e.mu.Unlock()
}

func extractStringParam(params map[string]any, key string) string {
	if params == nil {
		return ""
	}
	v, ok := params[key]
	if !ok || v == nil {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func extractInt64Param(params map[string]any, key string) int64 {
	if params == nil {
		return 0
	}
	v, ok := params[key]
	if !ok || v == nil {
		return 0
	}
	switch n := v.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case float64:
		return int64(n)
	default:
		return 0
	}
}

func extractBoolParam(params map[string]any, key string) bool {
	if params == nil {
		return false
	}
	b, _ := params[key].(bool)
	return b
}
