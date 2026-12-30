// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

// Package service orchestrates the Single-Binary Dual-Mode runtime:
// Session 0 NT AUTHORITY\SYSTEM service + Session 1+ interactive UI helper.
package service

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/clock"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/config"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/enforcer"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/ipc"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/protocol"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/quota"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/storage"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/transport"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/updater"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/winapi"
)

const (
	ServiceName        = "FamilyMCPAgent"
	ServiceDisplayName = "Family MCP Parental Agent"
	ServiceDescription = "Family MCP Portal Windows Parental Control Service (Session 0 SYSTEM)"

	notifierQueueCap          = 16
	timeRequestRateLimitWindow = 60 * time.Second
)

type toastNotification struct {
	title          string
	message        string
	canRequestTime bool
}

// pipeNotifier routes toast notifications asynchronously over a bounded non-blocking channel (cap 16)
// to the connected --ui-helper over Named Pipe, falling back to WTSSendMessageW when disconnected
// or when the pipe write fails (HIGH-07). Notify NEVER blocks policy or WS loops.
type pipeNotifier struct {
	mu       sync.Mutex
	writer   io.Writer
	fallback enforcer.Notifier
	queue    chan toastNotification
	stopCh   chan struct{}
	stopOnce sync.Once
	doneCh   chan struct{}
}

func newPipeNotifier(fallback enforcer.Notifier) *pipeNotifier {
	n := &pipeNotifier{
		fallback: fallback,
		queue:    make(chan toastNotification, notifierQueueCap),
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
	}
	go n.dispatchLoop()
	return n
}

func (n *pipeNotifier) SetWriter(w io.Writer) {
	n.mu.Lock()
	n.writer = w
	n.mu.Unlock()
}

func (n *pipeNotifier) Notify(title, message string, canRequestTime bool) error {
	item := toastNotification{
		title:          title,
		message:        message,
		canRequestTime: canRequestTime,
	}
	select {
	case <-n.stopCh:
		return nil
	default:
	}
	select {
	case n.queue <- item:
		return nil
	default:
		// Bounded queue full: evict oldest pending toast and enqueue newest without blocking.
		select {
		case <-n.queue:
		default:
		}
		select {
		case n.queue <- item:
		default:
		}
		return nil
	}
}

func (n *pipeNotifier) Close() {
	n.stopOnce.Do(func() {
		close(n.stopCh)
	})
	<-n.doneCh
}

func (n *pipeNotifier) dispatchLoop() {
	defer close(n.doneCh)
	for {
		select {
		case <-n.stopCh:
			return
		case item := <-n.queue:
			n.deliver(item)
		}
	}
}

func (n *pipeNotifier) deliver(item toastNotification) {
	n.mu.Lock()
	w := n.writer
	fb := n.fallback
	n.mu.Unlock()

	if w != nil {
		err := ipc.WriteMessage(w, ipc.Message{
			Type:           ipc.MsgToast,
			Title:          item.title,
			Text:           item.message,
			CanRequestTime: item.canRequestTime,
		})
		if err == nil {
			return
		}
	}
	if fb != nil {
		_ = fb.Notify(item.title, item.message, item.canRequestTime)
	}
}

// Runtime coordinates clock, policy evaluation, enforcement, offline state, transport, and IPC.
type Runtime struct {
	dataDir string
	version string
	bootID  string
	cfg     config.AgentConfig
	token   string
	clk     *clock.MonotonicClock
	enf     *enforcer.Enforcer
	cli     *transport.Client
	notif   *pipeNotifier

	mu                    sync.Mutex
	policyVersion         int64
	lastPolicyServerEpoch int64
	cachedPolicy          *protocol.PolicySyncPayload
	localDate             string
	localUsedSec          int
	localStudySec         int
	lastSeq               int64
	screenLocked          bool
	foregroundApp         string
	idleSec               int
	lastHelperTelemetry   time.Time
	lastTimeReqAt         time.Time

	bucketActiveSec int
	bucketStudySec  int
	bucketApps      map[string]int

	lastSkewAlertUTC  int64
	lastAdminAlertUTC int64
	evalTriggerCh     chan struct{}
}

// NewRuntime loads config, DPAPI credentials, and HMAC-verified offline state from dataDir.
func NewRuntime(dataDir, version string) (*Runtime, error) {
	cfg, err := config.Load(dataDir)
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}
	creds, err := storage.LoadCredentials(dataDir)
	if err != nil {
		return nil, fmt.Errorf("load DPAPI credentials: %w", err)
	}

	clk := clock.New(clock.WithMonoSource(winapi.GetTickCount64))
	notif := newPipeNotifier(enforcer.OSNotifier{ProcMgr: enforcer.OSProcessManager{}})
	bootID := protocol.NewBootID()

	r := &Runtime{
		dataDir:       dataDir,
		version:       version,
		bootID:        bootID,
		cfg:           cfg,
		token:         creds.AgentToken,
		clk:           clk,
		notif:         notif,
		bucketApps:    make(map[string]int),
		evalTriggerCh: make(chan struct{}, 4),
	}

	r.enf = enforcer.New(
		enforcer.OSProcessManager{},
		enforcer.OSScreenLocker{},
		notif,
		enforcer.Hooks{
			OnUnlockUntil: func(_ int64) {
				r.triggerEval()
			},
			OnSyncRequested: func() {
				r.triggerEval()
			},
		},
	)

	// Restore HMAC+DPAPI offline state if present.
	var restoredUsage []protocol.UsageDeltaPayload
	var restoredEvents []protocol.EventPayload
	if st, err := storage.LoadState(dataDir, creds.AgentToken); err == nil {
		r.policyVersion = st.PolicyVersion
		r.lastPolicyServerEpoch = st.LastPolicyServerEpoch
		r.cachedPolicy = st.CachedPolicy
		r.localDate = st.LocalDate
		r.localUsedSec = st.LocalUsedSeconds
		r.localStudySec = st.LocalStudySeconds
		r.lastSeq = st.LastSeq
		restoredUsage = st.PendingUsage
		restoredEvents = st.PendingEvents

		skew := r.clk.LoadAnchor(st.ClockAnchor)
		if skew.Detected {
			log.Printf("[clock] tamper detected on startup: %s (drift=%ds)", skew.Reason, skew.DriftSec)
			restoredEvents = append(restoredEvents, protocol.EventPayload{
				Kind:   protocol.EventTamperAlert,
				Reason: protocol.TamperClockSkewDetected,
				Detail: map[string]any{
					"reason":    skew.Reason,
					"drift_sec": skew.DriftSec,
				},
			})
		}
	} else if !os.IsNotExist(err) {
		log.Printf("[storage] offline state integrity warning (%v) — starting clean & alerting server", err)
		restoredEvents = append(restoredEvents, protocol.EventPayload{
			Kind:   protocol.EventTamperAlert,
			Reason: "offline_state_tampered",
		})
	}

	osInfo := fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH)
	cli, err := transport.NewClient(transport.ClientConfig{
		ServerURL:    cfg.ServerURL,
		WSPath:       cfg.WSPath,
		EndpointID:   cfg.EndpointID,
		AgentToken:   creds.AgentToken,
		AgentVersion: version,
		OSInfo:       osInfo,
		BootID:       bootID,
		Clock:        clk,
		HeartbeatSec: cfg.HeartbeatIntervalSec,
		Handlers: transport.Handlers{
			CurrentPolicyVersion:     r.currentPolicyVersion,
			CurrentPolicyServerEpoch: r.currentPolicyServerEpoch,
			BuildHeartbeat:           r.buildHeartbeat,
			OnHelloAck:               r.onHelloAck,
			OnPolicySync:             r.onPolicySync,
			OnUsageAck:               r.onUsageAck,
			OnCommand: func(ctx context.Context, cmd protocol.CommandPayload) protocol.CommandAckPayload {
				return r.enf.ExecuteCommand(ctx, cmd, r.clk.NowUTC().Unix())
			},
		},
	})
	if err != nil {
		notif.Close()
		return nil, fmt.Errorf("init transport client: %w", err)
	}
	cli.RestoreQueues(restoredUsage, restoredEvents)
	r.cli = cli

	// Remove any leftover .old executable from a prior self-update.
	if exe, err := os.Executable(); err == nil {
		updater.CleanupOldBinary(exe)
	}

	return r, nil
}

// Run starts the transport, telemetry/enforcement loops, and blocks until ctx is cancelled.
func (r *Runtime) Run(ctx context.Context) error {
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = r.cli.Run(ctx)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		r.telemetryAndPolicyLoop(ctx)
	}()

	<-ctx.Done()
	r.cli.SendCleanShutdown("service_stop")
	r.persistState()
	r.notif.Close()
	wg.Wait()
	return nil
}

// NotifyScreenLocked updates interactive lock state from Windows SCM SessionChange notifications.
func (r *Runtime) NotifyScreenLocked(locked bool) {
	r.mu.Lock()
	r.screenLocked = locked
	r.mu.Unlock()
}

// EmitTamperAlert sends or buffers a tamper_alert event.
func (r *Runtime) EmitTamperAlert(ctx context.Context, reason string, detail map[string]any) {
	r.cli.SendEvent(ctx, protocol.EventPayload{
		Kind:    protocol.EventTamperAlert,
		Subkind: reason,
		Reason:  reason,
		Detail:  detail,
	})
}

// CheckInteractiveAdmin emits admin_user_detected if the active Windows session user is an Administrator.
func (r *Runtime) CheckInteractiveAdmin(ctx context.Context, sessionID uint32) {
	isAdmin, err := winapi.IsInteractiveUserAdmin(sessionID)
	if err != nil || !isAdmin {
		return
	}
	nowSec := r.clk.NowUTC().Unix()
	r.mu.Lock()
	if nowSec-r.lastAdminAlertUTC < 3600 {
		r.mu.Unlock()
		return
	}
	r.lastAdminAlertUTC = nowSec
	r.mu.Unlock()

	log.Printf("[security] interactive session %d is running as Windows Administrator — recommend Standard User", sessionID)
	r.EmitTamperAlert(ctx, protocol.TamperAdminUserDetected, map[string]any{
		"session_id": sessionID,
	})
}

// HandleHelperConnection serves a verified --ui-helper Named Pipe connection until closed or ctx cancelled.
func (r *Runtime) HandleHelperConnection(ctx context.Context, conn io.ReadWriteCloser) {
	r.notif.SetWriter(conn)
	defer func() {
		r.notif.SetWriter(nil)
		_ = conn.Close()
	}()

	reader := bufio.NewReader(conn)
	for {
		if ctx.Err() != nil {
			_ = ipc.WriteMessage(conn, ipc.Message{Type: ipc.MsgShutdown})
			return
		}
		msg, err := ipc.ReadMessage(reader)
		if err != nil {
			return
		}
		switch msg.Type {
		case ipc.MsgTelemetry:
			r.mu.Lock()
			r.foregroundApp = msg.ForegroundApp
			r.idleSec = msg.IdleSec
			// HIGH-09: NEVER allow untrusted IPC msg.ScreenLocked to pause quota counting.
			// Lock state is updated exclusively by Windows SCM WTS SessionChange events.
			r.lastHelperTelemetry = time.Now()
			r.mu.Unlock()

		case ipc.MsgTimeRequest:
			now := time.Now()
			r.mu.Lock()
			if !r.lastTimeReqAt.IsZero() && now.Sub(r.lastTimeReqAt) < timeRequestRateLimitWindow {
				r.mu.Unlock()
				continue
			}
			r.lastTimeReqAt = now
			r.mu.Unlock()

			mins := msg.RequestedMinutes
			if mins < 5 {
				mins = 15
			}
			if r.cli != nil {
				r.cli.SendEvent(ctx, protocol.EventPayload{
					Kind:             protocol.EventTimeRequest,
					Reason:           msg.Reason,
					RequestedMinutes: mins,
					Minutes:          mins,
				})
			}
		}
	}
}

func (r *Runtime) telemetryAndPolicyLoop(ctx context.Context) {
	sampleTick := time.NewTicker(5 * time.Second)
	evalTick := time.NewTicker(15 * time.Second)
	usageTick := time.NewTicker(60 * time.Second)
	defer sampleTick.Stop()
	defer evalTick.Stop()
	defer usageTick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-sampleTick.C:
			r.sampleUsageStep(5)
		case <-evalTick.C:
			r.evaluateAndEnforce(ctx)
		case <-r.evalTriggerCh:
			r.evaluateAndEnforce(ctx)
		case <-usageTick.C:
			r.flushUsageMinute(ctx)
			r.persistState()
		}
	}
}

func (r *Runtime) sampleUsageStep(stepSec int) {
	nowUTC := r.clk.NowUTC()
	tz := r.effectiveTimezone()
	today := quota.LocalDateString(nowUTC, tz)

	r.mu.Lock()
	if r.localDate != "" && r.localDate != today {
		// Local midnight rollover in child's timezone resets local daily counters.
		r.localUsedSec = 0
		r.localStudySec = 0
		r.bucketActiveSec = 0
		r.bucketStudySec = 0
		r.bucketApps = make(map[string]int)
	}
	r.localDate = today
	locked := r.screenLocked
	idleSec := r.idleSec
	fgApp := r.foregroundApp
	helperStale := time.Since(r.lastHelperTelemetry) > 15*time.Second
	var allowedAlways []string
	if r.cachedPolicy != nil {
		allowedAlways = r.cachedPolicy.Policy.AllowedAppsAlways
	}
	r.mu.Unlock()

	if locked {
		return
	}

	// Fallback when --ui-helper is unavailable: detect active interactive processes from Session 0.
	if helperStale {
		if sid, ok := winapi.ActiveConsoleSessionID(); ok {
			if procs, err := winapi.EnumerateProcesses(); err == nil {
				for _, p := range procs {
					if p.SessionID == sid && p.Name != "" && !enforcer.IsProtectedProcess(p.Name) {
						fgApp = p.Name
						break
					}
				}
			}
			idleSec = 0
		} else {
			return
		}
	}

	if idleSec >= r.cfg.IdleThresholdSec {
		return
	}

	isStudyApp := false
	for _, a := range allowedAlways {
		if protocol.SanitizeAppName(a) == fgApp && fgApp != "" {
			isStudyApp = true
			break
		}
	}

	r.mu.Lock()
	if isStudyApp {
		r.localStudySec += stepSec
		r.bucketStudySec += stepSec
	} else {
		r.localUsedSec += stepSec
		r.bucketActiveSec += stepSec
	}
	if fgApp != "" {
		r.bucketApps[fgApp] += stepSec
	}
	r.mu.Unlock()
}

func (r *Runtime) flushUsageMinute(ctx context.Context) {
	r.mu.Lock()
	active := r.bucketActiveSec
	study := r.bucketStudySec
	apps := r.bucketApps
	dateLocal := r.localDate
	if dateLocal == "" {
		dateLocal = quota.LocalDateString(r.clk.NowUTC(), r.effectiveTimezone())
	}
	if active == 0 && study == 0 && len(apps) == 0 {
		r.mu.Unlock()
		return
	}
	r.lastSeq++
	seq := r.lastSeq
	r.bucketActiveSec = 0
	r.bucketStudySec = 0
	r.bucketApps = make(map[string]int)
	r.mu.Unlock()

	delta := protocol.UsageDeltaPayload{
		Seq:            seq,
		BootID:         r.bootID,
		DateLocal:      dateLocal,
		WindowSec:      60,
		ActiveDeltaSec: active,
		StudyDeltaSec:  study,
		AppDeltas:      apps,
	}
	r.cli.SendUsageDelta(ctx, delta)
}

func (r *Runtime) evaluateAndEnforce(ctx context.Context) {
	skew := r.clk.CheckSkew()
	if skew.Detected {
		r.mu.Lock()
		shouldAlert := skew.TrustedUTCSec-r.lastSkewAlertUTC >= 300
		if shouldAlert {
			r.lastSkewAlertUTC = skew.TrustedUTCSec
		}
		r.mu.Unlock()
		if shouldAlert {
			log.Printf("[clock] clock_skew_detected: drift=%ds reason=%s", skew.DriftSec, skew.Reason)
			r.EmitTamperAlert(ctx, protocol.TamperClockSkewDetected, map[string]any{
				"drift_sec": skew.DriftSec,
				"reason":    skew.Reason,
			})
		}
	}

	nowUTC := time.Unix(skew.TrustedUTCSec, 0).UTC()

	r.mu.Lock()
	cached := r.cachedPolicy
	localUsed := r.localUsedSec
	localStudy := r.localStudySec
	r.mu.Unlock()

	if cached == nil {
		return
	}

	tz := cached.TZ
	if strings.TrimSpace(tz) == "" {
		tz = r.cfg.Timezone
	}
	today := quota.LocalDateString(nowUTC, tz)
	otherUsed := cached.UsedSecondsOtherEndpoints
	serverUsed := cached.UsedSecondsToday
	bonus := cached.BonusMinutesToday
	if cached.DateLocal != "" && cached.DateLocal != today {
		// Cached policy belongs to yesterday; reset yesterday's usage counters while offline!
		otherUsed = 0
		serverUsed = 0
		bonus = 0
	}
	totalUsed := otherUsed + localUsed
	if serverUsed > totalUsed {
		totalUsed = serverUsed
	}

	polCopy := cached.Policy
	eval := quota.Evaluate(quota.EvaluationInput{
		Child:        cached.ChildState,
		Policy:       &polCopy,
		Schedules:    cached.Schedules,
		UsedSeconds:  totalUsed,
		StudySeconds: localStudy,
		BonusMinutes: bonus,
		NowUTC:       nowUTC,
		Timezone:     tz,
	})

	_ = r.enf.ApplyEvaluation(eval, &polCopy, nowUTC.Unix())
}

func (r *Runtime) persistState() {
	r.mu.Lock()
	st := storage.OfflineState{
		PolicyVersion:         r.policyVersion,
		LastPolicyServerEpoch: r.lastPolicyServerEpoch,
		CachedPolicy:          r.cachedPolicy,
		ClockAnchor:           r.clk.Snapshot(),
		LastSeq:               r.lastSeq,
		LocalDate:             r.localDate,
		LocalUsedSeconds:      r.localUsedSec,
		LocalStudySeconds:     r.localStudySec,
		UpdatedUTCEpoch:       r.clk.NowUTC().Unix(),
	}
	r.mu.Unlock()

	if r.cli != nil {
		st.PendingUsage, st.PendingEvents = r.cli.SnapshotQueues()
	}
	if err := storage.SaveState(r.dataDir, r.token, st); err != nil {
		log.Printf("[storage] persistState failed: %v", err)
	}
}

func (r *Runtime) currentPolicyVersion() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.policyVersion
}

func (r *Runtime) currentPolicyServerEpoch() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastPolicyServerEpoch
}

func (r *Runtime) effectiveTimezone() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cachedPolicy != nil && strings.TrimSpace(r.cachedPolicy.TZ) != "" {
		return r.cachedPolicy.TZ
	}
	return r.cfg.Timezone
}

func (r *Runtime) buildHeartbeat() protocol.HeartbeatPayload {
	r.mu.Lock()
	locked := r.screenLocked
	fg := r.foregroundApp
	idle := r.idleSec
	r.mu.Unlock()

	enfState := r.enf.State()
	agentState := "online"
	switch {
	case locked || enfState == "locked" || enfState == "sleep":
		agentState = "locked"
	case enfState == "study":
		agentState = "studying"
	case idle >= r.cfg.IdleThresholdSec:
		agentState = "idle"
	}

	return protocol.HeartbeatPayload{
		UptimeSec:        r.clk.UptimeSec(),
		ScreenLocked:     locked,
		ForegroundApp:    protocol.SanitizeAppName(fg),
		State:            agentState,
		EnforcementState: enfState,
		LocalUTCEpoch:    time.Now().UTC().Unix(),
	}
}

func (r *Runtime) onHelloAck(ack protocol.HelloAckPayload) {
	if ack.ServerUTCEpoch > 0 {
		skew := r.clk.SyncServer(ack.ServerUTCEpoch)
		if skew.Detected {
			log.Printf("[clock] skew on hello_ack: drift=%ds", skew.DriftSec)
		}
	}
	r.triggerEval()
}

func (r *Runtime) onPolicySync(_ []byte, p *protocol.PolicySyncPayload) {
	r.mu.Lock()
	// MED-03: Enforce monotonic ServerUTCEpoch to block same-version policy replays.
	if r.lastPolicyServerEpoch > 0 && p.ServerUTCEpoch < r.lastPolicyServerEpoch {
		r.mu.Unlock()
		return
	}
	if p.ServerUTCEpoch > r.lastPolicyServerEpoch {
		r.lastPolicyServerEpoch = p.ServerUTCEpoch
	}
	r.policyVersion = p.PolicyVersion
	pCopy := *p
	r.cachedPolicy = &pCopy
	// MED-03: Reset local usage counters ONLY when date strictly advances forward (YYYY-MM-DD).
	if p.DateLocal != "" {
		if r.localDate == "" {
			r.localDate = p.DateLocal
		} else if p.DateLocal > r.localDate {
			r.localDate = p.DateLocal
			r.localUsedSec = 0
			r.localStudySec = 0
		}
	}
	r.mu.Unlock()

	r.persistState()
	r.triggerEval()
}

func (r *Runtime) onUsageAck(ack protocol.UsageAckPayload) {
	if !ack.OK {
		return
	}
	if used := ack.EffectiveUsedSeconds(); used > 0 {
		r.mu.Lock()
		if r.cachedPolicy != nil && used > r.cachedPolicy.UsedSecondsToday {
			r.cachedPolicy.UsedSecondsToday = used
		}
		r.mu.Unlock()
	}
}

func (r *Runtime) triggerEval() {
	select {
	case r.evalTriggerCh <- struct{}{}:
	default:
	}
}
