// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

package service

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/clock"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/config"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/ipc"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/protocol"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/storage"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/transport"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/updater"
)

type blockingWriter struct {
	unblock chan struct{}
}

func (b *blockingWriter) Write(p []byte) (int, error) {
	<-b.unblock
	return len(p), nil
}

func TestPipeNotifier_NonBlockingBoundedQueue_HIGH07(t *testing.T) {
	unblock := make(chan struct{})
	bw := &blockingWriter{unblock: unblock}
	n := newPipeNotifier(nil)
	n.SetWriter(bw)
	defer func() {
		close(unblock)
		n.Close()
	}()

	done := make(chan struct{})
	go func() {
		// Enqueue > 16 toasts while writer is completely blocked — Notify MUST NOT block!
		for i := 0; i < 40; i++ {
			_ = n.Notify("Title", "Message", true)
		}
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("HIGH-07 violation: pipeNotifier.Notify blocked when pipe writer stalled!")
	}
}

type bufReadWriteCloser struct {
	r io.Reader
	w bytes.Buffer
}

func (b *bufReadWriteCloser) Read(p []byte) (int, error)  { return b.r.Read(p) }
func (b *bufReadWriteCloser) Write(p []byte) (int, error) { return b.w.Write(p) }
func (b *bufReadWriteCloser) Close() error                { return nil }

func TestHandleHelperConnection_IgnoresScreenLockedAndRateLimitsTimeRequest_HIGH09(t *testing.T) {
	cli, err := transport.NewClient(transport.ClientConfig{
		ServerURL:  "http://127.0.0.1:8080",
		AgentToken: "fmp_ag_runtime_test_token",
	})
	if err != nil {
		t.Fatal(err)
	}
	notif := newPipeNotifier(nil)
	defer notif.Close()

	rt := &Runtime{
		clk:           clock.New(),
		cli:           cli,
		notif:         notif,
		bucketApps:    make(map[string]int),
		evalTriggerCh: make(chan struct{}, 4),
	}

	var in bytes.Buffer
	// 1. Spoofed ScreenLocked=true telemetry MUST NOT set rt.screenLocked!
	_ = ipc.WriteMessage(&in, ipc.Message{
		Type:          ipc.MsgTelemetry,
		ForegroundApp: "roblox.exe",
		IdleSec:       0,
		ScreenLocked:  true,
	})
	// 2. Burst of 3 time_request messages inside 60s -> ONLY 1 allowed!
	for i := 0; i < 3; i++ {
		_ = ipc.WriteMessage(&in, ipc.Message{
			Type:             ipc.MsgTimeRequest,
			RequestedMinutes: 15,
			Reason:           "Xin thêm giờ",
		})
	}

	conn := &bufReadWriteCloser{r: &in}
	rt.HandleHelperConnection(context.Background(), conn)

	rt.mu.Lock()
	locked := rt.screenLocked
	fg := rt.foregroundApp
	rt.mu.Unlock()

	if locked {
		t.Fatal("HIGH-09 violation: IPC msg.ScreenLocked=true must NEVER set screenLocked=true")
	}
	if fg != "roblox.exe" {
		t.Fatalf("expected foregroundApp=roblox.exe, got %q", fg)
	}
	_, events := cli.SnapshotQueues()
	if len(events) != 1 || events[0].Kind != protocol.EventTimeRequest {
		t.Fatalf("HIGH-09 violation: expected exactly 1 rate-limited time_request event, got %d (%+v)", len(events), events)
	}
}

func TestOnPolicySync_MonotonicEpochAndForwardDateResetOnly_MED03(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.ServerURL = "http://127.0.0.1:8080"
	cfg.EndpointID = "ep_1"
	cfg.ChildID = "chd_1"
	if err := config.Save(dir, cfg); err != nil {
		t.Fatal(err)
	}
	if err := storage.SaveCredentials(dir, storage.Credentials{AgentToken: "fmp_ag_runtime_sync_tok"}); err != nil {
		t.Fatal(err)
	}

	rt, err := NewRuntime(dir, "0.3.0")
	if err != nil {
		t.Fatalf("NewRuntime failed: %v", err)
	}
	defer rt.notif.Close()

	rt.onPolicySync(nil, &protocol.PolicySyncPayload{
		PolicyVersion:  5,
		ServerUTCEpoch: 1798468200,
		DateLocal:      "2026-12-28",
	})

	rt.mu.Lock()
	rt.localUsedSec = 1800
	rt.mu.Unlock()

	// 1. Replayed policy with older ServerUTCEpoch at SAME policy_version MUST be ignored!
	rt.onPolicySync(nil, &protocol.PolicySyncPayload{
		PolicyVersion:  5,
		ServerUTCEpoch: 1798468100,
		DateLocal:      "2026-12-27",
	})
	rt.mu.Lock()
	if rt.lastPolicyServerEpoch != 1798468200 || rt.localDate != "2026-12-28" || rt.localUsedSec != 1800 {
		t.Fatalf("MED-03 violation: older server_utc_epoch overwrote state: epoch=%d date=%q used=%d",
			rt.lastPolicyServerEpoch, rt.localDate, rt.localUsedSec)
	}
	rt.mu.Unlock()

	// 2. Newer epoch but OLDER DateLocal MUST NOT reset localUsedSec!
	rt.onPolicySync(nil, &protocol.PolicySyncPayload{
		PolicyVersion:  5,
		ServerUTCEpoch: 1798468300,
		DateLocal:      "2026-12-27",
	})
	rt.mu.Lock()
	if rt.localUsedSec != 1800 || rt.localDate != "2026-12-28" {
		t.Fatalf("MED-03 violation: older DateLocal reset usage counters: date=%q used=%d", rt.localDate, rt.localUsedSec)
	}
	rt.mu.Unlock()

	// 3. Strictly newer DateLocal ("2026-12-29" > "2026-12-28") resets local counters cleanly!
	rt.onPolicySync(nil, &protocol.PolicySyncPayload{
		PolicyVersion:  5,
		ServerUTCEpoch: 1798500000,
		DateLocal:      "2026-12-29",
	})
	rt.mu.Lock()
	if rt.localDate != "2026-12-29" || rt.localUsedSec != 0 {
		t.Fatalf("expected forward date advance to reset localUsedSec, got date=%q used=%d", rt.localDate, rt.localUsedSec)
	}
	rt.mu.Unlock()
}

func TestRuntime_TriggerUpdateCheckEmitsEventAndSignalsRestart(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.ServerURL = "http://127.0.0.1:8080"
	cfg.EndpointID = "ep_upd"
	cfg.ChildID = "chd_upd"
	if err := config.Save(dir, cfg); err != nil {
		t.Fatal(err)
	}
	if err := storage.SaveCredentials(dir, storage.Credentials{AgentToken: "fmp_ag_runtime_upd_tok"}); err != nil {
		t.Fatal(err)
	}

	rt, err := NewRuntime(dir, "0.3.1-dev")
	if err != nil {
		t.Fatalf("NewRuntime failed: %v", err)
	}
	rt.exePathOverride = dir + "/fmp-agent.exe"
	rt.updateFn = func(_ context.Context, _ string, curVer string) (updater.UpdateOutcome, error) {
		return updater.UpdateOutcome{
			Updated:        true,
			CurrentVersion: curVer,
			TargetVersion:  "v0.3.2",
		}, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rt.TriggerUpdateCheck()
	runErr := rt.Run(ctx)
	if !errors.Is(runErr, ErrRestartForUpdate) {
		t.Fatalf("expected ErrRestartForUpdate, got %v", runErr)
	}

	_, events := rt.cli.SnapshotQueues()
	found := false
	for _, ev := range events {
		if ev.Kind == protocol.EventUpdateResult && ev.Detail["status"] == "updated_restarting" && ev.Detail["target_version"] == "v0.3.2" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected update_result event queued, got %+v", events)
	}
}

func TestRuntime_UpdateCheckCooldown(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.ServerURL = "http://127.0.0.1:8080"
	cfg.EndpointID = "ep_cool"
	cfg.ChildID = "chd_cool"
	if err := config.Save(dir, cfg); err != nil {
		t.Fatal(err)
	}
	if err := storage.SaveCredentials(dir, storage.Credentials{AgentToken: "fmp_ag_runtime_cool_tok"}); err != nil {
		t.Fatal(err)
	}

	rt, err := NewRuntime(dir, "0.3.2")
	if err != nil {
		t.Fatalf("NewRuntime failed: %v", err)
	}
	defer rt.notif.Close()

	calls := 0
	rt.exePathOverride = dir + "/fmp-agent.exe"
	rt.updateCooldown = 60 * time.Second
	rt.updateFn = func(_ context.Context, _ string, curVer string) (updater.UpdateOutcome, error) {
		calls++
		return updater.UpdateOutcome{
			Updated:        false,
			CurrentVersion: curVer,
			TargetVersion:  curVer,
		}, nil
	}

	rt.performSelfUpdate(context.Background())
	rt.performSelfUpdate(context.Background())
	rt.performSelfUpdate(context.Background())
	if calls != 1 {
		t.Fatalf("expected updateFn called exactly once due to cooldown, got %d", calls)
	}
}
