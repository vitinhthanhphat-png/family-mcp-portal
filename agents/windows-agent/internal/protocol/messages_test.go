// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

func TestActionAllowlist_SEC23(t *testing.T) {
	allowed := []string{ActionLockNow, ActionUnlockUntil, ActionKillApp, ActionToast, ActionSyncPolicy, ActionCheckUpdate}
	for _, a := range allowed {
		if !IsAllowedAction(a) {
			t.Errorf("expected allowed action %q", a)
		}
	}

	forbidden := []string{"exec_cmd", "powershell", "cmd", "shell", "download_exec", "reboot", "uninstall", ""}
	for _, a := range forbidden {
		if IsAllowedAction(a) {
			t.Errorf("SEC-23 violation: action %q MUST be rejected", a)
		}
	}
}

func TestVerifyPolicySync_HMACAndMonotonicVersion(t *testing.T) {
	token := "fmp_ag_0123456789abcdef0123456789abcdef"

	base := map[string]any{
		"policy_version":               int64(5),
		"tz":                           "Asia/Ho_Chi_Minh",
		"date_local":                   "2026-12-28",
		"child_state":                  map[string]any{"id": "chd_1", "is_paused": false, "manual_mode": ""},
		"policy":                       map[string]any{"daily_limit_minutes": 60, "weekend_limit_minutes": 120},
		"schedules":                    []any{map[string]any{"label": "Giờ học", "kind": "study_focus", "days_mask": "1,2,3,4,5", "start_hhmm": "19:30", "end_hhmm": "21:00", "action": "block_entertainment", "enabled": true}},
		"used_seconds_other_endpoints": 300,
		"used_seconds_today":           1200,
		"bonus_minutes_today":          15,
		"effective_mode":               "free",
		"remaining_sec":                3300,
	}

	rawUnsigned, err := json.Marshal(base)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}

	// Test both UTF-8 canonical (ensure_ascii=False) and Python ASCII-escaped canonical (ensure_ascii=True).
	for _, ensureASCII := range []bool{false, true} {
		sig, err := ComputePolicyHMAC(rawUnsigned, token, ensureASCII)
		if err != nil {
			t.Fatalf("ComputePolicyHMAC failed: %v", err)
		}
		signedObj := make(map[string]any, len(base)+1)
		for k, v := range base {
			signedObj[k] = v
		}
		signedObj["policy_hmac"] = sig
		rawSigned, _ := json.Marshal(signedObj)

		parsed, err := VerifyPolicySync(rawSigned, token, 5)
		if err != nil {
			t.Fatalf("VerifyPolicySync(ensureASCII=%v) failed: %v", ensureASCII, err)
		}
		if parsed.PolicyVersion != 5 || parsed.UsedSecondsToday != 1200 {
			t.Fatalf("unexpected parsed policy_sync: %+v", parsed)
		}

		// Downgrade attack: current version is 6, incoming is 5 -> MUST reject!
		if _, err := VerifyPolicySync(rawSigned, token, 6); !errors.Is(err, ErrPolicyDowngrade) {
			t.Fatalf("expected ErrPolicyDowngrade, got: %v", err)
		}

		// Tampered field: change bonus_minutes_today to 999 without updating HMAC -> MUST reject!
		signedObj["bonus_minutes_today"] = 999
		rawTampered, _ := json.Marshal(signedObj)
		if _, err := VerifyPolicySync(rawTampered, token, 1); !errors.Is(err, ErrInvalidPolicyHMAC) {
			t.Fatalf("expected ErrInvalidPolicyHMAC on tampered payload, got: %v", err)
		}
	}
}

func TestCommandGuard_LRU256AndExpiry(t *testing.T) {
	guard := NewCommandGuard(256)
	now := int64(1798468200)

	// Reject arbitrary shell action.
	err := guard.ValidateAndRecord(CommandPayload{
		CmdID:           "cmd_rce",
		Action:          "powershell",
		ExpiresUTCEpoch: now + 60,
	}, now)
	if !errors.Is(err, ErrUnsupportedAction) {
		t.Fatalf("expected ErrUnsupportedAction, got %v", err)
	}

	// Reject expired command.
	err = guard.ValidateAndRecord(CommandPayload{
		CmdID:           "cmd_old",
		Action:          ActionLockNow,
		ExpiresUTCEpoch: now - 1,
	}, now)
	if !errors.Is(err, ErrCommandExpired) {
		t.Fatalf("expected ErrCommandExpired, got %v", err)
	}

	// Accept valid command, then reject replay of the exact same cmd_id.
	cmd := CommandPayload{
		CmdID:           "cmd_000",
		Action:          ActionLockNow,
		IssuedUTCEpoch:  now - 5,
		ExpiresUTCEpoch: now + 60,
	}
	if err := guard.ValidateAndRecord(cmd, now); err != nil {
		t.Fatalf("expected first execution to pass, got %v", err)
	}
	if err := guard.ValidateAndRecord(cmd, now); !errors.Is(err, ErrReplayCommand) {
		t.Fatalf("expected ErrReplayCommand on duplicate cmd_id, got %v", err)
	}

	// Fill LRU past 256 entries and verify bounded cap = 256.
	for i := 1; i <= 260; i++ {
		c := CommandPayload{
			CmdID:           fmt.Sprintf("cmd_%03d", i),
			Action:          ActionToast,
			ExpiresUTCEpoch: now + 60,
		}
		if err := guard.ValidateAndRecord(c, now); err != nil {
			t.Fatalf("entry %d failed: %v", i, err)
		}
	}
	if guard.Len() != 256 {
		t.Fatalf("expected LRU bounded to 256, got %d", guard.Len())
	}
	// Recent entry cmd_260 is still blocked from replay.
	if err := guard.ValidateAndRecord(CommandPayload{CmdID: "cmd_260", Action: ActionToast, ExpiresUTCEpoch: now + 60}, now); !errors.Is(err, ErrReplayCommand) {
		t.Fatalf("expected cmd_260 replay blocked, got %v", err)
	}
}

func TestSanitizeAppName_SEC24(t *testing.T) {
	cases := map[string]string{
		`C:\Program Files\Google\Chrome\Application\chrome.exe`: "chrome.exe",
		`/usr/bin/RobloxPlayerBeta.exe`:                         "robloxplayerbeta.exe",
		"  Minecraft.exe\r\n":                                   "minecraft.exe",
		`bad;rm -rf /|calc.exe`:                                 "calc.exe",
		"":                                                      "",
	}
	for in, want := range cases {
		if got := SanitizeAppName(in); got != want {
			t.Errorf("SanitizeAppName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPythonAgentWssWireParity(t *testing.T) {
	token := "fmp_ag_python_interop_token_123456"

	// Exact flat policy_sync shape generated by app/gateways/agent_wss.py build_policy_sync_payload().
	flatBody := map[string]any{
		"endpoint_id":           "ep_1",
		"child_id":              "chd_1",
		"child_name":            "Bé Minh",
		"policy_id":             "pol_1",
		"policy_version":        int64(3),
		"tz":                    "Asia/Ho_Chi_Minh",
		"server_utc":            "2026-12-28T13:00:00+00:00",
		"server_utc_epoch":      int64(1798462800),
		"effective_mode":        "study",
		"network_action":        "block_entertainment",
		"reason_vi":             "Đang bật Giờ học.",
		"daily_limit_minutes":   60,
		"weekend_limit_minutes": 120,
		"school_days_mask":      "1,2,3,4,5",
		"used_seconds":          1500,
		"study_seconds":         300,
		"bonus_minutes":         15,
		"limit_seconds":         4500,
		"remaining_seconds":     3000,
		"blocked_services":      []string{"youtube", "tiktok"},
		"blocked_apps":          []string{"RobloxPlayerBeta.exe"},
		"allowed_apps_always":   []string{"zoom.exe"},
		"warn_before_minutes":   5,
		"offline_grace_minutes": 15,
		"enforcement_mode":      "hard",
		"schedules":             []any{},
		"manual_mode":           "",
		"manual_mode_until":     "",
		"is_paused":             false,
		"pause_until":           "",
	}
	rawUnsigned, err := json.Marshal(flatBody)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := ComputePolicyHMAC(rawUnsigned, token, false)
	if err != nil {
		t.Fatal(err)
	}
	flatBody["policy_hmac"] = sig
	rawSigned, _ := json.Marshal(flatBody)

	parsed, err := VerifyPolicySync(rawSigned, token, 1)
	if err != nil {
		t.Fatalf("VerifyPolicySync flat Python payload failed: %v", err)
	}
	if parsed.ChildState.ID != "chd_1" || parsed.UsedSecondsToday != 1500 || parsed.BonusMinutesToday != 15 || parsed.RemainingSec != 3000 {
		t.Fatalf("flat normalization mismatch: %+v", parsed)
	}
	if parsed.Policy.DailyLimitMinutes == nil || *parsed.Policy.DailyLimitMinutes != 60 || parsed.Policy.EnforcementMode != "hard" {
		t.Fatalf("flat policy fields mismatch: %+v", parsed.Policy)
	}
	if parsed.DateLocal != "2026-12-28" {
		t.Fatalf("expected derived DateLocal=2026-12-28, got %q", parsed.DateLocal)
	}

	// Verify agent_wss.py command expires_at ISO format.
	guard := NewCommandGuard(16)
	cmd := CommandPayload{
		CmdID:     "cmd_py_1",
		Action:    ActionLockNow,
		ExpiresAt: "2026-12-28T13:02:00+00:00",
	}
	if err := guard.ValidateAndRecord(cmd, 1798462800); err != nil {
		t.Fatalf("expected ISO expires_at command valid, got %v", err)
	}

	// Verify agent_wss.py usage_ack ack_seq / total_child_used_sec fields.
	var ack UsageAckPayload
	if err := json.Unmarshal([]byte(`{"ok":true,"ack_seq":42,"total_child_used_sec":1800,"remaining_sec":1800}`), &ack); err != nil {
		t.Fatal(err)
	}
	if ack.EffectiveSeq() != 42 || ack.EffectiveUsedSeconds() != 1800 {
		t.Fatalf("usage_ack python parity mismatch: %+v", ack)
	}
}

func TestVerifyPolicySyncWithEpoch_RejectsSameVersionReplay_MED03(t *testing.T) {
	token := "fmp_ag_replay_test_token_123456"
	makeSigned := func(ver int64, epoch int64) []byte {
		body := map[string]any{
			"policy_version":   ver,
			"server_utc_epoch": epoch,
			"effective_mode":   "free",
			"date_local":       "2026-12-28",
		}
		raw, _ := json.Marshal(body)
		sig, err := ComputePolicyHMAC(raw, token, false)
		if err != nil {
			t.Fatal(err)
		}
		body["policy_hmac"] = sig
		signed, _ := json.Marshal(body)
		return signed
	}

	older := makeSigned(5, 1798468000)
	newer := makeSigned(5, 1798468200)

	// Newer epoch accepted.
	p, err := VerifyPolicySyncWithEpoch(newer, token, 5, 1798468000)
	if err != nil || p.ServerUTCEpoch != 1798468200 {
		t.Fatalf("expected newer epoch accepted, got p=%+v err=%v", p, err)
	}
	// Equal epoch accepted (idempotent refresh).
	if _, err := VerifyPolicySyncWithEpoch(newer, token, 5, 1798468200); err != nil {
		t.Fatalf("expected equal epoch accepted, got %v", err)
	}
	// Older epoch at SAME policy_version MUST be rejected!
	if _, err := VerifyPolicySyncWithEpoch(older, token, 5, 1798468200); !errors.Is(err, ErrPolicyReplay) {
		t.Fatalf("expected ErrPolicyReplay for older server_utc_epoch, got %v", err)
	}
}

func TestCommandHMACAndMaxTTLCeiling_MED03(t *testing.T) {
	token := "fmp_ag_cmd_hmac_token_123456"
	now := int64(1798468200)

	cmdObj := map[string]any{
		"cmd_id":            "cmd_signed_1",
		"action":            ActionToast,
		"policy_version":    int64(2),
		"expires_utc_epoch": now + 120,
		"params":            map[string]any{"title": "Thông báo", "message": "Còn 5 phút"},
	}
	rawUnsigned, _ := json.Marshal(cmdObj)
	sig, err := ComputeCommandHMAC(rawUnsigned, token, false)
	if err != nil {
		t.Fatalf("ComputeCommandHMAC failed: %v", err)
	}

	// Unsigned (omitted cmd_hmac) remains compatible.
	if err := VerifyCommandHMAC(rawUnsigned, token); err != nil {
		t.Fatalf("expected omitted cmd_hmac allowed, got %v", err)
	}

	// Valid cmd_hmac passes.
	cmdObj["cmd_hmac"] = sig
	rawSigned, _ := json.Marshal(cmdObj)
	if err := VerifyCommandHMAC(rawSigned, token); err != nil {
		t.Fatalf("expected valid cmd_hmac accepted, got %v", err)
	}

	// Tampered params fails cmd_hmac verification!
	cmdObj["params"] = map[string]any{"title": "Tampered", "message": "Evil"}
	rawTampered, _ := json.Marshal(cmdObj)
	if err := VerifyCommandHMAC(rawTampered, token); !errors.Is(err, ErrInvalidCommandHMAC) {
		t.Fatalf("expected ErrInvalidCommandHMAC on tampered command, got %v", err)
	}

	// Expiry > trustedNowUTC + 600 must be rejected!
	guard := NewCommandGuard(16)
	err = guard.ValidateAndRecord(CommandPayload{
		CmdID:           "cmd_far_future",
		Action:          ActionLockNow,
		ExpiresUTCEpoch: now + MaxCommandTTLSec + 1,
	}, now)
	if !errors.Is(err, ErrCommandExpiryTooFar) {
		t.Fatalf("expected ErrCommandExpiryTooFar, got %v", err)
	}
}

func TestTruncateUTF8_VietnameseSafe_LOW04(t *testing.T) {
	vn := "Phụ huynh đang bật Chế độ Giờ học — tạm chặn YouTube"
	got := TruncateUTF8(vn, 10)
	if got != "Phụ huynh " {
		t.Fatalf("unexpected rune-safe truncation: %q", got)
	}
	if len([]rune(got)) != 10 {
		t.Fatalf("expected 10 runes, got %d", len([]rune(got)))
	}
}
