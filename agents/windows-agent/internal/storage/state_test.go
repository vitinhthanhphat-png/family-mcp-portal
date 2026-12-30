// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

package storage

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/clock"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/config"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/protocol"
)

func TestCredentialsDPAPIRoundTrip(t *testing.T) {
	dir := t.TempDir()
	token := "fmp_ag_supersecret_token_for_dpapi_test"

	if err := SaveCredentials(dir, Credentials{AgentToken: token}); err != nil {
		t.Fatalf("SaveCredentials failed: %v", err)
	}

	// Verify raw file on disk does NOT contain plaintext token.
	diskBytes, err := os.ReadFile(config.CredentialsPath(dir))
	if err != nil {
		t.Fatalf("read credentials file: %v", err)
	}
	if bytes.Contains(diskBytes, []byte(token)) {
		t.Fatal("SEC-23 violation: credentials.dpapi contains plaintext agent token!")
	}

	loaded, err := LoadCredentials(dir)
	if err != nil {
		t.Fatalf("LoadCredentials failed: %v", err)
	}
	if loaded.AgentToken != token {
		t.Fatalf("token mismatch: got %q want %q", loaded.AgentToken, token)
	}

	// CRIT-03: ResealCredentialsToCurrentUser re-seals machine-scope blob into current-user DPAPI scope.
	credPath := config.CredentialsPath(dir)
	if err := ResealCredentialsToCurrentUser(credPath); err != nil {
		t.Fatalf("ResealCredentialsToCurrentUser failed: %v", err)
	}
	resealedBytes, err := os.ReadFile(credPath)
	if err != nil {
		t.Fatalf("read resealed credentials: %v", err)
	}
	if bytes.Contains(resealedBytes, []byte(token)) {
		t.Fatal("CRIT-03 violation: resealed credentials contain plaintext token!")
	}
	if bytes.Equal(diskBytes, resealedBytes) {
		t.Fatal("CRIT-03: expected resealed credentials blob to differ from initial machine-scope blob")
	}
	loadedAfter, err := LoadCredentials(dir)
	if err != nil {
		t.Fatalf("LoadCredentials after reseal failed: %v", err)
	}
	if loadedAfter.AgentToken != token {
		t.Fatalf("token mismatch after reseal: got %q want %q", loadedAfter.AgentToken, token)
	}

	// Verify HardenedDataDACL SDDL matches expected strict SYSTEM+Admin policy.
	if HardenedDataDACL != "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" {
		t.Fatalf("unexpected HardenedDataDACL: %s", HardenedDataDACL)
	}
}

func TestOfflineStateHMACAndTamperDetection(t *testing.T) {
	dir := t.TempDir()
	token := "fmp_ag_offline_state_hmac_token_123456"

	in := OfflineState{
		PolicyVersion: 7,
		ClockAnchor: clock.PersistedAnchor{
			LastTrustedUTCEpoch: 1798468200,
			LastBootTickMs:      42000,
		},
		LastSeq:          12,
		LocalDate:        "2026-12-28",
		LocalUsedSeconds: 1800,
		PendingUsage: []protocol.UsageDeltaPayload{
			{
				Seq:             12,
				DateLocal:       "2026-12-28",
				WindowSec:       60,
				ActiveDeltaSec:  60,
				AppDeltas:       map[string]int{"chrome.exe": 60},
				OfflineBuffered: true,
			},
		},
	}

	if err := SaveState(dir, token, in); err != nil {
		t.Fatalf("SaveState failed: %v", err)
	}

	out, err := LoadState(dir, token)
	if err != nil {
		t.Fatalf("LoadState failed: %v", err)
	}
	if out.PolicyVersion != 7 || out.LocalUsedSeconds != 1800 || len(out.PendingUsage) != 1 {
		t.Fatalf("state roundtrip mismatch: %+v", out)
	}

	// Wrong token must fail HMAC verification.
	if _, err := LoadState(dir, "fmp_ag_wrong_token"); !errors.Is(err, ErrStateTampered) {
		t.Fatalf("expected ErrStateTampered for wrong token, got: %v", err)
	}

	// Flip a byte on disk -> MUST fail integrity check.
	stateFile := config.StatePath(dir)
	raw, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatalf("read state file: %v", err)
	}
	raw[len(raw)-1] ^= 0xFF
	if err := os.WriteFile(stateFile, raw, 0o600); err != nil {
		t.Fatalf("tamper state file: %v", err)
	}
	if _, err := LoadState(dir, token); !errors.Is(err, ErrStateTampered) {
		t.Fatalf("expected ErrStateTampered after bit flip, got: %v", err)
	}
}
