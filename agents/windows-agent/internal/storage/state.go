// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

// Package storage provides DPAPI-protected credential storage and HMAC-authenticated
// offline policy/usage state persistence (SEC-23).
package storage

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/clock"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/config"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/protocol"
)

const (
	StateSchemaVersion = 1
	MaxPendingUsage    = 1440 // 24 hours at 1-minute resolution
	MaxPendingEvents   = 100
)

var (
	// ErrStateTampered is returned when offline state fails DPAPI decryption or HMAC verification.
	ErrStateTampered = errors.New("offline state integrity check failed")
	// ErrEmptyToken indicates a missing agent token.
	ErrEmptyToken = errors.New("agent token is empty")
)

// Credentials holds secret authentication material stored encrypted via DPAPI.
type Credentials struct {
	AgentToken string `json:"agent_token"`
}

// OfflineState holds cached policy, clock high-water anchor, and buffered offline telemetry.
type OfflineState struct {
	SchemaVersion         int                          `json:"schema_version"`
	PolicyVersion         int64                        `json:"policy_version"`
	LastPolicyServerEpoch int64                        `json:"last_policy_server_epoch,omitempty"`
	CachedPolicy          *protocol.PolicySyncPayload  `json:"cached_policy,omitempty"`
	ClockAnchor           clock.PersistedAnchor        `json:"clock_anchor"`
	LastSeq               int64                        `json:"last_seq"`
	LocalDate             string                       `json:"local_date"`
	LocalUsedSeconds      int                          `json:"local_used_seconds"`
	LocalStudySeconds     int                          `json:"local_study_seconds"`
	PendingUsage          []protocol.UsageDeltaPayload `json:"pending_usage,omitempty"`
	PendingEvents         []protocol.EventPayload      `json:"pending_events,omitempty"`
	UpdatedUTCEpoch       int64                        `json:"updated_utc_epoch"`
}

type signedStateEnvelope struct {
	Payload json.RawMessage `json:"payload"`
	HMAC    string          `json:"hmac"`
}

// SaveCredentials seals Credentials using Windows DPAPI and atomically commits credentials.dpapi.
func SaveCredentials(dataDir string, creds Credentials) error {
	if strings.TrimSpace(creds.AgentToken) == "" {
		return ErrEmptyToken
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	_ = HardenDataPath(dataDir)
	raw, err := json.Marshal(creds)
	if err != nil {
		return fmt.Errorf("marshal credentials: %w", err)
	}
	defer zeroBytes(raw)
	sealed, err := DPAPIProtect(raw)
	if err != nil {
		return fmt.Errorf("dpapi protect credentials: %w", err)
	}
	return atomicWriteFile(config.CredentialsPath(dataDir), sealed, 0o600)
}

// ResealCredentialsToCurrentUser decrypts credentials.dpapi (machine- or user-scoped) and
// re-seals it strictly to the current user account via DPAPIProtectUser (CRIT-03).
// Called on --service startup under NT AUTHORITY\SYSTEM so no local non-SYSTEM user can
// ever decrypt credentials.dpapi even if they copy the file.
func ResealCredentialsToCurrentUser(path string) error {
	target := strings.TrimSpace(path)
	if target == "" {
		return errors.New("empty credentials path")
	}
	if fi, err := os.Stat(target); err == nil && fi.IsDir() {
		target = config.CredentialsPath(target)
	}
	sealed, err := os.ReadFile(target)
	if err != nil {
		return err
	}
	raw, err := DPAPIUnprotect(sealed)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrStateTampered, err)
	}
	defer zeroBytes(raw)

	var creds Credentials
	if err := json.Unmarshal(raw, &creds); err != nil {
		return fmt.Errorf("%w: invalid credentials json", ErrStateTampered)
	}
	if strings.TrimSpace(creds.AgentToken) == "" {
		return ErrEmptyToken
	}

	resealed, err := DPAPIProtectUser(raw)
	if err != nil {
		return fmt.Errorf("dpapi user-protect credentials: %w", err)
	}
	return atomicWriteFile(target, resealed, 0o600)
}

// LoadCredentials decrypts and returns Credentials from dataDir/credentials.dpapi.
func LoadCredentials(dataDir string) (Credentials, error) {
	var creds Credentials
	sealed, err := os.ReadFile(config.CredentialsPath(dataDir))
	if err != nil {
		return creds, err
	}
	raw, err := DPAPIUnprotect(sealed)
	if err != nil {
		return creds, fmt.Errorf("%w: %v", ErrStateTampered, err)
	}
	if err := json.Unmarshal(raw, &creds); err != nil {
		return creds, fmt.Errorf("%w: invalid credentials json", ErrStateTampered)
	}
	if strings.TrimSpace(creds.AgentToken) == "" {
		return creds, ErrEmptyToken
	}
	return creds, nil
}

// SaveState authenticates state with HMAC-SHA256 (keyed from rawAgentToken) and seals it with DPAPI.
func SaveState(dataDir string, rawAgentToken string, state OfflineState) error {
	if strings.TrimSpace(rawAgentToken) == "" {
		return ErrEmptyToken
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	_ = HardenDataPath(dataDir)
	state.SchemaVersion = StateSchemaVersion
	if len(state.PendingUsage) > MaxPendingUsage {
		state.PendingUsage = state.PendingUsage[len(state.PendingUsage)-MaxPendingUsage:]
	}
	if len(state.PendingEvents) > MaxPendingEvents {
		state.PendingEvents = state.PendingEvents[len(state.PendingEvents)-MaxPendingEvents:]
	}

	payloadBytes, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("marshal offline state: %w", err)
	}
	env := signedStateEnvelope{
		Payload: payloadBytes,
		HMAC:    computeStateHMAC(rawAgentToken, payloadBytes),
	}
	envBytes, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("marshal state envelope: %w", err)
	}
	// CRIT-03: Seal offline state strictly with current-user DPAPI (SYSTEM user-scope under --service).
	sealed, err := DPAPIProtectUser(envBytes)
	if err != nil {
		return fmt.Errorf("dpapi user-protect state: %w", err)
	}
	return atomicWriteFile(config.StatePath(dataDir), sealed, 0o600)
}

// LoadState decrypts via DPAPI and verifies the HMAC-SHA256 tag in constant time.
// Any local file tampering returns ErrStateTampered.
func LoadState(dataDir string, rawAgentToken string) (OfflineState, error) {
	var state OfflineState
	if strings.TrimSpace(rawAgentToken) == "" {
		return state, ErrEmptyToken
	}
	sealed, err := os.ReadFile(config.StatePath(dataDir))
	if err != nil {
		return state, err
	}
	envBytes, err := DPAPIUnprotect(sealed)
	if err != nil {
		return state, fmt.Errorf("%w: dpapi unprotect failed", ErrStateTampered)
	}
	var env signedStateEnvelope
	if err := json.Unmarshal(envBytes, &env); err != nil {
		return state, fmt.Errorf("%w: malformed envelope", ErrStateTampered)
	}
	gotMAC, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(env.HMAC)))
	if err != nil || len(gotMAC) != sha256.Size {
		return state, fmt.Errorf("%w: invalid hmac encoding", ErrStateTampered)
	}
	wantMAC, _ := hex.DecodeString(computeStateHMAC(rawAgentToken, env.Payload))
	if !hmac.Equal(gotMAC, wantMAC) {
		return state, fmt.Errorf("%w: hmac mismatch", ErrStateTampered)
	}
	if err := json.Unmarshal(env.Payload, &state); err != nil {
		return state, fmt.Errorf("%w: malformed payload", ErrStateTampered)
	}
	return state, nil
}

func computeStateHMAC(rawAgentToken string, payload []byte) string {
	key := []byte(protocol.TokenHashHex(rawAgentToken) + ":offline-state-v1")
	mac := hmac.New(sha256.New, key)
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func atomicWriteFile(dst string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// CRIT-03: Use randomized temp filename instead of predictable dst+".tmp".
	tmpFile, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Chmod(tmp, perm)
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = HardenDataPath(dst)
	return nil
}
