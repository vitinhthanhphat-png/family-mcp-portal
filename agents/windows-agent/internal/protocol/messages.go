// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

// Package protocol defines the locked /api/agent/pair and /ws/agent v1 wire contract,
// policy_hmac canonical verification, SEC-23 closed action allowlist, LRU-256 anti-replay,
// and SEC-24 process-name sanitization.
package protocol

import (
	"bytes"
	"container/list"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/quota"
)

const (
	ProtocolVersion = 1
	MaxFrameBytes   = 64 * 1024
	HeaderProtocol  = "X-Agent-Protocol"
	PlatformWindows = "windows_agent"

	// Outbound (Agent -> Server) message types.
	TypeHello      = "hello"
	TypeHeartbeat  = "heartbeat"
	TypePolicyAck  = "policy_ack"
	TypeUsageDelta = "usage_delta"
	TypeCommandAck = "command_ack"
	TypeEvent      = "event"

	// Inbound (Server -> Agent) message types.
	TypeHelloAck     = "hello_ack"
	TypeHeartbeatAck = "heartbeat_ack"
	TypePolicySync   = "policy_sync"
	TypeUsageAck     = "usage_ack"
	TypeCommand      = "command"

	// Closed-enum allowed command actions (SEC-23 Anti-RCE).
	ActionLockNow     = "lock_now"
	ActionUnlockUntil = "unlock_until"
	ActionKillApp     = "kill_app"
	ActionToast       = "toast"
	ActionSyncPolicy  = "sync_policy"
	ActionCheckUpdate = "check_update"

	// Event kinds and tamper reasons.
	EventTamperAlert   = "tamper_alert"
	EventTimeRequest   = "time_request"
	EventCleanShutdown = "clean_shutdown"
	EventUpdateResult  = "update_result"

	TamperClockSkewDetected = "clock_skew_detected"
	TamperAdminUserDetected = "admin_user_detected"
	TamperUIHelperKilled    = "ui_helper_killed"

	DefaultCommandCacheCap = 256
	MaxCommandTTLSec       = 600
)

var (
	ErrUnsupportedAction   = errors.New("unsupported_action")
	ErrInvalidCommandID    = errors.New("invalid_cmd_id")
	ErrCommandExpired      = errors.New("command_expired")
	ErrCommandExpiryTooFar = errors.New("command_expiry_too_far")
	ErrInvalidCommandHMAC  = errors.New("invalid_cmd_hmac")
	ErrReplayCommand       = errors.New("duplicate_cmd_id")
	ErrInvalidPolicyHMAC   = errors.New("invalid_policy_hmac")
	ErrPolicyDowngrade     = errors.New("policy_version_downgrade")
	ErrPolicyReplay        = errors.New("policy_server_epoch_rollback")
	ErrInvalidProtocolVer  = errors.New("unsupported_protocol_version")
)

var allowedActions = map[string]struct{}{
	ActionLockNow:     {},
	ActionUnlockUntil: {},
	ActionKillApp:     {},
	ActionToast:       {},
	ActionSyncPolicy:  {},
	ActionCheckUpdate: {},
}

// IsAllowedAction enforces the SEC-23 closed 6-action enum.
// Arbitrary shell/cmd/powershell actions are unconditionally rejected.
func IsAllowedAction(action string) bool {
	_, ok := allowedActions[action]
	return ok
}

// Envelope is the /ws/agent v1 frame wrapper.
type Envelope struct {
	V       int             `json:"v"`
	ID      string          `json:"id"`
	Type    string          `json:"type"`
	TS      string          `json:"ts"`
	Payload json.RawMessage `json:"payload"`
}

// NewEnvelope wraps payload in a v1 Envelope with a random msg_ ID and RFC3339 UTC timestamp.
func NewEnvelope(msgType string, payload any, nowUTC time.Time) (Envelope, error) {
	if nowUTC.IsZero() {
		nowUTC = time.Now().UTC()
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return Envelope{}, fmt.Errorf("marshal %s payload: %w", msgType, err)
	}
	return Envelope{
		V:       ProtocolVersion,
		ID:      NewMessageID(),
		Type:    msgType,
		TS:      nowUTC.UTC().Format(time.RFC3339),
		Payload: raw,
	}, nil
}

// NewMessageID generates a random "msg_<16-hex>" identifier.
func NewMessageID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("msg_%d", time.Now().UTC().UnixNano())
	}
	return "msg_" + hex.EncodeToString(b[:])
}

// NewBootID generates a random per-boot session identifier included in hello & usage_delta.
func NewBootID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("boot_%d", time.Now().UTC().UnixNano())
	}
	return fmt.Sprintf("boot_%d_%s", time.Now().UTC().Unix(), hex.EncodeToString(b[:]))
}

// TruncateUTF8 truncates s to at most maxRunes Unicode code points without ever splitting
// multi-byte UTF-8 sequences (such as Vietnamese diacritics) (LOW-04).
func TruncateUTF8(s string, maxRunes int) string {
	if maxRunes <= 0 || s == "" {
		return ""
	}
	count := 0
	for i := range s {
		if count == maxRunes {
			return s[:i]
		}
		count++
	}
	return s
}

// PairRequest is sent to POST /api/agent/pair.
type PairRequest struct {
	PairingCode  string `json:"pairing_code"`
	Platform     string `json:"platform"`
	OSInfo       string `json:"os_info"`
	AgentVersion string `json:"agent_version"`
}

// PairResponse is returned by POST /api/agent/pair.
type PairResponse struct {
	OK              bool   `json:"ok"`
	EndpointID      string `json:"endpoint_id"`
	ChildID         string `json:"child_id"`
	AgentToken      string `json:"agent_token"`
	WSPath          string `json:"ws_path"`
	ProtocolVersion int    `json:"protocol_version"`
	Detail          string `json:"detail,omitempty"`
	Error           string `json:"error,omitempty"`
}

// HelloPayload is sent immediately after connecting to /ws/agent.
type HelloPayload struct {
	EndpointID      string `json:"endpoint_id"`
	Platform        string `json:"platform"`
	AgentVersion    string `json:"agent_version"`
	OSInfo          string `json:"os_info"`
	PolicyVersion   int64  `json:"policy_version"`
	ProtocolVersion int    `json:"protocol_version"`
	BootID          string `json:"boot_id,omitempty"`
	IsAdminUser     bool   `json:"is_admin_user,omitempty"`
}

// HelloAckPayload is received from the server in response to hello.
type HelloAckPayload struct {
	ServerUTCEpoch       int64  `json:"server_utc_epoch"`
	HeartbeatIntervalSec int    `json:"heartbeat_interval_sec"`
	EffectiveMode        string `json:"effective_mode"`
	RemainingSec         int    `json:"remaining_sec"`
}

// HeartbeatPayload is sent periodically (default 30s) by the agent.
// SEC-24: foreground_app contains ONLY the sanitized executable name (.exe), NEVER window titles.
type HeartbeatPayload struct {
	UptimeSec        int64  `json:"uptime_sec"`
	ScreenLocked     bool   `json:"screen_locked"`
	ForegroundApp    string `json:"foreground_app"`
	State            string `json:"state,omitempty"`
	EnforcementState string `json:"enforcement_state"`
	LocalUTCEpoch    int64  `json:"local_utc_epoch"`
}

// HeartbeatAckPayload is received from the server in response to heartbeat.
type HeartbeatAckPayload struct {
	ServerUTCEpoch int64  `json:"server_utc_epoch"`
	EffectiveMode  string `json:"effective_mode,omitempty"`
	RemainingSec   int    `json:"remaining_sec,omitempty"`
}

// PolicySyncPayload is pushed by the server whenever policy/quota state changes.
// Supports both the nested contract shape (child_state/policy/used_seconds_today) and
// the flat server shape produced by app/gateways/agent_wss.py (daily_limit_minutes/used_seconds/...).
type PolicySyncPayload struct {
	EndpointID                string           `json:"endpoint_id,omitempty"`
	ChildID                   string           `json:"child_id,omitempty"`
	PolicyID                  string           `json:"policy_id,omitempty"`
	PolicyVersion             int64            `json:"policy_version"`
	TZ                        string           `json:"tz"`
	DateLocal                 string           `json:"date_local,omitempty"`
	ServerUTCEpoch            int64            `json:"server_utc_epoch,omitempty"`
	ChildState                quota.ChildState `json:"child_state"`
	Policy                    quota.Policy     `json:"policy"`
	Schedules                 []quota.Schedule `json:"schedules"`
	UsedSecondsOtherEndpoints int              `json:"used_seconds_other_endpoints,omitempty"`
	UsedSecondsToday          int              `json:"used_seconds_today,omitempty"`
	BonusMinutesToday         int              `json:"bonus_minutes_today,omitempty"`
	EffectiveMode             string           `json:"effective_mode"`
	RemainingSec              int              `json:"remaining_sec,omitempty"`
	PolicyHMAC                string           `json:"policy_hmac"`

	// Flat server fields from app/gateways/agent_wss.py (merged via Normalize).
	DailyLimitMinutes   *int     `json:"daily_limit_minutes,omitempty"`
	WeekendLimitMinutes *int     `json:"weekend_limit_minutes,omitempty"`
	SchoolDaysMask      string   `json:"school_days_mask,omitempty"`
	UsedSeconds         *int     `json:"used_seconds,omitempty"`
	StudySeconds        *int     `json:"study_seconds,omitempty"`
	BonusMinutes        *int     `json:"bonus_minutes,omitempty"`
	RemainingSeconds    *int     `json:"remaining_seconds,omitempty"`
	BlockedServices     []string `json:"blocked_services,omitempty"`
	BlockedApps         []string `json:"blocked_apps,omitempty"`
	AllowedAppsAlways   []string `json:"allowed_apps_always,omitempty"`
	WarnBeforeMinutes   int      `json:"warn_before_minutes,omitempty"`
	OfflineGraceMinutes int      `json:"offline_grace_minutes,omitempty"`
	EnforcementMode     string   `json:"enforcement_mode,omitempty"`
	ManualMode          string   `json:"manual_mode,omitempty"`
	ManualModeUntil     string   `json:"manual_mode_until,omitempty"`
	IsPaused            *bool    `json:"is_paused,omitempty"`
	PauseUntil          string   `json:"pause_until,omitempty"`
}

// Normalize reconciles flat app/gateways/agent_wss.py fields into the structured Policy & ChildState fields.
func (p *PolicySyncPayload) Normalize() {
	if p.ChildState.ID == "" && p.ChildID != "" {
		p.ChildState.ID = p.ChildID
	}
	if p.IsPaused != nil {
		p.ChildState.IsPaused = *p.IsPaused
	}
	if p.PauseUntil != "" && p.ChildState.PauseUntil == "" {
		p.ChildState.PauseUntil = p.PauseUntil
	}
	if p.ManualMode != "" && p.ChildState.ManualMode == "" {
		p.ChildState.ManualMode = p.ManualMode
	}
	if p.ManualModeUntil != "" && p.ChildState.ManualModeUntil == "" {
		p.ChildState.ManualModeUntil = p.ManualModeUntil
	}
	if p.Policy.DailyLimitMinutes == nil && p.DailyLimitMinutes != nil {
		p.Policy.DailyLimitMinutes = p.DailyLimitMinutes
	}
	if p.Policy.WeekendLimitMinutes == nil && p.WeekendLimitMinutes != nil {
		p.Policy.WeekendLimitMinutes = p.WeekendLimitMinutes
	}
	if p.Policy.SchoolDaysMask == "" && p.SchoolDaysMask != "" {
		p.Policy.SchoolDaysMask = p.SchoolDaysMask
	}
	if len(p.Policy.BlockedServices) == 0 && len(p.BlockedServices) > 0 {
		p.Policy.BlockedServices = p.BlockedServices
	}
	if len(p.Policy.BlockedApps) == 0 && len(p.BlockedApps) > 0 {
		p.Policy.BlockedApps = p.BlockedApps
	}
	if len(p.Policy.AllowedAppsAlways) == 0 && len(p.AllowedAppsAlways) > 0 {
		p.Policy.AllowedAppsAlways = p.AllowedAppsAlways
	}
	if p.Policy.WarnBeforeMinutes == 0 && p.WarnBeforeMinutes > 0 {
		p.Policy.WarnBeforeMinutes = p.WarnBeforeMinutes
	}
	if p.Policy.OfflineGraceMinutes == 0 && p.OfflineGraceMinutes > 0 {
		p.Policy.OfflineGraceMinutes = p.OfflineGraceMinutes
	}
	if p.Policy.EnforcementMode == "" && p.EnforcementMode != "" {
		p.Policy.EnforcementMode = p.EnforcementMode
	}
	if p.UsedSeconds != nil && p.UsedSecondsToday == 0 {
		p.UsedSecondsToday = *p.UsedSeconds
	}
	if p.BonusMinutes != nil && p.BonusMinutesToday == 0 {
		p.BonusMinutesToday = *p.BonusMinutes
	}
	if p.RemainingSeconds != nil && p.RemainingSec == 0 {
		p.RemainingSec = *p.RemainingSeconds
	}
	if p.DateLocal == "" && p.ServerUTCEpoch > 0 {
		p.DateLocal = quota.LocalDateString(time.Unix(p.ServerUTCEpoch, 0).UTC(), p.TZ)
	}
}

// PolicyAckPayload confirms acceptance or rejection of a policy_sync frame.
type PolicyAckPayload struct {
	PolicyVersion int64  `json:"policy_version"`
	OK            bool   `json:"ok"`
	Detail        string `json:"detail,omitempty"`
}

// UsageDeltaPayload reports per-minute active and study usage.
// SEC-24: AppDeltas contains ONLY sanitized executable names (.exe), NEVER window titles or screenshots.
type UsageDeltaPayload struct {
	Seq             int64          `json:"seq"`
	BootID          string         `json:"boot_id,omitempty"`
	DateLocal       string         `json:"date_local"`
	WindowSec       int            `json:"window_sec"`
	ActiveDeltaSec  int            `json:"active_delta_sec"`
	StudyDeltaSec   int            `json:"study_delta_sec"`
	AppDeltas       map[string]int `json:"app_deltas"`
	OfflineBuffered bool           `json:"offline_buffered"`
}

// UsageAckPayload confirms server persistence of a usage_delta sequence number.
// Supports both seq/used_seconds_today and ack_seq/total_child_used_sec from agent_wss.py.
type UsageAckPayload struct {
	Seq               int64 `json:"seq,omitempty"`
	AckSeq            int64 `json:"ack_seq,omitempty"`
	OK                bool  `json:"ok"`
	UsedSecondsToday  int   `json:"used_seconds_today,omitempty"`
	TotalChildUsedSec int   `json:"total_child_used_sec,omitempty"`
	RemainingSec      int   `json:"remaining_sec,omitempty"`
}

// EffectiveSeq returns the acknowledged sequence number from either seq or ack_seq.
func (u UsageAckPayload) EffectiveSeq() int64 {
	if u.AckSeq > 0 {
		return u.AckSeq
	}
	return u.Seq
}

// EffectiveUsedSeconds returns total child usage from either total_child_used_sec or used_seconds_today.
func (u UsageAckPayload) EffectiveUsedSeconds() int {
	if u.TotalChildUsedSec > 0 {
		return u.TotalChildUsedSec
	}
	return u.UsedSecondsToday
}

// CommandPayload is an imperative command sent from server to agent.
// Supports both expires_utc_epoch (int64) and expires_at (RFC3339 string from agent_wss.py).
type CommandPayload struct {
	CmdID           string         `json:"cmd_id"`
	Action          string         `json:"action"`
	IssuedUTCEpoch  int64          `json:"issued_utc_epoch,omitempty"`
	ExpiresUTCEpoch int64          `json:"expires_utc_epoch,omitempty"`
	ExpiresAt       string         `json:"expires_at,omitempty"`
	TTLSeconds      int            `json:"ttl_seconds,omitempty"`
	PolicyVersion   int64          `json:"policy_version"`
	Params          map[string]any `json:"params,omitempty"`
	CmdHMAC         string         `json:"cmd_hmac,omitempty"`
}

// EffectiveExpiresUTC returns the command expiration epoch from expires_utc_epoch or expires_at.
func (c CommandPayload) EffectiveExpiresUTC() int64 {
	if c.ExpiresUTCEpoch > 0 {
		return c.ExpiresUTCEpoch
	}
	if ts, ok := quota.ParseUTCISO(c.ExpiresAt); ok {
		return ts.Unix()
	}
	return 0
}

// CommandAckPayload acknowledges execution or rejection of a command.
type CommandAckPayload struct {
	CmdID     string `json:"cmd_id"`
	Action    string `json:"action,omitempty"`
	OK        bool   `json:"ok"`
	AppliedAt string `json:"applied_at"`
	Detail    string `json:"detail,omitempty"`
}

// EventPayload carries agent-originated events (tamper_alert, time_request, clean_shutdown).
type EventPayload struct {
	Kind             string         `json:"kind"`
	Subkind          string         `json:"subkind,omitempty"`
	Reason           string         `json:"reason,omitempty"`
	RequestedMinutes int            `json:"requested_minutes,omitempty"`
	Minutes          int            `json:"minutes,omitempty"`
	Detail           map[string]any `json:"detail,omitempty"`
}

// TokenHashHex returns the lowercase SHA-256 hex digest of rawAgentToken,
// which serves as the shared HMAC key with the server (stored as agent_token_hash in SQLite).
func TokenHashHex(rawAgentToken string) string {
	sum := sha256.Sum256([]byte(rawAgentToken))
	return hex.EncodeToString(sum[:])
}

// ComputePolicyHMAC computes HMAC-SHA256(key=sha256_hex(rawAgentToken), data=canonical_json_without_policy_hmac).
func ComputePolicyHMAC(rawPayload []byte, rawAgentToken string, ensureASCII bool) (string, error) {
	if rawAgentToken == "" {
		return "", errors.New("empty agent token")
	}
	canon, err := CanonicalJSON(rawPayload, "policy_hmac", ensureASCII)
	if err != nil {
		return "", err
	}
	key := []byte(TokenHashHex(rawAgentToken))
	mac := hmac.New(sha256.New, key)
	mac.Write(canon)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// VerifyPolicySync verifies policy_hmac in constant time and enforces monotonic policy_version >= currentVersion.
func VerifyPolicySync(rawPayload []byte, rawAgentToken string, currentVersion int64) (*PolicySyncPayload, error) {
	var p PolicySyncPayload
	if err := json.Unmarshal(rawPayload, &p); err != nil {
		return nil, fmt.Errorf("decode policy_sync: %w", err)
	}
	sig := strings.ToLower(strings.TrimSpace(p.PolicyHMAC))
	if len(sig) != 64 {
		return nil, ErrInvalidPolicyHMAC
	}
	sigBytes, err := hex.DecodeString(sig)
	if err != nil {
		return nil, ErrInvalidPolicyHMAC
	}

	// Verify against canonical UTF-8 form (ensure_ascii=False) and Python default ASCII-escaped form (ensure_ascii=True).
	// Both are 1-to-1 deterministic representations of the identical parsed JSON AST under the secret HMAC key.
	matched := false
	for _, ensureASCII := range []bool{false, true} {
		expectedHex, err := ComputePolicyHMAC(rawPayload, rawAgentToken, ensureASCII)
		if err != nil {
			return nil, ErrInvalidPolicyHMAC
		}
		expectedBytes, err := hex.DecodeString(expectedHex)
		if err != nil {
			continue
		}
		if hmac.Equal(sigBytes, expectedBytes) {
			matched = true
			break
		}
	}
	if !matched {
		return nil, ErrInvalidPolicyHMAC
	}

	if p.PolicyVersion < currentVersion {
		return nil, fmt.Errorf("%w: incoming=%d current=%d", ErrPolicyDowngrade, p.PolicyVersion, currentVersion)
	}
	p.Normalize()
	return &p, nil
}

// VerifyPolicySyncWithEpoch verifies policy_hmac, monotonic policy_version, and monotonic
// server_utc_epoch >= lastServerEpoch to prevent same-version replay attacks (MED-03).
func VerifyPolicySyncWithEpoch(rawPayload []byte, rawAgentToken string, currentVersion int64, lastServerEpoch int64) (*PolicySyncPayload, error) {
	p, err := VerifyPolicySync(rawPayload, rawAgentToken, currentVersion)
	if err != nil {
		return nil, err
	}
	if lastServerEpoch > 0 && p.ServerUTCEpoch < lastServerEpoch {
		return nil, fmt.Errorf("%w: incoming=%d last=%d", ErrPolicyReplay, p.ServerUTCEpoch, lastServerEpoch)
	}
	return p, nil
}

// ComputeCommandHMAC computes HMAC-SHA256(key=sha256_hex(rawAgentToken), data=canonical_json_without_cmd_hmac).
func ComputeCommandHMAC(rawPayload []byte, rawAgentToken string, ensureASCII bool) (string, error) {
	if rawAgentToken == "" {
		return "", errors.New("empty agent token")
	}
	canon, err := CanonicalJSON(rawPayload, "cmd_hmac", ensureASCII)
	if err != nil {
		return "", err
	}
	key := []byte(TokenHashHex(rawAgentToken))
	mac := hmac.New(sha256.New, key)
	mac.Write(canon)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// VerifyCommandHMAC verifies cmd_hmac on a CommandPayload whenever present (MED-03).
// When cmd_hmac is empty (omitted by older server builds), returns nil for compatibility.
func VerifyCommandHMAC(rawPayload []byte, rawAgentToken string) error {
	var cmd CommandPayload
	if err := json.Unmarshal(rawPayload, &cmd); err != nil {
		return fmt.Errorf("decode command: %w", err)
	}
	sig := strings.ToLower(strings.TrimSpace(cmd.CmdHMAC))
	if sig == "" {
		return nil
	}
	if len(sig) != 64 {
		return ErrInvalidCommandHMAC
	}
	sigBytes, err := hex.DecodeString(sig)
	if err != nil {
		return ErrInvalidCommandHMAC
	}
	for _, ensureASCII := range []bool{false, true} {
		expectedHex, err := ComputeCommandHMAC(rawPayload, rawAgentToken, ensureASCII)
		if err != nil {
			return ErrInvalidCommandHMAC
		}
		expectedBytes, err := hex.DecodeString(expectedHex)
		if err != nil {
			continue
		}
		if hmac.Equal(sigBytes, expectedBytes) {
			return nil
		}
	}
	return ErrInvalidCommandHMAC
}

// CanonicalJSON decodes raw JSON using exact numbers, optionally removes excludeTopKey at the root object,
// and writes compact sorted-key JSON matching Python's json.dumps(obj, sort_keys=True, separators=(",", ":")).
func CanonicalJSON(raw []byte, excludeTopKey string, ensureASCII bool) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, err
	}
	if excludeTopKey != "" {
		if m, ok := val.(map[string]any); ok {
			delete(m, excludeTopKey)
		}
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, val, ensureASCII); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, v any, ensureASCII bool) error {
	switch t := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if t {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		buf.WriteString(t.String())
	case string:
		writeJSONString(buf, t, ensureASCII)
	case []any:
		buf.WriteByte('[')
		for i, item := range t {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, item, ensureASCII); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return compareUnicodeStrings(keys[i], keys[j])
		})
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJSONString(buf, k, ensureASCII)
			buf.WriteByte(':')
			if err := writeCanonical(buf, t[k], ensureASCII); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		// Fallback for Go structs/ints if ever passed directly.
		b, err := json.Marshal(t)
		if err != nil {
			return err
		}
		canon, err := CanonicalJSON(b, "", ensureASCII)
		if err != nil {
			return err
		}
		buf.Write(canon)
	}
	return nil
}

func compareUnicodeStrings(a, b string) bool {
	ra, rb := []rune(a), []rune(b)
	n := len(ra)
	if len(rb) < n {
		n = len(rb)
	}
	for i := 0; i < n; i++ {
		if ra[i] != rb[i] {
			return ra[i] < rb[i]
		}
	}
	return len(ra) < len(rb)
}

func writeJSONString(buf *bytes.Buffer, s string, ensureASCII bool) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else if ensureASCII && r >= 0x80 {
				if r <= 0xFFFF {
					fmt.Fprintf(buf, `\u%04x`, r)
				} else {
					r1, r2 := utf16.EncodeRune(r)
					fmt.Fprintf(buf, `\u%04x\u%04x`, r1, r2)
				}
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

// SanitizeAppName enforces SEC-24 privacy: strips all directory paths, normalizes lowercase,
// rejects control/special characters, and caps length to 64 characters.
func SanitizeAppName(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Strip both Windows and POSIX path separators regardless of host OS.
	if idx := strings.LastIndexAny(s, `\/`); idx >= 0 {
		s = s[idx+1:]
	}
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s) && b.Len() < 64; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == ' ' {
			b.WriteByte(c)
		}
	}
	return strings.TrimSpace(b.String())
}

// CommandGuard enforces SEC-23 action allowlist, expiry check, and bounded LRU-256 anti-replay.
type CommandGuard struct {
	mu    sync.Mutex
	cap   int
	order *list.List
	items map[string]*list.Element
}

// NewCommandGuard constructs a CommandGuard with capacity cap (defaults to 256).
func NewCommandGuard(capacity int) *CommandGuard {
	if capacity <= 0 {
		capacity = DefaultCommandCacheCap
	}
	return &CommandGuard{
		cap:   capacity,
		order: list.New(),
		items: make(map[string]*list.Element, capacity),
	}
}

// ValidateAndRecord checks action allowlist, expiry against trustedNowUTC, and LRU deduplication.
// If valid, cmd.CmdID is atomically recorded to prevent replay.
func (g *CommandGuard) ValidateAndRecord(cmd CommandPayload, trustedNowUTC int64) error {
	if !IsAllowedAction(cmd.Action) {
		return ErrUnsupportedAction
	}
	id := strings.TrimSpace(cmd.CmdID)
	if id == "" || len(id) > 128 {
		return ErrInvalidCommandID
	}
	exp := cmd.EffectiveExpiresUTC()
	if exp <= 0 || exp < trustedNowUTC {
		return ErrCommandExpired
	}
	if exp > trustedNowUTC+MaxCommandTTLSec {
		return ErrCommandExpiryTooFar
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if elem, seen := g.items[id]; seen {
		g.order.MoveToFront(elem)
		return ErrReplayCommand
	}

	elem := g.order.PushFront(id)
	g.items[id] = elem
	for g.order.Len() > g.cap {
		oldest := g.order.Back()
		if oldest == nil {
			break
		}
		oldID := oldest.Value.(string)
		delete(g.items, oldID)
		g.order.Remove(oldest)
	}
	return nil
}

// Len returns the number of command IDs currently tracked in the LRU cache.
func (g *CommandGuard) Len() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.order.Len()
}
