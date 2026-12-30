// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

// Package ipc defines the JSON-line Named Pipe protocol between the Session 0 SYSTEM
// service (--service) and the Session 1+ interactive desktop helper (--ui-helper).
// SEC-24 Privacy: Telemetry messages intentionally omit window_title and screenshot fields.
package ipc

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/protocol"
)

const (
	DefaultPipeName = `\\.\pipe\FamilyMCP-Agent-IPC-v1`
	MaxLineBytes    = 16 * 1024

	// PipeDACL grants SYSTEM and Builtin Administrators full access, and Interactive Users
	// explicit read/write/attributes/sync ONLY (0x0012019b — omits FILE_CREATE_PIPE_INSTANCE 0x0004) (CRIT-02).
	// Network & Anonymous logons are explicitly excluded (plus PIPE_REJECT_REMOTE_CLIENTS).
	PipeDACL = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;IU)"

	// Helper -> Service message types.
	MsgTelemetry   = "telemetry"
	MsgTimeRequest = "time_request"
	MsgPong        = "pong"

	// Service -> Helper message types.
	MsgToast    = "toast"
	MsgStatus   = "status"
	MsgPing     = "ping"
	MsgShutdown = "shutdown"
)

var (
	ErrLineTooLong     = errors.New("ipc message exceeds maximum line size")
	ErrPeerUntrusted   = errors.New("named pipe peer process verification failed")
	ErrUnsupportedPipe = errors.New("windows named pipe is only supported on windows")
	ErrInvalidPipeName = errors.New("invalid windows named pipe name")
	ErrPipeTimeout     = errors.New("named pipe i/o timed out")
)

// ValidatePipeName enforces a strictly local \\.\pipe\<name> path with no traversal sequences (CRIT-02).
func ValidatePipeName(pipeName string) (string, error) {
	cleaned := strings.TrimSpace(pipeName)
	if cleaned == "" {
		return DefaultPipeName, nil
	}
	const prefix = `\\.\pipe\`
	if !strings.HasPrefix(strings.ToLower(cleaned), prefix) {
		return "", fmt.Errorf("%w: must start with %s", ErrInvalidPipeName, prefix)
	}
	if strings.Contains(cleaned, "..") {
		return "", fmt.Errorf("%w: path traversal forbidden", ErrInvalidPipeName)
	}
	leaf := cleaned[len(prefix):]
	if leaf == "" || strings.ContainsAny(leaf, `\/`) {
		return "", fmt.Errorf("%w: invalid pipe leaf name", ErrInvalidPipeName)
	}
	return cleaned, nil
}

// Message is the single-line JSON frame exchanged over the Named Pipe.
type Message struct {
	Type string `json:"type"`

	// Helper -> Service telemetry fields (SEC-24: executable name ONLY, NO window_title).
	SessionID     uint32 `json:"session_id,omitempty"`
	PID           uint32 `json:"pid,omitempty"`
	ForegroundApp string `json:"foreground_app,omitempty"`
	IdleSec       int    `json:"idle_sec,omitempty"`
	ScreenLocked  bool   `json:"screen_locked,omitempty"`
	TSUTC         int64  `json:"ts_utc,omitempty"`

	// Helper -> Service time_request fields.
	RequestedMinutes int    `json:"requested_minutes,omitempty"`
	Reason           string `json:"reason,omitempty"`

	// Service -> Helper toast / status fields.
	Title          string `json:"title,omitempty"`
	Text           string `json:"text,omitempty"`
	CanRequestTime bool   `json:"can_request_time,omitempty"`
	EffectiveMode  string `json:"effective_mode,omitempty"`
	RemainingSec   int    `json:"remaining_sec,omitempty"`
}

// Sanitize strips paths/unsafe characters from ForegroundApp and bounds text lengths (SEC-24, LOW-04).
func (m *Message) Sanitize() {
	m.Type = strings.TrimSpace(m.Type)
	m.ForegroundApp = protocol.SanitizeAppName(m.ForegroundApp)
	m.Title = protocol.TruncateUTF8(m.Title, 128)
	m.Text = protocol.TruncateUTF8(m.Text, 512)
	m.Reason = protocol.TruncateUTF8(m.Reason, 256)
	if m.IdleSec < 0 {
		m.IdleSec = 0
	}
	if m.RequestedMinutes < 0 {
		m.RequestedMinutes = 0
	}
	if m.RequestedMinutes > 60 {
		m.RequestedMinutes = 60
	}
}

// WriteMessage encodes msg as a single compact JSON line terminated by '\n'.
func WriteMessage(w io.Writer, msg Message) error {
	msg.Sanitize()
	raw, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("marshal ipc message: %w", err)
	}
	if len(raw)+1 > MaxLineBytes {
		return ErrLineTooLong
	}
	raw = append(raw, '\n')
	_, err = w.Write(raw)
	return err
}

// ReadMessage reads a single bounded JSON line from r and returns the sanitized Message.
func ReadMessage(r *bufio.Reader) (Message, error) {
	var msg Message
	line, err := readBoundedLine(r, MaxLineBytes)
	if err != nil {
		return msg, err
	}
	if err := json.Unmarshal(line, &msg); err != nil {
		return msg, fmt.Errorf("decode ipc message: %w", err)
	}
	msg.Sanitize()
	return msg, nil
}

func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var buf []byte
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			return nil, err
		}
		if len(buf)+len(chunk) > maxBytes {
			return nil, ErrLineTooLong
		}
		buf = append(buf, chunk...)
		if !isPrefix {
			return buf, nil
		}
	}
}
