// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

package ipc

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestJSONLineFramingAndSanitization(t *testing.T) {
	var buf bytes.Buffer
	in := Message{
		Type:          MsgTelemetry,
		SessionID:     1,
		PID:           4321,
		ForegroundApp: `C:\Program Files\Mozilla Firefox\Firefox.exe`,
		IdleSec:       25,
		ScreenLocked:  false,
		TSUTC:         1798468200,
	}
	if err := WriteMessage(&buf, in); err != nil {
		t.Fatalf("WriteMessage failed: %v", err)
	}
	// Ensure no window_title field exists in serialized payload (SEC-24).
	if strings.Contains(buf.String(), "window_title") {
		t.Fatal("SEC-24 violation: window_title must not appear in IPC telemetry")
	}

	out, err := ReadMessage(bufio.NewReader(&buf))
	if err != nil {
		t.Fatalf("ReadMessage failed: %v", err)
	}
	if out.Type != MsgTelemetry || out.ForegroundApp != "firefox.exe" || out.IdleSec != 25 {
		t.Fatalf("unexpected decoded message: %+v", out)
	}
}

func TestReadMessage_RejectsOversizedLine(t *testing.T) {
	big := strings.Repeat("a", MaxLineBytes+10) + "\n"
	if _, err := ReadMessage(bufio.NewReader(strings.NewReader(big))); !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("expected ErrLineTooLong, got: %v", err)
	}
}

func TestWindowsNamedPipeRoundTrip(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Named pipe test runs on Windows")
	}

	pipeName := fmt.Sprintf(`\\.\pipe\FamilyMCP-Test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	serverErrCh := make(chan error, 1)
	receivedCh := make(chan Message, 1)

	go func() {
		conn, err := AcceptPipe(ctx, pipeName, DefaultPeerVerifier())
		if err != nil {
			serverErrCh <- err
			return
		}
		defer conn.Close()

		msg, err := ReadMessage(bufio.NewReader(conn))
		if err != nil {
			serverErrCh <- err
			return
		}
		receivedCh <- msg
		serverErrCh <- WriteMessage(conn, Message{Type: MsgToast, Title: "Test", Text: "Hello"})
	}()

	// Retry dial briefly while server calls CreateNamedPipeW.
	var client *PipeConn
	var err error
	for i := 0; i < 20; i++ {
		client, err = DialPipe(pipeName)
		if err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("DialPipe failed: %v", err)
	}
	defer client.Close()

	if err := WriteMessage(client, Message{
		Type:          MsgTelemetry,
		SessionID:     1,
		ForegroundApp: `C:\Games\Roblox.exe`,
		IdleSec:       5,
	}); err != nil {
		t.Fatalf("client WriteMessage failed: %v", err)
	}

	reply, err := ReadMessage(bufio.NewReader(client))
	if err != nil {
		t.Fatalf("client ReadMessage failed: %v", err)
	}
	if reply.Type != MsgToast || reply.Text != "Hello" {
		t.Fatalf("unexpected server reply: %+v", reply)
	}

	if err := <-serverErrCh; err != nil {
		t.Fatalf("server error: %v", err)
	}
	got := <-receivedCh
	if got.ForegroundApp != "roblox.exe" {
		t.Fatalf("expected sanitized app roblox.exe, got %q", got.ForegroundApp)
	}
}
