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

func TestPipeDACLAndValidation_CRIT02(t *testing.T) {
	// CRIT-02: Interactive Users MUST use explicit mask 0x0012019b (NO FILE_CREATE_PIPE_INSTANCE 0x0004),
	// NEVER GRGW!
	if PipeDACL != "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;IU)" {
		t.Fatalf("unexpected PipeDACL: %q", PipeDACL)
	}
	if strings.Contains(PipeDACL, "GRGW") {
		t.Fatal("CRIT-02 violation: PipeDACL must not grant GRGW (includes FILE_CREATE_PIPE_INSTANCE)")
	}

	// ValidatePipeName enforces \\.\pipe\<leaf> and rejects traversal/remote paths.
	if _, err := ValidatePipeName(`\\.\pipe\FamilyMCP-Agent-IPC-v1`); err != nil {
		t.Fatalf("expected valid default pipe name, got: %v", err)
	}
	invalid := []string{
		`\\evilhost\pipe\FamilyMCP-Agent-IPC-v1`,
		`\\.\pipe\..\evil`,
		`\\.\pipe\sub\name`,
		`\\.\pipe\`,
		`C:\temp\pipe`,
	}
	for _, bad := range invalid {
		if _, err := ValidatePipeName(bad); !errors.Is(err, ErrInvalidPipeName) {
			t.Errorf("expected ErrInvalidPipeName for %q, got: %v", bad, err)
		}
	}
}

func TestPeerVerifierFailClosed_HIGH09(t *testing.T) {
	v := peerVerifierForPath("")
	if v(uint32(os.Getpid())) {
		t.Fatal("HIGH-09 violation: empty executable path MUST fail closed (return false)")
	}
	if v(0) {
		t.Fatal("PID 0 MUST always fail closed")
	}
}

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

func TestWindowsNamedPipeServerPersistenceAndOverlappedConcurrency(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Named pipe test runs on Windows")
	}

	pipeName := fmt.Sprintf(`\\.\pipe\FamilyMCP-Test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	srv, err := NewPipeServer(pipeName, DefaultPeerVerifier())
	if err != nil {
		t.Fatalf("NewPipeServer failed: %v", err)
	}
	defer srv.Close()

	// CRIT-02: A second PipeServer on the exact same name MUST fail because of FILE_FLAG_FIRST_PIPE_INSTANCE + max=1!
	if dup, dupErr := NewPipeServer(pipeName, DefaultPeerVerifier()); dupErr == nil {
		_ = dup.Close()
		t.Fatal("CRIT-02 violation: second PipeServer succeeded despite FILE_FLAG_FIRST_PIPE_INSTANCE!")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	// Run 2 sequential client reconnect cycles on the SAME persistent PipeServer handle!
	serverErrCh := make(chan error, 1)
	receivedCh := make(chan Message, 2)
	go func() {
		for round := 0; round < 2; round++ {
			conn, err := srv.Accept(ctx)
			if err != nil {
				serverErrCh <- err
				return
			}
			// HIGH-07: Concurrently block in Read on goroutine A while writing toast on goroutine B!
			readDone := make(chan error, 1)
			go func() {
				msg, rErr := ReadMessage(bufio.NewReader(conn))
				if rErr == nil {
					receivedCh <- msg
				}
				readDone <- rErr
			}()

			// Give reader time to enter OVERLAPPED ReadFile, then write toast WITHOUT deadlocking!
			time.Sleep(40 * time.Millisecond)
			if wErr := WriteMessage(conn, Message{Type: MsgToast, Title: "Test", Text: fmt.Sprintf("Round-%d", round)}); wErr != nil {
				_ = conn.Close()
				serverErrCh <- fmt.Errorf("concurrent overlapped write round %d: %w", round, wErr)
				return
			}
			if rErr := <-readDone; rErr != nil {
				_ = conn.Close()
				serverErrCh <- fmt.Errorf("read round %d: %w", round, rErr)
				return
			}
			_ = conn.Close()
		}
		serverErrCh <- nil
	}()

	for round := 0; round < 2; round++ {
		var client *PipeConn
		var dialErr error
		for i := 0; i < 20; i++ {
			client, dialErr = DialPipe(pipeName, SameProcessPathVerifier())
			if dialErr == nil {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if dialErr != nil {
			t.Fatalf("round %d DialPipe failed: %v", round, dialErr)
		}
		// Read server's toast FIRST (proving server wrote while its ReadFile was blocked!).
		reply, err := ReadMessage(bufio.NewReader(client))
		if err != nil {
			_ = client.Close()
			t.Fatalf("round %d client ReadMessage failed: %v", round, err)
		}
		if reply.Type != MsgToast || reply.Text != fmt.Sprintf("Round-%d", round) {
			_ = client.Close()
			t.Fatalf("round %d unexpected server reply: %+v", round, reply)
		}
		if err := WriteMessage(client, Message{
			Type:          MsgTelemetry,
			SessionID:     1,
			ForegroundApp: `C:\Games\Roblox.exe`,
			IdleSec:       5,
		}); err != nil {
			_ = client.Close()
			t.Fatalf("round %d client WriteMessage failed: %v", round, err)
		}
		_ = client.Close()
	}

	if err := <-serverErrCh; err != nil {
		t.Fatalf("server error: %v", err)
	}
	for round := 0; round < 2; round++ {
		got := <-receivedCh
		if got.ForegroundApp != "roblox.exe" {
			t.Fatalf("expected sanitized app roblox.exe, got %q", got.ForegroundApp)
		}
	}
}

func TestWindowsDialPipe_RejectsUntrustedServer(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Named pipe test runs on Windows")
	}

	pipeName := fmt.Sprintf(`\\.\pipe\FamilyMCP-Reject-%d-%d`, os.Getpid(), time.Now().UnixNano())
	srv, err := NewPipeServer(pipeName, DefaultPeerVerifier())
	if err != nil {
		t.Fatalf("NewPipeServer failed: %v", err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() {
		conn, err := srv.Accept(ctx)
		if err == nil && conn != nil {
			_ = conn.Close()
		}
	}()

	time.Sleep(30 * time.Millisecond)
	_, dialErr := DialPipe(pipeName, func(uint32) bool { return false })
	if !errors.Is(dialErr, ErrPeerUntrusted) {
		t.Fatalf("expected ErrPeerUntrusted when ServerVerifier rejects server, got: %v", dialErr)
	}
}

func TestWindowsOverlappedReadTimeout_HIGH07(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Named pipe test runs on Windows")
	}

	pipeName := fmt.Sprintf(`\\.\pipe\FamilyMCP-Timeout-%d-%d`, os.Getpid(), time.Now().UnixNano())
	srv, err := NewPipeServer(pipeName, DefaultPeerVerifier())
	if err != nil {
		t.Fatalf("NewPipeServer failed: %v", err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	readErrCh := make(chan error, 1)
	go func() {
		conn, err := srv.Accept(ctx)
		if err != nil {
			readErrCh <- err
			return
		}
		defer conn.Close()
		conn.SetReadTimeout(120 * time.Millisecond)
		buf := make([]byte, 64)
		_, rErr := conn.Read(buf)
		readErrCh <- rErr
	}()

	var client *PipeConn
	var dialErr error
	for i := 0; i < 20; i++ {
		client, dialErr = DialPipe(pipeName, SameProcessPathVerifier())
		if dialErr == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if dialErr != nil {
		t.Fatalf("DialPipe failed: %v", dialErr)
	}
	defer client.Close()

	// Client sends nothing -> server's OVERLAPPED Read MUST time out cleanly with ErrPipeTimeout!
	if rErr := <-readErrCh; !errors.Is(rErr, ErrPipeTimeout) {
		t.Fatalf("HIGH-07: expected ErrPipeTimeout on stalled client, got: %v", rErr)
	}
}
