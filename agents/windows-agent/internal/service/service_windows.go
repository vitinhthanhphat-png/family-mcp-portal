// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

//go:build windows

package service

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/config"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/ipc"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/protocol"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/storage"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/winapi"
)

const (
	wtsConsoleConnect    = 1
	wtsConsoleDisconnect = 2
	wtsSessionLogon      = 5
	wtsSessionLogoff     = 6
	wtsSessionLock       = 7
	wtsSessionUnlock     = 8
)

// RunService executes the agent in --service mode (Windows SCM Session 0 SYSTEM when launched by SCM,
// or foreground debug mode when invoked interactively from a console).
func RunService(dataDir, version string) error {
	isWinSvc, err := svc.IsWindowsService()
	if err != nil {
		return fmt.Errorf("detect windows service mode: %w", err)
	}
	if isWinSvc {
		return svc.Run(ServiceName, &windowsServiceHandler{
			dataDir: dataDir,
			version: version,
		})
	}

	// Interactive console fallback for development/testing.
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	rt, err := NewRuntime(dataDir, version)
	if err != nil {
		return err
	}
	go serveNamedPipeLoop(ctx, rt)
	return rt.Run(ctx)
}

type windowsServiceHandler struct {
	dataDir string
	version string
}

func (h *windowsServiceHandler) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptSessionChange
	changes <- svc.Status{State: svc.StartPending}

	// CRIT-03: Lock ProgramData ACLs and re-seal credentials.dpapi strictly to NT AUTHORITY\SYSTEM
	// user-scope DPAPI on service startup so no local standard user can ever decrypt the agent token.
	storage.HardenDataDir(h.dataDir)
	ensureServiceRecoveryFlag()
	if err := storage.ResealCredentialsToCurrentUser(config.CredentialsPath(h.dataDir)); err != nil && !os.IsNotExist(err) {
		log.Printf("[storage] reseal credentials to SYSTEM user scope failed: %v", err)
	}

	rt, err := NewRuntime(h.dataDir, h.version)
	if err != nil {
		log.Printf("[service] startup failed: %v", err)
		return false, 1
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup
	rtErrCh := make(chan error, 1)
	wg.Add(3)
	go func() {
		defer wg.Done()
		rtErrCh <- rt.Run(ctx)
	}()
	go func() {
		defer wg.Done()
		serveNamedPipeLoop(ctx, rt)
	}()
	go func() {
		defer wg.Done()
		superviseUIHelperLoop(ctx, rt)
	}()

	// Initial check for active interactive console session.
	if sid, ok := winapi.ActiveConsoleSessionID(); ok {
		rt.CheckInteractiveAdmin(ctx, sid)
	}

	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

	for {
		select {
		case rtErr := <-rtErrCh:
			if errors.Is(rtErr, ErrRestartForUpdate) {
				log.Printf("[service] restarting for staged self-update via SCM recovery")
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				wg.Wait()
				return false, 1
			}
			changes <- svc.Status{State: svc.StopPending}
			cancel()
			wg.Wait()
			if rtErr != nil {
				return false, 1
			}
			return false, 0

		case req, ok := <-r:
			if !ok {
				cancel()
				wg.Wait()
				return false, 0
			}
			switch req.Cmd {
			case svc.Interrogate:
				changes <- req.CurrentStatus

			case svc.SessionChange:
				switch req.EventType {
				case wtsSessionLock, wtsSessionLogoff, wtsConsoleDisconnect:
					rt.NotifyScreenLocked(true)
				case wtsSessionUnlock, wtsSessionLogon, wtsConsoleConnect:
					rt.NotifyScreenLocked(false)
					if sid, ok := winapi.ActiveConsoleSessionID(); ok {
						go rt.CheckInteractiveAdmin(ctx, sid)
					}
				}

			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				wg.Wait()
				return false, 0
			}
		}
	}
}

func serveNamedPipeLoop(ctx context.Context, rt *Runtime) {
	verify := ipc.DefaultPeerVerifier()
	pipeName := config.DefaultPipeName

	// CRIT-02: Create persistent FILE_FLAG_FIRST_PIPE_INSTANCE (max=1) pipe server ONCE
	// and reuse the single handle across ConnectNamedPipe/DisconnectNamedPipe cycles so
	// there is NEVER a zero-instance gap or squatting window.
	var srv *ipc.PipeServer
	for ctx.Err() == nil {
		var err error
		srv, err = ipc.NewPipeServer(pipeName, verify)
		if err == nil {
			break
		}
		log.Printf("[ipc] NewPipeServer(%s) failed: %v; retrying", pipeName, err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(1 * time.Second):
		}
	}
	if srv == nil {
		return
	}
	defer srv.Close()

	for ctx.Err() == nil {
		conn, err := srv.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		rt.HandleHelperConnection(ctx, conn)
	}
}

// superviseUIHelperLoop launches and monitors <self.exe> --ui-helper in active Session 1+.
// If terminated unexpectedly while a user session is active, emits ui_helper_killed tamper alert
// and respawns within < 2 seconds. While dead, Runtime automatically falls back to WTSEnumerateProcessesW.
func superviseUIHelperLoop(ctx context.Context, rt *Runtime) {
	exePath, err := os.Executable()
	if err != nil || exePath == "" {
		return
	}

	for ctx.Err() == nil {
		sid, ok := winapi.ActiveConsoleSessionID()
		if !ok || sid == 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
				continue
			}
		}

		pid, procHandle, err := winapi.LaunchUIHelperInSession(sid, exePath)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
				continue
			}
		}

		// Wait until helper exits OR service shuts down.
		exitedCh := make(chan struct{})
		go func(h windows.Handle) {
			_, _ = windows.WaitForSingleObject(h, windows.INFINITE)
			close(exitedCh)
		}(procHandle)

		select {
		case <-ctx.Done():
			_ = windows.TerminateProcess(procHandle, 0)
			// LOW-02: Wait briefly for waiter goroutine to return from WaitForSingleObject before CloseHandle.
			select {
			case <-exitedCh:
			case <-time.After(1 * time.Second):
			}
			_ = windows.CloseHandle(procHandle)
			return
		case <-exitedCh:
			_ = windows.CloseHandle(procHandle)
			// Check whether interactive session is still active -> if so, child/user killed helper!
			if activeSID, stillActive := winapi.ActiveConsoleSessionID(); stillActive && activeSID == sid && ctx.Err() == nil {
				log.Printf("[supervisor] --ui-helper (pid=%d, session=%d) exited unexpectedly; respawning", pid, sid)
				rt.EmitTamperAlert(ctx, protocol.TamperUIHelperKilled, map[string]any{
					"pid":        pid,
					"session_id": sid,
				})
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(1500 * time.Millisecond):
			}
		}
	}
}

// RunUIHelper runs in Session 1+ interactive desktop context: reads foreground executable name (SEC-24)
// and idle duration, streams telemetry to Session 0 over Named Pipe, and renders notifications.
// HIGH-09: Intentionally ignores FMP_AGENT_DATA_DIR and config.json, always dialing the hardcoded
// DefaultPipeName with strict NT AUTHORITY\SYSTEM + same-binary server verification (CRIT-02).
func RunUIHelper(_ string) error {
	pipeName := config.DefaultPipeName
	verifyServer := ipc.DefaultServerVerifier()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	for ctx.Err() == nil {
		conn, err := ipc.DialPipe(pipeName, verifyServer)
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(2 * time.Second):
				continue
			}
		}
		serveUIHelperConn(ctx, conn)
		_ = conn.Close()

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(1 * time.Second):
		}
	}
	return nil
}

func serveUIHelperConn(ctx context.Context, conn *ipc.PipeConn) {
	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Reader goroutine for Service -> Helper commands (toast / status / shutdown).
	go func() {
		defer cancel()
		reader := bufio.NewReader(conn)
		for {
			msg, err := ipc.ReadMessage(reader)
			if err != nil {
				return
			}
			switch msg.Type {
			case ipc.MsgToast:
				if sid, ok := winapi.ActiveConsoleSessionID(); ok {
					_ = winapi.ShowSessionNotification(sid, msg.Title, msg.Text)
				}
			case ipc.MsgPing:
				_ = ipc.WriteMessage(conn, ipc.Message{
					Type: ipc.MsgPong,
					PID:  uint32(os.Getpid()),
				})
			case ipc.MsgShutdown:
				return
			}
		}
	}()

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-connCtx.Done():
			return
		case <-ticker.C:
			fgApp, pid, _ := winapi.ForegroundAppName()
			idleSec, _ := winapi.IdleSeconds()
			sid, _ := winapi.ActiveConsoleSessionID()
			err := ipc.WriteMessage(conn, ipc.Message{
				Type:          ipc.MsgTelemetry,
				SessionID:     sid,
				PID:           pid,
				ForegroundApp: fgApp, // SEC-24: executable name ONLY
				IdleSec:       idleSec,
				TSUTC:         time.Now().UTC().Unix(),
			})
			if err != nil {
				return
			}
		}
	}
}

// ensureServiceRecoveryFlag self-heals SCM failureflag=1 on upgrades from older versions
// installed before OTA self-update support so non-crash exit(1) restarts the service.
func ensureServiceRecoveryFlag() {
	m, err := mgr.Connect()
	if err != nil {
		log.Printf("[service] ensureServiceRecoveryFlag connect SCM failed: %v", err)
		return
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		log.Printf("[service] ensureServiceRecoveryFlag open service failed: %v", err)
		return
	}
	defer s.Close()

	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		log.Printf("[service] SetRecoveryActionsOnNonCrashFailures(true) failed: %v", err)
	}
}

// InstallService registers FamilyMCPAgent as a LocalSystem Automatic Windows Service with SCM recovery actions.
func InstallService(exePath string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect SCM (run as Administrator): %w", err)
	}
	defer m.Disconnect()

	if existing, err := m.OpenService(ServiceName); err == nil {
		existing.Close()
		return fmt.Errorf("service %s is already installed", ServiceName)
	}

	s, err := m.CreateService(ServiceName, exePath, mgr.Config{
		DisplayName: ServiceDisplayName,
		Description: ServiceDescription,
		StartType:   mgr.StartAutomatic,
	}, "--service")
	if err != nil {
		return fmt.Errorf("create service %s: %w", ServiceName, err)
	}
	defer s.Close()

	// Configure resilient auto-recovery (restart on failure after 5s, 15s, 30s),
	// including non-crash error exit codes used to activate OTA self-updates.
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 15 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}, 86400)
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)

	return nil
}

// UninstallService stops (if running) and deletes FamilyMCPAgent from Windows SCM.
func UninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect SCM (run as Administrator): %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		return fmt.Errorf("open service %s: %w", ServiceName, err)
	}
	defer s.Close()

	_, _ = s.Control(svc.Stop)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err != nil || st.State == svc.Stopped {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if err := s.Delete(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		return fmt.Errorf("delete service %s: %w", ServiceName, err)
	}
	return nil
}
