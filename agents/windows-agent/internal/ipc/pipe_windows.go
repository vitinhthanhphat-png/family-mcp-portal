// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

//go:build windows

package ipc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/winapi"
)

const (
	pipeAccessDuplex          = 0x00000003
	fileFlagFirstPipeInstance = 0x00080000
	fileFlagOverlapped        = 0x40000000
	pipeTypeByte              = 0x00000000
	pipeReadModeByte          = 0x00000000
	pipeWait                  = 0x00000000
	pipeRejectRemoteClient    = 0x00000008
	pipeMaxInstances          = 1
	pipeBufSize               = 16384
	sddlRevision1             = 1

	securitySQOSPresent = 0x00100000
	securityAnonymous   = 0x00000000

	defaultServerReadTimeout = 15 * time.Second
	defaultWriteTimeout      = 2 * time.Second
)

var (
	modKernel32IPC = windows.NewLazySystemDLL("kernel32.dll")
	modAdvapi32IPC = windows.NewLazySystemDLL("advapi32.dll")

	procCreateNamedPipeW            = modKernel32IPC.NewProc("CreateNamedPipeW")
	procConnectNamedPipe            = modKernel32IPC.NewProc("ConnectNamedPipe")
	procDisconnectNamedPipe         = modKernel32IPC.NewProc("DisconnectNamedPipe")
	procGetNamedPipeClientProcessId = modKernel32IPC.NewProc("GetNamedPipeClientProcessId")
	procGetNamedPipeServerProcessId = modKernel32IPC.NewProc("GetNamedPipeServerProcessId")
	procCancelIoEx                  = modKernel32IPC.NewProc("CancelIoEx")
	procLocalFreeIPC                = modKernel32IPC.NewProc("LocalFree")
	procConvertStringSDToSDW        = modAdvapi32IPC.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
)

// PeerVerifier validates the client process ID connected to the Named Pipe server.
type PeerVerifier func(clientPID uint32) bool

// ServerVerifier validates the server process ID when dialing a Named Pipe from --ui-helper.
type ServerVerifier func(serverPID uint32) bool

// DefaultPeerVerifier allows ONLY processes executing the exact same fmp-agent.exe binary path.
// Fails CLOSED if the current executable path cannot be resolved (HIGH-09).
func DefaultPeerVerifier() PeerVerifier {
	selfExe, _ := os.Executable()
	return peerVerifierForPath(selfExe)
}

func peerVerifierForPath(selfExe string) PeerVerifier {
	selfClean := strings.ToLower(strings.TrimSpace(selfExe))
	return func(clientPID uint32) bool {
		if clientPID == 0 || selfClean == "" {
			return false
		}
		peerPath, err := winapi.QueryProcessFullPath(clientPID)
		if err != nil {
			return false
		}
		return strings.EqualFold(strings.TrimSpace(peerPath), selfClean)
	}
}

// SameProcessPathVerifier verifies that the Named Pipe server process executes the exact same
// binary path as the caller (useful for non-SYSTEM unit tests while still blocking rogue squatters).
func SameProcessPathVerifier() ServerVerifier {
	pv := DefaultPeerVerifier()
	return func(serverPID uint32) bool {
		return pv(serverPID)
	}
}

// DefaultServerVerifier enforces that the Named Pipe server is running as NT AUTHORITY\SYSTEM
// AND matches our own fmp-agent.exe executable (CRIT-02). Fails CLOSED on any error.
func DefaultServerVerifier() ServerVerifier {
	selfExe, _ := os.Executable()
	return serverVerifierForPath(selfExe, true)
}

func serverVerifierForPath(selfExe string, requireSystem bool) ServerVerifier {
	selfClean := strings.ToLower(strings.TrimSpace(selfExe))
	baseName := filepath.Base(selfClean)
	return func(serverPID uint32) bool {
		if serverPID == 0 || selfClean == "" {
			return false
		}
		peerPath, err := winapi.QueryProcessFullPath(serverPID)
		if err == nil {
			if !strings.EqualFold(strings.TrimSpace(peerPath), selfClean) {
				return false
			}
			if !requireSystem {
				return true
			}
			if isSys, sysErr := winapi.IsProcessSystem(serverPID); sysErr == nil {
				return isSys
			}
			return winapi.VerifySystemProcessByWTS(serverPID, baseName)
		}
		// Standard-user --ui-helper typically receives ERROR_ACCESS_DENIED on OpenProcess for
		// a Session 0 NT AUTHORITY\SYSTEM service; verify via WTS Session 0 + SYSTEM SID + exe name.
		if requireSystem && errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return winapi.VerifySystemProcessByWTS(serverPID, baseName)
		}
		return false
	}
}

// PipeServer owns a single persistent FILE_FLAG_FIRST_PIPE_INSTANCE Named Pipe handle (max instances = 1),
// reusing it across ConnectNamedPipe / DisconnectNamedPipe cycles so there is NEVER a zero-instance
// squatting window (CRIT-02).
type PipeServer struct {
	mu         sync.Mutex
	h          windows.Handle
	closeEvent windows.Handle
	pipeName   string
	verify     PeerVerifier
	closed     bool
}

// NewPipeServer creates the Named Pipe handle ONCE with PipeDACL, FILE_FLAG_FIRST_PIPE_INSTANCE,
// FILE_FLAG_OVERLAPPED, PIPE_REJECT_REMOTE_CLIENTS, and nMaxInstances = 1.
func NewPipeServer(pipeName string, verify PeerVerifier) (*PipeServer, error) {
	validName, err := ValidatePipeName(pipeName)
	if err != nil {
		return nil, err
	}
	if verify == nil {
		verify = DefaultPeerVerifier()
	}
	namePtr, err := windows.UTF16PtrFromString(validName)
	if err != nil {
		return nil, err
	}

	sd, freeSD, err := buildPipeSecurityDescriptor(PipeDACL)
	if err != nil {
		return nil, err
	}
	defer freeSD()

	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}

	r1, _, callErr := procCreateNamedPipeW.Call(
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(pipeAccessDuplex|fileFlagFirstPipeInstance|fileFlagOverlapped),
		uintptr(pipeTypeByte|pipeReadModeByte|pipeWait|pipeRejectRemoteClient),
		uintptr(pipeMaxInstances),
		uintptr(pipeBufSize),
		uintptr(pipeBufSize),
		uintptr(5000),
		uintptr(unsafe.Pointer(&sa)),
	)
	h := windows.Handle(r1)
	if h == windows.InvalidHandle {
		return nil, fmt.Errorf("CreateNamedPipeW(%s): %w", validName, callErr)
	}

	closeEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("CreateEvent: %w", err)
	}

	return &PipeServer{
		h:          h,
		closeEvent: closeEv,
		pipeName:   validName,
		verify:     verify,
	}, nil
}

// Accept waits using OVERLAPPED ConnectNamedPipe for one verified client on the persistent pipe handle.
// The returned PipeConn borrows the server handle: PipeConn.Close() disconnects the client WITHOUT
// closing the underlying Named Pipe instance.
func (s *PipeServer) Accept(ctx context.Context) (*PipeConn, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, os.ErrClosed
	}
	h := s.h
	closeEv := s.closeEvent
	s.mu.Unlock()

	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		ioEv, err := windows.CreateEvent(nil, 1, 0, nil)
		if err != nil {
			return nil, fmt.Errorf("CreateEvent(connect): %w", err)
		}
		var ov windows.Overlapped
		ov.HEvent = ioEv

		cr, _, cErr := procConnectNamedPipe.Call(uintptr(h), uintptr(unsafe.Pointer(&ov)))
		if cr == 0 {
			switch {
			case errors.Is(cErr, windows.ERROR_PIPE_CONNECTED):
				// Client already connected prior to ConnectNamedPipe call.
			case errors.Is(cErr, windows.ERROR_NO_DATA):
				_ = windows.CloseHandle(ioEv)
				_, _, _ = procDisconnectNamedPipe.Call(uintptr(h))
				continue
			case errors.Is(cErr, windows.ERROR_IO_PENDING):
				ctxEv, evErr := windows.CreateEvent(nil, 1, 0, nil)
				if evErr != nil {
					_, _, _ = procCancelIoEx.Call(uintptr(h), uintptr(unsafe.Pointer(&ov)))
					var ignored uint32
					_ = windows.GetOverlappedResult(h, &ov, &ignored, true)
					_ = windows.CloseHandle(ioEv)
					return nil, fmt.Errorf("CreateEvent(ctx): %w", evErr)
				}
				stopWatch := make(chan struct{})
				watchDone := make(chan struct{})
				go func() {
					defer close(watchDone)
					select {
					case <-ctx.Done():
						_ = windows.SetEvent(ctxEv)
					case <-stopWatch:
					}
				}()

				waitRes, waitErr := windows.WaitForMultipleObjects(
					[]windows.Handle{ioEv, ctxEv, closeEv},
					false,
					windows.INFINITE,
				)
				close(stopWatch)
				<-watchDone
				_ = windows.CloseHandle(ctxEv)

				if waitErr != nil || waitRes != windows.WAIT_OBJECT_0 {
					_, _, _ = procCancelIoEx.Call(uintptr(h), uintptr(unsafe.Pointer(&ov)))
					var ignored uint32
					_ = windows.GetOverlappedResult(h, &ov, &ignored, true)
					_ = windows.CloseHandle(ioEv)
					if ctx.Err() != nil {
						return nil, ctx.Err()
					}
					s.mu.Lock()
					isClosed := s.closed
					s.mu.Unlock()
					if isClosed {
						return nil, os.ErrClosed
					}
					return nil, fmt.Errorf("ConnectNamedPipe wait failed: %w", waitErr)
				}
				var ignored uint32
				if resErr := windows.GetOverlappedResult(h, &ov, &ignored, false); resErr != nil {
					_ = windows.CloseHandle(ioEv)
					if errors.Is(resErr, windows.ERROR_NO_DATA) {
						_, _, _ = procDisconnectNamedPipe.Call(uintptr(h))
						continue
					}
					return nil, fmt.Errorf("ConnectNamedPipe GetOverlappedResult: %w", resErr)
				}
			default:
				_ = windows.CloseHandle(ioEv)
				return nil, fmt.Errorf("ConnectNamedPipe: %w", cErr)
			}
		}
		_ = windows.CloseHandle(ioEv)

		var clientPID uint32
		pr, _, pErr := procGetNamedPipeClientProcessId.Call(uintptr(h), uintptr(unsafe.Pointer(&clientPID)))
		if pr == 0 {
			_, _, _ = procDisconnectNamedPipe.Call(uintptr(h))
			return nil, fmt.Errorf("GetNamedPipeClientProcessId: %w", pErr)
		}

		if s.verify != nil && !s.verify(clientPID) {
			_, _, _ = procDisconnectNamedPipe.Call(uintptr(h))
			return nil, fmt.Errorf("%w: pid=%d", ErrPeerUntrusted, clientPID)
		}

		conn, err := newPipeConn(h, true, false, clientPID, defaultServerReadTimeout, defaultWriteTimeout)
		if err != nil {
			_, _, _ = procDisconnectNamedPipe.Call(uintptr(h))
			return nil, err
		}
		return conn, nil
	}
}

// Close permanently shuts down the Named Pipe server and releases the OS handle.
func (s *PipeServer) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	h := s.h
	closeEv := s.closeEvent
	s.mu.Unlock()

	_ = windows.SetEvent(closeEv)
	_, _, _ = procCancelIoEx.Call(uintptr(h), 0)
	_, _, _ = procDisconnectNamedPipe.Call(uintptr(h))
	err := windows.CloseHandle(h)
	_ = windows.CloseHandle(closeEv)
	return err
}

// PipeConn wraps an OVERLAPPED Windows Named Pipe handle as an io.ReadWriteCloser.
// Concurrent Read and Write calls use independent OVERLAPPED events and separate mutexes
// so ReadFile and WriteFile NEVER deadlock in the Windows Named Pipe kernel driver (HIGH-07).
type PipeConn struct {
	mu           sync.Mutex
	readMu       sync.Mutex
	writeMu      sync.Mutex
	ioWG         sync.WaitGroup
	h            windows.Handle
	cancelEvent  windows.Handle
	isServer     bool
	ownedHandle  bool
	closed       bool
	peerPID      uint32
	readTimeout  time.Duration
	writeTimeout time.Duration
}

func newPipeConn(h windows.Handle, isServer, ownedHandle bool, peerPID uint32, readTimeout, writeTimeout time.Duration) (*PipeConn, error) {
	cancelEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, fmt.Errorf("CreateEvent(cancel): %w", err)
	}
	return &PipeConn{
		h:            h,
		cancelEvent:  cancelEv,
		isServer:     isServer,
		ownedHandle:  ownedHandle,
		peerPID:      peerPID,
		readTimeout:  readTimeout,
		writeTimeout: writeTimeout,
	}, nil
}

// PeerPID returns the verified client PID (server side) or server PID (client side).
func (c *PipeConn) PeerPID() uint32 { return c.peerPID }

// SetReadTimeout overrides the OVERLAPPED read watchdog deadline (<= 0 means wait until data or Close).
func (c *PipeConn) SetReadTimeout(d time.Duration) {
	c.mu.Lock()
	c.readTimeout = d
	c.mu.Unlock()
}

// SetWriteTimeout overrides the OVERLAPPED write deadline (<= 0 defaults to 2s).
func (c *PipeConn) SetWriteTimeout(d time.Duration) {
	c.mu.Lock()
	c.writeTimeout = d
	c.mu.Unlock()
}

func (c *PipeConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, io.EOF
	}
	timeout := c.readTimeout
	c.ioWG.Add(1)
	c.mu.Unlock()
	defer c.ioWG.Done()

	c.readMu.Lock()
	defer c.readMu.Unlock()

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, fmt.Errorf("CreateEvent(read): %w", err)
	}
	defer windows.CloseHandle(ev)

	var ov windows.Overlapped
	ov.HEvent = ev

	// Pass nil for lpNumberOfBytesRead with OVERLAPPED per Win32 ReadFile contract; read count via GetOverlappedResult.
	err = windows.ReadFile(c.h, p, nil, &ov)
	n, ioErr := c.completeOverlapped(&ov, err, timeout)
	if ioErr != nil {
		if isPipeEOF(ioErr) {
			return int(n), io.EOF
		}
		return int(n), ioErr
	}
	return int(n), nil
}

func (c *PipeConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, os.ErrClosed
	}
	timeout := c.writeTimeout
	if timeout <= 0 {
		timeout = defaultWriteTimeout
	}
	c.ioWG.Add(1)
	c.mu.Unlock()
	defer c.ioWG.Done()

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, fmt.Errorf("CreateEvent(write): %w", err)
	}
	defer windows.CloseHandle(ev)

	var ov windows.Overlapped
	ov.HEvent = ev

	err = windows.WriteFile(c.h, p, nil, &ov)
	n, ioErr := c.completeOverlapped(&ov, err, timeout)
	if ioErr != nil {
		return int(n), ioErr
	}
	return int(n), nil
}

func (c *PipeConn) completeOverlapped(ov *windows.Overlapped, initialErr error, timeout time.Duration) (uint32, error) {
	var n uint32
	if initialErr == nil {
		if resErr := windows.GetOverlappedResult(c.h, ov, &n, false); resErr != nil {
			return n, resErr
		}
		return n, nil
	}
	if !errors.Is(initialErr, windows.ERROR_IO_PENDING) {
		return 0, initialErr
	}

	timeoutMs := uint32(windows.INFINITE)
	if timeout > 0 {
		ms := timeout.Milliseconds()
		if ms < 1 {
			ms = 1
		}
		timeoutMs = uint32(ms)
	}

	waitRes, waitErr := windows.WaitForMultipleObjects(
		[]windows.Handle{ov.HEvent, c.cancelEvent},
		false,
		timeoutMs,
	)

	if waitErr == nil && waitRes == windows.WAIT_OBJECT_0 {
		resErr := windows.GetOverlappedResult(c.h, ov, &n, false)
		return n, resErr
	}

	// Timeout or Close: cancel ONLY this specific OVERLAPPED operation and wait for kernel
	// completion so &ov and caller's buffer are never touched after return.
	_, _, _ = procCancelIoEx.Call(uintptr(c.h), uintptr(unsafe.Pointer(ov)))
	resErr := windows.GetOverlappedResult(c.h, ov, &n, true)
	if resErr == nil {
		// I/O raced and completed cleanly just before cancellation.
		return n, nil
	}
	if waitRes == uint32(windows.WAIT_TIMEOUT) {
		return n, ErrPipeTimeout
	}
	if waitRes == windows.WAIT_OBJECT_0+1 {
		return n, io.EOF
	}
	if waitErr != nil {
		return n, waitErr
	}
	return n, resErr
}

func isPipeEOF(err error) bool {
	return errors.Is(err, windows.ERROR_BROKEN_PIPE) ||
		errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) ||
		errors.Is(err, windows.ERROR_NO_DATA) ||
		errors.Is(err, windows.ERROR_OPERATION_ABORTED)
}

func (c *PipeConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	h := c.h
	cancelEv := c.cancelEvent
	isServer := c.isServer
	owned := c.ownedHandle
	c.mu.Unlock()

	_ = windows.SetEvent(cancelEv)
	_, _, _ = procCancelIoEx.Call(uintptr(h), 0)
	c.ioWG.Wait()

	if isServer {
		_, _, _ = procDisconnectNamedPipe.Call(uintptr(h))
	}
	var err error
	if owned {
		err = windows.CloseHandle(h)
	}
	_ = windows.CloseHandle(cancelEv)
	return err
}

// AcceptPipe is a one-shot helper that creates a DACL-protected Named Pipe server,
// accepts one verified client, and transfers handle ownership to the returned PipeConn.
// Production --service uses persistent NewPipeServer to guarantee zero squatting gaps.
func AcceptPipe(ctx context.Context, pipeName string, verify PeerVerifier) (*PipeConn, error) {
	srv, err := NewPipeServer(pipeName, verify)
	if err != nil {
		return nil, err
	}
	conn, err := srv.Accept(ctx)
	if err != nil {
		_ = srv.Close()
		return nil, err
	}
	// Transfer pipe handle ownership to conn and release only srv's auxiliary closeEvent.
	conn.mu.Lock()
	conn.ownedHandle = true
	conn.mu.Unlock()
	_ = windows.CloseHandle(srv.closeEvent)
	return conn, nil
}

// DialPipe connects to the Session 0 Named Pipe server from --ui-helper with strict
// SECURITY_SQOS_PRESENT|SECURITY_ANONYMOUS|FILE_FLAG_OVERLAPPED (blocks impersonation!)
// and verifies the server PID via GetNamedPipeServerProcessId + verify (CRIT-02).
// If verify is nil, DefaultServerVerifier() (NT AUTHORITY\SYSTEM + same binary path) is enforced.
func DialPipe(pipeName string, verify ServerVerifier) (*PipeConn, error) {
	validName, err := ValidatePipeName(pipeName)
	if err != nil {
		return nil, err
	}
	if verify == nil {
		verify = DefaultServerVerifier()
	}
	namePtr, err := windows.UTF16PtrFromString(validName)
	if err != nil {
		return nil, err
	}

	desiredAccess := uint32(
		windows.FILE_READ_DATA |
			windows.FILE_WRITE_DATA |
			windows.FILE_READ_ATTRIBUTES |
			windows.FILE_WRITE_ATTRIBUTES |
			windows.SYNCHRONIZE,
	)
	flagsAndAttrs := uint32(securitySQOSPresent | securityAnonymous | fileFlagOverlapped)

	h, err := windows.CreateFile(
		namePtr,
		desiredAccess,
		0,
		nil,
		windows.OPEN_EXISTING,
		flagsAndAttrs,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("DialPipe(%s): %w", validName, err)
	}

	var serverPID uint32
	pr, _, pErr := procGetNamedPipeServerProcessId.Call(uintptr(h), uintptr(unsafe.Pointer(&serverPID)))
	if pr == 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("GetNamedPipeServerProcessId: %w", pErr)
	}
	if !verify(serverPID) {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("%w: server_pid=%d", ErrPeerUntrusted, serverPID)
	}

	conn, err := newPipeConn(h, false, true, serverPID, 0, defaultWriteTimeout)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return conn, nil
}

func buildPipeSecurityDescriptor(sddl string) (*windows.SECURITY_DESCRIPTOR, func(), error) {
	sddlPtr, err := windows.UTF16PtrFromString(sddl)
	if err != nil {
		return nil, func() {}, err
	}
	var sd *windows.SECURITY_DESCRIPTOR
	r1, _, callErr := procConvertStringSDToSDW.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		uintptr(sddlRevision1),
		uintptr(unsafe.Pointer(&sd)),
		0,
	)
	if r1 == 0 || sd == nil {
		return nil, func() {}, fmt.Errorf("ConvertStringSecurityDescriptorToSecurityDescriptorW: %w", callErr)
	}
	return sd, func() {
		_, _, _ = procLocalFreeIPC.Call(uintptr(unsafe.Pointer(sd)))
	}, nil
}
