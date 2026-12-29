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
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/winapi"
)

const (
	pipeAccessDuplex       = 0x00000003
	pipeTypeByte           = 0x00000000
	pipeReadModeByte       = 0x00000000
	pipeWait               = 0x00000000
	pipeRejectRemoteClient = 0x00000008
	pipeMaxInstances       = 4
	pipeBufSize            = 16384
	sddlRevision1          = 1

	// Pipe DACL: SYSTEM full, Builtin Administrators full, Interactive Users read/write only.
	// Network & Anonymous logons are explicitly excluded (plus PIPE_REJECT_REMOTE_CLIENTS).
	pipeDACL = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)"
)

var (
	modKernel32IPC = windows.NewLazySystemDLL("kernel32.dll")
	modAdvapi32IPC = windows.NewLazySystemDLL("advapi32.dll")

	procCreateNamedPipeW             = modKernel32IPC.NewProc("CreateNamedPipeW")
	procConnectNamedPipe             = modKernel32IPC.NewProc("ConnectNamedPipe")
	procDisconnectNamedPipe          = modKernel32IPC.NewProc("DisconnectNamedPipe")
	procGetNamedPipeClientProcessId  = modKernel32IPC.NewProc("GetNamedPipeClientProcessId")
	procCancelIoEx                   = modKernel32IPC.NewProc("CancelIoEx")
	procLocalFreeIPC                 = modKernel32IPC.NewProc("LocalFree")
	procConvertStringSDToSDW         = modAdvapi32IPC.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
)

// PeerVerifier validates the client process ID connected to the Named Pipe.
type PeerVerifier func(clientPID uint32) bool

// DefaultPeerVerifier allows only processes executing the exact same fmp-agent.exe binary path.
func DefaultPeerVerifier() PeerVerifier {
	selfExe, _ := os.Executable()
	selfClean := strings.ToLower(strings.TrimSpace(selfExe))
	return func(clientPID uint32) bool {
		if clientPID == 0 {
			return false
		}
		peerPath, err := winapi.QueryProcessFullPath(clientPID)
		if err != nil {
			return false
		}
		if selfClean == "" {
			return true
		}
		return strings.EqualFold(strings.TrimSpace(peerPath), selfClean)
	}
}

// PipeConn wraps a Windows Named Pipe handle as an io.ReadWriteCloser.
type PipeConn struct {
	mu       sync.Mutex
	h        windows.Handle
	isServer bool
	closed   bool
	peerPID  uint32
}

// PeerPID returns the verified client PID (server side) or 0 (client side).
func (c *PipeConn) PeerPID() uint32 { return c.peerPID }

func (c *PipeConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	var n uint32
	err := windows.ReadFile(c.h, p, &n, nil)
	if err != nil {
		if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) {
			return int(n), io.EOF
		}
		return int(n), err
	}
	return int(n), nil
}

func (c *PipeConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	var n uint32
	err := windows.WriteFile(c.h, p, &n, nil)
	return int(n), err
}

func (c *PipeConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	_, _, _ = procCancelIoEx.Call(uintptr(c.h), 0)
	if c.isServer {
		_, _, _ = procDisconnectNamedPipe.Call(uintptr(c.h))
	}
	return windows.CloseHandle(c.h)
}

// AcceptPipe creates a DACL-protected Named Pipe instance and waits for one verified client.
func AcceptPipe(ctx context.Context, pipeName string, verify PeerVerifier) (*PipeConn, error) {
	if strings.TrimSpace(pipeName) == "" {
		pipeName = DefaultPipeName
	}
	namePtr, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return nil, err
	}

	sd, freeSD, err := buildPipeSecurityDescriptor(pipeDACL)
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
		uintptr(pipeAccessDuplex),
		uintptr(pipeTypeByte|pipeReadModeByte|pipeWait|pipeRejectRemoteClient),
		uintptr(pipeMaxInstances),
		uintptr(pipeBufSize),
		uintptr(pipeBufSize),
		uintptr(5000),
		uintptr(unsafe.Pointer(&sa)),
	)
	h := windows.Handle(r1)
	if h == windows.InvalidHandle {
		return nil, fmt.Errorf("CreateNamedPipeW(%s): %w", pipeName, callErr)
	}

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_, _, _ = procCancelIoEx.Call(uintptr(h), 0)
		case <-done:
		}
	}()

	cr, _, cErr := procConnectNamedPipe.Call(uintptr(h), 0)
	close(done)
	if cr == 0 && !errors.Is(cErr, windows.ERROR_PIPE_CONNECTED) {
		_ = windows.CloseHandle(h)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("ConnectNamedPipe: %w", cErr)
	}

	var clientPID uint32
	pr, _, pErr := procGetNamedPipeClientProcessId.Call(uintptr(h), uintptr(unsafe.Pointer(&clientPID)))
	if pr == 0 {
		_, _, _ = procDisconnectNamedPipe.Call(uintptr(h))
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("GetNamedPipeClientProcessId: %w", pErr)
	}

	if verify != nil && !verify(clientPID) {
		_, _, _ = procDisconnectNamedPipe.Call(uintptr(h))
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("%w: pid=%d", ErrPeerUntrusted, clientPID)
	}

	return &PipeConn{
		h:        h,
		isServer: true,
		peerPID:  clientPID,
	}, nil
}

// DialPipe connects to the Session 0 Named Pipe server from --ui-helper.
func DialPipe(pipeName string) (*PipeConn, error) {
	if strings.TrimSpace(pipeName) == "" {
		pipeName = DefaultPipeName
	}
	namePtr, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		namePtr,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		0,
		nil,
		windows.OPEN_EXISTING,
		0,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("DialPipe(%s): %w", pipeName, err)
	}
	return &PipeConn{
		h:        h,
		isServer: false,
	}, nil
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
