// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

//go:build windows

// Package winapi provides pure-Go (CGO_ENABLED=0) Win32 LazyDLL wrappers for
// Session 0 <-> Session 1+ process management, WTSDisconnectSession, idle detection,
// foreground process lookup (executable name only, SEC-24), and UAC-aware admin checks.
package winapi

import (
	"errors"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/protocol"
)

const (
	wtsCurrentServerHandle = 0
	noActiveConsoleSession = 0xFFFFFFFF

	mbOK              = 0x00000000
	mbIconInformation = 0x00000040
	mbTopmost         = 0x00040000

	createNoWindow           = 0x08000000
	createUnicodeEnvironment = 0x00000400
)

var (
	modKernel32 = windows.NewLazySystemDLL("kernel32.dll")
	modUser32   = windows.NewLazySystemDLL("user32.dll")
	modWtsapi32 = windows.NewLazySystemDLL("wtsapi32.dll")
	modAdvapi32 = windows.NewLazySystemDLL("advapi32.dll")
	modUserenv  = windows.NewLazySystemDLL("userenv.dll")

	procGetTickCount                 = modKernel32.NewProc("GetTickCount")
	procGetTickCount64               = modKernel32.NewProc("GetTickCount64")
	procWTSGetActiveConsoleSessionId = modKernel32.NewProc("WTSGetActiveConsoleSessionId")
	procQueryFullProcessImageNameW   = modKernel32.NewProc("QueryFullProcessImageNameW")
	procProcessIdToSessionId         = modKernel32.NewProc("ProcessIdToSessionId")

	procGetForegroundWindow      = modUser32.NewProc("GetForegroundWindow")
	procGetWindowThreadProcessId = modUser32.NewProc("GetWindowThreadProcessId")
	procGetLastInputInfo         = modUser32.NewProc("GetLastInputInfo")

	procWTSDisconnectSession   = modWtsapi32.NewProc("WTSDisconnectSession")
	procWTSEnumerateProcessesW = modWtsapi32.NewProc("WTSEnumerateProcessesW")
	procWTSFreeMemory          = modWtsapi32.NewProc("WTSFreeMemory")
	procWTSQueryUserToken      = modWtsapi32.NewProc("WTSQueryUserToken")
	procWTSSendMessageW        = modWtsapi32.NewProc("WTSSendMessageW")

	procDuplicateTokenEx    = modAdvapi32.NewProc("DuplicateTokenEx")
	procCreateProcessAsUser = modAdvapi32.NewProc("CreateProcessAsUserW")

	procCreateEnvironmentBlock  = modUserenv.NewProc("CreateEnvironmentBlock")
	procDestroyEnvironmentBlock = modUserenv.NewProc("DestroyEnvironmentBlock")
)

// ProcessInfo represents a running Windows process enumerated via WTSEnumerateProcessesW.
type ProcessInfo struct {
	PID       uint32
	SessionID uint32
	Name      string // sanitized lowercase executable name (.exe)
}

type wtsProcessInfoW struct {
	SessionID    uint32
	ProcessID    uint32
	pProcessName *uint16
	pUserSid     *windows.SID
}

type lastInputInfo struct {
	cbSize uint32
	dwTime uint32
}

// GetTickCount64 returns monotonic milliseconds elapsed since Windows boot.
func GetTickCount64() int64 {
	r1, r2, _ := procGetTickCount64.Call()
	if unsafe.Sizeof(uintptr(0)) == 4 {
		return int64(uint64(r1) | (uint64(r2) << 32))
	}
	return int64(r1)
}

// ActiveConsoleSessionID returns the active interactive console session ID (Session 1+),
// or (0, false) if no interactive console session is attached.
func ActiveConsoleSessionID() (uint32, bool) {
	r1, _, _ := procWTSGetActiveConsoleSessionId.Call()
	sid := uint32(r1)
	if sid == noActiveConsoleSession {
		return 0, false
	}
	return sid, true
}

// DisconnectSession locks/disconnects an interactive user session cleanly from Session 0 SYSTEM
// using WTSDisconnectSession (does not close user applications; returns desktop to Windows Lock Screen).
func DisconnectSession(sessionID uint32) error {
	r1, _, err := procWTSDisconnectSession.Call(
		uintptr(wtsCurrentServerHandle),
		uintptr(sessionID),
		0, // bWait = FALSE (non-blocking)
	)
	if r1 == 0 {
		return fmt.Errorf("WTSDisconnectSession(session=%d): %w", sessionID, err)
	}
	return nil
}

// EnumerateProcesses lists all processes across sessions via WTSEnumerateProcessesW.
func EnumerateProcesses() ([]ProcessInfo, error) {
	var pInfo *wtsProcessInfoW
	var count uint32

	r1, _, err := procWTSEnumerateProcessesW.Call(
		uintptr(wtsCurrentServerHandle),
		0, // Reserved
		1, // Version
		uintptr(unsafe.Pointer(&pInfo)),
		uintptr(unsafe.Pointer(&count)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("WTSEnumerateProcessesW: %w", err)
	}
	if pInfo == nil || count == 0 {
		return nil, nil
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(pInfo)))

	entries := unsafe.Slice(pInfo, int(count))
	out := make([]ProcessInfo, 0, len(entries))
	for _, e := range entries {
		name := ""
		if e.pProcessName != nil {
			name = protocol.SanitizeAppName(windows.UTF16PtrToString(e.pProcessName))
		}
		out = append(out, ProcessInfo{
			PID:       e.ProcessID,
			SessionID: e.SessionID,
			Name:      name,
		})
	}
	return out, nil
}

// ProcessSessionID returns the Windows Terminal Services session ID for pid.
func ProcessSessionID(pid uint32) (uint32, error) {
	if pid == 0 {
		return 0, errors.New("invalid pid 0")
	}
	var sid uint32
	r1, _, callErr := procProcessIdToSessionId.Call(
		uintptr(pid),
		uintptr(unsafe.Pointer(&sid)),
	)
	if r1 == 0 {
		return 0, fmt.Errorf("ProcessIdToSessionId(pid=%d): %w", pid, callErr)
	}
	return sid, nil
}

// TerminatePID opens the process with PROCESS_TERMINATE and ends it cleanly.
// Refuses to terminate System Idle Process (PID 0) or System kernel process (PID 4).
func TerminatePID(pid uint32) error {
	if pid == 0 || pid == 4 {
		return fmt.Errorf("cannot terminate protected system PID %d", pid)
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return fmt.Errorf("OpenProcess(pid=%d): %w", pid, err)
	}
	defer windows.CloseHandle(h)
	if err := windows.TerminateProcess(h, 1); err != nil {
		return fmt.Errorf("TerminateProcess(pid=%d): %w", pid, err)
	}
	return nil
}

// TerminateVerifiedPID safely terminates pid ONLY after opening it with
// PROCESS_TERMINATE|PROCESS_QUERY_LIMITED_INFORMATION and verifying on the live handle
// that its image basename matches expectedExe and its session matches sessionID > 0 (MED-01).
// Prevents PID-reuse TOCTOU races and guarantees Session 0 services are never killed.
func TerminateVerifiedPID(pid uint32, expectedExe string, sessionID uint32) error {
	if pid == 0 || pid == 4 {
		return fmt.Errorf("cannot terminate protected system PID %d", pid)
	}
	if sessionID == 0 {
		return fmt.Errorf("refusing to terminate process pid=%d in Session 0", pid)
	}
	want := protocol.SanitizeAppName(expectedExe)
	if want == "" {
		return errors.New("expectedExe is empty")
	}

	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return fmt.Errorf("OpenProcess(pid=%d): %w", pid, err)
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r1, _, callErr := procQueryFullProcessImageNameW.Call(
		uintptr(h),
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 == 0 {
		return fmt.Errorf("QueryFullProcessImageNameW(pid=%d): %w", pid, callErr)
	}
	actual := protocol.SanitizeAppName(windows.UTF16ToString(buf[:size]))
	if actual != want {
		return fmt.Errorf("pid %d image mismatch (recycled PID): got %q want %q", pid, actual, want)
	}

	actualSID, err := ProcessSessionID(pid)
	if err != nil {
		return err
	}
	if actualSID == 0 || actualSID != sessionID {
		return fmt.Errorf("pid %d session mismatch: got %d want %d", pid, actualSID, sessionID)
	}

	if err := windows.TerminateProcess(h, 1); err != nil {
		return fmt.Errorf("TerminateProcess(pid=%d): %w", pid, err)
	}
	return nil
}

// IsProcessSystem reports whether pid is running under NT AUTHORITY\SYSTEM (S-1-5-18).
func IsProcessSystem(pid uint32) (bool, error) {
	if pid == 0 {
		return false, errors.New("invalid pid 0")
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(h)

	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return false, err
	}
	defer tok.Close()

	tu, err := tok.GetTokenUser()
	if err != nil {
		return false, err
	}
	return tu.User.Sid != nil && tu.User.Sid.IsWellKnown(windows.WinLocalSystemSid), nil
}

// VerifySystemProcessByWTS verifies via WTSEnumerateProcessesW that pid is running in Session 0
// under NT AUTHORITY\SYSTEM (S-1-5-18) with executable basename matching expectedBaseName.
// Used by non-elevated --ui-helper when OpenProcess on the Session 0 SYSTEM service returns Access Denied.
func VerifySystemProcessByWTS(pid uint32, expectedBaseName string) bool {
	if pid == 0 {
		return false
	}
	want := protocol.SanitizeAppName(expectedBaseName)
	if want == "" {
		return false
	}
	var pInfo *wtsProcessInfoW
	var count uint32
	r1, _, _ := procWTSEnumerateProcessesW.Call(
		uintptr(wtsCurrentServerHandle),
		0,
		1,
		uintptr(unsafe.Pointer(&pInfo)),
		uintptr(unsafe.Pointer(&count)),
	)
	if r1 == 0 || pInfo == nil || count == 0 {
		return false
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(pInfo)))

	entries := unsafe.Slice(pInfo, int(count))
	for _, e := range entries {
		if e.ProcessID != pid {
			continue
		}
		if e.SessionID != 0 || e.pProcessName == nil || e.pUserSid == nil {
			return false
		}
		name := protocol.SanitizeAppName(windows.UTF16PtrToString(e.pProcessName))
		if name != want {
			return false
		}
		return e.pUserSid.IsWellKnown(windows.WinLocalSystemSid)
	}
	return false
}

// QueryProcessImageName returns ONLY the sanitized executable filename (.exe) for pid (SEC-24).
func QueryProcessImageName(pid uint32) (string, error) {
	if pid == 0 {
		return "", nil
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r1, _, callErr := procQueryFullProcessImageNameW.Call(
		uintptr(h),
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 == 0 {
		return "", fmt.Errorf("QueryFullProcessImageNameW(pid=%d): %w", pid, callErr)
	}
	fullPath := windows.UTF16ToString(buf[:size])
	return protocol.SanitizeAppName(fullPath), nil
}

// QueryProcessFullPath returns the exact full image path for internal PID verification (e.g. Named Pipe peer check).
func QueryProcessFullPath(pid uint32) (string, error) {
	if pid == 0 {
		return "", errors.New("invalid pid 0")
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r1, _, callErr := procQueryFullProcessImageNameW.Call(
		uintptr(h),
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 == 0 {
		return "", fmt.Errorf("QueryFullProcessImageNameW(pid=%d): %w", pid, callErr)
	}
	return windows.UTF16ToString(buf[:size]), nil
}

// ForegroundAppName runs in Session 1+ (--ui-helper) and returns ONLY the foreground
// process executable name (.exe) — NEVER the window title (SEC-24).
func ForegroundAppName() (string, uint32, error) {
	hwnd, _, _ := procGetForegroundWindow.Call()
	if hwnd == 0 {
		return "", 0, nil
	}
	var pid uint32
	procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	if pid == 0 {
		return "", 0, nil
	}
	name, err := QueryProcessImageName(pid)
	if err != nil {
		return "", pid, err
	}
	return name, pid, nil
}

// IdleSeconds runs in Session 1+ (--ui-helper) and returns seconds since the last keyboard/mouse input.
func IdleSeconds() (int, error) {
	var lii lastInputInfo
	lii.cbSize = uint32(unsafe.Sizeof(lii))
	r1, _, err := procGetLastInputInfo.Call(uintptr(unsafe.Pointer(&lii)))
	if r1 == 0 {
		return 0, fmt.Errorf("GetLastInputInfo: %w", err)
	}
	tickNow, _, _ := procGetTickCount.Call()
	elapsedMs := uint32(tickNow) - lii.dwTime
	// Guard against 32-bit tick underflow / timer skew between cores (LOW-03).
	if elapsedMs > 0x80000000 {
		return 0, nil
	}
	return int(elapsedMs / 1000), nil
}

// IsInteractiveUserAdmin inspects the logged-in user token (and UAC linked elevated token if split)
// for sessionID and reports whether the user belongs to BUILTIN\Administrators.
func IsInteractiveUserAdmin(sessionID uint32) (bool, error) {
	var userToken windows.Token
	r1, _, err := procWTSQueryUserToken.Call(
		uintptr(sessionID),
		uintptr(unsafe.Pointer(&userToken)),
	)
	if r1 == 0 {
		return false, fmt.Errorf("WTSQueryUserToken(session=%d): %w", sessionID, err)
	}
	defer userToken.Close()

	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false, fmt.Errorf("CreateWellKnownSid: %w", err)
	}

	if isMember, err := checkTokenAdmin(userToken, adminSID); err == nil && isMember {
		return true, nil
	}
	// Under UAC, interactive admin accounts receive a filtered token paired with an elevated LinkedToken.
	linked, err := userToken.GetLinkedToken()
	if err == nil && linked != 0 {
		defer linked.Close()
		if isMember, err := checkTokenAdmin(linked, adminSID); err == nil && isMember {
			return true, nil
		}
	}
	return false, nil
}

func checkTokenAdmin(tok windows.Token, adminSID *windows.SID) (bool, error) {
	var impToken windows.Token
	r1, _, err := procDuplicateTokenEx.Call(
		uintptr(tok),
		uintptr(windows.TOKEN_QUERY),
		0,
		uintptr(windows.SecurityIdentification),
		uintptr(windows.TokenImpersonation),
		uintptr(unsafe.Pointer(&impToken)),
	)
	if r1 == 0 {
		return false, err
	}
	defer impToken.Close()
	return impToken.IsMember(adminSID)
}

// ShowSessionNotification displays a non-blocking native Windows notification in sessionID
// via WTSSendMessageW (zero PowerShell / zero shell invocation).
func ShowSessionNotification(sessionID uint32, title, message string) error {
	t := strings.TrimSpace(title)
	if t == "" {
		t = "Family MCP"
	}
	m := strings.TrimSpace(message)
	if m == "" {
		return nil
	}
	t = protocol.TruncateUTF8(t, 128)
	m = protocol.TruncateUTF8(m, 512)

	titleUTF16, err := windows.UTF16FromString(t)
	if err != nil {
		return err
	}
	msgUTF16, err := windows.UTF16FromString(m)
	if err != nil {
		return err
	}
	// Byte lengths exclude the trailing NUL character for WTSSendMessageW.
	titleBytes := uint32((len(titleUTF16) - 1) * 2)
	msgBytes := uint32((len(msgUTF16) - 1) * 2)
	var response uint32

	r1, _, callErr := procWTSSendMessageW.Call(
		uintptr(wtsCurrentServerHandle),
		uintptr(sessionID),
		uintptr(unsafe.Pointer(&titleUTF16[0])),
		uintptr(titleBytes),
		uintptr(unsafe.Pointer(&msgUTF16[0])),
		uintptr(msgBytes),
		uintptr(mbOK|mbIconInformation|mbTopmost),
		uintptr(15), // auto-dismiss after 15 seconds
		uintptr(unsafe.Pointer(&response)),
		0, // bWait = FALSE (non-blocking)
	)
	if r1 == 0 {
		return fmt.Errorf("WTSSendMessageW: %w", callErr)
	}
	return nil
}

// LaunchUIHelperInSession starts the exact binary exePath with fixed argument "--ui-helper"
// inside interactive user sessionID using CreateProcessAsUserW (NO cmd/powershell).
func LaunchUIHelperInSession(sessionID uint32, exePath string) (uint32, windows.Handle, error) {
	var userToken windows.Token
	r1, _, err := procWTSQueryUserToken.Call(
		uintptr(sessionID),
		uintptr(unsafe.Pointer(&userToken)),
	)
	if r1 == 0 {
		return 0, 0, fmt.Errorf("WTSQueryUserToken(session=%d): %w", sessionID, err)
	}
	defer userToken.Close()

	var primaryToken windows.Token
	r1, _, err = procDuplicateTokenEx.Call(
		uintptr(userToken),
		uintptr(windows.MAXIMUM_ALLOWED),
		0,
		uintptr(windows.SecurityIdentification),
		uintptr(windows.TokenPrimary),
		uintptr(unsafe.Pointer(&primaryToken)),
	)
	if r1 == 0 {
		return 0, 0, fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	defer primaryToken.Close()

	var envBlock uintptr
	r1, _, err = procCreateEnvironmentBlock.Call(
		uintptr(unsafe.Pointer(&envBlock)),
		uintptr(primaryToken),
		0,
	)
	if r1 == 0 {
		envBlock = 0
	} else {
		defer procDestroyEnvironmentBlock.Call(envBlock)
	}

	appPtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return 0, 0, err
	}
	// Fixed literal --ui-helper argument ONLY.
	cmdLine, err := windows.UTF16FromString(fmt.Sprintf(`"%s" --ui-helper`, exePath))
	if err != nil {
		return 0, 0, err
	}
	desktopPtr, err := windows.UTF16PtrFromString(`winsta0\default`)
	if err != nil {
		return 0, 0, err
	}

	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Desktop = desktopPtr

	var pi windows.ProcessInformation
	flags := uint32(createNoWindow)
	if envBlock != 0 {
		flags |= createUnicodeEnvironment
	}

	r1, _, err = procCreateProcessAsUser.Call(
		uintptr(primaryToken),
		uintptr(unsafe.Pointer(appPtr)),
		uintptr(unsafe.Pointer(&cmdLine[0])),
		0,
		0,
		0,
		uintptr(flags),
		envBlock,
		0,
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	if r1 == 0 {
		return 0, 0, fmt.Errorf("CreateProcessAsUserW: %w", err)
	}
	_ = windows.CloseHandle(pi.Thread)
	return pi.ProcessId, pi.Process, nil
}
