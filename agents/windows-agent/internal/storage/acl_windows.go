// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

//go:build windows

package storage

import (
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/config"
)

const (
	// HardenedDataDACL locks ProgramData\FamilyMCP and its sensitive files strictly
	// to NT AUTHORITY\SYSTEM and BUILTIN\Administrators with protected inheritance (CRIT-03).
	HardenedDataDACL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

	seFileObject                     = 1
	daclSecurityInformation          = 0x00000004
	protectedDaclSecurityInformation = 0x80000000
	sddlRevision1ACL                 = 1
)

var (
	modAdvapi32ACL                = windows.NewLazySystemDLL("advapi32.dll")
	procConvertStringSDToSDWACL   = modAdvapi32ACL.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetSecurityDescriptorDacl = modAdvapi32ACL.NewProc("GetSecurityDescriptorDacl")
	procSetNamedSecurityInfoW     = modAdvapi32ACL.NewProc("SetNamedSecurityInfoW")
)

// IsElevatedOrSystem reports whether the current process is elevated (Admin) or NT AUTHORITY\SYSTEM.
func IsElevatedOrSystem() bool {
	tok := windows.GetCurrentProcessToken()
	if tok.IsElevated() {
		return true
	}
	if tu, err := tok.GetTokenUser(); err == nil && tu.User.Sid != nil {
		if tu.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
			return true
		}
	}
	return false
}

// ApplyProtectedDACL applies a protected SDDL DACL to path using SetNamedSecurityInfoW
// whenever the process is elevated or SYSTEM. When running unprivileged (e.g., standard-user
// unit tests in %TEMP%), it is a safe best-effort no-op.
func ApplyProtectedDACL(path, sddl string) error {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" || strings.TrimSpace(sddl) == "" {
		return nil
	}
	if !IsElevatedOrSystem() {
		return nil
	}
	if _, err := os.Stat(cleanPath); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	sddlPtr, err := windows.UTF16PtrFromString(sddl)
	if err != nil {
		return err
	}
	var sd *windows.SECURITY_DESCRIPTOR
	r1, _, callErr := procConvertStringSDToSDWACL.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		uintptr(sddlRevision1ACL),
		uintptr(unsafe.Pointer(&sd)),
		0,
	)
	if r1 == 0 || sd == nil {
		return fmt.Errorf("ConvertStringSecurityDescriptorToSecurityDescriptorW: %w", callErr)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(sd)))

	var daclPresent int32
	var dacl *windows.ACL
	var daclDefaulted int32
	r1, _, callErr = procGetSecurityDescriptorDacl.Call(
		uintptr(unsafe.Pointer(sd)),
		uintptr(unsafe.Pointer(&daclPresent)),
		uintptr(unsafe.Pointer(&dacl)),
		uintptr(unsafe.Pointer(&daclDefaulted)),
	)
	if r1 == 0 || daclPresent == 0 || dacl == nil {
		return fmt.Errorf("GetSecurityDescriptorDacl: %w", callErr)
	}

	pathPtr, err := windows.UTF16PtrFromString(cleanPath)
	if err != nil {
		return err
	}
	// SetNamedSecurityInfoW returns a Win32 error code directly in r1 (0 == ERROR_SUCCESS).
	r1, _, _ = procSetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(seFileObject),
		uintptr(daclSecurityInformation|protectedDaclSecurityInformation),
		0,
		0,
		uintptr(unsafe.Pointer(dacl)),
		0,
	)
	if r1 != 0 {
		return fmt.Errorf("SetNamedSecurityInfoW(%s): %w", cleanPath, windows.Errno(r1))
	}
	return nil
}

// HardenDataPath applies HardenedDataDACL to a single data directory or file if elevated/SYSTEM.
func HardenDataPath(path string) error {
	return ApplyProtectedDACL(path, HardenedDataDACL)
}

// HardenDataDir applies HardenedDataDACL on dataDir and config.json, credentials.dpapi, state.bin.
func HardenDataDir(dataDir string) {
	if strings.TrimSpace(dataDir) == "" {
		return
	}
	for _, p := range []string{
		dataDir,
		config.ConfigPath(dataDir),
		config.CredentialsPath(dataDir),
		config.StatePath(dataDir),
	} {
		_ = HardenDataPath(p)
	}
}
