// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

//go:build windows

package updater

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/storage"
)

const movefileReplaceExisting = 0x1

var (
	modKernel32Upd = windows.NewLazySystemDLL("kernel32.dll")
	procMoveFileEx = modKernel32Upd.NewProc("MoveFileExW")
)

// MoveReplace renames src to dst via Win32 MoveFileExW(MOVEFILE_REPLACE_EXISTING),
// which succeeds on Windows even when src is the currently executing binary.
func MoveReplace(src, dst string) error {
	srcPtr, err := windows.UTF16PtrFromString(src)
	if err != nil {
		return err
	}
	dstPtr, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	r1, _, callErr := procMoveFileEx.Call(
		uintptr(unsafe.Pointer(srcPtr)),
		uintptr(unsafe.Pointer(dstPtr)),
		uintptr(movefileReplaceExisting),
	)
	if r1 == 0 {
		return fmt.Errorf("MoveFileExW(%s -> %s): %w", src, dst, callErr)
	}
	return nil
}

// ResetInstalledBinaryACL resets the NTFS DACL on the swapped binary to
// D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU) when running elevated/SYSTEM (HIGH-06).
func ResetInstalledBinaryACL(path string) error {
	return storage.ApplyProtectedDACL(path, InstalledBinaryDACL)
}

func isSymlinkOrReparse(path string) bool {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return true
		}
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return true
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		return false
	}
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}
