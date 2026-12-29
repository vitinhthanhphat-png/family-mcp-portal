// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

//go:build windows

package updater

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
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
