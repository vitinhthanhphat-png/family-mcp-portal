// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

//go:build !windows

package updater

import "os"

// MoveReplace atomically renames src to dst on POSIX platforms.
func MoveReplace(src, dst string) error {
	return os.Rename(src, dst)
}

// ResetInstalledBinaryACL is a no-op on non-Windows hosts.
func ResetInstalledBinaryACL(string) error {
	return nil
}

func isSymlinkOrReparse(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeSymlink != 0
}
