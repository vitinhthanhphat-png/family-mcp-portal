// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

//go:build !windows

package updater

import "os"

// MoveReplace atomically renames src to dst on POSIX platforms.
func MoveReplace(src, dst string) error {
	return os.Rename(src, dst)
}
