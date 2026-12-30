// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

//go:build !windows

package storage

// HardenedDataDACL is the Windows SDDL DACL applied to dataDir and sensitive state files.
const HardenedDataDACL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// IsElevatedOrSystem returns false on non-Windows hosts.
func IsElevatedOrSystem() bool { return false }

// ApplyProtectedDACL is a no-op on non-Windows hosts.
func ApplyProtectedDACL(_, _ string) error { return nil }

// HardenDataPath is a no-op on non-Windows hosts.
func HardenDataPath(_ string) error { return nil }

// HardenDataDir is a no-op on non-Windows hosts.
func HardenDataDir(_ string) {}
