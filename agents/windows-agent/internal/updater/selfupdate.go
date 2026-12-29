// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

// Package updater implements safe self-update verification (constant-time SHA-256,
// candidate --selftest execution, and Windows MoveFileEx rename-while-running swap
// with automatic rollback). Never accepts arbitrary shell commands.
package updater

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

var (
	ErrChecksumMismatch = errors.New("sha256 checksum mismatch")
	ErrChecksumNotFound = errors.New("target filename not found in SHA256SUMS")
	ErrSelfTestFailed   = errors.New("candidate binary --selftest failed")
)

// SelfTestFunc executes a verified candidate binary with fixed literal "--selftest".
type SelfTestFunc func(ctx context.Context, candidatePath string) error

// VerifySHA256 hashes filePath and compares against expectedHex in constant time.
func VerifySHA256(filePath, expectedHex string) error {
	cleanExpected := strings.ToLower(strings.TrimSpace(expectedHex))
	if len(cleanExpected) != 64 {
		return fmt.Errorf("%w: invalid sha256 length", ErrChecksumMismatch)
	}
	expectedBytes, err := hex.DecodeString(cleanExpected)
	if err != nil {
		return fmt.Errorf("%w: invalid hex", ErrChecksumMismatch)
	}

	f, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("open candidate binary: %w", err)
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("hash candidate binary: %w", err)
	}
	actualBytes := h.Sum(nil)
	if subtle.ConstantTimeCompare(actualBytes, expectedBytes) != 1 {
		return ErrChecksumMismatch
	}
	return nil
}

// ParseSHA256SUMS extracts the 64-character SHA-256 hex digest for targetFilename
// from a standard GNU sha256sum manifest (compatible with Family MCP Release SHA256SUMS).
func ParseSHA256SUMS(manifestContent, targetFilename string) (string, error) {
	wantBase := filepath.Base(strings.TrimSpace(targetFilename))
	scanner := bufio.NewScanner(strings.NewReader(manifestContent))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		digest := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		if strings.EqualFold(filepath.Base(name), wantBase) {
			if len(digest) != 64 {
				return "", ErrChecksumMismatch
			}
			return digest, nil
		}
	}
	return "", fmt.Errorf("%w: %s", ErrChecksumNotFound, wantBase)
}

// DefaultSelfTest runs the SHA-256-verified candidate binary directly (no shell)
// with the fixed literal argument "--selftest" and a bounded 10-second timeout.
func DefaultSelfTest(ctx context.Context, candidatePath string) error {
	runCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(runCtx, candidatePath, "--selftest")
	cmd.Env = []string{} // Minimal clean environment
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %v (%s)", ErrSelfTestFailed, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// StageAndReplace performs atomic self-update with rename-while-running (MoveFileEx on Windows):
//  1. Verifies candidatePath against expectedSHA256 in constant time.
//  2. Executes candidatePath --selftest (or injected selfTestFn).
//  3. Moves running currentExe -> currentExe + ".old".
//  4. Moves candidatePath -> currentExe; rolls back ".old" -> currentExe on failure.
func StageAndReplace(ctx context.Context, currentExe, candidatePath, expectedSHA256 string, selfTestFn SelfTestFunc) error {
	if err := VerifySHA256(candidatePath, expectedSHA256); err != nil {
		return err
	}
	if selfTestFn == nil {
		selfTestFn = DefaultSelfTest
	}
	if err := selfTestFn(ctx, candidatePath); err != nil {
		return err
	}

	backupPath := currentExe + ".old"
	_ = os.Remove(backupPath)

	if err := MoveReplace(currentExe, backupPath); err != nil {
		return fmt.Errorf("backup running binary: %w", err)
	}
	if err := MoveReplace(candidatePath, currentExe); err != nil {
		// Rollback to previous binary immediately.
		_ = MoveReplace(backupPath, currentExe)
		return fmt.Errorf("install candidate binary (rolled back): %w", err)
	}
	return nil
}

// CleanupOldBinary removes any leftover .old executable after a successful restart.
func CleanupOldBinary(currentExe string) {
	if strings.TrimSpace(currentExe) == "" {
		return
	}
	_ = os.Remove(currentExe + ".old")
}
