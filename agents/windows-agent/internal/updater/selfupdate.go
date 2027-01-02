// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

// Package updater implements safe self-update verification (constant-time SHA-256,
// strict install-directory & anti-reparse confinement, strict semver anti-downgrade,
// candidate --selftest execution, and Windows MoveFileEx rename-while-running swap
// with NTFS ACL reset and automatic rollback). Never accepts arbitrary shell commands.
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
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	// InstalledBinaryDACL resets NTFS ACLs on fmp-agent.exe after MoveFileExW so
	// an insecure staging DACL is never preserved (HIGH-06).
	InstalledBinaryDACL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)"
)

var (
	ErrChecksumMismatch    = errors.New("sha256 checksum mismatch")
	ErrChecksumNotFound    = errors.New("target filename not found in SHA256SUMS")
	ErrSelfTestFailed      = errors.New("candidate binary --selftest failed")
	ErrUnsafeCandidatePath = errors.New("candidate binary must reside directly inside install directory without symlinks/reparse points")
	ErrVersionDowngrade    = errors.New("candidate version must be strictly newer than current version")
	ErrNoBackupAvailable   = errors.New("no previous .old backup binary available for rollback")
)

// SelfTestFunc executes a verified candidate binary with fixed literal "--selftest".
type SelfTestFunc func(ctx context.Context, candidatePath string) error

// UpdateOptions configures StageAndReplaceWithOptions (HIGH-06).
type UpdateOptions struct {
	CurrentVersion   string
	CandidateVersion string
	SelfTestFn       SelfTestFunc
}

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

// minimalSelfTestEnv returns the minimal OS environment required to run a verified
// candidate binary with --selftest. On Windows it preserves only SYSTEMROOT and WINDIR
// (never PATH, FMP_AGENT_DATA_DIR, TEMP, or user-controlled variables).
func minimalSelfTestEnv() []string {
	if runtime.GOOS != "windows" {
		return []string{}
	}
	env := make([]string, 0, 2)
	for _, key := range []string{"SYSTEMROOT", "WINDIR"} {
		if val := os.Getenv(key); val != "" {
			env = append(env, key+"="+val)
		}
	}
	return env
}

// DefaultSelfTest runs the SHA-256-verified candidate binary directly (no shell)
// with the fixed literal argument "--selftest" and a bounded 10-second timeout.
func DefaultSelfTest(ctx context.Context, candidatePath string) error {
	runCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(runCtx, candidatePath, "--selftest")
	cmd.Env = minimalSelfTestEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %v (%s)", ErrSelfTestFailed, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// StageAndReplace performs atomic self-update with default UpdateOptions.
func StageAndReplace(ctx context.Context, currentExe, candidatePath, expectedSHA256 string, selfTestFn SelfTestFunc) error {
	return StageAndReplaceWithOptions(ctx, currentExe, candidatePath, expectedSHA256, UpdateOptions{
		SelfTestFn: selfTestFn,
	})
}

// StageAndReplaceWithOptions performs atomic self-update with rename-while-running (MoveFileEx on Windows):
//  1. Enforces strict semver anti-downgrade when CurrentVersion / CandidateVersion are supplied.
//  2. Enforces candidatePath resides strictly inside filepath.Dir(currentExe) with ZERO symlinks/reparse points.
//  3. Verifies candidatePath against expectedSHA256 in constant time.
//  4. Executes candidatePath --selftest (or injected SelfTestFn).
//  5. Moves running currentExe -> currentExe + ".old".
//  6. Moves candidatePath -> currentExe (resetting Windows NTFS ACL); rolls back ".old" -> currentExe on failure.
func StageAndReplaceWithOptions(ctx context.Context, currentExe, candidatePath, expectedSHA256 string, opts UpdateOptions) error {
	if strings.TrimSpace(opts.CurrentVersion) != "" || strings.TrimSpace(opts.CandidateVersion) != "" {
		cmp, err := CompareSemver(opts.CandidateVersion, opts.CurrentVersion)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrVersionDowngrade, err)
		}
		if cmp <= 0 {
			return fmt.Errorf("%w: candidate=%q current=%q", ErrVersionDowngrade, opts.CandidateVersion, opts.CurrentVersion)
		}
	}

	curAbs, candAbs, err := validateCandidatePath(currentExe, candidatePath)
	if err != nil {
		return err
	}

	// Lock NTFS ACL on the staging binary BEFORE hashing or executing --selftest to eliminate TOCTOU.
	if err := ResetInstalledBinaryACL(candAbs); err != nil {
		return fmt.Errorf("harden staging binary acl: %w", err)
	}

	if err := VerifySHA256(candAbs, expectedSHA256); err != nil {
		return err
	}
	selfTestFn := opts.SelfTestFn
	if selfTestFn == nil {
		selfTestFn = DefaultSelfTest
	}
	if err := selfTestFn(ctx, candAbs); err != nil {
		return err
	}

	backupPath := curAbs + ".old"
	if isSymlinkOrReparse(backupPath) {
		return fmt.Errorf("%w: backup path is symlink/reparse point", ErrUnsafeCandidatePath)
	}
	_ = os.Remove(backupPath)

	if err := MoveReplace(curAbs, backupPath); err != nil {
		return fmt.Errorf("backup running binary: %w", err)
	}
	if err := MoveReplace(candAbs, curAbs); err != nil {
		// Rollback to previous binary immediately.
		_ = MoveReplace(backupPath, curAbs)
		return fmt.Errorf("install candidate binary (rolled back): %w", err)
	}
	if err := ResetInstalledBinaryACL(curAbs); err != nil {
		return fmt.Errorf("reset installed binary acl: %w", err)
	}
	return nil
}

func validateCandidatePath(currentExe, candidatePath string) (string, string, error) {
	if strings.TrimSpace(currentExe) == "" || strings.TrimSpace(candidatePath) == "" {
		return "", "", ErrUnsafeCandidatePath
	}
	curAbs, err := filepath.Abs(filepath.Clean(currentExe))
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrUnsafeCandidatePath, err)
	}
	candAbs, err := filepath.Abs(filepath.Clean(candidatePath))
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrUnsafeCandidatePath, err)
	}
	if samePath(curAbs, candAbs) {
		return "", "", fmt.Errorf("%w: candidate equals current executable", ErrUnsafeCandidatePath)
	}

	curDir := filepath.Dir(curAbs)
	candDir := filepath.Dir(candAbs)
	if !isPathStrictlyInside(curDir, candAbs) {
		return "", "", fmt.Errorf("%w: candidate %q outside install dir %q", ErrUnsafeCandidatePath, candAbs, curDir)
	}

	// Reject symlinks and NTFS reparse points/junctions on install dir, candidate dir, and candidate file.
	if isSymlinkOrReparse(curDir) || isSymlinkOrReparse(candDir) || isSymlinkOrReparse(candAbs) {
		return "", "", fmt.Errorf("%w: symlink or reparse point rejected", ErrUnsafeCandidatePath)
	}
	fi, err := os.Lstat(candAbs)
	if err != nil {
		return "", "", fmt.Errorf("stat candidate binary: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return "", "", fmt.Errorf("%w: candidate is not a regular file", ErrUnsafeCandidatePath)
	}

	// Verify resolved real directories match (catches intermediate symlinks/junctions).
	realCurDir, err1 := filepath.EvalSymlinks(curDir)
	realCandDir, err2 := filepath.EvalSymlinks(candDir)
	if err1 == nil && err2 == nil {
		if !samePath(realCurDir, realCandDir) && !isPathStrictlyInside(realCurDir, filepath.Join(realCandDir, filepath.Base(candAbs))) {
			return "", "", fmt.Errorf("%w: resolved candidate dir escapes install dir", ErrUnsafeCandidatePath)
		}
	}
	return curAbs, candAbs, nil
}

func samePath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

func isPathStrictlyInside(baseDir, targetPath string) bool {
	base := filepath.Clean(baseDir)
	target := filepath.Clean(targetPath)
	if runtime.GOOS == "windows" {
		base = strings.ToLower(base)
		target = strings.ToLower(target)
	}
	rel, err := filepath.Rel(base, target)
	if err != nil || rel == "." || rel == ".." || filepath.IsAbs(rel) {
		return false
	}
	if strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

type parsedSemver struct {
	major int
	minor int
	patch int
	pre   []string
}

func parseSemver(raw string) (parsedSemver, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	if s == "" {
		return parsedSemver{}, errors.New("empty version")
	}
	// Strip build metadata (+...)
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	var prePart string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		prePart = s[idx+1:]
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return parsedSemver{}, fmt.Errorf("invalid semver %q", raw)
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	pat, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || maj < 0 || min < 0 || pat < 0 {
		return parsedSemver{}, fmt.Errorf("invalid semver numbers in %q", raw)
	}
	var pre []string
	if prePart != "" {
		pre = strings.Split(prePart, ".")
	}
	return parsedSemver{major: maj, minor: min, patch: pat, pre: pre}, nil
}

// CompareSemver compares two SemVer 2.0.0 strings, returning -1 if a < b, 0 if a == b, +1 if a > b.
func CompareSemver(a, b string) (int, error) {
	pa, err := parseSemver(a)
	if err != nil {
		return 0, err
	}
	pb, err := parseSemver(b)
	if err != nil {
		return 0, err
	}
	if pa.major != pb.major {
		return cmpInt(pa.major, pb.major), nil
	}
	if pa.minor != pb.minor {
		return cmpInt(pa.minor, pb.minor), nil
	}
	if pa.patch != pb.patch {
		return cmpInt(pa.patch, pb.patch), nil
	}
	if len(pa.pre) == 0 && len(pb.pre) == 0 {
		return 0, nil
	}
	if len(pa.pre) == 0 {
		return 1, nil
	}
	if len(pb.pre) == 0 {
		return -1, nil
	}
	n := len(pa.pre)
	if len(pb.pre) < n {
		n = len(pb.pre)
	}
	for i := 0; i < n; i++ {
		if pa.pre[i] == pb.pre[i] {
			continue
		}
		na, erra := strconv.Atoi(pa.pre[i])
		nb, errb := strconv.Atoi(pb.pre[i])
		switch {
		case erra == nil && errb == nil:
			return cmpInt(na, nb), nil
		case erra == nil:
			return -1, nil
		case errb == nil:
			return 1, nil
		default:
			if pa.pre[i] < pb.pre[i] {
				return -1, nil
			}
			return 1, nil
		}
	}
	return cmpInt(len(pa.pre), len(pb.pre)), nil
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

// Rollback verifies currentExe+".old" inside the install directory, executes its --selftest,
// swaps currentExe -> currentExe+".failed" and .old -> currentExe, resets NTFS ACLs, and removes .failed.
func Rollback(ctx context.Context, currentExe string, selfTestFn SelfTestFunc) error {
	if strings.TrimSpace(currentExe) == "" {
		return ErrUnsafeCandidatePath
	}
	curAbs, err := filepath.Abs(filepath.Clean(currentExe))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafeCandidatePath, err)
	}
	if isSymlinkOrReparse(curAbs) || isSymlinkOrReparse(filepath.Dir(curAbs)) {
		return fmt.Errorf("%w: symlink or reparse point rejected", ErrUnsafeCandidatePath)
	}
	backupPath := curAbs + ".old"
	if _, err := os.Lstat(backupPath); os.IsNotExist(err) {
		return ErrNoBackupAvailable
	}
	curAbs, backupAbs, err := validateCandidatePath(curAbs, backupPath)
	if err != nil {
		return err
	}
	// Lock NTFS ACL on the backup binary BEFORE executing --selftest.
	if err := ResetInstalledBinaryACL(backupAbs); err != nil {
		return fmt.Errorf("harden rollback binary acl: %w", err)
	}
	if selfTestFn == nil {
		selfTestFn = DefaultSelfTest
	}
	if err := selfTestFn(ctx, backupAbs); err != nil {
		return fmt.Errorf("rollback backup selftest failed: %w", err)
	}

	failedPath := curAbs + ".failed"
	if isSymlinkOrReparse(failedPath) {
		return fmt.Errorf("%w: failed binary path is symlink/reparse point", ErrUnsafeCandidatePath)
	}
	_ = os.Remove(failedPath)
	if err := MoveReplace(curAbs, failedPath); err != nil {
		return fmt.Errorf("move current binary aside for rollback: %w", err)
	}
	if err := MoveReplace(backupAbs, curAbs); err != nil {
		_ = MoveReplace(failedPath, curAbs)
		return fmt.Errorf("restore backup binary (reverted): %w", err)
	}
	if err := ResetInstalledBinaryACL(curAbs); err != nil {
		return fmt.Errorf("reset rolled-back binary acl: %w", err)
	}
	_ = os.Remove(failedPath)
	return nil
}

// CleanupStaleStagingFiles removes leftover .fmp-update-*.exe and *.failed files in the install
// directory while preserving fmp-agent.exe.old so manual --rollback remains available.
func CleanupStaleStagingFiles(currentExe string) {
	if strings.TrimSpace(currentExe) == "" {
		return
	}
	dir := filepath.Dir(filepath.Clean(currentExe))
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		lower := strings.ToLower(name)
		if (strings.HasPrefix(lower, ".fmp-update-") && strings.HasSuffix(lower, ".exe")) ||
			strings.HasSuffix(lower, ".failed") {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}

// CleanupOldBinary removes any leftover .old executable after a successful restart.
func CleanupOldBinary(currentExe string) {
	if strings.TrimSpace(currentExe) == "" {
		return
	}
	_ = os.Remove(currentExe + ".old")
}
