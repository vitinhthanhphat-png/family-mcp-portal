// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifySHA256AndParseManifest(t *testing.T) {
	dir := t.TempDir()
	binPath := filepath.Join(dir, "fmp-agent-windows-amd64.exe")
	payload := []byte("clean-room-binary-payload-v0.3.0")
	if err := os.WriteFile(binPath, payload, 0o600); err != nil {
		t.Fatalf("write binary: %v", err)
	}

	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	manifest := "# Family MCP Release Checksums\n" +
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  portal.tar.gz\n" +
		hexSum + "  fmp-agent-windows-amd64.exe\n"

	parsed, err := ParseSHA256SUMS(manifest, "fmp-agent-windows-amd64.exe")
	if err != nil {
		t.Fatalf("ParseSHA256SUMS failed: %v", err)
	}
	if parsed != hexSum {
		t.Fatalf("digest mismatch: got %s want %s", parsed, hexSum)
	}
	if err := VerifySHA256(binPath, parsed); err != nil {
		t.Fatalf("VerifySHA256 failed: %v", err)
	}
	if err := VerifySHA256(binPath, "0000000000000000000000000000000000000000000000000000000000000000"); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch, got %v", err)
	}
}

func TestStageAndReplace_SuccessAndSelfTestAbort(t *testing.T) {
	dir := t.TempDir()
	curPath := filepath.Join(dir, "fmp-agent.exe")
	newPath := filepath.Join(dir, "fmp-agent.new.exe")
	if err := os.WriteFile(curPath, []byte("old-version"), 0o600); err != nil {
		t.Fatal(err)
	}
	newContent := []byte("new-version-v0.3.0")
	if err := os.WriteFile(newPath, newContent, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(newContent)
	hexSum := hex.EncodeToString(sum[:])

	// 1. Failing --selftest must NOT touch currentExe!
	err := StageAndReplace(context.Background(), curPath, newPath, hexSum, func(context.Context, string) error {
		return ErrSelfTestFailed
	})
	if !errors.Is(err, ErrSelfTestFailed) {
		t.Fatalf("expected ErrSelfTestFailed, got %v", err)
	}
	gotCur, _ := os.ReadFile(curPath)
	if string(gotCur) != "old-version" {
		t.Fatalf("currentExe modified despite selftest failure: %q", string(gotCur))
	}

	// 2. Passing --selftest swaps cleanly and leaves .old backup!
	err = StageAndReplace(context.Background(), curPath, newPath, hexSum, func(context.Context, string) error {
		return nil
	})
	if err != nil {
		t.Fatalf("StageAndReplace failed: %v", err)
	}
	gotCur, _ = os.ReadFile(curPath)
	gotOld, _ := os.ReadFile(curPath + ".old")
	if string(gotCur) != "new-version-v0.3.0" || string(gotOld) != "old-version" {
		t.Fatalf("unexpected swap contents: cur=%q old=%q", string(gotCur), string(gotOld))
	}
	CleanupOldBinary(curPath)
	if _, err := os.Stat(curPath + ".old"); !os.IsNotExist(err) {
		t.Fatal("CleanupOldBinary did not remove .old")
	}
}

func TestStageAndReplace_RejectsExternalPathAndDowngrade_HIGH06(t *testing.T) {
	installDir := t.TempDir()
	externalDir := t.TempDir()

	curPath := filepath.Join(installDir, "fmp-agent.exe")
	extCand := filepath.Join(externalDir, "fmp-agent.new.exe")
	inDirCand := filepath.Join(installDir, "fmp-agent.new.exe")
	payload := []byte("candidate-v0.4.0")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	if err := os.WriteFile(curPath, []byte("cur-v0.3.0"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(extCand, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inDirCand, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	noopTest := func(context.Context, string) error { return nil }

	// 1. External %TEMP% candidate MUST be rejected!
	if err := StageAndReplaceWithOptions(context.Background(), curPath, extCand, hexSum, UpdateOptions{
		CurrentVersion:   "0.3.0",
		CandidateVersion: "0.4.0",
		SelfTestFn:       noopTest,
	}); !errors.Is(err, ErrUnsafeCandidatePath) {
		t.Fatalf("HIGH-06: expected ErrUnsafeCandidatePath for external dir, got: %v", err)
	}

	// 2. Downgrade (0.2.9 < 0.3.0) and same-version (0.3.0 == 0.3.0) MUST be rejected!
	for _, badVer := range []string{"0.2.9", "0.3.0", "0.3.0-dev", "not-semver"} {
		err := StageAndReplaceWithOptions(context.Background(), curPath, inDirCand, hexSum, UpdateOptions{
			CurrentVersion:   "0.3.0",
			CandidateVersion: badVer,
			SelfTestFn:       noopTest,
		})
		if !errors.Is(err, ErrVersionDowngrade) {
			t.Errorf("HIGH-06: expected ErrVersionDowngrade for candidate=%q vs current=0.3.0, got: %v", badVer, err)
		}
	}

	// 3. Strictly newer semver inside installDir succeeds (e.g. 0.3.0-dev -> 0.3.0 -> 0.3.1)!
	if cmp, err := CompareSemver("0.3.0", "0.3.0-dev"); err != nil || cmp <= 0 {
		t.Fatalf("expected 0.3.0 > 0.3.0-dev, got cmp=%d err=%v", cmp, err)
	}
	if err := StageAndReplaceWithOptions(context.Background(), curPath, inDirCand, hexSum, UpdateOptions{
		CurrentVersion:   "0.3.0",
		CandidateVersion: "0.4.0",
		SelfTestFn:       noopTest,
	}); err != nil {
		t.Fatalf("expected valid upgrade inside installDir to succeed, got: %v", err)
	}
}
