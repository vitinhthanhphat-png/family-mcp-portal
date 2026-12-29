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
