// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

//go:build !windows

package storage

import (
	"bytes"
	"crypto/sha256"
	"errors"
)

var nonWindowsPrefix = []byte("FMP_CI_DPAPI_STUB_V1:")

// DPAPIProtect provides a deterministic reversible envelope on non-Windows hosts
// solely so unit tests (`go test ./...`) run cleanly on Linux CI.
// Production Windows builds use crypt32.dll CryptProtectData (dpapi_windows.go).
func DPAPIProtect(plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, errors.New("dpapi protect: empty plaintext")
	}
	masked := xorMask(plaintext)
	out := make([]byte, 0, len(nonWindowsPrefix)+len(masked))
	out = append(out, nonWindowsPrefix...)
	out = append(out, masked...)
	return out, nil
}

// DPAPIUnprotect reverses DPAPIProtect on non-Windows test hosts.
func DPAPIUnprotect(ciphertext []byte) ([]byte, error) {
	if !bytes.HasPrefix(ciphertext, nonWindowsPrefix) {
		return nil, errors.New("dpapi unprotect: invalid envelope")
	}
	payload := ciphertext[len(nonWindowsPrefix):]
	if len(payload) == 0 {
		return nil, errors.New("dpapi unprotect: empty payload")
	}
	return xorMask(payload), nil
}

func xorMask(in []byte) []byte {
	key := sha256.Sum256([]byte("FamilyMCP-CI-Stub-Mask-v1"))
	out := make([]byte, len(in))
	for i, b := range in {
		out[i] = b ^ key[i%len(key)]
	}
	return out
}
