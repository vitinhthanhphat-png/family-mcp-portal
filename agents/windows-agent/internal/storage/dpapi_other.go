// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

//go:build !windows

package storage

import (
	"bytes"
	"crypto/sha256"
	"errors"
)

var (
	nonWindowsPrefix     = []byte("FMP_CI_DPAPI_STUB_V1:")
	nonWindowsUserPrefix = []byte("FMP_CI_DPAPI_USER_V1:")
)

// DPAPIProtect provides a deterministic reversible envelope on non-Windows hosts
// solely so unit tests (`go test ./...`) run cleanly on Linux CI.
// Production Windows builds use crypt32.dll CryptProtectData (dpapi_windows.go).
func DPAPIProtect(plaintext []byte) ([]byte, error) {
	return protectWithPrefix(plaintext, nonWindowsPrefix)
}

// DPAPIProtectUser mirrors user-scoped DPAPI on non-Windows test hosts.
func DPAPIProtectUser(plaintext []byte) ([]byte, error) {
	return protectWithPrefix(plaintext, nonWindowsUserPrefix)
}

func protectWithPrefix(plaintext, prefix []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, errors.New("dpapi protect: empty plaintext")
	}
	masked := xorMask(plaintext)
	out := make([]byte, 0, len(prefix)+len(masked))
	out = append(out, prefix...)
	out = append(out, masked...)
	return out, nil
}

// DPAPIUnprotect reverses DPAPIProtect and DPAPIProtectUser on non-Windows test hosts.
func DPAPIUnprotect(ciphertext []byte) ([]byte, error) {
	var payload []byte
	switch {
	case bytes.HasPrefix(ciphertext, nonWindowsUserPrefix):
		payload = ciphertext[len(nonWindowsUserPrefix):]
	case bytes.HasPrefix(ciphertext, nonWindowsPrefix):
		payload = ciphertext[len(nonWindowsPrefix):]
	default:
		return nil, errors.New("dpapi unprotect: invalid envelope")
	}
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
