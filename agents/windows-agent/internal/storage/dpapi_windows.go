// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

//go:build windows

package storage

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	cryptProtectUIForbidden  = 0x01
	cryptProtectLocalMachine = 0x04
)

var (
	dpapiEntropy = []byte("FamilyMCP-WinAgent-DPAPI-v1")

	modCrypt32             = windows.NewLazySystemDLL("crypt32.dll")
	procCryptProtectData   = modCrypt32.NewProc("CryptProtectData")
	procCryptUnprotectData = modCrypt32.NewProc("CryptUnprotectData")

	modKernel32DPAPI = windows.NewLazySystemDLL("kernel32.dll")
	procLocalFree    = modKernel32DPAPI.NewProc("LocalFree")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func makeBlob(b []byte) *dataBlob {
	if len(b) == 0 {
		return &dataBlob{}
	}
	return &dataBlob{
		cbData: uint32(len(b)),
		pbData: &b[0],
	}
}

func (b *dataBlob) bytes() []byte {
	if b.cbData == 0 || b.pbData == nil {
		return nil
	}
	out := make([]byte, b.cbData)
	copy(out, unsafe.Slice(b.pbData, b.cbData))
	return out
}

// DPAPIProtect encrypts plaintext with Windows DPAPI (CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN)
// for initial Administrator --pair handoff to the Session 0 NT AUTHORITY\SYSTEM service.
// Upon service startup, ResealCredentialsToCurrentUser re-seals credentials with DPAPIProtectUser.
func DPAPIProtect(plaintext []byte) ([]byte, error) {
	return dpapiProtectWithFlags(plaintext, cryptProtectLocalMachine|cryptProtectUIForbidden)
}

// DPAPIProtectUser encrypts plaintext with Windows DPAPI scoped strictly to the CURRENT user account
// (CRYPTPROTECT_UI_FORBIDDEN WITHOUT CRYPTPROTECT_LOCAL_MACHINE) (CRIT-03).
// When called by the Session 0 NT AUTHORITY\SYSTEM service, NO standard user or non-SYSTEM process
// can decrypt the sealed blob even if they obtain a copy of the file.
func DPAPIProtectUser(plaintext []byte) ([]byte, error) {
	return dpapiProtectWithFlags(plaintext, cryptProtectUIForbidden)
}

func dpapiProtectWithFlags(plaintext []byte, flags uint32) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, errors.New("dpapi protect: empty plaintext")
	}
	inBlob := makeBlob(plaintext)
	entBlob := makeBlob(dpapiEntropy)
	var outBlob dataBlob

	r1, _, err := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(inBlob)),
		0, // ppszDataDescr
		uintptr(unsafe.Pointer(entBlob)),
		0, // pvReserved
		0, // pPromptStruct
		uintptr(flags),
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("CryptProtectData failed: %w", err)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))
	return outBlob.bytes(), nil
}

// DPAPIUnprotect decrypts ciphertext previously sealed by DPAPIProtect.
func DPAPIUnprotect(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, errors.New("dpapi unprotect: empty ciphertext")
	}
	inBlob := makeBlob(ciphertext)
	entBlob := makeBlob(dpapiEntropy)
	var outBlob dataBlob

	r1, _, err := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(inBlob)),
		0, // ppszDataDescr
		uintptr(unsafe.Pointer(entBlob)),
		0, // pvReserved
		0, // pPromptStruct
		uintptr(cryptProtectUIForbidden),
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("CryptUnprotectData failed: %w", err)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))
	return outBlob.bytes(), nil
}
