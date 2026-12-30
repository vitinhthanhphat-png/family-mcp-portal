// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

//go:build !windows

// Package winapi provides clean non-Windows stubs so `go test ./...` passes on Linux CI.
package winapi

import (
	"errors"
	"time"
)

var (
	ErrUnsupportedOS = errors.New("winapi is only supported on windows")
	procStart        = time.Now()
)

// ProcessInfo represents a running process entry.
type ProcessInfo struct {
	PID       uint32
	SessionID uint32
	Name      string
}

func GetTickCount64() int64 {
	return time.Since(procStart).Milliseconds()
}

func ActiveConsoleSessionID() (uint32, bool) {
	return 0, false
}

func DisconnectSession(sessionID uint32) error {
	return ErrUnsupportedOS
}

func EnumerateProcesses() ([]ProcessInfo, error) {
	return nil, ErrUnsupportedOS
}

func ProcessSessionID(pid uint32) (uint32, error) {
	return 0, ErrUnsupportedOS
}

func TerminatePID(pid uint32) error {
	return ErrUnsupportedOS
}

func TerminateVerifiedPID(pid uint32, expectedExe string, sessionID uint32) error {
	return ErrUnsupportedOS
}

func IsProcessSystem(pid uint32) (bool, error) {
	return false, ErrUnsupportedOS
}

func VerifySystemProcessByWTS(pid uint32, expectedBaseName string) bool {
	return false
}

func QueryProcessImageName(pid uint32) (string, error) {
	return "", ErrUnsupportedOS
}

func QueryProcessFullPath(pid uint32) (string, error) {
	return "", ErrUnsupportedOS
}

func ForegroundAppName() (string, uint32, error) {
	return "", 0, ErrUnsupportedOS
}

func IdleSeconds() (int, error) {
	return 0, ErrUnsupportedOS
}

func IsInteractiveUserAdmin(sessionID uint32) (bool, error) {
	return false, ErrUnsupportedOS
}

func ShowSessionNotification(sessionID uint32, title, message string) error {
	return ErrUnsupportedOS
}
