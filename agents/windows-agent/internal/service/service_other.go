// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

//go:build !windows

package service

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"
)

var errWindowsOnly = errors.New("windows service management is only supported on windows")

// RunService runs the cross-platform runtime loop in foreground on non-Windows hosts.
func RunService(dataDir, version string) error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	rt, err := NewRuntime(dataDir, version)
	if err != nil {
		return err
	}
	return rt.Run(ctx)
}

func RunUIHelper(string) error   { return errWindowsOnly }
func InstallService(string) error { return errWindowsOnly }
func UninstallService() error     { return errWindowsOnly }
