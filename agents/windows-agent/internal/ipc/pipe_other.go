// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

//go:build !windows

package ipc

import "context"

// PeerVerifier validates the client process ID connected to the Named Pipe.
type PeerVerifier func(clientPID uint32) bool

// PipeConn is a non-Windows stub for compilation on Linux CI.
type PipeConn struct{}

func (c *PipeConn) PeerPID() uint32        { return 0 }
func (c *PipeConn) Read([]byte) (int, error)  { return 0, ErrUnsupportedPipe }
func (c *PipeConn) Write([]byte) (int, error) { return 0, ErrUnsupportedPipe }
func (c *PipeConn) Close() error              { return nil }

func DefaultPeerVerifier() PeerVerifier {
	return func(uint32) bool { return false }
}

func AcceptPipe(context.Context, string, PeerVerifier) (*PipeConn, error) {
	return nil, ErrUnsupportedPipe
}

func DialPipe(string) (*PipeConn, error) {
	return nil, ErrUnsupportedPipe
}
