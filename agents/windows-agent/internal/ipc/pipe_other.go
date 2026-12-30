// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

//go:build !windows

package ipc

import (
	"context"
	"time"
)

// PeerVerifier validates the client process ID connected to the Named Pipe server.
type PeerVerifier func(clientPID uint32) bool

// ServerVerifier validates the server process ID when dialing a Named Pipe.
type ServerVerifier func(serverPID uint32) bool

// PipeServer is a non-Windows stub for compilation on Linux CI.
type PipeServer struct{}

func NewPipeServer(pipeName string, _ PeerVerifier) (*PipeServer, error) {
	if _, err := ValidatePipeName(pipeName); err != nil {
		return nil, err
	}
	return nil, ErrUnsupportedPipe
}

func (s *PipeServer) Accept(context.Context) (*PipeConn, error) { return nil, ErrUnsupportedPipe }
func (s *PipeServer) Close() error                              { return nil }

// PipeConn is a non-Windows stub for compilation on Linux CI.
type PipeConn struct{}

func (c *PipeConn) PeerPID() uint32                 { return 0 }
func (c *PipeConn) SetReadTimeout(time.Duration)    {}
func (c *PipeConn) SetWriteTimeout(time.Duration)   {}
func (c *PipeConn) Read([]byte) (int, error)        { return 0, ErrUnsupportedPipe }
func (c *PipeConn) Write([]byte) (int, error)       { return 0, ErrUnsupportedPipe }
func (c *PipeConn) Close() error                    { return nil }

func DefaultPeerVerifier() PeerVerifier {
	return func(uint32) bool { return false }
}

func peerVerifierForPath(string) PeerVerifier {
	return func(uint32) bool { return false }
}

func SameProcessPathVerifier() ServerVerifier {
	return func(uint32) bool { return false }
}

func DefaultServerVerifier() ServerVerifier {
	return func(uint32) bool { return false }
}

func AcceptPipe(context.Context, string, PeerVerifier) (*PipeConn, error) {
	return nil, ErrUnsupportedPipe
}

func DialPipe(pipeName string, _ ServerVerifier) (*PipeConn, error) {
	if _, err := ValidatePipeName(pipeName); err != nil {
		return nil, err
	}
	return nil, ErrUnsupportedPipe
}
