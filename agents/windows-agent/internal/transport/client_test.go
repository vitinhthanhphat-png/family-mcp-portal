// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

package transport

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/clock"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/config"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/protocol"
)

func TestNewClient_RejectsPublicPlaintextWS(t *testing.T) {
	_, err := NewClient(ClientConfig{
		ServerURL:  "http://portal.public.example.com",
		WSPath:     "/ws/agent",
		AgentToken: "fmp_ag_token_123",
	})
	if !errors.Is(err, config.ErrTLSRequired) {
		t.Fatalf("expected ErrTLSRequired for public http/ws, got: %v", err)
	}

	_, err = Pair(context.Background(), "http://8.8.8.8:8080", protocol.PairRequest{PairingCode: "A7K9-M2X4"})
	if !errors.Is(err, config.ErrTLSRequired) {
		t.Fatalf("expected Pair to reject public http://, got: %v", err)
	}
}

func TestWebSocketHandshakeBearerHeaderAndOfflineBufferFlush(t *testing.T) {
	const testToken = "fmp_ag_test_bearer_token_abcdef"

	var connCount atomic.Int32
	var mu sync.Mutex
	var gotAuthHeader string
	var gotProtoHeader string
	var gotQuery string
	var flushedDeltas []protocol.UsageDeltaPayload
	var gotPolicyAck *protocol.PolicyAckPayload
	var gotCommandAck *protocol.CommandAckPayload

	firstConnected := make(chan struct{}, 1)
	secondFlushed := make(chan struct{}, 1)
	policyAcked := make(chan struct{}, 1)
	cmdAcked := make(chan struct{}, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ws/agent" {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		gotAuthHeader = r.Header.Get("Authorization")
		gotProtoHeader = r.Header.Get(protocol.HeaderProtocol)
		gotQuery = r.URL.RawQuery
		mu.Unlock()

		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close(websocket.StatusNormalClosure, "done")

		n := connCount.Add(1)
		ctx := r.Context()

		// Expect hello
		_, data, err := ws.Read(ctx)
		if err != nil {
			return
		}
		var env protocol.Envelope
		if err := json.Unmarshal(data, &env); err != nil || env.Type != protocol.TypeHello {
			return
		}

		// Reply hello_ack
		helloAck, _ := protocol.NewEnvelope(protocol.TypeHelloAck, protocol.HelloAckPayload{
			ServerUTCEpoch:       1798468200,
			HeartbeatIntervalSec: 30,
			EffectiveMode:        "free",
			RemainingSec:         3600,
		}, time.Now().UTC())
		rawHelloAck, _ := json.Marshal(helloAck)
		_ = ws.Write(ctx, websocket.MessageText, rawHelloAck)

		if n == 1 {
			// Push signed policy_sync
			polBody := map[string]any{
				"policy_version":               int64(2),
				"tz":                           "Asia/Ho_Chi_Minh",
				"date_local":                   "2026-12-28",
				"child_state":                  map[string]any{"id": "chd_1", "is_paused": false, "manual_mode": ""},
				"policy":                       map[string]any{"daily_limit_minutes": 60},
				"schedules":                    []any{},
				"used_seconds_other_endpoints": 0,
				"used_seconds_today":           600,
				"bonus_minutes_today":          0,
				"effective_mode":               "free",
				"remaining_sec":                3000,
			}
			rawUnsigned, _ := json.Marshal(polBody)
			sig, _ := protocol.ComputePolicyHMAC(rawUnsigned, testToken, false)
			polBody["policy_hmac"] = sig
			polEnv, _ := protocol.NewEnvelope(protocol.TypePolicySync, polBody, time.Now().UTC())
			rawPolEnv, _ := json.Marshal(polEnv)
			_ = ws.Write(ctx, websocket.MessageText, rawPolEnv)

			// Push a rejected shell command to prove command_ack roundtrip
			cmdEnv, _ := protocol.NewEnvelope(protocol.TypeCommand, protocol.CommandPayload{
				CmdID:           "cmd_rce_test",
				Action:          "powershell",
				IssuedUTCEpoch:  1798468200,
				ExpiresUTCEpoch: 1798468300,
			}, time.Now().UTC())
			rawCmdEnv, _ := json.Marshal(cmdEnv)
			_ = ws.Write(ctx, websocket.MessageText, rawCmdEnv)

			// Read policy_ack & command_ack then force disconnect to trigger offline buffering!
			for i := 0; i < 2; i++ {
				_, respData, err := ws.Read(ctx)
				if err != nil {
					return
				}
				var rEnv protocol.Envelope
				_ = json.Unmarshal(respData, &rEnv)
				switch rEnv.Type {
				case protocol.TypePolicyAck:
					var pa protocol.PolicyAckPayload
					_ = json.Unmarshal(rEnv.Payload, &pa)
					mu.Lock()
					gotPolicyAck = &pa
					mu.Unlock()
					select {
					case policyAcked <- struct{}{}:
					default:
					}
				case protocol.TypeCommandAck:
					var ca protocol.CommandAckPayload
					_ = json.Unmarshal(rEnv.Payload, &ca)
					mu.Lock()
					gotCommandAck = &ca
					mu.Unlock()
					select {
					case cmdAcked <- struct{}{}:
					default:
					}
				}
			}
			select {
			case firstConnected <- struct{}{}:
			default:
			}
			// Drop connection 1 abruptly to test offline buffer + reconnect flush.
			_ = ws.Close(websocket.StatusGoingAway, "simulated drop")
			return
		}

		// Connection 2: receive flushed offline usage_delta entries and ack each.
		for {
			_, respData, err := ws.Read(ctx)
			if err != nil {
				return
			}
			var rEnv protocol.Envelope
			if err := json.Unmarshal(respData, &rEnv); err != nil {
				continue
			}
			if rEnv.Type == protocol.TypeUsageDelta {
				var u protocol.UsageDeltaPayload
				_ = json.Unmarshal(rEnv.Payload, &u)
				mu.Lock()
				flushedDeltas = append(flushedDeltas, u)
				count := len(flushedDeltas)
				mu.Unlock()

				ackEnv, _ := protocol.NewEnvelope(protocol.TypeUsageAck, protocol.UsageAckPayload{
					Seq: u.Seq,
					OK:  true,
				}, time.Now().UTC())
				rawAck, _ := json.Marshal(ackEnv)
				_ = ws.Write(ctx, websocket.MessageText, rawAck)

				if count >= 2 {
					select {
					case secondFlushed <- struct{}{}:
					default:
					}
				}
			}
		}
	}))
	defer srv.Close()

	var currentPolVer atomic.Int64
	disconnectedCh := make(chan struct{}, 2)

	cli, err := NewClient(ClientConfig{
		ServerURL:      srv.URL,
		WSPath:         "/ws/agent",
		EndpointID:     "ep_test_1",
		AgentToken:     testToken,
		AgentVersion:   "0.3.0",
		OSInfo:         "Windows 11",
		Clock:          clock.New(),
		InitialBackoff: 150 * time.Millisecond,
		MaxBackoff:     500 * time.Millisecond,
		Handlers: Handlers{
			CurrentPolicyVersion: func() int64 { return currentPolVer.Load() },
			OnPolicySync: func(_ []byte, p *protocol.PolicySyncPayload) {
				currentPolVer.Store(p.PolicyVersion)
			},
			OnCommand: func(_ context.Context, cmd protocol.CommandPayload) protocol.CommandAckPayload {
				if !protocol.IsAllowedAction(cmd.Action) {
					return protocol.CommandAckPayload{
						CmdID:     cmd.CmdID,
						OK:        false,
						AppliedAt: time.Now().UTC().Format(time.RFC3339),
						Detail:    "unsupported_action",
					}
				}
				return protocol.CommandAckPayload{CmdID: cmd.CmdID, OK: true}
			},
			OnConnectionChanged: func(connected bool) {
				if !connected {
					select {
					case disconnectedCh <- struct{}{}:
					default:
					}
				}
			},
		},
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	go func() { _ = cli.Run(ctx) }()

	// Wait for first session handshake + policy_ack + command_ack + drop.
	select {
	case <-firstConnected:
	case <-ctx.Done():
		t.Fatal("timed out waiting for first connection handshake")
	}
	select {
	case <-disconnectedCh:
	case <-ctx.Done():
		t.Fatal("timed out waiting for simulated disconnect")
	}

	// Enqueue 2 usage_delta frames while disconnected (offline_buffered = true).
	cli.SendUsageDelta(ctx, protocol.UsageDeltaPayload{
		Seq:            1,
		DateLocal:      "2026-12-28",
		WindowSec:      60,
		ActiveDeltaSec: 60,
		AppDeltas:      map[string]int{"chrome.exe": 60},
	})
	cli.SendUsageDelta(ctx, protocol.UsageDeltaPayload{
		Seq:            2,
		DateLocal:      "2026-12-28",
		WindowSec:      60,
		ActiveDeltaSec: 45,
		AppDeltas:      map[string]int{"robloxplayerbeta.exe": 45},
	})

	// Wait for reconnect + automatic flush of both offline deltas.
	select {
	case <-secondFlushed:
	case <-ctx.Done():
		t.Fatal("timed out waiting for offline usage_delta flush after reconnect")
	}

	// Give brief time for usage_ack processing to drain pending queue to 0.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && cli.PendingUsageCount() > 0 {
		time.Sleep(20 * time.Millisecond)
	}

	cancel()

	mu.Lock()
	defer mu.Unlock()

	if gotAuthHeader != "Bearer "+testToken {
		t.Errorf("expected Authorization Bearer header, got %q", gotAuthHeader)
	}
	if gotProtoHeader != "1" {
		t.Errorf("expected X-Agent-Protocol=1, got %q", gotProtoHeader)
	}
	if gotQuery != "" {
		t.Errorf("SEC-22 violation: expected empty query string (no ?token=), got %q", gotQuery)
	}
	if gotPolicyAck == nil || !gotPolicyAck.OK || gotPolicyAck.PolicyVersion != 2 {
		t.Errorf("expected policy_ack ok for v2, got %+v", gotPolicyAck)
	}
	if gotCommandAck == nil || gotCommandAck.OK || gotCommandAck.Detail != "unsupported_action" {
		t.Errorf("expected command_ack rejection for powershell, got %+v", gotCommandAck)
	}
	if len(flushedDeltas) != 2 || !flushedDeltas[0].OfflineBuffered || !flushedDeltas[1].OfflineBuffered {
		t.Errorf("expected 2 offline_buffered deltas flushed, got %+v", flushedDeltas)
	}
	if cli.PendingUsageCount() != 0 {
		t.Errorf("expected pending offline usage queue drained after usage_ack, got %d", cli.PendingUsageCount())
	}
}

func TestOfflineUsageQueueCap1440(t *testing.T) {
	cli, err := NewClient(ClientConfig{
		ServerURL:  "http://127.0.0.1:8080",
		AgentToken: "fmp_ag_cap_test",
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	for i := 1; i <= 1500; i++ {
		cli.SendUsageDelta(context.Background(), protocol.UsageDeltaPayload{
			Seq:       int64(i),
			WindowSec: 60,
		})
	}
	if got := cli.PendingUsageCount(); got != DefaultMaxOfflineUsage {
		t.Fatalf("expected offline queue capped at %d, got %d", DefaultMaxOfflineUsage, got)
	}
	u, _ := cli.SnapshotQueues()
	if u[0].Seq != 61 || u[len(u)-1].Seq != 1500 {
		t.Fatalf("expected FIFO oldest eviction (seq 61..1500), got %d..%d", u[0].Seq, u[len(u)-1].Seq)
	}
	if u[0].BootID == "" {
		t.Fatal("expected random per-boot boot_id populated on usage_delta")
	}
}

func TestPairAndClient_BlockHTTPRedirectDowngrade_MED02(t *testing.T) {
	var targetHit atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit.Store(true)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"agent_token":"fmp_ag_hijacked"}`))
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/api/agent/pair", http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	// 1. Pair() MUST NOT follow HTTP 307 redirects!
	if _, err := Pair(context.Background(), redirector.URL, protocol.PairRequest{PairingCode: "ABCD-EFGH"}); err == nil {
		t.Fatal("MED-02 violation: Pair() followed redirect instead of rejecting!")
	}
	if targetHit.Load() {
		t.Fatal("MED-02 violation: Pair() sent pairing_code to redirect target!")
	}

	// 2. Client's HTTP client MUST reject redirects with http.ErrUseLastResponse!
	cli, err := NewClient(ClientConfig{
		ServerURL:  redirector.URL,
		AgentToken: "fmp_ag_redirect_test",
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	if cli.httpCli.CheckRedirect == nil {
		t.Fatal("MED-02 violation: Client httpCli.CheckRedirect must be configured")
	}
	if err := cli.httpCli.CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("MED-02 violation: expected http.ErrUseLastResponse, got %v", err)
	}
}
