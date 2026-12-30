// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

// Package transport implements the /api/agent/pair HTTP client and /ws/agent v1
// WebSocket transport using github.com/coder/websocket (ISC), strict SEC-22 TLS checks,
// Authorization Bearer headers, exponential backoff reconnect, and a bounded 1440-item
// offline usage_delta queue.
package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/clock"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/config"
	"github.com/vitinhthanhphat-png/family-mcp-portal/agents/windows-agent/internal/protocol"
)

const (
	DefaultMaxOfflineUsage  = 1440
	DefaultMaxOfflineEvents = 100
	DefaultInitialBackoff   = 2 * time.Second
	DefaultMaxBackoff       = 60 * time.Second
	DefaultDialTimeout      = 15 * time.Second
	DefaultWriteTimeout     = 10 * time.Second
)

// Pair exchanges an 8-char pairing code at POST /api/agent/pair for a scoped fmp_ag_* token.
// Enforces SEC-22 TLS policy before making any network request.
func Pair(ctx context.Context, serverURL string, req protocol.PairRequest) (*protocol.PairResponse, error) {
	u, err := config.ValidateServerURL(serverURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Platform) == "" {
		req.Platform = protocol.PlatformWindows
	}
	bodyBytes, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal pair request: %w", err)
	}

	pairURL := strings.TrimRight(u.String(), "/") + "/api/agent/pair"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, pairURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("build pair request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set(protocol.HeaderProtocol, fmt.Sprintf("%d", protocol.ProtocolVersion))

	httpClient := &http.Client{
		Timeout: DefaultDialTimeout,
		// MED-02: Never follow redirects so HTTPS -> HTTP downgrade or Bearer/code leakage is impossible.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			TLSClientConfig: config.NewTLSConfig(),
		},
	}

	resp, err := httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("pair request failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	if err != nil {
		return nil, fmt.Errorf("read pair response: %w", err)
	}

	var pairResp protocol.PairResponse
	if err := json.Unmarshal(respBytes, &pairResp); err != nil {
		return nil, fmt.Errorf("decode pair response (status=%d): %w", resp.StatusCode, err)
	}
	if resp.StatusCode != http.StatusOK || !pairResp.OK || strings.TrimSpace(pairResp.AgentToken) == "" {
		msg := pairResp.Detail
		if msg == "" {
			msg = pairResp.Error
		}
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		return nil, fmt.Errorf("pairing rejected (status=%d): %s", resp.StatusCode, msg)
	}
	if pairResp.WSPath == "" {
		pairResp.WSPath = config.DefaultWSPath
	}
	if pairResp.ProtocolVersion <= 0 {
		pairResp.ProtocolVersion = protocol.ProtocolVersion
	}
	return &pairResp, nil
}

// Handlers groups callbacks triggered by server frames.
type Handlers struct {
	OnHelloAck               func(protocol.HelloAckPayload)
	OnHeartbeatAck           func(protocol.HeartbeatAckPayload)
	OnPolicySync             func(raw []byte, parsed *protocol.PolicySyncPayload)
	OnUsageAck               func(protocol.UsageAckPayload)
	OnCommand                func(ctx context.Context, cmd protocol.CommandPayload) protocol.CommandAckPayload
	OnConnectionChanged      func(connected bool)
	CurrentPolicyVersion     func() int64
	CurrentPolicyServerEpoch func() int64
	BuildHeartbeat           func() protocol.HeartbeatPayload
}

// ClientConfig configures the /ws/agent v1 WebSocket client.
type ClientConfig struct {
	ServerURL       string
	WSPath          string
	EndpointID      string
	AgentToken      string
	AgentVersion    string
	OSInfo          string
	BootID          string
	Clock           *clock.MonotonicClock
	HeartbeatSec    int
	InitialBackoff  time.Duration
	MaxBackoff      time.Duration
	MaxOfflineUsage int
	Handlers        Handlers
}

// Client manages the authenticated outbound WebSocket session and offline telemetry queue.
type Client struct {
	cfg      ClientConfig
	wsURL    string
	bootID   string
	httpCli  *http.Client
	initBack time.Duration
	maxBack  time.Duration
	maxQueue int

	connMu    sync.RWMutex
	writeMu   sync.Mutex
	conn      *websocket.Conn
	connected bool

	queueMu    sync.Mutex
	usageQueue []protocol.UsageDeltaPayload
	eventQueue []protocol.EventPayload
}

// NewClient validates SEC-22 URL/TLS rules and creates a Client.
func NewClient(cfg ClientConfig) (*Client, error) {
	if strings.TrimSpace(cfg.AgentToken) == "" {
		return nil, errors.New("empty agent token")
	}
	wsURL, err := config.BuildWebSocketURL(cfg.ServerURL, cfg.WSPath)
	if err != nil {
		return nil, err
	}
	if cfg.Clock == nil {
		cfg.Clock = clock.New()
	}
	if cfg.HeartbeatSec < 5 {
		cfg.HeartbeatSec = config.DefaultHeartbeatSec
	}
	initBack := cfg.InitialBackoff
	if initBack <= 0 {
		initBack = DefaultInitialBackoff
	}
	maxBack := cfg.MaxBackoff
	if maxBack < initBack {
		maxBack = DefaultMaxBackoff
		if maxBack < initBack {
			maxBack = initBack
		}
	}
	maxQueue := cfg.MaxOfflineUsage
	if maxQueue <= 0 {
		maxQueue = DefaultMaxOfflineUsage
	}

	bootID := strings.TrimSpace(cfg.BootID)
	if bootID == "" {
		bootID = protocol.NewBootID()
	}

	return &Client{
		cfg:      cfg,
		wsURL:    wsURL,
		bootID:   bootID,
		initBack: initBack,
		maxBack:  maxBack,
		maxQueue: maxQueue,
		httpCli: &http.Client{
			// MED-02: Never follow redirects on WebSocket upgrade (blocks HTTPS -> HTTP downgrade).
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: &http.Transport{
				TLSClientConfig: config.NewTLSConfig(),
			},
		},
	}, nil
}

// WebSocketURL returns the validated ws:// or wss:// endpoint URL (always without query tokens).
func (c *Client) WebSocketURL() string {
	return c.wsURL
}

// IsConnected reports whether an active WebSocket session is established.
func (c *Client) IsConnected() bool {
	c.connMu.RLock()
	defer c.connMu.RUnlock()
	return c.connected
}

// RestoreQueues seeds offline queues loaded from HMAC+DPAPI persisted state.
func (c *Client) RestoreQueues(usage []protocol.UsageDeltaPayload, events []protocol.EventPayload) {
	c.queueMu.Lock()
	defer c.queueMu.Unlock()
	if len(usage) > c.maxQueue {
		usage = usage[len(usage)-c.maxQueue:]
	}
	c.usageQueue = append([]protocol.UsageDeltaPayload(nil), usage...)
	if len(events) > DefaultMaxOfflineEvents {
		events = events[len(events)-DefaultMaxOfflineEvents:]
	}
	c.eventQueue = append([]protocol.EventPayload(nil), events...)
}

// SnapshotQueues returns copies of the current unacknowledged usage and event queues.
func (c *Client) SnapshotQueues() ([]protocol.UsageDeltaPayload, []protocol.EventPayload) {
	c.queueMu.Lock()
	defer c.queueMu.Unlock()
	u := append([]protocol.UsageDeltaPayload(nil), c.usageQueue...)
	e := append([]protocol.EventPayload(nil), c.eventQueue...)
	return u, e
}

// PendingUsageCount returns the number of buffered/unacknowledged usage_delta entries.
func (c *Client) PendingUsageCount() int {
	c.queueMu.Lock()
	defer c.queueMu.Unlock()
	return len(c.usageQueue)
}

// SendUsageDelta queues delta for at-least-once delivery (capped at 1440 items) and transmits immediately if online.
func (c *Client) SendUsageDelta(ctx context.Context, delta protocol.UsageDeltaPayload) {
	if delta.BootID == "" {
		delta.BootID = c.bootID
	}
	connected := c.IsConnected()
	if !connected {
		delta.OfflineBuffered = true
	}

	c.queueMu.Lock()
	c.usageQueue = append(c.usageQueue, delta)
	if len(c.usageQueue) > c.maxQueue {
		c.usageQueue = c.usageQueue[len(c.usageQueue)-c.maxQueue:]
	}
	c.queueMu.Unlock()

	if connected {
		_ = c.writeEnvelope(ctx, protocol.TypeUsageDelta, delta)
	}
}

// SendEvent transmits an agent event immediately if online, or buffers it for delivery on reconnect.
func (c *Client) SendEvent(ctx context.Context, ev protocol.EventPayload) {
	if c.IsConnected() {
		if err := c.writeEnvelope(ctx, protocol.TypeEvent, ev); err == nil {
			return
		}
	}
	c.queueMu.Lock()
	c.eventQueue = append(c.eventQueue, ev)
	if len(c.eventQueue) > DefaultMaxOfflineEvents {
		c.eventQueue = c.eventQueue[len(c.eventQueue)-DefaultMaxOfflineEvents:]
	}
	c.queueMu.Unlock()
}

// SendCleanShutdown sends a best-effort clean_shutdown event before service stop/reboot.
func (c *Client) SendCleanShutdown(reason string) {
	if !c.IsConnected() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = c.writeEnvelope(ctx, protocol.TypeEvent, protocol.EventPayload{
		Kind:   protocol.EventCleanShutdown,
		Reason: reason,
	})
}

// Run maintains the outbound WebSocket connection with exponential backoff until ctx is cancelled.
func (c *Client) Run(ctx context.Context) error {
	backoff := c.initBack
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		handshakeOK, err := c.connectAndServe(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if handshakeOK {
			backoff = c.initBack
		}

		_ = err
		wait := addJitter(backoff)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}

		backoff *= 2
		if backoff > c.maxBack {
			backoff = c.maxBack
		}
	}
}

func (c *Client) connectAndServe(ctx context.Context) (bool, error) {
	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+c.cfg.AgentToken)
	headers.Set(protocol.HeaderProtocol, fmt.Sprintf("%d", protocol.ProtocolVersion))

	dialCtx, dialCancel := context.WithTimeout(ctx, DefaultDialTimeout)
	defer dialCancel()

	conn, _, err := websocket.Dial(dialCtx, c.wsURL, &websocket.DialOptions{
		HTTPHeader: headers,
		HTTPClient: c.httpCli,
	})
	if err != nil {
		return false, err
	}
	conn.SetReadLimit(protocol.MaxFrameBytes)

	c.setConn(conn, true)
	defer func() {
		c.setConn(nil, false)
		_ = conn.Close(websocket.StatusNormalClosure, "closing")
	}()

	var polVer int64
	if c.cfg.Handlers.CurrentPolicyVersion != nil {
		polVer = c.cfg.Handlers.CurrentPolicyVersion()
	}
	hello := protocol.HelloPayload{
		EndpointID:      c.cfg.EndpointID,
		Platform:        protocol.PlatformWindows,
		AgentVersion:    c.cfg.AgentVersion,
		OSInfo:          c.cfg.OSInfo,
		PolicyVersion:   polVer,
		ProtocolVersion: protocol.ProtocolVersion,
		BootID:          c.bootID,
	}
	if err := c.writeEnvelope(ctx, protocol.TypeHello, hello); err != nil {
		return false, err
	}

	hbIntervalCh := make(chan time.Duration, 4)
	sessionCtx, sessionCancel := context.WithCancel(ctx)
	defer sessionCancel()

	var lastServerActivity atomic.Int64
	lastServerActivity.Store(time.Now().UnixNano())

	go c.heartbeatLoop(sessionCtx, sessionCancel, time.Duration(c.cfg.HeartbeatSec)*time.Second, hbIntervalCh, &lastServerActivity)

	handshakeOK := false
	for {
		msgType, data, err := conn.Read(sessionCtx)
		if err != nil {
			return handshakeOK, err
		}
		lastServerActivity.Store(time.Now().UnixNano())
		if msgType != websocket.MessageText {
			continue
		}
		var env protocol.Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			continue
		}
		if env.V != protocol.ProtocolVersion {
			continue
		}

		switch env.Type {
		case protocol.TypeHelloAck:
			var ack protocol.HelloAckPayload
			if err := json.Unmarshal(env.Payload, &ack); err != nil {
				continue
			}
			handshakeOK = true
			if ack.ServerUTCEpoch > 0 {
				c.cfg.Clock.SyncServer(ack.ServerUTCEpoch)
			}
			if ack.HeartbeatIntervalSec >= 5 {
				select {
				case hbIntervalCh <- time.Duration(ack.HeartbeatIntervalSec) * time.Second:
				default:
				}
			}
			if c.cfg.Handlers.OnHelloAck != nil {
				c.cfg.Handlers.OnHelloAck(ack)
			}
			c.flushOfflineQueues(sessionCtx)

		case protocol.TypeHeartbeatAck:
			var ack protocol.HeartbeatAckPayload
			if err := json.Unmarshal(env.Payload, &ack); err != nil {
				continue
			}
			if ack.ServerUTCEpoch > 0 {
				c.cfg.Clock.SyncServer(ack.ServerUTCEpoch)
			}
			if c.cfg.Handlers.OnHeartbeatAck != nil {
				c.cfg.Handlers.OnHeartbeatAck(ack)
			}

		case protocol.TypePolicySync:
			c.handlePolicySync(sessionCtx, env.Payload)

		case protocol.TypeUsageAck:
			var ack protocol.UsageAckPayload
			if err := json.Unmarshal(env.Payload, &ack); err != nil {
				continue
			}
			if ack.OK {
				c.ackUsageSeq(ack.EffectiveSeq())
			}
			if c.cfg.Handlers.OnUsageAck != nil {
				c.cfg.Handlers.OnUsageAck(ack)
			}

		case protocol.TypeCommand:
			var cmd protocol.CommandPayload
			if err := json.Unmarshal(env.Payload, &cmd); err != nil {
				continue
			}
			// MED-03: Verify cmd_hmac whenever present before dispatching command to Enforcer.
			if err := protocol.VerifyCommandHMAC(env.Payload, c.cfg.AgentToken); err != nil {
				_ = c.writeEnvelope(sessionCtx, protocol.TypeCommandAck, protocol.CommandAckPayload{
					CmdID:     cmd.CmdID,
					Action:    cmd.Action,
					OK:        false,
					AppliedAt: c.cfg.Clock.NowUTC().Format(time.RFC3339),
					Detail:    err.Error(),
				})
				continue
			}
			var ack protocol.CommandAckPayload
			if c.cfg.Handlers.OnCommand != nil {
				ack = c.cfg.Handlers.OnCommand(sessionCtx, cmd)
			} else {
				ack = protocol.CommandAckPayload{
					CmdID:     cmd.CmdID,
					OK:        false,
					AppliedAt: c.cfg.Clock.NowUTC().Format(time.RFC3339),
					Detail:    "no_command_handler",
				}
			}
			_ = c.writeEnvelope(sessionCtx, protocol.TypeCommandAck, ack)
		}
	}
}

func (c *Client) handlePolicySync(ctx context.Context, rawPayload []byte) {
	var curVer int64
	if c.cfg.Handlers.CurrentPolicyVersion != nil {
		curVer = c.cfg.Handlers.CurrentPolicyVersion()
	}
	var lastEpoch int64
	if c.cfg.Handlers.CurrentPolicyServerEpoch != nil {
		lastEpoch = c.cfg.Handlers.CurrentPolicyServerEpoch()
	}
	parsed, err := protocol.VerifyPolicySyncWithEpoch(rawPayload, c.cfg.AgentToken, curVer, lastEpoch)
	if err != nil {
		var tmp struct {
			PolicyVersion int64 `json:"policy_version"`
		}
		_ = json.Unmarshal(rawPayload, &tmp)
		_ = c.writeEnvelope(ctx, protocol.TypePolicyAck, protocol.PolicyAckPayload{
			PolicyVersion: tmp.PolicyVersion,
			OK:            false,
			Detail:        err.Error(),
		})
		return
	}
	if c.cfg.Handlers.OnPolicySync != nil {
		c.cfg.Handlers.OnPolicySync(rawPayload, parsed)
	}
	_ = c.writeEnvelope(ctx, protocol.TypePolicyAck, protocol.PolicyAckPayload{
		PolicyVersion: parsed.PolicyVersion,
		OK:            true,
	})
}

func (c *Client) heartbeatLoop(
	ctx context.Context,
	cancelSession context.CancelFunc,
	interval time.Duration,
	updateCh <-chan time.Duration,
	lastServerActivity *atomic.Int64,
) {
	if interval < 5*time.Second {
		interval = 30 * time.Second
	}
	curInterval := interval
	ticker := time.NewTicker(curInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case newInterval := <-updateCh:
			if newInterval >= 5*time.Second {
				curInterval = newInterval
				ticker.Reset(curInterval)
			}
		case <-ticker.C:
			// MED-06: Detect silent/half-open zombie connections (> 2.5x heartbeat interval with no server traffic).
			if lastServerActivity != nil {
				idle := time.Since(time.Unix(0, lastServerActivity.Load()))
				if idle > (curInterval*5)/2 {
					cancelSession()
					return
				}
			}
			var hb protocol.HeartbeatPayload
			if c.cfg.Handlers.BuildHeartbeat != nil {
				hb = c.cfg.Handlers.BuildHeartbeat()
			} else {
				hb = protocol.HeartbeatPayload{
					UptimeSec:     c.cfg.Clock.UptimeSec(),
					LocalUTCEpoch: time.Now().UTC().Unix(),
				}
			}
			hb.ForegroundApp = protocol.SanitizeAppName(hb.ForegroundApp)
			if err := c.writeEnvelope(ctx, protocol.TypeHeartbeat, hb); err != nil {
				cancelSession()
				return
			}
		}
	}
}

func (c *Client) flushOfflineQueues(ctx context.Context) {
	c.queueMu.Lock()
	pendingUsage := append([]protocol.UsageDeltaPayload(nil), c.usageQueue...)
	pendingEvents := append([]protocol.EventPayload(nil), c.eventQueue...)
	c.eventQueue = nil
	c.queueMu.Unlock()

	for _, u := range pendingUsage {
		u.OfflineBuffered = true
		if err := c.writeEnvelope(ctx, protocol.TypeUsageDelta, u); err != nil {
			break
		}
	}

	var failedEvents []protocol.EventPayload
	for i, ev := range pendingEvents {
		if err := c.writeEnvelope(ctx, protocol.TypeEvent, ev); err != nil {
			failedEvents = append(failedEvents, pendingEvents[i:]...)
			break
		}
	}
	if len(failedEvents) > 0 {
		c.queueMu.Lock()
		c.eventQueue = append(failedEvents, c.eventQueue...)
		if len(c.eventQueue) > DefaultMaxOfflineEvents {
			c.eventQueue = c.eventQueue[len(c.eventQueue)-DefaultMaxOfflineEvents:]
		}
		c.queueMu.Unlock()
	}
}

func (c *Client) ackUsageSeq(seq int64) {
	c.queueMu.Lock()
	defer c.queueMu.Unlock()
	if len(c.usageQueue) == 0 {
		return
	}
	kept := c.usageQueue[:0]
	for _, item := range c.usageQueue {
		if item.Seq != seq {
			kept = append(kept, item)
		}
	}
	c.usageQueue = kept
}

func (c *Client) writeEnvelope(ctx context.Context, msgType string, payload any) error {
	c.connMu.RLock()
	conn := c.conn
	c.connMu.RUnlock()
	if conn == nil {
		return errors.New("websocket not connected")
	}

	env, err := protocol.NewEnvelope(msgType, payload, c.cfg.Clock.NowUTC())
	if err != nil {
		return err
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return err
	}
	if len(raw) > protocol.MaxFrameBytes {
		return errors.New("outbound frame exceeds 64KB limit")
	}

	writeCtx, cancel := context.WithTimeout(ctx, DefaultWriteTimeout)
	defer cancel()

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return conn.Write(writeCtx, websocket.MessageText, raw)
}

func (c *Client) setConn(conn *websocket.Conn, connected bool) {
	c.connMu.Lock()
	prev := c.connected
	c.conn = conn
	c.connected = connected
	c.connMu.Unlock()

	if prev != connected && c.cfg.Handlers.OnConnectionChanged != nil {
		c.cfg.Handlers.OnConnectionChanged(connected)
	}
}

func addJitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return d
	}
	// +/- 20% jitter
	r := float64(binary.LittleEndian.Uint16(b[:])) / 65535.0
	factor := 0.8 + 0.4*r
	return time.Duration(float64(d) * factor)
}
