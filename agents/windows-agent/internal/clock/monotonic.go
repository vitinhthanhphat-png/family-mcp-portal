// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

// Package clock implements an anti-rollback monotonic clock anchored to trusted
// server UTC timestamps and persisted high-water marks (SEC-23).
package clock

import (
	"sync"
	"time"
)

const (
	// DefaultSkewThresholdSec is the maximum allowed drift between the OS wall clock
	// and the trusted monotonic clock before flagging clock_skew_detected.
	DefaultSkewThresholdSec int64 = 120

	// MinValidServerEpoch rejects bogus or epoch-zero server timestamps (Nov 2023 floor).
	MinValidServerEpoch int64 = 1700000000
)

// PersistedAnchor is stored inside the HMAC+DPAPI offline state to detect
// clock rollbacks across Windows reboots while offline.
type PersistedAnchor struct {
	LastTrustedUTCEpoch int64 `json:"last_trusted_utc_epoch"`
	LastBootTickMs      int64 `json:"last_boot_tick_ms"`
	LastWallUTCEpoch    int64 `json:"last_wall_utc_epoch"`
}

// SkewStatus reports the result of a clock tamper check.
type SkewStatus struct {
	Detected      bool  `json:"detected"`
	DriftSec      int64 `json:"drift_sec"`
	TrustedUTCSec int64 `json:"trusted_utc_sec"`
	WallUTCSec    int64 `json:"wall_utc_sec"`
	Reason        string `json:"reason"`
}

// Option configures a MonotonicClock instance.
type Option func(*MonotonicClock)

// WithMonoSource overrides the monotonic millisecond clock (e.g., GetTickCount64 on Windows or fake in tests).
func WithMonoSource(fn func() int64) Option {
	return func(c *MonotonicClock) {
		if fn != nil {
			c.monoNow = fn
		}
	}
}

// WithWallSource overrides the OS wall clock (defaults to time.Now().UTC()).
func WithWallSource(fn func() time.Time) Option {
	return func(c *MonotonicClock) {
		if fn != nil {
			c.wallNow = fn
		}
	}
}

// WithSkewThreshold overrides the skew detection threshold in seconds (default 120s).
func WithSkewThreshold(sec int64) Option {
	return func(c *MonotonicClock) {
		if sec > 0 {
			c.skewThresholdSec = sec
		}
	}
}

// MonotonicClock maintains trusted UTC time resistant to OS wall-clock tampering.
type MonotonicClock struct {
	mu               sync.Mutex
	procStart        time.Time
	monoNow          func() int64
	wallNow          func() time.Time
	skewThresholdSec int64

	anchored     bool
	anchorUTC    int64
	anchorMonoMs int64
	highWaterUTC int64

	skewDetected bool
	lastDriftSec int64
	lastReason   string
}

// New creates a MonotonicClock initialized to the current wall clock until
// LoadAnchor or SyncServer anchors it to a trusted source.
func New(opts ...Option) *MonotonicClock {
	start := time.Now()
	c := &MonotonicClock{
		procStart:        start,
		skewThresholdSec: DefaultSkewThresholdSec,
		wallNow:          func() time.Time { return time.Now().UTC() },
	}
	c.monoNow = func() int64 {
		return time.Since(c.procStart).Milliseconds()
	}
	for _, opt := range opts {
		opt(c)
	}
	// Establish an initial in-process monotonic anchor so wall-clock rollback
	// even prior to first server sync is caught within this process lifetime.
	initWall := c.wallNow().UTC().Unix()
	c.anchorUTC = initWall
	c.anchorMonoMs = c.monoNow()
	c.highWaterUTC = initWall
	c.anchored = true
	return c
}

// LoadAnchor restores the persisted high-water mark from offline state on startup.
// If the OS wall clock was rolled back > SkewThresholdSec behind LastTrustedUTCEpoch
// across a reboot, clock_skew_detected is immediately raised and time is clamped
// to LastTrustedUTCEpoch so parental enforcement cannot be bypassed.
func (c *MonotonicClock) LoadAnchor(a PersistedAnchor) SkewStatus {
	c.mu.Lock()
	defer c.mu.Unlock()

	monoMs := c.monoNow()
	wallUTC := c.wallNow().UTC().Unix()

	if a.LastTrustedUTCEpoch <= 0 {
		return c.evaluateLocked(monoMs, wallUTC)
	}

	// Same-boot service restart: monotonic boot tick is continuous, so derive exact expected UTC
	// and detect BOTH backward and forward OS wall-clock jumps across the restart (HIGH-10).
	if a.LastBootTickMs > 0 && monoMs >= a.LastBootTickMs {
		expectedUTC := a.LastTrustedUTCEpoch + (monoMs-a.LastBootTickMs)/1000
		c.anchorUTC = expectedUTC
		c.anchorMonoMs = monoMs
		c.highWaterUTC = expectedUTC
		c.anchored = true

		drift := wallUTC - expectedUTC
		c.lastDriftSec = drift
		if abs64(drift) > c.skewThresholdSec {
			c.skewDetected = true
			if drift < 0 {
				c.lastReason = "clock_rollback_same_boot"
			} else {
				c.lastReason = "clock_jump_forward_same_boot"
			}
			return SkewStatus{
				Detected:      true,
				DriftSec:      drift,
				TrustedUTCSec: expectedUTC,
				WallUTCSec:    wallUTC,
				Reason:        c.lastReason,
			}
		}

		c.skewDetected = false
		c.lastReason = ""
		return SkewStatus{
			Detected:      false,
			DriftSec:      drift,
			TrustedUTCSec: expectedUTC,
			WallUTCSec:    wallUTC,
		}
	}

	if a.LastTrustedUTCEpoch > c.highWaterUTC {
		c.highWaterUTC = a.LastTrustedUTCEpoch
	}

	drift := wallUTC - a.LastTrustedUTCEpoch
	if drift < -c.skewThresholdSec {
		// Child rolled OS clock backwards across reboot.
		c.anchorUTC = a.LastTrustedUTCEpoch
		c.anchorMonoMs = monoMs
		c.anchored = true
		c.skewDetected = true
		c.lastDriftSec = drift
		c.lastReason = "clock_rollback_across_reboot"
		return SkewStatus{
			Detected:      true,
			DriftSec:      drift,
			TrustedUTCSec: c.anchorUTC,
			WallUTCSec:    wallUTC,
			Reason:        c.lastReason,
		}
	}

	if wallUTC < a.LastTrustedUTCEpoch {
		// Small backward NTP adjustment within threshold: keep strict monotonicity without tamper alarm.
		c.anchorUTC = a.LastTrustedUTCEpoch
	} else {
		c.anchorUTC = wallUTC
		if wallUTC > c.highWaterUTC {
			c.highWaterUTC = wallUTC
		}
	}
	c.anchorMonoMs = monoMs
	c.anchored = true
	c.skewDetected = false
	c.lastDriftSec = drift
	c.lastReason = ""

	return SkewStatus{
		Detected:      false,
		DriftSec:      0,
		TrustedUTCSec: c.anchorUTC,
		WallUTCSec:    wallUTC,
	}
}

// SyncServer anchors the monotonic clock to an authoritative server UTC epoch
// received in hello_ack or heartbeat_ack.
func (c *MonotonicClock) SyncServer(serverUTCEpoch int64) SkewStatus {
	c.mu.Lock()
	defer c.mu.Unlock()

	monoMs := c.monoNow()
	wallUTC := c.wallNow().UTC().Unix()

	if serverUTCEpoch < MinValidServerEpoch {
		return c.evaluateLocked(monoMs, wallUTC)
	}

	// Authoritative server UTC always resets highWaterUTC (HIGH-10) so a poisoned
	// future OS wall clock before first sync can NEVER permanently block commands.
	c.anchorUTC = serverUTCEpoch
	c.anchorMonoMs = monoMs
	c.anchored = true
	c.highWaterUTC = serverUTCEpoch

	drift := wallUTC - serverUTCEpoch
	c.lastDriftSec = drift
	if abs64(drift) > c.skewThresholdSec {
		c.skewDetected = true
		if drift < 0 {
			c.lastReason = "wall_clock_behind_server"
		} else {
			c.lastReason = "wall_clock_ahead_of_server"
		}
	} else {
		c.skewDetected = false
		c.lastReason = ""
	}

	return SkewStatus{
		Detected:      c.skewDetected,
		DriftSec:      drift,
		TrustedUTCSec: serverUTCEpoch,
		WallUTCSec:    wallUTC,
		Reason:        c.lastReason,
	}
}

// NowUTC returns the current trusted UTC time derived from the monotonic anchor.
// It is immune to OS wall-clock rollbacks or forward jumps.
func (c *MonotonicClock) NowUTC() time.Time {
	st := c.CheckSkew()
	return time.Unix(st.TrustedUTCSec, 0).UTC()
}

// CheckSkew evaluates drift between the OS wall clock and the trusted monotonic clock.
func (c *MonotonicClock) CheckSkew() SkewStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.evaluateLocked(c.monoNow(), c.wallNow().UTC().Unix())
}

// UptimeSec returns the monotonic uptime in seconds reported by the monotonic source.
func (c *MonotonicClock) UptimeSec() int64 {
	c.mu.Lock()
	mono := c.monoNow()
	c.mu.Unlock()
	if mono < 0 {
		return 0
	}
	return mono / 1000
}

// Snapshot returns a PersistedAnchor suitable for saving to HMAC+DPAPI offline state.
func (c *MonotonicClock) Snapshot() PersistedAnchor {
	c.mu.Lock()
	defer c.mu.Unlock()
	monoMs := c.monoNow()
	wallUTC := c.wallNow().UTC().Unix()
	st := c.evaluateLocked(monoMs, wallUTC)
	return PersistedAnchor{
		LastTrustedUTCEpoch: st.TrustedUTCSec,
		LastBootTickMs:      monoMs,
		LastWallUTCEpoch:    wallUTC,
	}
}

func (c *MonotonicClock) evaluateLocked(monoMs, wallUTC int64) SkewStatus {
	var trusted int64
	if c.anchored {
		elapsedMs := monoMs - c.anchorMonoMs
		if elapsedMs < 0 {
			elapsedMs = 0
		}
		trusted = c.anchorUTC + (elapsedMs / 1000)
	} else {
		trusted = wallUTC
	}

	if trusted < c.highWaterUTC {
		trusted = c.highWaterUTC
	} else {
		c.highWaterUTC = trusted
	}

	drift := wallUTC - trusted
	c.lastDriftSec = drift
	if abs64(drift) > c.skewThresholdSec {
		c.skewDetected = true
		if c.lastReason == "" || c.lastReason == "wall_clock_behind_server" || c.lastReason == "wall_clock_ahead_of_server" {
			if drift < 0 {
				c.lastReason = "wall_clock_rolled_back"
			} else {
				c.lastReason = "wall_clock_jumped_forward"
			}
		}
	} else if c.lastReason != "clock_rollback_across_reboot" {
		c.skewDetected = false
		c.lastReason = ""
	}

	return SkewStatus{
		Detected:      c.skewDetected,
		DriftSec:      drift,
		TrustedUTCSec: trusted,
		WallUTCSec:    wallUTC,
		Reason:        c.lastReason,
	}
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}
