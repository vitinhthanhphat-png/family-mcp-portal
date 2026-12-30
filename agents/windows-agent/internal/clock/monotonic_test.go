// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

package clock

import (
	"testing"
	"time"
)

func TestMonotonicClock_DetectsWallRollbackAndPreservesTrustedTime(t *testing.T) {
	baseEpoch := int64(1798468200) // 2026-12-28T14:30:00Z
	monoMs := int64(100_000)
	wallUTC := time.Unix(baseEpoch, 0).UTC()

	clk := New(
		WithMonoSource(func() int64 { return monoMs }),
		WithWallSource(func() time.Time { return wallUTC }),
	)
	st := clk.SyncServer(baseEpoch)
	if st.Detected {
		t.Fatalf("expected no skew on clean sync, got %+v", st)
	}

	// Advance monotonic clock 10 minutes while child rolls Windows clock BACK by 2 hours.
	monoMs += 600_000
	wallUTC = time.Unix(baseEpoch-7200, 0).UTC()

	st = clk.CheckSkew()
	if !st.Detected {
		t.Fatalf("expected clock_skew_detected on 2h rollback, got %+v", st)
	}
	expectedTrusted := baseEpoch + 600
	if st.TrustedUTCSec != expectedTrusted {
		t.Fatalf("trusted time drifted! got %d want %d", st.TrustedUTCSec, expectedTrusted)
	}
	if clk.NowUTC().Unix() != expectedTrusted {
		t.Fatalf("NowUTC returned tampered wall time: got %d want %d", clk.NowUTC().Unix(), expectedTrusted)
	}
}

func TestMonotonicClock_IgnoresSmallNTPJitterWithin120s(t *testing.T) {
	baseEpoch := int64(1798468200)
	monoMs := int64(50_000)
	wallUTC := time.Unix(baseEpoch, 0).UTC()

	clk := New(
		WithMonoSource(func() int64 { return monoMs }),
		WithWallSource(func() time.Time { return wallUTC }),
	)
	clk.SyncServer(baseEpoch)

	// 90 seconds drift is within DefaultSkewThresholdSec (120s)
	monoMs += 10_000
	wallUTC = time.Unix(baseEpoch+10-90, 0).UTC()

	st := clk.CheckSkew()
	if st.Detected {
		t.Fatalf("expected no skew for 90s jitter <= 120s, got %+v", st)
	}
	if st.TrustedUTCSec != baseEpoch+10 {
		t.Fatalf("trusted time mismatch: got %d want %d", st.TrustedUTCSec, baseEpoch+10)
	}
}

func TestMonotonicClock_DetectsForwardJumpOver120s(t *testing.T) {
	baseEpoch := int64(1798468200)
	monoMs := int64(10_000)
	wallUTC := time.Unix(baseEpoch, 0).UTC()

	clk := New(
		WithMonoSource(func() int64 { return monoMs }),
		WithWallSource(func() time.Time { return wallUTC }),
	)
	clk.SyncServer(baseEpoch)

	// Child jumps Windows clock forward 1 day to reset daily quota!
	monoMs += 5_000
	wallUTC = time.Unix(baseEpoch+86400, 0).UTC()

	st := clk.CheckSkew()
	if !st.Detected {
		t.Fatalf("expected clock_skew_detected on +24h forward jump, got %+v", st)
	}
	if st.TrustedUTCSec != baseEpoch+5 {
		t.Fatalf("trusted time must ignore forward jump: got %d want %d", st.TrustedUTCSec, baseEpoch+5)
	}
}

func TestMonotonicClock_AntiRollbackAcrossReboot(t *testing.T) {
	baseEpoch := int64(1798468200)
	monoMs1 := int64(500_000)
	wall1 := time.Unix(baseEpoch, 0).UTC()

	clk1 := New(
		WithMonoSource(func() int64 { return monoMs1 }),
		WithWallSource(func() time.Time { return wall1 }),
	)
	clk1.SyncServer(baseEpoch)
	monoMs1 += 120_000 // +2 minutes
	snap := clk1.Snapshot()
	if snap.LastTrustedUTCEpoch != baseEpoch+120 {
		t.Fatalf("unexpected snapshot epoch: %d", snap.LastTrustedUTCEpoch)
	}

	// Simulate reboot: monotonic tick resets to 5_000ms, BIOS/OS wall clock rolled back by 3 hours!
	monoMs2 := int64(5_000)
	wall2 := time.Unix(baseEpoch-10800, 0).UTC()
	clk2 := New(
		WithMonoSource(func() int64 { return monoMs2 }),
		WithWallSource(func() time.Time { return wall2 }),
	)
	st := clk2.LoadAnchor(snap)
	if !st.Detected {
		t.Fatalf("expected rollback detection across reboot, got %+v", st)
	}
	if st.Reason != "clock_rollback_across_reboot" {
		t.Fatalf("unexpected reason: %q", st.Reason)
	}
	if clk2.NowUTC().Unix() < snap.LastTrustedUTCEpoch {
		t.Fatalf("anti-rollback violated: NowUTC=%d < persisted=%d", clk2.NowUTC().Unix(), snap.LastTrustedUTCEpoch)
	}

	// Advance monotonic time after reboot: trusted time advances strictly from persisted high-water mark.
	monoMs2 += 30_000
	if got := clk2.NowUTC().Unix(); got != snap.LastTrustedUTCEpoch+30 {
		t.Fatalf("expected trusted time to advance monotonically from anchor: got %d want %d", got, snap.LastTrustedUTCEpoch+30)
	}
}

func TestMonotonicClock_NormalRebootForward(t *testing.T) {
	baseEpoch := int64(1798468200)
	snap := PersistedAnchor{
		LastTrustedUTCEpoch: baseEpoch,
		LastBootTickMs:      900_000,
		LastWallUTCEpoch:    baseEpoch,
	}

	// Reboot 10 minutes later with intact clock.
	monoMs := int64(8_000)
	wall := time.Unix(baseEpoch+600, 0).UTC()
	clk := New(
		WithMonoSource(func() int64 { return monoMs }),
		WithWallSource(func() time.Time { return wall }),
	)
	st := clk.LoadAnchor(snap)
	if st.Detected {
		t.Fatalf("expected clean reboot forward, got %+v", st)
	}
	if clk.NowUTC().Unix() != baseEpoch+600 {
		t.Fatalf("unexpected NowUTC after normal reboot: %d", clk.NowUTC().Unix())
	}
}

func TestMonotonicClock_SyncServerLowersPoisonedHighWater_HIGH10(t *testing.T) {
	// OS wall clock poisoned to year 2099 prior to first server sync!
	poisonedFuture := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	realServerUTC := int64(1798468200) // 2026-12-28T14:30:00Z
	monoMs := int64(10_000)

	clk := New(
		WithMonoSource(func() int64 { return monoMs }),
		WithWallSource(func() time.Time { return poisonedFuture }),
	)
	// Bogus pre-2023 server epoch must be ignored.
	clk.SyncServer(100)
	if clk.NowUTC().Unix() < poisonedFuture.Unix() {
		t.Fatal("invalid server epoch < 1700000000 should be ignored")
	}

	// Authoritative server sync MUST lower highWaterUTC down to realServerUTC!
	st := clk.SyncServer(realServerUTC)
	if !st.Detected {
		t.Fatalf("expected skew detected vs 2099 wall clock, got %+v", st)
	}
	if st.TrustedUTCSec != realServerUTC {
		t.Fatalf("expected trusted UTC reset to %d, got %d", realServerUTC, st.TrustedUTCSec)
	}
	monoMs += 15_000
	if got := clk.NowUTC().Unix(); got != realServerUTC+15 {
		t.Fatalf("highWaterUTC stayed poisoned! got %d want %d", got, realServerUTC+15)
	}
}

func TestMonotonicClock_LoadAnchorDetectsSameBootJump_HIGH10(t *testing.T) {
	baseEpoch := int64(1798468200)
	snap := PersistedAnchor{
		LastTrustedUTCEpoch: baseEpoch,
		LastBootTickMs:      100_000,
		LastWallUTCEpoch:    baseEpoch,
	}

	// Same boot (+60s monotonic elapsed), but child jumped OS wall clock forward +1 day!
	monoMs := int64(160_000)
	wall := time.Unix(baseEpoch+86400, 0).UTC()
	clk := New(
		WithMonoSource(func() int64 { return monoMs }),
		WithWallSource(func() time.Time { return wall }),
	)
	st := clk.LoadAnchor(snap)
	if !st.Detected {
		t.Fatalf("expected same-boot forward jump detected, got %+v", st)
	}
	if st.TrustedUTCSec != baseEpoch+60 {
		t.Fatalf("expected trusted UTC derived from same-boot monotonic delta (%d), got %d", baseEpoch+60, st.TrustedUTCSec)
	}
	if clk.NowUTC().Unix() != baseEpoch+60 {
		t.Fatalf("NowUTC accepted same-boot jump! got %d want %d", clk.NowUTC().Unix(), baseEpoch+60)
	}
}
