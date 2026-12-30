// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

package quota

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type goldenFixture struct {
	Version  int            `json:"version"`
	Timezone string         `json:"timezone"`
	Vectors  []goldenVector `json:"vectors"`
}

type goldenVector struct {
	Name              string     `json:"name"`
	NowUTC            string     `json:"now_utc"`
	Child             ChildState `json:"child"`
	Policy            Policy     `json:"policy"`
	Schedules         []Schedule `json:"schedules"`
	UsedSeconds       int        `json:"used_seconds"`
	BonusMinutes      int        `json:"bonus_minutes"`
	ExpectedMode      string     `json:"expected_mode"`
	ExpectedNetwork   string     `json:"expected_network"`
	ExpectedDateLocal string     `json:"expected_date_local"`
}

// TestGoldenPolicyVectors loads the shared Python/Go/Kotlin fixture directly from
// ../../../tests/fixtures/policy_vectors.json and asserts 10/10 exact parity.
func TestGoldenPolicyVectors(t *testing.T) {
	fixturePath := filepath.Join("..", "..", "..", "..", "tests", "fixtures", "policy_vectors.json")
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("failed to read golden fixture %s: %v", fixturePath, err)
	}

	var fix goldenFixture
	if err := json.Unmarshal(raw, &fix); err != nil {
		t.Fatalf("failed to parse golden fixture: %v", err)
	}
	if len(fix.Vectors) < 10 {
		t.Fatalf("expected at least 10 golden vectors, got %d", len(fix.Vectors))
	}

	for _, vec := range fix.Vectors {
		vec := vec
		t.Run(vec.Name, func(t *testing.T) {
			nowUTC, ok := ParseUTCISO(vec.NowUTC)
			if !ok {
				t.Fatalf("invalid now_utc %q", vec.NowUTC)
			}
			polCopy := vec.Policy
			res := Evaluate(EvaluationInput{
				Child:        vec.Child,
				Policy:       &polCopy,
				Schedules:    vec.Schedules,
				UsedSeconds:  vec.UsedSeconds,
				BonusMinutes: vec.BonusMinutes,
				NowUTC:       nowUTC,
				Timezone:     fix.Timezone,
			})
			if res.EffectiveMode != vec.ExpectedMode {
				t.Errorf("effective_mode mismatch: got %q want %q", res.EffectiveMode, vec.ExpectedMode)
			}
			if res.NetworkAction != vec.ExpectedNetwork {
				t.Errorf("network_action mismatch: got %q want %q", res.NetworkAction, vec.ExpectedNetwork)
			}
			if res.DateLocal != vec.ExpectedDateLocal {
				t.Errorf("date_local mismatch: got %q want %q", res.DateLocal, vec.ExpectedDateLocal)
			}
		})
	}
}

func TestEvaluate_ManualOverridesAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 28, 15, 0, 0, 0, time.UTC) // 22:00 VN (inside bedtime)
	bedtime := []Schedule{
		{
			Label:     "Giờ ngủ",
			Kind:      "bedtime",
			DaysMask:  "1,2,3,4,5,6,7",
			StartHHMM: "21:30",
			EndHHMM:   "06:30",
			Action:    "block_all",
			Enabled:   BoolPtr(true),
		},
	}

	// Expired pause_until should fall through to bedtime sleep.
	resExpired := Evaluate(EvaluationInput{
		Child: ChildState{
			ID:         "chd_1",
			IsPaused:   true,
			PauseUntil: "2026-12-28T14:59:00Z",
		},
		Policy:    &Policy{DailyLimitMinutes: IntPtr(60)},
		Schedules: bedtime,
		NowUTC:    now,
		Timezone:  DefaultTimezone,
	})
	if resExpired.EffectiveMode != "sleep" {
		t.Fatalf("expected expired pause to fall back to sleep, got %q", resExpired.EffectiveMode)
	}

	// Active manual_mode="free" overrides bedtime schedule.
	resManualFree := Evaluate(EvaluationInput{
		Child: ChildState{
			ID:              "chd_1",
			ManualMode:      "free",
			ManualModeUntil: "2026-12-28T16:00:00Z",
		},
		Policy:    &Policy{DailyLimitMinutes: IntPtr(60)},
		Schedules: bedtime,
		NowUTC:    now,
		Timezone:  DefaultTimezone,
	})
	if resManualFree.EffectiveMode != "free" || resManualFree.NetworkAction != "allow" {
		t.Fatalf("expected active manual free override, got %+v", resManualFree)
	}

	// Unlimited daily_limit_minutes=0 yields remaining_seconds=-1 and free mode.
	resUnlimited := Evaluate(EvaluationInput{
		Child:       ChildState{ID: "chd_1"},
		Policy:      &Policy{DailyLimitMinutes: IntPtr(0), WeekendLimitMinutes: IntPtr(0)},
		UsedSeconds: 99999,
		NowUTC:      time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC),
		Timezone:    DefaultTimezone,
	})
	if resUnlimited.EffectiveMode != "free" || resUnlimited.RemainingSeconds != -1 {
		t.Fatalf("expected unlimited policy to remain free (-1), got mode=%q rem=%d", resUnlimited.EffectiveMode, resUnlimited.RemainingSeconds)
	}
}

func TestEvaluate_ManualStudyPrecedence_CRIT01(t *testing.T) {
	bedtime := []Schedule{
		{
			Label:     "Giờ ngủ",
			Kind:      "bedtime",
			DaysMask:  "1,2,3,4,5,6,7",
			StartHHMM: "21:30",
			EndHHMM:   "06:30",
			Action:    "block_all",
			Enabled:   BoolPtr(true),
		},
	}

	// 1. manual_mode="study" MUST NOT bypass active bedtime schedule (sleep wins).
	nowBedtime := time.Date(2026, 12, 28, 15, 0, 0, 0, time.UTC) // 22:00 VN
	resBedtime := Evaluate(EvaluationInput{
		Child: ChildState{
			ID:              "chd_1",
			ManualMode:      "study",
			ManualModeUntil: "2026-12-28T16:00:00Z",
		},
		Policy:      &Policy{DailyLimitMinutes: IntPtr(60), SchoolDaysMask: "1,2,3,4,5"},
		Schedules:   bedtime,
		UsedSeconds: 300,
		NowUTC:      nowBedtime,
		Timezone:    DefaultTimezone,
	})
	if resBedtime.EffectiveMode != "sleep" || resBedtime.NetworkAction != "block_all" {
		t.Fatalf("CRIT-01: bedtime must beat manual_mode=study, got %+v", resBedtime)
	}

	// 2. manual_mode="study" MUST NOT bypass exhausted daily quota (quota_exceeded wins).
	nowDaytime := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC) // 17:00 VN (school day)
	resQuota := Evaluate(EvaluationInput{
		Child: ChildState{
			ID:              "chd_1",
			ManualMode:      "study",
			ManualModeUntil: "2026-12-28T12:00:00Z",
		},
		Policy:      &Policy{DailyLimitMinutes: IntPtr(60), SchoolDaysMask: "1,2,3,4,5"},
		Schedules:   bedtime,
		UsedSeconds: 3600,
		NowUTC:      nowDaytime,
		Timezone:    DefaultTimezone,
	})
	if resQuota.EffectiveMode != "quota_exceeded" || resQuota.NetworkAction != "block_entertainment" {
		t.Fatalf("CRIT-01: quota_exceeded must beat manual_mode=study, got %+v", resQuota)
	}

	// 3. manual_mode="study" applies when outside bedtime and within daily quota.
	resStudy := Evaluate(EvaluationInput{
		Child: ChildState{
			ID:              "chd_1",
			ManualMode:      "study",
			ManualModeUntil: "2026-12-28T12:00:00Z",
		},
		Policy:      &Policy{DailyLimitMinutes: IntPtr(60), SchoolDaysMask: "1,2,3,4,5"},
		Schedules:   bedtime,
		UsedSeconds: 600,
		NowUTC:      nowDaytime,
		Timezone:    DefaultTimezone,
	})
	if resStudy.EffectiveMode != "study" || resStudy.NetworkAction != "block_entertainment" {
		t.Fatalf("expected manual_mode=study during free time, got %+v", resStudy)
	}
}
