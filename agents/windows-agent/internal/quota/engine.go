// SPDX-License-Identifier: MIT
// Copyright (c) 2026 TechshareVN

// Package quota implements the deterministic Parental Policy Evaluator matching
// app/parental/policy_engine.py 100% (verified against tests/fixtures/policy_vectors.json).
package quota

import (
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // Embed IANA tzdata so Asia/Ho_Chi_Minh works cleanly on Windows with CGO_ENABLED=0.
)

const DefaultTimezone = "Asia/Ho_Chi_Minh"

// EntertainmentServices mirrors app/parental/models.py ENTERTAINMENT_SERVICES.
var EntertainmentServices = []string{
	"youtube",
	"tiktok",
	"roblox",
	"facebook",
	"instagram",
	"discord",
	"twitch",
	"netflix",
	"epic_games",
	"steam",
}

var vnFallbackTZ = time.FixedZone("Asia/Ho_Chi_Minh", 7*3600)

// ChildState represents the child's manual lock/mode override fields.
type ChildState struct {
	ID              string `json:"id"`
	IsPaused        bool   `json:"is_paused"`
	PauseUntil      string `json:"pause_until,omitempty"`
	ManualMode      string `json:"manual_mode"`
	ManualModeUntil string `json:"manual_mode_until,omitempty"`
}

// Policy represents a child's parental policy rules.
// Pointer fields distinguish omitted defaults from explicit zero/false values identically to Python.
type Policy struct {
	ID                  string   `json:"id,omitempty"`
	Name                string   `json:"name,omitempty"`
	Version             int64    `json:"version,omitempty"`
	DailyLimitMinutes   *int     `json:"daily_limit_minutes,omitempty"`
	WeekendLimitMinutes *int     `json:"weekend_limit_minutes,omitempty"`
	SchoolDaysMask      string   `json:"school_days_mask,omitempty"`
	SafeSearch          *bool    `json:"safe_search,omitempty"`
	AdultFilter         *bool    `json:"adult_filter,omitempty"`
	BlockedServices     []string `json:"blocked_services,omitempty"`
	BlockedApps         []string `json:"blocked_apps,omitempty"`
	AllowedAppsAlways   []string `json:"allowed_apps_always,omitempty"`
	WarnBeforeMinutes   int      `json:"warn_before_minutes,omitempty"`
	OfflineGraceMinutes int      `json:"offline_grace_minutes,omitempty"`
	EnforcementMode     string   `json:"enforcement_mode,omitempty"`
}

// Schedule represents a recurring time window (supports midnight-crossing ranges like 21:30 -> 06:30).
type Schedule struct {
	ID        string `json:"id,omitempty"`
	Label     string `json:"label"`
	Kind      string `json:"kind"`
	DaysMask  string `json:"days_mask"`
	StartHHMM string `json:"start_hhmm"`
	EndHHMM   string `json:"end_hhmm"`
	Action    string `json:"action"`
	Enabled   *bool  `json:"enabled,omitempty"`
}

// EvaluationInput bundles all inputs for Evaluate.
type EvaluationInput struct {
	Child        ChildState
	Policy       *Policy
	Schedules    []Schedule
	UsedSeconds  int
	StudySeconds int
	BonusMinutes int
	NowUTC       time.Time
	Timezone     string
}

// Evaluation is the deterministic output matching Python PolicyEvaluation.
type Evaluation struct {
	ChildID             string   `json:"child_id"`
	DateLocal           string   `json:"date_local"`
	LocalTimeHHMM       string   `json:"local_time_hhmm"`
	EffectiveMode       string   `json:"effective_mode"` // locked | sleep | quota_exceeded | study | free
	NetworkAction       string   `json:"network_action"` // block_all | block_entertainment | allow_only_study | allow
	ReasonVI            string   `json:"reason_vi"`
	UsedSeconds         int      `json:"used_seconds"`
	StudySeconds        int      `json:"study_seconds"`
	BonusMinutes        int      `json:"bonus_minutes"`
	LimitSeconds        int      `json:"limit_seconds"`
	RemainingSeconds    int      `json:"remaining_seconds"`
	BlockedServices     []string `json:"blocked_services"`
	ActiveScheduleLabel string   `json:"active_schedule_label"`
	SafeSearch          bool     `json:"safe_search"`
	AdultFilter         bool     `json:"adult_filter"`
}

// IntPtr returns a pointer to v (convenience helper for constructing Policy values).
func IntPtr(v int) *int { return &v }

// BoolPtr returns a pointer to v (convenience helper for constructing Policy/Schedule values).
func BoolPtr(v bool) *bool { return &v }

// ResolveTimezone loads an IANA timezone with safe UTC+7 fallback for Vietnam/SEA timezones.
func ResolveTimezone(tzName string) *time.Location {
	cleaned := strings.TrimSpace(tzName)
	if cleaned == "" {
		cleaned = DefaultTimezone
	}
	if loc, err := time.LoadLocation(cleaned); err == nil && loc != nil {
		return loc
	}
	switch cleaned {
	case "Asia/Ho_Chi_Minh", "Asia/Saigon", "Asia/Bangkok", "Asia/Jakarta":
		return vnFallbackTZ
	default:
		return time.UTC
	}
}

// ParseUTCISO parses an RFC3339 / ISO-8601 UTC timestamp string.
func ParseUTCISO(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
	}
	for _, layout := range layouts {
		if parsed, err := time.Parse(layout, s); err == nil {
			return parsed.UTC(), true
		}
	}
	return time.Time{}, false
}

// LocalDateString returns YYYY-MM-DD in the specified timezone.
func LocalDateString(nowUTC time.Time, tzName string) string {
	if nowUTC.IsZero() {
		nowUTC = time.Now().UTC()
	}
	return nowUTC.UTC().In(ResolveTimezone(tzName)).Format("2006-01-02")
}

// ScheduleMatchesLocal reports whether schedule matches localDt (ISO weekday 1=Mon..7=Sun),
// supporting midnight-crossing ranges such as 21:30 -> 06:30.
func ScheduleMatchesLocal(sch Schedule, localDt time.Time) bool {
	if sch.Enabled != nil && !*sch.Enabled {
		return false
	}
	mask := strings.TrimSpace(sch.DaysMask)
	if mask == "" {
		mask = "1,2,3,4,5,6,7"
	}
	days := parseDaysMask(mask)
	if len(days) == 0 {
		return false
	}

	startMin, okStart := hhmmToMinutes(sch.StartHHMM)
	if !okStart {
		startMin = 0
	}
	endMin, okEnd := hhmmToMinutes(sch.EndHHMM)
	if !okEnd {
		endMin = 0
	}

	nowMin := localDt.Hour()*60 + localDt.Minute()
	todayWD := isoWeekday(localDt)
	yesterdayWD := todayWD - 1
	if todayWD == 1 {
		yesterdayWD = 7
	}

	if startMin == endMin {
		return days[todayWD]
	}
	if startMin < endMin {
		return days[todayWD] && startMin <= nowMin && nowMin < endMin
	}
	// Midnight-crossing window: [startMin, 24:00) on todayWD OR [00:00, endMin) on yesterdayWD.
	if nowMin >= startMin {
		return days[todayWD]
	}
	if nowMin < endMin {
		return days[yesterdayWD]
	}
	return false
}

// Evaluate computes the effective parental mode following exact deterministic precedence:
//  1. Manual hard lock / active pause
//  2. Active manual temporary unlock (free) / manual sleep
//  3. Automatic sleep / bedtime / downtime schedule (block_all)
//  4. Daily quota exhausted (shared across all child endpoints, including bonus_minutes)
//  5. Manual or automatic study_focus schedule (block_entertainment / allow_only_study)
//  6. Free mode (base policy blocked_services only)
func Evaluate(in EvaluationInput) Evaluation {
	now := in.NowUTC.UTC()
	if in.NowUTC.IsZero() {
		now = time.Now().UTC()
	}
	tz := ResolveTimezone(in.Timezone)
	localDt := now.In(tz)
	dateLocal := localDt.Format("2006-01-02")
	hhmm := localDt.Format("15:04")

	pol := Policy{}
	if in.Policy != nil {
		pol = *in.Policy
	}

	baseBlocked := append([]string(nil), pol.BlockedServices...)
	safeSearch := true
	if pol.SafeSearch != nil {
		safeSearch = *pol.SafeSearch
	}
	adultFilter := true
	if pol.AdultFilter != nil {
		adultFilter = *pol.AdultFilter
	}

	schoolMask := strings.TrimSpace(pol.SchoolDaysMask)
	if schoolMask == "" {
		schoolMask = "1,2,3,4,5"
	}
	schoolDays := parseDaysMask(schoolMask)
	isSchoolDay := schoolDays[isoWeekday(localDt)]

	dailyMin := 60
	if pol.DailyLimitMinutes != nil {
		dailyMin = *pol.DailyLimitMinutes
	}
	weekendMin := maxInt(dailyMin, 120)
	if pol.WeekendLimitMinutes != nil {
		weekendMin = *pol.WeekendLimitMinutes
	}

	baseLimitMin := weekendMin
	if isSchoolDay {
		baseLimitMin = dailyMin
	}
	bonusMin := maxInt(0, in.BonusMinutes)
	limitSec := 0
	if baseLimitMin > 0 {
		limitSec = (baseLimitMin + bonusMin) * 60
	}
	usedSec := maxInt(0, in.UsedSeconds)
	studySec := maxInt(0, in.StudySeconds)
	remainingSec := -1
	if limitSec > 0 {
		remainingSec = maxInt(0, limitSec-usedSec)
	}

	mergeEntertainment := func() []string {
		merged := append([]string(nil), baseBlocked...)
		seen := make(map[string]struct{}, len(merged)+len(EntertainmentServices))
		for _, s := range merged {
			seen[s] = struct{}{}
		}
		for _, svc := range EntertainmentServices {
			if _, ok := seen[svc]; !ok {
				merged = append(merged, svc)
				seen[svc] = struct{}{}
			}
		}
		return merged
	}

	// 1. Manual pause / hard lock check.
	isPaused := in.Child.IsPaused
	if isPaused {
		if pauseUntil, ok := ParseUTCISO(in.Child.PauseUntil); ok && !pauseUntil.After(now) {
			isPaused = false
		}
	}

	manualMode := strings.ToLower(strings.TrimSpace(in.Child.ManualMode))
	if manualMode != "" {
		if manualUntil, ok := ParseUTCISO(in.Child.ManualModeUntil); ok && !manualUntil.After(now) {
			manualMode = ""
		}
	}

	if isPaused || manualMode == "locked" {
		return Evaluation{
			ChildID:          in.Child.ID,
			DateLocal:        dateLocal,
			LocalTimeHHMM:    hhmm,
			EffectiveMode:    "locked",
			NetworkAction:    "block_all",
			ReasonVI:         "Phụ huynh đang khóa tạm toàn bộ thiết bị.",
			UsedSeconds:      usedSec,
			StudySeconds:     studySec,
			BonusMinutes:     bonusMin,
			LimitSeconds:     limitSec,
			RemainingSeconds: remainingSec,
			BlockedServices:  mergeEntertainment(),
			SafeSearch:       safeSearch,
			AdultFilter:      adultFilter,
		}
	}

	// 2. Manual temporary overrides explicitly toggled by parent (free / sleep).
	// Note (CRIT-01): manual_mode="study" is evaluated at #5 below bedtime and quota_exceeded
	// so Study Mode can NEVER bypass sleep schedules or exhausted daily quotas.
	switch manualMode {
	case "free":
		return Evaluation{
			ChildID:          in.Child.ID,
			DateLocal:        dateLocal,
			LocalTimeHHMM:    hhmm,
			EffectiveMode:    "free",
			NetworkAction:    "allow",
			ReasonVI:         "Phụ huynh đang mở khóa tạm thời.",
			UsedSeconds:      usedSec,
			StudySeconds:     studySec,
			BonusMinutes:     bonusMin,
			LimitSeconds:     limitSec,
			RemainingSeconds: remainingSec,
			BlockedServices:  baseBlocked,
			SafeSearch:       safeSearch,
			AdultFilter:      adultFilter,
		}
	case "sleep":
		return Evaluation{
			ChildID:             in.Child.ID,
			DateLocal:           dateLocal,
			LocalTimeHHMM:       hhmm,
			EffectiveMode:       "sleep",
			NetworkAction:       "block_all",
			ReasonVI:            "Phụ huynh đang bật Chế độ Giờ ngủ.",
			UsedSeconds:         usedSec,
			StudySeconds:        studySec,
			BonusMinutes:        bonusMin,
			LimitSeconds:        limitSec,
			RemainingSeconds:    remainingSec,
			BlockedServices:     mergeEntertainment(),
			ActiveScheduleLabel: "Chế độ Giờ ngủ",
			SafeSearch:          safeSearch,
			AdultFilter:         adultFilter,
		}
	}

	// Collect matching automatic schedules.
	var activeBlockAll *Schedule
	var activeStudy *Schedule
	for i := range in.Schedules {
		sch := in.Schedules[i]
		if !ScheduleMatchesLocal(sch, localDt) {
			continue
		}
		if sch.Action == "block_all" || sch.Kind == "bedtime" || sch.Kind == "downtime" {
			if activeBlockAll == nil {
				sCopy := sch
				activeBlockAll = &sCopy
			}
		} else if sch.Action == "block_entertainment" || sch.Action == "allow_only_study" || sch.Kind == "study_focus" {
			if activeStudy == nil {
				sCopy := sch
				activeStudy = &sCopy
			}
		}
	}

	// 3. Automatic Sleep / Bedtime schedule.
	if activeBlockAll != nil {
		label := activeBlockAll.Label
		if label == "" {
			label = "Giờ ngủ"
		}
		return Evaluation{
			ChildID:             in.Child.ID,
			DateLocal:           dateLocal,
			LocalTimeHHMM:       hhmm,
			EffectiveMode:       "sleep",
			NetworkAction:       "block_all",
			ReasonVI:            "Đang trong khung " + label + ".",
			UsedSeconds:         usedSec,
			StudySeconds:        studySec,
			BonusMinutes:        bonusMin,
			LimitSeconds:        limitSec,
			RemainingSeconds:    remainingSec,
			BlockedServices:     mergeEntertainment(),
			ActiveScheduleLabel: label,
			SafeSearch:          safeSearch,
			AdultFilter:         adultFilter,
		}
	}

	// 4. Daily quota exhausted.
	if limitSec > 0 && usedSec >= limitSec {
		return Evaluation{
			ChildID:          in.Child.ID,
			DateLocal:        dateLocal,
			LocalTimeHHMM:    hhmm,
			EffectiveMode:    "quota_exceeded",
			NetworkAction:    "block_entertainment",
			ReasonVI:         "Đã dùng hết thời lượng cho phép hôm nay.",
			UsedSeconds:      usedSec,
			StudySeconds:     studySec,
			BonusMinutes:     bonusMin,
			LimitSeconds:     limitSec,
			RemainingSeconds: 0,
			BlockedServices:  mergeEntertainment(),
			SafeSearch:       safeSearch,
			AdultFilter:      adultFilter,
		}
	}

	// 5. Manual or Automatic Study Focus schedule.
	if manualMode == "study" {
		return Evaluation{
			ChildID:             in.Child.ID,
			DateLocal:           dateLocal,
			LocalTimeHHMM:       hhmm,
			EffectiveMode:       "study",
			NetworkAction:       "block_entertainment",
			ReasonVI:            "Phụ huynh đang bật Chế độ Giờ học — tạm chặn YouTube, TikTok và game.",
			UsedSeconds:         usedSec,
			StudySeconds:        studySec,
			BonusMinutes:        bonusMin,
			LimitSeconds:        limitSec,
			RemainingSeconds:    remainingSec,
			BlockedServices:     mergeEntertainment(),
			ActiveScheduleLabel: "Chế độ Giờ học",
			SafeSearch:          safeSearch,
			AdultFilter:         adultFilter,
		}
	}
	if activeStudy != nil {
		label := activeStudy.Label
		if label == "" {
			label = "Giờ học"
		}
		action := activeStudy.Action
		if action != "block_entertainment" && action != "allow_only_study" {
			action = "block_entertainment"
		}
		return Evaluation{
			ChildID:             in.Child.ID,
			DateLocal:           dateLocal,
			LocalTimeHHMM:       hhmm,
			EffectiveMode:       "study",
			NetworkAction:       action,
			ReasonVI:            "Đang bật " + label + " — tạm chặn YouTube, TikTok và game.",
			UsedSeconds:         usedSec,
			StudySeconds:        studySec,
			BonusMinutes:        bonusMin,
			LimitSeconds:        limitSec,
			RemainingSeconds:    remainingSec,
			BlockedServices:     mergeEntertainment(),
			ActiveScheduleLabel: label,
			SafeSearch:          safeSearch,
			AdultFilter:         adultFilter,
		}
	}

	// 6. Free mode.
	return Evaluation{
		ChildID:          in.Child.ID,
		DateLocal:        dateLocal,
		LocalTimeHHMM:    hhmm,
		EffectiveMode:    "free",
		NetworkAction:    "allow",
		ReasonVI:         "Đang trong thời gian sử dụng bình thường.",
		UsedSeconds:      usedSec,
		StudySeconds:     studySec,
		BonusMinutes:     bonusMin,
		LimitSeconds:     limitSec,
		RemainingSeconds: remainingSec,
		BlockedServices:  baseBlocked,
		SafeSearch:       safeSearch,
		AdultFilter:      adultFilter,
	}
}

func isoWeekday(t time.Time) int {
	wd := int(t.Weekday())
	if wd == 0 {
		return 7
	}
	return wd
}

func hhmmToMinutes(hhmm string) (int, bool) {
	parts := strings.SplitN(strings.TrimSpace(hhmm), ":", 2)
	if len(parts) != 2 {
		return 0, false
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return 0, false
	}
	return h*60 + m, true
}

func parseDaysMask(mask string) map[int]bool {
	out := make(map[int]bool, 7)
	for _, tok := range strings.Split(mask, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		n, err := strconv.Atoi(tok)
		if err == nil && n >= 1 && n <= 7 {
			out[n] = true
		}
	}
	return out
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
