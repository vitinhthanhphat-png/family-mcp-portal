# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pure deterministic Parental Policy Engine (timezone-aware Asia/Ho_Chi_Minh)."""

from __future__ import annotations

import datetime as dt
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from app.parental.models import ENTERTAINMENT_SERVICES, PolicyEvaluation

_VN_FALLBACK_TZ = dt.timezone(dt.timedelta(hours=7))


def resolve_timezone(tz_name: str = "Asia/Ho_Chi_Minh") -> dt.tzinfo:
    """Load IANA ZoneInfo with safe UTC+7 fallback on minimal Windows environments."""
    cleaned = (tz_name or "Asia/Ho_Chi_Minh").strip()
    try:
        return ZoneInfo(cleaned)
    except ZoneInfoNotFoundError:
        if cleaned in ("Asia/Ho_Chi_Minh", "Asia/Saigon", "Asia/Bangkok", "Asia/Jakarta"):
            return _VN_FALLBACK_TZ
        return dt.timezone.utc


def parse_utc_iso(raw: str | None) -> dt.datetime | None:
    s = (raw or "").strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def _hhmm_to_minutes(hhmm: str) -> int:
    h_str, m_str = hhmm.split(":", 1)
    return int(h_str) * 60 + int(m_str)


def _parse_days(mask: str) -> set[int]:
    out: set[int] = set()
    for token in (mask or "").split(","):
        token = token.strip()
        if token.isdigit():
            n = int(token)
            if 1 <= n <= 7:
                out.add(n)
    return out


def schedule_matches_local(schedule: dict[str, Any], local_dt: dt.datetime) -> bool:
    """
    Determine whether a schedule matches `local_dt` (supporting midnight-crossing ranges like 21:30 -> 06:30).
    ISO weekday: 1=Mon .. 7=Sun.
    """
    if not schedule.get("enabled", True):
        return False
    days = _parse_days(str(schedule.get("days_mask") or "1,2,3,4,5,6,7"))
    if not days:
        return False

    start_min = _hhmm_to_minutes(str(schedule.get("start_hhmm") or "00:00"))
    end_min = _hhmm_to_minutes(str(schedule.get("end_hhmm") or "00:00"))
    now_min = local_dt.hour * 60 + local_dt.minute
    today_wd = local_dt.isoweekday()
    yesterday_wd = 7 if today_wd == 1 else today_wd - 1

    if start_min == end_min:
        return today_wd in days
    if start_min < end_min:
        return (today_wd in days) and (start_min <= now_min < end_min)
    # Midnight-crossing window: [start_min, 24:00) on today_wd OR [00:00, end_min) on yesterday_wd
    if now_min >= start_min:
        return today_wd in days
    if now_min < end_min:
        return yesterday_wd in days
    return False


def local_date_str(now_utc: dt.datetime | None = None, tz_name: str = "Asia/Ho_Chi_Minh") -> str:
    now = now_utc.astimezone(dt.timezone.utc) if now_utc else dt.datetime.now(dt.timezone.utc)
    return now.astimezone(resolve_timezone(tz_name)).date().isoformat()


def evaluate_child_policy(
    *,
    child: dict[str, Any],
    policy: dict[str, Any] | None,
    schedules: list[dict[str, Any]],
    used_seconds: int = 0,
    study_seconds: int = 0,
    bonus_minutes: int = 0,
    now_utc: dt.datetime | None = None,
    tz_name: str = "Asia/Ho_Chi_Minh",
) -> PolicyEvaluation:
    """
    Evaluate effective parental state using strict deterministic precedence:
      1. Manual hard lock / child paused (active)
      2. Active manual temporary unlock (free until expiry)
      3. Manual sleep mode OR active sleep/bedtime/downtime schedule (block_all)
      4. Daily quota exhausted (shared across all child endpoints, accounting for bonus_minutes)
      5. Manual study mode OR active study_focus schedule (block_entertainment / allow_only_study)
      6. Free mode (base policy blocked_services only)
    """
    now = now_utc.astimezone(dt.timezone.utc) if now_utc else dt.datetime.now(dt.timezone.utc)
    tz = resolve_timezone(tz_name)
    local_dt = now.astimezone(tz)
    date_local = local_dt.date().isoformat()
    hhmm = local_dt.strftime("%H:%M")

    pol = policy or {}
    base_blocked = list(pol.get("blocked_services") or [])
    safe_search = bool(pol.get("safe_search", True))
    adult_filter = bool(pol.get("adult_filter", True))

    school_days = _parse_days(str(pol.get("school_days_mask") or "1,2,3,4,5"))
    is_school_day = local_dt.isoweekday() in school_days
    daily_min = int(pol.get("daily_limit_minutes", 60))
    weekend_min = int(pol.get("weekend_limit_minutes", max(daily_min, 120)))
    base_limit_min = daily_min if is_school_day else weekend_min
    bonus_min = max(0, int(bonus_minutes))
    limit_sec = (base_limit_min + bonus_min) * 60 if base_limit_min > 0 else 0
    used_sec = max(0, int(used_seconds))
    study_sec = max(0, int(study_seconds))
    remaining_sec = max(0, limit_sec - used_sec) if limit_sec > 0 else -1

    def _merge_entertainment() -> list[str]:
        merged = list(base_blocked)
        for svc in ENTERTAINMENT_SERVICES:
            if svc not in merged:
                merged.append(svc)
        return merged

    # 1. Manual pause / hard lock check
    pause_until = parse_utc_iso(child.get("pause_until"))
    is_paused = bool(child.get("is_paused", False))
    if is_paused and pause_until is not None and pause_until <= now:
        is_paused = False

    manual_mode = str(child.get("manual_mode") or "").strip().lower()
    manual_until = parse_utc_iso(child.get("manual_mode_until"))
    if manual_mode and manual_until is not None and manual_until <= now:
        manual_mode = ""

    if is_paused or manual_mode == "locked":
        return PolicyEvaluation(
            child_id=str(child.get("id") or ""),
            date_local=date_local,
            local_time_hhmm=hhmm,
            effective_mode="locked",
            network_action="block_all",
            reason_vi="Phụ huynh đang khóa tạm toàn bộ thiết bị.",
            used_seconds=used_sec,
            study_seconds=study_sec,
            bonus_minutes=bonus_min,
            limit_seconds=limit_sec,
            remaining_seconds=remaining_sec,
            blocked_services=_merge_entertainment(),
            safe_search=safe_search,
            adult_filter=adult_filter,
        )

    # 2. Manual temporary overrides explicitly toggled by parent (free / sleep / study)
    if manual_mode == "free":
        return PolicyEvaluation(
            child_id=str(child.get("id") or ""),
            date_local=date_local,
            local_time_hhmm=hhmm,
            effective_mode="free",
            network_action="allow",
            reason_vi="Phụ huynh đang mở khóa tạm thời.",
            used_seconds=used_sec,
            study_seconds=study_sec,
            bonus_minutes=bonus_min,
            limit_seconds=limit_sec,
            remaining_seconds=remaining_sec,
            blocked_services=base_blocked,
            safe_search=safe_search,
            adult_filter=adult_filter,
        )

    if manual_mode == "sleep":
        return PolicyEvaluation(
            child_id=str(child.get("id") or ""),
            date_local=date_local,
            local_time_hhmm=hhmm,
            effective_mode="sleep",
            network_action="block_all",
            reason_vi="Phụ huynh đang bật Chế độ Giờ ngủ.",
            used_seconds=used_sec,
            study_seconds=study_sec,
            bonus_minutes=bonus_min,
            limit_seconds=limit_sec,
            remaining_seconds=remaining_sec,
            blocked_services=_merge_entertainment(),
            active_schedule_label="Chế độ Giờ ngủ",
            safe_search=safe_search,
            adult_filter=adult_filter,
        )

    if manual_mode == "study":
        return PolicyEvaluation(
            child_id=str(child.get("id") or ""),
            date_local=date_local,
            local_time_hhmm=hhmm,
            effective_mode="study",
            network_action="block_entertainment",
            reason_vi="Phụ huynh đang bật Chế độ Giờ học — tạm chặn YouTube, TikTok và game.",
            used_seconds=used_sec,
            study_seconds=study_sec,
            bonus_minutes=bonus_min,
            limit_seconds=limit_sec,
            remaining_seconds=remaining_sec,
            blocked_services=_merge_entertainment(),
            active_schedule_label="Chế độ Giờ học",
            safe_search=safe_search,
            adult_filter=adult_filter,
        )

    # Collect matching automatic schedules
    active_block_all: dict[str, Any] | None = None
    active_study: dict[str, Any] | None = None
    for sch in schedules:
        if not schedule_matches_local(sch, local_dt):
            continue
        action = str(sch.get("action") or "")
        kind = str(sch.get("kind") or "")
        if action == "block_all" or kind in ("bedtime", "downtime"):
            if active_block_all is None:
                active_block_all = sch
        elif action in ("block_entertainment", "allow_only_study") or kind == "study_focus":
            if active_study is None:
                active_study = sch

    # 3. Automatic Sleep / Bedtime schedule
    if active_block_all is not None:
        label = str(active_block_all.get("label") or "Giờ ngủ")
        return PolicyEvaluation(
            child_id=str(child.get("id") or ""),
            date_local=date_local,
            local_time_hhmm=hhmm,
            effective_mode="sleep",
            network_action="block_all",
            reason_vi=f"Đang trong khung {label}.",
            used_seconds=used_sec,
            study_seconds=study_sec,
            bonus_minutes=bonus_min,
            limit_seconds=limit_sec,
            remaining_seconds=remaining_sec,
            blocked_services=_merge_entertainment(),
            active_schedule_label=label,
            safe_search=safe_search,
            adult_filter=adult_filter,
        )

    # 4. Daily quota exhausted (shared across all endpoints of the child)
    if limit_sec > 0 and used_sec >= limit_sec:
        return PolicyEvaluation(
            child_id=str(child.get("id") or ""),
            date_local=date_local,
            local_time_hhmm=hhmm,
            effective_mode="quota_exceeded",
            network_action="block_entertainment",
            reason_vi="Đã dùng hết thời lượng cho phép hôm nay.",
            used_seconds=used_sec,
            study_seconds=study_sec,
            bonus_minutes=bonus_min,
            limit_seconds=limit_sec,
            remaining_seconds=0,
            blocked_services=_merge_entertainment(),
            safe_search=safe_search,
            adult_filter=adult_filter,
        )

    # 5. Automatic Study Focus schedule
    if active_study is not None:
        label = str(active_study.get("label") or "Giờ học")
        action = str(active_study.get("action") or "block_entertainment")
        if action not in ("block_entertainment", "allow_only_study"):
            action = "block_entertainment"
        return PolicyEvaluation(
            child_id=str(child.get("id") or ""),
            date_local=date_local,
            local_time_hhmm=hhmm,
            effective_mode="study",
            network_action=action,
            reason_vi=f"Đang bật {label} — tạm chặn YouTube, TikTok và game.",
            used_seconds=used_sec,
            study_seconds=study_sec,
            bonus_minutes=bonus_min,
            limit_seconds=limit_sec,
            remaining_seconds=remaining_sec,
            blocked_services=_merge_entertainment(),
            active_schedule_label=label,
            safe_search=safe_search,
            adult_filter=adult_filter,
        )

    # 6. Free mode
    return PolicyEvaluation(
        child_id=str(child.get("id") or ""),
        date_local=date_local,
        local_time_hhmm=hhmm,
        effective_mode="free",
        network_action="allow",
        reason_vi="Đang trong thời gian sử dụng bình thường.",
        used_seconds=used_sec,
        study_seconds=study_sec,
        bonus_minutes=bonus_min,
        limit_seconds=limit_sec,
        remaining_seconds=remaining_sec,
        blocked_services=base_blocked,
        safe_search=safe_search,
        adult_filter=adult_filter,
    )
