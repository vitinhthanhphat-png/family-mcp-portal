# SPDX-License-Identifier: AGPL-3.0-or-later
"""Domain constants, schemas, and validation helpers for Family Parental Control."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

# Hard DoS bounds (SEC-11 / SEC-24)
MAX_CHILD_PROFILES = 20
MAX_MANAGED_ENDPOINTS = 100
MAX_PARENTAL_POLICIES = 50
MAX_POLICY_SCHEDULES = 300
MAX_SCHEDULES_PER_POLICY = 16
MAX_PAIRING_CODES = 50
MAX_TIME_REQUESTS = 500
MAX_PENDING_TIME_REQUESTS = 100
MAX_PARENTAL_EVENTS = 2000
MAX_USAGE_ROWS = 9000
MAX_PENDING_REQ_PER_CHILD = 1
MAX_REQ_PER_CHILD_PER_DAY = 5
MAX_REQ_PER_CHILD_PER_HOUR = 3

VALID_PLATFORMS = frozenset(
    {
        "windows_agent",
        "android_agent",
        "android_tv_agent",
        "android_tv_adb",
        "ios_doh",
        "network_only",
    }
)
VALID_ENFORCE_TIERS = frozenset({"network", "adb", "agent", "hybrid"})
VALID_MANUAL_MODES = frozenset({"", "study", "sleep", "locked", "free"})
VALID_SCHEDULE_KINDS = frozenset({"bedtime", "study_focus", "downtime", "allow_window"})
VALID_SCHEDULE_ACTIONS = frozenset({"block_all", "block_entertainment", "allow_only_study", "allow"})
VALID_ENFORCEMENT_MODES = frozenset({"monitor", "soft_warn", "hard"})
VALID_LOCK_OVERRIDES = frozenset({"none", "force_lock", "force_unlock"})

# Default entertainment service IDs supported by AdGuard Home / filter toggles
ENTERTAINMENT_SERVICES: tuple[str, ...] = (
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
)

SERVICE_ALIASES: dict[str, tuple[str, ...]] = {
    "youtube": ("youtube",),
    "tiktok": ("tiktok",),
    "roblox": ("roblox",),
    "facebook": ("facebook",),
    "instagram": ("instagram",),
    "discord": ("discord",),
    "twitch": ("twitch",),
    "netflix": ("netflix",),
    "gaming_all": ("roblox", "epic_games", "steam", "twitch", "discord"),
    "entertainment_all": ENTERTAINMENT_SERVICES,
}

# Common Android TV entertainment packages for ADB force-stop allowlist defaults
DEFAULT_TV_ENTERTAINMENT_PACKAGES: tuple[str, ...] = (
    "com.google.android.youtube.tv",
    "com.google.android.youtube.tvkids",
    "com.netflix.ninja",
    "com.zhiliaoapp.musically",
    "com.ss.android.ugc.trill",
    "com.roblox.client",
    "tv.twitch.android.app",
)

_HHMM_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
_SERVICE_ID_RE = re.compile(r"^[a-z0-9_]{1,40}$")
_CLIENT_ID_RE = re.compile(r"^[a-z0-9_-]{2,48}$")
_APP_NAME_ALLOW_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")


def validate_hhmm(raw: str) -> str:
    cleaned = (raw or "").strip()
    if not _HHMM_RE.match(cleaned):
        raise ValueError("Khung giờ phải có định dạng HH:MM (00:00 đến 23:59).")
    return cleaned


def validate_days_mask(raw: str) -> str:
    parts = [p.strip() for p in (raw or "").split(",") if p.strip()]
    nums: list[int] = []
    for p in parts:
        if not p.isdigit():
            raise ValueError("days_mask chỉ chấp nhận các ngày 1..7 phân tách bởi dấu phẩy.")
        n = int(p)
        if not (1 <= n <= 7):
            raise ValueError("days_mask chỉ chấp nhận các ngày từ 1 (Thứ 2) đến 7 (Chủ nhật).")
        if n not in nums:
            nums.append(n)
    if not nums:
        raise ValueError("days_mask không được để trống.")
    nums.sort()
    return ",".join(str(n) for n in nums)


def validate_mac_address(raw: str) -> str:
    cleaned = (raw or "").strip().lower().replace("-", ":")
    if not cleaned:
        return ""
    if not _MAC_RE.match(cleaned):
        raise ValueError("Địa chỉ MAC không hợp lệ (định dạng aa:bb:cc:dd:ee:ff).")
    return cleaned


def validate_service_list(items: list[str] | tuple[str, ...] | None, max_items: int = 50) -> list[str]:
    if not items:
        return []
    out: list[str] = []
    for raw in items[:max_items]:
        s = str(raw or "").strip().lower()
        if s and _SERVICE_ID_RE.match(s) and s not in out:
            out.append(s)
    return out


def validate_app_list(items: list[str] | tuple[str, ...] | None, max_items: int = 100) -> list[str]:
    if not items:
        return []
    out: list[str] = []
    for raw in items[:max_items]:
        s = str(raw or "").strip()
        if not s or not _APP_NAME_ALLOW_RE.fullmatch(s):
            continue
        if s not in out:
            out.append(s)
    return out


def validate_adguard_client_id(raw: str) -> str:
    cleaned = (raw or "").strip().lower()
    if not cleaned:
        return ""
    if not _CLIENT_ID_RE.match(cleaned):
        raise ValueError("AdGuard client_id chỉ chấp nhận 2–48 ký tự a-z, 0-9, _ và -.")
    return cleaned


@dataclass(frozen=True)
class PolicyEvaluation:
    child_id: str
    date_local: str
    local_time_hhmm: str
    effective_mode: str        # locked | sleep | quota_exceeded | study | free
    network_action: str        # block_all | block_entertainment | allow_only_study | allow
    reason_vi: str
    used_seconds: int
    study_seconds: int
    bonus_minutes: int
    limit_seconds: int
    remaining_seconds: int
    blocked_services: list[str] = field(default_factory=list)
    active_schedule_label: str = ""
    safe_search: bool = True
    adult_filter: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "child_id": self.child_id,
            "date_local": self.date_local,
            "local_time_hhmm": self.local_time_hhmm,
            "effective_mode": self.effective_mode,
            "network_action": self.network_action,
            "reason_vi": self.reason_vi,
            "used_seconds": self.used_seconds,
            "study_seconds": self.study_seconds,
            "bonus_minutes": self.bonus_minutes,
            "limit_seconds": self.limit_seconds,
            "remaining_seconds": self.remaining_seconds,
            "blocked_services": list(self.blocked_services),
            "active_schedule_label": self.active_schedule_label,
            "safe_search": self.safe_search,
            "adult_filter": self.adult_filter,
        }
