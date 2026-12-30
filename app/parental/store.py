# SPDX-License-Identifier: AGPL-3.0-or-later
"""SQLite repository for Family Parental Control (additive migrations 001..003, zero SQL f-strings)."""

from __future__ import annotations

import datetime as dt
import hmac
import ipaddress
import json
import secrets
import sqlite3
import uuid
from typing import Any

from app.db import Database, utc_now_iso
from app.parental.models import (
    MAX_CHILD_PROFILES,
    MAX_MANAGED_ENDPOINTS,
    MAX_PAIRING_CODES,
    MAX_PARENTAL_EVENTS,
    MAX_PARENTAL_POLICIES,
    MAX_PENDING_REQ_PER_CHILD,
    MAX_PENDING_TIME_REQUESTS,
    MAX_POLICY_SCHEDULES,
    MAX_REQ_PER_CHILD_PER_DAY,
    MAX_REQ_PER_CHILD_PER_HOUR,
    MAX_SCHEDULES_PER_POLICY,
    MAX_TIME_REQUESTS,
    MAX_USAGE_ROWS,
    VALID_ENFORCE_TIERS,
    VALID_ENFORCEMENT_MODES,
    VALID_LOCK_OVERRIDES,
    VALID_MANUAL_MODES,
    VALID_PLATFORMS,
    VALID_SCHEDULE_ACTIONS,
    VALID_SCHEDULE_KINDS,
    validate_adguard_client_id,
    validate_app_list,
    validate_days_mask,
    validate_hhmm,
    validate_mac_address,
    validate_service_list,
)
from app.security import hash_device_token, make_token_preview, redact_secrets, validate_member_tag

# Crockford Base32 alphabet without easily confused 0/O/1/I/L (32 symbols -> 8 chars = 40 bits)
_PAIRING_ALPHABET = "23456789ABCDEFGHJKMNPQRSTVWXYZ"
# High-entropy lowercase alphanumeric alphabet for iOS DoH ClientIDs (36^16 ~= 82.7 bits)
_DOH_CLIENT_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
MAX_IOS_ENROLL_TOKENS = 50
MAX_PAIRING_FAILED_ATTEMPTS = 5
MAX_UNDO_TOKENS = 100


def _validate_optional_lan_ip(raw: str) -> str:
    cleaned = (raw or "").strip()
    if not cleaned:
        return ""
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError("Địa chỉ IP LAN không hợp lệ.") from exc
    return str(ip_obj)


def _sanitize_json_value(val: Any, *, redact: bool, max_str: int = 160, depth: int = 0) -> Any:
    if depth > 4:
        return "..."
    if isinstance(val, str):
        s = redact_secrets(val) if redact else val
        return s.replace("\r", " ").replace("\n", " ")[:max_str]
    if isinstance(val, (int, float, bool)) or val is None:
        return val
    if isinstance(val, dict):
        out: dict[str, Any] = {}
        for k, v in list(val.items())[:24]:
            ks = (redact_secrets(str(k)) if redact else str(k))[:48]
            out[ks] = _sanitize_json_value(v, redact=redact, max_str=max_str, depth=depth + 1)
        return out
    if isinstance(val, (list, tuple)):
        return [_sanitize_json_value(item, redact=redact, max_str=max_str, depth=depth + 1) for item in list(val)[:24]]
    s = redact_secrets(str(val)) if redact else str(val)
    return s[:max_str]


def _safe_json_dumps_bounded(data: dict[str, Any] | None, *, max_len: int = 1024, redact: bool = False) -> str:
    """Serialize a dict to valid bounded JSON without ever slicing mid-JSON (MED-02)."""
    if not isinstance(data, dict) or not data:
        return "{}"
    cleaned = _sanitize_json_value(data, redact=redact, max_str=160)
    serialized = json.dumps(cleaned, ensure_ascii=False, separators=(",", ":"))
    if len(serialized) <= max_len:
        return serialized
    shrunk = _sanitize_json_value(data, redact=redact, max_str=48)
    serialized = json.dumps(shrunk, ensure_ascii=False, separators=(",", ":"))
    if len(serialized) <= max_len:
        return serialized
    return '{"_truncated":true}'


def _safe_json_loads_dict(raw: Any) -> dict[str, Any]:
    try:
        parsed = json.loads(str(raw or "{}"))
        return parsed if isinstance(parsed, dict) else {}
    except (ValueError, TypeError):
        return {}


def generate_ios_doh_client_id() -> str:
    """Generate a high-entropy 16-char lowercase alphanumeric DoH ClientID (^[a-z0-9]{16}$)."""
    return "".join(secrets.choice(_DOH_CLIENT_ALPHABET) for _ in range(16))


def _utc_plus_seconds(seconds: int, now_utc: dt.datetime | None = None) -> str:
    base = now_utc.astimezone(dt.timezone.utc) if now_utc else dt.datetime.now(dt.timezone.utc)
    return (base + dt.timedelta(seconds=seconds)).isoformat(timespec="seconds")


class ParentalStore:
    """Thread-safe SQLite store sharing Database's single connection and RLock."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self._init_migrations()

    def _init_migrations(self) -> None:
        with self.db.transaction() as cur:
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    applied_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS parental_policies (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE,
                    version INTEGER NOT NULL DEFAULT 1,
                    daily_limit_minutes INTEGER NOT NULL DEFAULT 60,
                    weekend_limit_minutes INTEGER NOT NULL DEFAULT 120,
                    school_days_mask TEXT NOT NULL DEFAULT '1,2,3,4,5',
                    safe_search INTEGER NOT NULL DEFAULT 1,
                    adult_filter INTEGER NOT NULL DEFAULT 1,
                    blocked_services_json TEXT NOT NULL DEFAULT '[]',
                    blocked_apps_json TEXT NOT NULL DEFAULT '[]',
                    allowed_apps_always_json TEXT NOT NULL DEFAULT '[]',
                    warn_before_minutes INTEGER NOT NULL DEFAULT 5,
                    offline_grace_minutes INTEGER NOT NULL DEFAULT 15,
                    enforcement_mode TEXT NOT NULL DEFAULT 'hard',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS policy_schedules (
                    id TEXT PRIMARY KEY,
                    policy_id TEXT NOT NULL REFERENCES parental_policies(id) ON DELETE CASCADE,
                    label TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    days_mask TEXT NOT NULL DEFAULT '1,2,3,4,5,6,7',
                    start_hhmm TEXT NOT NULL,
                    end_hhmm TEXT NOT NULL,
                    action TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS child_profiles (
                    id TEXT PRIMARY KEY,
                    slug TEXT NOT NULL UNIQUE,
                    display_name TEXT NOT NULL,
                    birth_year INTEGER,
                    avatar_emoji TEXT NOT NULL DEFAULT '🧒',
                    reward_points INTEGER NOT NULL DEFAULT 0,
                    is_paused INTEGER NOT NULL DEFAULT 0,
                    pause_until TEXT NOT NULL DEFAULT '',
                    manual_mode TEXT NOT NULL DEFAULT '',
                    manual_mode_until TEXT NOT NULL DEFAULT '',
                    active_policy_id TEXT REFERENCES parental_policies(id) ON DELETE SET NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS managed_endpoints (
                    id TEXT PRIMARY KEY,
                    child_id TEXT NOT NULL REFERENCES child_profiles(id) ON DELETE CASCADE,
                    name TEXT NOT NULL,
                    platform TEXT NOT NULL,
                    enforce_tier TEXT NOT NULL DEFAULT 'network',
                    mac_address TEXT NOT NULL DEFAULT '',
                    lan_ip TEXT NOT NULL DEFAULT '',
                    adguard_client_id TEXT NOT NULL DEFAULT '',
                    adb_port INTEGER NOT NULL DEFAULT 5555,
                    agent_token_hash TEXT NOT NULL DEFAULT '',
                    agent_token_preview TEXT NOT NULL DEFAULT '',
                    agent_version TEXT NOT NULL DEFAULT '',
                    os_info TEXT NOT NULL DEFAULT '',
                    policy_override_id TEXT REFERENCES parental_policies(id) ON DELETE SET NULL,
                    last_policy_version INTEGER NOT NULL DEFAULT 0,
                    last_seen_at TEXT NOT NULL DEFAULT '',
                    last_state TEXT NOT NULL DEFAULT 'unknown',
                    last_foreground_app TEXT NOT NULL DEFAULT '',
                    lock_override_mode TEXT NOT NULL DEFAULT 'none',
                    lock_override_until TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS agent_pairing_codes (
                    code_hash TEXT PRIMARY KEY,
                    endpoint_id TEXT NOT NULL REFERENCES managed_endpoints(id) ON DELETE CASCADE,
                    expires_at TEXT NOT NULL,
                    used_at TEXT NOT NULL DEFAULT '',
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS usage_daily_logs (
                    date_local TEXT NOT NULL,
                    child_id TEXT NOT NULL REFERENCES child_profiles(id) ON DELETE CASCADE,
                    endpoint_id TEXT NOT NULL DEFAULT '_shared',
                    active_seconds INTEGER NOT NULL DEFAULT 0,
                    study_seconds INTEGER NOT NULL DEFAULT 0,
                    bonus_minutes INTEGER NOT NULL DEFAULT 0,
                    app_breakdown_json TEXT NOT NULL DEFAULT '{}',
                    source_kind TEXT NOT NULL DEFAULT 'network',
                    last_seq INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (date_local, child_id, endpoint_id)
                );

                CREATE TABLE IF NOT EXISTS time_requests (
                    id TEXT PRIMARY KEY,
                    child_id TEXT NOT NULL REFERENCES child_profiles(id) ON DELETE CASCADE,
                    endpoint_id TEXT REFERENCES managed_endpoints(id) ON DELETE SET NULL,
                    action_kind TEXT NOT NULL DEFAULT 'bonus_time',
                    action_payload_json TEXT NOT NULL DEFAULT '{}',
                    requested_minutes INTEGER NOT NULL DEFAULT 15,
                    approved_minutes INTEGER NOT NULL DEFAULT 0,
                    reason TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL DEFAULT 'mcp_voice',
                    source_device_id TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'pending',
                    decided_by TEXT NOT NULL DEFAULT '',
                    telegram_chat_id TEXT NOT NULL DEFAULT '',
                    telegram_message_id TEXT NOT NULL DEFAULT '',
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    decided_at TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS parental_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    child_id TEXT NOT NULL DEFAULT '',
                    endpoint_id TEXT NOT NULL DEFAULT '',
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'info',
                    actor TEXT NOT NULL DEFAULT 'system',
                    summary TEXT NOT NULL DEFAULT '',
                    meta_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS ios_enroll_tokens (
                    token_hash TEXT PRIMARY KEY,
                    endpoint_id TEXT NOT NULL REFERENCES managed_endpoints(id) ON DELETE CASCADE,
                    download_count INTEGER NOT NULL DEFAULT 0,
                    max_downloads INTEGER NOT NULL DEFAULT 2,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS parental_undo_tokens (
                    id TEXT PRIMARY KEY,
                    child_id TEXT NOT NULL,
                    prev_state_json TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    used_at TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_ep_child ON managed_endpoints(child_id);
                CREATE UNIQUE INDEX IF NOT EXISTS idx_ep_agent_token_hash
                    ON managed_endpoints(agent_token_hash) WHERE agent_token_hash != '';
                CREATE UNIQUE INDEX IF NOT EXISTS idx_ep_adguard_client
                    ON managed_endpoints(adguard_client_id) WHERE adguard_client_id != '';
                CREATE INDEX IF NOT EXISTS idx_sch_policy ON policy_schedules(policy_id);
                CREATE INDEX IF NOT EXISTS idx_usage_child_date ON usage_daily_logs(child_id, date_local DESC);
                CREATE INDEX IF NOT EXISTS idx_req_status_child ON time_requests(status, child_id, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_pevents_child ON parental_events(child_id, id DESC);
                CREATE INDEX IF NOT EXISTS idx_ios_enroll_ep ON ios_enroll_tokens(endpoint_id);
                CREATE INDEX IF NOT EXISTS idx_ios_enroll_exp ON ios_enroll_tokens(expires_at);
                CREATE INDEX IF NOT EXISTS idx_undo_exp ON parental_undo_tokens(expires_at);
                """
            )
            usage_cols = {
                row["name"] for row in cur.execute("PRAGMA table_info(usage_daily_logs)").fetchall()
            }
            if "last_boot_id" not in usage_cols:
                cur.execute("ALTER TABLE usage_daily_logs ADD COLUMN last_boot_id TEXT NOT NULL DEFAULT ''")
            if "last_delta_at" not in usage_cols:
                cur.execute("ALTER TABLE usage_daily_logs ADD COLUMN last_delta_at TEXT NOT NULL DEFAULT ''")

            now_mig = utc_now_iso()
            cur.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, name, applied_at) VALUES(?,?,?)",
                (1, "001_parental_control_v1", now_mig),
            )
            cur.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, name, applied_at) VALUES(?,?,?)",
                (2, "002_agent_wss_and_ios_v1", now_mig),
            )
            cur.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, name, applied_at) VALUES(?,?,?)",
                (3, "003_security_hardening_v1", now_mig),
            )
            self._seed_default_policy(cur)

    def _seed_default_policy(self, cur: sqlite3.Cursor) -> None:
        count = cur.execute("SELECT COUNT(*) FROM parental_policies").fetchone()[0]
        if count > 0:
            return
        now = utc_now_iso()
        pol_id = "pol_default_kids"
        cur.execute(
            "INSERT INTO parental_policies(id, name, version, daily_limit_minutes, weekend_limit_minutes, "
            "school_days_mask, safe_search, adult_filter, blocked_services_json, blocked_apps_json, "
            "allowed_apps_always_json, warn_before_minutes, offline_grace_minutes, enforcement_mode, "
            "created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                pol_id,
                "Tiêu chuẩn Học sinh (Mặc định)",
                1,
                60,
                120,
                "1,2,3,4,5",
                1,
                1,
                json.dumps(["tiktok"]),
                json.dumps([]),
                json.dumps([]),
                5,
                15,
                "hard",
                now,
                now,
            ),
        )
        cur.execute(
            "INSERT INTO policy_schedules(id, policy_id, label, kind, days_mask, start_hhmm, end_hhmm, action, enabled) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            ("sch_default_study", pol_id, "Giờ học buổi tối", "study_focus", "1,2,3,4,5", "19:30", "21:00", "block_entertainment", 1),
        )
        cur.execute(
            "INSERT INTO policy_schedules(id, policy_id, label, kind, days_mask, start_hhmm, end_hhmm, action, enabled) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            ("sch_default_sleep", pol_id, "Giờ đi ngủ", "bedtime", "1,2,3,4,5,6,7", "21:30", "06:30", "block_all", 1),
        )

    # ----- Policies & Schedules -----
    def _row_to_policy(self, row: sqlite3.Row, schedules: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        return {
            "id": row["id"],
            "name": row["name"],
            "version": int(row["version"]),
            "daily_limit_minutes": int(row["daily_limit_minutes"]),
            "weekend_limit_minutes": int(row["weekend_limit_minutes"]),
            "school_days_mask": row["school_days_mask"],
            "safe_search": bool(row["safe_search"]),
            "adult_filter": bool(row["adult_filter"]),
            "blocked_services": json.loads(row["blocked_services_json"]),
            "blocked_apps": json.loads(row["blocked_apps_json"]),
            "allowed_apps_always": json.loads(row["allowed_apps_always_json"]),
            "warn_before_minutes": int(row["warn_before_minutes"]),
            "offline_grace_minutes": int(row["offline_grace_minutes"]),
            "enforcement_mode": row["enforcement_mode"],
            "schedules": schedules if schedules is not None else [],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _row_to_schedule(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "policy_id": row["policy_id"],
            "label": row["label"],
            "kind": row["kind"],
            "days_mask": row["days_mask"],
            "start_hhmm": row["start_hhmm"],
            "end_hhmm": row["end_hhmm"],
            "action": row["action"],
            "enabled": bool(row["enabled"]),
        }

    def list_policies(self) -> list[dict[str, Any]]:
        with self.db.transaction() as cur:
            p_rows = cur.execute("SELECT * FROM parental_policies ORDER BY created_at ASC").fetchall()
            s_rows = cur.execute("SELECT * FROM policy_schedules ORDER BY start_hhmm ASC").fetchall()
            by_pol: dict[str, list[dict[str, Any]]] = {}
            for s in s_rows:
                by_pol.setdefault(s["policy_id"], []).append(self._row_to_schedule(s))
            return [self._row_to_policy(r, by_pol.get(r["id"], [])) for r in p_rows]

    def get_policy(self, policy_id: str) -> dict[str, Any] | None:
        if not policy_id:
            return None
        with self.db.transaction() as cur:
            row = cur.execute("SELECT * FROM parental_policies WHERE id=?", (policy_id,)).fetchone()
            if not row:
                return None
            s_rows = cur.execute(
                "SELECT * FROM policy_schedules WHERE policy_id=? ORDER BY start_hhmm ASC",
                (policy_id,),
            ).fetchall()
            return self._row_to_policy(row, [self._row_to_schedule(s) for s in s_rows])

    def create_policy(
        self,
        *,
        name: str,
        daily_limit_minutes: int = 60,
        weekend_limit_minutes: int = 120,
        school_days_mask: str = "1,2,3,4,5",
        safe_search: bool = True,
        adult_filter: bool = True,
        blocked_services: list[str] | None = None,
        blocked_apps: list[str] | None = None,
        allowed_apps_always: list[str] | None = None,
        warn_before_minutes: int = 5,
        offline_grace_minutes: int = 15,
        enforcement_mode: str = "hard",
        schedules: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        clean_name = (name or "").strip()[:80]
        if not clean_name:
            raise ValueError("Tên chính sách không được để trống.")
        mode = (enforcement_mode or "hard").strip().lower()
        if mode not in VALID_ENFORCEMENT_MODES:
            raise ValueError("enforcement_mode phải là monitor, soft_warn hoặc hard.")
        days_mask = validate_days_mask(school_days_mask)
        svcs = validate_service_list(blocked_services)
        apps = validate_app_list(blocked_apps)
        allowed = validate_app_list(allowed_apps_always, max_items=50)
        pol_id = f"pol_{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        with self.db.transaction() as cur:
            cnt = cur.execute("SELECT COUNT(*) FROM parental_policies").fetchone()[0]
            if cnt >= MAX_PARENTAL_POLICIES:
                raise ValueError(f"Đã đạt giới hạn tối đa {MAX_PARENTAL_POLICIES} chính sách.")
            cur.execute(
                "INSERT INTO parental_policies(id, name, version, daily_limit_minutes, weekend_limit_minutes, "
                "school_days_mask, safe_search, adult_filter, blocked_services_json, blocked_apps_json, "
                "allowed_apps_always_json, warn_before_minutes, offline_grace_minutes, enforcement_mode, "
                "created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    pol_id,
                    clean_name,
                    1,
                    max(0, min(1440, int(daily_limit_minutes))),
                    max(0, min(1440, int(weekend_limit_minutes))),
                    days_mask,
                    1 if safe_search else 0,
                    1 if adult_filter else 0,
                    json.dumps(svcs),
                    json.dumps(apps),
                    json.dumps(allowed),
                    max(0, min(60, int(warn_before_minutes))),
                    max(1, min(120, int(offline_grace_minutes))),
                    mode,
                    now,
                    now,
                ),
            )
            if schedules:
                self._replace_schedules_in_tx(cur, pol_id, schedules)
        pol = self.get_policy(pol_id)
        assert pol is not None
        return pol

    def _replace_schedules_in_tx(
        self, cur: sqlite3.Cursor, policy_id: str, schedules: list[dict[str, Any]]
    ) -> None:
        if len(schedules) > MAX_SCHEDULES_PER_POLICY:
            raise ValueError(f"Mỗi chính sách chỉ hỗ trợ tối đa {MAX_SCHEDULES_PER_POLICY} khung giờ.")
        cur.execute("DELETE FROM policy_schedules WHERE policy_id=?", (policy_id,))
        total = cur.execute("SELECT COUNT(*) FROM policy_schedules").fetchone()[0]
        if total + len(schedules) > MAX_POLICY_SCHEDULES:
            raise ValueError(f"Đã đạt giới hạn tối đa {MAX_POLICY_SCHEDULES} khung giờ toàn hệ thống.")
        for item in schedules:
            kind = str(item.get("kind") or "study_focus").strip().lower()
            action = str(item.get("action") or "block_entertainment").strip().lower()
            if kind not in VALID_SCHEDULE_KINDS:
                raise ValueError(f"Loại lịch '{kind}' không hợp lệ.")
            if action not in VALID_SCHEDULE_ACTIONS:
                raise ValueError(f"Hành động lịch '{action}' không hợp lệ.")
            start_hhmm = validate_hhmm(str(item.get("start_hhmm") or ""))
            end_hhmm = validate_hhmm(str(item.get("end_hhmm") or ""))
            dmask = validate_days_mask(str(item.get("days_mask") or "1,2,3,4,5,6,7"))
            label = str(item.get("label") or kind).strip()[:80] or kind
            enabled = 1 if item.get("enabled", True) else 0
            sch_id = f"sch_{uuid.uuid4().hex[:10]}"
            cur.execute(
                "INSERT INTO policy_schedules(id, policy_id, label, kind, days_mask, start_hhmm, end_hhmm, action, enabled) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (sch_id, policy_id, label, kind, dmask, start_hhmm, end_hhmm, action, enabled),
            )

    def update_policy(self, policy_id: str, **fields: Any) -> dict[str, Any] | None:
        existing = self.get_policy(policy_id)
        if not existing:
            return None
        name = str(fields.get("name", existing["name"])).strip()[:80] or existing["name"]
        daily = max(0, min(1440, int(fields.get("daily_limit_minutes", existing["daily_limit_minutes"]))))
        weekend = max(0, min(1440, int(fields.get("weekend_limit_minutes", existing["weekend_limit_minutes"]))))
        dmask = validate_days_mask(str(fields.get("school_days_mask", existing["school_days_mask"])))
        safe_search = bool(fields.get("safe_search", existing["safe_search"]))
        adult_filter = bool(fields.get("adult_filter", existing["adult_filter"]))
        svcs = validate_service_list(fields.get("blocked_services", existing["blocked_services"]))
        apps = validate_app_list(fields.get("blocked_apps", existing["blocked_apps"]))
        allowed = validate_app_list(fields.get("allowed_apps_always", existing["allowed_apps_always"]), max_items=50)
        warn_m = max(0, min(60, int(fields.get("warn_before_minutes", existing["warn_before_minutes"]))))
        grace_m = max(1, min(120, int(fields.get("offline_grace_minutes", existing["offline_grace_minutes"]))))
        mode = str(fields.get("enforcement_mode", existing["enforcement_mode"])).strip().lower()
        if mode not in VALID_ENFORCEMENT_MODES:
            raise ValueError("enforcement_mode không hợp lệ.")
        now = utc_now_iso()
        with self.db.transaction() as cur:
            cur.execute(
                "UPDATE parental_policies SET name=?, version=version+1, daily_limit_minutes=?, "
                "weekend_limit_minutes=?, school_days_mask=?, safe_search=?, adult_filter=?, "
                "blocked_services_json=?, blocked_apps_json=?, allowed_apps_always_json=?, "
                "warn_before_minutes=?, offline_grace_minutes=?, enforcement_mode=?, updated_at=? WHERE id=?",
                (
                    name,
                    daily,
                    weekend,
                    dmask,
                    1 if safe_search else 0,
                    1 if adult_filter else 0,
                    json.dumps(svcs),
                    json.dumps(apps),
                    json.dumps(allowed),
                    warn_m,
                    grace_m,
                    mode,
                    now,
                    policy_id,
                ),
            )
            if "schedules" in fields and fields["schedules"] is not None:
                self._replace_schedules_in_tx(cur, policy_id, list(fields["schedules"]))
        return self.get_policy(policy_id)

    def delete_policy(self, policy_id: str) -> bool:
        with self.db.transaction() as cur:
            cur.execute("DELETE FROM parental_policies WHERE id=?", (policy_id,))
            return cur.rowcount > 0

    # ----- Child Profiles -----
    def _row_to_child(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "slug": row["slug"],
            "display_name": row["display_name"],
            "birth_year": row["birth_year"],
            "avatar_emoji": row["avatar_emoji"],
            "reward_points": int(row["reward_points"]),
            "is_paused": bool(row["is_paused"]),
            "pause_until": row["pause_until"],
            "manual_mode": row["manual_mode"],
            "manual_mode_until": row["manual_mode_until"],
            "active_policy_id": row["active_policy_id"] or "",
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def list_children(self) -> list[dict[str, Any]]:
        with self.db.transaction() as cur:
            rows = cur.execute("SELECT * FROM child_profiles ORDER BY created_at ASC").fetchall()
            return [self._row_to_child(r) for r in rows]

    def get_child(self, child_id: str) -> dict[str, Any] | None:
        with self.db.transaction() as cur:
            row = cur.execute("SELECT * FROM child_profiles WHERE id=?", (child_id,)).fetchone()
            return self._row_to_child(row) if row else None

    def get_child_by_slug(self, slug: str) -> dict[str, Any] | None:
        cleaned = (slug or "").strip().lower()
        if not cleaned:
            return None
        with self.db.transaction() as cur:
            row = cur.execute("SELECT * FROM child_profiles WHERE slug=?", (cleaned,)).fetchone()
            return self._row_to_child(row) if row else None

    def create_child(
        self,
        *,
        slug: str,
        display_name: str,
        birth_year: int | None = None,
        avatar_emoji: str = "🧒",
        active_policy_id: str | None = None,
    ) -> dict[str, Any]:
        clean_slug = validate_member_tag(slug)
        clean_name = (display_name or "").strip()[:64]
        if not clean_name:
            raise ValueError("Tên hiển thị của bé không được để trống.")
        emoji = (avatar_emoji or "🧒").strip()[:8] or "🧒"
        by = None
        if birth_year is not None:
            by = int(birth_year)
            if not (2000 <= by <= 2035):
                raise ValueError("Năm sinh không hợp lệ (2000–2035).")
        child_id = f"chd_{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        with self.db.transaction() as cur:
            cnt = cur.execute("SELECT COUNT(*) FROM child_profiles").fetchone()[0]
            if cnt >= MAX_CHILD_PROFILES:
                raise ValueError(f"Đã đạt giới hạn tối đa {MAX_CHILD_PROFILES} hồ sơ bé.")
            pol_id = (active_policy_id or "").strip() or None
            if pol_id is None:
                row_pol = cur.execute("SELECT id FROM parental_policies ORDER BY created_at ASC LIMIT 1").fetchone()
                pol_id = row_pol["id"] if row_pol else None
            else:
                exists_pol = cur.execute("SELECT 1 FROM parental_policies WHERE id=?", (pol_id,)).fetchone()
                if not exists_pol:
                    raise ValueError("Chính sách đã chọn không tồn tại.")
            try:
                cur.execute(
                    "INSERT INTO child_profiles(id, slug, display_name, birth_year, avatar_emoji, reward_points, "
                    "is_paused, pause_until, manual_mode, manual_mode_until, active_policy_id, created_at, updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (child_id, clean_slug, clean_name, by, emoji, 0, 0, "", "", "", pol_id, now, now),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"Mã thành viên '{clean_slug}' đã tồn tại.") from exc
        child = self.get_child(child_id)
        assert child is not None
        return child

    def update_child(self, child_id: str, **fields: Any) -> dict[str, Any] | None:
        existing = self.get_child(child_id)
        if not existing:
            return None
        display_name = str(fields.get("display_name", existing["display_name"])).strip()[:64] or existing["display_name"]
        avatar_emoji = str(fields.get("avatar_emoji", existing["avatar_emoji"])).strip()[:8] or "🧒"
        birth_year = fields.get("birth_year", existing["birth_year"])
        if birth_year is not None:
            birth_year = int(birth_year)
            if not (2000 <= birth_year <= 2035):
                raise ValueError("Năm sinh không hợp lệ.")
        reward_points = max(0, min(100000, int(fields.get("reward_points", existing["reward_points"]))))
        is_paused = bool(fields.get("is_paused", existing["is_paused"]))
        pause_until = str(fields.get("pause_until", existing["pause_until"]) or "").strip()
        manual_mode = str(fields.get("manual_mode", existing["manual_mode"]) or "").strip().lower()
        if manual_mode not in VALID_MANUAL_MODES:
            raise ValueError("manual_mode không hợp lệ.")
        manual_mode_until = str(fields.get("manual_mode_until", existing["manual_mode_until"]) or "").strip()
        pol_id = fields.get("active_policy_id", existing["active_policy_id"])
        pol_id = str(pol_id).strip() if pol_id else None
        now = utc_now_iso()
        with self.db.transaction() as cur:
            if pol_id is not None:
                if not cur.execute("SELECT 1 FROM parental_policies WHERE id=?", (pol_id,)).fetchone():
                    raise ValueError("Chính sách không tồn tại.")
            cur.execute(
                "UPDATE child_profiles SET display_name=?, birth_year=?, avatar_emoji=?, reward_points=?, "
                "is_paused=?, pause_until=?, manual_mode=?, manual_mode_until=?, active_policy_id=?, updated_at=? "
                "WHERE id=?",
                (
                    display_name,
                    birth_year,
                    avatar_emoji,
                    reward_points,
                    1 if is_paused else 0,
                    pause_until,
                    manual_mode,
                    manual_mode_until,
                    pol_id,
                    now,
                    child_id,
                ),
            )
        return self.get_child(child_id)

    def add_reward_points(self, child_id: str, delta: int) -> dict[str, Any] | None:
        existing = self.get_child(child_id)
        if not existing:
            return None
        new_pts = max(0, min(100000, int(existing["reward_points"]) + int(delta)))
        return self.update_child(child_id, reward_points=new_pts)

    def delete_child(self, child_id: str) -> bool:
        with self.db.transaction() as cur:
            cur.execute("DELETE FROM child_profiles WHERE id=?", (child_id,))
            return cur.rowcount > 0

    # ----- Managed Endpoints -----
    def _row_to_endpoint(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "child_id": row["child_id"],
            "name": row["name"],
            "platform": row["platform"],
            "enforce_tier": row["enforce_tier"],
            "mac_address": row["mac_address"],
            "lan_ip": row["lan_ip"],
            "adguard_client_id": row["adguard_client_id"],
            "adb_port": int(row["adb_port"]),
            "agent_token_preview": row["agent_token_preview"],
            "has_agent_token": bool(row["agent_token_hash"]),
            "agent_version": row["agent_version"],
            "os_info": row["os_info"],
            "policy_override_id": row["policy_override_id"] or "",
            "last_policy_version": int(row["last_policy_version"]),
            "last_seen_at": row["last_seen_at"],
            "last_state": row["last_state"],
            "last_foreground_app": row["last_foreground_app"],
            "lock_override_mode": row["lock_override_mode"],
            "lock_override_until": row["lock_override_until"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def list_endpoints(self, child_id: str | None = None) -> list[dict[str, Any]]:
        with self.db.transaction() as cur:
            if child_id:
                rows = cur.execute(
                    "SELECT * FROM managed_endpoints WHERE child_id=? ORDER BY created_at ASC",
                    (child_id,),
                ).fetchall()
            else:
                rows = cur.execute("SELECT * FROM managed_endpoints ORDER BY created_at ASC").fetchall()
            return [self._row_to_endpoint(r) for r in rows]

    def get_endpoint(self, endpoint_id: str) -> dict[str, Any] | None:
        with self.db.transaction() as cur:
            row = cur.execute("SELECT * FROM managed_endpoints WHERE id=?", (endpoint_id,)).fetchone()
            return self._row_to_endpoint(row) if row else None

    def create_endpoint(
        self,
        *,
        child_id: str,
        name: str,
        platform: str,
        enforce_tier: str = "network",
        mac_address: str = "",
        lan_ip: str = "",
        adguard_client_id: str = "",
        adb_port: int = 5555,
    ) -> dict[str, Any]:
        clean_name = (name or "").strip()[:80]
        if not clean_name:
            raise ValueError("Tên thiết bị không được để trống.")
        plat = (platform or "").strip().lower()
        if plat not in VALID_PLATFORMS:
            raise ValueError(f"Nền tảng '{plat}' không hợp lệ.")
        tier = (enforce_tier or "network").strip().lower()
        if tier not in VALID_ENFORCE_TIERS:
            raise ValueError(f"enforce_tier '{tier}' không hợp lệ.")
        mac = validate_mac_address(mac_address)
        clean_ip = _validate_optional_lan_ip(lan_ip)
        ag_cid = validate_adguard_client_id(adguard_client_id)
        if not ag_cid:
            if plat == "ios_doh":
                ag_cid = generate_ios_doh_client_id()
            elif plat in ("network_only", "android_tv_adb"):
                ag_cid = f"fmp_{secrets.token_hex(8)}"
        ep_id = f"ep_{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        with self.db.transaction() as cur:
            if not cur.execute("SELECT 1 FROM child_profiles WHERE id=?", (child_id,)).fetchone():
                raise ValueError("Hồ sơ bé không tồn tại.")
            cnt = cur.execute("SELECT COUNT(*) FROM managed_endpoints").fetchone()[0]
            if cnt >= MAX_MANAGED_ENDPOINTS:
                raise ValueError(f"Đã đạt giới hạn tối đa {MAX_MANAGED_ENDPOINTS} thiết bị quản lý.")
            try:
                cur.execute(
                    "INSERT INTO managed_endpoints(id, child_id, name, platform, enforce_tier, mac_address, "
                    "lan_ip, adguard_client_id, adb_port, created_at, updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (ep_id, child_id, clean_name, plat, tier, mac, clean_ip, ag_cid, int(adb_port), now, now),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError("Trùng mã AdGuard client_id đã sử dụng cho thiết bị khác.") from exc
        ep = self.get_endpoint(ep_id)
        assert ep is not None
        return ep

    def update_endpoint(self, endpoint_id: str, **fields: Any) -> dict[str, Any] | None:
        existing = self.get_endpoint(endpoint_id)
        if not existing:
            return None
        name = str(fields.get("name", existing["name"])).strip()[:80] or existing["name"]
        plat = str(fields.get("platform", existing["platform"])).strip().lower()
        if plat not in VALID_PLATFORMS:
            raise ValueError("Nền tảng không hợp lệ.")
        tier = str(fields.get("enforce_tier", existing["enforce_tier"])).strip().lower()
        if tier not in VALID_ENFORCE_TIERS:
            raise ValueError("enforce_tier không hợp lệ.")
        mac = validate_mac_address(str(fields.get("mac_address", existing["mac_address"])))
        lan_ip = _validate_optional_lan_ip(str(fields.get("lan_ip", existing["lan_ip"])))
        ag_cid = validate_adguard_client_id(str(fields.get("adguard_client_id", existing["adguard_client_id"])))
        if not ag_cid and plat == "ios_doh":
            ag_cid = generate_ios_doh_client_id()
        adb_port = int(fields.get("adb_port", existing["adb_port"]))
        agent_version = redact_secrets(str(fields.get("agent_version", existing["agent_version"]))).replace("\r", " ").replace("\n", " ").strip()[:40]
        os_info = redact_secrets(str(fields.get("os_info", existing["os_info"]))).replace("\r", " ").replace("\n", " ").strip()[:120]
        last_policy_version = max(0, int(fields.get("last_policy_version", existing["last_policy_version"])))
        last_state = str(fields.get("last_state", existing["last_state"])).strip()[:32] or "unknown"
        last_seen_at = str(fields.get("last_seen_at", existing["last_seen_at"])).strip()
        last_fg = str(fields.get("last_foreground_app", existing["last_foreground_app"])).strip()[:128]
        lock_mode = str(fields.get("lock_override_mode", existing["lock_override_mode"])).strip().lower()
        if lock_mode not in VALID_LOCK_OVERRIDES:
            raise ValueError("lock_override_mode không hợp lệ.")
        lock_until = str(fields.get("lock_override_until", existing["lock_override_until"])).strip()
        now = utc_now_iso()
        with self.db.transaction() as cur:
            try:
                cur.execute(
                    "UPDATE managed_endpoints SET name=?, platform=?, enforce_tier=?, mac_address=?, lan_ip=?, "
                    "adguard_client_id=?, adb_port=?, agent_version=?, os_info=?, last_policy_version=?, "
                    "last_state=?, last_seen_at=?, last_foreground_app=?, "
                    "lock_override_mode=?, lock_override_until=?, updated_at=? WHERE id=?",
                    (
                        name,
                        plat,
                        tier,
                        mac,
                        lan_ip,
                        ag_cid,
                        adb_port,
                        agent_version,
                        os_info,
                        last_policy_version,
                        last_state,
                        last_seen_at,
                        last_fg,
                        lock_mode,
                        lock_until,
                        now,
                        endpoint_id,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError("Trùng mã AdGuard client_id đã sử dụng cho thiết bị khác.") from exc
        return self.get_endpoint(endpoint_id)

    def ensure_ios_doh_client_id(self, endpoint_id: str) -> dict[str, Any] | None:
        """Ensure an endpoint has a high-entropy adguard_client_id for iOS DoH profiling."""
        ep = self.get_endpoint(endpoint_id)
        if not ep:
            return None
        if ep.get("adguard_client_id"):
            return ep
        return self.update_endpoint(endpoint_id, adguard_client_id=generate_ios_doh_client_id())

    def delete_endpoint(self, endpoint_id: str) -> bool:
        with self.db.transaction() as cur:
            cur.execute("DELETE FROM managed_endpoints WHERE id=?", (endpoint_id,))
            return cur.rowcount > 0

    # ----- Pairing Codes (8-char Crockford Base32, 40-bit entropy, 5m TTL, burn after 5 failures) -----
    def create_pairing_code(self, endpoint_id: str, ttl_seconds: int = 300) -> dict[str, Any]:
        ep = self.get_endpoint(endpoint_id)
        if not ep:
            raise ValueError("Không tìm thấy thiết bị.")
        raw_chars = "".join(secrets.choice(_PAIRING_ALPHABET) for _ in range(8))
        display_code = f"{raw_chars[:4]}-{raw_chars[4:]}"
        code_hash = hash_device_token(raw_chars)
        now = utc_now_iso()
        expires_at = _utc_plus_seconds(max(60, min(600, ttl_seconds)))
        with self.db.transaction() as cur:
            cur.execute("DELETE FROM agent_pairing_codes WHERE expires_at <= ? OR used_at != ''", (now,))
            cur.execute("DELETE FROM agent_pairing_codes WHERE endpoint_id=?", (endpoint_id,))
            cnt = cur.execute("SELECT COUNT(*) FROM agent_pairing_codes").fetchone()[0]
            if cnt >= MAX_PAIRING_CODES:
                raise ValueError("Quá nhiều mã ghép nối đang hoạt động, vui lòng thử lại sau.")
            cur.execute(
                "INSERT INTO agent_pairing_codes(code_hash, endpoint_id, expires_at, used_at, failed_attempts, created_at) "
                "VALUES(?,?,?,?,?,?)",
                (code_hash, endpoint_id, expires_at, "", 0, now),
            )
        return {
            "endpoint_id": endpoint_id,
            "pairing_code": display_code,
            "expires_at": expires_at,
            "ttl_seconds": ttl_seconds,
        }

    def revoke_endpoint_token(self, endpoint_id: str) -> bool:
        now = utc_now_iso()
        with self.db.transaction() as cur:
            cur.execute(
                "UPDATE managed_endpoints SET agent_token_hash='', agent_token_preview='', updated_at=? WHERE id=?",
                (now, endpoint_id),
            )
            return cur.rowcount > 0

    def issue_endpoint_token(self, endpoint_id: str) -> dict[str, Any] | None:
        raw_token = f"fmp_ag_{secrets.token_urlsafe(32)}"
        tok_hash = hash_device_token(raw_token)
        preview = make_token_preview(raw_token)
        now = utc_now_iso()
        with self.db.transaction() as cur:
            cur.execute(
                "UPDATE managed_endpoints SET agent_token_hash=?, agent_token_preview=?, updated_at=? WHERE id=?",
                (tok_hash, preview, now, endpoint_id),
            )
            if cur.rowcount == 0:
                return None
        return {
            "endpoint_id": endpoint_id,
            "agent_token": raw_token,
            "agent_token_preview": preview,
        }

    def record_pairing_failure_global(
        self,
        endpoint_id: str = "",
        *,
        now_utc: dt.datetime | None = None,
    ) -> int:
        """Increment failed_attempts on active pairing codes so codes burn after 5 wrong guesses (SEC-22)."""
        base = now_utc.astimezone(dt.timezone.utc) if now_utc else dt.datetime.now(dt.timezone.utc)
        now_iso = base.isoformat(timespec="seconds")
        clean_ep = (endpoint_id or "").strip()
        with self.db.transaction() as cur:
            if clean_ep:
                cur.execute(
                    "UPDATE agent_pairing_codes SET failed_attempts = failed_attempts + 1 "
                    "WHERE endpoint_id=? AND used_at='' AND expires_at > ?",
                    (clean_ep, now_iso),
                )
            else:
                cur.execute(
                    "UPDATE agent_pairing_codes SET failed_attempts = failed_attempts + 1 "
                    "WHERE used_at='' AND expires_at > ?",
                    (now_iso,),
                )
            return cur.rowcount

    def consume_pairing_code_atomic(
        self,
        pairing_code: str,
        *,
        platform: str = "",
        os_info: str = "",
        agent_version: str = "",
        endpoint_id: str = "",
        now_utc: dt.datetime | None = None,
    ) -> tuple[dict[str, Any] | None, str]:
        """
        Atomically exchange a single-use 8-char pairing code for a scoped fmp_ag_* token (SEC-22).
        Returns (endpoint_dict_with_raw_agent_token, '') on success, or (None, 'invalid'|'expired_or_used').
        """
        clean = (pairing_code or "").replace("-", "").replace(" ", "").strip().upper()
        base = now_utc.astimezone(dt.timezone.utc) if now_utc else dt.datetime.now(dt.timezone.utc)
        now_iso = base.isoformat(timespec="seconds")
        clean_ep = (endpoint_id or "").strip()

        with self.db.transaction() as cur:
            if not clean:
                if clean_ep:
                    cur.execute(
                        "UPDATE agent_pairing_codes SET failed_attempts = failed_attempts + 1 "
                        "WHERE endpoint_id=? AND used_at='' AND expires_at > ?",
                        (clean_ep, now_iso),
                    )
                else:
                    cur.execute(
                        "UPDATE agent_pairing_codes SET failed_attempts = failed_attempts + 1 "
                        "WHERE used_at='' AND expires_at > ?",
                        (now_iso,),
                    )
                return None, "invalid"

            code_hash = hash_device_token(clean)
            row = cur.execute(
                "SELECT code_hash, endpoint_id, expires_at, used_at, failed_attempts "
                "FROM agent_pairing_codes WHERE code_hash=?",
                (code_hash,),
            ).fetchone()
            if not row:
                if clean_ep:
                    cur.execute(
                        "UPDATE agent_pairing_codes SET failed_attempts = failed_attempts + 1 "
                        "WHERE endpoint_id=? AND used_at='' AND expires_at > ?",
                        (clean_ep, now_iso),
                    )
                else:
                    cur.execute(
                        "UPDATE agent_pairing_codes SET failed_attempts = failed_attempts + 1 "
                        "WHERE used_at='' AND expires_at > ?",
                        (now_iso,),
                    )
                return None, "invalid"

            if (
                str(row["used_at"] or "") != ""
                or str(row["expires_at"] or "") <= now_iso
                or int(row["failed_attempts"] or 0) >= MAX_PAIRING_FAILED_ATTEMPTS
            ):
                return None, "expired_or_used"

            cur.execute(
                "UPDATE agent_pairing_codes SET used_at=? "
                "WHERE code_hash=? AND used_at='' AND expires_at > ? AND failed_attempts < ?",
                (now_iso, code_hash, now_iso, MAX_PAIRING_FAILED_ATTEMPTS),
            )
            if cur.rowcount == 0:
                return None, "expired_or_used"

            target_ep_id = str(row["endpoint_id"])
            ep_row = cur.execute("SELECT * FROM managed_endpoints WHERE id=?", (target_ep_id,)).fetchone()
            if not ep_row:
                return None, "invalid"

            raw_token = f"fmp_ag_{secrets.token_urlsafe(32)}"
            tok_hash = hash_device_token(raw_token)
            preview = make_token_preview(raw_token)
            clean_plat = (platform or "").strip().lower()
            new_plat = clean_plat if clean_plat in VALID_PLATFORMS else str(ep_row["platform"])
            new_tier = str(ep_row["enforce_tier"])
            if new_plat in ("windows_agent", "android_agent", "android_tv_agent") and new_tier == "network":
                new_tier = "agent"
            clean_os = (
                redact_secrets(str(os_info or "")).replace("\r", " ").replace("\n", " ").strip()[:120]
                or str(ep_row["os_info"] or "")
            )
            clean_ver = (
                redact_secrets(str(agent_version or "")).replace("\r", " ").replace("\n", " ").strip()[:40]
                or str(ep_row["agent_version"] or "")
            )

            cur.execute(
                "UPDATE managed_endpoints SET platform=?, enforce_tier=?, agent_token_hash=?, "
                "agent_token_preview=?, os_info=?, agent_version=?, updated_at=? WHERE id=?",
                (new_plat, new_tier, tok_hash, preview, clean_os, clean_ver, now_iso, target_ep_id),
            )
            updated_row = cur.execute("SELECT * FROM managed_endpoints WHERE id=?", (target_ep_id,)).fetchone()
            assert updated_row is not None
            ep_dict = self._row_to_endpoint(updated_row)
            ep_dict["agent_token"] = raw_token
            return ep_dict, ""

    def get_endpoint_by_agent_token(self, raw_token: str) -> tuple[dict[str, Any] | None, str]:
        """Authenticate an agent Bearer token (strictly fmp_ag_*) using constant-time hash comparison."""
        cleaned = (raw_token or "").strip()
        if not cleaned or not cleaned.startswith("fmp_ag_") or len(cleaned) < 20:
            return None, ""
        tok_hash = hash_device_token(cleaned)
        with self.db.transaction() as cur:
            row = cur.execute(
                "SELECT * FROM managed_endpoints WHERE agent_token_hash=?",
                (tok_hash,),
            ).fetchone()
            if not row:
                return None, ""
            stored_hash = str(row["agent_token_hash"] or "")
            if not stored_hash or not hmac.compare_digest(stored_hash, tok_hash):
                return None, ""
            return self._row_to_endpoint(row), stored_hash

    # ----- iOS DoH One-Time Enrollment Tokens (SEC-23) -----
    def create_ios_enroll_token(
        self,
        endpoint_id: str,
        ttl_seconds: int = 300,
        max_downloads: int = 2,
        *,
        now_utc: dt.datetime | None = None,
    ) -> dict[str, Any]:
        ep = self.get_endpoint(endpoint_id)
        if not ep:
            raise ValueError("Không tìm thấy thiết bị.")
        ttl = max(60, min(900, int(ttl_seconds)))
        max_dl = max(1, min(5, int(max_downloads)))
        raw_token = secrets.token_urlsafe(24)  # 192 bits >= 128 bits, URL-safe only
        token_hash = hash_device_token(raw_token)
        base = now_utc.astimezone(dt.timezone.utc) if now_utc else dt.datetime.now(dt.timezone.utc)
        now_iso = base.isoformat(timespec="seconds")
        expires_at = _utc_plus_seconds(ttl, now_utc=base)
        with self.db.transaction() as cur:
            cur.execute(
                "DELETE FROM ios_enroll_tokens WHERE expires_at <= ? OR download_count >= max_downloads",
                (now_iso,),
            )
            cnt = cur.execute("SELECT COUNT(*) FROM ios_enroll_tokens").fetchone()[0]
            if cnt >= MAX_IOS_ENROLL_TOKENS:
                raise ValueError("Quá nhiều liên kết cài đặt iOS đang hoạt động, vui lòng thử lại sau.")
            cur.execute(
                "INSERT INTO ios_enroll_tokens(token_hash, endpoint_id, download_count, max_downloads, expires_at, created_at) "
                "VALUES(?,?,?,?,?,?)",
                (token_hash, endpoint_id, 0, max_dl, expires_at, now_iso),
            )
        return {
            "endpoint_id": endpoint_id,
            "token": raw_token,
            "expires_at": expires_at,
            "ttl_seconds": ttl,
            "max_downloads": max_dl,
        }

    def consume_ios_enroll_token(
        self,
        raw_token: str,
        *,
        now_utc: dt.datetime | None = None,
    ) -> dict[str, Any] | None:
        """Atomically consume one download slot of an iOS OTP enroll token; returns endpoint dict or None."""
        cleaned = (raw_token or "").strip()
        if not cleaned or not (16 <= len(cleaned) <= 128) or any(not (c.isalnum() or c in "-_") for c in cleaned):
            return None
        token_hash = hash_device_token(cleaned)
        base = now_utc.astimezone(dt.timezone.utc) if now_utc else dt.datetime.now(dt.timezone.utc)
        now_iso = base.isoformat(timespec="seconds")
        with self.db.transaction() as cur:
            cur.execute(
                "UPDATE ios_enroll_tokens SET download_count = download_count + 1 "
                "WHERE token_hash=? AND expires_at > ? AND download_count < max_downloads",
                (token_hash, now_iso),
            )
            if cur.rowcount == 0:
                return None
            tok_row = cur.execute(
                "SELECT endpoint_id FROM ios_enroll_tokens WHERE token_hash=?",
                (token_hash,),
            ).fetchone()
            if not tok_row:
                return None
            ep_row = cur.execute(
                "SELECT * FROM managed_endpoints WHERE id=?",
                (tok_row["endpoint_id"],),
            ).fetchone()
            return self._row_to_endpoint(ep_row) if ep_row else None

    # ----- Stateful Single-Use Undo Tokens (CRIT-01 / SEC-19) -----
    def create_undo_token(
        self,
        child_id: str,
        prev_state: dict[str, Any],
        ttl_seconds: int = 300,
        *,
        now_utc: dt.datetime | None = None,
    ) -> str:
        base = now_utc.astimezone(dt.timezone.utc) if now_utc else dt.datetime.now(dt.timezone.utc)
        now_iso = base.isoformat(timespec="seconds")
        ttl = max(30, min(1800, int(ttl_seconds)))
        expires_at = _utc_plus_seconds(ttl, now_utc=base)
        undo_id = f"u_{secrets.token_urlsafe(12)}"
        safe_prev = {
            "is_paused": bool(prev_state.get("is_paused", False)),
            "pause_until": str(prev_state.get("pause_until") or "").strip()[:40],
            "manual_mode": str(prev_state.get("manual_mode") or "").strip().lower()[:16],
            "manual_mode_until": str(prev_state.get("manual_mode_until") or "").strip()[:40],
        }
        prev_json = json.dumps(safe_prev, ensure_ascii=False, separators=(",", ":"))
        with self.db.transaction() as cur:
            cur.execute("DELETE FROM parental_undo_tokens WHERE expires_at <= ? OR used_at != ''", (now_iso,))
            cnt = cur.execute("SELECT COUNT(*) FROM parental_undo_tokens").fetchone()[0]
            if cnt >= MAX_UNDO_TOKENS:
                cur.execute(
                    "DELETE FROM parental_undo_tokens WHERE id IN ("
                    "SELECT id FROM parental_undo_tokens ORDER BY created_at ASC LIMIT ?)",
                    (cnt - MAX_UNDO_TOKENS + 1,),
                )
            cur.execute(
                "INSERT INTO parental_undo_tokens(id, child_id, prev_state_json, expires_at, used_at, created_at) "
                "VALUES(?,?,?,?,?,?)",
                (undo_id, child_id, prev_json, expires_at, "", now_iso),
            )
        return undo_id

    def consume_undo_token_atomic(
        self,
        undo_id: str,
        *,
        now_utc: dt.datetime | None = None,
    ) -> dict[str, Any] | None:
        cleaned = (undo_id or "").strip()
        if not cleaned or len(cleaned) > 64:
            return None
        base = now_utc.astimezone(dt.timezone.utc) if now_utc else dt.datetime.now(dt.timezone.utc)
        now_iso = base.isoformat(timespec="seconds")
        with self.db.transaction() as cur:
            cur.execute(
                "UPDATE parental_undo_tokens SET used_at=? WHERE id=? AND used_at='' AND expires_at > ?",
                (now_iso, cleaned, now_iso),
            )
            if cur.rowcount == 0:
                return None
            row = cur.execute(
                "SELECT id, child_id, prev_state_json FROM parental_undo_tokens WHERE id=?",
                (cleaned,),
            ).fetchone()
            if not row:
                return None
            return {
                "id": row["id"],
                "child_id": row["child_id"],
                "prev_state": _safe_json_loads_dict(row["prev_state_json"]),
            }

    # ----- Usage Daily Logs (shared across all endpoints of a child) -----
    def get_child_usage_today(self, child_id: str, date_local: str) -> dict[str, Any]:
        with self.db.transaction() as cur:
            rows = cur.execute(
                "SELECT * FROM usage_daily_logs WHERE child_id=? AND date_local=?",
                (child_id, date_local),
            ).fetchall()
            total_active = 0
            total_study = 0
            total_bonus = 0
            apps: dict[str, int] = {}
            for r in rows:
                total_active += int(r["active_seconds"])
                total_study += int(r["study_seconds"])
                total_bonus += int(r["bonus_minutes"])
                try:
                    bd = json.loads(r["app_breakdown_json"] or "{}")
                    if isinstance(bd, dict):
                        for k, v in bd.items():
                            apps[str(k)] = apps.get(str(k), 0) + max(0, int(v))
                except (ValueError, TypeError):
                    pass
            return {
                "date_local": date_local,
                "child_id": child_id,
                "active_seconds": total_active,
                "study_seconds": total_study,
                "bonus_minutes": total_bonus,
                "app_breakdown": apps,
            }

    def add_bonus_minutes(self, child_id: str, date_local: str, delta_minutes: int) -> int:
        now = utc_now_iso()
        with self.db.transaction() as cur:
            row = cur.execute(
                "SELECT bonus_minutes FROM usage_daily_logs WHERE date_local=? AND child_id=? AND endpoint_id='_shared'",
                (date_local, child_id),
            ).fetchone()
            current = int(row["bonus_minutes"]) if row else 0
            new_val = max(0, min(600, current + int(delta_minutes)))
            cur.execute(
                "INSERT INTO usage_daily_logs(date_local, child_id, endpoint_id, active_seconds, study_seconds, "
                "bonus_minutes, app_breakdown_json, source_kind, last_seq, updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(date_local, child_id, endpoint_id) DO UPDATE SET bonus_minutes=?, updated_at=?",
                (date_local, child_id, "_shared", 0, 0, new_val, "{}", "portal", 0, now, new_val, now),
            )
            return new_val

    def record_usage_delta(
        self,
        *,
        child_id: str,
        endpoint_id: str,
        date_local: str,
        active_delta_sec: int,
        study_delta_sec: int = 0,
        app_deltas: dict[str, int] | None = None,
        source_kind: str = "adb",
        seq: int = 0,
        boot_id: str = "",
        now_utc: dt.datetime | None = None,
    ) -> dict[str, Any]:
        active_add = max(0, min(3600, int(active_delta_sec)))
        study_add = max(0, min(3600, int(study_delta_sec)))
        clean_boot_id = (boot_id or "").strip()[:64]
        base = now_utc.astimezone(dt.timezone.utc) if now_utc else dt.datetime.now(dt.timezone.utc)
        now = base.isoformat(timespec="seconds")

        if source_kind == "agent" and int(seq) < 1:
            raise ValueError("seq phải là số nguyên dương (>= 1).")

        with self.db.transaction() as cur:
            row = cur.execute(
                "SELECT active_seconds, study_seconds, app_breakdown_json, last_seq, last_boot_id, last_delta_at "
                "FROM usage_daily_logs WHERE date_local=? AND child_id=? AND endpoint_id=?",
                (date_local, child_id, endpoint_id),
            ).fetchone()
            prev_last_seq = int(row["last_seq"]) if row else 0
            prev_boot_id = str(row["last_boot_id"] or "") if row else ""

            rebooted = False
            if source_kind == "agent":
                if row and clean_boot_id and clean_boot_id != prev_boot_id:
                    effective_last_seq = 0
                    rebooted = True
                else:
                    effective_last_seq = prev_last_seq
                if row and not rebooted and int(seq) <= effective_last_seq:
                    return {"deduplicated": True, "active_seconds": int(row["active_seconds"])}
                if (effective_last_seq > 0 and int(seq) > effective_last_seq + 1000) or int(seq) > 1_000_000:
                    raise ValueError("seq jump out of bounds")
                new_seq = int(seq)
            else:
                if row and seq > 0 and prev_last_seq >= seq:
                    return {"deduplicated": True, "active_seconds": int(row["active_seconds"])}
                new_seq = max(prev_last_seq, int(seq))

            cur_active = int(row["active_seconds"]) if row else 0
            cur_study = int(row["study_seconds"]) if row else 0
            bd = _safe_json_loads_dict(row["app_breakdown_json"]) if row else {}

            if app_deltas:
                for raw_app, secs in app_deltas.items():
                    app_name = str(raw_app or "").strip()[:80]
                    if not app_name or any(ord(c) < 32 for c in app_name):
                        continue
                    s_int = max(0, min(3600, int(secs)))
                    if s_int > 0:
                        bd[app_name] = min(86400, int(bd.get(app_name, 0)) + s_int)
                # Keep top 20 apps only (privacy + bounded valid JSON <= 4 KB)
                if len(bd) > 20:
                    top = sorted(bd.items(), key=lambda kv: kv[1], reverse=True)[:20]
                    bd = dict(top)

            new_active = min(86400, cur_active + active_add)
            new_study = min(86400, cur_study + study_add)
            bd_json = json.dumps(bd, ensure_ascii=False, separators=(",", ":"))
            while len(bd_json) > 4000 and bd:
                min_k = min(bd, key=bd.__getitem__)
                bd.pop(min_k, None)
                bd_json = json.dumps(bd, ensure_ascii=False, separators=(",", ":"))
            if len(bd_json) > 4000:
                bd_json = "{}"

            stored_boot_id = clean_boot_id if clean_boot_id else prev_boot_id
            cur.execute(
                "INSERT INTO usage_daily_logs(date_local, child_id, endpoint_id, active_seconds, study_seconds, "
                "bonus_minutes, app_breakdown_json, source_kind, last_seq, last_boot_id, last_delta_at, updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(date_local, child_id, endpoint_id) DO UPDATE SET "
                "active_seconds=?, study_seconds=?, app_breakdown_json=?, source_kind=?, last_seq=?, "
                "last_boot_id=?, last_delta_at=?, updated_at=?",
                (
                    date_local,
                    child_id,
                    endpoint_id,
                    new_active,
                    new_study,
                    0,
                    bd_json,
                    source_kind,
                    new_seq,
                    stored_boot_id,
                    now,
                    now,
                    new_active,
                    new_study,
                    bd_json,
                    source_kind,
                    new_seq,
                    stored_boot_id,
                    now,
                    now,
                ),
            )
            return {"deduplicated": False, "active_seconds": new_active, "study_seconds": new_study}

    def list_usage_history(self, child_id: str, days: int = 7) -> list[dict[str, Any]]:
        limit_days = max(1, min(30, int(days)))
        with self.db.transaction() as cur:
            rows = cur.execute(
                "SELECT date_local, SUM(active_seconds) AS active_sec, SUM(study_seconds) AS study_sec, "
                "SUM(bonus_minutes) AS bonus_min "
                "FROM usage_daily_logs WHERE child_id=? GROUP BY date_local ORDER BY date_local DESC LIMIT ?",
                (child_id, limit_days),
            ).fetchall()
            return [
                {
                    "date_local": r["date_local"],
                    "active_seconds": int(r["active_sec"] or 0),
                    "study_seconds": int(r["study_sec"] or 0),
                    "bonus_minutes": int(r["bonus_min"] or 0),
                }
                for r in rows
            ]

    # ----- Time / Approval Requests (atomic anti-replay + anti-spam) -----
    def _row_to_request(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "child_id": row["child_id"],
            "endpoint_id": row["endpoint_id"] or "",
            "action_kind": row["action_kind"],
            "action_payload": _safe_json_loads_dict(row["action_payload_json"]),
            "requested_minutes": int(row["requested_minutes"]),
            "approved_minutes": int(row["approved_minutes"]),
            "reason": row["reason"],
            "source": row["source"],
            "source_device_id": row["source_device_id"],
            "status": row["status"],
            "decided_by": row["decided_by"],
            "telegram_chat_id": row["telegram_chat_id"],
            "telegram_message_id": row["telegram_message_id"],
            "expires_at": row["expires_at"],
            "created_at": row["created_at"],
            "decided_at": row["decided_at"],
        }

    def expire_stale_requests(self, now_utc: dt.datetime | None = None) -> int:
        now_iso = (now_utc.astimezone(dt.timezone.utc) if now_utc else dt.datetime.now(dt.timezone.utc)).isoformat(
            timespec="seconds"
        )
        with self.db.transaction() as cur:
            cur.execute(
                "UPDATE time_requests SET status='expired', decided_at=? WHERE status='pending' AND expires_at <= ?",
                (now_iso, now_iso),
            )
            return cur.rowcount

    def create_time_request(
        self,
        *,
        child_id: str,
        requested_minutes: int,
        reason: str,
        source: str = "mcp_voice",
        source_device_id: str = "",
        endpoint_id: str | None = None,
        action_kind: str = "bonus_time",
        action_payload: dict[str, Any] | None = None,
        ttl_seconds: int = 600,
        enforce_kid_rate_limit: bool = True,
        now_utc: dt.datetime | None = None,
    ) -> dict[str, Any]:
        base = now_utc.astimezone(dt.timezone.utc) if now_utc else dt.datetime.now(dt.timezone.utc)
        now_iso = base.isoformat(timespec="seconds")
        hour_ago = (base - dt.timedelta(hours=1)).isoformat(timespec="seconds")
        day_ago = (base - dt.timedelta(days=1)).isoformat(timespec="seconds")
        expires_at = _utc_plus_seconds(max(60, min(1800, ttl_seconds)), now_utc=base)
        req_id = f"req_{uuid.uuid4().hex[:10]}"
        clean_reason = redact_secrets(str(reason or "")).replace("\r", " ").replace("\n", " ").strip()[:200]
        req_min = max(0, min(180, int(requested_minutes)))
        safe_payload_json = _safe_json_dumps_bounded(action_payload, max_len=1024, redact=True)

        with self.db.transaction() as cur:
            cur.execute(
                "UPDATE time_requests SET status='expired', decided_at=? WHERE status='pending' AND expires_at <= ?",
                (now_iso, now_iso),
            )
            total_pending = cur.execute(
                "SELECT COUNT(*) FROM time_requests WHERE status='pending'"
            ).fetchone()[0]
            if total_pending >= MAX_PENDING_TIME_REQUESTS:
                raise ValueError("Hàng đợi yêu cầu chờ duyệt đã đầy. Vui lòng xử lý các yêu cầu trước.")

            if enforce_kid_rate_limit:
                pending_cnt = cur.execute(
                    "SELECT COUNT(*) FROM time_requests WHERE child_id=? AND status='pending' AND action_kind=?",
                    (child_id, action_kind),
                ).fetchone()[0]
                if pending_cnt >= MAX_PENDING_REQ_PER_CHILD:
                    raise ValueError("Đang có 1 yêu cầu chờ ba mẹ duyệt. Hãy đợi ba mẹ phản hồi nhé!")
                hour_cnt = cur.execute(
                    "SELECT COUNT(*) FROM time_requests WHERE child_id=? AND created_at >= ?",
                    (child_id, hour_ago),
                ).fetchone()[0]
                if hour_cnt >= MAX_REQ_PER_CHILD_PER_HOUR:
                    raise ValueError("Đã gửi quá số lần yêu cầu cho phép trong 1 giờ qua.")
                day_cnt = cur.execute(
                    "SELECT COUNT(*) FROM time_requests WHERE child_id=? AND created_at >= ?",
                    (child_id, day_ago),
                ).fetchone()[0]
                if day_cnt >= MAX_REQ_PER_CHILD_PER_DAY:
                    raise ValueError("Đã dùng hết lượt gửi yêu cầu trong hôm nay.")

            cur.execute(
                "INSERT INTO time_requests(id, child_id, endpoint_id, action_kind, action_payload_json, "
                "requested_minutes, approved_minutes, reason, source, source_device_id, status, "
                "decided_by, telegram_chat_id, telegram_message_id, expires_at, created_at, decided_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    req_id,
                    child_id,
                    endpoint_id or None,
                    action_kind,
                    safe_payload_json,
                    req_min,
                    0,
                    clean_reason,
                    source,
                    source_device_id,
                    "pending",
                    "",
                    "",
                    "",
                    expires_at,
                    now_iso,
                    "",
                ),
            )
            # FIFO prune finished requests beyond MAX_TIME_REQUESTS
            total = cur.execute("SELECT COUNT(*) FROM time_requests").fetchone()[0]
            if total > MAX_TIME_REQUESTS:
                cur.execute(
                    "DELETE FROM time_requests WHERE id IN ("
                    "SELECT id FROM time_requests WHERE status != 'pending' ORDER BY created_at ASC LIMIT ?)",
                    (total - MAX_TIME_REQUESTS,),
                )
        req = self.get_time_request(req_id)
        assert req is not None
        return req

    def get_time_request(self, request_id: str) -> dict[str, Any] | None:
        with self.db.transaction() as cur:
            row = cur.execute("SELECT * FROM time_requests WHERE id=?", (request_id,)).fetchone()
            return self._row_to_request(row) if row else None

    def list_time_requests(self, status_filter: str = "", limit: int = 50) -> list[dict[str, Any]]:
        self.expire_stale_requests()
        lim = max(1, min(200, int(limit)))
        with self.db.transaction() as cur:
            if status_filter:
                rows = cur.execute(
                    "SELECT * FROM time_requests WHERE status=? ORDER BY created_at DESC LIMIT ?",
                    (status_filter, lim),
                ).fetchall()
            else:
                rows = cur.execute(
                    "SELECT * FROM time_requests ORDER BY created_at DESC LIMIT ?",
                    (lim,),
                ).fetchall()
            return [self._row_to_request(r) for r in rows]

    def attach_telegram_message(self, request_id: str, chat_id: str, message_id: str) -> None:
        with self.db.transaction() as cur:
            cur.execute(
                "UPDATE time_requests SET telegram_chat_id=?, telegram_message_id=? WHERE id=?",
                (str(chat_id), str(message_id), request_id),
            )

    def decide_time_request_atomic(
        self,
        *,
        request_id: str,
        new_status: str,
        decided_by: str,
        approved_minutes: int = 0,
        now_utc: dt.datetime | None = None,
    ) -> tuple[dict[str, Any] | None, str]:
        """
        Atomically transition a pending, non-expired time_request (prevents double-approve race).
        Returns (updated_request, error_reason). error_reason is '' on success.
        """
        if new_status not in ("approved", "denied", "cancelled"):
            raise ValueError("Trạng thái duyệt không hợp lệ.")
        now_iso = (now_utc.astimezone(dt.timezone.utc) if now_utc else dt.datetime.now(dt.timezone.utc)).isoformat(
            timespec="seconds"
        )
        with self.db.transaction() as cur:
            cur.execute(
                "UPDATE time_requests SET status=?, approved_minutes=?, decided_by=?, decided_at=? "
                "WHERE id=? AND status='pending' AND expires_at > ?",
                (new_status, max(0, min(180, int(approved_minutes))), decided_by[:64], now_iso, request_id, now_iso),
            )
            if cur.rowcount == 0:
                existing = cur.execute("SELECT * FROM time_requests WHERE id=?", (request_id,)).fetchone()
                if not existing:
                    return None, "not_found"
                if existing["status"] == "pending" and existing["expires_at"] <= now_iso:
                    cur.execute(
                        "UPDATE time_requests SET status='expired', decided_at=? WHERE id=? AND status='pending'",
                        (now_iso, request_id),
                    )
                    return self._row_to_request(
                        cur.execute("SELECT * FROM time_requests WHERE id=?", (request_id,)).fetchone()
                    ), "expired"
                return self._row_to_request(existing), f"already_{existing['status']}"
            updated = cur.execute("SELECT * FROM time_requests WHERE id=?", (request_id,)).fetchone()
            return self._row_to_request(updated), ""

    # ----- Parental Audit & Tamper Events -----
    def log_event(
        self,
        *,
        event_type: str,
        summary: str,
        severity: str = "info",
        actor: str = "system",
        child_id: str = "",
        endpoint_id: str = "",
        meta: dict[str, Any] | None = None,
    ) -> None:
        sev = severity if severity in ("info", "warn", "critical") else "info"
        safe_summary = redact_secrets(str(summary or "")).replace("\r", " ").replace("\n", " ").strip()[:240]
        safe_meta = _safe_json_dumps_bounded(meta, max_len=1024, redact=True)
        now = utc_now_iso()
        with self.db.transaction() as cur:
            cur.execute(
                "INSERT INTO parental_events(child_id, endpoint_id, event_type, severity, actor, summary, meta_json, created_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (child_id, endpoint_id, event_type[:64], sev, actor[:64], safe_summary, safe_meta, now),
            )
            total = cur.execute("SELECT COUNT(*) FROM parental_events").fetchone()[0]
            if total > MAX_PARENTAL_EVENTS:
                cur.execute(
                    "DELETE FROM parental_events WHERE id IN ("
                    "SELECT id FROM parental_events ORDER BY id ASC LIMIT ?)",
                    (total - MAX_PARENTAL_EVENTS,),
                )

    def list_events(self, child_id: str = "", limit: int = 50) -> list[dict[str, Any]]:
        lim = max(1, min(200, int(limit)))
        with self.db.transaction() as cur:
            if child_id:
                rows = cur.execute(
                    "SELECT * FROM parental_events WHERE child_id=? ORDER BY id DESC LIMIT ?",
                    (child_id, lim),
                ).fetchall()
            else:
                rows = cur.execute(
                    "SELECT * FROM parental_events ORDER BY id DESC LIMIT ?",
                    (lim,),
                ).fetchall()
            return [
                {
                    "id": r["id"],
                    "child_id": r["child_id"],
                    "endpoint_id": r["endpoint_id"],
                    "event_type": r["event_type"],
                    "severity": r["severity"],
                    "actor": r["actor"],
                    "summary": r["summary"],
                    "meta": _safe_json_loads_dict(r["meta_json"]),
                    "created_at": r["created_at"],
                }
                for r in rows
            ]

    def prune_old_records(self, retention_days: int = 30, now_utc: dt.datetime | None = None) -> dict[str, int]:
        days = max(1, min(90, int(retention_days)))
        base = now_utc.astimezone(dt.timezone.utc) if now_utc else dt.datetime.now(dt.timezone.utc)
        cutoff_iso = (base - dt.timedelta(days=days)).isoformat(timespec="seconds")
        cutoff_date = (base - dt.timedelta(days=days)).date().isoformat()
        now_iso = base.isoformat(timespec="seconds")
        with self.db.transaction() as cur:
            cur.execute("DELETE FROM usage_daily_logs WHERE date_local < ?", (cutoff_date,))
            usage_del = cur.rowcount
            cur.execute("DELETE FROM time_requests WHERE status != 'pending' AND created_at < ?", (cutoff_iso,))
            req_del = cur.rowcount
            cur.execute("DELETE FROM parental_events WHERE created_at < ?", (cutoff_iso,))
            ev_del = cur.rowcount
            cur.execute("DELETE FROM agent_pairing_codes WHERE expires_at <= ?", (now_iso,))
            pair_del = cur.rowcount
            cur.execute(
                "DELETE FROM ios_enroll_tokens WHERE expires_at <= ? OR download_count >= max_downloads",
                (now_iso,),
            )
            ios_del = cur.rowcount
            cur.execute(
                "DELETE FROM parental_undo_tokens WHERE expires_at <= ? OR used_at != ''",
                (now_iso,),
            )
            undo_del = cur.rowcount
            # Enforce hard cap on usage_daily_logs
            u_cnt = cur.execute("SELECT COUNT(*) FROM usage_daily_logs").fetchone()[0]
            if u_cnt > MAX_USAGE_ROWS:
                cur.execute(
                    "DELETE FROM usage_daily_logs WHERE rowid IN ("
                    "SELECT rowid FROM usage_daily_logs ORDER BY date_local ASC LIMIT ?)",
                    (u_cnt - MAX_USAGE_ROWS,),
                )
                usage_del += cur.rowcount
            return {
                "usage": usage_del,
                "requests": req_del,
                "events": ev_del,
                "pairings": pair_del,
                "ios_enroll_tokens": ios_del,
                "undo_tokens": undo_del,
            }
