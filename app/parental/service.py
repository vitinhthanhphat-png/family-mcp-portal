# SPDX-License-Identifier: AGPL-3.0-or-later
"""Central ParentalService orchestrator (Store + PolicyEngine + AdGuard + ADB TV + Telegram + SEC-19..25)."""

from __future__ import annotations

import datetime as dt
import json
import logging
import time
from typing import Any

from app.config import Settings
from app.core.vietnamese import remove_diacritics
from app.db import Database, utc_now_iso
from app.gateways.agent_wss import AGENT_PROTOCOL_VERSION, AgentWssHub
from app.parental.adapters.adb_tv import AdbTvAdapter
from app.parental.adapters.agent_push import AgentPushAdapter
from app.parental.adapters.adguard import AdGuardHomeAdapter
from app.parental.models import (
    DEFAULT_TV_ENTERTAINMENT_PACKAGES,
    SERVICE_ALIASES,
    PolicyEvaluation,
    validate_service_list,
)
from app.parental.notifications.telegram import TelegramParentBot
from app.parental.policy_engine import evaluate_child_policy, local_date_str, parse_utc_iso, resolve_timezone
from app.parental.store import ParentalStore
from app.security import (
    AuthRateLimiter,
    audit_log,
    decrypt_stored_secret,
    encrypt_stored_secret,
    generate_totp_secret,
    hash_parent_pin,
    redact_secrets,
    verify_parent_pin,
    verify_totp_code,
)

logger = logging.getLogger("family_mcp.parental.service")

MODE_STRICTNESS_RANK: dict[str, int] = {
    "free": 0,
    "study": 1,
    "quota_exceeded": 2,
    "sleep": 3,
    "locked": 4,
}


class ParentalService:
    """Facade coordinating all Phase 1 Parental Control domains."""

    def __init__(
        self,
        *,
        db: Database,
        settings: Settings,
        adguard: AdGuardHomeAdapter | None = None,
        adb: AdbTvAdapter | None = None,
        telegram: TelegramParentBot | None = None,
        agent_hub: AgentWssHub | None = None,
    ) -> None:
        self.db = db
        self.settings = settings
        self.store = ParentalStore(db)
        self.adguard = adguard or AdGuardHomeAdapter(settings=settings, db=db)
        self.adb = adb or AdbTvAdapter(settings=settings)
        self.telegram = telegram or TelegramParentBot(settings=settings, db=db)
        self.telegram.bind_service(self)
        self.agent_hub = agent_hub or AgentWssHub()
        self.agent_hub.bind_service(self)
        self.agent_push = AgentPushAdapter(self.agent_hub)

        # SEC-19: Dual-threshold rate limiters for PIN/TOTP (3 fails -> 5m; 5 fails -> 30m)
        self._pin_short_limiter = AuthRateLimiter(max_failures=3, window_seconds=900, lockout_seconds=300)
        self._pin_long_limiter = AuthRateLimiter(max_failures=5, window_seconds=1800, lockout_seconds=1800)
        self._used_totp_steps: dict[int, float] = {}
        self._last_pushed_mode: dict[str, str] = {}

    # ----- Lookup & Policy Evaluation -----
    def resolve_child(self, query: str, *, exact_only: bool = False) -> dict[str, Any] | None:
        cleaned = (query or "").strip()
        if not cleaned:
            return None
        by_id = self.store.get_child(cleaned)
        if by_id:
            return by_id
        by_slug = self.store.get_child_by_slug(cleaned)
        if by_slug:
            return by_slug
        norm = remove_diacritics(cleaned).lower()
        for ch in self.store.list_children():
            if norm == ch["slug"] or norm == remove_diacritics(ch["display_name"]).lower():
                return ch
        if exact_only:
            return None
        for ch in self.store.list_children():
            if norm in ch["slug"] or norm in remove_diacritics(ch["display_name"]).lower():
                return ch
        return None

    def evaluate_child(
        self,
        child_id: str,
        now_utc: dt.datetime | None = None,
        *,
        policy_override_id: str = "",
    ) -> PolicyEvaluation:
        child = self.store.get_child(child_id)
        if not child:
            raise ValueError("Không tìm thấy hồ sơ bé.")
        pol_id = (policy_override_id or "").strip() or str(child.get("active_policy_id") or "")
        policy = self.store.get_policy(pol_id) if pol_id else None
        if policy is None and policy_override_id and child.get("active_policy_id"):
            policy = self.store.get_policy(child["active_policy_id"])
        schedules = list(policy["schedules"]) if policy else []
        d_local = local_date_str(now_utc=now_utc, tz_name=self.settings.tz)
        usage = self.store.get_child_usage_today(child_id, d_local)
        return evaluate_child_policy(
            child=child,
            policy=policy,
            schedules=schedules,
            used_seconds=usage["active_seconds"],
            study_seconds=usage["study_seconds"],
            bonus_minutes=usage["bonus_minutes"],
            now_utc=now_utc,
            tz_name=self.settings.tz,
        )

    # ----- Parent PIN (scrypt) & TOTP (RFC 6238) -----
    def pin_status(self) -> dict[str, Any]:
        has_pin = bool(self.db.get_setting("parental_pin_hash", "").strip())
        has_totp = bool(self.db.get_setting("parental_totp_secret_enc", "").strip())
        return {
            "has_pin": has_pin,
            "has_totp": has_totp,
            "allow_voice_pin": bool(self.settings.allow_voice_pin),
            "oob_telegram_ready": self.telegram.is_ready(),
        }

    def set_parent_pin(self, pin: str) -> dict[str, Any]:
        hashed = hash_parent_pin(pin)
        self.db.set_setting("parental_pin_hash", hashed)
        audit_log("parental_pin_updated")
        return self.pin_status()

    def clear_parent_pin(self) -> dict[str, Any]:
        self.db.set_setting("parental_pin_hash", "")
        audit_log("parental_pin_cleared")
        return self.pin_status()

    def setup_parent_totp(self) -> dict[str, Any]:
        secret = generate_totp_secret()
        self.db.set_setting("parental_totp_secret_enc", encrypt_stored_secret(self.settings, secret))
        self.db.set_setting("parental_last_totp_step", "")
        self._used_totp_steps.clear()
        audit_log("parental_totp_rotated")
        otpauth = f"otpauth://totp/FamilyMCP:Parent?secret={secret}&issuer=FamilyMCP"
        return {"totp_secret": secret, "otpauth_uri": otpauth, **self.pin_status()}

    def _prune_used_totp(self) -> None:
        cutoff = time.time() - 180
        stale = [s for s, ts in self._used_totp_steps.items() if ts < cutoff]
        for s in stale:
            self._used_totp_steps.pop(s, None)

    def _load_persisted_lockouts(self) -> dict[str, float]:
        raw = self.db.get_setting("parental_pin_lockouts_json", "").strip()
        if not raw:
            return {}
        try:
            parsed = json.loads(raw)
        except (ValueError, TypeError):
            return {}
        if not isinstance(parsed, dict):
            return {}
        now_wall = time.time()
        out: dict[str, float] = {}
        for k, v in parsed.items():
            try:
                until = float(v)
            except (TypeError, ValueError):
                continue
            if until > now_wall:
                out[str(k)[:80]] = until
        return out

    def _save_persisted_lockouts(self, lockouts: dict[str, float]) -> None:
        now_wall = time.time()
        cleaned = {k: v for k, v in lockouts.items() if v > now_wall}
        if len(cleaned) > 128:
            top = sorted(cleaned.items(), key=lambda kv: kv[1], reverse=True)[:128]
            cleaned = dict(top)
        self.db.set_setting("parental_pin_lockouts_json", json.dumps(cleaned, separators=(",", ":")))

    def _record_pin_failure_state(self, dev_key: str, glob_key: str) -> int:
        lock_short = max(
            self._pin_short_limiter.record_failure(dev_key),
            self._pin_short_limiter.record_failure(glob_key),
        )
        lock_long = max(
            self._pin_long_limiter.record_failure(dev_key),
            self._pin_long_limiter.record_failure(glob_key),
        )
        lock_secs = max(lock_short, lock_long)
        if lock_secs > 0:
            lockouts = self._load_persisted_lockouts()
            until = time.time() + lock_secs
            lockouts[dev_key] = max(lockouts.get(dev_key, 0.0), until)
            lockouts[glob_key] = max(lockouts.get(glob_key, 0.0), until)
            self._save_persisted_lockouts(lockouts)
        return lock_secs

    def _reset_pin_failure_state(self, dev_key: str, glob_key: str) -> None:
        for limiter in (self._pin_short_limiter, self._pin_long_limiter):
            limiter.reset(dev_key)
            limiter.reset(glob_key)
        lockouts = self._load_persisted_lockouts()
        if dev_key in lockouts or glob_key in lockouts:
            lockouts.pop(dev_key, None)
            lockouts.pop(glob_key, None)
            self._save_persisted_lockouts(lockouts)

    async def verify_parent_code(
        self,
        code: str,
        *,
        device_id: str = "unknown",
        is_voice: bool = False,
        now_ts: int | None = None,
    ) -> tuple[bool, str]:
        """
        Verify Parent TOTP (always allowed, single-use per 30s step) or scrypt PIN
        (blocked on voice unless ALLOW_VOICE_PIN=1), with 3-fail/5m and 5-fail/30m lockout (SEC-19).
        """
        dev_key = f"pin:device:{device_id}"
        glob_key = "pin:global"

        # Check persisted lockouts (survives container/process restart — MED-07)
        persisted_lockouts = self._load_persisted_lockouts()
        now_wall = time.time()
        for k in (dev_key, glob_key):
            until = persisted_lockouts.get(k, 0.0)
            if until > now_wall:
                rem = max(1, int(until - now_wall))
                return False, f"Xác thực phụ huynh đang tạm khóa {rem} giây do nhập sai nhiều lần."

        for limiter in (self._pin_long_limiter, self._pin_short_limiter):
            for k in (dev_key, glob_key):
                rem = limiter.check_locked(k)
                if rem > 0:
                    return False, f"Xác thực phụ huynh đang tạm khóa {rem} giây do nhập sai nhiều lần."

        cleaned = (code or "").strip().replace(" ", "")
        if not cleaned:
            return False, "Thiếu mã xác thực phụ huynh."

        # 1. Try RFC 6238 TOTP first (safe over voice too because single-use 30s)
        enc_totp = self.db.get_setting("parental_totp_secret_enc", "").strip()
        if enc_totp and len(cleaned) == 6 and cleaned.isdigit():
            secret = decrypt_stored_secret(self.settings, enc_totp)
            matched_step = verify_totp_code(secret, cleaned, now_ts=now_ts, window=1)
            if matched_step is not None:
                self._prune_used_totp()
                raw_last_step = self.db.get_setting("parental_last_totp_step", "").strip()
                persisted_step = int(raw_last_step) if raw_last_step.isdigit() else -1
                if matched_step in self._used_totp_steps or matched_step <= persisted_step:
                    lock_secs = self._record_pin_failure_state(dev_key, glob_key)
                    audit_log("parental_totp_replayed", device_id=device_id, is_voice=is_voice, locked=bool(lock_secs))
                    return False, "Mã TOTP này đã được sử dụng. Hãy đợi mã 6 số tiếp theo."
                self._used_totp_steps[matched_step] = time.time()
                self.db.set_setting("parental_last_totp_step", str(matched_step))
                self._reset_pin_failure_state(dev_key, glob_key)
                return True, "totp"

        # 2. Try local scrypt PIN (disabled on voice unless ALLOW_VOICE_PIN=1)
        stored_pin = self.db.get_setting("parental_pin_hash", "").strip()
        if stored_pin and (not is_voice or self.settings.allow_voice_pin):
            if verify_parent_pin(cleaned, stored_pin):
                self._reset_pin_failure_state(dev_key, glob_key)
                return True, "pin"

        # Failure: record on both short (3->5m) and long (5->30m) limiters
        lock_secs = self._record_pin_failure_state(dev_key, glob_key)
        locked = bool(lock_secs)
        audit_log("parental_pin_failed", device_id=device_id, is_voice=is_voice, locked=locked)
        self.store.log_event(
            event_type="pin_failed",
            severity="critical" if locked else "warn",
            actor=device_id,
            summary=f"Sai mã xác thực phụ huynh trên thiết bị {device_id}" + (" (đã khóa tạm)" if locked else ""),
        )
        if locked:
            await self.telegram.send_alert(
                f"pin_lock:{device_id}",
                f"🚨 CẢNH BÁO BẢO MẬT: Phát hiện nhập sai mã xác thực phụ huynh liên tiếp trên '{device_id}'! "
                f"Hệ thống đã tạm khóa xác thực.",
                bypass_cooldown=True,
            )
            return False, "Nhập sai mã xác thực quá số lần cho phép — đã tạm khóa và báo Telegram ba mẹ."
        return False, "Mã xác thực phụ huynh không đúng."

    def _resolve_child_policy_version(self, child_id: str, policy_override_id: str = "") -> int:
        if policy_override_id:
            pol_ov = self.store.get_policy(policy_override_id)
            if pol_ov:
                return int(pol_ov["version"])
        child = self.store.get_child(child_id)
        if not child or not child.get("active_policy_id"):
            return 1
        pol = self.store.get_policy(child["active_policy_id"])
        return int(pol["version"]) if pol else 1

    async def revoke_endpoint_token(self, endpoint_id: str) -> bool:
        """Revoke stored agent token hash and immediately sever any live /ws/agent connection (4003)."""
        ok = self.store.revoke_endpoint_token(endpoint_id)
        if ok:
            await self.agent_hub.disconnect_endpoint(endpoint_id, code=4003, reason="token_revoked")
        return ok

    # ----- Quick Controls & Enforcement -----
    async def set_child_mode(
        self,
        child_id: str,
        *,
        mode: str,
        duration_minutes: int | None = None,
        actor: str = "portal",
        notify_shared_undo: bool = False,
        enforce_monotonic: bool = False,
    ) -> dict[str, Any]:
        child = self.store.get_child(child_id)
        if not child:
            raise ValueError("Không tìm thấy hồ sơ bé.")
        clean_mode = (mode or "").strip().lower()
        if clean_mode not in ("", "study", "sleep", "locked", "free"):
            raise ValueError("Chế độ phải là: study, sleep, locked, free hoặc rỗng (tự động theo lịch).")

        now_utc = dt.datetime.now(dt.timezone.utc)
        prev_state = {
            "is_paused": bool(child.get("is_paused", False)),
            "pause_until": str(child.get("pause_until") or ""),
            "manual_mode": str(child.get("manual_mode") or ""),
            "manual_mode_until": str(child.get("manual_mode_until") or ""),
        }
        cur_ev = self.evaluate_child(child_id, now_utc=now_utc)

        until_iso = ""
        new_until_dt: dt.datetime | None = None
        if duration_minutes is not None and int(duration_minutes) > 0:
            new_until_dt = now_utc + dt.timedelta(minutes=max(1, min(720, int(duration_minutes))))
            until_iso = new_until_dt.isoformat(timespec="seconds")

        if enforce_monotonic:
            target_rank = MODE_STRICTNESS_RANK.get(clean_mode, -1)
            cur_rank = MODE_STRICTNESS_RANK.get(cur_ev.effective_mode, 0)
            if target_rank < cur_rank:
                raise ValueError(
                    f"Không thể hạ mức khóa từ '{cur_ev.effective_mode}' xuống '{clean_mode or 'auto'}' qua lệnh thoại không xác thực."
                )
            if new_until_dt is not None and cur_ev.effective_mode in ("locked", "sleep"):
                active_expiries: list[dt.datetime | None] = []
                if child.get("is_paused"):
                    p_exp = parse_utc_iso(child.get("pause_until"))
                    if p_exp is None or p_exp > now_utc:
                        active_expiries.append(p_exp)
                if str(child.get("manual_mode") or "").strip().lower() in ("locked", "sleep"):
                    m_exp = parse_utc_iso(child.get("manual_mode_until"))
                    if m_exp is None or m_exp > now_utc:
                        active_expiries.append(m_exp)
                if not active_expiries or any(exp is None or exp > new_until_dt for exp in active_expiries):
                    raise ValueError(
                        "Không thể rút ngắn thời hạn khóa/giờ ngủ đang hoạt động qua lệnh thoại không xác thực."
                    )

        is_paused = clean_mode == "locked"
        updated = self.store.update_child(
            child_id,
            is_paused=is_paused,
            pause_until=until_iso if is_paused else "",
            manual_mode=clean_mode,
            manual_mode_until=until_iso,
        )
        assert updated is not None
        self.store.log_event(
            child_id=child_id,
            event_type="mode_changed",
            severity="info",
            actor=actor,
            summary=f"Đổi chế độ '{updated['display_name']}' -> {clean_mode or 'auto'}"
            + (f" ({duration_minutes}p)" if duration_minutes else ""),
        )
        audit_log("parental_mode_changed", child_id=child_id, mode=clean_mode or "auto", actor=actor)
        enforced = await self.reconcile_child(
            child_id,
            unlock_until_iso=until_iso if clean_mode == "free" else "",
        )

        undo_id = ""
        if notify_shared_undo and clean_mode in ("locked", "study", "sleep") and self.telegram.is_ready():
            undo_id = self.store.create_undo_token(child_id, prev_state, ttl_seconds=300, now_utc=now_utc)
            await self.telegram.send_message(
                f"ℹ️ Loa dùng chung vừa bật chế độ '{clean_mode}' cho {updated['display_name']} (tác nhân: {actor}).",
                reply_markup={"inline_keyboard": [[{"text": "↩️ Hoàn tác ngay", "callback_data": f"undo:{undo_id}"}]]},
            )
        out: dict[str, Any] = {
            "ok": True,
            "child_id": child_id,
            "child_name": updated["display_name"],
            "mode": clean_mode or "auto",
            "evaluation": enforced["evaluation"],
            "enforced": enforced["results"],
        }
        if undo_id:
            out["undo_id"] = undo_id
        return out

    async def apply_undo_token(self, undo_id: str, actor: str = "telegram") -> dict[str, Any]:
        """Atomically consume a single-use undo token and restore the exact prior child lock/mode state."""
        consumed = self.store.consume_undo_token_atomic(undo_id)
        if not consumed:
            raise ValueError("Mã hoàn tác không hợp lệ, đã sử dụng hoặc đã hết hạn.")
        child_id = str(consumed["child_id"])
        prev = consumed.get("prev_state") or {}
        child = self.store.get_child(child_id)
        if not child:
            raise ValueError("Không tìm thấy hồ sơ bé để hoàn tác.")
        updated = self.store.update_child(
            child_id,
            is_paused=bool(prev.get("is_paused", False)),
            pause_until=str(prev.get("pause_until") or ""),
            manual_mode=str(prev.get("manual_mode") or ""),
            manual_mode_until=str(prev.get("manual_mode_until") or ""),
        )
        assert updated is not None
        self.store.log_event(
            child_id=child_id,
            event_type="mode_undone",
            severity="info",
            actor=actor,
            summary=f"Hoàn tác trạng thái trước đó cho '{updated['display_name']}' (bởi {actor}).",
        )
        audit_log("parental_mode_undone", child_id=child_id, undo_id=undo_id, actor=actor)
        enforced = await self.reconcile_child(
            child_id,
            unlock_until_iso=updated["manual_mode_until"] if updated["manual_mode"] == "free" else "",
        )
        return {
            "ok": True,
            "child_id": child_id,
            "child_name": updated["display_name"],
            "restored_state": {
                "is_paused": updated["is_paused"],
                "pause_until": updated["pause_until"],
                "manual_mode": updated["manual_mode"],
                "manual_mode_until": updated["manual_mode_until"],
            },
            "evaluation": enforced["evaluation"],
            "enforced": enforced["results"],
        }

    async def grant_bonus_and_unlock(
        self,
        child_id: str,
        *,
        minutes: int = 15,
        actor: str = "portal",
        unlock_temporarily: bool = True,
    ) -> dict[str, Any]:
        child = self.store.get_child(child_id)
        if not child:
            raise ValueError("Không tìm thấy hồ sơ bé.")
        add_min = max(1, min(180, int(minutes)))
        d_local = local_date_str(tz_name=self.settings.tz)
        total_bonus = self.store.add_bonus_minutes(child_id, d_local, add_min)

        until_iso = ""
        if unlock_temporarily:
            until_iso = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=add_min)).isoformat(timespec="seconds")
            self.store.update_child(
                child_id,
                is_paused=False,
                pause_until="",
                manual_mode="free",
                manual_mode_until=until_iso,
            )

        self.store.log_event(
            child_id=child_id,
            event_type="bonus_granted",
            severity="info",
            actor=actor,
            summary=f"Thưởng +{add_min} phút cho {child['display_name']} (tổng thưởng hôm nay: {total_bonus}p).",
        )
        audit_log("parental_bonus_granted", child_id=child_id, minutes=add_min, actor=actor)
        enforced = await self.reconcile_child(child_id, unlock_until_iso=until_iso)
        return {
            "ok": True,
            "child_id": child_id,
            "child_name": child["display_name"],
            "added_minutes": add_min,
            "total_bonus_today": total_bonus,
            "evaluation": enforced["evaluation"],
        }

    async def toggle_service_filter(
        self,
        child_id: str,
        *,
        service: str,
        blocked: bool,
        actor: str = "portal",
    ) -> dict[str, Any]:
        child = self.store.get_child(child_id)
        if not child:
            raise ValueError("Không tìm thấy hồ sơ bé.")
        svc_key = (service or "").strip().lower()
        targets = list(SERVICE_ALIASES.get(svc_key) or validate_service_list([svc_key], max_items=1))
        if not targets:
            raise ValueError(f"Dịch vụ '{service}' không được hỗ trợ.")

        pol_id = child.get("active_policy_id")
        policy = self.store.get_policy(pol_id) if pol_id else None
        if not policy:
            policy = self.store.create_policy(name=f"Chính sách {child['display_name']}")
            self.store.update_child(child_id, active_policy_id=policy["id"])

        current = list(policy["blocked_services"])
        if blocked:
            for t in targets:
                if t not in current:
                    current.append(t)
        else:
            current = [s for s in current if s not in set(targets)]
        self.store.update_policy(policy["id"], blocked_services=current)
        self.store.log_event(
            child_id=child_id,
            event_type="filter_toggled",
            severity="info",
            actor=actor,
            summary=f"{'Chặn' if blocked else 'Mở'} {', '.join(targets)} cho {child['display_name']}.",
        )
        audit_log("parental_filter_toggled", child_id=child_id, service=svc_key, blocked=blocked, actor=actor)
        enforced = await self.reconcile_child(child_id)
        return {
            "ok": True,
            "child_id": child_id,
            "child_name": child["display_name"],
            "services": targets,
            "blocked": blocked,
            "blocked_services": current,
            "evaluation": enforced["evaluation"],
        }

    # ----- Approval Requests (Kids Bonus & Voice OOB 2FA) -----
    async def create_approval_request(
        self,
        *,
        child_id: str,
        requested_minutes: int = 15,
        reason: str = "",
        source: str = "mcp_voice",
        source_device_id: str = "",
        endpoint_id: str | None = None,
        action_kind: str = "bonus_time",
        action_payload: dict[str, Any] | None = None,
        ttl_seconds: int = 600,
        enforce_kid_rate_limit: bool = True,
    ) -> dict[str, Any]:
        child = self.store.get_child(child_id)
        if not child:
            raise ValueError("Không tìm thấy hồ sơ bé.")
        req = self.store.create_time_request(
            child_id=child_id,
            requested_minutes=requested_minutes,
            reason=reason,
            source=source,
            source_device_id=source_device_id,
            endpoint_id=endpoint_id,
            action_kind=action_kind,
            action_payload=action_payload,
            ttl_seconds=ttl_seconds,
            enforce_kid_rate_limit=enforce_kid_rate_limit,
        )
        ev = self.evaluate_child(child_id).to_dict()
        sent = await self.telegram.send_approval_request(req, child, ev)
        if sent:
            self.store.attach_telegram_message(req["id"], sent[0]["chat_id"], sent[0]["message_id"])
            req = self.store.get_time_request(req["id"]) or req
        self.store.log_event(
            child_id=child_id,
            endpoint_id=endpoint_id or "",
            event_type="approval_requested",
            severity="info",
            actor=source_device_id or source,
            summary=f"Tạo yêu cầu {action_kind} ({requested_minutes}p) cho {child['display_name']}: {reason[:80]}",
        )
        return {"ok": True, "request": req, "telegram_notified": bool(sent)}

    async def decide_request(
        self,
        request_id: str,
        *,
        decision: str,
        approved_minutes: int | None = None,
        decided_by: str = "portal",
    ) -> dict[str, Any]:
        """Atomically approve, deny, or lockday a pending request and sync Web UI <-> Telegram."""
        clean_dec = (decision or "").strip().lower()
        if clean_dec not in ("approve", "deny", "lockday"):
            raise ValueError("Quyết định phải là approve, deny hoặc lockday.")

        existing = self.store.get_time_request(request_id)
        if not existing:
            return {"ok": False, "not_found": True, "detail": "Không tìm thấy yêu cầu."}

        new_status = "approved" if clean_dec == "approve" else "denied"
        final_min = 0
        if clean_dec == "approve":
            final_min = int(approved_minutes if approved_minutes is not None else existing["requested_minutes"])
            final_min = max(0, min(180, final_min))

        updated, err = self.store.decide_time_request_atomic(
            request_id=request_id,
            new_status=new_status,
            decided_by=decided_by,
            approved_minutes=final_min,
        )
        if err:
            reason_map = {
                "not_found": "Không tìm thấy yêu cầu.",
                "expired": "Yêu cầu đã hết hạn.",
                "already_approved": f"Yêu cầu này đã được duyệt trước đó bởi {updated['decided_by'] if updated else ''}.",
                "already_denied": f"Yêu cầu này đã bị từ chối trước đó bởi {updated['decided_by'] if updated else ''}.",
            }
            return {
                "ok": False,
                "conflict": True,
                "reason": err,
                "detail": reason_map.get(err, f"Yêu cầu đã được xử lý ({err})."),
                "request": updated,
            }
        assert updated is not None
        child = self.store.get_child(updated["child_id"])
        child_name = child["display_name"] if child else updated["child_id"]
        kind = updated.get("action_kind", "bonus_time")
        payload = updated.get("action_payload") or {}

        if clean_dec == "approve":
            if kind == "bonus_time":
                await self.grant_bonus_and_unlock(updated["child_id"], minutes=final_min or 15, actor=decided_by)
                summary_vi = f"✅ Đã duyệt +{final_min or 15} phút cho {child_name} (bởi {decided_by})."
            elif kind == "unlock_temp":
                await self.set_child_mode(
                    updated["child_id"], mode="free", duration_minutes=final_min or 30, actor=decided_by
                )
                summary_vi = f"✅ Đã mở khóa tạm {final_min or 30} phút cho {child_name} (bởi {decided_by})."
            elif kind == "resume_auto":
                await self.set_child_mode(updated["child_id"], mode="", actor=decided_by)
                summary_vi = f"✅ Đã mở lại chế độ bình thường theo lịch cho {child_name} (bởi {decided_by})."
            elif kind == "unblock_service":
                svc = str(payload.get("service") or "youtube")
                await self.toggle_service_filter(updated["child_id"], service=svc, blocked=False, actor=decided_by)
                summary_vi = f"✅ Đã mở dịch vụ {svc} cho {child_name} (bởi {decided_by})."
            else:
                await self.grant_bonus_and_unlock(updated["child_id"], minutes=final_min or 15, actor=decided_by)
                summary_vi = f"✅ Đã duyệt yêu cầu {kind} cho {child_name}."
        elif clean_dec == "lockday":
            await self.set_child_mode(updated["child_id"], mode="locked", actor=decided_by)
            summary_vi = f"🔒 Đã từ chối và khóa thiết bị của {child_name} (bởi {decided_by})."
        else:
            summary_vi = f"❌ Đã từ chối yêu cầu của {child_name} (bởi {decided_by})."

        self.store.log_event(
            child_id=updated["child_id"],
            event_type=f"request_{clean_dec}",
            severity="info",
            actor=decided_by,
            summary=summary_vi,
        )
        audit_log("parental_request_decided", request_id=request_id, decision=clean_dec, actor=decided_by)

        # If decided from Web Portal, update Telegram message to clear inline keyboard buttons
        if not decided_by.startswith("telegram:") and updated.get("telegram_chat_id") and updated.get("telegram_message_id"):
            await self.telegram.edit_message_text(
                updated["telegram_chat_id"], updated["telegram_message_id"], summary_vi
            )
        return {"ok": True, "request": updated, "summary_vi": summary_vi}

    # ----- Reconciliation (AdGuard Home + ADB TV + Online Agents) -----
    async def reconcile_child(
        self,
        child_id: str,
        *,
        now_utc: dt.datetime | None = None,
        enforce_adb_actions: bool = True,
        push_agents: bool = True,
        unlock_until_iso: str = "",
    ) -> dict[str, Any]:
        ev = self.evaluate_child(child_id, now_utc=now_utc)
        endpoints = self.store.list_endpoints(child_id=child_id)
        results: list[dict[str, Any]] = []
        block_all_ids: list[str] = []

        # Collect block-all endpoints across ALL children (honoring endpoint policy overrides)
        for ch in self.store.list_children():
            ch_ev = ev if ch["id"] == child_id else self.evaluate_child(ch["id"], now_utc=now_utc)
            for ep in self.store.list_endpoints(child_id=ch["id"]):
                ep_ov = str(ep.get("policy_override_id") or "")
                ep_ev = (
                    self.evaluate_child(ch["id"], now_utc=now_utc, policy_override_id=ep_ov)
                    if ep_ov
                    else ch_ev
                )
                if ep_ev.network_action == "block_all":
                    block_all_ids.append(ep["id"])

        for ep in endpoints:
            ep_ov = str(ep.get("policy_override_id") or "")
            ep_ev = (
                self.evaluate_child(child_id, now_utc=now_utc, policy_override_id=ep_ov)
                if ep_ov
                else ev
            )
            pol_ver = self._resolve_child_policy_version(child_id, policy_override_id=ep_ov)
            r_ag = await self.adguard.sync_endpoint(ep, ep_ev)
            res_item: dict[str, Any] = {"endpoint_id": ep["id"], "adguard": r_ag}
            if push_agents and self.agent_hub.is_online(ep["id"]):
                res_item["agent"] = await self.agent_push.enforce_endpoint(
                    ep,
                    ep_ev,
                    policy_version=pol_ver,
                    unlock_until_iso=unlock_until_iso,
                )
                self._last_pushed_mode[ep["id"]] = ep_ev.effective_mode
            if enforce_adb_actions and ep["platform"] == "android_tv_adb" and ep.get("lan_ip"):
                if ep_ev.effective_mode in ("locked", "sleep", "quota_exceeded"):
                    try:
                        r_adb = await self.adb.sleep_tv(
                            ep["lan_ip"], ep["adb_port"], DEFAULT_TV_ENTERTAINMENT_PACKAGES
                        )
                        res_item["adb"] = r_adb
                        if r_adb.get("ok"):
                            self.store.update_endpoint(ep["id"], last_state="locked", last_seen_at=utc_now_iso())
                    except ValueError as exc:
                        res_item["adb"] = {"ok": False, "detail": str(exc)}
                elif ep_ev.effective_mode == "study":
                    stopped_any = False
                    for pkg in DEFAULT_TV_ENTERTAINMENT_PACKAGES:
                        try:
                            r_stop = await self.adb.force_stop(ep["lan_ip"], ep["adb_port"], pkg)
                            if r_stop.get("ok"):
                                stopped_any = True
                        except ValueError:
                            break
                    res_item["adb"] = {"ok": True, "study_enforced": stopped_any}
            results.append(res_item)

        rules_res = await self.adguard.sync_block_all_rules(block_all_ids)
        return {"evaluation": ev.to_dict(), "results": results, "adguard_rules": rules_res}

    async def reconcile_all(self, *, now_utc: dt.datetime | None = None, tick_seconds: int = 30) -> dict[str, Any]:
        self.store.expire_stale_requests(now_utc=now_utc)
        d_local = local_date_str(now_utc=now_utc, tz_name=self.settings.tz)
        children = self.store.list_children()
        block_all_ids: list[str] = []
        synced = 0

        for ch in children:
            try:
                base_ev = self.evaluate_child(ch["id"], now_utc=now_utc)
                endpoints = self.store.list_endpoints(child_id=ch["id"])
            except Exception as exc:
                logger.warning("Reconcile child %s failed: %s", ch.get("id"), redact_secrets(str(exc))[:140])
                continue

            for ep in endpoints:
                try:
                    ep_ov = str(ep.get("policy_override_id") or "")
                    ev = (
                        self.evaluate_child(ch["id"], now_utc=now_utc, policy_override_id=ep_ov)
                        if ep_ov
                        else base_ev
                    )
                    pol_ver = self._resolve_child_policy_version(ch["id"], policy_override_id=ep_ov)
                    if ev.network_action == "block_all":
                        block_all_ids.append(ep["id"])

                    await self.adguard.sync_endpoint(ep, ev)
                    synced += 1

                    if self.agent_hub.is_online(ep["id"]):
                        mode_changed = self._last_pushed_mode.get(ep["id"]) != ev.effective_mode
                        if (
                            mode_changed
                            or ev.effective_mode in ("locked", "sleep", "quota_exceeded")
                            or int(ep.get("last_policy_version") or 0) != pol_ver
                        ):
                            await self.agent_push.enforce_endpoint(ep, ev, policy_version=pol_ver)
                            self._last_pushed_mode[ep["id"]] = ev.effective_mode
                    else:
                        self._last_pushed_mode.pop(ep["id"], None)

                    if ep["platform"] == "android_tv_adb" and ep.get("lan_ip") and self.adb.is_available():
                        try:
                            probe = await self.adb.probe_state(ep["lan_ip"], ep["adb_port"])
                        except ValueError:
                            continue
                        if probe.get("ok"):
                            awake = bool(probe.get("awake"))
                            fg = str(probe.get("foreground_package") or "")
                            self.store.update_endpoint(
                                ep["id"],
                                last_state="online" if awake else "offline",
                                last_seen_at=utc_now_iso(),
                                last_foreground_app=fg,
                            )
                            if awake and ev.effective_mode in ("locked", "sleep", "quota_exceeded"):
                                await self.adb.sleep_tv(ep["lan_ip"], ep["adb_port"], DEFAULT_TV_ENTERTAINMENT_PACKAGES)
                                self.store.log_event(
                                    child_id=ch["id"],
                                    endpoint_id=ep["id"],
                                    event_type="adb_enforce_relock",
                                    severity="warn",
                                    actor="scheduler",
                                    summary=f"TV '{ep['name']}' bật lại trong lúc khóa ({ev.effective_mode}) — đã tự khóa lại.",
                                )
                            elif awake and fg:
                                self.store.record_usage_delta(
                                    child_id=ch["id"],
                                    endpoint_id=ep["id"],
                                    date_local=d_local,
                                    active_delta_sec=tick_seconds,
                                    app_deltas={fg: tick_seconds},
                                    source_kind="adb",
                                )
                                if ev.effective_mode == "study" and fg in DEFAULT_TV_ENTERTAINMENT_PACKAGES:
                                    await self.adb.force_stop(ep["lan_ip"], ep["adb_port"], fg)
                                    await self.adb.go_home(ep["lan_ip"], ep["adb_port"])
                except Exception as exc:
                    logger.warning(
                        "Reconcile endpoint %s failed: %s",
                        ep.get("id"),
                        redact_secrets(str(exc))[:140],
                    )

        await self.adguard.sync_block_all_rules(block_all_ids)
        return {"children": len(children), "endpoints_synced": synced, "blocked_all": len(block_all_ids)}

    # ----- Reporting & Dashboard Overview -----
    def format_status_text(self, child_slug: str = "") -> str:
        children = self.store.list_children()
        if child_slug:
            found = self.resolve_child(child_slug)
            if not found:
                return f"Không tìm thấy hồ sơ bé '{child_slug}'."
            children = [found]
        if not children:
            return "Chưa có hồ sơ bé nào được tạo trong Quản lý Phụ huynh."

        mode_vi = {
            "free": "🟢 Tự do",
            "study": "📚 Giờ học",
            "sleep": "🌙 Giờ ngủ",
            "locked": "🔒 Đang khóa",
            "quota_exceeded": "⏳ Hết giờ",
        }
        lines = ["🛡️ TỔNG QUAN QUẢN LÝ BÉ:"]
        for ch in children:
            ev = self.evaluate_child(ch["id"])
            used_m = ev.used_seconds // 60
            lim_m = ev.limit_seconds // 60
            rem_m = ev.remaining_seconds // 60 if ev.remaining_seconds >= 0 else -1
            eps = self.store.list_endpoints(child_id=ch["id"])
            quota_s = f"{used_m}/{lim_m}p (còn {rem_m}p)" if lim_m > 0 else f"{used_m}p (không giới hạn)"
            lines.append(
                f"• {ch['avatar_emoji']} {ch['display_name']} [{mode_vi.get(ev.effective_mode, ev.effective_mode)}]: "
                f"{quota_s}, thưởng {ch['reward_points']} điểm, {len(eps)} thiết bị."
            )
        pending = self.store.list_time_requests(status_filter="pending", limit=10)
        if pending:
            lines.append(f"⏳ Đang có {len(pending)} yêu cầu chờ phụ huynh duyệt.")
        return "\n".join(lines)

    async def send_daily_report_if_due(self, now_utc: dt.datetime | None = None) -> bool:
        if not self.telegram.is_ready():
            return False
        now = now_utc.astimezone(dt.timezone.utc) if now_utc else dt.datetime.now(dt.timezone.utc)
        local_dt = now.astimezone(resolve_timezone(self.settings.tz))
        today = local_dt.date().isoformat()
        target_hhmm = self.db.get_setting("parental_daily_report_hhmm", self.settings.parental_daily_report_hhmm).strip() or "21:00"
        if local_dt.strftime("%H:%M") < target_hhmm:
            return False
        if self.db.get_setting("parental_daily_report_last_date", "").strip() == today:
            return False
        children = self.store.list_children()
        if not children:
            return False
        report = f"📊 BÁO CÁO CUỐI NGÀY ({today})\n" + self.format_status_text()
        sent = await self.telegram.send_message(report)
        if sent:
            self.db.set_setting("parental_daily_report_last_date", today)
            return True
        return False

    def get_overview(self) -> dict[str, Any]:
        children = self.store.list_children()
        child_cards: list[dict[str, Any]] = []
        total_endpoints = 0
        online_endpoints = 0
        for ch in children:
            ev = self.evaluate_child(ch["id"]).to_dict()
            eps = []
            for e in self.store.list_endpoints(child_id=ch["id"]):
                is_ws = self.agent_hub.is_online(e["id"])
                eps.append({**e, "ws_online": is_ws, "agent_online": is_ws})
            total_endpoints += len(eps)
            online_endpoints += sum(1 for e in eps if e.get("last_state") == "online" or e.get("ws_online"))
            child_cards.append({**ch, "evaluation": ev, "endpoints": eps})

        pending_reqs = self.store.list_time_requests(status_filter="pending", limit=50)
        policies = self.store.list_policies()
        events = self.store.list_events(limit=30)
        return {
            "children": child_cards,
            "policies": policies,
            "pending_requests": pending_reqs,
            "events": events,
            "stats": {
                "children_count": len(children),
                "endpoints_count": total_endpoints,
                "endpoints_online": online_endpoints,
                "agents_online": self.agent_hub.online_count(),
                "pending_requests_count": len(pending_reqs),
            },
            "infrastructure": {
                "adguard": self.adguard.public_status(),
                "telegram": self.telegram.public_status(),
                "agent_hub": {
                    "online_count": self.agent_hub.online_count(),
                    "ws_path": "/ws/agent",
                    "protocol_version": AGENT_PROTOCOL_VERSION,
                },
                "adb": {
                    "enabled": bool(self.settings.adb_enabled and not self.settings.block_private_upstreams),
                    "library_available": self.adb.is_available(),
                    "allowed_ports": list(self.settings.adb_allowed_ports),
                    "key_fingerprint": self.adb.get_public_key_fingerprint(),
                },
                "pin": self.pin_status(),
                "daily_report_hhmm": self.db.get_setting(
                    "parental_daily_report_hhmm", self.settings.parental_daily_report_hhmm
                ),
            },
        }
