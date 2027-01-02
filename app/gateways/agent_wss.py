# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Agent WebSocket Hub (/ws/agent) & Single-Use Pairing Enrollment (POST /api/agent/pair) — Protocol v1.
Enforces SEC-22 (scoped fmp_ag_* Bearer auth, no query token, 64KB frame limit, 10 msg/s bucket,
single socket per endpoint, anti-IDOR) and SEC-24 (zero window_title/screenshot/keystrokes storage).
"""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import hmac
import json
import logging
import re
import time
import uuid
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, HTTPException, Request, WebSocket, WebSocketDisconnect, status
from pydantic import BaseModel, Field

from app.config import Settings
from app.db import utc_now_iso
from app.security import (
    AuthRateLimiter,
    _is_trusted_proxy_peer,
    _parse_ip,
    audit_log,
    get_client_ip,
    redact_secrets,
)

if TYPE_CHECKING:
    from app.parental.service import ParentalService

logger = logging.getLogger("family_mcp.gateways.agent_wss")

AGENT_PROTOCOL_VERSION = 1
MAX_WS_FRAME_BYTES = 65536
WS_RATE_PER_SEC = 10.0
WS_RATE_BURST = 20.0
HEARTBEAT_INTERVAL_SEC = 30
CLOCK_SKEW_THRESHOLD_SEC = 120

ALLOWED_AGENT_COMMANDS = frozenset({"lock_now", "unlock_until", "kill_app", "toast", "sync_policy", "check_update"})
ALLOWED_AGENT_STATES = frozenset({"online", "locked", "idle", "studying", "offline"})
ALLOWED_UPDATE_STATUSES = frozenset({"up_to_date", "updated_restarting", "error", "checking", "skipped", "unknown"})
UPDATE_RESULT_LOG_COOLDOWN_SEC = 10.0
MAX_UPDATE_LOG_TRACKED = 512
FORBIDDEN_PRIVACY_FIELDS = frozenset(
    {
        "window_title",
        "window_titles",
        "screenshot",
        "screenshots",
        "screen_capture",
        "keystrokes",
        "keylog",
        "clipboard",
    }
)

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_APP_NAME_ALLOW_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")

router = APIRouter(tags=["agent_wss"])


class AgentPairBody(BaseModel):
    pairing_code: str = Field(..., min_length=4, max_length=24)
    platform: str = Field(default="", max_length=32)
    os_info: str = Field(default="", max_length=120)
    agent_version: str = Field(default="", max_length=40)
    endpoint_id: str = Field(default="", max_length=40)


class _TokenBucket:
    """Per-connection token bucket (10 msg/s sustained, burst 20) to prevent WS DoS floods (SEC-22)."""

    def __init__(self, rate: float = WS_RATE_PER_SEC, burst: float = WS_RATE_BURST) -> None:
        self.rate = float(rate)
        self.burst = float(burst)
        self.tokens = float(burst)
        self.last_mono = time.monotonic()

    def consume(self, amount: float = 1.0) -> bool:
        now = time.monotonic()
        elapsed = max(0.0, now - self.last_mono)
        self.last_mono = now
        self.tokens = min(self.burst, self.tokens + elapsed * self.rate)
        if self.tokens < amount:
            return False
        self.tokens -= amount
        return True


def _sanitize_text(raw: Any, max_len: int) -> str:
    cleaned = _CTRL_RE.sub(" ", redact_secrets(str(raw or ""))).strip()
    return cleaned[:max_len]


def _sanitize_app_name(raw: Any) -> str:
    cleaned = _CTRL_RE.sub("", redact_secrets(str(raw or ""))).strip()
    if not cleaned or not _APP_NAME_ALLOW_RE.fullmatch(cleaned):
        return ""
    return cleaned


def _parse_strict_int(raw: Any, default: int | None = None) -> int | None:
    if raw is None:
        return default
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str) and raw.strip().lstrip("-").isdigit():
        return int(raw.strip())
    return None


def _find_forbidden_privacy_fields(obj: Any, *, depth: int = 0) -> set[str]:
    """Recursively scan payload keys for SEC-24 forbidden privacy telemetry fields."""
    if depth > 6:
        return set()
    found: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_norm = str(k or "").strip().lower()
            if key_norm in FORBIDDEN_PRIVACY_FIELDS:
                found.add(key_norm)
            if isinstance(v, (dict, list)):
                found.update(_find_forbidden_privacy_fields(v, depth=depth + 1))
    elif isinstance(obj, list):
        for item in obj[:100]:
            if isinstance(item, (dict, list)):
                found.update(_find_forbidden_privacy_fields(item, depth=depth + 1))
    return found


def _get_ws_client_ip(ws: WebSocket, settings: Settings) -> str:
    peer = (ws.client.host if ws.client and ws.client.host else "").strip()
    if settings.trust_proxy_headers and _is_trusted_proxy_peer(peer):
        cf_ip = ws.headers.get("cf-connecting-ip", "").strip()
        if cf_ip:
            ip_obj = _parse_ip(cf_ip)
            return str(ip_obj) if ip_obj is not None else cf_ip[:64]
        xff = ws.headers.get("x-forwarded-for", "").strip()
        if xff:
            first = xff.split(",", 1)[0].strip()
            if first:
                ip_obj = _parse_ip(first)
                return str(ip_obj) if ip_obj is not None else first[:64]
    return peer or "unknown"


def _get_agent_pair_limiter(request: Request) -> AuthRateLimiter:
    limiter = getattr(request.app.state, "agent_pair_limiter", None)
    if not isinstance(limiter, AuthRateLimiter):
        limiter = AuthRateLimiter(max_failures=5, window_seconds=900, lockout_seconds=1800)
        request.app.state.agent_pair_limiter = limiter
    return limiter


def _get_agent_ws_limiter(ws: WebSocket) -> AuthRateLimiter:
    limiter = getattr(ws.app.state, "agent_ws_limiter", None)
    if not isinstance(limiter, AuthRateLimiter):
        limiter = AuthRateLimiter(max_failures=10, window_seconds=900, lockout_seconds=900)
        ws.app.state.agent_ws_limiter = limiter
    return limiter


def _make_envelope(msg_type: str, payload: dict[str, Any], *, msg_id: str | None = None) -> dict[str, Any]:
    return {
        "v": AGENT_PROTOCOL_VERSION,
        "id": msg_id or f"srv_{uuid.uuid4().hex[:12]}",
        "type": msg_type,
        "ts": utc_now_iso(),
        "payload": payload,
    }


def build_policy_sync_payload(
    svc: ParentalService,
    endpoint: dict[str, Any],
    token_hash: str,
) -> dict[str, Any]:
    """
    Build signed policy_sync payload for an authenticated endpoint.
    Computes policy_hmac = HMAC-SHA256(key=token_hash, msg=canonical_json) so the server never stores
    raw agent tokens while the agent (holding raw_token -> sha256_hex) verifies cache integrity locally.
    """
    child = svc.store.get_child(endpoint["child_id"])
    pol_id = endpoint.get("policy_override_id") or (child.get("active_policy_id") if child else "")
    policy = svc.store.get_policy(pol_id) if pol_id else None
    ev = svc.evaluate_child(endpoint["child_id"])
    now_utc = dt.datetime.now(dt.timezone.utc)

    policy_body: dict[str, Any] = {
        "endpoint_id": endpoint["id"],
        "child_id": endpoint["child_id"],
        "child_name": str(child["display_name"]) if child else "",
        "policy_id": str(policy["id"]) if policy else "",
        "policy_version": int(policy["version"]) if policy else 1,
        "tz": svc.settings.tz,
        "server_utc": now_utc.isoformat(timespec="seconds"),
        "server_utc_epoch": int(now_utc.timestamp()),
        "effective_mode": ev.effective_mode,
        "network_action": ev.network_action,
        "reason_vi": ev.reason_vi,
        "daily_limit_minutes": int(policy["daily_limit_minutes"]) if policy else 60,
        "weekend_limit_minutes": int(policy["weekend_limit_minutes"]) if policy else 120,
        "school_days_mask": str(policy["school_days_mask"]) if policy else "1,2,3,4,5",
        "used_seconds": ev.used_seconds,
        "study_seconds": ev.study_seconds,
        "bonus_minutes": ev.bonus_minutes,
        "limit_seconds": ev.limit_seconds,
        "remaining_seconds": ev.remaining_seconds,
        "blocked_services": list(ev.blocked_services),
        "blocked_apps": list(policy["blocked_apps"]) if policy else [],
        "allowed_apps_always": list(policy["allowed_apps_always"]) if policy else [],
        "warn_before_minutes": int(policy["warn_before_minutes"]) if policy else 5,
        "offline_grace_minutes": int(policy["offline_grace_minutes"]) if policy else 15,
        "enforcement_mode": str(policy["enforcement_mode"]) if policy else "hard",
        "schedules": list(policy["schedules"]) if policy else [],
        "manual_mode": str(child.get("manual_mode") or "") if child else "",
        "manual_mode_until": str(child.get("manual_mode_until") or "") if child else "",
        "is_paused": bool(child.get("is_paused", False)) if child else False,
        "pause_until": str(child.get("pause_until") or "") if child else "",
    }
    canonical_json = json.dumps(
        policy_body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    policy_hmac = hmac.new(token_hash.encode("utf-8"), canonical_json, hashlib.sha256).hexdigest()
    return {**policy_body, "policy_hmac": policy_hmac}


class AgentWssHub:
    """In-memory connection registry and push dispatcher for authenticated /ws/agent clients."""

    def __init__(self) -> None:
        self._connections: dict[str, WebSocket] = {}
        self._meta: dict[str, dict[str, Any]] = {}
        self._update_log_at: dict[str, float] = {}
        self._lock = asyncio.Lock()
        self._service: ParentalService | None = None

    def should_log_update_result(self, endpoint_id: str, now_mono: float | None = None) -> bool:
        """Throttle update_result DB event logging per endpoint to prevent log eviction DoS."""
        now = time.monotonic() if now_mono is None else now_mono
        prev = self._update_log_at.get(endpoint_id)
        if prev is not None and (now - prev) < UPDATE_RESULT_LOG_COOLDOWN_SEC:
            return False
        if endpoint_id not in self._update_log_at and len(self._update_log_at) >= MAX_UPDATE_LOG_TRACKED:
            oldest_key = min(self._update_log_at, key=self._update_log_at.__getitem__)
            self._update_log_at.pop(oldest_key, None)
        self._update_log_at[endpoint_id] = now
        return True

    def bind_service(self, service: ParentalService) -> None:
        self._service = service

    def is_online(self, endpoint_id: str) -> bool:
        return endpoint_id in self._connections

    def online_count(self) -> int:
        return len(self._connections)

    def online_endpoint_ids(self) -> list[str]:
        return list(self._connections.keys())

    async def register_connection(
        self,
        endpoint_id: str,
        ws: WebSocket,
        *,
        token_hash: str,
        child_id: str,
        remote_ip: str = "",
    ) -> None:
        old_ws: WebSocket | None = None
        async with self._lock:
            old_ws = self._connections.get(endpoint_id)
            self._connections[endpoint_id] = ws
            self._meta[endpoint_id] = {
                "token_hash": token_hash,
                "child_id": child_id,
                "remote_ip": remote_ip,
                "connected_at": utc_now_iso(),
                "send_lock": asyncio.Lock(),
                "clean_shutdown": False,
                "boot_id": "",
            }
        if old_ws is not None and old_ws is not ws:
            try:
                await old_ws.close(code=4001, reason="replaced_by_new_connection")
            except Exception:
                pass

    async def set_boot_id(self, endpoint_id: str, boot_id: str) -> None:
        if not boot_id:
            return
        async with self._lock:
            meta = self._meta.get(endpoint_id)
            if meta is not None:
                meta["boot_id"] = boot_id[:64]

    async def get_boot_id(self, endpoint_id: str) -> str:
        async with self._lock:
            meta = self._meta.get(endpoint_id)
            return str(meta.get("boot_id") or "") if meta else ""

    async def unregister_connection(self, endpoint_id: str, ws: WebSocket) -> dict[str, Any] | None:
        async with self._lock:
            if self._connections.get(endpoint_id) is not ws:
                return None
            self._connections.pop(endpoint_id, None)
            return self._meta.pop(endpoint_id, None)

    async def mark_clean_shutdown(self, endpoint_id: str) -> None:
        async with self._lock:
            meta = self._meta.get(endpoint_id)
            if meta is not None:
                meta["clean_shutdown"] = True

    async def disconnect_endpoint(self, endpoint_id: str, code: int = 4001, reason: str = "disconnected") -> bool:
        async with self._lock:
            ws = self._connections.pop(endpoint_id, None)
            self._meta.pop(endpoint_id, None)
        if ws is None:
            return False
        try:
            await ws.close(code=code, reason=reason)
        except Exception:
            pass
        return True

    async def close_all(self, code: int = 1001) -> None:
        async with self._lock:
            sockets = list(self._connections.values())
            self._connections.clear()
            self._meta.clear()
        for ws in sockets:
            try:
                await ws.close(code=code, reason="server_shutdown")
            except Exception:
                pass

    async def _send_envelope(
        self,
        endpoint_id: str,
        msg_type: str,
        payload: dict[str, Any],
        *,
        msg_id: str | None = None,
    ) -> bool:
        async with self._lock:
            ws = self._connections.get(endpoint_id)
            meta = self._meta.get(endpoint_id)
        if ws is None or meta is None:
            return False
        env = _make_envelope(msg_type, payload, msg_id=msg_id)
        raw_text = json.dumps(env, ensure_ascii=False)
        send_lock: asyncio.Lock = meta["send_lock"]
        try:
            async with send_lock:
                await ws.send_text(raw_text)
            return True
        except Exception as exc:
            logger.warning("Agent WS send %s to %s failed: %s", msg_type, endpoint_id, redact_secrets(str(exc))[:120])
            return False

    async def push_policy_sync(self, endpoint_id: str) -> bool:
        if self._service is None:
            return False
        async with self._lock:
            meta = self._meta.get(endpoint_id)
            token_hash = str(meta.get("token_hash") or "") if meta else ""
        if not token_hash:
            return False
        ep = self._service.store.get_endpoint(endpoint_id)
        if not ep:
            return False
        payload = build_policy_sync_payload(self._service, ep, token_hash)
        ok = await self._send_envelope(endpoint_id, "policy_sync", payload)
        if ok:
            try:
                self._service.store.update_endpoint(endpoint_id, last_policy_version=int(payload["policy_version"]))
            except Exception:
                pass
        return ok

    def _sanitize_command_params(self, action: str, params: dict[str, Any] | None) -> dict[str, Any]:
        src = params if isinstance(params, dict) else {}
        if action == "lock_now":
            return {"reason": _sanitize_text(src.get("reason") or "Phụ huynh khóa thiết bị.", 160)}
        if action == "unlock_until":
            out: dict[str, Any] = {}
            until_iso = _sanitize_text(src.get("until") or src.get("until_iso") or "", 40)
            if until_iso:
                out["until"] = until_iso
            mins = _parse_strict_int(src.get("minutes"))
            if mins is not None:
                out["minutes"] = max(1, min(720, mins))
            return out
        if action == "kill_app":
            raw_app = src.get("app_name") or src.get("app") or src.get("process_name")
            if not raw_app and isinstance(src.get("targets"), list) and src["targets"]:
                raw_app = src["targets"][0]
            app_name = _sanitize_app_name(raw_app)
            if not app_name:
                raise ValueError("Lệnh kill_app yêu cầu tên ứng dụng hợp lệ (app_name).")
            return {"app_name": app_name}
        if action == "toast":
            title = _sanitize_text(src.get("title") or "Family MCP", 80) or "Family MCP"
            message = _sanitize_text(src.get("message") or src.get("body") or src.get("text") or "", 240)
            if not message:
                raise ValueError("Lệnh toast yêu cầu nội dung thông báo (message).")
            return {"title": title, "message": message}
        if action == "check_update":
            # SEC-23: Zero URL/repo parameters accepted from remote commands.
            return {}
        return {}

    async def send_command(
        self,
        endpoint_id: str,
        action: str,
        params: dict[str, Any] | None = None,
        policy_version: int = 1,
        ttl_seconds: int = 120,
    ) -> dict[str, Any]:
        clean_action = (action or "").strip().lower()
        if clean_action not in ALLOWED_AGENT_COMMANDS:
            raise ValueError(
                f"Lệnh '{clean_action}' không hợp lệ (chỉ hỗ trợ: {', '.join(sorted(ALLOWED_AGENT_COMMANDS))})."
            )
        clean_params = self._sanitize_command_params(clean_action, params)
        cmd_id = f"cmd_{uuid.uuid4().hex[:12]}"
        ttl = max(10, min(600, int(ttl_seconds)))

        if not self.is_online(endpoint_id):
            return {
                "ok": False,
                "online": False,
                "delivered": False,
                "cmd_id": cmd_id,
                "action": clean_action,
                "detail": "Agent hiện đang ngoại tuyến.",
            }

        if clean_action == "sync_policy":
            delivered = await self.push_policy_sync(endpoint_id)
            return {
                "ok": delivered,
                "online": True,
                "delivered": delivered,
                "cmd_id": cmd_id,
                "action": clean_action,
            }

        expires_at = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=ttl)).isoformat(timespec="seconds")
        async with self._lock:
            meta = self._meta.get(endpoint_id)
            token_hash = str(meta.get("token_hash") or "") if meta else ""
        cmd_body: dict[str, Any] = {
            "cmd_id": cmd_id,
            "action": clean_action,
            "params": clean_params,
            "policy_version": max(1, int(policy_version)),
            "ttl_seconds": ttl,
            "expires_at": expires_at,
        }
        canonical_cmd = json.dumps(
            cmd_body,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        cmd_hmac = hmac.new(token_hash.encode("utf-8"), canonical_cmd, hashlib.sha256).hexdigest() if token_hash else ""
        delivered = await self._send_envelope(
            endpoint_id,
            "command",
            {**cmd_body, "cmd_hmac": cmd_hmac},
            msg_id=cmd_id,
        )
        return {
            "ok": delivered,
            "online": True,
            "delivered": delivered,
            "cmd_id": cmd_id,
            "action": clean_action,
        }


# ----- Public Agent Enrollment Endpoint (POST /api/agent/pair) -----
@router.post("/api/agent/pair")
async def api_agent_pair(body: AgentPairBody, request: Request) -> dict[str, Any]:
    svc = getattr(request.app.state, "parental", None)
    if svc is None:
        raise HTTPException(status_code=503, detail="Dịch vụ Quản lý Phụ huynh chưa sẵn sàng.")

    settings: Settings = request.app.state.settings
    client_ip = get_client_ip(request, settings)
    limiter = _get_agent_pair_limiter(request)
    rate_key = f"agent_pair:{client_ip}"
    limiter.assert_not_locked(rate_key)

    ep, err = svc.store.consume_pairing_code_atomic(
        body.pairing_code,
        platform=body.platform,
        os_info=body.os_info,
        agent_version=body.agent_version,
        endpoint_id=body.endpoint_id,
    )
    if err or ep is None:
        lock_secs = limiter.record_failure(rate_key)
        audit_log("agent_pair_failed", ip=client_ip, reason=err or "invalid", locked=bool(lock_secs))
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Mã ghép nối không hợp lệ, đã sử dụng hoặc đã hết hạn.",
        )

    limiter.reset(rate_key)
    svc.store.log_event(
        child_id=ep["child_id"],
        endpoint_id=ep["id"],
        event_type="agent_paired",
        severity="info",
        actor=f"ip:{client_ip}",
        summary=f"Agent ghép nối thành công với thiết bị '{ep['name']}' ({ep['platform']}).",
    )
    audit_log("agent_pair_ok", endpoint_id=ep["id"], child_id=ep["child_id"], ip=client_ip)
    return {
        "ok": True,
        "endpoint_id": ep["id"],
        "child_id": ep["child_id"],
        "agent_token": ep["agent_token"],
        "agent_token_preview": ep["agent_token_preview"],
        "ws_path": "/ws/agent",
        "protocol_version": AGENT_PROTOCOL_VERSION,
    }


# ----- Authenticated Agent WebSocket Endpoint (/ws/agent) -----
def _extract_agent_bearer_token(ws: WebSocket) -> str:
    auth = ws.headers.get("authorization", "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    hdr = ws.headers.get("x-agent-token", "").strip()
    if hdr:
        return hdr
    return ""


async def _send_ws_error(
    hub: AgentWssHub,
    endpoint_id: str,
    code: str,
    detail: str,
    *,
    reply_to: str = "",
) -> None:
    payload: dict[str, Any] = {"ok": False, "code": code, "detail": detail}
    if reply_to:
        payload["reply_to"] = reply_to
    await hub._send_envelope(endpoint_id, "error", payload)


@router.websocket("/ws/agent")
async def agent_ws_endpoint(ws: WebSocket) -> None:
    svc = getattr(ws.app.state, "parental", None)
    hub: AgentWssHub | None = getattr(ws.app.state, "agent_hub", None)
    settings: Settings = ws.app.state.settings
    if svc is None or hub is None:
        await ws.close(code=1011, reason="service_unavailable")
        return

    client_ip = _get_ws_client_ip(ws, settings)
    ws_limiter = _get_agent_ws_limiter(ws)
    ws_rate_key = f"agent_ws:{client_ip}"
    if ws_limiter.check_locked(ws_rate_key) > 0:
        audit_log("agent_ws_handshake_rate_limited", ip=client_ip)
        await ws.close(code=4429, reason="rate_limited")
        return

    # SEC-22: Strictly reject query-string tokens (never allow ?token= on /ws/agent)
    if (
        "token" in ws.query_params
        or "agent_token" in ws.query_params
        or "api_key" in ws.query_params
    ):
        ws_limiter.record_failure(ws_rate_key)
        audit_log("agent_ws_query_token_rejected", ip=client_ip)
        await ws.close(code=4401, reason="query_token_forbidden")
        return

    # SEC-22: Only accept scoped fmp_ag_* tokens via Authorization: Bearer or X-Agent-Token
    raw_token = _extract_agent_bearer_token(ws)
    if not raw_token or not raw_token.startswith("fmp_ag_"):
        ws_limiter.record_failure(ws_rate_key)
        audit_log("agent_ws_auth_rejected", ip=client_ip, reason="invalid_or_missing_header")
        await ws.close(code=4401, reason="unauthorized")
        return

    endpoint, token_hash = svc.store.get_endpoint_by_agent_token(raw_token)
    if endpoint is None or not token_hash:
        ws_limiter.record_failure(ws_rate_key)
        audit_log("agent_ws_auth_rejected", ip=client_ip, reason="unknown_agent_token")
        await ws.close(code=4401, reason="unauthorized")
        return

    ws_limiter.reset(ws_rate_key)

    # Immutable authenticated identity bound to this WebSocket session (anti-IDOR)
    authenticated_endpoint_id = str(endpoint["id"])
    authenticated_child_id = str(endpoint["child_id"])

    await ws.accept()
    await hub.register_connection(
        authenticated_endpoint_id,
        ws,
        token_hash=token_hash,
        child_id=authenticated_child_id,
        remote_ip=client_ip,
    )
    svc.store.update_endpoint(
        authenticated_endpoint_id,
        last_state="online",
        last_seen_at=utc_now_iso(),
    )
    audit_log(
        "agent_ws_connected",
        endpoint_id=authenticated_endpoint_id,
        child_id=authenticated_child_id,
        ip=client_ip,
    )

    bucket = _TokenBucket(rate=WS_RATE_PER_SEC, burst=WS_RATE_BURST)

    try:
        while True:
            msg = await ws.receive()
            m_type = msg.get("type")
            if m_type == "websocket.disconnect":
                break

            raw_text: str | None = msg.get("text")
            raw_bytes: bytes | None = msg.get("bytes")
            if raw_text is not None:
                byte_len = len(raw_text.encode("utf-8"))
            elif raw_bytes is not None:
                byte_len = len(raw_bytes)
                if byte_len > MAX_WS_FRAME_BYTES:
                    audit_log(
                        "agent_ws_frame_too_large",
                        endpoint_id=authenticated_endpoint_id,
                        bytes=byte_len,
                        ip=client_ip,
                    )
                    await ws.close(code=1009, reason="message_too_big")
                    break
                try:
                    raw_text = raw_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    await _send_ws_error(hub, authenticated_endpoint_id, "invalid_utf8", "Khung dữ liệu UTF-8 không hợp lệ.")
                    continue
            else:
                continue

            # SEC-22: Hard frame ceiling 64 KB
            if byte_len > MAX_WS_FRAME_BYTES:
                audit_log(
                    "agent_ws_frame_too_large",
                    endpoint_id=authenticated_endpoint_id,
                    bytes=byte_len,
                    ip=client_ip,
                )
                await ws.close(code=1009, reason="message_too_big")
                break

            # SEC-22: Token-bucket rate limiter (10 msg/s, burst 20)
            if not bucket.consume(1.0):
                audit_log("agent_ws_rate_limited", endpoint_id=authenticated_endpoint_id, ip=client_ip)
                svc.store.log_event(
                    child_id=authenticated_child_id,
                    endpoint_id=authenticated_endpoint_id,
                    event_type="agent_rate_limited",
                    severity="warn",
                    actor=authenticated_endpoint_id,
                    summary="Ngắt kết nối Agent do vượt giới hạn tốc độ gói tin WebSocket (10 msg/s).",
                )
                await ws.close(code=1008, reason="rate_limit_exceeded")
                break

            try:
                envelope = json.loads(raw_text)
            except json.JSONDecodeError:
                await _send_ws_error(hub, authenticated_endpoint_id, "invalid_json", "Gói tin JSON không hợp lệ.")
                continue

            if not isinstance(envelope, dict):
                await _send_ws_error(hub, authenticated_endpoint_id, "invalid_envelope", "Envelope phải là JSON object.")
                continue

            proto_v = envelope.get("v", AGENT_PROTOCOL_VERSION)
            if proto_v != AGENT_PROTOCOL_VERSION:
                await _send_ws_error(
                    hub,
                    authenticated_endpoint_id,
                    "unsupported_version",
                    f"Chỉ hỗ trợ giao thức phiên bản {AGENT_PROTOCOL_VERSION}.",
                )
                continue

            msg_id = _sanitize_text(envelope.get("id") or "", 64)
            msg_type = str(envelope.get("type") or "").strip().lower()
            payload = envelope.get("payload")
            if payload is None:
                payload = {}
            if not isinstance(payload, dict):
                await _send_ws_error(hub, authenticated_endpoint_id, "invalid_payload", "payload phải là JSON object.", reply_to=msg_id)
                continue

            # SEC-22 Anti-IDOR: reject any attempt to spoof another endpoint_id or child_id
            spoof_ep = str(payload.get("endpoint_id") or "").strip()
            if spoof_ep and spoof_ep != authenticated_endpoint_id:
                audit_log(
                    "agent_ws_idor_rejected",
                    endpoint_id=authenticated_endpoint_id,
                    spoofed_endpoint_id=spoof_ep[:40],
                    ip=client_ip,
                )
                await _send_ws_error(
                    hub,
                    authenticated_endpoint_id,
                    "endpoint_id_mismatch",
                    "Không được phép giả mạo endpoint_id của thiết bị khác.",
                    reply_to=msg_id,
                )
                continue

            spoof_child = str(payload.get("child_id") or "").strip()
            if spoof_child and spoof_child != authenticated_child_id:
                audit_log(
                    "agent_ws_idor_rejected",
                    endpoint_id=authenticated_endpoint_id,
                    spoofed_child_id=spoof_child[:40],
                    ip=client_ip,
                )
                await _send_ws_error(
                    hub,
                    authenticated_endpoint_id,
                    "child_id_mismatch",
                    "Không được phép giả mạo child_id của hồ sơ khác.",
                    reply_to=msg_id,
                )
                continue

            await _dispatch_agent_message(
                svc=svc,
                hub=hub,
                endpoint_id=authenticated_endpoint_id,
                child_id=authenticated_child_id,
                msg_id=msg_id,
                msg_type=msg_type,
                payload=payload,
            )
    except WebSocketDisconnect:
        pass
    except Exception as exc:
        logger.warning("Agent WS loop error (%s): %s", authenticated_endpoint_id, redact_secrets(str(exc))[:140])
    finally:
        popped_meta = await hub.unregister_connection(authenticated_endpoint_id, ws)
        if popped_meta is not None:
            try:
                svc.store.update_endpoint(
                    authenticated_endpoint_id,
                    last_state="offline",
                    last_seen_at=utc_now_iso(),
                )
            except Exception:
                pass
            audit_log(
                "agent_ws_disconnected",
                endpoint_id=authenticated_endpoint_id,
                clean_shutdown=bool(popped_meta.get("clean_shutdown", False)),
                ip=client_ip,
            )


async def _dispatch_agent_message(
    *,
    svc: ParentalService,
    hub: AgentWssHub,
    endpoint_id: str,
    child_id: str,
    msg_id: str,
    msg_type: str,
    payload: dict[str, Any],
) -> None:
    ep = svc.store.get_endpoint(endpoint_id)
    if ep is None:
        await hub.disconnect_endpoint(endpoint_id, code=4003, reason="endpoint_removed")
        return

    if msg_type == "hello":
        agent_ver = _sanitize_text(payload.get("agent_version") or ep.get("agent_version") or "", 40)
        os_info = _sanitize_text(payload.get("os_info") or ep.get("os_info") or "", 120)
        boot_id = _sanitize_text(payload.get("boot_id") or "", 64)
        if boot_id:
            await hub.set_boot_id(endpoint_id, boot_id)
        client_pol_ver = _parse_strict_int(payload.get("policy_version"), 0) or 0
        now_utc = dt.datetime.now(dt.timezone.utc)
        now_iso = now_utc.isoformat(timespec="seconds")

        svc.store.update_endpoint(
            endpoint_id,
            agent_version=agent_ver,
            os_info=os_info,
            last_state="online",
            last_seen_at=now_iso,
        )
        child = svc.store.get_child(child_id)
        pol_id = ep.get("policy_override_id") or (child.get("active_policy_id") if child else "")
        policy = svc.store.get_policy(pol_id) if pol_id else None
        cur_pol_ver = int(policy["version"]) if policy else 1
        ev = svc.evaluate_child(child_id, now_utc=now_utc)

        if payload.get("is_admin_user") is True:
            svc.store.log_event(
                child_id=child_id,
                endpoint_id=endpoint_id,
                event_type="agent_admin_user_warning",
                severity="warn",
                actor=endpoint_id,
                summary=f"Thiết bị '{ep['name']}' đang dùng tài khoản Windows Administrators (khuyến nghị Standard User).",
            )

        await hub._send_envelope(
            endpoint_id,
            "hello_ack",
            {
                "ok": True,
                "endpoint_id": endpoint_id,
                "child_id": child_id,
                "server_utc": now_iso,
                "server_utc_epoch": int(now_utc.timestamp()),
                "heartbeat_interval_sec": HEARTBEAT_INTERVAL_SEC,
                "effective_mode": ev.effective_mode,
                "remaining_sec": ev.remaining_seconds,
                "policy_version": cur_pol_ver,
                "need_policy_sync": client_pol_ver != cur_pol_ver,
            },
            msg_id=msg_id or None,
        )
        await hub.push_policy_sync(endpoint_id)
        return

    if msg_type == "heartbeat":
        now_utc = dt.datetime.now(dt.timezone.utc)
        now_iso = now_utc.isoformat(timespec="seconds")
        server_epoch = int(now_utc.timestamp())
        skew_detected = False

        local_epoch = _parse_strict_int(payload.get("local_utc_epoch"))
        if local_epoch is not None:
            skew_sec = abs(server_epoch - local_epoch)
            if skew_sec > CLOCK_SKEW_THRESHOLD_SEC:
                skew_detected = True
                svc.store.log_event(
                    child_id=child_id,
                    endpoint_id=endpoint_id,
                    event_type="tamper_clock_skew",
                    severity="critical",
                    actor=endpoint_id,
                    summary=f"Phát hiện lệch đồng hồ {skew_sec}s trên '{ep['name']}' (nghi vấn chỉnh giờ).",
                    meta={
                        "skew_sec": skew_sec,
                        "local_utc_epoch": local_epoch,
                        "server_utc_epoch": server_epoch,
                    },
                )
                await svc.telegram.send_alert(
                    f"clock_skew:{endpoint_id}",
                    f"🚨 CẢNH BÁO CHỐNG PHÁ: Đồng hồ trên thiết bị '{ep['name']}' bị lệch {skew_sec} giây so với máy chủ (nghi vấn chỉnh lùi giờ)!",
                    bypass_cooldown=False,
                )

        # SEC-24: store sanitized app name ONLY (<= 80 chars), never window titles
        fg_app = _sanitize_app_name(payload.get("foreground_app"))
        raw_state = str(payload.get("state") or "online").strip().lower()
        safe_state = raw_state if raw_state in ALLOWED_AGENT_STATES else "online"

        svc.store.update_endpoint(
            endpoint_id,
            last_state=safe_state,
            last_seen_at=now_iso,
            last_foreground_app=fg_app,
        )
        ev = svc.evaluate_child(child_id, now_utc=now_utc)
        await hub._send_envelope(
            endpoint_id,
            "heartbeat_ack",
            {
                "ok": True,
                "server_utc": now_iso,
                "server_utc_epoch": server_epoch,
                "effective_mode": ev.effective_mode,
                "remaining_sec": ev.remaining_seconds,
                "clock_skew_detected": skew_detected,
            },
            msg_id=msg_id or None,
        )
        return

    if msg_type == "usage_delta":
        # SEC-24: Reject any frame carrying window_title / screenshot / keystrokes privacy fields
        bad_fields = _find_forbidden_privacy_fields(payload)
        if bad_fields:
            audit_log(
                "agent_ws_privacy_field_rejected",
                endpoint_id=endpoint_id,
                fields=",".join(sorted(bad_fields)),
            )
            await _send_ws_error(
                hub,
                endpoint_id,
                "privacy_field_forbidden",
                "Từ chối gói tin chứa trường riêng tư bị cấm theo SEC-24 (window_title/screenshot/keystrokes).",
                reply_to=msg_id,
            )
            return

        seq = _parse_strict_int(payload.get("seq"), 0)
        window_sec = _parse_strict_int(payload.get("window_sec"), 60)
        active_delta = _parse_strict_int(payload.get("active_delta_sec"), 0)
        study_delta = _parse_strict_int(payload.get("study_delta_sec"), 0)

        if (
            seq is None
            or seq < 1
            or window_sec is None
            or window_sec < 0
            or active_delta is None
            or study_delta is None
        ):
            await _send_ws_error(hub, endpoint_id, "invalid_usage_delta", "Tham số usage_delta không hợp lệ (seq phải >= 1).", reply_to=msg_id)
            return

        max_allowed = min(3600, max(window_sec + 5, 120))
        if active_delta < 0 or active_delta > max_allowed or active_delta > 3600 or study_delta < 0 or study_delta > 3600:
            await _send_ws_error(
                hub,
                endpoint_id,
                "usage_delta_out_of_bounds",
                f"active_delta_sec phải nằm trong [0, {max_allowed}].",
                reply_to=msg_id,
            )
            return

        raw_apps = payload.get("apps") if isinstance(payload.get("apps"), dict) else payload.get("app_deltas")
        clean_apps: dict[str, int] = {}
        if isinstance(raw_apps, dict):
            for k, v in list(raw_apps.items())[:50]:
                app_name = _sanitize_app_name(k)
                secs = _parse_strict_int(v)
                if app_name and secs is not None and 0 < secs <= 3600:
                    clean_apps[app_name] = min(3600, clean_apps.get(app_name, 0) + secs)

        boot_id = _sanitize_text(payload.get("boot_id") or "", 64)
        if boot_id:
            await hub.set_boot_id(endpoint_id, boot_id)
        else:
            boot_id = await hub.get_boot_id(endpoint_id)

        from app.parental.policy_engine import local_date_str

        now_utc = dt.datetime.now(dt.timezone.utc)
        prev_ev = svc.evaluate_child(child_id, now_utc=now_utc)
        d_local = local_date_str(now_utc=now_utc, tz_name=svc.settings.tz)
        try:
            rec = svc.store.record_usage_delta(
                child_id=child_id,
                endpoint_id=endpoint_id,
                date_local=d_local,
                active_delta_sec=active_delta,
                study_delta_sec=study_delta,
                app_deltas=clean_apps,
                source_kind="agent",
                seq=seq,
                boot_id=boot_id,
                now_utc=now_utc,
            )
        except ValueError as exc:
            await _send_ws_error(hub, endpoint_id, "usage_delta_rejected", str(exc), reply_to=msg_id)
            return
        svc.store.update_endpoint(endpoint_id, last_seen_at=now_utc.isoformat(timespec="seconds"))
        new_ev = svc.evaluate_child(child_id, now_utc=now_utc)

        await hub._send_envelope(
            endpoint_id,
            "usage_ack",
            {
                "ok": True,
                "ack_seq": seq,
                "deduplicated": bool(rec.get("deduplicated", False)),
                "total_child_used_sec": new_ev.used_seconds,
                "remaining_sec": new_ev.remaining_seconds,
                "effective_mode": new_ev.effective_mode,
            },
            msg_id=msg_id or None,
        )

        # Immediately push policy_sync + lock_now when child crosses into quota_exceeded
        just_exceeded = new_ev.effective_mode == "quota_exceeded" and prev_ev.effective_mode != "quota_exceeded"
        still_exceeded_active = (
            new_ev.effective_mode == "quota_exceeded"
            and not rec.get("deduplicated", False)
            and active_delta > 0
        )
        if just_exceeded or still_exceeded_active:
            if just_exceeded:
                svc.store.log_event(
                    child_id=child_id,
                    endpoint_id=endpoint_id,
                    event_type="quota_exceeded",
                    severity="info",
                    actor="policy_engine",
                    summary="Bé đã dùng hết hạn mức thời gian hôm nay — đẩy lệnh khóa tức thì tới Agent.",
                )
            child = svc.store.get_child(child_id)
            pol = svc.store.get_policy(child["active_policy_id"]) if (child and child.get("active_policy_id")) else None
            pol_ver = int(pol["version"]) if pol else 1
            for child_ep in svc.store.list_endpoints(child_id=child_id):
                if hub.is_online(child_ep["id"]):
                    await hub.push_policy_sync(child_ep["id"])
                    await hub.send_command(
                        child_ep["id"],
                        "lock_now",
                        params={"reason": new_ev.reason_vi},
                        policy_version=pol_ver,
                    )
            await svc.reconcile_child(child_id, now_utc=now_utc, push_agents=False)
        return

    if msg_type == "command_ack":
        cmd_id = _sanitize_text(payload.get("cmd_id") or "", 64)
        action = _sanitize_text(payload.get("action") or "", 32)
        ok_flag = bool(payload.get("ok", True))
        detail = _sanitize_text(payload.get("detail") or "", 160)
        svc.store.log_event(
            child_id=child_id,
            endpoint_id=endpoint_id,
            event_type="agent_command_ack",
            severity="info" if ok_flag else "warn",
            actor=endpoint_id,
            summary=f"Agent '{ep['name']}' phản hồi lệnh {action} ({cmd_id}): {'OK' if ok_flag else 'LỖI'} {detail}".strip(),
            meta={"cmd_id": cmd_id, "action": action, "ok": ok_flag},
        )
        return

    if msg_type == "policy_ack":
        acked_ver = _parse_strict_int(payload.get("policy_version"))
        if acked_ver is not None and acked_ver >= 0:
            svc.store.update_endpoint(endpoint_id, last_policy_version=acked_ver, last_seen_at=utc_now_iso())
        return

    if msg_type == "event":
        kind = str(payload.get("kind") or payload.get("event_type") or "").strip().lower()
        if kind == "tamper_alert":
            subkind = _sanitize_text(payload.get("subkind") or "tamper", 40) or "tamper"
            detail = _sanitize_text(payload.get("detail") or payload.get("reason") or "Phát hiện tác động bất thường.", 200)
            svc.store.log_event(
                child_id=child_id,
                endpoint_id=endpoint_id,
                event_type="tamper_alert",
                severity="critical",
                actor=endpoint_id,
                summary=f"Cảnh báo chống phá trên '{ep['name']}' ({subkind}): {detail}",
                meta={"subkind": subkind},
            )
            audit_log("agent_tamper_alert", endpoint_id=endpoint_id, child_id=child_id, subkind=subkind)
            await svc.telegram.send_alert(
                f"tamper:{endpoint_id}",
                f"🚨 CẢNH BÁO CHỐNG PHÁ trên '{ep['name']}' ({subkind}): {detail}",
                bypass_cooldown=False,
            )
            await hub._send_envelope(endpoint_id, "event_ack", {"ok": True, "kind": "tamper_alert"}, msg_id=msg_id or None)
            return

        if kind == "time_request":
            req_min = _parse_strict_int(payload.get("minutes") or payload.get("requested_minutes"), 15)
            req_min = max(5, min(60, req_min if req_min is not None else 15))
            reason = _sanitize_text(payload.get("reason") or "Bé xin thêm giờ từ thiết bị.", 200)
            try:
                res = await svc.create_approval_request(
                    child_id=child_id,
                    requested_minutes=req_min,
                    reason=reason,
                    source="agent",
                    source_device_id=endpoint_id,
                    endpoint_id=endpoint_id,
                    action_kind="bonus_time",
                    enforce_kid_rate_limit=True,
                )
                await hub._send_envelope(
                    endpoint_id,
                    "event_ack",
                    {
                        "ok": True,
                        "kind": "time_request",
                        "request_id": res["request"]["id"],
                        "telegram_notified": bool(res.get("telegram_notified", False)),
                    },
                    msg_id=msg_id or None,
                )
            except ValueError as exc:
                await hub._send_envelope(
                    endpoint_id,
                    "event_ack",
                    {"ok": False, "kind": "time_request", "detail": str(exc)},
                    msg_id=msg_id or None,
                )
            return

        if kind == "clean_shutdown":
            await hub.mark_clean_shutdown(endpoint_id)
            svc.store.log_event(
                child_id=child_id,
                endpoint_id=endpoint_id,
                event_type="agent_clean_shutdown",
                severity="info",
                actor=endpoint_id,
                summary=f"Thiết bị '{ep['name']}' tắt sạch (clean_shutdown).",
            )
            await hub._send_envelope(endpoint_id, "event_ack", {"ok": True, "kind": "clean_shutdown"}, msg_id=msg_id or None)
            return

        if kind == "update_result":
            raw_detail = payload.get("detail")
            detail_obj = raw_detail if isinstance(raw_detail, dict) else {}
            raw_status = (_sanitize_text(detail_obj.get("status") or payload.get("reason") or "unknown", 32) or "unknown").lower()
            upd_status = raw_status if raw_status in ALLOWED_UPDATE_STATUSES else "unknown"
            cur_ver = _sanitize_text(detail_obj.get("current_version") or "", 40)
            target_ver = _sanitize_text(detail_obj.get("target_version") or "", 40)
            raw_msg = detail_obj.get("detail") if isinstance(raw_detail, dict) else raw_detail
            upd_detail = _sanitize_text(raw_msg or "", 160)
            if hub.should_log_update_result(endpoint_id):
                sev = "warn" if upd_status == "error" else "info"
                ver_part = f" ({cur_ver} -> {target_ver})" if (cur_ver or target_ver) else ""
                svc.store.log_event(
                    child_id=child_id,
                    endpoint_id=endpoint_id,
                    event_type="agent_update",
                    severity=sev,
                    actor=endpoint_id,
                    summary=f"Cập nhật Agent '{ep['name']}': {upd_status}{ver_part} {upd_detail}".strip(),
                    meta={
                        "status": upd_status,
                        "current_version": cur_ver,
                        "target_version": target_ver,
                    },
                )
            await hub._send_envelope(
                endpoint_id,
                "event_ack",
                {"ok": True, "kind": "update_result", "status": upd_status},
                msg_id=msg_id or None,
            )
            return

        await hub._send_envelope(
            endpoint_id,
            "event_ack",
            {"ok": False, "kind": kind, "detail": "Loại sự kiện không được hỗ trợ."},
            msg_id=msg_id or None,
        )
        return

    await _send_ws_error(hub, endpoint_id, "unknown_type", f"Loại gói tin '{msg_type}' không được hỗ trợ.", reply_to=msg_id)
