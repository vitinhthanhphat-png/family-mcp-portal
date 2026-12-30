# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Telegram Parent Approval & Control Bot (Long-Polling Outbound · SEC-25):
- Zero inbound NAT/port forwarding needed (works behind Home NAS / CGNAT / ZimaOS).
- Fail-closed: if bot token is set while allowed_chat_ids is empty, bot refuses to start.
- Accepts ONLY private chats where BOTH chat.id AND from.id are in TELEGRAM_ALLOWED_CHAT_IDS.
- Atomic inline-button approvals (`apr:<req_id>:...`) prevent double-approve replay.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import TYPE_CHECKING, Any

import httpx

from app.config import Settings
from app.core.vietnamese import remove_diacritics
from app.db import Database
from app.security import (
    audit_log,
    decrypt_stored_secret,
    encrypt_stored_secret,
    fetch_bounded_bytes,
    redact_secrets,
)

if TYPE_CHECKING:
    from app.parental.service import ParentalService

logger = logging.getLogger("family_mcp.parental.telegram")

TELEGRAM_API_BASE = "https://api.telegram.org"
MAX_TELEGRAM_HTTP_BYTES = 256 * 1024
ALERT_COOLDOWN_SECONDS = 300
MAX_ALERT_COOLDOWN_KEYS = 512


def parse_chat_ids_text(raw: str) -> tuple[int, ...]:
    out: list[int] = []
    seen: set[int] = set()
    for part in (raw or "").replace(";", ",").replace("\n", ",").split(","):
        tok = part.strip()
        if not tok:
            continue
        if not tok.isdigit():
            raise ValueError(f"Telegram Chat ID '{tok[:24]}' phải là số nguyên dương (chỉ hỗ trợ chat riêng tư).")
        val = int(tok)
        if val <= 0:
            raise ValueError("Telegram Chat ID phải là số nguyên dương.")
        if val not in seen:
            seen.add(val)
            out.append(val)
    return tuple(out)


def mask_bot_token(token: str) -> str:
    cleaned = (token or "").strip()
    if not cleaned:
        return ""
    if ":" in cleaned:
        bot_id, secret = cleaned.split(":", 1)
        tail = secret[-4:] if len(secret) >= 4 else "****"
        return f"{bot_id}:****{tail}"
    return "****"


class TelegramParentBot:
    """Outbound long-polling Telegram bot for parent approvals, commands, alerts & daily reports."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.settings = settings
        self.db = db
        self._transport = transport
        self._service: ParentalService | None = None
        self._task: asyncio.Task[None] | None = None
        self._running = False
        self._alert_cooldowns: dict[str, float] = {}

    def bind_service(self, service: ParentalService) -> None:
        self._service = service

    def get_config(self) -> tuple[str, tuple[int, ...], bool]:
        """Return (bot_token, allowed_chat_ids, env_locked)."""
        if self.settings.telegram_bot_token:
            return self.settings.telegram_bot_token, self.settings.telegram_allowed_chat_ids, True
        enc_tok = self.db.get_setting("parental_tg_token_enc", "").strip()
        tok = decrypt_stored_secret(self.settings, enc_tok) if enc_tok else ""
        ids_raw = self.db.get_setting("parental_tg_chat_ids", "").strip()
        try:
            ids = parse_chat_ids_text(ids_raw) if ids_raw else ()
        except ValueError:
            ids = ()
        return tok, ids, False

    def save_db_config(self, bot_token: str | None, chat_ids_raw: str) -> dict[str, Any]:
        if self.settings.telegram_bot_token:
            raise ValueError("TELEGRAM_BOT_TOKEN đang khóa từ biến môi trường (ENV).")
        ids = parse_chat_ids_text(chat_ids_raw) if (chat_ids_raw or "").strip() else ()
        if bot_token is not None:
            cleaned = bot_token.strip()
            if cleaned:
                if ":" not in cleaned or len(cleaned) < 20:
                    raise ValueError("Định dạng Telegram Bot Token không hợp lệ.")
                self.db.set_setting("parental_tg_token_enc", encrypt_stored_secret(self.settings, cleaned))
            else:
                self.db.set_setting("parental_tg_token_enc", "")
        self.db.set_setting("parental_tg_chat_ids", ",".join(str(x) for x in ids))
        return self.public_status()

    def public_status(self) -> dict[str, Any]:
        tok, ids, env_locked = self.get_config()
        misconfigured = bool(tok) and not bool(ids)
        return {
            "configured": bool(tok) and bool(ids),
            "has_token": bool(tok),
            "token_masked": mask_bot_token(tok),
            "allowed_chat_ids": list(ids),
            "misconfigured": misconfigured,
            "env_locked": env_locked,
            "running": self._running and self._task is not None and not self._task.done(),
        }

    def is_ready(self) -> bool:
        tok, ids, _ = self.get_config()
        return bool(tok and ids)

    async def start(self) -> None:
        tok, ids, _ = self.get_config()
        if tok and not ids:
            logger.critical(
                "TELEGRAM FAIL-CLOSED (SEC-25): TELEGRAM_BOT_TOKEN đã cấu hình nhưng TELEGRAM_ALLOWED_CHAT_IDS trống! "
                "Bot không được phép khởi động cho tới khi thêm Chat ID phụ huynh."
            )
            audit_log("telegram_fail_closed_missing_allowlist")
            return
        if not tok:
            return
        if self._running:
            return
        self._running = True
        self._task = asyncio.create_task(self._poll_loop(), name="fmp-telegram-poll")

    async def stop(self) -> None:
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def _api_call(self, method: str, payload: dict[str, Any], timeout_s: float = 12.0) -> dict[str, Any]:
        tok, _, _ = self.get_config()
        if not tok:
            return {"ok": False, "description": "Telegram chưa cấu hình."}
        url = f"{TELEGRAM_API_BASE}/bot{tok}/{method}"
        kwargs: dict[str, Any] = {"timeout": timeout_s, "follow_redirects": False}
        if self._transport is not None:
            kwargs["transport"] = self._transport
        try:
            async with httpx.AsyncClient(**kwargs) as client:
                code, raw, _ = await fetch_bounded_bytes(
                    client,
                    "POST",
                    url,
                    max_bytes=MAX_TELEGRAM_HTTP_BYTES,
                    json=payload,
                    follow_redirects=False,
                )
            data = json.loads(raw.decode("utf-8", errors="replace")) if raw else {}
            if not isinstance(data, dict):
                return {"ok": False, "description": f"HTTP {code}"}
            return data
        except Exception as exc:
            safe = redact_secrets(str(exc))[:160]
            logger.warning("Telegram %s error: %s", method, safe)
            return {"ok": False, "description": safe}

    async def send_message(
        self,
        text: str,
        *,
        chat_id: int | None = None,
        reply_markup: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        tok, ids, _ = self.get_config()
        if not tok or not ids:
            return []
        targets = (chat_id,) if (chat_id is not None and chat_id in ids) else ids
        results: list[dict[str, Any]] = []
        safe_text = redact_secrets(text)[:3800]
        for cid in targets:
            body: dict[str, Any] = {"chat_id": cid, "text": safe_text}
            if reply_markup:
                body["reply_markup"] = reply_markup
            res = await self._api_call("sendMessage", body)
            if res.get("ok") and isinstance(res.get("result"), dict):
                results.append({"chat_id": str(cid), "message_id": str(res["result"].get("message_id") or "")})
        return results

    async def edit_message_text(self, chat_id: str, message_id: str, text: str) -> None:
        if not chat_id or not message_id or not chat_id.isdigit() or not message_id.isdigit():
            return
        await self._api_call(
            "editMessageText",
            {
                "chat_id": int(chat_id),
                "message_id": int(message_id),
                "text": redact_secrets(text)[:3800],
            },
        )

    async def send_approval_request(self, req: dict[str, Any], child: dict[str, Any], eval_dict: dict[str, Any]) -> list[dict[str, Any]]:
        used_m = int(eval_dict.get("used_seconds", 0)) // 60
        lim_m = int(eval_dict.get("limit_seconds", 0)) // 60
        quota_txt = f"{used_m}/{lim_m} phút" if lim_m > 0 else f"{used_m} phút"
        kind = req.get("action_kind", "bonus_time")
        header = "🙋 YÊU CẦU XIN THÊM GIỜ" if kind == "bonus_time" else "🔐 XÁC NHẬN PHỤ HUYNH (2FA)"
        text = (
            f"{header}\n"
            f"• Hồ sơ: {child.get('avatar_emoji', '🧒')} {child.get('display_name', '')}\n"
            f"• Đã dùng hôm nay: {quota_txt}\n"
            f"• Yêu cầu: {req.get('requested_minutes', 0)} phút ({kind})\n"
            f"• Lý do: {req.get('reason') or '(không nêu lý do)'}\n"
            f"• Mã: {req['id']}"
        )
        if kind == "bonus_time":
            kb = {
                "inline_keyboard": [
                    [
                        {"text": "✅ +15 phút", "callback_data": f"apr:{req['id']}:15"},
                        {"text": "✅ +30 phút", "callback_data": f"apr:{req['id']}:30"},
                    ],
                    [
                        {"text": "❌ Từ chối", "callback_data": f"apr:{req['id']}:deny"},
                        {"text": "🔒 Khóa hết hôm nay", "callback_data": f"apr:{req['id']}:lockday"},
                    ],
                ]
            }
        else:
            kb = {
                "inline_keyboard": [
                    [
                        {"text": "✅ Duyệt ngay", "callback_data": f"apr:{req['id']}:ok"},
                        {"text": "❌ Từ chối", "callback_data": f"apr:{req['id']}:deny"},
                    ]
                ]
            }
        return await self.send_message(text, reply_markup=kb)

    async def send_alert(self, alert_key: str, text: str, *, bypass_cooldown: bool = False) -> bool:
        now = time.monotonic()
        if len(self._alert_cooldowns) >= MAX_ALERT_COOLDOWN_KEYS:
            expired = [k for k, ts in self._alert_cooldowns.items() if (now - ts) >= ALERT_COOLDOWN_SECONDS]
            for k in expired:
                self._alert_cooldowns.pop(k, None)
            while len(self._alert_cooldowns) >= MAX_ALERT_COOLDOWN_KEYS:
                oldest = min(self._alert_cooldowns, key=self._alert_cooldowns.__getitem__)
                self._alert_cooldowns.pop(oldest, None)
        if not bypass_cooldown:
            last = self._alert_cooldowns.get(alert_key)
            if last is not None and (now - last) < ALERT_COOLDOWN_SECONDS:
                return False
        self._alert_cooldowns[alert_key] = now
        sent = await self.send_message(text)
        return bool(sent)

    async def test_send(self) -> dict[str, Any]:
        tok, ids, _ = self.get_config()
        if not tok:
            return {"ok": False, "detail": "Chưa cấu hình Telegram Bot Token."}
        if not ids:
            return {"ok": False, "detail": "Chưa cấu hình danh sách Chat ID phụ huynh (TELEGRAM_ALLOWED_CHAT_IDS)."}
        sent = await self.send_message("✅ Family MCP Portal: Kết nối Telegram Phụ huynh thành công!")
        if not sent:
            return {"ok": False, "detail": "Không gửi được tin nhắn thử (kiểm tra Bot Token và đã bấm /start với bot chưa)."}
        return {"ok": True, "sent_to": len(sent)}

    def _is_authorized_sender(self, chat_obj: Any, from_obj: Any) -> tuple[bool, int, int]:
        _, ids, _ = self.get_config()
        if not ids or not isinstance(chat_obj, dict) or not isinstance(from_obj, dict):
            return False, 0, 0
        chat_type = str(chat_obj.get("type") or "").lower()
        chat_id = int(chat_obj.get("id") or 0) if str(chat_obj.get("id") or "").lstrip("-").isdigit() else 0
        from_id = int(from_obj.get("id") or 0) if str(from_obj.get("id") or "").lstrip("-").isdigit() else 0
        # SEC-25: private chats ONLY, BOTH chat.id and from.id must be in allowlist
        if chat_type != "private":
            return False, chat_id, from_id
        if chat_id in ids and from_id in ids:
            return True, chat_id, from_id
        return False, chat_id, from_id

    async def process_update(self, update: dict[str, Any]) -> dict[str, Any]:
        """Process one Telegram Update dict (used both by polling loop and unit tests)."""
        if not isinstance(update, dict) or self._service is None:
            return {"handled": False}

        if "callback_query" in update and isinstance(update["callback_query"], dict):
            return await self._handle_callback(update["callback_query"])
        if "message" in update and isinstance(update["message"], dict):
            return await self._handle_message(update["message"])
        return {"handled": False}

    async def _handle_callback(self, cb: dict[str, Any]) -> dict[str, Any]:
        assert self._service is not None
        cb_id = str(cb.get("id") or "")
        msg = cb.get("message") or {}
        ok_auth, chat_id, from_id = self._is_authorized_sender(msg.get("chat"), cb.get("from"))
        if not ok_auth:
            audit_log("telegram_unauthorized_callback", chat_id=chat_id, user_id=from_id)
            return {"handled": False, "authorized": False}

        data = str(cb.get("data") or "").strip()
        msg_id = str(msg.get("message_id") or "")
        parts = data.split(":")

        if len(parts) == 3 and parts[0] == "apr":
            req_id, choice = parts[1], parts[2]
            try:
                if choice == "deny":
                    res = await self._service.decide_request(
                        req_id, decision="deny", decided_by=f"telegram:{from_id}"
                    )
                elif choice == "lockday":
                    res = await self._service.decide_request(
                        req_id, decision="lockday", decided_by=f"telegram:{from_id}"
                    )
                elif choice == "ok":
                    res = await self._service.decide_request(
                        req_id, decision="approve", decided_by=f"telegram:{from_id}"
                    )
                elif choice.isdigit():
                    res = await self._service.decide_request(
                        req_id,
                        decision="approve",
                        approved_minutes=int(choice),
                        decided_by=f"telegram:{from_id}",
                    )
                else:
                    res = {"ok": False, "detail": "Hành động không hợp lệ."}
            except ValueError as exc:
                res = {"ok": False, "detail": str(exc)}

            answer_txt = res.get("summary_vi") or res.get("detail") or "Đã xử lý."
            if cb_id:
                await self._api_call("answerCallbackQuery", {"callback_query_id": cb_id, "text": answer_txt[:180]})
            if msg_id:
                await self.edit_message_text(str(chat_id), msg_id, answer_txt)
            return {"handled": True, "authorized": True, "result": res}

        if len(parts) == 2 and parts[0] == "undo":
            undo_id = parts[1]
            try:
                res = await self._service.apply_undo_token(undo_id, actor=f"telegram:{from_id}")
                summary = f"↩️ Đã hoàn tác trạng thái trước đó cho hồ sơ {res.get('child_name', '')}."
            except ValueError as exc:
                res = {"ok": False, "detail": str(exc)}
                summary = f"⚠️ {exc}"
            if cb_id:
                await self._api_call("answerCallbackQuery", {"callback_query_id": cb_id, "text": summary[:180]})
            if msg_id:
                await self.edit_message_text(str(chat_id), msg_id, summary)
            return {"handled": True, "authorized": True, "result": res}

        return {"handled": False, "authorized": True}

    async def _handle_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        assert self._service is not None
        ok_auth, chat_id, from_id = self._is_authorized_sender(msg.get("chat"), msg.get("from"))
        if not ok_auth:
            audit_log("telegram_unauthorized_message", chat_id=chat_id, user_id=from_id)
            return {"handled": False, "authorized": False}

        text = str(msg.get("text") or "").strip()
        if not text.startswith("/"):
            return {"handled": False, "authorized": True}

        tokens = text.split()
        cmd = tokens[0].split("@", 1)[0].lower()
        args = tokens[1:]
        actor = f"telegram:{from_id}"

        if cmd in ("/start", "/help"):
            reply = (
                "🛡️ Family Parental Control — Lệnh nhanh cho Phụ huynh:\n"
                "• /status — Xem trạng thái & giờ dùng của các bé\n"
                "• /lock <tên_bé|all> — Khóa ngay thiết bị\n"
                "• /unlock <tên_bé> [phút] — Mở khóa / cộng giờ (mặc định 15p)\n"
                "• /study <tên_bé|all> [on|off] — Bật/tắt Giờ học\n"
                "• /sleep <tên_bé|all> [on|off] — Bật/tắt Giờ ngủ\n"
                "• /pending — Xem yêu cầu đang chờ duyệt"
            )
            await self.send_message(reply, chat_id=chat_id)
            return {"handled": True, "authorized": True, "cmd": cmd}

        if cmd == "/status":
            reply = self._service.format_status_text()
            await self.send_message(reply, chat_id=chat_id)
            return {"handled": True, "authorized": True, "cmd": cmd}

        if cmd == "/pending":
            reqs = self._service.store.list_time_requests(status_filter="pending", limit=10)
            if not reqs:
                await self.send_message("✅ Không có yêu cầu nào đang chờ duyệt.", chat_id=chat_id)
            else:
                for r in reqs:
                    ch = self._service.store.get_child(r["child_id"]) or {"display_name": r["child_id"]}
                    ev = self._service.evaluate_child(r["child_id"]).to_dict()
                    await self.send_approval_request(r, ch, ev)
            return {"handled": True, "authorized": True, "cmd": cmd}

        if cmd in ("/lock", "/study", "/sleep"):
            target = args[0] if args else "all"
            toggle = args[1].lower() if len(args) >= 2 else "on"
            mode_map = {"/lock": "locked", "/study": "study", "/sleep": "sleep"}
            desired_mode = "" if toggle in ("off", "tat", "0", "false") else mode_map[cmd]
            targets = self._resolve_targets(target)
            if not targets:
                await self.send_message(f"❌ Không tìm thấy hồ sơ bé khớp '{target}'.", chat_id=chat_id)
                return {"handled": True, "authorized": True, "cmd": cmd}
            lines: list[str] = []
            for ch in targets:
                await self._service.set_child_mode(ch["id"], mode=desired_mode, actor=actor)
                lines.append(f"• {ch['display_name']}: {desired_mode or 'tự do theo lịch'}")
            await self.send_message("✅ Đã cập nhật:\n" + "\n".join(lines), chat_id=chat_id)
            return {"handled": True, "authorized": True, "cmd": cmd}

        if cmd == "/unlock":
            if not args:
                await self.send_message("Cách dùng: /unlock <tên_bé> [phút]", chat_id=chat_id)
                return {"handled": True, "authorized": True, "cmd": cmd}
            minutes = int(args[1]) if len(args) >= 2 and args[1].isdigit() else 15
            minutes = max(5, min(180, minutes))
            targets = self._resolve_targets(args[0])
            if not targets:
                await self.send_message(f"❌ Không tìm thấy hồ sơ bé khớp '{args[0]}'.", chat_id=chat_id)
                return {"handled": True, "authorized": True, "cmd": cmd}
            lines = []
            for ch in targets:
                await self._service.grant_bonus_and_unlock(ch["id"], minutes=minutes, actor=actor)
                lines.append(f"• {ch['display_name']}: +{minutes} phút & mở khóa tạm")
            await self.send_message("🔓 Đã mở khóa:\n" + "\n".join(lines), chat_id=chat_id)
            return {"handled": True, "authorized": True, "cmd": cmd}

        await self.send_message("Không nhận diện được lệnh. Gõ /help để xem danh sách lệnh.", chat_id=chat_id)
        return {"handled": True, "authorized": True, "cmd": cmd}

    def _resolve_targets(self, query: str) -> list[dict[str, Any]]:
        assert self._service is not None
        children = self._service.store.list_children()
        norm = remove_diacritics(query).strip().lower()
        if norm in ("all", "tat_ca", "tatca", "ca_nha"):
            return children
        matched = [
            c
            for c in children
            if norm == c["slug"]
            or norm in remove_diacritics(c["display_name"]).lower()
            or norm in c["slug"]
        ]
        return matched

    async def _poll_loop(self) -> None:
        backoff = 2.0
        while self._running:
            if not self.is_ready():
                await asyncio.sleep(5.0)
                continue
            raw_off = self.db.get_setting("telegram_update_offset", "0").strip()
            offset = int(raw_off) if raw_off.isdigit() else 0
            try:
                res = await self._api_call(
                    "getUpdates",
                    {"offset": offset, "timeout": 25, "allowed_updates": ["message", "callback_query"]},
                    timeout_s=35.0,
                )
                if res.get("ok") and isinstance(res.get("result"), list):
                    backoff = 2.0
                    for upd in res["result"]:
                        if not isinstance(upd, dict):
                            continue
                        uid = int(upd.get("update_id") or 0)
                        if uid >= offset:
                            offset = uid + 1
                            self.db.set_setting("telegram_update_offset", str(offset))
                        await self.process_update(upd)
                else:
                    await asyncio.sleep(backoff)
                    backoff = min(backoff * 2.0, 30.0)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Telegram poll loop error: %s", redact_secrets(str(exc))[:140])
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2.0, 30.0)
