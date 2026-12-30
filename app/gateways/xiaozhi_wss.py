# SPDX-License-Identifier: AGPL-3.0-or-later
"""
XiaoZhi.me Outbound MCP WebSocket Manager.
Maintains persistent outbound WSS connections for every registered `xiaozhi_wss` device
(just like mcp.bonion.io.vn / mcp_pipe.py — works behind home NAS/NAT with zero port forwarding!).
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass
from typing import Any

import websockets

from app import __version__
from app.config import Settings
from app.core.plugin_base import ToolContext
from app.core.registry import PluginRegistry
from app.db import Database, utc_now_iso
from app.security import decrypt_or_legacy_plaintext, redact_secrets, validate_outbound_url

logger = logging.getLogger("family_mcp.xiaozhi_wss")

MAX_WSS_MESSAGE_BYTES = 262144  # 256 KB
XIAOZHI_TOOLS_MAX_BYTES = 65536  # Return all tools in 1 frame (like mcp.bonion.io.vn)


@dataclass
class ConnectionStatus:
    state: str = "offline"  # offline | connecting | online | error
    last_error: str = ""
    updated_at: str = ""


async def handle_mcp_jsonrpc(
    payload: dict[str, Any],
    device: dict[str, Any],
    registry: PluginRegistry,
    db: Database,
    settings: Settings,
    gateway: str = "xiaozhi_wss",
    parental: Any = None,
) -> dict[str, Any] | None:
    """
    Handle one MCP JSON-RPC 2.0 request (shared by both XiaoZhi WSS and Standard /mcp HTTP).
    Returns None for notifications (no id).
    """
    req_id = payload.get("id")
    method = str(payload.get("method") or "")
    params = payload.get("params") or {}

    if method == "notifications/initialized" or method.startswith("notifications/"):
        return None

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {"listChanged": True}},
                "serverInfo": {"name": "family-mcp-portal", "version": __version__},
            },
        }

    if method == "tools/list":
        cursor = params.get("cursor") if isinstance(params, dict) else None
        tools, next_cursor = registry.paginate_mcp_tools(
            enabled_packs=device.get("enabled_packs"),
            kids_mode=bool(device.get("kids_mode", False)),
            cursor=cursor,
            max_bytes=XIAOZHI_TOOLS_MAX_BYTES,
        )
        res: dict[str, Any] = {"tools": tools}
        if next_cursor:
            res["nextCursor"] = next_cursor
        return {"jsonrpc": "2.0", "id": req_id, "result": res}

    if method == "tools/call":
        name = str(params.get("name") or "") if isinstance(params, dict) else ""
        arguments = params.get("arguments") if isinstance(params, dict) else {}
        if not isinstance(arguments, dict):
            arguments = {}
        ctx = ToolContext(
            db=db,
            settings=settings,
            device_id=device["id"],
            gateway=gateway,
            kids_mode=bool(device.get("kids_mode", False)),
            active_member=str(device.get("active_member") or "chung"),
            device_role=str(device.get("device_role") or "shared"),
            auth_scope=str(device.get("auth_scope") or gateway),
            memory_scope=str(device.get("memory_scope") or "all_family"),
            memory_allowed_members=tuple(device.get("memory_allowed_members") or ()),
            parental=parental,
        )
        result = await registry.execute(
            tool_name=name,
            args=arguments,
            ctx=ctx,
            enabled_packs=device.get("enabled_packs"),
        )
        content_item: dict[str, Any] = {"type": "text", "text": result.text}
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [content_item],
                "isError": not result.ok,
            },
        }

    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


class XiaoZhiWssManager:
    """Supervises one background reconnect loop per registered `xiaozhi_wss` device."""

    def __init__(self, db: Database, registry: PluginRegistry, settings: Settings, parental: Any = None) -> None:
        self.db = db
        self.registry = registry
        self.settings = settings
        self.parental = parental
        self._tasks: dict[str, asyncio.Task[None]] = {}
        self._status: dict[str, ConnectionStatus] = {}
        self._sockets: dict[str, Any] = {}
        self._envelope_mode: dict[str, str] = {}
        self._session_ids: dict[str, Any] = {}
        self._running = False

    async def start_all(self) -> None:
        self._running = True
        for dev in self.db.list_devices():
            if dev["kind"] == "xiaozhi_wss" and dev.get("wss_url"):
                self.ensure_device_task(dev["id"])

    async def stop_all(self) -> None:
        self._running = False
        tasks = list(self._tasks.values())
        self._tasks.clear()
        for t in tasks:
            t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    def ensure_device_task(self, device_id: str) -> None:
        if not self._running:
            return
        self.stop_device_task(device_id)
        dev = self.db.get_device(device_id)
        if not dev or dev["kind"] != "xiaozhi_wss" or not dev.get("wss_url"):
            return
        self._status[device_id] = ConnectionStatus(state="connecting", updated_at=utc_now_iso())
        self._tasks[device_id] = asyncio.create_task(self._device_loop(device_id), name=f"xz-wss-{device_id}")

    def stop_device_task(self, device_id: str) -> None:
        task = self._tasks.pop(device_id, None)
        if task:
            task.cancel()
        self._sockets.pop(device_id, None)
        self._envelope_mode.pop(device_id, None)
        self._session_ids.pop(device_id, None)
        self._status[device_id] = ConnectionStatus(state="offline", updated_at=utc_now_iso())

    async def notify_tools_changed(self, device_id: str, reconnect_on_error: bool = True) -> bool:
        """Push MCP notifications/tools/list_changed to active XiaoZhi WSS (or softly reconnect)."""
        ws = self._sockets.get(device_id)
        notif: dict[str, Any] = {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}
        if ws is not None:
            try:
                mode = self._envelope_mode.get(device_id, "direct")
                if mode == "mcp":
                    payload: dict[str, Any] = {"type": "mcp", "payload": notif}
                    sid = self._session_ids.get(device_id)
                    if sid is not None:
                        payload["session_id"] = sid
                else:
                    payload = notif
                await ws.send(json.dumps(payload, ensure_ascii=False))
                logger.info("Sent notifications/tools/list_changed to XiaoZhi device %s", device_id)
                return True
            except Exception as exc:
                logger.warning(
                    "Failed sending notifications/tools/list_changed to %s (%s); reconnecting",
                    device_id,
                    redact_secrets(str(exc))[:120],
                )
        if reconnect_on_error and self._running:
            self.ensure_device_task(device_id)
        return False

    def get_status(self, device_id: str) -> dict[str, str]:
        st = self._status.get(device_id) or ConnectionStatus()
        return {"state": st.state, "last_error": st.last_error, "updated_at": st.updated_at}

    async def _device_loop(self, device_id: str) -> None:
        backoff = 2.0
        while self._running:
            dev = self.db.get_device(device_id)
            if not dev or dev["kind"] != "xiaozhi_wss" or not dev.get("wss_url"):
                self._status[device_id] = ConnectionStatus(state="offline", updated_at=utc_now_iso())
                return

            wss_url = decrypt_or_legacy_plaintext(self.settings, str(dev.get("wss_url") or ""))
            if not wss_url:
                self._status[device_id] = ConnectionStatus(state="offline", updated_at=utc_now_iso())
                return
            try:
                validated_url = validate_outbound_url(
                    wss_url,
                    allowed_schemes=("wss", "ws"),
                    require_tls_public=True,
                    block_private=self.settings.block_private_upstreams,
                )
            except ValueError as exc:
                err_text = redact_secrets(str(exc))[:180]
                logger.warning("XiaoZhi WSS %s rejected by URL security policy: %s", device_id, err_text)
                self._status[device_id] = ConnectionStatus(
                    state="error", last_error=err_text, updated_at=utc_now_iso()
                )
                return

            try:
                self._status[device_id] = ConnectionStatus(state="connecting", updated_at=utc_now_iso())
                async with websockets.connect(
                    validated_url,
                    ping_interval=25,
                    ping_timeout=15,
                    open_timeout=15,
                    max_size=MAX_WSS_MESSAGE_BYTES,
                ) as ws:
                    backoff = 2.0
                    self._sockets[device_id] = ws
                    self._status[device_id] = ConnectionStatus(state="online", last_error="", updated_at=utc_now_iso())
                    logger.info("Connected XiaoZhi MCP WSS for %s (%s)", dev["name"], device_id)
                    try:
                        async for raw in ws:
                            # Reload device config dynamically so pack/kids_mode toggles take effect immediately!
                            latest_dev = self.db.get_device(device_id) or dev
                            try:
                                msg = json.loads(raw)
                            except json.JSONDecodeError:
                                continue
                            if not isinstance(msg, dict):
                                continue
                            # Handle both direct JSON-RPC and XiaoZhi envelope {"type":"mcp","payload":{...}}
                            if msg.get("type") == "mcp" and isinstance(msg.get("payload"), dict):
                                self._envelope_mode[device_id] = "mcp"
                                if "session_id" in msg:
                                    self._session_ids[device_id] = msg["session_id"]
                                resp = await handle_mcp_jsonrpc(
                                    msg["payload"],
                                    latest_dev,
                                    self.registry,
                                    self.db,
                                    self.settings,
                                    gateway="xiaozhi_wss",
                                    parental=self.parental,
                                )
                                if resp is not None:
                                    envelope = {"type": "mcp", "payload": resp}
                                    if "session_id" in msg:
                                        envelope["session_id"] = msg["session_id"]
                                    await ws.send(json.dumps(envelope, ensure_ascii=False))
                            elif "jsonrpc" in msg or "method" in msg:
                                self._envelope_mode[device_id] = "direct"
                                resp = await handle_mcp_jsonrpc(
                                    msg,
                                    latest_dev,
                                    self.registry,
                                    self.db,
                                    self.settings,
                                    gateway="xiaozhi_wss",
                                    parental=self.parental,
                                )
                                if resp is not None:
                                    await ws.send(json.dumps(resp, ensure_ascii=False))
                    finally:
                        if self._sockets.get(device_id) is ws:
                            self._sockets.pop(device_id, None)
            except asyncio.CancelledError:
                self._status[device_id] = ConnectionStatus(state="offline", updated_at=utc_now_iso())
                raise
            except Exception as exc:
                err_text = redact_secrets(str(exc))[:180]
                logger.warning("XiaoZhi WSS %s disconnected: %s (retry in %.0fs)", device_id, err_text, backoff)
                self._status[device_id] = ConnectionStatus(state="error", last_error=err_text, updated_at=utc_now_iso())
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2.0, 60.0)
