# SPDX-License-Identifier: AGPL-3.0-or-later
"""Security helpers for Local LAN vs Public Internet deployment."""

from __future__ import annotations

import base64
import secrets
from typing import Any

from fastapi import HTTPException, Request, status

from app.config import Settings
from app.db import Database


def _const_eq(a: str, b: str) -> bool:
    return bool(a and b) and secrets.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def verify_admin_request(request: Request, settings: Settings) -> None:
    """
    If ADMIN_PASSWORD is empty -> zero-friction home LAN mode (allowed).
    If ADMIN_PASSWORD is set -> require matching X-Admin-Password, Bearer token, or HTTP Basic password.
    """
    pwd = settings.admin_password
    if not pwd:
        return

    hdr_pwd = request.headers.get("X-Admin-Password", "").strip()
    if _const_eq(hdr_pwd, pwd):
        return

    auth = request.headers.get("Authorization", "").strip()
    if auth.lower().startswith("bearer "):
        if _const_eq(auth[7:].strip(), pwd):
            return
    elif auth.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth[6:].strip()).decode("utf-8")
            _, _, supplied = decoded.partition(":")
            if _const_eq(supplied, pwd):
                return
        except Exception:
            pass

    cookie_pwd = request.cookies.get("fmp_admin", "").strip()
    if _const_eq(cookie_pwd, pwd):
        return

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Yêu cầu mật khẩu quản trị (ADMIN_PASSWORD).",
        headers={"WWW-Authenticate": 'Basic realm="Family MCP Portal"'},
    )


def resolve_client_device(request: Request, settings: Settings, db: Database) -> dict[str, Any]:
    """
    Authenticate Gemini Live (/v1/*) or Standard MCP (/mcp) callers using:
    1) Per-device `device_token` (Bearer / X-API-Key / ?token=), OR
    2) Global `API_TOKEN` (uses ?device_id=... or virtual default device), OR
    3) Open LAN fallback ONLY when both API_TOKEN and ADMIN_PASSWORD are empty.
    """
    token = ""
    auth = request.headers.get("Authorization", "").strip()
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
    if not token:
        token = request.headers.get("X-API-Key", "").strip()
    if not token:
        token = request.query_params.get("token", "").strip()

    if token:
        dev = db.get_device_by_token(token)
        if dev:
            return dev
        if settings.api_token and _const_eq(token, settings.api_token):
            dev_id = request.query_params.get("device_id", "").strip()
            if dev_id:
                found = db.get_device(dev_id)
                if found:
                    return found
            return {
                "id": dev_id or "global_api",
                "name": "API Client",
                "kind": "mcp_client",
                "enabled_packs": ["vietnam_life", "study_stem", "family_hub", "kids_media"],
                "kids_mode": request.query_params.get("kids_mode", "").lower() in ("1", "true", "yes"),
                "active_member": request.query_params.get("member", "chung") or "chung",
            }
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token không hợp lệ.")

    # No token provided: allow only in open LAN mode
    if settings.api_token or settings.admin_password:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Thiếu Authorization Bearer token.")

    dev_id = request.query_params.get("device_id", "").strip()
    if dev_id:
        found = db.get_device(dev_id)
        if found:
            return found
    return {
        "id": "lan_default",
        "name": "LAN Default",
        "kind": "mcp_client",
        "enabled_packs": ["vietnam_life", "study_stem", "family_hub", "kids_media"],
        "kids_mode": request.query_params.get("kids_mode", "").lower() in ("1", "true", "yes"),
        "active_member": request.query_params.get("member", "chung") or "chung",
    }
