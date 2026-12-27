# SPDX-License-Identifier: AGPL-3.0-or-later
"""Standard MCP JSON-RPC 2.0 over HTTP (/mcp) for Claude, n8n, Flutter & future clients."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Request, Response

from app.gateways.xiaozhi_wss import handle_mcp_jsonrpc
from app.security import resolve_client_device

router = APIRouter(tags=["standard_mcp"])


def _jsonrpc_error_response(code: int, message: str, status_code: int = 400) -> Response:
    body = {"jsonrpc": "2.0", "id": None, "error": {"code": code, "message": message}}
    return Response(
        content=json.dumps(body, ensure_ascii=False),
        status_code=status_code,
        media_type="application/json; charset=utf-8",
    )


@router.post("/mcp")
async def mcp_endpoint(request: Request) -> Response:
    settings = request.app.state.settings
    db = request.app.state.db
    registry = request.app.state.registry
    device = resolve_client_device(request, settings, db)

    try:
        raw_bytes = await request.body()
        payload: Any = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _jsonrpc_error_response(-32700, "Parse error", status_code=400)

    if not isinstance(payload, dict):
        return _jsonrpc_error_response(-32600, "Invalid Request", status_code=400)

    resp = await handle_mcp_jsonrpc(
        payload=payload,
        device=device,
        registry=registry,
        db=db,
        settings=settings,
        gateway="mcp_http",
        parental=getattr(request.app.state, "parental", None),
    )
    if resp is None:
        return Response(status_code=204)

    return Response(
        content=json.dumps(resp, ensure_ascii=False),
        media_type="application/json; charset=utf-8",
    )
