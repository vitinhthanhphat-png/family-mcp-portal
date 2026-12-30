# SPDX-License-Identifier: AGPL-3.0-or-later
"""Thin FastAPI application orchestrator for Family MCP Portal (Modular Monolith)."""

from __future__ import annotations

import logging
import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app import __version__
from app.config import Settings, load_settings
from app.core.registry import PluginRegistry
from app.core.updater import RESTART_EXIT_CODE, AppUpdater
from app.db import Database
from app.gateways.agent_wss import AgentWssHub, router as agent_ws_router
from app.gateways.gemini_api import router as gemini_router
from app.gateways.mcp_http import router as mcp_router
from app.gateways.xiaozhi_wss import XiaoZhiWssManager
from app.parental.scheduler import ParentalScheduler
from app.parental.service import ParentalService
from app.plugins import register_all_packs
from app.routes.parental_api import ios_enroll_router, router as parental_router
from app.routes.portal_api import router as portal_router
from app.security import (
    AuthRateLimiter,
    _is_trusted_proxy_peer,
    is_misconfigured_public_mode,
    is_protected_mode,
    redact_secrets,
)


class _RedactingLogFilter(logging.Filter):
    """Scrub tokens, bot secrets, and bridge keys from log messages and args (HIGH-01)."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_secrets(record.msg)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {
                    k: (
                        redact_secrets(v)
                        if isinstance(v, str)
                        else (redact_secrets(str(v)) if isinstance(v, BaseException) else v)
                    )
                    for k, v in record.args.items()
                }
            elif isinstance(record.args, tuple):
                record.args = tuple(
                    redact_secrets(a)
                    if isinstance(a, str)
                    else (redact_secrets(str(a)) if isinstance(a, BaseException) else a)
                    for a in record.args
                )
        return True


logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
_redacting_filter = _RedactingLogFilter()
_root_logger = logging.getLogger()
_root_logger.addFilter(_redacting_filter)
for _handler in _root_logger.handlers:
    _handler.addFilter(_redacting_filter)
logger = logging.getLogger("family_mcp.main")

WEB_DIR = Path(__file__).parent / "web"
WEB_INDEX = WEB_DIR / "index.html"
WEB_STATIC_DIR = WEB_DIR / "static"
MAX_HTTP_BODY_BYTES = 256 * 1024  # 256 KB


class _PayloadTooLargeError(Exception):
    pass


class BodySizeLimitMiddleware:
    """Enforce a hard HTTP request body byte ceiling via Content-Length and streaming checks."""

    def __init__(self, app: ASGIApp, max_bytes: int = MAX_HTTP_BODY_BYTES) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        for key, value in scope.get("headers") or ():
            if key.lower() == b"content-length":
                try:
                    if int(value.decode("ascii").strip()) > self.max_bytes:
                        resp = JSONResponse(
                            {"detail": f"Dữ liệu gửi lên vượt quá giới hạn tối đa ({self.max_bytes // 1024} KB)."},
                            status_code=413,
                        )
                        await resp(scope, receive, send)
                        return
                except (UnicodeDecodeError, ValueError):
                    pass

        received = 0
        response_started = False

        async def limited_receive() -> Message:
            nonlocal received
            msg = await receive()
            if msg.get("type") == "http.request":
                body = msg.get("body", b"") or b""
                received += len(body)
                if received > self.max_bytes:
                    raise _PayloadTooLargeError()
            return msg

        async def tracked_send(message: Message) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracked_send)
        except _PayloadTooLargeError:
            if not response_started:
                resp = JSONResponse(
                    {"detail": f"Dữ liệu gửi lên vượt quá giới hạn tối đa ({self.max_bytes // 1024} KB)."},
                    status_code=413,
                )
                await resp(scope, receive, send)


class SecurityHeadersMiddleware:
    """Attach baseline HTTP security headers, API Cache-Control, and conditional HSTS."""

    def __init__(self, app: ASGIApp, settings: Settings) -> None:
        self.app = app
        self.settings = settings

    def _is_https_scope(self, scope: Scope) -> bool:
        if str(scope.get("scheme") or "").lower() == "https":
            return True
        if self.settings.public_base_url.lower().startswith("https://"):
            return True
        if self.settings.trust_proxy_headers:
            client = scope.get("client")
            peer = str(client[0]).strip() if client and len(client) > 0 and client[0] else ""
            if _is_trusted_proxy_peer(peer):
                for key, value in scope.get("headers") or ():
                    if key.lower() == b"x-forwarded-proto":
                        try:
                            proto = value.decode("latin-1").split(",", 1)[0].strip().lower()
                            if proto == "https":
                                return True
                        except Exception:
                            pass
        return False

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path") or "")
        is_no_store_path = (
            path == "/mcp"
            or path == "/api"
            or path.startswith("/api/")
            or path == "/v1"
            or path.startswith("/v1/")
            or path.startswith("/enroll/")
        )
        is_static_path = path.startswith("/static/")
        add_hsts = self._is_https_scope(scope)

        async def send_with_headers(message: Message) -> None:
            if message.get("type") == "http.response.start":
                raw_headers: list[tuple[bytes, bytes]] = list(message.get("headers") or ())
                existing = {k.lower() for k, _ in raw_headers}

                def _add(name: bytes, val: bytes) -> None:
                    if name.lower() not in existing:
                        raw_headers.append((name, val))
                        existing.add(name.lower())

                _add(b"x-content-type-options", b"nosniff")
                _add(b"x-frame-options", b"DENY")
                _add(b"referrer-policy", b"no-referrer")
                _add(b"permissions-policy", b"camera=(), microphone=(), geolocation=()")
                if is_no_store_path:
                    _add(b"cache-control", b"no-store")
                elif is_static_path:
                    _add(b"cache-control", b"no-cache")
                if add_hsts:
                    _add(b"strict-transport-security", b"max-age=31536000; includeSubDomains")

                message = {**message, "headers": raw_headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


def create_app(settings: Settings | None = None, start_wss: bool = True) -> FastAPI:
    cfg = settings or load_settings()
    if is_misconfigured_public_mode(cfg):
        logger.critical(
            "MISCONFIGURED PUBLIC MODE: API_TOKEN hoặc PUBLIC_BASE_URL công cộng đang bật nhưng ADMIN_PASSWORD trống! "
            "Các API quản trị /api/* sẽ tự khóa (HTTP 503) cho đến khi đặt ADMIN_PASSWORD."
        )

    db = Database(cfg.db_path)
    registry = PluginRegistry()
    register_all_packs(registry)
    agent_hub = AgentWssHub()
    parental = ParentalService(db=db, settings=cfg, agent_hub=agent_hub)
    parental_scheduler = ParentalScheduler(parental)
    wss_mgr = XiaoZhiWssManager(db=db, registry=registry, settings=cfg, parental=parental)
    on_restart = (lambda: os._exit(RESTART_EXIT_CODE)) if os.environ.get("FMP_SUPERVISED") == "1" else None
    updater = AppUpdater(settings=cfg, db=db, on_restart=on_restart)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if start_wss:
            await wss_mgr.start_all()
            await parental.telegram.start()
            await parental_scheduler.start()
        try:
            yield
        finally:
            if start_wss:
                await parental_scheduler.stop()
                await parental.telegram.stop()
                await wss_mgr.stop_all()
            await agent_hub.close_all(code=1001)
            db.close()

    docs_enabled = (not is_protected_mode(cfg)) or cfg.enable_docs
    app = FastAPI(
        title="Family MCP Portal",
        version=__version__,
        lifespan=lifespan,
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )
    app.state.settings = cfg
    app.state.db = db
    app.state.registry = registry
    app.state.agent_hub = agent_hub
    app.state.parental = parental
    app.state.parental_scheduler = parental_scheduler
    app.state.wss_mgr = wss_mgr
    app.state.updater = updater
    app.state.rate_limiter = AuthRateLimiter()

    # Order matters: SecurityHeadersMiddleware is registered last so it wraps even 413 responses
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=MAX_HTTP_BODY_BYTES)
    app.add_middleware(SecurityHeadersMiddleware, settings=cfg)

    @app.get("/health", tags=["system"])
    async def health() -> JSONResponse:
        if is_protected_mode(cfg):
            return JSONResponse({"ok": True})
        return JSONResponse(
            {
                "ok": True,
                "service": "family-mcp-portal",
                "version": __version__,
                "tools": len(registry.list_all_tools()),
            }
        )

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def index() -> HTMLResponse:
        nonce = secrets.token_urlsafe(16)
        html = (
            WEB_INDEX.read_text(encoding="utf-8")
            .replace("__CSP_NONCE__", nonce)
            .replace("__APP_VERSION__", __version__)
        )
        csp = (
            f"default-src 'self'; "
            f"script-src 'self' 'nonce-{nonce}'; "
            f"style-src 'self' 'nonce-{nonce}'; "
            f"img-src 'self' data:; "
            f"connect-src 'self'; "
            f"object-src 'none'; "
            f"base-uri 'self'; "
            f"frame-ancestors 'none'; "
            f"form-action 'self'"
        )
        return HTMLResponse(
            content=html,
            headers={
                "Content-Security-Policy": csp,
                "Cache-Control": "no-store",
            },
        )

    if WEB_STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(WEB_STATIC_DIR), html=False), name="static")

    app.include_router(portal_router)
    app.include_router(parental_router)
    app.include_router(ios_enroll_router)
    app.include_router(agent_ws_router)
    app.include_router(gemini_router)
    app.include_router(mcp_router)
    return app


app = create_app()
