# SPDX-License-Identifier: AGPL-3.0-or-later
"""Thin FastAPI application orchestrator for Family MCP Portal (Modular Monolith)."""

from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse

from app import __version__
from app.config import Settings, load_settings
from app.core.registry import PluginRegistry
from app.core.updater import RESTART_EXIT_CODE, AppUpdater
from app.db import Database
from app.gateways.gemini_api import router as gemini_router
from app.gateways.mcp_http import router as mcp_router
from app.gateways.xiaozhi_wss import XiaoZhiWssManager
from app.plugins import register_all_packs
from app.routes.portal_api import router as portal_router

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
WEB_INDEX = Path(__file__).parent / "web" / "index.html"


def create_app(settings: Settings | None = None, start_wss: bool = True) -> FastAPI:
    cfg = settings or load_settings()
    db = Database(cfg.db_path)
    registry = PluginRegistry()
    register_all_packs(registry)
    wss_mgr = XiaoZhiWssManager(db=db, registry=registry, settings=cfg)
    on_restart = (lambda: os._exit(RESTART_EXIT_CODE)) if os.environ.get("FMP_SUPERVISED") == "1" else None
    updater = AppUpdater(settings=cfg, db=db, on_restart=on_restart)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if start_wss:
            await wss_mgr.start_all()
        try:
            yield
        finally:
            if start_wss:
                await wss_mgr.stop_all()
            db.close()

    app = FastAPI(title="Family MCP Portal", version=__version__, lifespan=lifespan)
    app.state.settings = cfg
    app.state.db = db
    app.state.registry = registry
    app.state.wss_mgr = wss_mgr
    app.state.updater = updater

    @app.get("/health", tags=["system"])
    async def health() -> JSONResponse:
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
        return HTMLResponse(WEB_INDEX.read_text(encoding="utf-8"))

    app.include_router(portal_router)
    app.include_router(gemini_router)
    app.include_router(mcp_router)
    return app


app = create_app()
