# SPDX-License-Identifier: AGPL-3.0-or-later
"""Single Source of Truth for Family MCP Portal environment settings."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    port: int
    data_dir: Path
    db_path: Path
    admin_password: str
    api_token: str
    public_base_url: str
    music_server_url: str
    tz: str = "Asia/Ho_Chi_Minh"
    github_repo: str = "vitinhthanhphat-png/family-mcp-portal"
    github_token: str = ""


def load_settings() -> Settings:
    data_dir = Path(os.environ.get("DATA_DIR", "./data")).resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    return Settings(
        port=int(os.environ.get("PORT", "8090")),
        data_dir=data_dir,
        db_path=data_dir / "family_mcp.db",
        admin_password=os.environ.get("ADMIN_PASSWORD", "").strip(),
        api_token=os.environ.get("API_TOKEN", "").strip(),
        public_base_url=os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/"),
        music_server_url=os.environ.get("MUSIC_SERVER_URL", "").strip().rstrip("/"),
        github_repo=os.environ.get("GITHUB_REPO", "vitinhthanhphat-png/family-mcp-portal").strip(),
        github_token=os.environ.get("GITHUB_TOKEN", "").strip(),
        tz=os.environ.get("TZ", "Asia/Ho_Chi_Minh").strip() or "Asia/Ho_Chi_Minh",
    )
