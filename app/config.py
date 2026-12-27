# SPDX-License-Identifier: AGPL-3.0-or-later
"""Single Source of Truth for Family MCP Portal environment settings."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None:
        return default
    val = raw.strip().lower()
    if not val:
        return default
    if val in ("1", "true", "yes", "on"):
        return True
    if val in ("0", "false", "no", "off"):
        return False
    return default


def _parse_int(raw: str | None, default: int, min_val: int, max_val: int) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        parsed = int(raw.strip())
    except ValueError:
        return default
    return max(min_val, min(max_val, parsed))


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
    trust_proxy_headers: bool = False
    allow_query_token: bool = False
    block_private_upstreams: bool = False
    enable_docs: bool = False
    session_ttl_seconds: int = 43200


def load_settings() -> Settings:
    data_dir = Path(os.environ.get("DATA_DIR", "./data")).resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(data_dir, 0o700)
        except OSError:
            pass

    return Settings(
        port=_parse_int(os.environ.get("PORT"), default=8090, min_val=1, max_val=65535),
        data_dir=data_dir,
        db_path=data_dir / "family_mcp.db",
        admin_password=os.environ.get("ADMIN_PASSWORD", "").strip(),
        api_token=os.environ.get("API_TOKEN", "").strip(),
        public_base_url=os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/"),
        music_server_url=os.environ.get("MUSIC_SERVER_URL", "").strip().rstrip("/"),
        github_repo=os.environ.get("GITHUB_REPO", "vitinhthanhphat-png/family-mcp-portal").strip(),
        github_token=os.environ.get("GITHUB_TOKEN", "").strip(),
        tz=os.environ.get("TZ", "Asia/Ho_Chi_Minh").strip() or "Asia/Ho_Chi_Minh",
        trust_proxy_headers=_parse_bool(os.environ.get("TRUST_PROXY_HEADERS"), default=False),
        allow_query_token=_parse_bool(os.environ.get("ALLOW_QUERY_TOKEN"), default=False),
        block_private_upstreams=_parse_bool(os.environ.get("BLOCK_PRIVATE_UPSTREAMS"), default=False),
        enable_docs=_parse_bool(os.environ.get("ENABLE_DOCS"), default=False),
        session_ttl_seconds=_parse_int(
            os.environ.get("SESSION_TTL_SECONDS"),
            default=43200,
            min_val=60,
            max_val=30 * 86400,
        ),
    )
