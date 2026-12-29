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


def _parse_int_tuple(raw: str | None, default: tuple[int, ...] = (), min_val: int = 1, max_val: int = 10**15) -> tuple[int, ...]:
    if not raw or not raw.strip():
        return default
    out: list[int] = []
    seen: set[int] = set()
    for part in raw.replace(";", ",").split(","):
        token = part.strip()
        if not token:
            continue
        try:
            val = int(token)
        except ValueError:
            continue
        if min_val <= val <= max_val and val not in seen:
            seen.add(val)
            out.append(val)
    return tuple(out) if out else default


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
    # Phase 1 Parental Control (optional, safe defaults)
    adguard_url: str = ""
    adguard_username: str = ""
    adguard_password: str = ""
    adguard_doh_url: str = ""
    telegram_bot_token: str = ""
    telegram_allowed_chat_ids: tuple[int, ...] = ()
    adb_enabled: bool = True
    adb_allowed_ports: tuple[int, ...] = (5555,)
    parental_retention_days: int = 30
    parental_daily_report_hhmm: str = "21:00"
    allow_voice_pin: bool = False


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
        adguard_url=os.environ.get("ADGUARD_URL", "").strip().rstrip("/"),
        adguard_username=os.environ.get("ADGUARD_USERNAME", "").strip(),
        adguard_password=os.environ.get("ADGUARD_PASSWORD", "").strip(),
        adguard_doh_url=os.environ.get("ADGUARD_DOH_URL", "").strip().rstrip("/"),
        telegram_bot_token=os.environ.get("TELEGRAM_BOT_TOKEN", "").strip(),
        telegram_allowed_chat_ids=_parse_int_tuple(
            os.environ.get("TELEGRAM_ALLOWED_CHAT_IDS"),
            default=(),
            min_val=1,
            max_val=10**15,
        ),
        adb_enabled=_parse_bool(
            os.environ.get("ADB_ENABLED"),
            default=not _parse_bool(os.environ.get("BLOCK_PRIVATE_UPSTREAMS"), default=False),
        ),
        adb_allowed_ports=_parse_int_tuple(
            os.environ.get("ADB_ALLOWED_PORTS"),
            default=(5555,),
            min_val=1024,
            max_val=65535,
        ),
        parental_retention_days=_parse_int(
            os.environ.get("PARENTAL_RETENTION_DAYS"),
            default=30,
            min_val=1,
            max_val=90,
        ),
        parental_daily_report_hhmm=os.environ.get("PARENTAL_DAILY_REPORT_HHMM", "21:00").strip() or "21:00",
        allow_voice_pin=_parse_bool(os.environ.get("ALLOW_VOICE_PIN"), default=False),
    )
