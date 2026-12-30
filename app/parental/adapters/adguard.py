# SPDX-License-Identifier: AGPL-3.0-or-later
"""AdGuard Home REST API Adapter (sidecar | external | none) with managed FMP_PARENTAL rule block (SEC-20)."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import time
from typing import Any
from urllib.parse import urlparse

import httpx

from app.config import Settings
from app.db import Database
from app.parental.models import PolicyEvaluation
from app.security import (
    decrypt_stored_secret,
    encrypt_stored_secret,
    fetch_bounded_bytes,
    redact_secrets,
    validate_outbound_url,
)

logger = logging.getLogger("family_mcp.parental.adguard")

MAX_ADGUARD_HTTP_BYTES = 512 * 1024
DIGEST_CACHE_TTL_SECONDS = 600.0
MANAGED_BEGIN = "# BEGIN FMP_PARENTAL (DO NOT EDIT)"
MANAGED_END = "# END FMP_PARENTAL"
_ADGUARD_EP_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,48}$")


def mask_adguard_url(url: str) -> str:
    cleaned = (url or "").strip()
    if not cleaned:
        return ""
    try:
        p = urlparse(cleaned)
        if p.scheme and p.hostname:
            port_part = f":{p.port}" if p.port else ""
            return f"{p.scheme}://{p.hostname}{port_part}"
    except ValueError:
        pass
    return redact_secrets(cleaned)


def merge_managed_rules(existing_rules: list[str], managed_lines: list[str]) -> list[str]:
    """Replace only the managed FMP_PARENTAL block while preserving all family custom rules outside it."""
    preserved: list[str] = []
    inside = False
    for line in existing_rules:
        stripped = str(line).strip()
        if stripped == MANAGED_BEGIN:
            inside = True
            continue
        if stripped == MANAGED_END:
            inside = False
            continue
        if not inside:
            preserved.append(str(line))

    while preserved and not preserved[-1].strip():
        preserved.pop()

    if not managed_lines:
        return preserved
    return [*preserved, MANAGED_BEGIN, *managed_lines, MANAGED_END]


class AdGuardHomeAdapter:
    """Idempotent AdGuard Home v0.107+ client with strict SSRF & credential isolation."""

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
        self._applied_client_digests: dict[str, tuple[str, float]] = {}
        self._applied_rules_digest: tuple[str, float] = ("", 0.0)

    def get_config(self) -> tuple[str, str, str, str]:
        """Resolve (url, username, password, mode) preferring ENV over encrypted DB settings."""
        env_url = self.settings.adguard_url.strip().rstrip("/")
        if env_url:
            url = env_url
            user = self.settings.adguard_username
            pwd = self.settings.adguard_password
            mode = "sidecar" if "adguard" in (urlparse(url).hostname or "").lower() else "external"
            return url, user, pwd, mode

        db_url = self.db.get_setting("parental_adguard_url", "").strip().rstrip("/")
        if not db_url:
            return "", "", "", "none"
        user = self.db.get_setting("parental_adguard_user", "").strip()
        enc_pwd = self.db.get_setting("parental_adguard_pass_enc", "").strip()
        pwd = decrypt_stored_secret(self.settings, enc_pwd) if enc_pwd else ""
        mode = "sidecar" if "adguard" in (urlparse(db_url).hostname or "").lower() else "external"
        return db_url, user, pwd, mode

    def is_env_locked(self) -> bool:
        return bool(self.settings.adguard_url.strip())

    def is_doh_env_locked(self) -> bool:
        return bool(self.settings.adguard_doh_url.strip())

    def get_doh_url(self) -> tuple[str, bool]:
        """Resolve (doh_url, env_locked) preferring ADGUARD_DOH_URL ENV over SQLite setting."""
        env_doh = self.settings.adguard_doh_url.strip().rstrip("/")
        if env_doh:
            return env_doh, True
        db_doh = self.db.get_setting("parental_adguard_doh_url", "").strip().rstrip("/")
        return db_doh, False

    def validate_doh_url(self, doh_url: str) -> str:
        """Strictly require HTTPS DoH endpoint URL (SEC-20 / SEC-23)."""
        return validate_outbound_url(
            doh_url,
            allowed_schemes=("https",),
            require_tls_public=True,
            block_private=self.settings.block_private_upstreams,
        ).rstrip("/")

    def save_doh_url(self, doh_url: str) -> dict[str, Any]:
        """Validate & store optional HTTPS DoH URL when ADGUARD_DOH_URL ENV is not set."""
        if self.is_doh_env_locked():
            raise ValueError("ADGUARD_DOH_URL đang được khóa qua biến môi trường (ENV).")
        cleaned_doh = (doh_url or "").strip().rstrip("/")
        if cleaned_doh:
            cleaned_doh = self.validate_doh_url(cleaned_doh)
        self.db.set_setting("parental_adguard_doh_url", cleaned_doh)
        return self.public_status()

    def save_db_config(
        self,
        url: str,
        username: str,
        password: str | None,
        *,
        doh_url: str | None = None,
    ) -> dict[str, Any]:
        """Validate & store AdGuard config in SQLite with authenticated at-rest encryption (SEC-20)."""
        cleaned_url = (url or "").strip().rstrip("/")
        if cleaned_url:
            self.validate_url(cleaned_url)
        cleaned_doh: str | None = None
        if doh_url is not None:
            raw_doh = (doh_url or "").strip().rstrip("/")
            validated_doh = self.validate_doh_url(raw_doh) if raw_doh else ""
            if not self.is_doh_env_locked():
                cleaned_doh = validated_doh
        self.db.set_setting("parental_adguard_url", cleaned_url)
        self.db.set_setting("parental_adguard_user", (username or "").strip()[:80])
        if password is not None:
            if password.strip():
                self.db.set_setting("parental_adguard_pass_enc", encrypt_stored_secret(self.settings, password.strip()))
            else:
                self.db.set_setting("parental_adguard_pass_enc", "")
        if cleaned_doh is not None:
            self.db.set_setting("parental_adguard_doh_url", cleaned_doh)
        self._applied_client_digests.clear()
        self._applied_rules_digest = ("", 0.0)
        return self.public_status()

    def validate_url(self, url: str) -> str:
        return validate_outbound_url(
            url,
            allowed_schemes=("http", "https"),
            require_tls_public=True,
            block_private=self.settings.block_private_upstreams,
        )

    def public_status(self) -> dict[str, Any]:
        url, user, pwd, mode = self.get_config()
        doh_url, doh_env_locked = self.get_doh_url()
        return {
            "configured": bool(url),
            "mode": mode,
            "url_masked": mask_adguard_url(url),
            "username": user,
            "has_password": bool(pwd),
            "env_locked": self.is_env_locked(),
            "doh_url": redact_secrets(doh_url) if doh_url else "",
            "doh_configured": bool(doh_url),
            "doh_env_locked": doh_env_locked,
        }

    def _build_headers(self, username: str, password: str) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if username or password:
            token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {token}"
        return headers

    async def _request_json(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
    ) -> tuple[int, Any]:
        url, user, pwd, mode = self.get_config()
        if not url or mode == "none":
            raise ValueError("AdGuard Home chưa được cấu hình.")
        validated = self.validate_url(url)
        target = f"{validated}{path}"
        headers = self._build_headers(user, pwd)
        if json_body is not None:
            headers["Content-Type"] = "application/json"

        client_kwargs: dict[str, Any] = {"timeout": 6.0, "follow_redirects": False}
        if self._transport is not None:
            client_kwargs["transport"] = self._transport

        async with httpx.AsyncClient(**client_kwargs) as client:
            status_code, raw_bytes, _ = await fetch_bounded_bytes(
                client,
                method,
                target,
                max_bytes=MAX_ADGUARD_HTTP_BYTES,
                headers=headers,
                json=json_body,
                follow_redirects=False,
            )
        if not raw_bytes:
            return status_code, {}
        try:
            return status_code, json.loads(raw_bytes.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            return status_code, {"raw": redact_secrets(raw_bytes.decode("utf-8", errors="replace")[:200])}

    async def test_connection(self) -> dict[str, Any]:
        url, _, _, mode = self.get_config()
        if not url:
            return {"ok": False, "configured": False, "mode": "none", "detail": "Chưa cấu hình ADGUARD_URL."}
        try:
            code, data = await self._request_json("GET", "/control/status")
            if code != 200 or not isinstance(data, dict):
                return {
                    "ok": False,
                    "configured": True,
                    "mode": mode,
                    "status_code": code,
                    "detail": f"AdGuard Home phản hồi HTTP {code}.",
                }
            return {
                "ok": True,
                "configured": True,
                "mode": mode,
                "url_masked": mask_adguard_url(url),
                "version": str(data.get("version") or ""),
                "running": bool(data.get("running", True)),
                "protection_enabled": bool(data.get("protection_enabled", True)),
            }
        except Exception as exc:
            return {
                "ok": False,
                "configured": True,
                "mode": mode,
                "detail": redact_secrets(str(exc))[:180],
            }

    async def list_clients(self) -> dict[str, Any]:
        url, _, _, mode = self.get_config()
        if not url:
            return {"ok": False, "configured": False, "clients": [], "auto_clients": []}
        try:
            code, data = await self._request_json("GET", "/control/clients")
            if code != 200 or not isinstance(data, dict):
                return {"ok": False, "configured": True, "detail": f"HTTP {code}", "clients": [], "auto_clients": []}
            clients = [
                {
                    "name": str(c.get("name") or "")[:80],
                    "ids": [str(x)[:64] for x in (c.get("ids") or [])][:6],
                    "blocked_services": [str(s)[:40] for s in (c.get("blocked_services") or [])][:30],
                }
                for c in (data.get("clients") or [])
                if isinstance(c, dict)
            ]
            auto_clients = [
                {
                    "name": str(c.get("name") or "")[:80],
                    "ip": str(c.get("ip") or "")[:64],
                }
                for c in (data.get("auto_clients") or [])
                if isinstance(c, dict)
            ]
            return {"ok": True, "configured": True, "mode": mode, "clients": clients, "auto_clients": auto_clients}
        except Exception as exc:
            return {
                "ok": False,
                "configured": True,
                "detail": redact_secrets(str(exc))[:180],
                "clients": [],
                "auto_clients": [],
            }

    async def sync_endpoint(self, endpoint: dict[str, Any], evaluation: PolicyEvaluation) -> dict[str, Any]:
        """Idempotently upsert one AdGuard Home persistent client matching endpoint identifiers."""
        url, _, _, mode = self.get_config()
        if not url or mode == "none":
            return {"ok": True, "skipped": True, "reason": "no_adguard"}

        ids = [
            x
            for x in (
                str(endpoint.get("lan_ip") or "").strip(),
                str(endpoint.get("mac_address") or "").strip(),
                str(endpoint.get("adguard_client_id") or "").strip(),
            )
            if x
        ]
        if not ids:
            return {"ok": True, "skipped": True, "reason": "no_client_ids"}

        client_name = f"fmp_{endpoint['id']}"
        payload: dict[str, Any] = {
            "name": client_name,
            "ids": ids,
            "use_global_settings": False,
            "filtering_enabled": True,
            "parental_enabled": bool(evaluation.adult_filter),
            "safebrowsing_enabled": True,
            "safesearch": {
                "enabled": bool(evaluation.safe_search),
                "bing": True,
                "duckduckgo": True,
                "google": True,
                "pixabay": True,
                "yandex": True,
                "youtube": True,
            },
            "use_global_blocked_services": False,
            "blocked_services": sorted(set(evaluation.blocked_services)),
            "tags": [],
        }
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
        now_mono = time.monotonic()
        cached = self._applied_client_digests.get(endpoint["id"])
        if cached is not None and cached[0] == digest and (now_mono - cached[1]) < DIGEST_CACHE_TTL_SECONDS:
            return {"ok": True, "unchanged": True, "client_name": client_name}

        try:
            code_u, _ = await self._request_json(
                "POST",
                "/control/clients/update",
                json_body={"name": client_name, "data": payload},
            )
            if code_u in (200, 204):
                self._applied_client_digests[endpoint["id"]] = (digest, now_mono)
                return {"ok": True, "updated": True, "client_name": client_name}

            code_a, _ = await self._request_json("POST", "/control/clients/add", json_body=payload)
            if code_a in (200, 204):
                self._applied_client_digests[endpoint["id"]] = (digest, now_mono)
                return {"ok": True, "created": True, "client_name": client_name}

            return {"ok": False, "detail": f"AdGuard client sync failed (HTTP {code_u}/{code_a})"}
        except Exception as exc:
            logger.warning("AdGuard sync_endpoint %s failed: %s", endpoint["id"], redact_secrets(str(exc))[:140])
            return {"ok": False, "detail": redact_secrets(str(exc))[:180]}

    async def sync_block_all_rules(self, blocked_endpoint_ids: list[str]) -> dict[str, Any]:
        """Update only the managed FMP_PARENTAL rule block for endpoints currently in block_all/locked/sleep."""
        url, _, _, mode = self.get_config()
        if not url or mode == "none":
            return {"ok": True, "skipped": True}

        managed_lines: list[str] = []
        for ep_id in sorted(set(blocked_endpoint_ids)):
            clean_id = str(ep_id or "")
            if not _ADGUARD_EP_ID_RE.fullmatch(clean_id):
                raise ValueError(f"Endpoint ID không hợp lệ cho quy tắc AdGuard: {clean_id[:32]}")
            managed_lines.append(f"||*^$client='fmp_{clean_id}',important")

        digest = hashlib.sha256("\n".join(managed_lines).encode("utf-8")).hexdigest()
        now_mono = time.monotonic()
        if (
            self._applied_rules_digest[0] == digest
            and (now_mono - self._applied_rules_digest[1]) < DIGEST_CACHE_TTL_SECONDS
        ):
            return {"ok": True, "unchanged": True}

        try:
            code, status_data = await self._request_json("GET", "/control/filtering/status")
            if code != 200 or not isinstance(status_data, dict):
                return {"ok": False, "detail": f"AdGuard filtering/status HTTP {code}"}
            existing_rules = [str(r) for r in (status_data.get("user_rules") or [])]
            merged = merge_managed_rules(existing_rules, managed_lines)
            if merged == existing_rules:
                self._applied_rules_digest = (digest, now_mono)
                return {"ok": True, "unchanged": True}
            code_set, _ = await self._request_json("POST", "/control/filtering/set_rules", json_body={"rules": merged})
            if code_set in (200, 204):
                self._applied_rules_digest = (digest, now_mono)
                return {"ok": True, "updated": True, "blocked_count": len(managed_lines)}
            return {"ok": False, "detail": f"AdGuard set_rules HTTP {code_set}"}
        except Exception as exc:
            logger.warning("AdGuard sync_block_all_rules failed: %s", redact_secrets(str(exc))[:140])
            return {"ok": False, "detail": redact_secrets(str(exc))[:180]}
