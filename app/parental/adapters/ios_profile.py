# SPDX-License-Identifier: AGPL-3.0-or-later
"""
iOS / iPadOS DNS-over-HTTPS (.mobileconfig) Profile Generator (SEC-23):
- 100% serialized with stdlib plistlib.dumps(..., fmt=plistlib.FMT_XML) -> structurally immune to XML/Plist injection.
- Enforces HTTPS DoH URLs via validate_outbound_url(allowed_schemes=("https",)).
- Deterministic uuid5 PayloadUUIDs per endpoint so reinstalling updates in-place instead of duplicating profiles.
- Safe Content-Disposition filename containing only [a-zA-Z0-9_-].
"""

from __future__ import annotations

import plistlib
import re
import uuid
from typing import Any
from urllib.parse import urlparse

from app.config import Settings
from app.db import Database
from app.security import validate_outbound_url

_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
_MULTI_SPACE_RE = re.compile(r"\s{2,}")
_SAFE_ID_RE = re.compile(r"[^a-zA-Z0-9_-]+")
_DOH_CLIENT_ID_RE = re.compile(r"^[a-z0-9_-]{2,48}$")


def _sanitize_display_text(raw: Any, max_len: int = 64, fallback: str = "Family MCP DoH") -> str:
    """Strip XML-illegal ASCII control characters and bound length cleanly (XML escaping is handled by plistlib)."""
    cleaned = _CTRL_CHARS_RE.sub(" ", str(raw or ""))
    cleaned = _MULTI_SPACE_RE.sub(" ", cleaned).strip()
    if not cleaned:
        return fallback[:max_len]
    return cleaned[:max_len]


def _safe_identifier(raw: Any) -> str:
    cleaned = _SAFE_ID_RE.sub("", str(raw or ""))[:32]
    return cleaned or "device"


def resolve_doh_base_url(settings: Settings, db: Database) -> str:
    """
    Resolve and validate the HTTPS DoH base URL in strict priority order:
      1. ENV ADGUARD_DOH_URL (settings.adguard_doh_url)
      2. SQLite setting parental_adguard_doh_url
      3. PUBLIC_BASE_URL + '/dns-query' (only if PUBLIC_BASE_URL uses https://)
    Always enforces https:// via validate_outbound_url(..., allowed_schemes=("https",)).
    """
    candidate = settings.adguard_doh_url.strip().rstrip("/")
    if not candidate:
        candidate = db.get_setting("parental_adguard_doh_url", "").strip().rstrip("/")
    if not candidate:
        pub = settings.public_base_url.strip().rstrip("/")
        if pub.lower().startswith("https://"):
            candidate = f"{pub}/dns-query"
    if not candidate:
        raise ValueError(
            "Chưa cấu hình URL DoH HTTPS (ADGUARD_DOH_URL hoặc PUBLIC_BASE_URL dùng https://)."
        )
    validated = validate_outbound_url(
        candidate,
        allowed_schemes=("https",),
        require_tls_public=True,
        block_private=settings.block_private_upstreams,
    )
    return validated.rstrip("/")


def build_doh_server_url(doh_base_url: str, doh_client_id: str, *, block_private: bool = False) -> str:
    """Compose https://<host>/dns-query/<doh_client_id> safely without duplicate /dns-query segments."""
    cid = (doh_client_id or "").strip().lower()
    if not _DOH_CLIENT_ID_RE.match(cid):
        raise ValueError("Mã định danh DoH ClientID không hợp lệ (chỉ chấp nhận 2–48 ký tự a-z, 0-9, _ và -).")
    validated_base = validate_outbound_url(
        (doh_base_url or "").strip().rstrip("/"),
        allowed_schemes=("https",),
        require_tls_public=True,
        block_private=block_private,
    ).rstrip("/")
    parsed = urlparse(validated_base)
    if parsed.query or parsed.fragment:
        raise ValueError("URL DoH không được chứa query string (?) hoặc fragment (#).")
    path_clean = (parsed.path or "").rstrip("/")
    if path_clean.endswith("/dns-query"):
        return f"{validated_base}/{cid}"
    return f"{validated_base}/dns-query/{cid}"


def build_ios_mobileconfig(
    endpoint: dict[str, Any],
    child_name: str,
    doh_base_url: str,
    *,
    block_private: bool = False,
) -> tuple[bytes, str]:
    """
    Build an Apple iOS/iPadOS DNS-over-HTTPS .mobileconfig XML profile using plistlib.dumps().
    Returns (xml_bytes, safe_filename).
    """
    ep_id = str(endpoint.get("id") or "").strip()
    if not ep_id:
        raise ValueError("Thiếu mã thiết bị (endpoint id).")
    doh_client_id = str(endpoint.get("adguard_client_id") or "").strip().lower()
    if not doh_client_id:
        raise ValueError("Thiết bị iOS chưa có adguard_client_id (DoH ClientID).")

    server_url = build_doh_server_url(doh_base_url, doh_client_id, block_private=block_private)

    safe_id = _safe_identifier(ep_id)
    ep_name = _sanitize_display_text(endpoint.get("name"), max_len=40, fallback="iPhone/iPad")
    safe_child = _sanitize_display_text(child_name, max_len=24, fallback="Bé")
    root_display_name = _sanitize_display_text(f"Family MCP DoH - {ep_name}", max_len=64)
    dns_display_name = _sanitize_display_text(f"Bảo vệ DNS ({safe_child})", max_len=64)

    root_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"fmp-ios-{ep_id}")).upper()
    dns_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"fmp-ios-dns-{ep_id}")).upper()

    dns_payload: dict[str, Any] = {
        "PayloadType": "com.apple.dnsSettings.managed",
        "PayloadVersion": 1,
        "PayloadIdentifier": f"vn.techshare.familymcp.dns.{safe_id}",
        "PayloadUUID": dns_uuid,
        "PayloadDisplayName": dns_display_name,
        "PayloadDescription": "Bảo vệ DNS qua HTTPS (DoH) xuyên Wi-Fi và 4G/5G.",
        "DNSSettings": {
            "DNSProtocol": "HTTPS",
            "ServerURL": server_url,
        },
        "OnDemandRules": [
            {"Action": "Connect"},
        ],
    }

    profile_dict: dict[str, Any] = {
        "PayloadType": "Configuration",
        "PayloadVersion": 1,
        "PayloadIdentifier": f"vn.techshare.familymcp.profile.{safe_id}",
        "PayloadUUID": root_uuid,
        "PayloadDisplayName": root_display_name,
        "PayloadOrganization": "Family MCP Portal",
        "PayloadDescription": _sanitize_display_text(
            f"Hồ sơ bảo vệ Internet (DNS-over-HTTPS) cho {safe_child} ({ep_name}).",
            max_len=140,
        ),
        "PayloadScope": "User",
        "PayloadRemovalDisallowed": False,
        "PayloadContent": [dns_payload],
    }

    xml_bytes = plistlib.dumps(profile_dict, fmt=plistlib.FMT_XML, sort_keys=True)
    safe_filename = f"family-doh-{safe_id}.mobileconfig"
    return xml_bytes, safe_filename
