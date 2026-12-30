# SPDX-License-Identifier: AGPL-3.0-or-later
"""Single Source of Truth for security policy, auth, sessions, CSRF, SSRF & audit logging."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import logging
import os
import re
import secrets
import socket
import struct
import threading
import time
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

import httpx
from fastapi import HTTPException, Request, status

from app.config import Settings

if TYPE_CHECKING:
    from app.db import Database

SESSION_COOKIE_NAME = "fmp_session"

audit_logger = logging.getLogger("family_mcp.audit")

_MEMBER_TAG_RE = re.compile(r"^[a-z0-9_]{1,24}$")
_ANDROID_PKG_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$")
_HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")
_SINGLE_LABEL_HOST_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
VALID_DEVICE_ROLES = frozenset({"child", "shared", "parent"})
VALID_MEMORY_SCOPES = frozenset({"member_only", "member_and_shared", "all_family", "custom"})
MAX_MEMORY_ALLOWED_MEMBERS = 20
_WEAK_PINS = frozenset(
    {
        "000000", "111111", "222222", "333333", "444444",
        "555555", "666666", "777777", "888888", "999999",
        "123456", "654321", "012345", "543210", "123123", "121212",
    }
)

_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(token=)([^&\s'\"<>]+)"), r"\1***"),
    (re.compile(r"(/k/)([^/\s'\"<>?]+)"), r"\1***"),
    (re.compile(r"(?i)(Bearer\s+)(\S+)"), r"\1***"),
    (re.compile(r"(?i)(Basic\s+)([A-Za-z0-9+/=]{6,})"), r"\1***"),
    (re.compile(r"(://)([^:/@\s]+):([^/@\s]+)(@)"), r"\1***:***\4"),
    (re.compile(r"\bbot\d{6,15}:[A-Za-z0-9_-]{20,}"), "bot***"),
    (re.compile(r"\b\d{8,15}:[A-Za-z0-9_-]{30,}"), "***:***"),
    (re.compile(r"(?i)(X-Admin-Password\s*:\s*)(\S+)"), r"\1***"),
    (re.compile(r"(?i)(X-API-Key\s*:\s*)(\S+)"), r"\1***"),
    (re.compile(r"(?i)(X-Telegram-Bot-Api-Secret-Token\s*:\s*)(\S+)"), r"\1***"),
    (re.compile(r"(?i)(X-Agent-Token\s*:\s*)(\S+)"), r"\1***"),
    (re.compile(r"(?i)((?:parent_pin|pin|totp|pairing_code)\s*[=:]\s*)([^\s,&'\"}\]]+)"), r"\1***"),
    (re.compile(r"(?i)(fmp_(?:session|admin)=)([^;\s'\"]+)"), r"\1***"),
    (re.compile(r"\bfmp_(?!session\b|admin\b)[A-Za-z0-9_-]+"), "fmp_***"),
)

_LAN_SOURCE_NETS_V4 = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_LAN_SOURCE_NETS_V6 = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)

_ALWAYS_BLOCKED_OUTBOUND_V4 = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),  # AWS/GCP/Azure metadata & IPv4 link-local
    ipaddress.ip_network("100.64.0.0/10"),   # CGNAT & Alibaba Cloud metadata (100.100.100.200)
    ipaddress.ip_network("224.0.0.0/4"),     # Multicast
    ipaddress.ip_network("240.0.0.0/4"),     # Reserved / broadcast
)
_ALWAYS_BLOCKED_OUTBOUND_V6 = (
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),       # Link-local
    ipaddress.ip_network("ff00::/8"),        # Multicast
    ipaddress.ip_network("64:ff9b::/96"),    # NAT64 (RFC 6052)
    ipaddress.ip_network("2002::/16"),       # 6to4 (RFC 3056)
    ipaddress.ip_network("2001::/32"),       # Teredo (RFC 4380)
)
_PRIVATE_OUTBOUND_V4 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_PRIVATE_OUTBOUND_V6 = (
    ipaddress.ip_network("fc00::/7"),
)

_ALWAYS_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
    }
)
_INTERNAL_SUFFIXES = (".local", ".lan", ".home", ".internal", ".home.arpa")

_session_key_lock = threading.Lock()


def const_eq(a: str, b: str) -> bool:
    return bool(a and b) and secrets.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


_const_eq = const_eq


def redact_secrets(text: str) -> str:
    """Scrub tokens, bridge keys, bearer secrets, and admin passwords from logs/errors."""
    if not text:
        return ""
    out = str(text)
    for pattern, repl in _REDACT_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def audit_log(event: str, **fields: Any) -> None:
    """Write a redacted security audit event to the dedicated family_mcp.audit logger."""
    safe_event = redact_secrets(str(event)).replace("\r", " ").replace("\n", " ").strip()
    parts: list[str] = [f"event={safe_event}"]
    for key, val in fields.items():
        if val is None:
            continue
        cleaned = redact_secrets(str(val)).replace("\r", " ").replace("\n", " ").strip()
        parts.append(f"{key}={cleaned}")
    audit_logger.info(" ".join(parts))


def hash_device_token(token: str) -> str:
    """Compute SHA-256 hex digest of a raw per-device token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def make_token_preview(token: str) -> str:
    """Create a non-sensitive display preview (e.g. fmp_xxxx****yyyy) for UI tables."""
    if not token:
        return ""
    if len(token) > 12:
        return f"{token[:8]}****{token[-4:]}"
    if len(token) > 4:
        return f"{token[:4]}****"
    return "****"


def validate_member_tag(tag: str) -> str:
    """Validate and normalize a family member identifier (^[a-z0-9_]{1,24}$)."""
    cleaned = (tag or "").strip().lower()
    if not _MEMBER_TAG_RE.match(cleaned):
        raise ValueError("Nhãn thành viên chỉ chấp nhận 1–24 ký tự thường a-z, số 0-9 và dấu gạch dưới (_).")
    return cleaned


def validate_device_role(role: str) -> str:
    """Validate device privilege role (child | shared | parent) for SEC-19."""
    cleaned = (role or "shared").strip().lower()
    if cleaned not in VALID_DEVICE_ROLES:
        raise ValueError("Vai trò thiết bị phải là: child, shared hoặc parent.")
    return cleaned


def validate_memory_scope(scope: str) -> str:
    """Validate per-device memory/reminder scope (member_only | member_and_shared | all_family | custom)."""
    cleaned = (scope or "all_family").strip().lower()
    if cleaned not in VALID_MEMORY_SCOPES:
        raise ValueError("Phạm vi sổ nhớ phải là: member_only, member_and_shared, all_family hoặc custom.")
    return cleaned


def validate_memory_allowed_members(members: list[str] | tuple[str, ...] | None) -> list[str]:
    """Validate and deduplicate explicit member_tag ACL list for custom memory scope."""
    if not members:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for raw in members:
        if len(out) >= MAX_MEMORY_ALLOWED_MEMBERS:
            raise ValueError(f"Danh sách thành viên được phép tối đa {MAX_MEMORY_ALLOWED_MEMBERS} mục.")
        tag = validate_member_tag(str(raw or ""))
        if tag not in seen:
            seen.add(tag)
            out.append(tag)
    return out


def resolve_effective_memory_tags(
    memory_scope: str,
    active_member: str,
    allowed_members: list[str] | tuple[str, ...] | None = None,
    *,
    kids_mode: bool = False,
) -> tuple[str, ...] | None:
    """
    Single Source of Truth for per-device memory & reminder access scope:
    - Returns None ONLY when memory_scope == 'all_family' AND not kids_mode (unrestricted read/write).
    - Otherwise returns a non-empty tuple of allowed member_tags.
    - SEC-08 ceiling: when kids_mode=True, NEVER escalates to all_family or adult tags;
      at most (active_member,) for member_only or custom-without-chung, else (active_member, 'chung').
    """
    try:
        active = validate_member_tag(active_member or "chung")
    except ValueError:
        active = "chung"

    try:
        scope = validate_memory_scope(memory_scope or "all_family")
    except ValueError:
        scope = "member_and_shared" if kids_mode else "all_family"

    clean_custom: list[str] = []
    for raw in allowed_members or ():
        try:
            tag = validate_member_tag(str(raw or ""))
        except ValueError:
            continue
        if tag not in clean_custom:
            clean_custom.append(tag)

    if kids_mode:
        if scope == "member_only":
            return (active,)
        if scope == "custom" and clean_custom and "chung" not in clean_custom:
            return (active,)
        return (active,) if active == "chung" else (active, "chung")

    if scope == "all_family":
        return None
    if scope == "member_only":
        return (active,)
    if scope == "member_and_shared":
        return (active,) if active == "chung" else (active, "chung")
    # custom scope
    if not clean_custom:
        return (active,)
    return tuple(clean_custom)


def validate_android_package(pkg: str) -> str:
    """Strict allowlist validator for Android package identifiers (SEC-21)."""
    cleaned = (pkg or "").strip()
    if not cleaned or len(cleaned) > 128 or not _ANDROID_PKG_RE.match(cleaned):
        raise ValueError("Tên gói ứng dụng Android không hợp lệ.")
    return cleaned


def validate_lan_adb_target(
    ip: str,
    port: int = 5555,
    *,
    allowed_ports: tuple[int, ...] = (5555,),
    adb_enabled: bool = True,
    block_private: bool = False,
) -> tuple[str, int]:
    """
    Strictly validate an ADB-over-LAN target (SEC-21):
    - Fail-closed if ADB is disabled or BLOCK_PRIVATE_UPSTREAMS=1.
    - Accepts ONLY RFC1918 IPv4 literals (no hostnames -> zero DNS rebinding, no IPv6/loopback/metadata/public IPs).
    - Enforces port pinning against allowed_ports (default 5555 only).
    """
    if not adb_enabled or block_private:
        raise ValueError("ADB-over-LAN đang bị khóa (ADB_ENABLED=0 hoặc BLOCK_PRIVATE_UPSTREAMS=1).")
    raw_ip = (ip or "").strip()
    if not raw_ip or any(ch.isspace() or ord(ch) < 32 for ch in raw_ip):
        raise ValueError("Địa chỉ IP LAN của Android TV không hợp lệ.")
    if ":" in raw_ip or "/" in raw_ip:
        raise ValueError("ADB-over-LAN chỉ chấp nhận địa chỉ IPv4 LAN (RFC1918).")
    try:
        ip_obj = ipaddress.IPv4Address(raw_ip)
    except ValueError as exc:
        raise ValueError("ADB-over-LAN chỉ chấp nhận IPv4 nội bộ thuần (không chấp nhận hostname/IP công cộng).") from exc
    if any(ip_obj in net for net in _ALWAYS_BLOCKED_OUTBOUND_V4):
        raise ValueError("Địa chỉ IP đích bị chặn vì lý do bảo mật (SSRF).")
    if not any(ip_obj in net for net in _PRIVATE_OUTBOUND_V4):
        raise ValueError("ADB-over-LAN chỉ cho phép địa chỉ mạng nội bộ RFC1918 (10.x, 172.16-31.x, 192.168.x).")
    try:
        port_int = int(port)
    except (TypeError, ValueError) as exc:
        raise ValueError("Cổng ADB không hợp lệ.") from exc
    valid_ports = tuple(allowed_ports) if allowed_ports else (5555,)
    if port_int not in valid_ports:
        allowed_str = ", ".join(str(p) for p in valid_ports)
        raise ValueError(f"Cổng ADB {port_int} không nằm trong danh sách cho phép ({allowed_str}).")
    return str(ip_obj), port_int


def hash_parent_pin(pin: str) -> str:
    """Hash a 6-12 digit Parent PIN using stdlib scrypt with a random 16-byte salt (SEC-19)."""
    cleaned = (pin or "").strip()
    if not cleaned.isdigit() or not (6 <= len(cleaned) <= 12):
        raise ValueError("Mã PIN phụ huynh phải gồm 6 đến 12 chữ số.")
    if cleaned in _WEAK_PINS or len(set(cleaned)) == 1:
        raise ValueError("Mã PIN quá đơn giản (tránh 000000, 123456 hoặc số lặp giống nhau).")
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(cleaned.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${dk.hex()}"


def verify_parent_pin(pin: str, stored: str) -> bool:
    """Constant-time verification of a Parent PIN against a scrypt hash."""
    cleaned = (pin or "").strip()
    if not cleaned or not stored or not stored.startswith("scrypt$"):
        return False
    parts = stored.split("$")
    if len(parts) != 3:
        return False
    try:
        salt = bytes.fromhex(parts[1])
        expected = bytes.fromhex(parts[2])
    except ValueError:
        return False
    if len(salt) < 8 or len(expected) != 32:
        return False
    dk = hashlib.scrypt(cleaned.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return hmac.compare_digest(dk, expected)


def generate_totp_secret() -> str:
    """Generate a 160-bit Base32 RFC 6238 TOTP secret (no padding)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def compute_totp_code(secret_b32: str, step: int) -> str:
    """Compute 6-digit RFC 6238 HMAC-SHA1 TOTP code for a given 30s counter step."""
    cleaned = (secret_b32 or "").strip().upper().replace(" ", "")
    pad = "=" * ((8 - len(cleaned) % 8) % 8)
    key = base64.b32decode(cleaned + pad, casefold=True)
    msg = struct.pack(">Q", int(step))
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{code_int % 1_000_000:06d}"


def verify_totp_code(
    secret_b32: str,
    code: str,
    *,
    now_ts: int | None = None,
    window: int = 1,
) -> int | None:
    """Verify a 6-digit TOTP code within +-window steps; returns matched step int or None."""
    cleaned = (code or "").strip().replace(" ", "")
    if not cleaned.isdigit() or len(cleaned) != 6 or not secret_b32:
        return None
    base_step = (int(time.time()) if now_ts is None else int(now_ts)) // 30
    try:
        for delta in range(-window, window + 1):
            step = base_step + delta
            if step < 0:
                continue
            if hmac.compare_digest(compute_totp_code(secret_b32, step), cleaned):
                return step
    except Exception:
        return None
    return None


def _derive_at_rest_keys(settings: Settings) -> tuple[bytes, bytes]:
    master = _load_or_create_session_key(settings)
    enc_key = hmac.new(master, b"fmp-secret-enc-v1", hashlib.sha256).digest()
    mac_key = hmac.new(master, b"fmp-secret-mac-v1", hashlib.sha256).digest()
    return enc_key, mac_key


def _sha256_ctr_stream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(enc_key, nonce + struct.pack(">I", counter), hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def encrypt_stored_secret(settings: Settings, plaintext: str, *, aad: str = "") -> str:
    """Authenticate-encrypt a secret for SQLite storage using stdlib HMAC-SHA256 CTR + EtM (SEC-20)."""
    if not plaintext:
        return ""
    enc_key, mac_key = _derive_at_rest_keys(settings)
    nonce = secrets.token_bytes(16)
    pt = plaintext.encode("utf-8")
    stream = _sha256_ctr_stream(enc_key, nonce, len(pt))
    ct = bytes(a ^ b for a, b in zip(pt, stream))
    aad_prefix = (aad.encode("utf-8") + b":") if aad else b""
    tag = hmac.new(mac_key, aad_prefix + b"enc_v1:" + nonce + ct, hashlib.sha256).digest()
    return f"enc_v1${nonce.hex()}${ct.hex()}${tag.hex()}"


def decrypt_stored_secret(settings: Settings, stored: str, *, aad: str = "") -> str:
    """Verify MAC and decrypt an at-rest secret stored by encrypt_stored_secret()."""
    if not stored:
        return ""
    if not stored.startswith("enc_v1$"):
        return ""
    parts = stored.split("$")
    if len(parts) != 4:
        return ""
    try:
        nonce = bytes.fromhex(parts[1])
        ct = bytes.fromhex(parts[2])
        tag = bytes.fromhex(parts[3])
    except ValueError:
        return ""
    enc_key, mac_key = _derive_at_rest_keys(settings)
    aad_prefix = (aad.encode("utf-8") + b":") if aad else b""
    expected = hmac.new(mac_key, aad_prefix + b"enc_v1:" + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        return ""
    stream = _sha256_ctr_stream(enc_key, nonce, len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, stream))
    return pt.decode("utf-8", errors="strict")


def decrypt_or_legacy_plaintext(settings: Settings, stored: str, *, aad: str = "") -> str:
    """Transparently decrypt an enc_v1$ at-rest secret or return legacy plaintext as-is."""
    cleaned = (stored or "").strip()
    if not cleaned:
        return ""
    if cleaned.startswith("enc_v1$"):
        return decrypt_stored_secret(settings, cleaned, aad=aad)
    return cleaned


def _parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    s = (host or "").strip()
    if not s:
        return None
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    if "%" in s:
        s = s.split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(s)
    except ValueError:
        return None
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def _is_lan_ip_obj(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return any(ip_obj in net for net in _LAN_SOURCE_NETS_V4)
    return any(ip_obj in net for net in _LAN_SOURCE_NETS_V6)


def _is_lan_ip_str(host: str) -> bool:
    ip_obj = _parse_ip(host)
    return ip_obj is not None and _is_lan_ip_obj(ip_obj)


def is_public_base_url(url: str) -> bool:
    """Return True if PUBLIC_BASE_URL points to a public domain or public IP address."""
    raw = (url or "").strip()
    if not raw:
        return False
    candidate = raw if "://" in raw else f"https://{raw}"
    try:
        parsed = urlparse(candidate)
    except ValueError:
        return True
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False
    if host in ("localhost", "localhost.localdomain"):
        return False
    ip_obj = _parse_ip(host)
    if ip_obj is not None:
        return not _is_lan_ip_obj(ip_obj)
    if "." not in host:
        return False
    return True


def is_protected_mode(settings: Settings) -> bool:
    """Return True whenever admin auth, API token, or a public URL is configured."""
    return bool(settings.admin_password or settings.api_token or is_public_base_url(settings.public_base_url))


def is_misconfigured_public_mode(settings: Settings) -> bool:
    """Fail-closed guard: True when ADMIN_PASSWORD is empty while API_TOKEN or public URL is set."""
    return (not settings.admin_password) and (bool(settings.api_token) or is_public_base_url(settings.public_base_url))


def _is_trusted_proxy_peer(peer: str) -> bool:
    if not peer:
        return False
    if peer == "testclient":
        return True
    return _is_lan_ip_str(peer)


def _resolve_client_ip_info(request: Request, settings: Settings) -> tuple[str, bool]:
    peer = (request.client.host if request.client and request.client.host else "").strip()
    if settings.trust_proxy_headers and _is_trusted_proxy_peer(peer):
        cf_ip = request.headers.get("CF-Connecting-IP", "").strip()
        if cf_ip:
            ip_obj = _parse_ip(cf_ip)
            return (str(ip_obj) if ip_obj is not None else cf_ip[:64]), True
        xff = request.headers.get("X-Forwarded-For", "").strip()
        if xff:
            first = xff.split(",", 1)[0].strip()
            if first:
                ip_obj = _parse_ip(first)
                return (str(ip_obj) if ip_obj is not None else first[:64]), True
    return (peer or "unknown"), False


def get_client_ip(request: Request, settings: Settings) -> str:
    """Resolve client IP safely, trusting proxy headers only when enabled and peer is local/private."""
    ip_str, _ = _resolve_client_ip_info(request, settings)
    return ip_str


def is_private_source_ip(request: Request, settings: Settings) -> bool:
    """Return True if the request originates from loopback/RFC1918/IPv6 ULA/link-local (or direct ASGI testclient)."""
    ip_str, from_header = _resolve_client_ip_info(request, settings)
    if not from_header and ip_str == "testclient":
        return True
    return _is_lan_ip_str(ip_str)


def is_https_request(request: Request, settings: Settings) -> bool:
    """Detect whether the external client connection uses HTTPS."""
    if request.url.scheme.lower() == "https":
        return True
    if settings.public_base_url.lower().startswith("https://"):
        return True
    peer = (request.client.host if request.client and request.client.host else "").strip()
    if settings.trust_proxy_headers and _is_trusted_proxy_peer(peer):
        proto = request.headers.get("X-Forwarded-Proto", "").split(",", 1)[0].strip().lower()
        if proto == "https":
            return True
    return False


class AuthRateLimiter:
    """In-memory per-IP authentication brute-force rate limiter with bounded storage."""

    def __init__(
        self,
        max_failures: int = 5,
        window_seconds: int = 900,
        lockout_seconds: int = 900,
        max_keys: int = 4096,
    ) -> None:
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.lockout_seconds = lockout_seconds
        self.max_keys = max_keys
        self._lock = threading.Lock()
        self._failures: dict[str, list[float]] = {}
        self._locked_until: dict[str, float] = {}

    def _prune_locked(self, now: float) -> None:
        expired_locks = [k for k, until in self._locked_until.items() if until <= now]
        for k in expired_locks:
            self._locked_until.pop(k, None)

        cutoff = now - self.window_seconds
        stale_keys: list[str] = []
        for k, times in self._failures.items():
            kept = [t for t in times if t > cutoff]
            if kept:
                self._failures[k] = kept
            else:
                stale_keys.append(k)
        for k in stale_keys:
            self._failures.pop(k, None)

        while len(self._failures) > self.max_keys:
            oldest_key = next(iter(self._failures))
            self._failures.pop(oldest_key, None)
        while len(self._locked_until) > self.max_keys:
            oldest_key = next(iter(self._locked_until))
            self._locked_until.pop(oldest_key, None)

    def check_locked(self, key: str) -> int:
        now = time.monotonic()
        with self._lock:
            until = self._locked_until.get(key)
            if until is None:
                return 0
            remaining = int(until - now)
            if remaining <= 0:
                self._locked_until.pop(key, None)
                return 0
            return max(1, remaining)

    def assert_not_locked(self, key: str) -> None:
        retry_after = self.check_locked(key)
        if retry_after > 0:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Quá nhiều lần xác thực thất bại. Vui lòng thử lại sau.",
                headers={"Retry-After": str(retry_after)},
            )

    def record_failure(self, key: str) -> int:
        now = time.monotonic()
        with self._lock:
            if len(self._failures) >= self.max_keys or len(self._locked_until) >= self.max_keys:
                self._prune_locked(now)
            cutoff = now - self.window_seconds
            times = [t for t in self._failures.get(key, []) if t > cutoff]
            times.append(now)
            if len(times) >= self.max_failures:
                self._failures.pop(key, None)
                self._locked_until[key] = now + self.lockout_seconds
                return self.lockout_seconds
            self._failures[key] = times
            return 0

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)
            self._locked_until.pop(key, None)


def get_rate_limiter(request: Request) -> AuthRateLimiter:
    limiter = getattr(request.app.state, "rate_limiter", None)
    if limiter is None:
        limiter = AuthRateLimiter()
        request.app.state.rate_limiter = limiter
    return limiter


def _load_or_create_session_key(settings: Settings) -> bytes:
    key_path = settings.data_dir / ".session_key"
    with _session_key_lock:
        if key_path.is_file():
            try:
                raw = key_path.read_bytes().strip()
                if len(raw) >= 32:
                    return raw
            except OSError:
                pass
        key_bytes = secrets.token_hex(32).encode("ascii")
        try:
            settings.data_dir.mkdir(parents=True, exist_ok=True)
            if os.name == "posix":
                fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                try:
                    os.write(fd, key_bytes)
                finally:
                    os.close(fd)
                try:
                    os.chmod(key_path, 0o600)
                except OSError:
                    pass
            else:
                key_path.write_bytes(key_bytes)
        except OSError:
            pass
        return key_bytes


def _derive_session_signing_key(settings: Settings) -> bytes:
    master = _load_or_create_session_key(settings)
    return hmac.new(
        master,
        f"fmp-session-v1:{settings.admin_password}".encode("utf-8"),
        hashlib.sha256,
    ).digest()


def create_session_token(settings: Settings, ttl_seconds: int | None = None) -> str:
    """Create a signed HMAC-SHA256 session cookie token bound to ADMIN_PASSWORD and expiry."""
    if not settings.admin_password:
        raise ValueError("ADMIN_PASSWORD chưa được cấu hình.")
    ttl = max(60, settings.session_ttl_seconds) if ttl_seconds is None else int(ttl_seconds)
    exp = int(time.time()) + ttl
    nonce = secrets.token_urlsafe(18)
    payload = f"{exp}.{nonce}"
    sig = hmac.new(_derive_session_signing_key(settings), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def verify_session_token(token: str, settings: Settings) -> bool:
    """Verify HMAC-SHA256 signature and expiration of a session token."""
    if not token or not settings.admin_password:
        return False
    parts = token.strip().split(".")
    if len(parts) != 3:
        return False
    exp_str, nonce, sig = parts
    if not exp_str.isdigit() or not (8 <= len(nonce) <= 64) or len(sig) != 64:
        return False
    payload = f"{exp_str}.{nonce}"
    expected = hmac.new(_derive_session_signing_key(settings), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return False
    return int(exp_str) > int(time.time())


def verify_admin_request(request: Request, settings: Settings) -> None:
    """
    Enforce admin authentication with fail-closed public security and zero-friction LAN mode:
    - Misconfigured public mode (no ADMIN_PASSWORD with API_TOKEN or public URL) -> HTTP 503.
    - Open LAN mode (no ADMIN_PASSWORD) -> allow only private LAN/loopback IPs, else HTTP 403.
    - Protected mode (ADMIN_PASSWORD set) -> rate-limited check of signed fmp_session cookie,
      X-Admin-Password header, or Authorization: Bearer header.
    """
    client_ip = get_client_ip(request, settings)

    if is_misconfigured_public_mode(settings):
        audit_log("admin_misconfigured_blocked", ip=client_ip, path=request.url.path)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="ADMIN_PASSWORD bắt buộc khi bật API_TOKEN hoặc PUBLIC_BASE_URL công cộng.",
        )

    pwd = settings.admin_password
    if not pwd:
        if not is_private_source_ip(request, settings):
            audit_log("lan_open_rejected", ip=client_ip, path=request.url.path)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Chế độ LAN mở chỉ chấp nhận IP mạng nội bộ. Hãy đặt ADMIN_PASSWORD để mở ra Internet.",
            )
        return

    limiter = get_rate_limiter(request)
    rate_key = f"admin:{client_ip}"
    limiter.assert_not_locked(rate_key)

    session_tok = request.cookies.get(SESSION_COOKIE_NAME, "").strip()
    if session_tok and verify_session_token(session_tok, settings):
        limiter.reset(rate_key)
        return

    hdr_pwd = request.headers.get("X-Admin-Password", "").strip()
    if hdr_pwd and const_eq(hdr_pwd, pwd):
        limiter.reset(rate_key)
        return

    auth = request.headers.get("Authorization", "").strip()
    bearer_pwd = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    if bearer_pwd and const_eq(bearer_pwd, pwd):
        limiter.reset(rate_key)
        return

    legacy_cookie = request.cookies.get("fmp_admin", "").strip()
    submitted_creds = bool(session_tok or hdr_pwd or auth or legacy_cookie)
    if submitted_creds:
        lock_secs = limiter.record_failure(rate_key)
        audit_log(
            "admin_auth_failed",
            ip=client_ip,
            path=request.url.path,
            locked=bool(lock_secs),
        )

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Yêu cầu mật khẩu quản trị (ADMIN_PASSWORD).",
    )


def _normalize_origin(raw: str) -> str | None:
    s = (raw or "").strip()
    if not s or s.lower() == "null":
        return None
    try:
        p = urlparse(s)
    except ValueError:
        return None
    if p.scheme.lower() not in ("http", "https") or not p.netloc:
        return None
    if p.path not in ("", "/") or p.query or p.fragment:
        return None
    return f"{p.scheme.lower()}://{p.netloc.lower()}"


def verify_csrf_request(request: Request, settings: Settings) -> None:
    """Block cross-site mutating requests on /api/* using Sec-Fetch-Site and Origin validation."""
    if request.method.upper() not in ("POST", "PUT", "PATCH", "DELETE"):
        return

    client_ip = get_client_ip(request, settings)
    sfs = request.headers.get("Sec-Fetch-Site", "").strip().lower()
    if sfs and sfs not in ("same-origin", "none"):
        audit_log("csrf_blocked", reason="sec_fetch_site", value=sfs, ip=client_ip, path=request.url.path)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Yêu cầu bị từ chối do chính sách chống CSRF (Sec-Fetch-Site).",
        )

    origin = request.headers.get("Origin", "").strip()
    if origin:
        norm_origin = _normalize_origin(origin)
        allowed: set[str] = set()
        host_hdr = request.headers.get("host", "").strip() or request.url.netloc
        if host_hdr:
            allowed.add(f"{request.url.scheme.lower()}://{host_hdr.lower()}")
            if is_https_request(request, settings):
                allowed.add(f"https://{host_hdr.lower()}")
        if settings.public_base_url:
            pub = _normalize_origin(settings.public_base_url)
            if pub:
                allowed.add(pub)
            else:
                try:
                    pp = urlparse(settings.public_base_url)
                    if pp.scheme and pp.netloc:
                        allowed.add(f"{pp.scheme.lower()}://{pp.netloc.lower()}")
                except ValueError:
                    pass
        if not norm_origin or norm_origin not in allowed:
            audit_log("csrf_blocked", reason="origin_mismatch", origin=origin, ip=client_ip, path=request.url.path)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Yêu cầu bị từ chối do chính sách chống CSRF (Origin không khớp).",
            )


def _check_outbound_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, block_private: bool) -> bool:
    """Validate an outbound IP; raise ValueError if blocked; return True if RFC1918/ULA private."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if isinstance(ip_obj, ipaddress.IPv4Address):
        if any(ip_obj in net for net in _ALWAYS_BLOCKED_OUTBOUND_V4):
            raise ValueError("Địa chỉ IP đích bị chặn vì lý do bảo mật (SSRF).")
        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
            raise ValueError("Địa chỉ IP đích bị chặn vì lý do bảo mật (SSRF).")
        if any(ip_obj in net for net in _PRIVATE_OUTBOUND_V4):
            if block_private:
                raise ValueError("Kết nối tới địa chỉ mạng nội bộ đang bị khóa (BLOCK_PRIVATE_UPSTREAMS=1).")
            return True
        return False

    if any(ip_obj in net for net in _ALWAYS_BLOCKED_OUTBOUND_V6):
        raise ValueError("Địa chỉ IPv6 đích bị chặn vì lý do bảo mật (SSRF).")
    if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
        raise ValueError("Địa chỉ IPv6 đích bị chặn vì lý do bảo mật (SSRF).")
    if any(ip_obj in net for net in _PRIVATE_OUTBOUND_V6):
        if block_private:
            raise ValueError("Kết nối tới địa chỉ mạng nội bộ đang bị khóa (BLOCK_PRIVATE_UPSTREAMS=1).")
        return True
    return False


def _looks_like_obfuscated_numeric_ip(host: str) -> bool:
    labels = host.split(".")
    if not labels:
        return False
    for lbl in labels:
        if not lbl:
            return True
        if lbl.isdigit():
            continue
        if lbl.startswith("0x") and len(lbl) > 2 and all(c in "0123456789abcdef" for c in lbl[2:]):
            continue
        return False
    return True


def validate_outbound_url(
    url: str,
    *,
    allowed_schemes: tuple[str, ...] = ("https", "http"),
    require_tls_public: bool = False,
    block_private: bool = False,
) -> str:
    """
    Validate an outbound HTTP(S)/WS(S) URL against SSRF, metadata endpoints, credentials,
    and plaintext public WebSocket/HTTP downgrades while keeping Home LAN/Docker usable.
    """
    cleaned = (url or "").strip()
    if not cleaned:
        raise ValueError("URL không được để trống.")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in cleaned):
        raise ValueError("URL chứa ký tự điều khiển hoặc khoảng trắng không hợp lệ.")

    try:
        parsed = urlparse(cleaned)
    except ValueError as exc:
        raise ValueError("URL không đúng định dạng.") from exc

    scheme = (parsed.scheme or "").lower()
    allowed_set = {s.lower() for s in allowed_schemes}
    if scheme not in allowed_set:
        raise ValueError(f"Giao thức '{scheme or 'empty'}' không được phép (chỉ hỗ trợ {', '.join(allowed_schemes)}).")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Không cho phép chứa thông tin xác thực (user:pass@) trong URL.")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("URL thiếu tên máy chủ (host).")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Cổng (port) trong URL không hợp lệ.") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("Cổng (port) trong URL phải nằm trong khoảng 1–65535.")

    if (
        host in _ALWAYS_BLOCKED_HOSTNAMES
        or host.endswith(".localhost")
        or host.endswith(".localhost.localdomain")
    ):
        raise ValueError("Máy chủ đích bị chặn vì lý do bảo mật (SSRF).")

    ip_literal = _parse_ip(host)
    if ip_literal is not None:
        is_priv = _check_outbound_ip(ip_literal, block_private=block_private)
        if require_tls_public and not is_priv and scheme not in ("https", "wss"):
            raise ValueError("Máy chủ công cộng bắt buộc dùng kết nối mã hóa (HTTPS/WSS).")
        return cleaned

    if _looks_like_obfuscated_numeric_ip(host):
        raise ValueError("Định dạng IP số không chuẩn bị chặn vì lý do bảo mật (SSRF).")

    if ".." in host or not _HOSTNAME_RE.match(host):
        raise ValueError("Tên máy chủ (hostname) trong URL không hợp lệ.")

    is_single_label = "." not in host
    is_internal_suffix = host.endswith(_INTERNAL_SUFFIXES)
    if is_single_label and not _SINGLE_LABEL_HOST_RE.match(host):
        raise ValueError("Tên máy chủ nội bộ không hợp lệ.")

    if block_private and (is_single_label or is_internal_suffix):
        raise ValueError("Tên máy chủ nội bộ bị chặn khi bật BLOCK_PRIVATE_UPSTREAMS=1.")

    resolved_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    lookup_port = port or (443 if scheme in ("https", "wss") else 80)
    try:
        infos = socket.getaddrinfo(host, lookup_port, type=socket.SOCK_STREAM)
        for info in infos:
            sockaddr = info[4]
            if sockaddr:
                resolved = _parse_ip(str(sockaddr[0]))
                if resolved is not None:
                    resolved_ips.append(resolved)
    except socket.gaierror:
        resolved_ips = []

    if resolved_ips:
        priv_flags = [_check_outbound_ip(ip_obj, block_private=block_private) for ip_obj in resolved_ips]
        all_private = all(priv_flags)
        if require_tls_public and not all_private and scheme not in ("https", "wss"):
            raise ValueError("Máy chủ công cộng bắt buộc dùng kết nối mã hóa (HTTPS/WSS).")
    else:
        if require_tls_public and not (is_single_label or is_internal_suffix) and scheme not in ("https", "wss"):
            raise ValueError("Máy chủ công cộng bắt buộc dùng kết nối mã hóa (HTTPS/WSS).")

    return cleaned


async def fetch_bounded_bytes(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    max_bytes: int,
    **kwargs: Any,
) -> tuple[int, bytes, dict[str, str]]:
    """Read an HTTP response via streaming with a hard byte ceiling and redirects disabled by default."""
    kwargs.setdefault("follow_redirects", False)
    buf = bytearray()
    async with client.stream(method, url, **kwargs) as resp:
        content_len = resp.headers.get("content-length")
        if content_len and content_len.isdigit() and int(content_len) > max_bytes:
            raise ValueError(f"Phản hồi vượt quá giới hạn dung lượng ({max_bytes} bytes).")
        async for chunk in resp.aiter_bytes(16384):
            if len(buf) + len(chunk) > max_bytes:
                raise ValueError(f"Phản hồi vượt quá giới hạn dung lượng ({max_bytes} bytes).")
            buf.extend(chunk)
        headers = {k.lower(): v for k, v in resp.headers.items()}
        return resp.status_code, bytes(buf), headers


def _safe_query_member(raw: str | None) -> str:
    if not raw:
        return "chung"
    try:
        return validate_member_tag(raw)
    except ValueError:
        return "chung"


def resolve_client_device(request: Request, settings: Settings, db: Database) -> dict[str, Any]:
    """
    Authenticate Gemini Live (/v1/*) or Standard MCP (/mcp) callers using:
    1) Per-device `device_token` via Authorization: Bearer or X-API-Key (or ?token= ONLY if ALLOW_QUERY_TOKEN=1), OR
    2) Global `API_TOKEN` (never grants DB mutation rights on real devices or arbitrary unvalidated IDs), OR
    3) Open LAN fallback ONLY when not in protected mode AND source IP is private/loopback.
    """
    client_ip = get_client_ip(request, settings)
    limiter = get_rate_limiter(request)
    rate_key = f"client:{client_ip}"

    token = ""
    auth = request.headers.get("Authorization", "").strip()
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
    if not token:
        token = request.headers.get("X-API-Key", "").strip()
    if not token:
        query_tok = request.query_params.get("token", "").strip()
        if query_tok:
            if settings.allow_query_token:
                token = query_tok
            else:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Xác thực qua ?token= đã bị tắt mặc định. Hãy dùng header Authorization: Bearer hoặc X-API-Key.",
                )

    if token:
        limiter.assert_not_locked(rate_key)
        dev = db.get_device_by_token(token)
        if dev:
            limiter.reset(rate_key)
            return {**dev, "auth_scope": "device_token"}

        if settings.api_token and const_eq(token, settings.api_token):
            limiter.reset(rate_key)
            dev_id = request.query_params.get("device_id", "").strip()
            if dev_id:
                found = db.get_device(dev_id)
                if found:
                    return {**found, "auth_scope": "global_api"}
            return {
                "id": "global_api",
                "name": "API Client",
                "kind": "mcp_client",
                "enabled_packs": ["vietnam_life", "study_stem", "family_hub", "kids_media"],
                "kids_mode": request.query_params.get("kids_mode", "").lower() in ("1", "true", "yes"),
                "active_member": _safe_query_member(request.query_params.get("member")),
                "memory_scope": "member_and_shared"
                if request.query_params.get("kids_mode", "").lower() in ("1", "true", "yes")
                else "all_family",
                "memory_allowed_members": [],
                "auth_scope": "global_api",
            }

        lock_secs = limiter.record_failure(rate_key)
        audit_log("client_auth_failed", ip=client_ip, path=request.url.path, locked=bool(lock_secs))
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token không hợp lệ.")

    # No token provided: fail closed whenever protected mode is active
    if is_protected_mode(settings):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Thiếu Authorization Bearer token.")

    if not is_private_source_ip(request, settings):
        audit_log("lan_client_rejected", ip=client_ip, path=request.url.path)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Chế độ LAN mở chỉ chấp nhận IP mạng nội bộ.",
        )

    dev_id = request.query_params.get("device_id", "").strip()
    if dev_id:
        found = db.get_device(dev_id)
        if found:
            return {**found, "auth_scope": "open_lan"}
    return {
        "id": "lan_default",
        "name": "LAN Default",
        "kind": "mcp_client",
        "enabled_packs": ["vietnam_life", "study_stem", "family_hub", "kids_media"],
        "kids_mode": request.query_params.get("kids_mode", "").lower() in ("1", "true", "yes"),
        "active_member": _safe_query_member(request.query_params.get("member")),
        "memory_scope": "member_and_shared"
        if request.query_params.get("kids_mode", "").lower() in ("1", "true", "yes")
        else "all_family",
        "memory_allowed_members": [],
        "auth_scope": "open_lan",
    }
