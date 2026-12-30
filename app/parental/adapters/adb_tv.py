# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Pure-Python ADB-over-LAN Adapter for Android TV (SEC-21):
- Lazy/optional import of `adb-shell` (Apache-2.0) so v0.1.x Docker images stay 100% OTA-compatible.
- Strictly enforces RFC1918 IPv4 literal + port pinning (5555) + fail-closed when BLOCK_PRIVATE_UPSTREAMS=1.
- Closed action allowlist ONLY (zero arbitrary shell execution from API or LLM).
- Persists RSA keypair in DATA_DIR/parental/adb/adbkey (chmod 0600 on POSIX).
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable

from app.config import Settings
from app.parental.models import DEFAULT_TV_ENTERTAINMENT_PACKAGES
from app.security import redact_secrets, validate_android_package, validate_lan_adb_target

logger = logging.getLogger("family_mcp.parental.adb")

try:
    from adb_shell.adb_device import AdbDeviceTcp  # type: ignore[import-not-found]
    from adb_shell.auth.keygen import keygen  # type: ignore[import-not-found]
    from adb_shell.auth.sign_pythonrsa import PythonRSASigner  # type: ignore[import-not-found]

    ADB_SHELL_AVAILABLE = True
except ImportError:
    AdbDeviceTcp = None  # type: ignore[assignment]
    keygen = None  # type: ignore[assignment]
    PythonRSASigner = None  # type: ignore[assignment]
    ADB_SHELL_AVAILABLE = False

MAX_ADB_OUTPUT_BYTES = 65536
_WAKEFULNESS_RE = re.compile(r"mWakefulness\s*=\s*(\w+)")
_PKG_PREFIX_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)+$")
_TOKEN_SPLIT_RE = re.compile(r"[\s{}()\[\],]+")


def parse_adb_probe_output(power_output: str, focus_output: str) -> dict[str, Any]:
    """Pure linear-time parser for Android TV dumpsys power & window/activity focus output (HIGH-03)."""
    m_wake = _WAKEFULNESS_RE.search((power_output or "")[:MAX_ADB_OUTPUT_BYTES])
    wake_state = m_wake.group(1) if m_wake else "Unknown"
    awake = wake_state.lower() == "awake"

    fg_pkg = ""
    fallback_pkg = ""
    for raw_line in (focus_output or "")[:MAX_ADB_OUTPUT_BYTES].splitlines():
        if (
            "mCurrentFocus" not in raw_line
            and "mFocusedApp" not in raw_line
            and "topResumedActivity" not in raw_line
        ):
            continue
        line = raw_line[:512]
        for token in _TOKEN_SPLIT_RE.split(line):
            if "/" not in token:
                continue
            cand = token.split("/", 1)[0]
            if _PKG_PREFIX_RE.fullmatch(cand):
                if not cand.startswith("com.android.systemui"):
                    fg_pkg = cand
                    break
                if not fallback_pkg:
                    fallback_pkg = cand
        if fg_pkg:
            break
    if not fg_pkg:
        fg_pkg = fallback_pkg

    return {
        "awake": awake,
        "wakefulness": wake_state,
        "foreground_package": fg_pkg[:128],
    }


class AdbTvAdapter:
    """Hardened pure-Python ADB-over-LAN controller for Android TV."""

    def __init__(
        self,
        settings: Settings,
        *,
        shell_runner: Callable[[str, int, str], str] | None = None,
    ) -> None:
        self.settings = settings
        self._shell_runner = shell_runner
        self._key_dir = settings.data_dir / "parental" / "adb"
        self._priv_path = self._key_dir / "adbkey"
        self._pub_path = self._key_dir / "adbkey.pub"
        self._key_lock = threading.Lock()

    def is_available(self) -> bool:
        return bool(self._shell_runner is not None or ADB_SHELL_AVAILABLE)

    def _validate_target(self, ip: str, port: int = 5555) -> tuple[str, int]:
        return validate_lan_adb_target(
            ip,
            port,
            allowed_ports=self.settings.adb_allowed_ports,
            adb_enabled=self.settings.adb_enabled,
            block_private=self.settings.block_private_upstreams,
        )

    def ensure_rsa_keypair(self) -> tuple[Path, Path]:
        """Ensure ADB RSA keypair exists with strict 0700 dir / 0600 private key permissions (SEC-21)."""
        with self._key_lock:
            self._key_dir.mkdir(parents=True, exist_ok=True)
            if os.name == "posix":
                try:
                    os.chmod(self._key_dir, 0o700)
                except OSError:
                    pass
            if not self._priv_path.is_file() or not self._pub_path.is_file():
                if not ADB_SHELL_AVAILABLE or keygen is None:
                    raise RuntimeError(
                        "Thư viện adb-shell chưa có trong image hiện tại. Hãy cập nhật Docker Image lên v0.2.0+ để dùng ADB Android TV."
                    )
                keygen(str(self._priv_path))
            if os.name == "posix":
                try:
                    os.chmod(self._priv_path, 0o600)
                except OSError:
                    pass
            return self._priv_path, self._pub_path

    def get_public_key_fingerprint(self) -> str:
        """Return non-sensitive SHA-256 fingerprint of ADB public key (never exposes private key)."""
        if not self._pub_path.is_file():
            return ""
        try:
            pub_bytes = self._pub_path.read_bytes().strip()
            digest = hashlib.sha256(pub_bytes).hexdigest()
            return ":".join(digest[i : i + 2] for i in range(0, 32, 2))
        except OSError:
            return ""

    def _run_allowlisted_sync(self, ip: str, port: int, cmd: str, timeout_s: float = 5.0) -> str:
        clean_ip, clean_port = self._validate_target(ip, port)
        if self._shell_runner is not None:
            out = str(self._shell_runner(clean_ip, clean_port, cmd) or "")
            return out[:MAX_ADB_OUTPUT_BYTES]

        if not ADB_SHELL_AVAILABLE or AdbDeviceTcp is None or PythonRSASigner is None:
            raise RuntimeError(
                "Tính năng ADB-over-LAN cần cập nhật Docker Image lên v0.2.0+ (chứa gói adb-shell)."
            )

        priv_path, pub_path = self.ensure_rsa_keypair()
        priv_txt = priv_path.read_text(encoding="utf-8")
        pub_txt = pub_path.read_text(encoding="utf-8")
        signer = PythonRSASigner(pub_txt, priv_txt)
        dev = AdbDeviceTcp(clean_ip, clean_port, default_transport_timeout_s=timeout_s)
        deadline = time.monotonic() + max(1.0, float(timeout_s))
        try:
            dev.connect(rsa_keys=[signer], auth_timeout_s=min(15.0, max(timeout_s, 5.0)))
            if hasattr(dev, "streaming_shell"):
                chunks: list[str] = []
                total_bytes = 0
                for chunk in dev.streaming_shell(cmd, read_timeout_s=timeout_s):
                    if time.monotonic() > deadline:
                        break
                    s_chunk = (
                        chunk.decode("utf-8", errors="replace")
                        if isinstance(chunk, (bytes, bytearray))
                        else str(chunk or "")
                    )
                    if not s_chunk:
                        continue
                    remaining = MAX_ADB_OUTPUT_BYTES - total_bytes
                    if remaining <= 0:
                        break
                    raw_chunk = s_chunk.encode("utf-8")
                    if len(raw_chunk) > remaining:
                        s_chunk = raw_chunk[:remaining].decode("utf-8", errors="ignore")
                        total_bytes = MAX_ADB_OUTPUT_BYTES
                    else:
                        total_bytes += len(raw_chunk)
                    chunks.append(s_chunk)
                    if total_bytes >= MAX_ADB_OUTPUT_BYTES:
                        break
                return "".join(chunks)
            out = dev.shell(cmd, read_timeout_s=timeout_s)
            return str(out or "")[:MAX_ADB_OUTPUT_BYTES]
        finally:
            try:
                dev.close()
            except Exception:
                pass

    async def test_connect(self, ip: str, port: int = 5555) -> dict[str, Any]:
        clean_ip, clean_port = self._validate_target(ip, port)
        try:
            model = await asyncio.to_thread(
                self._run_allowlisted_sync, clean_ip, clean_port, "getprop ro.product.model", 10.0
            )
            return {
                "ok": True,
                "ip": clean_ip,
                "port": clean_port,
                "model": model.strip()[:80] or "Android TV",
                "key_fingerprint": self.get_public_key_fingerprint(),
            }
        except Exception as exc:
            return {
                "ok": False,
                "ip": clean_ip,
                "port": clean_port,
                "detail": redact_secrets(str(exc))[:180],
                "key_fingerprint": self.get_public_key_fingerprint(),
            }

    async def probe_state(self, ip: str, port: int = 5555) -> dict[str, Any]:
        clean_ip, clean_port = self._validate_target(ip, port)
        try:
            power_out = await asyncio.to_thread(
                self._run_allowlisted_sync, clean_ip, clean_port, "dumpsys power", 5.0
            )
            focus_out = await asyncio.to_thread(
                self._run_allowlisted_sync, clean_ip, clean_port, "dumpsys window windows", 5.0
            )
            parsed = parse_adb_probe_output(power_out, focus_out)
            return {"ok": True, **parsed}
        except Exception as exc:
            return {"ok": False, "awake": False, "foreground_package": "", "detail": redact_secrets(str(exc))[:180]}

    async def force_stop(self, ip: str, port: int, package_name: str) -> dict[str, Any]:
        clean_ip, clean_port = self._validate_target(ip, port)
        clean_pkg = validate_android_package(package_name)
        try:
            await asyncio.to_thread(
                self._run_allowlisted_sync, clean_ip, clean_port, f"am force-stop {clean_pkg}", 5.0
            )
            return {"ok": True, "action": "force_stop", "package": clean_pkg}
        except Exception as exc:
            return {"ok": False, "detail": redact_secrets(str(exc))[:180]}

    async def go_home(self, ip: str, port: int = 5555) -> dict[str, Any]:
        clean_ip, clean_port = self._validate_target(ip, port)
        try:
            await asyncio.to_thread(self._run_allowlisted_sync, clean_ip, clean_port, "input keyevent 3", 5.0)
            return {"ok": True, "action": "go_home"}
        except Exception as exc:
            return {"ok": False, "detail": redact_secrets(str(exc))[:180]}

    async def media_pause(self, ip: str, port: int = 5555) -> dict[str, Any]:
        clean_ip, clean_port = self._validate_target(ip, port)
        try:
            await asyncio.to_thread(self._run_allowlisted_sync, clean_ip, clean_port, "input keyevent 127", 5.0)
            return {"ok": True, "action": "media_pause"}
        except Exception as exc:
            return {"ok": False, "detail": redact_secrets(str(exc))[:180]}

    async def sleep_tv(
        self,
        ip: str,
        port: int = 5555,
        blocked_packages: list[str] | tuple[str, ...] = DEFAULT_TV_ENTERTAINMENT_PACKAGES,
    ) -> dict[str, Any]:
        """Force-stop entertainment apps, go HOME, and send KEYCODE_SLEEP ONLY if TV is currently Awake."""
        clean_ip, clean_port = self._validate_target(ip, port)
        stopped: list[str] = []
        for raw_pkg in blocked_packages:
            try:
                pkg = validate_android_package(raw_pkg)
            except ValueError:
                continue
            res = await self.force_stop(clean_ip, clean_port, pkg)
            if res.get("ok"):
                stopped.append(pkg)

        await self.go_home(clean_ip, clean_port)
        state = await self.probe_state(clean_ip, clean_port)
        slept = False
        if state.get("ok") and state.get("awake"):
            try:
                await asyncio.to_thread(self._run_allowlisted_sync, clean_ip, clean_port, "input keyevent 223", 5.0)
                slept = True
            except Exception as exc:
                return {"ok": False, "stopped": stopped, "slept": False, "detail": redact_secrets(str(exc))[:180]}
        return {"ok": True, "action": "sleep_tv", "stopped": stopped, "slept": slept, "was_awake": bool(state.get("awake"))}
