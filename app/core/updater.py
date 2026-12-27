# SPDX-License-Identifier: AGPL-3.0-or-later
"""
SHA-256 verified self-updater with staged activation & 1-click rollback
(modeled directly after TechshareVN-Music-Server-for-AI).
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

import httpx

from app import __version__
from app.config import Settings
from app.db import Database, utc_now_iso
from app.security import redact_secrets

logger = logging.getLogger("family_mcp.updater")

RESTART_EXIT_CODE = 42
BUNDLE_ASSET_NAME = "family-mcp-portal-bundle.tar.gz"
SUMS_ASSET_NAME = "SHA256SUMS"
MAX_SUMS_BYTES = 1 * 1024 * 1024           # 1 MB
MAX_BUNDLE_BYTES = 50 * 1024 * 1024        # 50 MB
MAX_RELEASE_META_BYTES = 2 * 1024 * 1024   # 2 MB
MAX_REDIRECTS = 5

MAX_TAR_FILES = 500
MAX_SINGLE_FILE_BYTES = 20 * 1024 * 1024   # 20 MB
MAX_EXTRACTED_BYTES = 100 * 1024 * 1024    # 100 MB

ALLOWED_DOWNLOAD_HOSTS = frozenset(
    {
        "github.com",
        "api.github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "codeload.github.com",
    }
)
AUTH_TOKEN_HOSTS = frozenset({"api.github.com", "github.com"})
_SAFE_SELFTEST_ENV_KEYS = ("PATH", "TZ", "SYSTEMROOT", "LANG", "LC_ALL", "TMP", "TEMP")

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def valid_github_repo(repo: str) -> bool:
    s = (repo or "").strip()
    if not s or ".." in s:
        return False
    return bool(_REPO_RE.match(s))


def validate_github_download_url(url: str) -> str:
    """Enforce HTTPS and strict GitHub host allowlist on release download URLs."""
    cleaned = (url or "").strip()
    if not cleaned:
        raise ValueError("URL tải gói cập nhật bị rỗng.")
    parsed = urlparse(cleaned)
    if (parsed.scheme or "").lower() != "https":
        raise ValueError("Chỉ cho phép tải gói cập nhật qua HTTPS.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL tải gói cập nhật không được chứa thông tin xác thực.")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if host not in ALLOWED_DOWNLOAD_HOSTS:
        raise ValueError(f"Host tải gói cập nhật không thuộc danh sách GitHub cho phép: '{host}'.")
    return cleaned


def _parse_semver_tuple(ver: str) -> tuple[int, ...]:
    cleaned = (ver or "").strip().lstrip("vV")
    core = cleaned.split("-", 1)[0].split("+", 1)[0]
    parts: list[int] = []
    for tok in core.split("."):
        m = re.match(r"^(\d+)", tok.strip())
        parts.append(int(m.group(1)) if m else 0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def compare_semver(a: str, b: str) -> int:
    """Return >0 if a > b, 0 if equal, <0 if a < b."""
    ta, tb = _parse_semver_tuple(a), _parse_semver_tuple(b)
    n = max(len(ta), len(tb))
    ta += (0,) * (n - len(ta))
    tb += (0,) * (n - len(tb))
    return (ta > tb) - (ta < tb)


def parse_sha256sums(content: str, target_filename: str) -> str:
    """Extract lowercase 64-hex SHA-256 hash for target_filename from SHA256SUMS text."""
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        digest = parts[0].strip().lower()
        fname = parts[-1].lstrip("*").strip()
        if fname == target_filename or fname.endswith("/" + target_filename):
            if re.match(r"^[0-9a-f]{64}$", digest):
                return digest
            raise ValueError(f"Mã băm SHA-256 không hợp lệ cho {target_filename}")
    raise ValueError(f"Không tìm thấy '{target_filename}' trong SHA256SUMS")


def safe_extract_tar_gz(archive_path: Path, dest_dir: Path) -> None:
    """
    Safely extract .tar.gz preventing path traversal, symlinks/hardlinks/devices,
    excessive file counts, and decompression bombs by counting actual extracted bytes.
    """
    dest_resolved = dest_dir.resolve()
    dest_resolved.mkdir(parents=True, exist_ok=True)
    file_count = 0
    total_extracted = 0

    with tarfile.open(archive_path, "r:gz") as tf:
        for member in tf.getmembers():
            if not (member.isreg() or member.isdir()):
                raise ValueError(f"Từ chối entry không an toàn trong gói cập nhật: {member.name}")

            raw_name = member.name or ""
            if not raw_name or raw_name.startswith(("/", "\\")):
                raise ValueError(f"Phát hiện đường dẫn tuyệt đối trong gói cập nhật: {raw_name}")
            norm_parts = Path(raw_name.replace("\\", "/")).parts
            if any(part == ".." for part in norm_parts):
                raise ValueError(f"Phát hiện path traversal trong gói cập nhật: {raw_name}")
            if Path(raw_name).is_absolute():
                raise ValueError(f"Phát hiện đường dẫn tuyệt đối trong gói cập nhật: {raw_name}")

            target = (dest_resolved / raw_name).resolve()
            if dest_resolved != target and dest_resolved not in target.parents:
                raise ValueError(f"Phát hiện path traversal trong gói cập nhật: {raw_name}")

            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue

            file_count += 1
            if file_count > MAX_TAR_FILES:
                raise ValueError(f"Gói cập nhật vượt quá giới hạn số tệp cho phép ({MAX_TAR_FILES}).")
            if member.size < 0 or member.size > MAX_SINGLE_FILE_BYTES:
                raise ValueError(f"Tệp '{raw_name}' vượt quá giới hạn kích thước đơn tệp ({MAX_SINGLE_FILE_BYTES} bytes).")

            target.parent.mkdir(parents=True, exist_ok=True)
            parent_resolved = target.parent.resolve()
            if dest_resolved != parent_resolved and dest_resolved not in parent_resolved.parents:
                raise ValueError(f"Phát hiện path traversal trong gói cập nhật: {raw_name}")

            src = tf.extractfile(member)
            if src is None:
                raise ValueError(f"Không đọc được tệp trong gói cập nhật: {raw_name}")

            single_written = 0
            with src, target.open("wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    single_written += len(chunk)
                    total_extracted += len(chunk)
                    if single_written > MAX_SINGLE_FILE_BYTES:
                        raise ValueError(f"Tệp '{raw_name}' vượt quá giới hạn giải nén đơn tệp.")
                    if total_extracted > MAX_EXTRACTED_BYTES:
                        raise ValueError("Gói cập nhật vượt quá tổng dung lượng giải nén cho phép (bomb protection).")
                    dst.write(chunk)


@dataclass
class UpdateStatus:
    app_version: str
    app_latest: str = ""
    app_update_available: bool = False
    app_release_notes: str = ""
    app_release_url: str = ""
    has_previous: bool = False
    supervised: bool = False
    last_check: str = ""
    updating: bool = False
    github_repo: str = ""


class AppUpdater:
    """Checks GitHub Releases, verifies SHA-256 + self-test, stages bundles & handles rollback."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        on_restart: Callable[[], None] | None = None,
    ) -> None:
        self.settings = settings
        self.db = db
        self.on_restart = on_restart
        self._lock = threading.Lock()
        self._updating = False
        self._latest = ""
        self._notes = ""
        self._release_url = ""
        self._last_check = ""

    @property
    def releases_dir(self) -> Path:
        return self.settings.data_dir / "releases"

    @property
    def staged_dir(self) -> Path:
        return self.releases_dir / "staged"

    @property
    def prev_dir(self) -> Path:
        return self.releases_dir / "prev"

    def github_repo(self) -> str:
        # Locked to ENV setting only to prevent supply-chain repo hijack via DB/API
        return self.settings.github_repo

    def is_supervised(self) -> bool:
        return os.environ.get("FMP_SUPERVISED", "").strip() == "1"

    def has_previous(self) -> bool:
        return (self.prev_dir / "app" / "__init__.py").is_file()

    def status(self) -> dict[str, Any]:
        with self._lock:
            avail = bool(self._latest) and compare_semver(self._latest, __version__) > 0
            st = UpdateStatus(
                app_version=__version__,
                app_latest=self._latest,
                app_update_available=avail,
                app_release_notes=self._notes,
                app_release_url=self._release_url,
                has_previous=self.has_previous(),
                supervised=self.is_supervised(),
                last_check=self._last_check,
                updating=self._updating,
                github_repo=self.github_repo(),
            )
            return asdict(st)

    def _github_headers(self, url: str = "https://api.github.com/", accept: str | None = "application/vnd.github+json") -> dict[str, str]:
        hdrs: dict[str, str] = {"User-Agent": f"FamilyMcpPortal/{__version__}"}
        if accept:
            hdrs["Accept"] = accept
        host = (urlparse(url).hostname or "").strip().lower().rstrip(".")
        if self.settings.github_token and host in AUTH_TOKEN_HOSTS:
            hdrs["Authorization"] = f"Bearer {self.settings.github_token}"
        return hdrs

    async def _fetch_latest_release(self, repo: str) -> dict[str, Any]:
        if not valid_github_repo(repo):
            raise ValueError(f"GITHUB_REPO không hợp lệ: '{repo}'")
        url = validate_github_download_url(f"https://api.github.com/repos/{repo}/releases/latest")
        async with httpx.AsyncClient(timeout=20.0, follow_redirects=False) as client:
            current_url = url
            for _ in range(MAX_REDIRECTS + 1):
                async with client.stream("GET", current_url, headers=self._github_headers(current_url)) as resp:
                    if resp.status_code in (301, 302, 303, 307, 308):
                        loc = resp.headers.get("location", "").strip()
                        if not loc:
                            raise ValueError("Redirect không hợp lệ khi tra cứu GitHub Release.")
                        current_url = validate_github_download_url(urljoin(current_url, loc))
                        continue
                    if resp.status_code == 404:
                        raise RuntimeError(f"Chưa có bản phát hành (Release) nào trên {repo}.")
                    resp.raise_for_status()
                    buf = bytearray()
                    async for chunk in resp.aiter_bytes(16384):
                        if len(buf) + len(chunk) > MAX_RELEASE_META_BYTES:
                            raise ValueError("Phản hồi GitHub API vượt quá giới hạn kích thước.")
                        buf.extend(chunk)
                    import json

                    data = json.loads(buf.decode("utf-8"))
                    if not isinstance(data, dict):
                        raise ValueError("Phản hồi GitHub Release không hợp lệ.")
                    return data
            raise ValueError("Quá nhiều lần chuyển hướng khi tra cứu GitHub Release.")

    async def check_updates(self) -> dict[str, Any]:
        repo = self.github_repo()
        try:
            rel = await self._fetch_latest_release(repo)
            with self._lock:
                self._latest = str(rel.get("tag_name") or "").strip()
                self._notes = str(rel.get("body") or "").strip()[:2500]
                self._release_url = str(rel.get("html_url") or "").strip()
                self._last_check = utc_now_iso()
            return {"ok": True, **self.status()}
        except Exception as exc:
            with self._lock:
                self._last_check = utc_now_iso()
            safe_err = redact_secrets(str(exc))
            logger.warning("Update check failed for %s: %s", repo, safe_err)
            return {"ok": False, "error": safe_err, **self.status()}

    async def _download_checked(self, url: str, dest: Path, max_bytes: int) -> str:
        current_url = validate_github_download_url(url)
        async with httpx.AsyncClient(timeout=180.0, follow_redirects=False) as client:
            for _ in range(MAX_REDIRECTS + 1):
                hdrs = self._github_headers(current_url, accept=None)
                async with client.stream("GET", current_url, headers=hdrs) as resp:
                    if resp.status_code in (301, 302, 303, 307, 308):
                        loc = resp.headers.get("location", "").strip()
                        if not loc:
                            raise ValueError("Redirect không hợp lệ khi tải gói cập nhật.")
                        current_url = validate_github_download_url(urljoin(current_url, loc))
                        continue
                    resp.raise_for_status()
                    h = hashlib.sha256()
                    total = 0
                    with dest.open("wb") as fp:
                        async for chunk in resp.aiter_bytes(65536):
                            total += len(chunk)
                            if total > max_bytes:
                                raise ValueError("Tệp tải về vượt quá giới hạn kích thước cho phép.")
                            h.update(chunk)
                            fp.write(chunk)
                    if total == 0:
                        raise ValueError("Tệp tải về bị rỗng.")
                    return h.hexdigest()
        raise ValueError("Quá nhiều lần chuyển hướng khi tải gói cập nhật.")

    def _build_selftest_env(self, extract_dir: Path) -> dict[str, str]:
        env: dict[str, str] = {}
        for key in _SAFE_SELFTEST_ENV_KEYS:
            val = os.environ.get(key)
            if val is not None:
                env[key] = val
        env["PYTHONPATH"] = str(extract_dir)
        env["PYTHONNOUSERSITE"] = "1"
        return env

    async def apply_update(self) -> dict[str, Any]:
        with self._lock:
            if self._updating:
                return {"ok": False, "target_version": "", "restarting": False, "error": "Đang có một tiến trình cập nhật khác chạy."}
            self._updating = True

        tmp_root: Path | None = None
        try:
            repo = self.github_repo()
            rel = await self._fetch_latest_release(repo)
            tag = str(rel.get("tag_name") or "").strip()
            if not tag or compare_semver(tag, __version__) <= 0:
                return {
                    "ok": False,
                    "target_version": tag,
                    "restarting": False,
                    "error": "Phiên bản mới nhất không cao hơn phiên bản hiện tại.",
                }

            assets = rel.get("assets") or []
            bundle_url = ""
            sums_url = ""
            for a in assets:
                name = str(a.get("name") or "")
                dl = str(a.get("browser_download_url") or "")
                if name == BUNDLE_ASSET_NAME:
                    bundle_url = dl
                elif name == SUMS_ASSET_NAME:
                    sums_url = dl

            if not bundle_url or not sums_url:
                return {
                    "ok": False,
                    "target_version": tag,
                    "restarting": False,
                    "error": f"Release {tag} thiếu asset '{BUNDLE_ASSET_NAME}' hoặc '{SUMS_ASSET_NAME}'.",
                }

            sums_url = validate_github_download_url(sums_url)
            bundle_url = validate_github_download_url(bundle_url)

            self.releases_dir.mkdir(parents=True, exist_ok=True)
            tmp_root = Path(tempfile.mkdtemp(prefix=".tmp-update-", dir=str(self.releases_dir)))
            sums_path = tmp_root / SUMS_ASSET_NAME
            bundle_path = tmp_root / BUNDLE_ASSET_NAME
            extract_dir = tmp_root / "extracted"
            extract_dir.mkdir(parents=True, exist_ok=True)

            await self._download_checked(sums_url, sums_path, MAX_SUMS_BYTES)
            expected_sha = parse_sha256sums(sums_path.read_text(encoding="utf-8"), BUNDLE_ASSET_NAME)

            actual_sha = await self._download_checked(bundle_url, bundle_path, MAX_BUNDLE_BYTES)
            if not hmac.compare_digest(actual_sha.lower(), expected_sha.lower()):
                return {
                    "ok": False,
                    "target_version": tag,
                    "restarting": False,
                    "error": "Xác thực SHA-256 thất bại! Hủy cập nhật để bảo vệ hệ thống.",
                }

            safe_extract_tar_gz(bundle_path, extract_dir)
            if not (extract_dir / "app" / "__init__.py").is_file():
                return {
                    "ok": False,
                    "target_version": tag,
                    "restarting": False,
                    "error": "Gói cập nhật không hợp lệ (thiếu app/__init__.py).",
                }

            # Run self-test inside isolated subprocess with minimal allowlisted env (no secrets!)
            env = self._build_selftest_env(extract_dir)
            proc = await asyncio.to_thread(
                subprocess.run,
                [sys.executable, "-m", "app.selftest"],
                cwd=str(extract_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            if proc.returncode != 0:
                detail = redact_secrets((proc.stderr or proc.stdout or f"exit {proc.returncode}").strip())[:300]
                return {
                    "ok": False,
                    "target_version": tag,
                    "restarting": False,
                    "error": f"Self-test bản mới thất bại: {detail}",
                }

            # Stage atomically
            if self.staged_dir.exists():
                shutil.rmtree(self.staged_dir)
            extract_dir.rename(self.staged_dir)
            shutil.rmtree(tmp_root, ignore_errors=True)
            tmp_root = None

            logger.info("App update %s verified (SHA-256 + self-test) and staged.", tag)
            restarting = self._schedule_restart()
            return {"ok": True, "target_version": tag, "restarting": restarting, "error": ""}
        except Exception as exc:
            safe_err = redact_secrets(str(exc))
            logger.error("App update failed: %s", safe_err)
            return {"ok": False, "target_version": "", "restarting": False, "error": safe_err}
        finally:
            if tmp_root and tmp_root.exists():
                shutil.rmtree(tmp_root, ignore_errors=True)
            with self._lock:
                self._updating = False

    def trigger_rollback(self) -> dict[str, Any]:
        if not self.has_previous():
            return {"ok": False, "restarting": False, "error": "Chưa có phiên bản trước đó để khôi phục (rollback)."}
        try:
            self.releases_dir.mkdir(parents=True, exist_ok=True)
            tmp_stage = Path(tempfile.mkdtemp(prefix=".tmp-rollback-", dir=str(self.releases_dir)))
            shutil.copytree(self.prev_dir, tmp_stage / "payload")
            if self.staged_dir.exists():
                shutil.rmtree(self.staged_dir)
            (tmp_stage / "payload").rename(self.staged_dir)
            shutil.rmtree(tmp_stage, ignore_errors=True)
            restarting = self._schedule_restart()
            return {"ok": True, "restarting": restarting, "error": ""}
        except Exception as exc:
            return {"ok": False, "restarting": False, "error": redact_secrets(str(exc))}

    def _schedule_restart(self) -> bool:
        if not self.on_restart:
            return False

        def _fire() -> None:
            import time

            time.sleep(0.45)
            assert self.on_restart is not None
            self.on_restart()

        threading.Thread(target=_fire, daemon=True, name="updater-restart").start()
        return True
