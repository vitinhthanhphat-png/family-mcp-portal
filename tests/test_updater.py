# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit and integration tests for SHA-256 self-updater, supervisor rollback, and /api/updates routes."""

from __future__ import annotations

import asyncio
import hashlib
import io
import tarfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import supervisor
from app.config import Settings
from app.core.updater import (
    BUNDLE_ASSET_NAME,
    SUMS_ASSET_NAME,
    AppUpdater,
    compare_semver,
    parse_sha256sums,
    safe_extract_tar_gz,
    valid_github_repo,
)
from app.db import Database
from app.main import create_app


def _make_settings(tmp_path: Path) -> Settings:
    return Settings(
        port=8090,
        data_dir=tmp_path,
        db_path=tmp_path / "updater_test.db",
        admin_password="",
        api_token="",
        public_base_url="",
        music_server_url="",
        tz="Asia/Ho_Chi_Minh",
        github_repo="vitinhthanhphat-png/family-mcp-portal",
        github_token="",
    )


def _build_minimal_bundle(dest_tar: Path, version: str = "0.2.0", selftest_ok: bool = True) -> str:
    """Create a tiny valid .tar.gz containing app/__init__.py + app/selftest.py and return its SHA-256."""
    init_bytes = f'__version__ = "{version}"\n'.encode("utf-8")
    if selftest_ok:
        selftest_bytes = b'import sys\nfrom app import __version__\nprint(f"ok {__version__}")\n'
    else:
        selftest_bytes = b'import sys\nprint("boom", file=sys.stderr)\nsys.exit(1)\n'

    with tarfile.open(dest_tar, "w:gz") as tf:
        for name, data in (("app/__init__.py", init_bytes), ("app/selftest.py", selftest_bytes)):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))

    return hashlib.sha256(dest_tar.read_bytes()).hexdigest()


def test_semver_repo_and_sha256sums_helpers():
    assert compare_semver("v0.2.0", "0.1.0") > 0
    assert compare_semver("1.10.0", "1.2.0") > 0
    assert compare_semver("0.1.0", "v0.1.0") == 0
    assert compare_semver("0.1.0", "0.1.1") < 0

    assert valid_github_repo("vitinhthanhphat-png/family-mcp-portal") is True
    assert valid_github_repo("org/repo_1.2-beta") is True
    assert valid_github_repo("../evil/repo") is False
    assert valid_github_repo("no-slash") is False
    assert valid_github_repo("a/b/c") is False

    h = "0123456789abcdef" * 4
    sums_text = f"# comment\n{h}  {BUNDLE_ASSET_NAME}\n"
    assert parse_sha256sums(sums_text, BUNDLE_ASSET_NAME) == h
    assert parse_sha256sums(f"{h} *dist/{BUNDLE_ASSET_NAME}\n", BUNDLE_ASSET_NAME) == h

    with pytest.raises(ValueError):
        parse_sha256sums(f"not-a-valid-hash  {BUNDLE_ASSET_NAME}\n", BUNDLE_ASSET_NAME)
    with pytest.raises(ValueError):
        parse_sha256sums(f"{h}  other.tar.gz\n", BUNDLE_ASSET_NAME)


def test_safe_extract_blocks_traversal_and_symlinks(tmp_path: Path):
    # 1. Path traversal archive
    evil_traversal = tmp_path / "traversal.tar.gz"
    with tarfile.open(evil_traversal, "w:gz") as tf:
        data = b"pwned"
        info = tarfile.TarInfo(name="../escape.txt")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))

    with pytest.raises(ValueError):
        safe_extract_tar_gz(evil_traversal, tmp_path / "out1")

    # 2. Symlink archive
    evil_symlink = tmp_path / "symlink.tar.gz"
    with tarfile.open(evil_symlink, "w:gz") as tf:
        info = tarfile.TarInfo(name="app/link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        tf.addfile(info)

    with pytest.raises(ValueError):
        safe_extract_tar_gz(evil_symlink, tmp_path / "out2")

    # 3. Clean archive extracts properly
    good_tar = tmp_path / "good.tar.gz"
    _build_minimal_bundle(good_tar, version="0.2.0", selftest_ok=True)
    out_good = tmp_path / "out_good"
    out_good.mkdir()
    safe_extract_tar_gz(good_tar, out_good)
    assert (out_good / "app" / "__init__.py").is_file()


def test_updater_check_verify_stage_and_reject_bad_hash_or_selftest(tmp_path: Path):
    cfg = _make_settings(tmp_path)
    db = Database(cfg.db_path)
    restarted: list[bool] = []
    updater = AppUpdater(settings=cfg, db=db, on_restart=lambda: restarted.append(True))

    bundle_ok = tmp_path / "src_ok.tar.gz"
    sha_ok = _build_minimal_bundle(bundle_ok, version="9.2.0", selftest_ok=True)
    bundle_bad_test = tmp_path / "src_bad_test.tar.gz"
    sha_bad_test = _build_minimal_bundle(bundle_bad_test, version="9.2.1", selftest_ok=False)

    fake_release = {
        "tag_name": "v9.2.0",
        "body": "Bản phát hành thử nghiệm",
        "html_url": "https://github.com/vitinhthanhphat-png/family-mcp-portal/releases/tag/v9.2.0",
        "assets": [
            {
                "name": BUNDLE_ASSET_NAME,
                "browser_download_url": "https://github.com/vitinhthanhphat-png/family-mcp-portal/releases/download/v9.2.0/family-mcp-portal-bundle.tar.gz",
            },
            {
                "name": SUMS_ASSET_NAME,
                "browser_download_url": "https://objects.githubusercontent.com/github-production-release-asset/12345/SHA256SUMS",
            },
        ],
    }

    async def _fake_fetch(_repo: str):
        return fake_release

    updater._fetch_latest_release = _fake_fetch  # type: ignore[method-assign]

    # 1. Check updates detects newer version
    chk = asyncio.run(updater.check_updates())
    assert chk["ok"] is True
    assert chk["app_latest"] == "v9.2.0"
    assert chk["app_update_available"] is True

    # 2. Tampered SHA-256 MUST abort without staging
    async def _dl_tampered(url: str, dest: Path, _max: int) -> str:
        if url.endswith("SHA256SUMS"):
            dest.write_text(f"{'f' * 64}  {BUNDLE_ASSET_NAME}\n", encoding="utf-8")
            return hashlib.sha256(dest.read_bytes()).hexdigest()
        dest.write_bytes(bundle_ok.read_bytes())
        return sha_ok

    updater._download_checked = _dl_tampered  # type: ignore[method-assign]
    bad_res = asyncio.run(updater.apply_update())
    assert bad_res["ok"] is False
    assert "SHA-256" in bad_res["error"]
    assert not updater.staged_dir.exists()

    # 3. Failing self-test MUST abort without staging
    async def _dl_failing_selftest(url: str, dest: Path, _max: int) -> str:
        if url.endswith("SHA256SUMS"):
            dest.write_text(f"{sha_bad_test}  {BUNDLE_ASSET_NAME}\n", encoding="utf-8")
            return hashlib.sha256(dest.read_bytes()).hexdigest()
        dest.write_bytes(bundle_bad_test.read_bytes())
        return sha_bad_test

    updater._download_checked = _dl_failing_selftest  # type: ignore[method-assign]
    fail_st = asyncio.run(updater.apply_update())
    assert fail_st["ok"] is False
    assert "Self-test" in fail_st["error"]
    assert not updater.staged_dir.exists()

    # 4. Valid SHA-256 + passing self-test stages bundle and schedules restart
    async def _dl_valid(url: str, dest: Path, _max: int) -> str:
        if url.endswith("SHA256SUMS"):
            dest.write_text(f"{sha_ok}  {BUNDLE_ASSET_NAME}\n", encoding="utf-8")
            return hashlib.sha256(dest.read_bytes()).hexdigest()
        dest.write_bytes(bundle_ok.read_bytes())
        return sha_ok

    updater._download_checked = _dl_valid  # type: ignore[method-assign]
    ok_res = asyncio.run(updater.apply_update())
    assert ok_res["ok"] is True
    assert ok_res["target_version"] == "v9.2.0"
    assert ok_res["restarting"] is True
    assert (updater.staged_dir / "app" / "__init__.py").read_text(encoding="utf-8").strip() == '__version__ = "9.2.0"'
    db.close()


def test_supervisor_promote_auto_rollback_and_manual_rollback(tmp_path: Path):
    releases = tmp_path / "releases"
    fake_app_root = tmp_path / "baked_app"
    (fake_app_root / "app").mkdir(parents=True)
    (fake_app_root / "app" / "__init__.py").write_text('__version__ = "0.1.0"\n', encoding="utf-8")

    # Stage v0.2.0 and promote — baked v0.1.0 must be preserved as prev!
    staged = releases / "staged" / "app"
    staged.mkdir(parents=True)
    (staged / "__init__.py").write_text('__version__ = "0.2.0"\n', encoding="utf-8")

    assert supervisor._promote_staged(releases, app_root=fake_app_root) is True
    assert '0.2.0' in (releases / "current" / "app" / "__init__.py").read_text(encoding="utf-8")
    assert '0.1.0' in (releases / "prev" / "app" / "__init__.py").read_text(encoding="utf-8")

    # Fast-crash auto-rollback restores prev -> current
    supervisor._auto_rollback(releases)
    assert '0.1.0' in (releases / "current" / "app" / "__init__.py").read_text(encoding="utf-8")

    # Re-stage v0.3.0, promote, then trigger manual 1-click rollback via AppUpdater
    staged2 = releases / "staged" / "app"
    staged2.mkdir(parents=True)
    (staged2 / "__init__.py").write_text('__version__ = "0.3.0"\n', encoding="utf-8")
    assert supervisor._promote_staged(releases, app_root=fake_app_root) is True
    assert '0.3.0' in (releases / "current" / "app" / "__init__.py").read_text(encoding="utf-8")
    assert '0.1.0' in (releases / "prev" / "app" / "__init__.py").read_text(encoding="utf-8")

    cfg = _make_settings(tmp_path)
    db = Database(cfg.db_path)
    updater = AppUpdater(settings=cfg, db=db, on_restart=None)
    assert updater.has_previous() is True
    rb = updater.trigger_rollback()
    assert rb["ok"] is True
    assert '0.1.0' in (releases / "staged" / "app" / "__init__.py").read_text(encoding="utf-8")
    db.close()


def test_update_http_routes_and_repo_validation(tmp_path: Path):
    cfg = _make_settings(tmp_path)
    app = create_app(settings=cfg, start_wss=False)
    with TestClient(app) as client:
        st = client.get("/api/updates/status")
        assert st.status_code == 200
        body = st.json()
        assert body["github_repo"] == "vitinhthanhphat-png/family-mcp-portal"
        assert body["has_previous"] is False

        # Rollback without prev returns ok=False cleanly
        rb = client.post("/api/updates/rollback")
        assert rb.status_code == 200 and rb.json()["ok"] is False

        # Invalid github_repo rejected with 400
        bad_set = client.post("/api/settings", json={"github_repo": "../bad/repo"})
        assert bad_set.status_code == 400

        # Changing github_repo via API is permanently locked to ENV (rejected with 400)
        locked_set = client.post("/api/settings", json={"github_repo": "my-org/custom-family-mcp"})
        assert locked_set.status_code == 400
        assert client.get("/api/updates/status").json()["github_repo"] == "vitinhthanhphat-png/family-mcp-portal"
