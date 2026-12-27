# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit & security tests for AdGuard Home adapter (SEC-20) and ADB-over-LAN adapter (SEC-21)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.config import Settings
from app.db import Database
from app.parental.adapters.adb_tv import AdbTvAdapter, parse_adb_probe_output
from app.parental.adapters.adguard import MANAGED_BEGIN, MANAGED_END, AdGuardHomeAdapter, merge_managed_rules
from app.parental.models import PolicyEvaluation
from app.security import redact_secrets


def _cfg(tmp_path: Path, **overrides: Any) -> Settings:
    base = dict(
        port=8090,
        data_dir=tmp_path,
        db_path=tmp_path / "enforcers.db",
        admin_password="",
        api_token="",
        public_base_url="",
        music_server_url="",
        tz="Asia/Ho_Chi_Minh",
        adguard_url="",
        adguard_username="",
        adguard_password="",
        adb_enabled=True,
        adb_allowed_ports=(5555,),
        block_private_upstreams=False,
    )
    base.update(overrides)
    return Settings(**base)


def test_sec20_adguard_ssrf_encryption_managed_rules_and_idempotency(tmp_path: Path):
    cfg = _cfg(tmp_path)
    db = Database(cfg.db_path)
    calls: list[tuple[str, str, dict[str, Any] | None]] = []
    current_rules: list[str] = ["@@||hocmai.vn^", "||ads.example.com^"]

    def _handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        calls.append((request.method, request.url.path, body))
        # Verify Basic Auth header present, never in URL
        assert "@" not in str(request.url)
        assert request.headers.get("authorization", "").startswith("Basic ")

        if request.url.path == "/control/status":
            return httpx.Response(200, json={"version": "v0.107.57", "running": True, "protection_enabled": True})
        if request.url.path == "/control/clients/update":
            return httpx.Response(400, json={"message": "not found"})
        if request.url.path == "/control/clients/add":
            return httpx.Response(200, json={})
        if request.url.path == "/control/filtering/status":
            return httpx.Response(200, json={"user_rules": list(current_rules)})
        if request.url.path == "/control/filtering/set_rules":
            assert isinstance(body, dict) and isinstance(body.get("rules"), list)
            current_rules[:] = body["rules"]
            return httpx.Response(200, json={})
        return httpx.Response(404)

    ag = AdGuardHomeAdapter(cfg, db, transport=httpx.MockTransport(_handler))

    # 1. SSRF targets rejected strictly (SEC-20)
    for bad_url in (
        "http://169.254.169.254/latest/meta-data",
        "http://127.0.0.1:3000",
        "http://user:pass@192.168.1.10:3000",
        "http://adguard.public.example.com",  # public HTTP without TLS blocked
    ):
        with pytest.raises(ValueError):
            ag.save_db_config(bad_url, "admin", "SecretAgPass!99")

    # 2. Valid Docker/LAN URL saved with encrypted password at-rest (NEVER plaintext!)
    st = ag.save_db_config("http://adguard-home:3000", "admin", "SecretAgPass!99")
    assert st["configured"] is True and st["mode"] == "sidecar" and st["has_password"] is True
    assert "SecretAgPass!99" not in json.dumps(st)
    raw_stored = db.get_setting("parental_adguard_pass_enc")
    assert raw_stored.startswith("enc_v1$") and "SecretAgPass!99" not in raw_stored

    # 3. Connection test & redaction
    health = asyncio.run(ag.test_connection())
    assert health["ok"] is True and health["version"] == "v0.107.57"
    assert "SecretAgPass!99" not in json.dumps(health)
    assert "***" in redact_secrets("Authorization: Basic YWRtaW46U2VjcmV0QWdQYXNzITk5")

    # 4. Idempotent endpoint sync (2nd identical call issues 0 HTTP requests)
    ev = PolicyEvaluation(
        child_id="chd_1",
        date_local="2026-12-28",
        local_time_hhmm="20:00",
        effective_mode="study",
        network_action="block_entertainment",
        reason_vi="Giờ học",
        used_seconds=600,
        study_seconds=0,
        bonus_minutes=0,
        limit_seconds=3600,
        remaining_seconds=3000,
        blocked_services=["youtube", "tiktok"],
    )
    ep = {"id": "ep_tv1", "lan_ip": "192.168.1.50", "mac_address": "", "adguard_client_id": "fmp_tv1"}
    r_sync1 = asyncio.run(ag.sync_endpoint(ep, ev))
    assert r_sync1["ok"] is True and r_sync1.get("created") is True
    calls_before = len(calls)
    r_sync2 = asyncio.run(ag.sync_endpoint(ep, ev))
    assert r_sync2["ok"] is True and r_sync2.get("unchanged") is True
    assert len(calls) == calls_before

    # 5. Managed block preserves ALL family custom rules outside # BEGIN FMP_PARENTAL ... # END FMP_PARENTAL
    r_block = asyncio.run(ag.sync_block_all_rules(["ep_tv1"]))
    assert r_block["ok"] is True
    assert "@@||hocmai.vn^" in current_rules
    assert "||ads.example.com^" in current_rules
    assert MANAGED_BEGIN in current_rules and MANAGED_END in current_rules
    assert "||*^$client='fmp_ep_tv1',important" in current_rules

    # Clearing managed block restores exact family custom rules
    merged_empty = merge_managed_rules(current_rules, [])
    assert merged_empty == ["@@||hocmai.vn^", "||ads.example.com^"]
    db.close()


def test_sec21_adb_rfc1918_pinning_injection_and_sleep_safety(tmp_path: Path):
    executed_cmds: list[tuple[str, int, str]] = []
    tv_state = {"awake": True}

    def _fake_adb(ip: str, port: int, cmd: str) -> str:
        executed_cmds.append((ip, port, cmd))
        if cmd == "getprop ro.product.model":
            return "Xiaomi Mi Box S"
        if cmd == "dumpsys power":
            return f"  mWakefulness={'Awake' if tv_state['awake'] else 'Asleep'}\n"
        if cmd == "dumpsys window windows":
            return "  mCurrentFocus=Window{123 u0 com.google.android.youtube.tv/com.google.android.apps.youtube.tv.activity.ShellActivity}\n"
        return ""

    adb = AdbTvAdapter(_cfg(tmp_path), shell_runner=_fake_adb)

    # 1. Strict RFC1918 IPv4-only + Port Pinning (5555)
    for bad_ip, bad_port in (
        ("8.8.8.8", 5555),
        ("127.0.0.1", 5555),
        ("169.254.169.254", 5555),
        ("100.100.100.200", 5555),
        ("::ffff:127.0.0.1", 5555),
        ("tv.local", 5555),
        ("192.168.1.50; id", 5555),
        ("192.168.1.50", 22),
        ("192.168.1.50", 5556),
    ):
        with pytest.raises(ValueError):
            asyncio.run(adb.test_connect(bad_ip, bad_port))
    assert executed_cmds == []

    # 2. Fail-closed when BLOCK_PRIVATE_UPSTREAMS=1
    adb_vps = AdbTvAdapter(_cfg(tmp_path, block_private_upstreams=True), shell_runner=_fake_adb)
    with pytest.raises(ValueError):
        asyncio.run(adb_vps.test_connect("192.168.1.50", 5555))

    # 3. Command injection in Android package name blocked strictly
    for bad_pkg in ("com.youtube; id; rm -rf /", "com.a\nwhoami", "$(id)", "youtube"):
        with pytest.raises(ValueError):
            asyncio.run(adb.force_stop("192.168.1.50", 5555, bad_pkg))
    assert executed_cmds == []

    # 4. Valid connect & probe
    res_conn = asyncio.run(adb.test_connect("192.168.1.50", 5555))
    assert res_conn["ok"] is True and res_conn["model"] == "Xiaomi Mi Box S"
    st = asyncio.run(adb.probe_state("192.168.1.50", 5555))
    assert st["awake"] is True and st["foreground_package"] == "com.google.android.youtube.tv"

    # 5. sleep_tv sends KEYCODE_SLEEP (223) when Awake, and DOES NOT send 223 when already Asleep!
    executed_cmds.clear()
    res_sleep_awake = asyncio.run(adb.sleep_tv("192.168.1.50", 5555, ["com.google.android.youtube.tv"]))
    assert res_sleep_awake["ok"] is True and res_sleep_awake["slept"] is True
    assert any(c[2] == "input keyevent 223" for c in executed_cmds)

    executed_cmds.clear()
    tv_state["awake"] = False
    res_sleep_asleep = asyncio.run(adb.sleep_tv("192.168.1.50", 5555, ["com.google.android.youtube.tv"]))
    assert res_sleep_asleep["ok"] is True and res_sleep_asleep["slept"] is False
    assert all(c[2] != "input keyevent 223" for c in executed_cmds)

    # Pure parser edge check
    p_off = parse_adb_probe_output("mWakefulness=Dozing", "")
    assert p_off["awake"] is False and p_off["foreground_package"] == ""
