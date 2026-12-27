# SPDX-License-Identifier: AGPL-3.0-or-later
"""Security & functional tests for Pack 5 MCP tools, Kids Mode isolation & Voice 2FA (SEC-19)."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.gateways.xiaozhi_wss import handle_mcp_jsonrpc
from app.main import create_app
from app.security import compute_totp_code, hash_parent_pin, verify_parent_pin


def _make_app(tmp_path: Path, **overrides):
    cfg = Settings(
        port=8090,
        data_dir=tmp_path,
        db_path=tmp_path / "pack5.db",
        admin_password="",
        api_token="",
        public_base_url="",
        music_server_url="",
        tz="Asia/Ho_Chi_Minh",
        **overrides,
    )
    return create_app(settings=cfg, start_wss=False)


def test_sec19_pack5_opt_in_kids_isolation_and_voice_oob_2fa(tmp_path: Path):
    app = _make_app(tmp_path)
    with TestClient(app) as client:
        svc = app.state.parental
        ch = svc.store.create_child(slug="be_bo", display_name="Bé Bo")
        svc.store.create_child(slug="be_na", display_name="Bé Na")

        # 1. open_lan / global_api CANNOT call Pack 5 even if tool is invoked directly
        r_lan = client.post("/v1/tools/call", json={"name": "parental_my_time", "args": {}})
        assert r_lan.status_code == 200 and r_lan.json()["ok"] is False

        # 2. Kids device with Pack 5 enabled sees ONLY Tier 0 tools (kids_safe=True)
        r_kid = client.post(
            "/api/devices",
            json={
                "name": "ES3C40P Bé Bo",
                "kind": "gemini_client",
                "enabled_packs": ["parental_control", "study_stem"],
                "kids_mode": True,
                "active_member": "be_bo",
            },
        )
        assert r_kid.status_code == 200
        kid_tok = r_kid.json()["device"]["device_token"]

        boot = client.get("/v1/gemini/bootstrap", headers={"Authorization": f"Bearer {kid_tok}"})
        names = {d["name"] for d in boot.json()["tools"][0]["functionDeclarations"]}
        assert "parental_my_time" in names
        assert "parental_request_bonus" in names
        assert "parental_control_device" not in names
        assert "parental_grant_time" not in names
        assert "parental_filter_toggle" not in names
        assert "parental_status" not in names

        # Kids device trying to call unlock directly -> blocked!
        r_bypass = client.post(
            "/v1/tools/call",
            headers={"Authorization": f"Bearer {kid_tok}"},
            json={"name": "parental_control_device", "args": {"action": "unlock_temp", "target": "be_bo"}, "member": "ba"},
        )
        assert r_bypass.status_code == 200 and r_bypass.json()["ok"] is False

        # Kids device trying to read sibling be_na -> forced back to be_bo (SEC-08)
        r_my = client.post(
            "/v1/tools/call",
            headers={"Authorization": f"Bearer {kid_tok}"},
            json={"name": "parental_my_time", "args": {"child_slug": "be_na"}},
        )
        assert r_my.status_code == 200 and r_my.json()["ok"] is True
        assert "Bé Bo" in r_my.json()["text"]
        assert "Bé Na" not in r_my.json()["text"]

        # Kids request bonus -> creates pending request + anti-spam blocks 2nd pending immediately
        r_req1 = client.post(
            "/v1/tools/call",
            headers={"Authorization": f"Bearer {kid_tok}"},
            json={"name": "parental_request_bonus", "args": {"minutes": 15, "reason": "Xong toán"}},
        )
        assert r_req1.status_code == 200 and r_req1.json()["ok"] is True
        r_req2 = client.post(
            "/v1/tools/call",
            headers={"Authorization": f"Bearer {kid_tok}"},
            json={"name": "parental_request_bonus", "args": {"minutes": 15, "reason": "Xin nữa"}},
        )
        assert r_req2.status_code == 200 and r_req2.json()["ok"] is False

        # 3. Shared living-room XiaoZhi speaker (kids_mode=False, role=shared) with ALL 5 packs
        r_sh = client.post(
            "/api/devices",
            json={
                "name": "Loa XiaoZhi Phòng khách",
                "kind": "xiaozhi_wss",
                "wss_url": "wss://api.xiaozhi.me/mcp/?token=shared_speaker_secret_123",
                "enabled_packs": ["vietnam_life", "study_stem", "family_hub", "kids_media", "parental_control"],
                "kids_mode": False,
                "device_role": "shared",
            },
        )
        assert r_sh.status_code == 200
        sh_dev = app.state.db.get_device(r_sh.json()["device"]["id"])
        assert sh_dev is not None

        # Verify XiaoZhi tools/list returns ALL 26/26 tools in 1 frame (< 65536 bytes)
        list_resp = asyncio.run(
            handle_mcp_jsonrpc(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                sh_dev,
                app.state.registry,
                app.state.db,
                app.state.settings,
                parental=svc,
            )
        )
        assert list_resp is not None
        assert len(list_resp["result"]["tools"]) == 26
        assert "nextCursor" not in list_resp["result"]
        assert len(json.dumps(list_resp, ensure_ascii=False).encode("utf-8")) < 65536

        # Tier 1 restrict (lock_now) runs immediately
        lock_resp = asyncio.run(
            handle_mcp_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "parental_control_device", "arguments": {"action": "lock_now", "target": "Bé Bo"}},
                },
                sh_dev,
                app.state.registry,
                app.state.db,
                app.state.settings,
                parental=svc,
            )
        )
        assert lock_resp is not None and lock_resp["result"]["isError"] is False
        assert svc.evaluate_child(ch["id"]).effective_mode == "locked"

        # Tier 2 relax (unlock_temp) from shared speaker MUST NOT unlock directly — creates pending OOB 2FA request!
        unlock_resp = asyncio.run(
            handle_mcp_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "parental_control_device", "arguments": {"action": "unlock_temp", "target": "be_bo", "duration_minutes": 30}},
                },
                sh_dev,
                app.state.registry,
                app.state.db,
                app.state.settings,
                parental=svc,
            )
        )
        assert unlock_resp is not None and unlock_resp["result"]["isError"] is False
        assert "Telegram" in unlock_resp["result"]["content"][0]["text"]
        assert svc.evaluate_child(ch["id"]).effective_mode == "locked"  # STILL LOCKED!


def test_sec19_pin_scrypt_totp_single_use_and_bruteforce_lockout(tmp_path: Path):
    app = _make_app(tmp_path)
    with TestClient(app) as client:
        svc = app.state.parental
        ch = svc.store.create_child(slug="be_bo", display_name="Bé Bo")
        asyncio.run(svc.set_child_mode(ch["id"], mode="locked"))

        # Weak PINs rejected
        for weak in ("1234", "123456", "000000", "888888", "abcdef"):
            r_bad = client.post("/api/parental/settings/pin", json={"pin": weak})
            assert r_bad.status_code == 400

        # Strong 6-digit PIN stored with scrypt (NOT plaintext or raw sha256)
        r_ok = client.post("/api/parental/settings/pin", json={"pin": "849201"})
        assert r_ok.status_code == 200
        stored = app.state.db.get_setting("parental_pin_hash")
        assert stored.startswith("scrypt$") and "849201" not in stored
        assert verify_parent_pin("849201", stored) is True
        assert verify_parent_pin("849202", stored) is False

        # Setup RFC 6238 TOTP
        r_totp = client.post("/api/parental/settings/totp")
        assert r_totp.status_code == 200
        secret = r_totp.json()["totp_secret"]
        now_ts = int(time.time())
        valid_code = compute_totp_code(secret, now_ts // 30)

        # Static PIN is rejected on voice by default (ALLOW_VOICE_PIN=0), while single-use TOTP succeeds ONCE
        ok_pin_voice, _ = asyncio.run(svc.verify_parent_code("849201", device_id="dev_sp1", is_voice=True))
        assert ok_pin_voice is False
        ok_pin_local, _ = asyncio.run(svc.verify_parent_code("849201", device_id="dev_sp1", is_voice=False))
        assert ok_pin_local is True

        ok_t1, _ = asyncio.run(svc.verify_parent_code(valid_code, device_id="dev_sp1", is_voice=True, now_ts=now_ts))
        assert ok_t1 is True
        # Replaying same 30s TOTP code MUST fail!
        ok_t2, msg_t2 = asyncio.run(svc.verify_parent_code(valid_code, device_id="dev_sp1", is_voice=True, now_ts=now_ts))
        assert ok_t2 is False and "sử dụng" in msg_t2

        # 3 failed attempts trigger temporary lockout (SEC-19)
        for _ in range(3):
            ok_f, _ = asyncio.run(svc.verify_parent_code("999111", device_id="dev_brute", is_voice=False))
            assert ok_f is False
        ok_locked, msg_locked = asyncio.run(svc.verify_parent_code("849201", device_id="dev_brute", is_voice=False))
        assert ok_locked is False and "khóa" in msg_locked

        # Ensure PIN never leaks in parental_events
        evs = svc.store.list_events(limit=50)
        assert "849201" not in json.dumps(evs)
        assert "999111" not in json.dumps(evs)
