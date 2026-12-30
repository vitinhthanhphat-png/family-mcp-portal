# SPDX-License-Identifier: AGPL-3.0-or-later
"""Comprehensive regression tests for Per-Device Memory & Reminder Scope ACL (Option B)."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.db import Database
from app.gateways.xiaozhi_wss import handle_mcp_jsonrpc
from app.main import create_app
from app.security import resolve_effective_memory_tags


def _make_settings(tmp_path: Path, *, admin_password: str = "SuperAdmin#2026") -> Settings:
    tmp_path.mkdir(parents=True, exist_ok=True)
    return Settings(
        port=8090,
        data_dir=tmp_path,
        db_path=tmp_path / "acl_test.db",
        admin_password=admin_password,
        api_token="",
        public_base_url="",
        music_server_url="",
        tz="Asia/Ho_Chi_Minh",
        github_repo="vitinhthanhphat-png/family-mcp-portal",
        github_token="",
        trust_proxy_headers=False,
        allow_query_token=False,
        block_private_upstreams=False,
        enable_docs=False,
    )


def _admin_headers(pwd: str = "SuperAdmin#2026") -> dict[str, str]:
    return {"X-Admin-Password": pwd, "Origin": "http://testserver"}


def _seed_family_data(db: Database) -> dict[str, dict[str, str]]:
    """Seed distinct memories & reminders for ba, me, chung, ong_ba, be_bo, be_na."""
    mem_ids: dict[str, str] = {}
    rem_ids: dict[str, str] = {}
    entries = [
        ("ba", "Lịch họp của Ba", "Ba họp dự án công ty sáng thứ hai alpha"),
        ("me", "Sổ chi tiêu của Mẹ", "Mẹ ghi sổ siêu thị cuối tuần alpha"),
        ("chung", "Mật khẩu WiFi nhà", "WiFi tầng 1 dùng chung cả nhà alpha"),
        ("ong_ba", "Lịch khám Ông Bà", "Ông bà tái khám bệnh viện alpha"),
        ("be_bo", "Bài tập của Bé Bo", "Bé Bo làm toán lớp 4 alpha"),
        ("be_na", "Lịch học vẽ Bé Na", "Bé Na học vẽ thứ bảy alpha"),
    ]
    for tag, title, content in entries:
        m = db.save_memory(tag, title, content, "general")
        mem_ids[tag] = m["id"]
        r = db.add_reminder(f"Nhắc việc riêng {tag}", "08:00", tag)
        rem_ids[tag] = r["id"]
    return {"mem": mem_ids, "rem": rem_ids}


def test_resolve_effective_memory_tags_matrix():
    assert resolve_effective_memory_tags("all_family", "chung", [], kids_mode=False) is None
    assert resolve_effective_memory_tags("member_only", "ba", [], kids_mode=False) == ("ba",)
    assert resolve_effective_memory_tags("member_and_shared", "ong_ba", [], kids_mode=False) == ("ong_ba", "chung")
    assert resolve_effective_memory_tags("member_and_shared", "chung", [], kids_mode=False) == ("chung",)
    assert resolve_effective_memory_tags("custom", "me", ["me", "be_bo", "chung"], kids_mode=False) == (
        "me",
        "be_bo",
        "chung",
    )
    # Empty custom falls back to active_member (never all_family)
    assert resolve_effective_memory_tags("custom", "ba", [], kids_mode=False) == ("ba",)

    # SEC-08 Kids Mode safety ceiling: never escalates to all_family or adult tags
    assert resolve_effective_memory_tags("all_family", "be_bo", [], kids_mode=True) == ("be_bo", "chung")
    assert resolve_effective_memory_tags("custom", "be_bo", ["ba", "me", "be_bo", "chung"], kids_mode=True) == (
        "be_bo",
        "chung",
    )
    assert resolve_effective_memory_tags("custom", "be_bo", ["ba", "be_bo"], kids_mode=True) == ("be_bo",)
    assert resolve_effective_memory_tags("member_only", "be_bo", [], kids_mode=True) == ("be_bo",)


def test_member_only_strict_isolation_all_gateways(tmp_path: Path):
    settings = _make_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as client:
        seeded = _seed_family_data(app.state.db)

        r_dev = client.post(
            "/api/devices",
            headers=_admin_headers(),
            json={
                "name": "Loa Phòng Ba",
                "kind": "gemini_client",
                "enabled_packs": ["family_hub"],
                "kids_mode": False,
                "active_member": "ba",
                "device_role": "parent",
                "memory_scope": "member_only",
            },
        )
        assert r_dev.status_code == 200, r_dev.text
        dev = r_dev.json()["device"]
        assert dev["memory_scope"] == "member_only"
        assert dev["effective_memory_tags"] == ["ba"]
        bearer = {"Authorization": f"Bearer {dev['device_token']}"}

        # 1) Gemini Bootstrap: ONLY 'ba' memories & reminders in systemInstruction
        boot = client.get("/v1/gemini/bootstrap", headers=bearer)
        assert boot.status_code == 200, boot.text
        bdata = boot.json()
        assert bdata["device"]["memory_scope"] == "member_only"
        sys_inst = bdata["systemInstruction"]["parts"][0]["text"]
        assert "Lịch họp của Ba" in sys_inst
        assert "Nhắc việc riêng ba" in sys_inst
        assert "Sổ chi tiêu của Mẹ" not in sys_inst
        assert "Nhắc việc riêng me" not in sys_inst
        assert "WiFi tầng 1" not in sys_inst
        assert "Nhắc việc riêng chung" not in sys_inst
        assert "Bài tập của Bé Bo" not in sys_inst

        # 2) Gemini /v1/tools/call: FTS5 query, empty query, and 1-char LIKE fallback
        for q in ("", "alpha", "a", "???"):
            r_s = client.post(
                "/v1/tools/call",
                headers=bearer,
                json={"name": "family_memory_search", "args": {"query": q}},
            )
            assert r_s.status_code == 200
            items = r_s.json()["data"]["items"]
            assert all(item["member_tag"] == "ba" for item in items)
            if q in ("", "alpha", "a"):
                assert len(items) == 1

        # 3) body.member override attempt cannot escape scope
        r_override = client.post(
            "/v1/tools/call",
            headers=bearer,
            json={"name": "family_memory_search", "args": {"query": "alpha"}, "member": "me"},
        )
        assert r_override.status_code == 200
        assert {x["member_tag"] for x in r_override.json()["data"]["items"]} == {"ba"}

        # 4) Explicit LLM member_tag outside scope is denied
        for forbidden_tag in ("me", "chung", "be_bo"):
            r_forb = client.post(
                "/v1/tools/call",
                headers=bearer,
                json={"name": "family_memory_search", "args": {"query": "", "member_tag": forbidden_tag}},
            )
            assert r_forb.status_code == 200
            assert r_forb.json()["ok"] is False

        # 5) Write enforcement: save under 'me' or 'chung' blocked; default saves under 'ba'
        r_save_bad = client.post(
            "/v1/tools/call",
            headers=bearer,
            json={
                "name": "family_memory_save",
                "args": {"member_tag": "me", "title": "Ghi lén", "content": "Không được phép"},
            },
        )
        assert r_save_bad.status_code == 200 and r_save_bad.json()["ok"] is False

        r_save_ok = client.post(
            "/v1/tools/call",
            headers=bearer,
            json={"name": "family_memory_save", "args": {"title": "Ghi chú mới của Ba", "content": "Mua cà phê"}},
        )
        assert r_save_ok.status_code == 200 and r_save_ok.json()["ok"] is True
        saved_ba_id = r_save_ok.json()["data"]["id"]
        assert r_save_ok.json()["data"]["member_tag"] == "ba"

        # 6) Delete enforcement: cannot delete me/chung memories; can delete own ba memory
        r_del_bad = client.post(
            "/v1/tools/call",
            headers=bearer,
            json={"name": "family_memory_delete", "args": {"memory_id": seeded["mem"]["me"]}},
        )
        assert r_del_bad.status_code == 200 and r_del_bad.json()["ok"] is False
        assert any(m["id"] == seeded["mem"]["me"] for m in app.state.db.search_memories(member_tag="me"))

        r_del_ok = client.post(
            "/v1/tools/call",
            headers=bearer,
            json={"name": "family_memory_delete", "args": {"memory_id": saved_ba_id}},
        )
        assert r_del_ok.status_code == 200 and r_del_ok.json()["ok"] is True

        # 7) Reminders enforcement: list/add/done strictly scoped to 'ba'
        r_rem_list = client.post(
            "/v1/tools/call",
            headers=bearer,
            json={"name": "family_reminders", "args": {"action": "list"}},
        )
        assert r_rem_list.status_code == 200
        assert {x["member_tag"] for x in r_rem_list.json()["data"]["items"]} == {"ba"}

        r_rem_add_bad = client.post(
            "/v1/tools/call",
            headers=bearer,
            json={"name": "family_reminders", "args": {"action": "add", "title": "Lén nhắc mẹ", "member_tag": "me"}},
        )
        assert r_rem_add_bad.status_code == 200 and r_rem_add_bad.json()["ok"] is False

        r_rem_add_ok = client.post(
            "/v1/tools/call",
            headers=bearer,
            json={"name": "family_reminders", "args": {"action": "add", "title": "Nhắc Ba đi họp", "due_text": "14:00"}},
        )
        assert r_rem_add_ok.status_code == 200 and r_rem_add_ok.json()["ok"] is True
        assert r_rem_add_ok.json()["data"]["member_tag"] == "ba"

        r_rem_done_bad = client.post(
            "/v1/tools/call",
            headers=bearer,
            json={"name": "family_reminders", "args": {"action": "done", "reminder_id": seeded["rem"]["me"]}},
        )
        assert r_rem_done_bad.status_code == 200 and r_rem_done_bad.json()["ok"] is False
        me_rems = app.state.db.list_reminders(member_tag="me", include_done=False)
        assert any(x["id"] == seeded["rem"]["me"] for x in me_rems)

        r_rem_done_ok = client.post(
            "/v1/tools/call",
            headers=bearer,
            json={"name": "family_reminders", "args": {"action": "done", "reminder_id": seeded["rem"]["ba"]}},
        )
        assert r_rem_done_ok.status_code == 200 and r_rem_done_ok.json()["ok"] is True

        # 8) POST /v1/device/member returns 403 for member_only device
        r_switch = client.post("/v1/device/member", headers=bearer, json={"active_member": "me"})
        assert r_switch.status_code == 403

        # 9) Standard /mcp JSON-RPC gateway enforces exact same scope
        r_mcp = client.post(
            "/mcp",
            headers=bearer,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "family_memory_search", "arguments": {"query": "alpha"}},
            },
        )
        assert r_mcp.status_code == 200
        mcp_txt = r_mcp.json()["result"]["content"][0]["text"]
        assert "Lịch họp của Ba" in mcp_txt
        assert "Sổ chi tiêu của Mẹ" not in mcp_txt
        assert "WiFi tầng 1" not in mcp_txt

        # 10) XiaoZhi WSS JSON-RPC handler enforces exact same scope
        db_dev = app.state.db.get_device(dev["id"])
        assert db_dev is not None
        wss_resp = asyncio.run(
            handle_mcp_jsonrpc(
                payload={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "family_memory_search", "arguments": {"query": "alpha"}},
                },
                device=db_dev,
                registry=app.state.registry,
                db=app.state.db,
                settings=settings,
                gateway="xiaozhi_wss",
                parental=app.state.parental,
            )
        )
        assert wss_resp is not None
        wss_txt = wss_resp["result"]["content"][0]["text"]
        assert "Lịch họp của Ba" in wss_txt
        assert "Sổ chi tiêu của Mẹ" not in wss_txt


def test_member_and_shared_scope(tmp_path: Path):
    settings = _make_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as client:
        seeded = _seed_family_data(app.state.db)

        r_dev = client.post(
            "/api/devices",
            headers=_admin_headers(),
            json={
                "name": "Loa Phòng Ông Bà",
                "kind": "gemini_client",
                "enabled_packs": ["family_hub"],
                "kids_mode": False,
                "active_member": "ong_ba",
                "memory_scope": "member_and_shared",
            },
        )
        assert r_dev.status_code == 200
        dev = r_dev.json()["device"]
        assert dev["effective_memory_tags"] == ["ong_ba", "chung"]
        bearer = {"Authorization": f"Bearer {dev['device_token']}"}

        # Sees ong_ba + chung, hides ba/me/be_bo/be_na
        r_s = client.post(
            "/v1/tools/call",
            headers=bearer,
            json={"name": "family_memory_search", "args": {"query": "alpha"}},
        )
        assert r_s.status_code == 200
        assert {x["member_tag"] for x in r_s.json()["data"]["items"]} == {"ong_ba", "chung"}

        # Allowed to write to chung, blocked from writing to ba
        r_ok = client.post(
            "/v1/tools/call",
            headers=bearer,
            json={"name": "family_memory_save", "args": {"member_tag": "chung", "title": "Cửa cổng", "content": "Khóa lúc 22h"}},
        )
        assert r_ok.status_code == 200 and r_ok.json()["ok"] is True

        r_bad = client.post(
            "/v1/tools/call",
            headers=bearer,
            json={"name": "family_memory_delete", "args": {"memory_id": seeded["mem"]["ba"]}},
        )
        assert r_bad.status_code == 200 and r_bad.json()["ok"] is False

        # Switching active_member is blocked (403) for member_and_shared so device cannot lose its owner scope
        assert client.post("/v1/device/member", headers=bearer, json={"active_member": "chung"}).status_code == 403
        assert client.post("/v1/device/member", headers=bearer, json={"active_member": "ba"}).status_code == 403


def test_custom_multi_member_scope_and_live_patch(tmp_path: Path):
    settings = _make_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as client:
        seeded = _seed_family_data(app.state.db)

        r_dev = client.post(
            "/api/devices",
            headers=_admin_headers(),
            json={
                "name": "Loa Phòng Mẹ & Các Bé",
                "kind": "gemini_client",
                "enabled_packs": ["family_hub"],
                "kids_mode": False,
                "active_member": "me",
                "memory_scope": "custom",
                "memory_allowed_members": ["me", "be_bo", "be_na", "chung"],
            },
        )
        assert r_dev.status_code == 200
        dev = r_dev.json()["device"]
        assert dev["effective_memory_tags"] == ["me", "be_bo", "be_na", "chung"]
        bearer = {"Authorization": f"Bearer {dev['device_token']}"}

        # Sees all 4 allowed tags; hides ba and ong_ba
        r_all = client.post(
            "/v1/tools/call",
            headers=bearer,
            json={"name": "family_memory_search", "args": {"query": "alpha"}},
        )
        assert r_all.status_code == 200
        assert {x["member_tag"] for x in r_all.json()["data"]["items"]} == {"me", "be_bo", "be_na", "chung"}

        # Can narrow to be_bo
        r_bo = client.post(
            "/v1/tools/call",
            headers=bearer,
            json={"name": "family_memory_search", "args": {"query": "alpha", "member_tag": "be_bo"}},
        )
        assert r_bo.status_code == 200
        assert {x["member_tag"] for x in r_bo.json()["data"]["items"]} == {"be_bo"}

        # Cannot query ba or complete ba's reminder
        r_ba = client.post(
            "/v1/tools/call",
            headers=bearer,
            json={"name": "family_memory_search", "args": {"query": "", "member_tag": "ba"}},
        )
        assert r_ba.status_code == 200 and r_ba.json()["ok"] is False

        r_done_ba = client.post(
            "/v1/tools/call",
            headers=bearer,
            json={"name": "family_reminders", "args": {"action": "done", "reminder_id": seeded["rem"]["ba"]}},
        )
        assert r_done_ba.status_code == 200 and r_done_ba.json()["ok"] is False

        # Can complete be_bo's reminder
        r_done_bo = client.post(
            "/v1/tools/call",
            headers=bearer,
            json={"name": "family_reminders", "args": {"action": "done", "reminder_id": seeded["rem"]["be_bo"]}},
        )
        assert r_done_bo.status_code == 200 and r_done_bo.json()["ok"] is True

        # Can switch active_member within allowed custom list, blocked outside it
        assert client.post("/v1/device/member", headers=bearer, json={"active_member": "be_bo"}).status_code == 200
        assert client.post("/v1/device/member", headers=bearer, json={"active_member": "ba"}).status_code == 403
        assert client.post("/v1/device/member", headers=bearer, json={"active_member": "me"}).status_code == 200

        # Live PATCH tightens device immediately to member_only (me)
        r_patch = client.patch(
            f"/api/devices/{dev['id']}",
            headers=_admin_headers(),
            json={"memory_scope": "member_only", "memory_allowed_members": []},
        )
        assert r_patch.status_code == 200
        assert r_patch.json()["device"]["effective_memory_tags"] == ["me"]

        r_after = client.post(
            "/v1/tools/call",
            headers=bearer,
            json={"name": "family_memory_search", "args": {"query": "alpha"}},
        )
        assert r_after.status_code == 200
        assert {x["member_tag"] for x in r_after.json()["data"]["items"]} == {"me"}


def test_all_family_scope_full_access(tmp_path: Path):
    settings = _make_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as client:
        _seed_family_data(app.state.db)

        r_dev = client.post(
            "/api/devices",
            headers=_admin_headers(),
            json={
                "name": "Loa Phòng Khách",
                "kind": "gemini_client",
                "enabled_packs": ["family_hub"],
                "kids_mode": False,
                "active_member": "chung",
                "memory_scope": "all_family",
            },
        )
        assert r_dev.status_code == 200
        dev = r_dev.json()["device"]
        assert dev["effective_memory_tags"] is None
        bearer = {"Authorization": f"Bearer {dev['device_token']}"}

        boot = client.get("/v1/gemini/bootstrap", headers=bearer)
        assert boot.status_code == 200
        sys_inst = boot.json()["systemInstruction"]["parts"][0]["text"]
        assert "Cả gia đình" in sys_inst
        for title in (
            "Lịch họp của Ba",
            "Sổ chi tiêu của Mẹ",
            "Mật khẩu WiFi nhà",
            "Lịch khám Ông Bà",
            "Bài tập của Bé Bo",
            "Lịch học vẽ Bé Na",
        ):
            assert title in sys_inst

        expected_tags = {"ba", "me", "chung", "ong_ba", "be_bo", "be_na"}
        r_s = client.post(
            "/v1/tools/call",
            headers=bearer,
            json={"name": "family_memory_search", "args": {"query": "alpha"}},
        )
        assert r_s.status_code == 200
        assert {x["member_tag"] for x in r_s.json()["data"]["items"]} == expected_tags

        assert client.post("/v1/device/member", headers=bearer, json={"active_member": "ba"}).status_code == 200


def test_kids_mode_safety_ceiling_cannot_escalate(tmp_path: Path):
    settings = _make_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app) as client:
        _seed_family_data(app.state.db)

        # Even if configured with memory_scope="all_family", kids_mode=True caps strictly
        r_dev = client.post(
            "/api/devices",
            headers=_admin_headers(),
            json={
                "name": "ES3C40P Bàn học Bé Bo",
                "kind": "gemini_client",
                "enabled_packs": ["family_hub"],
                "kids_mode": True,
                "active_member": "be_bo",
                "device_role": "child",
                "memory_scope": "all_family",
                "memory_allowed_members": ["ba", "me", "be_bo"],
            },
        )
        assert r_dev.status_code == 200
        dev = r_dev.json()["device"]
        assert dev["effective_memory_tags"] == ["be_bo", "chung"]
        bearer = {"Authorization": f"Bearer {dev['device_token']}"}

        r_s = client.post(
            "/v1/tools/call",
            headers=bearer,
            json={"name": "family_memory_search", "args": {"query": "alpha"}},
        )
        assert r_s.status_code == 200
        tags = {x["member_tag"] for x in r_s.json()["data"]["items"]}
        assert tags == {"be_bo", "chung"}
        assert "ba" not in tags and "me" not in tags

        # SEC-08: Kids Mode silently clamps writes targeting adult tags back to active_member
        r_w = client.post(
            "/v1/tools/call",
            headers=bearer,
            json={"name": "family_memory_save", "args": {"member_tag": "ba", "title": "Ghi chú của Bo", "content": "Vẽ tranh"}},
        )
        assert r_w.status_code == 200 and r_w.json()["ok"] is True
        assert r_w.json()["data"]["member_tag"] == "be_bo"

        # Tightening Kids device to member_only excludes 'chung' too
        r_p = client.patch(
            f"/api/devices/{dev['id']}",
            headers=_admin_headers(),
            json={"memory_scope": "member_only"},
        )
        assert r_p.status_code == 200
        assert r_p.json()["device"]["effective_memory_tags"] == ["be_bo"]

        r_s2 = client.post(
            "/v1/tools/call",
            headers=bearer,
            json={"name": "family_memory_search", "args": {"query": "alpha"}},
        )
        assert r_s2.status_code == 200
        assert {x["member_tag"] for x in r_s2.json()["data"]["items"]} == {"be_bo"}


def test_known_members_endpoint_and_legacy_db_migration(tmp_path: Path):
    # 1) Create legacy pre-0.3.1 devices table WITHOUT memory_scope / memory_allowed_members_json
    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE devices (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            kind TEXT NOT NULL,
            wss_url TEXT NOT NULL DEFAULT '',
            device_token TEXT NOT NULL DEFAULT '',
            device_token_hash TEXT NOT NULL DEFAULT '',
            device_token_preview TEXT NOT NULL DEFAULT '',
            enabled_packs_json TEXT NOT NULL,
            kids_mode INTEGER NOT NULL DEFAULT 0,
            active_member TEXT NOT NULL DEFAULT 'chung',
            device_role TEXT NOT NULL DEFAULT 'shared',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        INSERT INTO devices (
            id, name, kind, wss_url, device_token, device_token_hash, device_token_preview,
            enabled_packs_json, kids_mode, active_member, device_role, created_at, updated_at
        ) VALUES
            ('dev_adult', 'Loa Phòng Khách', 'gemini_client', '', '', 'hash1', 'fmp_1...1', '["family_hub"]', 0, 'chung', 'shared', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
            ('dev_kid', 'Loa Bé Bo', 'gemini_client', '', '', 'hash2', 'fmp_2...2', '["family_hub"]', 1, 'be_bo', 'child', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
        """
    )
    conn.commit()
    conn.close()

    # Opening Database migrates cleanly and sets sensible defaults
    db = Database(db_path)
    adult = db.get_device("dev_adult")
    kid = db.get_device("dev_kid")
    assert adult is not None and adult["memory_scope"] == "all_family" and adult["memory_allowed_members"] == []
    assert kid is not None and kid["memory_scope"] == "member_and_shared" and kid["memory_allowed_members"] == []

    # 2) GET /api/family/members aggregates defaults + Pack 5 child_profiles + memory/reminder tags
    settings = _make_settings(tmp_path / "portal")
    app = create_app(settings)
    with TestClient(app) as client:
        app.state.db.save_memory("co_ut", "Số điện thoại Cô Út", "0909123456")
        app.state.parental.store.create_child(slug="be_bap", display_name="Bé Bắp", avatar_emoji="👧")
        resp = client.get("/api/family/members", headers=_admin_headers())
        assert resp.status_code == 200
        members = resp.json()["members"]
        for expected in ("chung", "ba", "me", "ong_ba", "be", "co_ut", "be_bap"):
            assert expected in members
