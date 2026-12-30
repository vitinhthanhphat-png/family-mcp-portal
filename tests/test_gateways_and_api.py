# SPDX-License-Identifier: AGPL-3.0-or-later
"""Integration tests for XiaoZhi MCP JSON-RPC, Gemini Live Gateway, Standard /mcp, and Portal API."""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.gateways.xiaozhi_wss import handle_mcp_jsonrpc
from app.main import create_app


def _make_client(
    tmp_path: Path,
    admin_password: str = "",
    api_token: str = "",
    public_base_url: str = "",
) -> TestClient:
    cfg = Settings(
        port=8090,
        data_dir=tmp_path,
        db_path=tmp_path / "api_test.db",
        admin_password=admin_password,
        api_token=api_token,
        public_base_url=public_base_url,
        music_server_url="",
        tz="Asia/Ho_Chi_Minh",
    )
    app = create_app(settings=cfg, start_wss=False)
    return TestClient(app)


def test_portal_crud_gemini_and_standard_mcp(tmp_path: Path):
    with _make_client(tmp_path) as client:
        # 1. Health & Web UI
        h = client.get("/health")
        assert h.status_code == 200 and h.json()["ok"] is True
        assert h.json()["tools"] == 29
        assert client.get("/").status_code == 200

        # 2. Create a Kids Mode Gemini device
        r_dev = client.post(
            "/api/devices",
            json={
                "name": "ES3C40P Bàn học bé Tin",
                "kind": "gemini_client",
                "enabled_packs": ["study_stem", "family_hub", "kids_media"],
                "kids_mode": True,
                "active_member": "be",
            },
        )
        assert r_dev.status_code == 200
        dev = r_dev.json()["device"]
        tok = dev["device_token"]
        assert tok.startswith("fmp_")
        assert dev["device_token_preview"].startswith("fmp_") and "****" in dev["device_token_preview"]
        assert dev["wss_url"] == ""

        # GET /api/devices MUST mask device_token (no plaintext token) and never expose raw wss_url
        r_xz = client.post(
            "/api/devices",
            json={
                "name": "XiaoZhi Phòng Khách",
                "kind": "xiaozhi_wss",
                "wss_url": "wss://api.xiaozhi.me/mcp/?token=super_secret_wss_tok_9999",
            },
        )
        assert r_xz.status_code == 200
        xz_dev = r_xz.json()["device"]
        assert xz_dev["wss_url"] == ""
        assert "super_secret_wss_tok_9999" not in xz_dev["wss_url_masked"]

        listed = client.get("/api/devices")
        assert listed.status_code == 200
        for item in listed.json()["devices"]:
            assert "device_token" not in item
            assert item["device_token_preview"].startswith("fmp_") and "****" in item["device_token_preview"]
            assert item["wss_url"] == ""
            assert "super_secret_wss_tok_9999" not in item["wss_url_masked"]

        # 3. Gemini Bootstrap must enforce Kids Mode (safety prompt + no unsafe tools + Google-valid names)
        boot = client.get("/v1/gemini/bootstrap", headers={"Authorization": f"Bearer {tok}"})
        assert boot.status_code == 200
        bdata = boot.json()
        assert "CHẾ ĐỘ TRẺ EM" in bdata["systemInstruction"]["parts"][0]["text"]
        decls = bdata["tools"][0]["functionDeclarations"]
        names = {d["name"] for d in decls}
        assert "math_solver" in names
        assert "family_memory_delete" not in names  # kids_safe=False filtered out!
        assert "vn_weather" not in names            # vietnam_life pack disabled!
        for n in names:
            assert re.match(r"^[a-zA-Z_][a-zA-Z0-9_]*$", n)

        # 4. Gemini Tool Call execution
        call = client.post(
            "/v1/tools/call",
            headers={"Authorization": f"Bearer {tok}"},
            json={"name": "math_solver", "args": {"expression": "2*x + 4 = 10"}},
        )
        assert call.status_code == 200 and call.json()["ok"] is True
        assert "3" in call.json()["text"]

        # 5. Standard MCP /mcp JSON-RPC 2.0
        init_res = client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {tok}"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
        assert init_res.status_code == 200
        assert init_res.json()["result"]["serverInfo"]["name"] == "family-mcp-portal"

        list_res = client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {tok}"},
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )
        assert list_res.status_code == 200
        assert len(list_res.json()["result"]["tools"]) > 0

        # 6. Sandbox endpoint & Logs
        sb = client.post("/api/tools/test", json={"tool_name": "vn_lunar_calendar", "args": {"date": "2026-02-17"}})
        assert sb.status_code == 200 and sb.json()["ok"] is True
        logs = client.get("/api/logs").json()["logs"]
        assert len(logs) >= 2


def test_xiaozhi_mcp_pagination_and_tool_call(tmp_path: Path):
    with _make_client(tmp_path) as client:
        app = client.app
        dev = app.state.db.create_device(
            name="Robot XiaoZhi Phòng Khách",
            kind="xiaozhi_wss",
            wss_url="wss://api.xiaozhi.me/mcp/?token=demo_secret_token_123456",
            kids_mode=False,
        )
        # 1. initialize advertises tools.listChanged=True
        init_resp = asyncio.run(
            handle_mcp_jsonrpc(
                {"jsonrpc": "2.0", "id": 9, "method": "initialize", "params": {}},
                dev,
                app.state.registry,
                app.state.db,
                app.state.settings,
            )
        )
        assert init_resp is not None
        assert init_resp["result"]["capabilities"]["tools"]["listChanged"] is True

        # 2. Default tools/list returns all 23/23 default-pack tools in a single frame (< 65536 UTF-8 bytes)
        resp = asyncio.run(
            handle_mcp_jsonrpc(
                {"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}},
                dev,
                app.state.registry,
                app.state.db,
                app.state.settings,
            )
        )
        assert resp is not None
        raw_bytes = len(json.dumps(resp, ensure_ascii=False).encode("utf-8"))
        assert raw_bytes < 65536
        assert "nextCursor" not in resp["result"]
        assert len(resp["result"]["tools"]) == 23

        # 3. Explicit small max_bytes pagination still works cleanly when requested
        seen_tools: list[str] = []
        cursor = None
        for _ in range(10):
            page, cursor = app.state.registry.paginate_mcp_tools(
                enabled_packs=dev["enabled_packs"],
                kids_mode=False,
                cursor=cursor,
                max_bytes=7500,
            )
            assert len(json.dumps({"tools": page}, ensure_ascii=False).encode("utf-8")) < 8000
            seen_tools.extend(t["name"] for t in page)
            if not cursor:
                break
        assert len(seen_tools) == 23

        # 4. Toggling kids_mode or enabled_packs pushes notifications/tools/list_changed over active WSS
        sent_frames: list[str] = []

        class _FakeWs:
            async def send(self, data: str) -> None:
                sent_frames.append(data)

        app.state.wss_mgr._sockets[dev["id"]] = _FakeWs()
        app.state.wss_mgr._envelope_mode[dev["id"]] = "mcp"
        app.state.wss_mgr._session_ids[dev["id"]] = "sess_1"

        r_patch = client.patch(f"/api/devices/{dev['id']}", json={"kids_mode": True})
        assert r_patch.status_code == 200
        assert len(sent_frames) == 1
        frame_obj = json.loads(sent_frames[0])
        assert frame_obj["type"] == "mcp"
        assert frame_obj["session_id"] == "sess_1"
        assert frame_obj["payload"]["method"] == "notifications/tools/list_changed"

        # 5. Call tool via XiaoZhi JSON-RPC
        call_resp = asyncio.run(
            handle_mcp_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {"name": "vn_life_utils", "arguments": {"action": "plate", "code": "43"}},
                },
                dev,
                app.state.registry,
                app.state.db,
                app.state.settings,
            )
        )
        assert call_resp is not None
        assert call_resp["result"]["isError"] is False
        assert "Đà Nẵng" in call_resp["result"]["content"][0]["text"]


def test_admin_password_guard_for_internet_mode(tmp_path: Path):
    with _make_client(
        tmp_path,
        admin_password="SuperSecretFamily2026!",
        api_token="global_tok",
        public_base_url="https://mcp.test.local",
    ) as client:
        # Protected mode /health returns minimal payload without version/tool telemetry
        h = client.get("/health")
        assert h.status_code == 200 and h.json() == {"ok": True}
        # Unauthenticated portal API blocked
        assert client.get("/api/overview").status_code == 401
        # Valid X-Admin-Password passes
        ok = client.get("/api/overview", headers={"X-Admin-Password": "SuperSecretFamily2026!"})
        assert ok.status_code == 200 and ok.json()["admin_protected"] is True
        # Unauthenticated Gemini bootstrap blocked in protected mode
        assert client.get("/v1/gemini/bootstrap").status_code == 401
        # Valid global API token passes
        ok_gem = client.get("/v1/gemini/bootstrap", headers={"Authorization": "Bearer global_tok"})
        assert ok_gem.status_code == 200
