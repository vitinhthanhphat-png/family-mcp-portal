# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for Telegram Long-Polling security (SEC-25), Parental REST API, static Web UI XSS/CSP & Docker (SEC-26)."""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import re
from pathlib import Path
from typing import Any

import httpx
import yaml
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.parental.notifications.telegram import TelegramParentBot
from app.security import redact_secrets

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_client(tmp_path: Path, **overrides: Any) -> TestClient:
    tmp_path.mkdir(parents=True, exist_ok=True)
    cfg = Settings(
        port=8090,
        data_dir=tmp_path,
        db_path=tmp_path / "tg_api.db",
        admin_password=overrides.pop("admin_password", ""),
        api_token=overrides.pop("api_token", ""),
        public_base_url=overrides.pop("public_base_url", ""),
        music_server_url="",
        tz="Asia/Ho_Chi_Minh",
        **overrides,
    )
    app = create_app(settings=cfg, start_wss=False)
    return TestClient(app)


def test_sec25_telegram_fail_closed_allowlist_replay_and_daily_report(tmp_path: Path):
    # 1. Fail-closed: token set without allowed_chat_ids -> refuses to start
    with _make_client(
        tmp_path / "failclosed",
        telegram_bot_token="123456789:AAFakeTelegramBotToken_1234567890abcdef",
        telegram_allowed_chat_ids=(),
    ) as client:
        tg = client.app.state.parental.telegram
        assert tg.public_status()["misconfigured"] is True
        assert tg.is_ready() is False
        asyncio.run(tg.start())
        assert tg.public_status()["running"] is False

    # 2. Authorized private chat vs stranger vs group chat + atomic double-click replay
    tg_calls: list[tuple[str, dict[str, Any]]] = []

    def _tg_handler(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        body = json.loads(request.content.decode("utf-8")) if request.content else {}
        tg_calls.append((method, body))
        if method == "sendMessage":
            return httpx.Response(200, json={"ok": True, "result": {"message_id": 777}})
        return httpx.Response(200, json={"ok": True, "result": True})

    with _make_client(
        tmp_path / "active",
        telegram_bot_token="123456789:AAFakeTelegramBotToken_1234567890abcdef",
        telegram_allowed_chat_ids=(10001,),
    ) as client:
        svc = client.app.state.parental
        svc.telegram = TelegramParentBot(
            client.app.state.settings, client.app.state.db, transport=httpx.MockTransport(_tg_handler)
        )
        svc.telegram.bind_service(svc)

        ch = svc.store.create_child(slug="be_bo", display_name="Bé Bo")
        req_res = asyncio.run(
            svc.create_approval_request(child_id=ch["id"], requested_minutes=15, reason="Xong bài tập")
        )
        req_id = req_res["request"]["id"]
        assert req_res["telegram_notified"] is True

        # Stranger private chat -> silently rejected, 0 DB mutation
        r_stranger = asyncio.run(
            svc.telegram.process_update(
                {
                    "callback_query": {
                        "id": "cb1",
                        "from": {"id": 99999},
                        "message": {"message_id": 777, "chat": {"id": 99999, "type": "private"}},
                        "data": f"apr:{req_id}:30",
                    }
                }
            )
        )
        assert r_stranger["authorized"] is False
        assert svc.store.get_time_request(req_id)["status"] == "pending"

        # Group chat even with parent user_id -> blocked (private chats ONLY, SEC-25)
        r_group = asyncio.run(
            svc.telegram.process_update(
                {
                    "message": {
                        "message_id": 10,
                        "from": {"id": 10001},
                        "chat": {"id": -500123, "type": "group"},
                        "text": "/unlock be_bo 60",
                    }
                }
            )
        )
        assert r_group["authorized"] is False

        # Authorized parent clicks [+15 phút] -> succeeds ONCE
        r_ok = asyncio.run(
            svc.telegram.process_update(
                {
                    "callback_query": {
                        "id": "cb2",
                        "from": {"id": 10001},
                        "message": {"message_id": 777, "chat": {"id": 10001, "type": "private"}},
                        "data": f"apr:{req_id}:15",
                    }
                }
            )
        )
        assert r_ok["handled"] is True and r_ok["result"]["ok"] is True

        # Double-click replay of same callback -> conflict, MUST NOT double-grant +15m!
        r_dup = asyncio.run(
            svc.telegram.process_update(
                {
                    "callback_query": {
                        "id": "cb3",
                        "from": {"id": 10001},
                        "message": {"message_id": 777, "chat": {"id": 10001, "type": "private"}},
                        "data": f"apr:{req_id}:15",
                    }
                }
            )
        )
        assert r_dup["result"]["ok"] is False and r_dup["result"]["conflict"] is True

        # Same request decided on Web UI now returns HTTP 409 Conflict
        r_web_dup = client.post(f"/api/parental/requests/{req_id}/decide", json={"decision": "approve", "approved_minutes": 15})
        assert r_web_dup.status_code == 409

        # Daily 21:00 VN report is idempotent (sent once per local day)
        t_2105_vn = dt.datetime(2026, 12, 28, 14, 5, tzinfo=dt.timezone.utc)
        assert asyncio.run(svc.send_daily_report_if_due(now_utc=t_2105_vn)) is True
        assert asyncio.run(svc.send_daily_report_if_due(now_utc=t_2105_vn)) is False

        # Secret redaction scrubs Telegram bot tokens & fmp_ag_ tokens
        assert "AAFakeTelegramBotToken" not in redact_secrets(
            "https://api.telegram.org/bot123456789:AAFakeTelegramBotToken_1234567890abcdef/getUpdates"
        )
        assert "secret_xyz" not in redact_secrets("Authorization: Bearer fmp_ag_secret_xyz12345")


def test_parental_api_crud_csrf_auth_and_pairing_code(tmp_path: Path):
    with _make_client(tmp_path, admin_password="ParentSecret2026!") as client:
        # Unauthenticated blocked
        assert client.get("/api/parental/overview").status_code == 401
        # Cross-site CSRF blocked even with header
        r_csrf = client.post(
            "/api/parental/children",
            headers={"X-Admin-Password": "ParentSecret2026!", "Sec-Fetch-Site": "cross-site"},
            json={"slug": "be_bo", "display_name": "Bé Bo"},
        )
        assert r_csrf.status_code == 403

        hdrs = {"X-Admin-Password": "ParentSecret2026!"}
        r_ch = client.post("/api/parental/children", headers=hdrs, json={"slug": "be_bo", "display_name": "Bé Bo"})
        assert r_ch.status_code == 200
        ch_id = r_ch.json()["child"]["id"]

        # Reject non-RFC1918 ADB TV IP via API (SEC-21)
        r_bad_adb = client.post(
            "/api/parental/endpoints",
            headers=hdrs,
            json={"child_id": ch_id, "name": "Bad TV", "platform": "android_tv_adb", "lan_ip": "8.8.8.8", "adb_port": 5555},
        )
        assert r_bad_adb.status_code == 400

        # Create valid Windows agent endpoint & issue 8-char pairing code (stored hashed in SQLite)
        r_ep = client.post(
            "/api/parental/endpoints",
            headers=hdrs,
            json={"child_id": ch_id, "name": "PC Học tập", "platform": "windows_agent", "enforce_tier": "agent"},
        )
        assert r_ep.status_code == 200
        ep_id = r_ep.json()["endpoint"]["id"]

        r_pair = client.post(f"/api/parental/endpoints/{ep_id}/pair-code", headers=hdrs)
        assert r_pair.status_code == 200
        code = r_pair.json()["pairing_code"]
        assert re.match(r"^[23456789ABCDEFGHJKMNPQRSTVWXYZ]{4}-[23456789ABCDEFGHJKMNPQRSTVWXYZ]{4}$", code)
        raw_clean = code.replace("-", "")
        with client.app.state.db.transaction() as cur:
            stored_hashes = [r[0] for r in cur.execute("SELECT code_hash FROM agent_pairing_codes").fetchall()]
        assert raw_clean not in stored_hashes and len(stored_hashes) == 1

        # 1-tap mode toggle + bonus
        r_mode = client.post(f"/api/parental/children/{ch_id}/mode", headers=hdrs, json={"mode": "study"})
        assert r_mode.status_code == 200 and r_mode.json()["evaluation"]["effective_mode"] == "study"
        r_bonus = client.post(f"/api/parental/children/{ch_id}/bonus", headers=hdrs, json={"minutes": 15})
        assert r_bonus.status_code == 200 and r_bonus.json()["total_bonus_today"] == 15


def test_sec03_sec12_sec26_modular_web_static_and_docker_compose_hardening(tmp_path: Path):
    # 1. Recursive static XSS/CSP audit across ALL app/web/**/*.{html,js,css}
    web_root = REPO_ROOT / "app" / "web"
    static_files = list((web_root / "static").glob("*.js"))
    assert len(static_files) >= 6
    for path in [web_root / "index.html", *static_files]:
        text = path.read_text(encoding="utf-8")
        for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "localStorage", "sessionStorage", "eval("):
            assert forbidden not in text, f"Forbidden {forbidden} found in {path.name}"
        assert ".style." not in text and "setAttribute('style'" not in text and 'setAttribute("style"' not in text
        if path.suffix == ".html":
            assert re.search(r"\bon(?:click|change|input|error|load|submit)\s*=", text, re.I) is None
            assert re.search(r"\sstyle\s*=", text, re.I) is None
            assert text.count('nonce="__CSP_NONCE__"') == 2

    # 2. Static mount serves /static/app.js with nosniff & blocks path traversal
    with _make_client(tmp_path) as client:
        r_js = client.get("/static/app.js")
        assert r_js.status_code == 200
        assert r_js.headers.get("x-content-type-options") == "nosniff"
        assert client.get("/static/../../app/db.py").status_code in (400, 404)

    # 3. Docker Compose hardening audit (SEC-15 & SEC-26)
    compose = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    portal_svc = compose["services"]["family-mcp-portal"]
    assert "ALL" in portal_svc["cap_drop"]
    assert "no-new-privileges:true" in portal_svc["security_opt"]
    assert portal_svc.get("read_only") is True
    assert int(portal_svc["pids_limit"]) <= 128
    assert all("./data:/data" != str(v) for v in portal_svc["volumes"])  # isolated from ./data/adguard

    music_svc = compose["services"]["music-server"]
    assert "ALL" in music_svc["cap_drop"]
    assert "no-new-privileges:true" in music_svc["security_opt"]
    assert int(music_svc["pids_limit"]) <= 128

    ag_svc = compose["services"]["adguard-home"]
    assert ag_svc["profiles"] == ["parental"]
    assert not ag_svc.get("privileged", False)
    assert ag_svc.get("network_mode") != "host"
    assert ag_svc.get("read_only") is True
    assert "ALL" in ag_svc["cap_drop"]
    assert "no-new-privileges:true" in ag_svc["security_opt"]
    # Patched against CVE-2026-32136 (CVSS 9.8 h2c auth bypass fixed in v0.107.73+)
    m_ag = re.search(r"adguard/adguardhome:v(\d+)\.(\d+)\.(\d+)", str(ag_svc["image"]))
    assert m_ag is not None, f"Unexpected AdGuard image: {ag_svc['image']}"
    assert tuple(int(g) for g in m_ag.groups()) >= (0, 107, 73)
    ports_str = " ".join(str(p) for p in ag_svc["ports"])
    assert "127.0.0.1}:53:53" in ports_str  # safe VPS default, not 0.0.0.0:53
    assert "127.0.0.1}:${ADGUARD_ADMIN_PORT:-3080}:3000" in ports_str
