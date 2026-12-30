# SPDX-License-Identifier: AGPL-3.0-or-later
"""Wave 3 OWASP 2025 security hardening regression suite (CRIT-01, HIGH-01..06, MED-01..09, LOW-02..05)."""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import hmac
import json
import logging
import re
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.config import Settings
from app.core.plugin_base import ToolContext
from app.core.registry import PluginRegistry
from app.db import Database
from app.gateways.xiaozhi_wss import handle_mcp_jsonrpc
from app.main import _RedactingLogFilter, create_app
from app.parental.adapters.adb_tv import parse_adb_probe_output
from app.parental.adapters.adguard import AdGuardHomeAdapter
from app.parental.adapters.ios_profile import build_doh_server_url
from app.parental.notifications.telegram import TelegramParentBot
from app.parental.policy_engine import evaluate_child_policy
from app.parental.service import ParentalService
from app.plugins import register_all_packs
from app.plugins.pack5_parental_control import _is_voice_gateway
from app.security import (
    compute_totp_code,
    decrypt_stored_secret,
    encrypt_stored_secret,
    redact_secrets,
    validate_outbound_url,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    tmp_path.mkdir(parents=True, exist_ok=True)
    return Settings(
        port=8090,
        data_dir=tmp_path,
        db_path=tmp_path / "wave3.db",
        admin_password=overrides.pop("admin_password", ""),
        api_token=overrides.pop("api_token", ""),
        public_base_url=overrides.pop("public_base_url", ""),
        music_server_url=overrides.pop("music_server_url", ""),
        tz="Asia/Ho_Chi_Minh",
        **overrides,
    )


def _make_stream_resp(payload: Any, status_code: int = 200):
    raw = payload if isinstance(payload, bytes) else json.dumps(payload, ensure_ascii=False).encode("utf-8")

    class _Resp:
        def __init__(self) -> None:
            self.status_code = status_code
            self.headers = {"content-type": "application/json", "content-length": str(len(raw))}

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args: Any):
            return False

        async def aiter_bytes(self, chunk_size: int = 16384):
            for i in range(0, len(raw), max(1, chunk_size)):
                yield raw[i : i + chunk_size]

    return _Resp()


# =============================================================================
# CRIT-01: Policy Precedence, Monotonic Tier-1 Voice Enforcement & Stateful Undo
# =============================================================================
def test_crit01_policy_precedence_monotonic_voice_and_stateful_undo(tmp_path: Path):
    # 1. manual_mode="study" MUST NOT override bedtime or quota_exceeded
    bedtime_sch = [
        {
            "label": "Giờ ngủ",
            "kind": "bedtime",
            "days_mask": "1,2,3,4,5,6,7",
            "start_hhmm": "21:30",
            "end_hhmm": "06:30",
            "action": "block_all",
            "enabled": True,
        }
    ]
    ev_bed = evaluate_child_policy(
        child={"id": "chd_1", "is_paused": False, "manual_mode": "study"},
        policy={"daily_limit_minutes": 60, "weekend_limit_minutes": 120, "school_days_mask": "1,2,3,4,5"},
        schedules=bedtime_sch,
        used_seconds=300,
        now_utc=dt.datetime(2026, 12, 28, 15, 0, tzinfo=dt.timezone.utc),  # 22:00 VN
    )
    assert ev_bed.effective_mode == "sleep"
    assert ev_bed.network_action == "block_all"

    ev_quota = evaluate_child_policy(
        child={"id": "chd_1", "is_paused": False, "manual_mode": "study"},
        policy={"daily_limit_minutes": 60, "weekend_limit_minutes": 120, "school_days_mask": "1,2,3,4,5"},
        schedules=[],
        used_seconds=3600,
        now_utc=dt.datetime(2026, 12, 28, 10, 0, tzinfo=dt.timezone.utc),
    )
    assert ev_quota.effective_mode == "quota_exceeded"
    assert ev_quota.network_action == "block_entertainment"

    # 2. Monotonic Tier-1 voice enforcement + stateful single-use Undo
    tg_sent: list[tuple[str, dict[str, Any]]] = []

    def _tg_handler(request: httpx.Request) -> httpx.Response:
        method = request.url.path.rsplit("/", 1)[-1]
        body = json.loads(request.content.decode("utf-8")) if request.content else {}
        tg_sent.append((method, body))
        if method == "sendMessage":
            return httpx.Response(200, json={"ok": True, "result": {"message_id": 888}})
        return httpx.Response(200, json={"ok": True, "result": True})

    cfg = _make_settings(
        tmp_path / "crit01",
        telegram_bot_token="123456789:AAFakeCrit01BotToken_1234567890abcd-",
        telegram_allowed_chat_ids=(10001,),
    )
    app = create_app(settings=cfg, start_wss=False)
    with TestClient(app) as client:
        svc: ParentalService = app.state.parental
        svc.telegram = TelegramParentBot(cfg, app.state.db, transport=httpx.MockTransport(_tg_handler))
        svc.telegram.bind_service(svc)

        pol = svc.store.create_policy(name="ScheduleFree", schedules=[])
        ch = svc.store.create_child(slug="be_bo", display_name="Bé Bo", active_policy_id=pol["id"])

        r_sh = client.post(
            "/api/devices",
            json={
                "name": "Loa Phòng khách",
                "kind": "xiaozhi_wss",
                "wss_url": "wss://api.xiaozhi.me/mcp/?token=shared_crit01_secret",
                "enabled_packs": ["parental_control"],
                "kids_mode": False,
                "device_role": "shared",
            },
        )
        assert r_sh.status_code == 200
        sh_dev = app.state.db.get_device(r_sh.json()["device"]["id"])
        assert sh_dev is not None

        # Parent puts child into indefinite hard lock from portal
        asyncio.run(svc.set_child_mode(ch["id"], mode="locked", actor="portal"))
        assert svc.evaluate_child(ch["id"]).effective_mode == "locked"

        # Attack A: Tier-1 voice `study_mode_on` CANNOT downgrade `locked` -> `study`
        r_downgrade = asyncio.run(
            handle_mcp_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "parental_control_device",
                        "arguments": {"action": "study_mode_on", "target": "be_bo"},
                    },
                },
                sh_dev,
                app.state.registry,
                app.state.db,
                cfg,
                parental=svc,
            )
        )
        assert r_downgrade is not None and r_downgrade["result"]["isError"] is True
        assert svc.evaluate_child(ch["id"]).effective_mode == "locked"

        # Attack B: Tier-1 voice `lock_now` with duration_minutes=1 CANNOT shorten indefinite lock
        r_shorten = asyncio.run(
            handle_mcp_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "parental_control_device",
                        "arguments": {"action": "lock_now", "target": "be_bo", "duration_minutes": 1},
                    },
                },
                sh_dev,
                app.state.registry,
                app.state.db,
                cfg,
                parental=svc,
            )
        )
        assert r_shorten is not None and r_shorten["result"]["isError"] is True
        reloaded = svc.store.get_child(ch["id"])
        assert reloaded is not None and reloaded["is_paused"] is True and reloaded["pause_until"] == ""

        # Stateful single-use Undo: child starts in `study`, shared speaker upgrades to `locked` -> Undo restores `study`!
        asyncio.run(svc.set_child_mode(ch["id"], mode="study", actor="portal"))
        assert svc.evaluate_child(ch["id"]).effective_mode == "study"

        tg_sent.clear()
        r_upgrade = asyncio.run(
            handle_mcp_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "parental_control_device",
                        "arguments": {"action": "lock_now", "target": "be_bo"},
                    },
                },
                sh_dev,
                app.state.registry,
                app.state.db,
                cfg,
                parental=svc,
            )
        )
        assert r_upgrade is not None and r_upgrade["result"]["isError"] is False
        assert svc.evaluate_child(ch["id"]).effective_mode == "locked"

        send_msgs = [b for m, b in tg_sent if m == "sendMessage"]
        assert len(send_msgs) == 1
        cb_data = send_msgs[0]["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
        assert cb_data.startswith("undo:")
        assert cb_data != f"undo:{ch['id']}"  # MUST be a single-use token, NOT raw child_id!

        # Clicking Undo once restores EXACT previous `study` state (NOT blindly clearing to free!)
        r_undo1 = asyncio.run(
            svc.telegram.process_update(
                {
                    "callback_query": {
                        "id": "cb_undo_1",
                        "from": {"id": 10001},
                        "message": {"message_id": 888, "chat": {"id": 10001, "type": "private"}},
                        "data": cb_data,
                    }
                }
            )
        )
        assert r_undo1["handled"] is True and r_undo1["result"]["ok"] is True
        assert svc.evaluate_child(ch["id"]).effective_mode == "study"

        # Replaying the exact same Undo token MUST fail cleanly without crashing or changing state
        asyncio.run(svc.set_child_mode(ch["id"], mode="locked", actor="portal"))
        r_undo2 = asyncio.run(
            svc.telegram.process_update(
                {
                    "callback_query": {
                        "id": "cb_undo_2",
                        "from": {"id": 10001},
                        "message": {"message_id": 888, "chat": {"id": 10001, "type": "private"}},
                        "data": cb_data,
                    }
                }
            )
        )
        assert r_undo2["handled"] is True and r_undo2["result"]["ok"] is False
        assert svc.evaluate_child(ch["id"]).effective_mode == "locked"


# =============================================================================
# HIGH-01 & HIGH-04: Log Redaction, httpx Level, Music Key Isolation & Audio SSRF
# =============================================================================
def test_high01_high04_log_redaction_music_and_radio_ssrf(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # 1. httpx & httpcore loggers silenced to >= WARNING
    assert logging.getLogger("httpx").level >= logging.WARNING
    assert logging.getLogger("httpcore").level >= logging.WARNING

    # 2. Bot token ending in '-' or '_' AND /k/<bridge_key> redacted by both redact_secrets & _RedactingLogFilter
    bot_url = "https://api.telegram.org/bot123456789:AAFakeBotTokenWithDashAtEnd1234-/getUpdates"
    music_url = "https://music.example.com/k/secret_bridge_xyz/stream.mp3?id=abc"
    assert "AAFakeBotTokenWithDashAtEnd1234-" not in redact_secrets(bot_url)
    assert "secret_bridge_xyz" not in redact_secrets(music_url)

    flt = _RedactingLogFilter()
    rec = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname="",
        lineno=1,
        msg="Upstream call %s -> %s",
        args=(bot_url, music_url),
        exc_info=None,
    )
    assert flt.filter(rec) is True
    rendered = rec.getMessage()
    assert "AAFakeBotTokenWithDashAtEnd1234-" not in rendered
    assert "secret_bridge_xyz" not in rendered
    assert "/k/***" in rendered

    # 3. IPv6 NAT64 / 6to4 / Teredo SSRF blocks
    for bad_v6 in (
        "https://[64:ff9b::169.254.169.254]/latest/meta-data/",
        "https://[2002:7f00:0001::1]/admin",
        "https://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/secret",
    ):
        with pytest.raises(ValueError):
            validate_outbound_url(bad_v6)

    # 4. Pack 4: music_play redacts /k/<key> in text while preserving playable device_action;
    #    music_search omits /k/<key>; radio_play blocks SSRF URLs and strips malicious stations!
    music_base = "https://music.example.com/k/super_secret_bridge_999"
    cfg = _make_settings(tmp_path / "pack4", music_server_url=music_base)
    db = Database(cfg.db_path)
    reg = PluginRegistry()
    register_all_packs(reg)
    ctx = ToolContext(db=db, settings=cfg)

    mode_switch = {"radio_mode": "loopback"}

    class _FakeHttp:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args: Any):
            return False

        def stream(self, method: str, url: str, params: dict[str, Any] | None = None, **kwargs: Any):
            if url.endswith("/stream_pcm"):
                return _make_stream_resp(
                    {
                        "title": "Con Cò Bé Bé",
                        "artist": "Xuân Mai",
                        "id": "vid_01",
                        "audio_url": f"{music_base}/stream.mp3?id=vid_01",
                    }
                )
            if url.endswith("/search"):
                return _make_stream_resp([{"id": "vid_01", "title": "Bài 1", "channel": "Kênh A"}])
            if url.endswith("/radio"):
                if mode_switch["radio_mode"] == "loopback":
                    return _make_stream_resp([{"name": "Evil Local", "url": "http://127.0.0.1/admin"}])
                if mode_switch["radio_mode"] == "metadata":
                    return _make_stream_resp(
                        [{"name": "AWS Meta", "url": "http://169.254.169.254/latest/meta-data/"}]
                    )
                return _make_stream_resp(
                    [
                        {"name": "VOV1", "url": "https://stream.example.com/vov1.mp3"},
                        {"name": "Evil Meta", "url": "http://169.254.169.254/latest/meta-data/"},
                        {"name": "Evil Loopback", "url": "http://127.0.0.1:8090/api/overview"},
                    ]
                )
            return _make_stream_resp({}, status_code=404)

    monkeypatch.setattr(httpx, "AsyncClient", _FakeHttp)

    play = asyncio.run(reg.execute("music_play", {"song": "Con Cò Bé Bé"}, ctx))
    assert play.ok is True
    assert "super_secret_bridge_999" not in play.text
    assert "/k/***" in play.text
    assert play.device_action is not None
    assert play.device_action["url"] == f"{music_base}/stream.mp3?id=vid_01"

    srch = asyncio.run(reg.execute("music_search", {"query": "nhạc thiếu nhi"}, ctx))
    assert srch.ok is True
    assert "super_secret_bridge_999" not in json.dumps(srch.data)
    assert "audio_url" not in srch.data["items"][0]

    # radio_play rejects 127.0.0.1 & 169.254.169.254
    mode_switch["radio_mode"] = "loopback"
    r_loop = asyncio.run(reg.execute("radio_play", {"query": "vov"}, ctx))
    assert r_loop.ok is False and r_loop.device_action is None

    mode_switch["radio_mode"] = "metadata"
    r_meta = asyncio.run(reg.execute("radio_play", {"query": "vov"}, ctx))
    assert r_meta.ok is False and r_meta.device_action is None

    # radio_play strips malicious URLs from data["stations"] when mixed with a safe station
    mode_switch["radio_mode"] = "mixed"
    r_mix = asyncio.run(reg.execute("radio_play", {"query": "vov"}, ctx))
    assert r_mix.ok is True
    stations = r_mix.data["stations"]
    assert len(stations) == 1
    assert stations[0]["name"] == "VOV1"
    assert "169.254.169.254" not in json.dumps(r_mix.data)
    assert "127.0.0.1" not in json.dumps(r_mix.data)
    db.close()


# =============================================================================
# HIGH-02 & HIGH-06 & MED-09: usage_delta seq/boot_id, WS 4429, cmd_hmac, supervisor
# =============================================================================
def test_high02_high06_agent_ws_usage_integrity_rate_limit_cmd_hmac_and_supervisor(tmp_path: Path):
    # 1. supervisor.py passes --ws-max-size
    sup_src = (REPO_ROOT / "supervisor.py").read_text(encoding="utf-8")
    assert "--ws-max-size" in sup_src

    admin_secret = f"Adm_{secrets.token_hex(8)}!"
    cfg = _make_settings(tmp_path / "ws_w3", admin_password=admin_secret, trust_proxy_headers=True)
    app = create_app(settings=cfg, start_wss=False)
    admin_hdr = {"X-Admin-Password": admin_secret}

    with TestClient(app, client=("127.0.0.1", 50200)) as client:
        pol = app.state.parental.store.create_policy(
            name="QuotaTest", daily_limit_minutes=60, weekend_limit_minutes=60, schedules=[]
        )
        ch = app.state.parental.store.create_child(slug="be_ws", display_name="Bé WS", active_policy_id=pol["id"])
        ep = app.state.parental.store.create_endpoint(
            child_id=ch["id"], name="PC Bé WS", platform="windows_agent", enforce_tier="agent"
        )
        pair_info = app.state.parental.store.create_pairing_code(ep["id"])
        r_pair = client.post("/api/agent/pair", json={"pairing_code": pair_info["pairing_code"]})
        assert r_pair.status_code == 200
        ag_tok = r_pair.json()["agent_token"]
        tok_hash = hashlib.sha256(ag_tok.encode("utf-8")).hexdigest()

        # 2. /ws/agent handshake rate-limiting: repeated auth failures from attacker IP trigger 4429
        attacker_hdr = {"X-Forwarded-For": "203.0.113.88", "Authorization": "Bearer fmp_ag_invalid_token_1234567890"}
        for _ in range(10):
            with pytest.raises(WebSocketDisconnect) as exc_fail:
                with client.websocket_connect("/ws/agent", headers=attacker_hdr):
                    pass
            assert exc_fail.value.code == 4401

        with pytest.raises(WebSocketDisconnect) as exc_rl:
            with client.websocket_connect(
                "/ws/agent",
                headers={"X-Forwarded-For": "203.0.113.88", "Authorization": f"Bearer {ag_tok}"},
            ):
                pass
        assert exc_rl.value.code == 4429

        # 3. Clean IP connects: test seq=0 rejected, huge seq jump rejected, boot_id reboot counted, cmd_hmac verified
        legit_hdr = {"X-Forwarded-For": "198.51.100.22", "Authorization": f"Bearer {ag_tok}"}
        with client.websocket_connect("/ws/agent", headers=legit_hdr) as ws:
            ws.send_json({"v": 1, "id": "h1", "type": "hello", "payload": {"boot_id": "boot-aaa"}})
            assert ws.receive_json()["type"] == "hello_ack"
            assert ws.receive_json()["type"] == "policy_sync"

            # seq=0 MUST be rejected
            ws.send_json(
                {
                    "v": 1,
                    "id": "u0",
                    "type": "usage_delta",
                    "payload": {"seq": 0, "window_sec": 60, "active_delta_sec": 60},
                }
            )
            err0 = ws.receive_json()
            assert err0["type"] == "error" and err0["payload"]["code"] == "invalid_usage_delta"

            # Normal seq=1 on boot-aaa -> accepted (60s)
            ws.send_json(
                {
                    "v": 1,
                    "id": "u1",
                    "type": "usage_delta",
                    "payload": {"seq": 1, "window_sec": 60, "active_delta_sec": 60},
                }
            )
            ack1 = ws.receive_json()
            assert ack1["type"] == "usage_ack"
            assert ack1["payload"]["deduplicated"] is False
            assert ack1["payload"]["total_child_used_sec"] == 60

            # Huge seq poisoning jump (+5000) MUST be rejected
            ws.send_json(
                {
                    "v": 1,
                    "id": "ujump",
                    "type": "usage_delta",
                    "payload": {"seq": 5000, "window_sec": 60, "active_delta_sec": 60},
                }
            )
            err_jump = ws.receive_json()
            assert err_jump["type"] == "error" and err_jump["payload"]["code"] == "usage_delta_rejected"

            # Reboot mid-day (new boot_id="boot-bbb", seq restarts at 1) -> MUST count (+120s -> 180s total)!
            ws.send_json(
                {
                    "v": 1,
                    "id": "ureboot",
                    "type": "usage_delta",
                    "payload": {"seq": 1, "boot_id": "boot-bbb", "window_sec": 120, "active_delta_sec": 120},
                }
            )
            ack_reb = ws.receive_json()
            assert ack_reb["type"] == "usage_ack"
            assert ack_reb["payload"]["deduplicated"] is False
            assert ack_reb["payload"]["total_child_used_sec"] == 180

            # Replaying seq=1 on SAME boot-bbb deduplicates cleanly (stays 180s)
            ws.send_json(
                {
                    "v": 1,
                    "id": "ureboot_dup",
                    "type": "usage_delta",
                    "payload": {"seq": 1, "boot_id": "boot-bbb", "window_sec": 120, "active_delta_sec": 120},
                }
            )
            ack_dup = ws.receive_json()
            assert ack_dup["type"] == "usage_ack" and ack_dup["payload"]["deduplicated"] is True
            assert ack_dup["payload"]["total_child_used_sec"] == 180

            # Admin command frame includes valid cmd_hmac = HMAC-SHA256(token_hash, canonical_json)
            r_cmd = client.post(
                f"/api/parental/endpoints/{ep['id']}/command",
                headers=admin_hdr,
                json={"action": "lock_now", "params": {"reason": "Giờ đi ngủ"}},
            )
            assert r_cmd.status_code == 200 and r_cmd.json()["delivered"] is True
            cmd_frame = ws.receive_json()
            assert cmd_frame["type"] == "command"
            payload_copy = dict(cmd_frame["payload"])
            got_hmac = payload_copy.pop("cmd_hmac", "")
            assert len(got_hmac) == 64
            canon = json.dumps(payload_copy, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            exp_hmac = hmac.new(tok_hash.encode("utf-8"), canon, hashlib.sha256).hexdigest()
            assert hmac.compare_digest(got_hmac, exp_hmac)


# =============================================================================
# HIGH-03: Zero ReDoS in ADB dumpsys focus parser
# =============================================================================
def test_high03_adb_focus_parser_linear_no_redos():
    evil_focus = "  mCurrentFocus=" + ("a." * 32768) + "no_slash_at_all\n"
    t0 = time.perf_counter()
    parsed = parse_adb_probe_output("mWakefulness=Awake", evil_focus)
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.1, f"Parser took too long ({elapsed:.3f}s) — possible ReDoS!"
    assert parsed["awake"] is True
    assert parsed["foreground_package"] == ""

    # SystemUI fallback still works cleanly
    sysui_out = "  mCurrentFocus=Window{99 u0 com.android.systemui/com.android.systemui.StatusBar}\n"
    parsed_ui = parse_adb_probe_output("mWakefulness=Awake", sysui_out)
    assert parsed_ui["foreground_package"] == "com.android.systemui"


# =============================================================================
# HIGH-05 & MED-09 & LOW-02: award_points, target="all", MFA-fatigue & service validation
# =============================================================================
def test_high05_voice_award_points_bulk_unlock_and_mfa_fatigue(tmp_path: Path):
    cfg = _make_settings(tmp_path / "high05")
    app = create_app(settings=cfg, start_wss=False)
    with TestClient(app) as client:
        svc: ParentalService = app.state.parental
        pol = svc.store.create_policy(name="P5", schedules=[])
        ch1 = svc.store.create_child(slug="be_bo", display_name="Bé Bo", active_policy_id=pol["id"])
        svc.store.create_child(slug="be_na", display_name="Bé Na", active_policy_id=pol["id"])

        r_sh = client.post(
            "/api/devices",
            json={
                "name": "Loa Dùng Chung",
                "kind": "xiaozhi_wss",
                "wss_url": "wss://api.xiaozhi.me/mcp/?token=sh_h05_secret",
                "enabled_packs": ["parental_control"],
                "kids_mode": False,
                "device_role": "shared",
            },
        )
        sh_dev = app.state.db.get_device(r_sh.json()["device"]["id"])
        assert sh_dev is not None

        # 1. award_points blocked on unverified shared speaker
        r_pts = asyncio.run(
            handle_mcp_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "parental_grant_time",
                        "arguments": {"action": "award_points", "child_slug": "be_bo", "amount": 50},
                    },
                },
                sh_dev,
                app.state.registry,
                app.state.db,
                cfg,
                parental=svc,
            )
        )
        assert r_pts is not None and r_pts["result"]["isError"] is True
        assert svc.store.get_child(ch1["id"])["reward_points"] == 0

        # 2. target="all" blocked on unverified Tier-2 voice unlock
        r_all = asyncio.run(
            handle_mcp_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "parental_control_device",
                        "arguments": {"action": "unlock_temp", "target": "all", "duration_minutes": 30},
                    },
                },
                sh_dev,
                app.state.registry,
                app.state.db,
                cfg,
                parental=svc,
            )
        )
        assert r_all is not None and r_all["result"]["isError"] is True
        assert len(svc.store.list_time_requests(status_filter="pending")) == 0

        # 3. MFA-fatigue rapid Tier-2 voice unlock is rate-limited (2nd call blocked!)
        r_u1 = asyncio.run(
            handle_mcp_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "parental_control_device",
                        "arguments": {"action": "unlock_temp", "target": "be_bo", "duration_minutes": 15},
                    },
                },
                sh_dev,
                app.state.registry,
                app.state.db,
                cfg,
                parental=svc,
            )
        )
        assert r_u1 is not None and r_u1["result"]["isError"] is False

        r_u2 = asyncio.run(
            handle_mcp_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "parental_control_device",
                        "arguments": {"action": "unlock_temp", "target": "be_bo", "duration_minutes": 15},
                    },
                },
                sh_dev,
                app.state.registry,
                app.state.db,
                cfg,
                parental=svc,
            )
        )
        assert r_u2 is not None and r_u2["result"]["isError"] is True

        # 4. MED-09: invalid service_name rejected BEFORE creating unblock_service approval request
        r_bad_svc = asyncio.run(
            handle_mcp_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "parental_filter_toggle",
                        "arguments": {"child_slug": "be_bo", "service": "bad;service!", "blocked": False},
                    },
                },
                sh_dev,
                app.state.registry,
                app.state.db,
                cfg,
                parental=svc,
            )
        )
        assert r_bad_svc is not None and r_bad_svc["result"]["isError"] is True
        assert all(r["action_kind"] != "unblock_service" for r in svc.store.list_time_requests())

        # 5. LOW-02: _is_voice_gateway fails closed on unknown future gateway
        unknown_ctx = ToolContext(db=app.state.db, settings=cfg, gateway="future_voice_gw", auth_scope="device_token")
        sandbox_ctx = ToolContext(db=app.state.db, settings=cfg, gateway="sandbox", auth_scope="sandbox")
        assert _is_voice_gateway(unknown_ctx) is True
        assert _is_voice_gateway(sandbox_ctx) is False


# =============================================================================
# MED-01..07 & LOW-04..05: At-Rest Encryption, Kids Pack3, TOTP Persist, Bounds, Web Logout
# =============================================================================
def test_med_and_low_hardening_suite(tmp_path: Path):
    cfg = _make_settings(tmp_path / "med")
    app = create_app(settings=cfg, start_wss=False)

    # 1. AAD-bound secret encryption rejects mismatched AAD
    ct = encrypt_stored_secret(cfg, "top_secret_val", aad="field:wss_url")
    assert ct.startswith("enc_v1$")
    assert decrypt_stored_secret(cfg, ct, aad="field:wss_url") == "top_secret_val"
    assert decrypt_stored_secret(cfg, ct, aad="field:other") == ""

    with TestClient(app) as client:
        # 2. MED-02: wss_url and music_server_url are stored encrypted (enc_v1$) in SQLite
        r_xz = client.post(
            "/api/devices",
            json={
                "name": "XZ Encrypted",
                "kind": "xiaozhi_wss",
                "wss_url": "wss://api.xiaozhi.me/mcp/?token=plain_wss_secret_7788",
            },
        )
        assert r_xz.status_code == 200
        dev_id = r_xz.json()["device"]["id"]
        assert "plain_wss_secret_7788" not in r_xz.json()["device"]["wss_url_masked"]
        assert "wss://api.xiaozhi.me" in r_xz.json()["device"]["wss_url_masked"]

        r_set = client.post(
            "/api/settings",
            json={"music_server_url": "https://music.example.com/k/plain_music_secret_5566"},
        )
        assert r_set.status_code == 200
        assert "plain_music_secret_5566" not in r_set.json()["music_server_url"]

        # Public HTTP music_server_url rejected (require_tls_public=True)
        assert client.post("/api/settings", json={"music_server_url": "http://music.public.example.com"}).status_code == 400

        raw_conn = sqlite3.connect(str(cfg.db_path))
        raw_wss = raw_conn.execute("SELECT wss_url FROM devices WHERE id=?", (dev_id,)).fetchone()[0]
        raw_music = raw_conn.execute("SELECT value FROM app_settings WHERE key='music_server_url'").fetchone()[0]
        raw_conn.close()
        assert raw_wss.startswith("enc_v1$") and "plain_wss_secret_7788" not in raw_wss
        assert raw_music.startswith("enc_v1$") and "plain_music_secret_5566" not in raw_music

        # Transparent decryption works in ToolContext
        ctx_dec = ToolContext(db=app.state.db, settings=cfg)
        assert ctx_dec.music_server_url() == "https://music.example.com/k/plain_music_secret_5566"

        # 3. MED-03: Kids Mode cannot complete `chung` reminders or wipe shopping list; mark_shopping_done("a") rejected
        db: Database = app.state.db
        reg: PluginRegistry = app.state.registry
        rem_chung = db.add_reminder("Khóa cửa cổng buổi tối", "22:00", member_tag="chung")
        rem_be = db.add_reminder("Làm bài tập toán của bé", "19:30", member_tag="be")
        kids_ctx = ToolContext(db=db, settings=cfg, kids_mode=True, active_member="be")
        adult_ctx = ToolContext(db=db, settings=cfg, kids_mode=False, active_member="ba")

        r_kid_chung = asyncio.run(
            reg.execute("family_reminders", {"action": "done", "reminder_id": rem_chung["id"]}, kids_ctx)
        )
        assert r_kid_chung.ok is False

        r_kid_own = asyncio.run(
            reg.execute("family_reminders", {"action": "done", "reminder_id": rem_be["id"]}, kids_ctx)
        )
        assert r_kid_own.ok is True

        for i in range(6):
            db.add_shopping_item(f"Món ăn số {i} alpha", "1", "ba")
        r_kid_shop = asyncio.run(reg.execute("family_shopping_meal", {"action": "done", "item": "alpha"}, kids_ctx))
        assert r_kid_shop.ok is False
        assert db.mark_shopping_done("a") == 0
        assert db.mark_shopping_done("alpha") == 0  # > 5 items matched -> rejected!
        assert len(db.list_shopping(include_done=False)) == 6
        assert db.mark_shopping_done("so 1 alpha") == 1  # Specific single item succeeds

        # 4. MED-04: resolve_child exact_only in Kids Mode
        svc: ParentalService = app.state.parental
        svc.store.create_child(slug="be_bo", display_name="Bé Bo")
        assert svc.resolve_child("be", exact_only=True) is None
        assert svc.resolve_child("be_bo", exact_only=True) is not None

        # 5. MED-07: last_used_totp_step persists across ParentalService re-instantiation
        totp_info = svc.setup_parent_totp()
        secret = totp_info["totp_secret"]
        now_ts = int(time.time())
        code = compute_totp_code(secret, now_ts // 30)
        ok1, _ = asyncio.run(svc.verify_parent_code(code, device_id="d1", is_voice=True, now_ts=now_ts))
        assert ok1 is True

        svc_restarted = ParentalService(db=db, settings=cfg)
        ok2, msg2 = asyncio.run(svc_restarted.verify_parent_code(code, device_id="d1", is_voice=True, now_ts=now_ts))
        assert ok2 is False and "sử dụng" in msg2

        # 6. MED-02: log_event with huge meta NEVER corrupts JSON
        svc.store.log_event(
            event_type="huge_meta_test",
            summary="Test huge meta",
            meta={f"k{i}": "X" * 500 for i in range(30)},
        )
        evs = svc.store.list_events(limit=5)
        huge_ev = next(e for e in evs if e["event_type"] == "huge_meta_test")
        assert isinstance(huge_ev["meta"], dict)

        # 7. LOW-05: science_calc overflow returns ok=False instead of inf; salary inf & bad lunar rejected
        r_ovf = asyncio.run(
            reg.execute(
                "science_calc",
                {"subject": "physics", "kind": "kinetic", "value1": 1e308, "value2": 1e10},
                adult_ctx,
            )
        )
        assert r_ovf.ok is False

        r_sal_inf = asyncio.run(
            reg.execute("vn_life_utils", {"action": "salary", "gross_vnd": float("inf")}, adult_ctx)
        )
        assert r_sal_inf.ok is False

        r_lun_oob = asyncio.run(
            reg.execute(
                "vn_lunar_calendar",
                {"mode": "lunar_to_solar", "lunar_day": 1, "lunar_month": 1, "lunar_year": 2999},
                adult_ctx,
            )
        )
        assert r_lun_oob.ok is False

        # 8. LOW-04: DoH query/fragment rejected & AdGuard invalid ep_id rejected
        with pytest.raises(ValueError):
            build_doh_server_url("https://dns.example.com/dns-query?evil=1", "abcd1234efgh5678")
        with pytest.raises(ValueError):
            build_doh_server_url("https://dns.example.com/dns-query#frag", "abcd1234efgh5678")
        ag = AdGuardHomeAdapter(cfg, db)
        ag.save_db_config("http://adguard-home:3000", "admin", "Pass!123")
        with pytest.raises(ValueError):
            asyncio.run(ag.sync_block_all_rules(["bad'id\n||evil^"]))

    # 9. MED-01 & SEC-03/SEC-12: Web UI logout DOM cleanup & zero banned tokens across app/web/**
    app_js = (REPO_ROOT / "app" / "web" / "static" / "app.js").read_text(encoding="utf-8")
    tab_pc_js = (REPO_ROOT / "app" / "web" / "static" / "tab_parental.js").read_text(encoding="utf-8")
    assert "export function clearParentalSecretsUi" in tab_pc_js
    assert "clearParentalSecretsUi()" in app_js
    assert "$('sb-out').textContent = ''" in app_js

    banned_web = (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "localStorage",
        "sessionStorage",
        "eval(",
        "new Function",
        ".style.",
        "setAttribute('style'",
        'setAttribute("style"',
    )
    for web_file in (REPO_ROOT / "app" / "web").rglob("*"):
        if web_file.is_file() and web_file.suffix in (".html", ".js"):
            txt = web_file.read_text(encoding="utf-8")
            for tok in banned_web:
                assert tok not in txt, f"Banned token {tok!r} found in {web_file.name}"

    # 10. Zero SQL f-strings in app/db.py and app/parental/store.py
    sql_fstring_re = re.compile(r'f["\'][^"\']*\b(?:SELECT|INSERT|UPDATE|DELETE|ALTER|CREATE|DROP)\b', re.IGNORECASE)
    for py_path in (REPO_ROOT / "app" / "db.py", REPO_ROOT / "app" / "parental" / "store.py"):
        src = py_path.read_text(encoding="utf-8")
        assert sql_fstring_re.search(src) is None, f"SQL f-string detected in {py_path.name}"
