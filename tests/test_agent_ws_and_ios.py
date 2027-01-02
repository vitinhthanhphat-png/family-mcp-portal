# SPDX-License-Identifier: AGPL-3.0-or-later
"""Adversarial security & contract test suite for Phase 2 (SEC-22, SEC-23, SEC-24, CI/CD & QR)."""

from __future__ import annotations

import hashlib
import hmac
import json
import plistlib
import re
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import pytest
import yaml
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.config import Settings
from app.main import create_app

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    tmp_path.mkdir(parents=True, exist_ok=True)
    return Settings(
        port=8090,
        data_dir=tmp_path,
        db_path=tmp_path / "phase2_test.db",
        admin_password=overrides.pop("admin_password", ""),
        api_token=overrides.pop("api_token", ""),
        public_base_url=overrides.pop("public_base_url", ""),
        music_server_url="",
        tz="Asia/Ho_Chi_Minh",
        **overrides,
    )


def _create_child_and_endpoint(
    client: TestClient,
    admin_hdr: dict[str, str],
    *,
    slug: str = "be_an",
    display_name: str = "Bé An",
    ep_name: str = "PC Học tập",
    platform: str = "windows_agent",
    enforce_tier: str = "agent",
    policy_id: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    ch_body: dict[str, Any] = {"slug": slug, "display_name": display_name}
    if policy_id:
        ch_body["active_policy_id"] = policy_id
    r_ch = client.post("/api/parental/children", headers=admin_hdr, json=ch_body)
    assert r_ch.status_code == 200, r_ch.text
    child = r_ch.json()["child"]

    r_ep = client.post(
        "/api/parental/endpoints",
        headers=admin_hdr,
        json={
            "child_id": child["id"],
            "name": ep_name,
            "platform": platform,
            "enforce_tier": enforce_tier,
        },
    )
    assert r_ep.status_code == 200, r_ep.text
    return child, r_ep.json()["endpoint"]


def _pair_endpoint(client: TestClient, admin_hdr: dict[str, str], endpoint_id: str) -> dict[str, Any]:
    r_code = client.post(f"/api/parental/endpoints/{endpoint_id}/pair-code", headers=admin_hdr)
    assert r_code.status_code == 200, r_code.text
    code = r_code.json()["pairing_code"]

    r_pair = client.post(
        "/api/agent/pair",
        json={
            "pairing_code": code,
            "platform": "windows_agent",
            "os_info": "Windows 11 24H2",
            "agent_version": "0.3.0",
        },
    )
    assert r_pair.status_code == 200, r_pair.text
    return r_pair.json()


# =============================================================================
# SEC-22: Pairing Code Lifecycle, Single-Use, Expiry, Hashing & Brute-Force Burn
# =============================================================================
def test_sec22_pairing_lifecycle_expiry_single_use_and_bruteforce(tmp_path: Path):
    admin_secret = f"Adm_{secrets.token_hex(8)}!"
    cfg = _make_settings(tmp_path / "pair", admin_password=admin_secret, trust_proxy_headers=True)
    app = create_app(settings=cfg, start_wss=False)
    admin_hdr = {"X-Admin-Password": admin_secret}

    with TestClient(app, client=("127.0.0.1", 50100)) as client:
        child, ep = _create_child_and_endpoint(client, admin_hdr)
        ep_id = ep["id"]

        # 1. Generate 8-char Crockford Base32 pairing code (XXXX-XXXX) & confirm DB never stores plaintext
        r_code = client.post(f"/api/parental/endpoints/{ep_id}/pair-code", headers=admin_hdr)
        assert r_code.status_code == 200
        code = r_code.json()["pairing_code"]
        assert re.match(r"^[23456789ABCDEFGHJKMNPQRSTVWXYZ]{4}-[23456789ABCDEFGHJKMNPQRSTVWXYZ]{4}$", code)
        clean_code = code.replace("-", "")
        expected_hash = hashlib.sha256(clean_code.encode("utf-8")).hexdigest()

        raw_conn = sqlite3.connect(str(cfg.db_path))
        rows = raw_conn.execute("SELECT code_hash, endpoint_id, used_at FROM agent_pairing_codes").fetchall()
        raw_conn.close()
        assert len(rows) == 1
        assert rows[0][0] == expected_hash
        assert code not in rows[0][0] and clean_code not in rows[0][0]

        # 2. First exchange succeeds and issues scoped fmp_ag_* token (hashed in DB, never plaintext)
        r_ok = client.post(
            "/api/agent/pair",
            headers={"X-Forwarded-For": "198.51.100.11"},
            json={
                "pairing_code": code,
                "platform": "windows_agent",
                "os_info": "Windows 11",
                "agent_version": "0.3.0",
            },
        )
        assert r_ok.status_code == 200
        body = r_ok.json()
        assert body["ok"] is True
        assert body["endpoint_id"] == ep_id
        assert body["child_id"] == child["id"]
        assert body["ws_path"] == "/ws/agent"
        assert body["protocol_version"] == 1
        raw_ag = body["agent_token"]
        assert raw_ag.startswith("fmp_ag_") and len(raw_ag) >= 32

        raw_conn = sqlite3.connect(str(cfg.db_path))
        ep_row = raw_conn.execute(
            "SELECT agent_token_hash, agent_token_preview FROM managed_endpoints WHERE id=?",
            (ep_id,),
        ).fetchone()
        raw_conn.close()
        assert ep_row is not None
        assert ep_row[0] == hashlib.sha256(raw_ag.encode("utf-8")).hexdigest()
        assert raw_ag not in ep_row[0] and raw_ag not in ep_row[1]

        # 3. Single-use enforcement: replaying same pairing code returns 401
        r_replay = client.post(
            "/api/agent/pair",
            headers={"X-Forwarded-For": "198.51.100.12"},
            json={"pairing_code": code},
        )
        assert r_replay.status_code == 401

        # 4. Expired pairing code returns 401
        r_code2 = client.post(f"/api/parental/endpoints/{ep_id}/pair-code", headers=admin_hdr)
        assert r_code2.status_code == 200
        expired_code = r_code2.json()["pairing_code"]
        with app.state.db.transaction() as cur:
            cur.execute("UPDATE agent_pairing_codes SET expires_at='2020-01-01T00:00:00+00:00'")

        r_exp = client.post(
            "/api/agent/pair",
            headers={"X-Forwarded-For": "198.51.100.13"},
            json={"pairing_code": expired_code},
        )
        assert r_exp.status_code == 401

        # 5. Brute-force: 5 wrong guesses trigger 429 + Retry-After on attacker IP AND burn active code
        r_code3 = client.post(f"/api/parental/endpoints/{ep_id}/pair-code", headers=admin_hdr)
        assert r_code3.status_code == 200
        burn_target_code = r_code3.json()["pairing_code"]

        attacker_hdr = {"X-Forwarded-For": "203.0.113.50"}
        for idx in range(5):
            wrong_code = f"222{idx + 2}-333{idx + 2}"
            if wrong_code == burn_target_code:
                wrong_code = f"999{idx + 2}-888{idx + 2}"
            r_bad = client.post("/api/agent/pair", headers=attacker_hdr, json={"pairing_code": wrong_code})
            assert r_bad.status_code == 401

        # 6th attempt from locked attacker IP returns 429 + Retry-After > 0
        r_locked = client.post("/api/agent/pair", headers=attacker_hdr, json={"pairing_code": burn_target_code})
        assert r_locked.status_code == 429
        assert int(r_locked.headers.get("retry-after", "0")) > 0

        # Even from a completely different clean IP, the active pairing code was burned after 5 wrong guesses!
        r_burned = client.post(
            "/api/agent/pair",
            headers={"X-Forwarded-For": "198.51.100.77"},
            json={"pairing_code": burn_target_code},
        )
        assert r_burned.status_code == 401


# =============================================================================
# SEC-22: Token Scope Isolation & /ws/agent Strict Bearer Header Auth
# =============================================================================
def test_sec22_token_scope_isolation_and_ws_auth(tmp_path: Path):
    admin_secret = f"Adm_{secrets.token_hex(8)}!"
    global_api_secret = f"Api_{secrets.token_hex(12)}"
    cfg = _make_settings(
        tmp_path / "scope",
        admin_password=admin_secret,
        api_token=global_api_secret,
        allow_query_token=True,  # Even if legacy MCP query token is enabled, /ws/agent MUST forbid ?token=
    )
    app = create_app(settings=cfg, start_wss=False)
    admin_hdr = {"X-Admin-Password": admin_secret}

    with TestClient(app) as client:
        # Provision standard MCP device token (fmp_*)
        r_dev = client.post(
            "/api/devices",
            headers=admin_hdr,
            json={"name": "MCP Speaker", "kind": "mcp_client"},
        )
        assert r_dev.status_code == 200
        mcp_dev_tok = r_dev.json()["device"]["device_token"]
        assert mcp_dev_tok.startswith("fmp_") and not mcp_dev_tok.startswith("fmp_ag_")

        # Provision scoped Agent token (fmp_ag_*)
        _, ep = _create_child_and_endpoint(client, admin_hdr)
        ep_id = ep["id"]
        paired = _pair_endpoint(client, admin_hdr, ep_id)
        ag_tok = paired["agent_token"]

        # 1. fmp_ag_* MUST NEVER authorize Admin API, Parental API, Gemini /v1/*, or Standard /mcp
        ag_bearer = {"Authorization": f"Bearer {ag_tok}"}
        assert client.get("/api/overview", headers=ag_bearer).status_code in (401, 403)
        assert client.get("/api/overview", headers={"X-Admin-Password": ag_tok}).status_code in (401, 403)
        assert client.get("/api/parental/overview", headers=ag_bearer).status_code in (401, 403)
        assert (
            client.post(
                "/v1/tools/call",
                headers=ag_bearer,
                json={"name": "vn_lunar_calendar", "args": {}},
            ).status_code
            in (401, 403)
        )
        assert (
            client.post(
                "/mcp",
                headers=ag_bearer,
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            ).status_code
            in (401, 403)
        )

        # 2. /ws/agent rejects missing auth, MCP device token (fmp_*), global API_TOKEN, and ?token= query param with 4401
        with pytest.raises(WebSocketDisconnect) as exc_missing:
            with client.websocket_connect("/ws/agent"):
                pass
        assert exc_missing.value.code == 4401

        with pytest.raises(WebSocketDisconnect) as exc_mcp:
            with client.websocket_connect("/ws/agent", headers={"Authorization": f"Bearer {mcp_dev_tok}"}):
                pass
        assert exc_mcp.value.code == 4401

        with pytest.raises(WebSocketDisconnect) as exc_global:
            with client.websocket_connect("/ws/agent", headers={"Authorization": f"Bearer {global_api_secret}"}):
                pass
        assert exc_global.value.code == 4401

        with pytest.raises(WebSocketDisconnect) as exc_query:
            with client.websocket_connect(f"/ws/agent?token={ag_tok}"):
                pass
        assert exc_query.value.code == 4401

        with pytest.raises(WebSocketDisconnect) as exc_query_with_hdr:
            with client.websocket_connect(f"/ws/agent?token={ag_tok}", headers=ag_bearer):
                pass
        assert exc_query_with_hdr.value.code == 4401

        # 3. Valid Authorization: Bearer fmp_ag_* connects cleanly
        with client.websocket_connect("/ws/agent", headers=ag_bearer) as ws:
            assert app.state.agent_hub.is_online(ep_id) is True
            ws.send_json({"v": 1, "id": "auth_ok", "type": "hello", "payload": {"agent_version": "0.3.0"}})
            ack = ws.receive_json()
            assert ack["type"] == "hello_ack" and ack["payload"]["ok"] is True
            pol = ws.receive_json()
            assert pol["type"] == "policy_sync"


# =============================================================================
# SEC-22 & SEC-24: WS Protocol, Policy HMAC, Anti-IDOR, Bounds, Privacy,
# Commands, Single-Socket (4001), Oversize (1009) & Revoke (4003)
# =============================================================================
def test_sec22_ws_protocol_hmac_idor_bounds_and_revoke(tmp_path: Path):
    admin_secret = f"Adm_{secrets.token_hex(8)}!"
    cfg = _make_settings(tmp_path / "ws_proto", admin_password=admin_secret)
    app = create_app(settings=cfg, start_wss=False)
    admin_hdr = {"X-Admin-Password": admin_secret}

    with TestClient(app) as client:
        # Deterministic schedule-free 5-minute policy so quota tests never depend on local time of day
        r_pol = client.post(
            "/api/parental/policies",
            headers=admin_hdr,
            json={
                "name": "Quota 5m Test Policy",
                "daily_limit_minutes": 5,
                "weekend_limit_minutes": 5,
                "school_days_mask": "1,2,3,4,5",
                "blocked_apps": ["roblox.exe"],
                "allowed_apps_always": ["notepad.exe"],
                "enforcement_mode": "hard",
                "schedules": [],
            },
        )
        assert r_pol.status_code == 200
        test_pol_id = r_pol.json()["policy"]["id"]

        ch_a, ep_a = _create_child_and_endpoint(
            client, admin_hdr, slug="be_a", display_name="Bé A", ep_name="PC Bé A", policy_id=test_pol_id
        )
        ch_b, ep_b = _create_child_and_endpoint(
            client, admin_hdr, slug="be_b", display_name="Bé B", ep_name="PC Bé B", policy_id=test_pol_id
        )
        ep_a_id = ep_a["id"]
        ep_b_id = ep_b["id"]
        ch_a_id = ch_a["id"]
        ch_b_id = ch_b["id"]

        paired_a = _pair_endpoint(client, admin_hdr, ep_a_id)
        ag_tok_a = paired_a["agent_token"]
        ag_hdr_a = {"Authorization": f"Bearer {ag_tok_a}"}
        token_hash_hex = hashlib.sha256(ag_tok_a.encode("utf-8")).hexdigest()

        with client.websocket_connect("/ws/agent", headers=ag_hdr_a) as ws1:
            # 1. hello -> hello_ack + signed policy_sync; verify HMAC-SHA256(sha256_hex(raw_token), canonical_json)
            ws1.send_json(
                {
                    "v": 1,
                    "id": "m_hello",
                    "type": "hello",
                    "payload": {
                        "agent_version": "0.3.0",
                        "os_info": "Windows 11 Pro",
                        "policy_version": 0,
                    },
                }
            )
            hello_ack = ws1.receive_json()
            assert hello_ack["type"] == "hello_ack"
            assert hello_ack["payload"]["ok"] is True
            assert hello_ack["payload"]["endpoint_id"] == ep_a_id
            assert hello_ack["payload"]["heartbeat_interval_sec"] == 30

            policy_msg = ws1.receive_json()
            assert policy_msg["type"] == "policy_sync"
            pol_payload = dict(policy_msg["payload"])
            received_hmac = pol_payload.pop("policy_hmac")
            assert len(received_hmac) == 64
            canonical = json.dumps(
                pol_payload,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
            expected_hmac = hmac.new(token_hash_hex.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
            assert hmac.compare_digest(received_hmac, expected_hmac)
            assert pol_payload["endpoint_id"] == ep_a_id
            assert pol_payload["daily_limit_minutes"] == 5

            # 2. heartbeat with local_utc_epoch skewed -600s -> critical tamper_clock_skew event
            ws1.send_json(
                {
                    "v": 1,
                    "id": "m_hb",
                    "type": "heartbeat",
                    "payload": {
                        "local_utc_epoch": int(time.time()) - 600,
                        "foreground_app": "chrome.exe",
                        "state": "online",
                    },
                }
            )
            hb_ack = ws1.receive_json()
            assert hb_ack["type"] == "heartbeat_ack"
            assert hb_ack["payload"]["ok"] is True
            assert hb_ack["payload"]["clock_skew_detected"] is True

            events_a = app.state.parental.store.list_events(child_id=ch_a_id, limit=20)
            assert any(
                ev["event_type"] == "tamper_clock_skew"
                and ev["severity"] == "critical"
                and ev["endpoint_id"] == ep_a_id
                for ev in events_a
            )

            # 3. Anti-IDOR: usage_delta attempting to spoof ep_b or ch_b MUST be rejected & never touch B
            ws1.send_json(
                {
                    "v": 1,
                    "id": "m_idor_ep",
                    "type": "usage_delta",
                    "payload": {
                        "endpoint_id": ep_b_id,
                        "seq": 1,
                        "window_sec": 60,
                        "active_delta_sec": 60,
                    },
                }
            )
            idor_ep_err = ws1.receive_json()
            assert idor_ep_err["type"] == "error"
            assert idor_ep_err["payload"]["code"] == "endpoint_id_mismatch"

            ws1.send_json(
                {
                    "v": 1,
                    "id": "m_idor_ch",
                    "type": "usage_delta",
                    "payload": {
                        "child_id": ch_b_id,
                        "seq": 1,
                        "window_sec": 60,
                        "active_delta_sec": 60,
                    },
                }
            )
            idor_ch_err = ws1.receive_json()
            assert idor_ch_err["type"] == "error"
            assert idor_ch_err["payload"]["code"] == "child_id_mismatch"

            # Verify ZERO usage written to B
            with app.state.db.transaction() as cur:
                b_rows = cur.execute(
                    "SELECT COUNT(*) FROM usage_daily_logs WHERE endpoint_id=? OR child_id=?",
                    (ep_b_id, ch_b_id),
                ).fetchone()[0]
            assert b_rows == 0

            # 4. Out-of-bounds active_delta_sec rejected
            ws1.send_json(
                {
                    "v": 1,
                    "id": "m_oob",
                    "type": "usage_delta",
                    "payload": {"seq": 1, "window_sec": 60, "active_delta_sec": 9999},
                }
            )
            oob_err = ws1.receive_json()
            assert oob_err["type"] == "error"
            assert oob_err["payload"]["code"] == "usage_delta_out_of_bounds"

            # 5. SEC-24: Reject usage_delta carrying forbidden window_title or screenshot fields
            ws1.send_json(
                {
                    "v": 1,
                    "id": "m_priv_title",
                    "type": "usage_delta",
                    "payload": {
                        "seq": 1,
                        "window_sec": 60,
                        "active_delta_sec": 30,
                        "window_title": "Private Banking - Chrome",
                    },
                }
            )
            priv1 = ws1.receive_json()
            assert priv1["type"] == "error"
            assert priv1["payload"]["code"] == "privacy_field_forbidden"

            ws1.send_json(
                {
                    "v": 1,
                    "id": "m_priv_shot",
                    "type": "usage_delta",
                    "payload": {
                        "seq": 2,
                        "window_sec": 60,
                        "active_delta_sec": 30,
                        "extra": {"screenshot": "iVBORw0KGgoAAAANSUhEUg=="},
                    },
                }
            )
            priv2 = ws1.receive_json()
            assert priv2["type"] == "error"
            assert priv2["payload"]["code"] == "privacy_field_forbidden"

            # 6. Valid usage_delta records ONLY on ep_a, deduplicates same seq, and pushes lock_now on quota exceed
            ws1.send_json(
                {
                    "v": 1,
                    "id": "m_u1",
                    "type": "usage_delta",
                    "payload": {
                        "seq": 1,
                        "window_sec": 60,
                        "active_delta_sec": 60,
                        "apps": {"chrome.exe": 60},
                    },
                }
            )
            u1_ack = ws1.receive_json()
            assert u1_ack["type"] == "usage_ack"
            assert u1_ack["payload"]["ack_seq"] == 1
            assert u1_ack["payload"]["deduplicated"] is False
            assert u1_ack["payload"]["total_child_used_sec"] == 60

            # Confirm persisted strictly to ep_a (0 rows for ep_b)
            with app.state.db.transaction() as cur:
                a_sec = cur.execute(
                    "SELECT active_seconds FROM usage_daily_logs WHERE endpoint_id=?",
                    (ep_a_id,),
                ).fetchone()
                b_cnt = cur.execute(
                    "SELECT COUNT(*) FROM usage_daily_logs WHERE endpoint_id=?",
                    (ep_b_id,),
                ).fetchone()[0]
            assert a_sec is not None and int(a_sec[0]) == 60
            assert b_cnt == 0

            # Resend duplicate seq=1 -> deduplicated=True, total stays 60
            ws1.send_json(
                {
                    "v": 1,
                    "id": "m_u1_dup",
                    "type": "usage_delta",
                    "payload": {"seq": 1, "window_sec": 60, "active_delta_sec": 60},
                }
            )
            u1_dup = ws1.receive_json()
            assert u1_dup["type"] == "usage_ack"
            assert u1_dup["payload"]["deduplicated"] is True
            assert u1_dup["payload"]["total_child_used_sec"] == 60

            # Push usage over 5-minute (300s) daily/weekend limit -> usage_ack + policy_sync + lock_now command
            ws1.send_json(
                {
                    "v": 1,
                    "id": "m_u2_quota",
                    "type": "usage_delta",
                    "payload": {"seq": 2, "window_sec": 300, "active_delta_sec": 240},
                }
            )
            u2_ack = ws1.receive_json()
            assert u2_ack["type"] == "usage_ack"
            assert u2_ack["payload"]["effective_mode"] == "quota_exceeded"
            assert u2_ack["payload"]["total_child_used_sec"] == 300

            q_pol = ws1.receive_json()
            assert q_pol["type"] == "policy_sync"
            assert q_pol["payload"]["effective_mode"] == "quota_exceeded"

            q_lock = ws1.receive_json()
            assert q_lock["type"] == "command"
            assert q_lock["payload"]["action"] == "lock_now"
            assert q_lock["payload"]["cmd_id"].startswith("cmd_")

            # 7. Admin POST /api/parental/endpoints/{id}/command (including UI toast body param) -> delivered & acked
            r_cmd = client.post(
                f"/api/parental/endpoints/{ep_a_id}/command",
                headers=admin_hdr,
                json={
                    "action": "toast",
                    "params": {"title": "Thông báo từ Ba Mẹ", "body": "Nghỉ mắt 5 phút con nhé!"},
                },
            )
            assert r_cmd.status_code == 200, r_cmd.text
            cmd_res = r_cmd.json()
            assert cmd_res["ok"] is True and cmd_res["delivered"] is True
            pushed_cmd = ws1.receive_json()
            assert pushed_cmd["type"] == "command"
            assert pushed_cmd["payload"]["cmd_id"] == cmd_res["cmd_id"]
            assert pushed_cmd["payload"]["action"] == "toast"
            assert pushed_cmd["payload"]["policy_version"] >= 1
            assert pushed_cmd["payload"]["params"]["message"] == "Nghỉ mắt 5 phút con nhé!"

            ws1.send_json(
                {
                    "v": 1,
                    "id": "m_cmd_ack",
                    "type": "command_ack",
                    "payload": {
                        "cmd_id": cmd_res["cmd_id"],
                        "action": "toast",
                        "ok": True,
                        "detail": "toast_sent",
                    },
                }
            )
            # Round-trip a lightweight heartbeat so server definitely finishes processing command_ack before DB read
            ws1.send_json(
                {
                    "v": 1,
                    "id": "m_hb_sync",
                    "type": "heartbeat",
                    "payload": {"local_utc_epoch": int(time.time()), "state": "online"},
                }
            )
            assert ws1.receive_json()["type"] == "heartbeat_ack"
            ack_events = app.state.parental.store.list_events(child_id=ch_a_id, limit=20)
            assert any(
                ev["event_type"] == "agent_command_ack" and ev["meta"].get("cmd_id") == cmd_res["cmd_id"]
                for ev in ack_events
            )

            # 8. Opening a 2nd socket for the same endpoint closes the old socket with code 4001
            with client.websocket_connect("/ws/agent", headers=ag_hdr_a) as ws2:
                with pytest.raises(WebSocketDisconnect) as exc_replaced:
                    ws1.receive_text()
                assert exc_replaced.value.code == 4001

                # 9. Sending frame > 65536 bytes on ws2 closes with code 1009
                ws2.send_text("x" * 70000)
                with pytest.raises(WebSocketDisconnect) as exc_big:
                    ws2.receive_text()
                assert exc_big.value.code == 1009

        # 10. Revoking endpoint token disconnects active socket with code 4003 & prevents reconnection (4401)
        with client.websocket_connect("/ws/agent", headers=ag_hdr_a) as ws3:
            assert app.state.agent_hub.is_online(ep_a_id) is True
            r_rev = client.post(f"/api/parental/endpoints/{ep_a_id}/revoke-token", headers=admin_hdr)
            assert r_rev.status_code == 200 and r_rev.json()["ok"] is True
            with pytest.raises(WebSocketDisconnect) as exc_revoked:
                ws3.receive_text()
            assert exc_revoked.value.code == 4003

        with pytest.raises(WebSocketDisconnect) as exc_after_revoke:
            with client.websocket_connect("/ws/agent", headers=ag_hdr_a):
                pass
        assert exc_after_revoke.value.code == 4401


# =============================================================================
# SEC-23: iOS .mobileconfig plistlib XML Injection Immunity & OTP Enroll Cap
# =============================================================================
def test_sec23_ios_mobileconfig_xml_injection_and_otp_enroll(tmp_path: Path):
    admin_secret = f"Adm_{secrets.token_hex(8)}!"
    admin_hdr = {"X-Admin-Password": admin_secret}

    # 1. Missing ADGUARD_DOH_URL and non-HTTPS PUBLIC_BASE_URL -> explicit HTTP 400
    cfg_no_doh = _make_settings(
        tmp_path / "ios_no_doh",
        admin_password=admin_secret,
        public_base_url="http://192.168.1.10:8090",
        adguard_doh_url="",
    )
    app_no_doh = create_app(settings=cfg_no_doh, start_wss=False)
    with TestClient(app_no_doh) as c_no_doh:
        _, ep0 = _create_child_and_endpoint(
            c_no_doh, admin_hdr, slug="be_no_doh", ep_name="iPhone NoDoH", platform="ios_doh", enforce_tier="network"
        )
        r_400_prof = c_no_doh.get(f"/api/parental/endpoints/{ep0['id']}/ios-profile", headers=admin_hdr)
        assert r_400_prof.status_code == 400
        assert "DoH" in r_400_prof.json()["detail"]

        r_400_link = c_no_doh.post(f"/api/parental/endpoints/{ep0['id']}/ios-enroll-link", headers=admin_hdr)
        assert r_400_link.status_code == 400

    # 2. Configured HTTPS ADGUARD_DOH_URL: XML injection immunity, auth guard, headers, stable UUID & OTP 2-use cap
    cfg_doh = _make_settings(
        tmp_path / "ios_doh",
        admin_password=admin_secret,
        adguard_doh_url="https://dns.example.com/dns-query",
    )
    app_doh = create_app(settings=cfg_doh, start_wss=False)
    injection = "</string><key>PayloadRemovalDisallowed</key><true/><string>\r\nX-Inject: 1"

    with TestClient(app_doh) as c_admin:
        # Unauthenticated request MUST be rejected with 401
        _, ep_ios = _create_child_and_endpoint(
            c_admin,
            admin_hdr,
            slug="be_ios",
            display_name=f"Bé {injection}"[:64],
            ep_name=f"iPad {injection}"[:80],
            platform="ios_doh",
            enforce_tier="network",
        )
        ep_ios_id = ep_ios["id"]

        assert c_admin.get(f"/api/parental/endpoints/{ep_ios_id}/ios-profile").status_code == 401

        # Authenticated admin login via cookie session
        r_login = c_admin.post("/api/auth/login", json={"password": admin_secret})
        assert r_login.status_code == 200

        r_prof1 = c_admin.get(f"/api/parental/endpoints/{ep_ios_id}/ios-profile")
        assert r_prof1.status_code == 200
        assert "application/x-apple-aspen-config" in r_prof1.headers.get("content-type", "")
        assert r_prof1.headers.get("x-content-type-options") == "nosniff"
        assert r_prof1.headers.get("cache-control") == "no-store"
        assert "x-inject" not in {k.lower() for k in r_prof1.headers.keys()}
        disp = r_prof1.headers.get("content-disposition", "")
        assert "\r" not in disp and "\n" not in disp
        assert re.match(r'^attachment; filename="family-doh-[a-zA-Z0-9_-]+\.mobileconfig"$', disp)

        plist1 = plistlib.loads(r_prof1.content)
        assert plist1["PayloadType"] == "Configuration"
        assert plist1["PayloadRemovalDisallowed"] is False
        assert "X-Inject" not in plist1
        dns_list = plist1["PayloadContent"]
        assert isinstance(dns_list, list) and len(dns_list) == 1
        dns_item = dns_list[0]
        assert dns_item["PayloadType"] == "com.apple.dnsSettings.managed"
        assert "PayloadRemovalDisallowed" not in dns_item
        assert dns_item["DNSSettings"]["DNSProtocol"] == "HTTPS"
        server_url = dns_item["DNSSettings"]["ServerURL"]
        m_url = re.match(r"^https://dns\.example\.com/dns-query/([a-z0-9]{16})$", server_url)
        assert m_url is not None, f"Unexpected ServerURL: {server_url}"
        doh_cid = m_url.group(1)

        # Deterministic PayloadUUID across repeated downloads (prevents duplicate iOS profiles)
        r_prof2 = c_admin.get(f"/api/parental/endpoints/{ep_ios_id}/ios-profile")
        assert r_prof2.status_code == 200
        plist2 = plistlib.loads(r_prof2.content)
        assert plist2["PayloadUUID"] == plist1["PayloadUUID"]
        assert plist2["PayloadContent"][0]["PayloadUUID"] == dns_item["PayloadUUID"]

        # 3. OTP Enrollment link: downloadable WITHOUT admin cookie up to 2 times, 3rd returns 404
        r_enroll = c_admin.post(f"/api/parental/endpoints/{ep_ios_id}/ios-enroll-link")
        assert r_enroll.status_code == 200
        enroll_data = r_enroll.json()
        assert enroll_data["ok"] is True
        assert enroll_data["doh_client_id"] == doh_cid
        enroll_path = urlparse(enroll_data["enroll_url"]).path
        assert re.match(r"^/enroll/ios/[A-Za-z0-9_-]{16,128}\.mobileconfig$", enroll_path)

        # Log out and clear all cookies to simulate unauthenticated iPhone Safari
        assert c_admin.post("/api/auth/logout").status_code == 200
        c_admin.cookies.clear()
        assert c_admin.get("/api/overview").status_code == 401

        dl1 = c_admin.get(enroll_path)
        assert dl1.status_code == 200
        assert "application/x-apple-aspen-config" in dl1.headers.get("content-type", "")
        assert dl1.headers.get("x-content-type-options") == "nosniff"
        assert dl1.headers.get("cache-control") == "no-store"
        dl1_plist = plistlib.loads(dl1.content)
        assert dl1_plist["PayloadUUID"] == plist1["PayloadUUID"]
        assert dl1_plist["PayloadContent"][0]["DNSSettings"]["ServerURL"] == server_url

        dl2 = c_admin.get(enroll_path)
        assert dl2.status_code == 200
        assert plistlib.loads(dl2.content)["PayloadUUID"] == plist1["PayloadUUID"]

        # 3rd download MUST return 404 (exhausted 2-download limit)
        dl3 = c_admin.get(enroll_path)
        assert dl3.status_code == 404

        # Unknown / forged token MUST return 404
        assert c_admin.get("/enroll/ios/forged_unknown_token_1234567890.mobileconfig").status_code == 404


# =============================================================================
# Phase 2 CI/CD Workflows & Clean-Room QR Canvas Static Security Audit
# =============================================================================
def test_phase2_ci_workflows_and_qr_static_audit():
    # 1. Audit .github/workflows/ci.yml
    ci_raw = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    ci = yaml.safe_load(ci_raw)
    assert ci["permissions"] == {}
    assert re.search(r"^permissions:\s*\{\}", ci_raw, re.MULTILINE) is not None

    ci_jobs = ci["jobs"]
    assert "test-backend" in ci_jobs and "test-windows-agent" in ci_jobs
    assert ci_jobs["test-backend"]["permissions"] == {"contents": "read"}
    assert ci_jobs["test-windows-agent"]["permissions"] == {"contents": "read"}

    backend_steps_text = json.dumps(ci_jobs["test-backend"]["steps"])
    assert "requirements-dev.txt" in backend_steps_text
    assert "py_compile" in backend_steps_text
    assert "pytest -v" in backend_steps_text
    assert "app.selftest" in backend_steps_text
    assert "500" in backend_steps_text

    agent_steps_text = json.dumps(ci_jobs["test-windows-agent"]["steps"])
    assert "actions/setup-go@" in agent_steps_text
    assert "agents/windows-agent/go.mod" in agent_steps_text
    assert "go vet ./..." in agent_steps_text
    assert "go test -race -v ./..." in agent_steps_text
    assert "GOOS=windows go vet ./..." in agent_steps_text
    assert "GOARCH=amd64" in agent_steps_text and "GOARCH=arm64" in agent_steps_text

    # Every uses: action in ci.yml MUST be pinned to a full 40-char commit SHA & checkouts disable persist-credentials
    for job in ci_jobs.values():
        for step in job.get("steps") or []:
            uses = str(step.get("uses") or "")
            if uses:
                assert re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$", uses), f"Unpinned CI action: {uses}"
            if uses.startswith("actions/checkout@"):
                assert (step.get("with") or {}).get("persist-credentials") is False

    # 2. Audit .github/workflows/release.yml (Multi-Artifact DAG + OTA backwards-compat + SHA pinning)
    rel_raw = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    rel = yaml.safe_load(rel_raw)
    assert rel["permissions"] == {}
    assert re.search(r"^permissions:\s*\{\}", rel_raw, re.MULTILINE) is not None
    assert "concurrency" in rel
    assert "SEMVER_RE=" in rel_raw
    assert rel_raw.count("softprops/action-gh-release@") == 1

    rel_jobs = rel["jobs"]
    for jname in ("test", "build-windows-agent", "build-portal-bundle", "release-bundle", "docker-image"):
        assert jname in rel_jobs, f"Missing job {jname} in release.yml"

    for job in rel_jobs.values():
        for step in job.get("steps") or []:
            uses = str(step.get("uses") or "")
            if uses:
                assert re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$", uses), f"Unpinned release action: {uses}"
            if uses.startswith("actions/checkout@"):
                assert (step.get("with") or {}).get("persist-credentials") is False

    assert rel_jobs["test"]["permissions"] == {"contents": "read"}
    assert rel_jobs["build-windows-agent"]["permissions"] == {"contents": "read"}
    assert rel_jobs["build-portal-bundle"]["permissions"] == {"contents": "read"}
    assert rel_jobs["release-bundle"]["permissions"] == {"contents": "write"}
    assert rel_jobs["docker-image"]["permissions"] == {"contents": "read", "packages": "write"}
    assert set(rel_jobs["release-bundle"]["needs"]) == {"build-portal-bundle", "build-windows-agent"}
    assert set(rel_jobs["docker-image"]["needs"]) == {"build-portal-bundle", "build-windows-agent"}

    release_bundle_text = json.dumps(rel_jobs["release-bundle"]["steps"])
    for expected_asset in (
        "family-mcp-portal-bundle.tar.gz",
        "fmp-agent-windows-amd64.exe",
        "fmp-agent-windows-arm64.exe",
        "install-windows-agent.ps1",
        "SHA256SUMS",
    ):
        assert expected_asset in release_bundle_text, f"Missing {expected_asset} in release-bundle"
    assert "sha256sum -c SHA256SUMS" in release_bundle_text
    assert "dev-notes" in json.dumps(rel_jobs["build-portal-bundle"]["steps"])

    # 3. Static SEC-03 / SEC-12 / Zero-CDN audit on qr_canvas.js (and parental Web UI)
    qr_js = (REPO_ROOT / "app" / "web" / "static" / "qr_canvas.js").read_text(encoding="utf-8")
    assert "export function encodeQr(" in qr_js
    assert "export function renderQrToCanvas(" in qr_js
    assert "export function clearQrCanvas(" in qr_js
    assert "http://" not in qr_js and "https://" not in qr_js  # 100% offline zero-CDN

    for target_path in (
        REPO_ROOT / "app" / "web" / "static" / "qr_canvas.js",
        REPO_ROOT / "app" / "web" / "static" / "tab_parental.js",
        REPO_ROOT / "app" / "web" / "index.html",
    ):
        content = target_path.read_text(encoding="utf-8")
        for forbidden in (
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
        ):
            assert forbidden not in content, f"SEC-03/SEC-12 violation {forbidden!r} in {target_path.name}"


def test_sec23_agent_check_update_strips_params_and_logs_update_result(tmp_path: Path):
    admin_secret = f"Adm_{secrets.token_hex(8)}!"
    cfg = _make_settings(tmp_path / "upd_ws", admin_password=admin_secret)
    app = create_app(settings=cfg, start_wss=False)
    admin_hdr = {"X-Admin-Password": admin_secret}

    with TestClient(app) as client:
        _, ep = _create_child_and_endpoint(client, admin_hdr, slug="be_upd", display_name="Bé Update")
        ep_id = ep["id"]
        paired = _pair_endpoint(client, admin_hdr, ep_id)
        ag_tok = paired["agent_token"]
        tok_hash = hashlib.sha256(ag_tok.encode("utf-8")).hexdigest()

        with client.websocket_connect("/ws/agent", headers={"Authorization": f"Bearer {ag_tok}"}) as ws:
            ws.send_json({"v": 1, "id": "h1", "type": "hello", "payload": {"agent_version": "0.3.1"}})
            assert ws.receive_json()["type"] == "hello_ack"
            assert ws.receive_json()["type"] == "policy_sync"

            # Remote check_update MUST strip arbitrary url/repo params (SEC-23) and include valid cmd_hmac
            r_cmd = client.post(
                f"/api/parental/endpoints/{ep_id}/command",
                headers=admin_hdr,
                json={"action": "check_update", "params": {"url": "https://evil.example.com/a.exe", "repo": "evil/repo"}},
            )
            assert r_cmd.status_code == 200, r_cmd.text
            cmd_res = r_cmd.json()
            assert cmd_res["ok"] is True and cmd_res["delivered"] is True

            pushed = ws.receive_json()
            assert pushed["type"] == "command"
            payload = pushed["payload"]
            assert payload["action"] == "check_update"
            assert payload["params"] == {}
            got_hmac = payload.pop("cmd_hmac")
            canon = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            expected_hmac = hmac.new(tok_hash.encode("utf-8"), canon, hashlib.sha256).hexdigest()
            assert hmac.compare_digest(got_hmac, expected_hmac)

            # Agent sends update_result event -> server acknowledges and records in parental_events
            ws.send_json(
                {
                    "v": 1,
                    "id": "ev_upd_1",
                    "type": "event",
                    "payload": {
                        "kind": "update_result",
                        "reason": "updated_restarting",
                        "detail": {
                            "status": "updated_restarting",
                            "current_version": "0.3.1",
                            "target_version": "v0.3.2",
                            "detail": "Đã cập nhật và đang khởi động lại Agent.",
                        },
                    },
                }
            )
            ack = ws.receive_json()
            assert ack["type"] == "event_ack"
            assert ack["payload"]["ok"] is True
            assert ack["payload"]["kind"] == "update_result"
            assert ack["payload"]["status"] == "updated_restarting"

            # Burst spam within 10s with forged status & empty detail string MUST NOT evict logs or dump raw dict
            ws.send_json(
                {
                    "v": 1,
                    "id": "ev_upd_2",
                    "type": "event",
                    "payload": {
                        "kind": "update_result",
                        "reason": "forged_evil_status",
                        "detail": {
                            "status": "forged_evil_status",
                            "current_version": "0.3.1",
                            "target_version": "v0.3.2",
                            "detail": "",
                        },
                    },
                }
            )
            ack2 = ws.receive_json()
            assert ack2["type"] == "event_ack"
            assert ack2["payload"]["ok"] is True
            assert ack2["payload"]["status"] == "unknown"

            # Reset cooldown directly and send empty-detail dict to confirm raw dict is never stringified into summary
            app.state.agent_hub._update_log_at.clear()
            ws.send_json(
                {
                    "v": 1,
                    "id": "ev_upd_3",
                    "type": "event",
                    "payload": {
                        "kind": "update_result",
                        "detail": {
                            "status": "up_to_date",
                            "current_version": "0.3.2",
                            "target_version": "0.3.2",
                            "detail": "",
                        },
                    },
                }
            )
            ack3 = ws.receive_json()
            assert ack3["type"] == "event_ack"
            assert ack3["payload"]["status"] == "up_to_date"

        events = app.state.parental.store.list_events(limit=20)
        upd_events = [e for e in events if e["event_type"] == "agent_update"]
        # Only ev_upd_1 and ev_upd_3 should be logged (ev_upd_2 was throttled)
        assert len(upd_events) == 2, f"Expected 2 agent_update events, got {upd_events}"
        assert any("v0.3.2" in e["summary"] for e in upd_events)
        assert all("{" not in e["summary"] and "}" not in e["summary"] for e in upd_events)

