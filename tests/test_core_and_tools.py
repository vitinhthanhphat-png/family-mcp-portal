# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit tests for core modules, Lunar Calendar, STEM, Family Hub, Quiz & R1 Music integration."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.config import Settings
from app.core.plugin_base import ToolContext
from app.core.registry import PluginRegistry
from app.core.vietnamese import can_chi_year, describe_vietnamese_date, lunar_to_solar, remove_diacritics, solar_to_lunar
from app.db import Database
from app.plugins import register_all_packs


def _make_env(tmp_path: Path, music_url: str = "") -> tuple[Settings, Database, PluginRegistry]:
    settings = Settings(
        port=8090,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        admin_password="",
        api_token="",
        public_base_url="",
        music_server_url=music_url,
        tz="Asia/Ho_Chi_Minh",
    )
    db = Database(settings.db_path)
    reg = PluginRegistry()
    register_all_packs(reg)
    return settings, db, reg


def test_vietnamese_diacritics_and_lunar_calendar():
    assert remove_diacritics("Đà Nẵng — Ngày Giỗ Tổ Hùng Vương") == "da nang — ngay gio to hung vuong"
    # Tet 2025 (At Ty): 29/01/2025 == 01/01/2025 Lunar
    ld, lm, ly, leap = solar_to_lunar(29, 1, 2025)
    assert (ld, lm, ly, leap) == (1, 1, 2025, False)
    assert can_chi_year(2025) == "Ất Tỵ"
    # Round-trip lunar -> solar
    assert lunar_to_solar(1, 1, 2025) == (29, 1, 2025)
    # Tet 2026 (Binh Ngo): 17/02/2026 == 01/01/2026 Lunar
    assert solar_to_lunar(17, 2, 2026) == (1, 1, 2026, False)
    assert can_chi_year(2026) == "Bính Ngọ"
    import datetime as dt
    info = describe_vietnamese_date(dt.date(2026, 2, 17))
    assert any("Tết Nguyên Đán" in h for h in info["holidays"])


def test_pack1_life_utils_and_lunar_tool(tmp_path: Path):
    settings, db, reg = _make_env(tmp_path)
    ctx = ToolContext(db=db, settings=settings)

    res_plate = asyncio.run(reg.execute("vn_life_utils", {"action": "plate", "code": "79A-12345"}, ctx))
    assert res_plate.ok and "Khánh Hòa" in res_plate.text

    res_sal = asyncio.run(reg.execute("vn_life_utils", {"action": "salary", "gross_vnd": 25_000_000, "dependents": 1}, ctx))
    assert res_sal.ok and res_sal.data["net"] > 20_000_000 and res_sal.data["pit"] >= 0

    res_fine = asyncio.run(reg.execute("vn_life_utils", {"action": "traffic_fine", "query": "vượt đèn đỏ"}, ctx))
    assert res_fine.ok and "168" in res_fine.text

    res_cal = asyncio.run(reg.execute("vn_lunar_calendar", {"date": "2026-02-17"}, ctx))
    assert res_cal.ok and "Bính Ngọ" in res_cal.text
    db.close()


def test_pack2_sympy_math_and_science(tmp_path: Path):
    settings, db, reg = _make_env(tmp_path)
    ctx = ToolContext(db=db, settings=settings)

    r1 = asyncio.run(reg.execute("math_solver", {"expression": "x^2 - 5x + 6 = 0"}, ctx))
    assert r1.ok and "2" in r1.text and "3" in r1.text

    r2 = asyncio.run(reg.execute("math_solver", {"expression": "x^3 + 2x", "operation": "diff"}, ctx))
    assert r2.ok and "3*x**2 + 2" in r2.text

    # Reject unsafe injection
    r_bad = asyncio.run(reg.execute("math_solver", {"expression": "__import__('os').system('echo hi')"}, ctx))
    assert not r_bad.ok

    r_chem = asyncio.run(reg.execute("science_calc", {"subject": "chemistry", "formula": "Ca(OH)2"}, ctx))
    assert r_chem.ok and abs(r_chem.data["molar_mass"] - 74.093) < 0.2

    r_phys = asyncio.run(reg.execute("science_calc", {"subject": "physics", "kind": "ohm", "value1": 12, "value2": 4}, ctx))
    assert r_phys.ok and abs(r_phys.data["I"] - 3.0) < 0.01
    db.close()


def test_pack3_family_hub_fts5_and_kids_policy(tmp_path: Path):
    settings, db, reg = _make_env(tmp_path)
    adult_ctx = ToolContext(db=db, settings=settings, kids_mode=False, active_member="ba")
    kids_ctx = ToolContext(db=db, settings=settings, kids_mode=True, active_member="be")

    saved = asyncio.run(
        reg.execute(
            "family_memory_save",
            {"member_tag": "be", "title": "Dị ứng của bé Tin", "content": "Bé Tin bị dị ứng tôm và rất thích khủng long"},
            adult_ctx,
        )
    )
    assert saved.ok
    mem_id = saved.data["id"]

    # Search WITHOUT Vietnamese diacritics
    found = asyncio.run(reg.execute("family_memory_search", {"query": "khung long di ung"}, kids_ctx))
    assert found.ok and "dị ứng tôm" in found.text

    # Kids mode MUST block memory deletion!
    blocked = asyncio.run(reg.execute("family_memory_delete", {"memory_id": mem_id}, kids_ctx))
    assert not blocked.ok and "Kids Mode" in blocked.text

    # Adult can delete
    deleted = asyncio.run(reg.execute("family_memory_delete", {"memory_id": mem_id}, adult_ctx))
    assert deleted.ok

    # Reminders & Shopping: shared ("chung") visible to kids_ctx, adult private ("ba") isolated from kids_ctx
    r_shared = asyncio.run(
        reg.execute(
            "family_reminders",
            {"action": "add", "member_tag": "chung", "title": "Uống thuốc huyết áp cho ông", "due_text": "08:00"},
            adult_ctx,
        )
    )
    assert r_shared.ok
    r_private = asyncio.run(
        reg.execute(
            "family_reminders",
            {"action": "add", "title": "Họp ngân hàng của ba", "due_text": "14:00"},
            adult_ctx,
        )
    )
    assert r_private.ok and r_private.data["member_tag"] == "ba"

    r_list_kids = asyncio.run(reg.execute("family_reminders", {"action": "list"}, kids_ctx))
    assert r_list_kids.ok
    assert "huyết áp" in r_list_kids.text
    assert "Họp ngân hàng" not in r_list_kids.text

    # Kids mode MUST NOT complete an adult private reminder
    r_done_kids = asyncio.run(
        reg.execute("family_reminders", {"action": "done", "reminder_id": r_private.data["id"]}, kids_ctx)
    )
    assert not r_done_kids.ok

    # Adult CAN complete their own private reminder
    r_done_adult = asyncio.run(
        reg.execute("family_reminders", {"action": "done", "reminder_id": r_private.data["id"]}, adult_ctx)
    )
    assert r_done_adult.ok

    s_add = asyncio.run(reg.execute("family_shopping_meal", {"action": "add", "item": "Sữa tươi", "qty": "2 lốc"}, adult_ctx))
    assert s_add.ok
    s_done = asyncio.run(reg.execute("family_shopping_meal", {"action": "done", "item": "sua tuoi"}, adult_ctx))
    assert s_done.ok
    db.close()


def test_pack4_quiz_and_r1_music_integration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    music_base = "https://music.example.com/k/secret_r1_key"
    settings, db, reg = _make_env(tmp_path, music_url=music_base)
    ctx = ToolContext(db=db, settings=settings, device_id="dev_r1_test")

    # Stateful quiz test
    q1 = asyncio.run(reg.execute("family_quiz", {"action": "start"}, ctx))
    assert q1.ok and "Câu 1" in q1.text
    life = asyncio.run(reg.execute("family_quiz", {"action": "lifeline"}, ctx))
    assert life.ok and "50/50" in life.text
    life2 = asyncio.run(reg.execute("family_quiz", {"action": "lifeline"}, ctx))
    assert not life2.ok

    # Mock httpx.AsyncClient (including streaming) to verify exact R1 Music Server API calls & /k/<key> preservation
    seen_urls: list[str] = []

    class FakeResp:
        def __init__(self, payload: Any, status_code: int = 200):
            self._payload = payload
            self.status_code = status_code
            import json as _json

            self._raw = _json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.headers = {"content-type": "application/json", "content-length": str(len(self._raw))}

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args: Any):
            return False

        async def aiter_bytes(self, chunk_size: int = 16384):
            for i in range(0, len(self._raw), max(1, chunk_size)):
                yield self._raw[i : i + chunk_size]

        def raise_for_status(self) -> None:
            if self.status_code >= 400:
                raise RuntimeError("http error")

        def json(self) -> Any:
            return self._payload

    class FakeClient:
        def __init__(self, *args: Any, **kwargs: Any):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args: Any):
            return False

        def _build_resp(self, url: str) -> FakeResp:
            seen_urls.append(url)
            if url.endswith("/stream_pcm"):
                return FakeResp(
                    {
                        "title": "Con Cò Bé Bé",
                        "artist": "Xuân Mai",
                        "id": "abc123XYZ00",
                        "audio_url": f"{music_base}/stream.mp3?id=abc123XYZ00",
                        "lyric_url": "",
                    }
                )
            if url.endswith("/search"):
                return FakeResp([{"id": "vid1", "title": "Bài 1", "channel": "Kênh A"}])
            if url.endswith("/radio"):
                return FakeResp([{"name": "VOV Giao Thông", "url": "http://radio.local/vov"}])
            return FakeResp({}, 404)

        async def get(self, url: str, params: dict[str, Any] | None = None, **kwargs: Any):
            return self._build_resp(url)

        def stream(self, method: str, url: str, params: dict[str, Any] | None = None, **kwargs: Any):
            return self._build_resp(url)

    monkeypatch.setattr(httpx, "AsyncClient", FakeClient)

    play = asyncio.run(reg.execute("music_play", {"song": "Con Cò Bé Bé"}, ctx))
    assert play.ok
    assert play.device_action is not None
    assert play.device_action["type"] == "play_audio"
    assert play.device_action["url"] == f"{music_base}/stream.mp3?id=abc123XYZ00"
    assert seen_urls[0] == f"{music_base}/stream_pcm"

    search = asyncio.run(reg.execute("music_search", {"query": "nhạc thiếu nhi"}, ctx))
    assert search.ok and "Bài 1" in search.text

    radio = asyncio.run(reg.execute("radio_play", {"query": "VOV"}, ctx))
    assert radio.ok and "VOV Giao Thông" in radio.text
    db.close()
