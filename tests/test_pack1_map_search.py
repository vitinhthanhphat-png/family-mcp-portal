# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline unit tests for Pack 1 vn_map_search tool (SSRF-safe, mocked HTTP)."""

from __future__ import annotations

import asyncio
import json
import math
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from app.config import Settings
from app.core.plugin_base import ToolContext
from app.core.registry import PluginRegistry
from app.db import Database
from app.plugins import pack1_vietnam_life as pack1


def _make_ctx(tmp_path: Path, kids_mode: bool = False) -> tuple[Database, PluginRegistry, ToolContext]:
    settings = Settings(
        port=8090,
        data_dir=tmp_path,
        db_path=tmp_path / "test_map.db",
        admin_password="",
        api_token="",
        public_base_url="",
        music_server_url="",
        tz="Asia/Ho_Chi_Minh",
    )
    db = Database(settings.db_path)
    reg = PluginRegistry()
    pack1.register(reg)
    ctx = ToolContext(db=db, settings=settings, kids_mode=kids_mode)
    return db, reg, ctx


def _sample_nominatim_payload(
    name: str = "Bệnh viện Chợ Rẫy",
    display_name: str = "Bệnh viện Chợ Rẫy, 201B Nguyễn Chí Thanh, Phường 12, Quận 5, TP.HCM, Việt Nam",
    lat: Any = "10.7577",
    lon: Any = "106.6596",
) -> bytes:
    return json.dumps(
        [
            {
                "name": name,
                "display_name": display_name,
                "lat": lat,
                "lon": lon,
            }
        ],
        ensure_ascii=False,
    ).encode("utf-8")


def test_vn_map_search_valid_place(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    async def fake_fetch(client: httpx.AsyncClient, method: str, url: str, max_bytes: int, **kwargs: Any):
        captured["method"] = method
        captured["url"] = url
        captured["max_bytes"] = max_bytes
        captured["kwargs"] = kwargs
        return 200, _sample_nominatim_payload(), {"content-type": "application/json"}

    monkeypatch.setattr(pack1, "fetch_bounded_bytes", fake_fetch)
    db, reg, ctx = _make_ctx(tmp_path)
    try:
        res = asyncio.run(reg.execute("vn_map_search", {"query": "Bệnh viện Chợ Rẫy"}, ctx))
    finally:
        db.close()

    assert res.ok is True
    assert captured["method"] == "GET"
    assert captured["url"] == "https://nominatim.openstreetmap.org/search"
    assert captured["max_bytes"] == pack1.MAX_API_HTTP_BYTES
    assert captured["kwargs"]["follow_redirects"] is False
    assert captured["kwargs"]["headers"]["User-Agent"] == "family-mcp-portal/1.0 (Vietnam Life Pack)"
    assert captured["kwargs"]["params"]["q"] == "Bệnh viện Chợ Rẫy"
    assert captured["kwargs"]["params"]["countrycodes"] == "vn"
    assert captured["kwargs"]["params"]["accept-language"] == "vi"

    assert res.data["found"] is True
    assert res.data["query"] == "Bệnh viện Chợ Rẫy"
    assert res.data["name"] == "Bệnh viện Chợ Rẫy"
    assert "201B Nguyễn Chí Thanh" in res.data["address"]
    assert math.isfinite(res.data["lat"]) and math.isclose(res.data["lat"], 10.7577, abs_tol=1e-6)
    assert math.isfinite(res.data["lon"]) and math.isclose(res.data["lon"], 106.6596, abs_tol=1e-6)
    assert res.data["zoom"] == 15
    assert res.data["source"] == "OpenStreetMap Nominatim / Esri"

    parsed = urlparse(res.data["image_url"])
    assert parsed.scheme == "https"
    assert parsed.netloc == "server.arcgisonline.com"
    assert parsed.path == "/ArcGIS/rest/services/World_Street_Map/MapServer/export"
    qs = parse_qs(parsed.query)
    assert qs["bboxSR"] == ["4326"]
    assert qs["size"] == ["480,236"]
    assert qs["imageSR"] == ["3857"]
    assert qs["format"] == ["jpg"]
    assert qs["f"] == ["image"]
    lon_min, lat_min, lon_max, lat_max = [float(v) for v in qs["bbox"][0].split(",")]
    assert lon_min < res.data["lon"] < lon_max
    assert lat_min < res.data["lat"] < lat_max

    assert "Bệnh viện Chợ Rẫy" in res.text
    assert "self.map.show_location" in res.text
    assert "10.757700" in res.text and "106.659600" in res.text


def test_vn_map_search_rejects_empty_and_overlong_queries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    called = False

    async def fail_if_called(*args: Any, **kwargs: Any):
        nonlocal called
        called = True
        raise AssertionError("fetch_bounded_bytes must not be called for invalid queries")

    monkeypatch.setattr(pack1, "fetch_bounded_bytes", fail_if_called)
    db, reg, ctx = _make_ctx(tmp_path)
    try:
        res_empty = asyncio.run(reg.execute("vn_map_search", {"query": ""}, ctx))
        res_ws = asyncio.run(reg.execute("vn_map_search", {"query": "   \t\n  "}, ctx))
        res_long = asyncio.run(reg.execute("vn_map_search", {"query": "A" * 161}, ctx))
        res_combined_long = asyncio.run(reg.execute("vn_map_search", {"query": "A" * 150, "city": "TP. Hồ Chí Minh"}, ctx))
    finally:
        db.close()

    assert called is False
    for res in (res_empty, res_ws, res_long, res_combined_long):
        assert res.ok is False
        assert res.text


def test_vn_map_search_empty_result_array(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_fetch(*args: Any, **kwargs: Any):
        return 200, b"[]", {}

    monkeypatch.setattr(pack1, "fetch_bounded_bytes", fake_fetch)
    db, reg, ctx = _make_ctx(tmp_path)
    try:
        res = asyncio.run(reg.execute("vn_map_search", {"query": "Địa điểm không tồn tại XYZ"}, ctx))
    finally:
        db.close()

    assert res.ok is False
    assert res.data["found"] is False
    assert "Không tìm thấy" in res.text


@pytest.mark.parametrize(
    "behavior",
    [
        "http_500",
        "timeout",
        "connect_error",
        "invalid_json",
        "non_list_json",
        "nan_lat",
        "inf_lon",
        "neg_inf_lat",
        "out_of_range_lat",
        "out_of_range_lon",
    ],
)
def test_vn_map_search_error_and_coord_validation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    behavior: str,
) -> None:
    async def fake_fetch(*args: Any, **kwargs: Any):
        if behavior == "http_500":
            return 500, b"Internal Server Error", {}
        if behavior == "timeout":
            raise httpx.TimeoutException("timed out")
        if behavior == "connect_error":
            raise httpx.ConnectError("network down")
        if behavior == "invalid_json":
            return 200, b"{not-valid-json", {}
        if behavior == "non_list_json":
            return 200, b'{"error": "bad shape"}', {}
        if behavior == "nan_lat":
            return 200, _sample_nominatim_payload(lat="nan", lon="106.65"), {}
        if behavior == "inf_lon":
            return 200, _sample_nominatim_payload(lat="10.75", lon="inf"), {}
        if behavior == "neg_inf_lat":
            return 200, _sample_nominatim_payload(lat="-inf", lon="106.65"), {}
        if behavior == "out_of_range_lat":
            return 200, _sample_nominatim_payload(lat="95.0", lon="106.65"), {}
        if behavior == "out_of_range_lon":
            return 200, _sample_nominatim_payload(lat="10.75", lon="181.0"), {}
        raise AssertionError(behavior)

    monkeypatch.setattr(pack1, "fetch_bounded_bytes", fake_fetch)
    db, reg, ctx = _make_ctx(tmp_path)
    try:
        res = asyncio.run(reg.execute("vn_map_search", {"query": "Hồ Gươm"}, ctx))
    finally:
        db.close()

    assert res.ok is False
    assert res.text


def test_vn_map_search_zoom_clamp_and_city_hint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen_queries: list[str] = []

    async def fake_fetch(client: httpx.AsyncClient, method: str, url: str, max_bytes: int, **kwargs: Any):
        seen_queries.append(kwargs["params"]["q"])
        return 200, _sample_nominatim_payload(name="Hồ Gươm", display_name="Hồ Gươm, Hoàn Kiếm, Hà Nội", lat="21.0285", lon="105.8542"), {}

    monkeypatch.setattr(pack1, "fetch_bounded_bytes", fake_fetch)
    db, reg, ctx = _make_ctx(tmp_path)
    try:
        res_low = asyncio.run(reg.execute("vn_map_search", {"query": "Hồ Gươm", "zoom": 2, "city": "Hà Nội"}, ctx))
        res_high = asyncio.run(reg.execute("vn_map_search", {"query": "Hồ Gươm", "zoom": 99}, ctx))
        res_default = asyncio.run(reg.execute("vn_map_search", {"query": "Hồ Gươm", "zoom": True}, ctx))
    finally:
        db.close()

    assert res_low.ok and res_low.data["zoom"] == 10
    assert res_high.ok and res_high.data["zoom"] == 17
    assert res_default.ok and res_default.data["zoom"] == 15
    assert seen_queries == ["Hồ Gươm, Hà Nội", "Hồ Gươm", "Hồ Gươm"]

    # Deterministic ArcGIS URL & polar clamp safety
    url_north = pack1._build_arcgis_export_url(89.9, 105.8, 12)
    url_south = pack1._build_arcgis_export_url(-89.9, 105.8, 12)
    assert url_north == pack1._build_arcgis_export_url(85.0, 105.8, 12)
    assert url_south == pack1._build_arcgis_export_url(-85.0, 105.8, 12)
    assert url_north.startswith("https://server.arcgisonline.com/")


def test_pack1_registers_vn_map_search_and_existing_tools(tmp_path: Path) -> None:
    db, reg, _ctx = _make_ctx(tmp_path)
    try:
        pack_tools = [t for t in reg.list_all_tools() if t.pack_id == "vietnam_life"]
    finally:
        db.close()

    names = {t.name for t in pack_tools}
    expected = {
        "vn_weather",
        "vn_lunar_calendar",
        "vn_news",
        "web_search",
        "vn_finance",
        "vn_life_utils",
        "vn_map_search",
    }
    assert len(pack_tools) == 7
    assert names == expected

    map_tool = next(t for t in pack_tools if t.name == "vn_map_search")
    assert map_tool.kids_safe is True
    assert map_tool.pack_id == "vietnam_life"
