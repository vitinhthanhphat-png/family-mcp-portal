# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit tests for Pack 4 Smart Hybrid Media (LAN-first + signed public HTTPS fallback, video tools)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.config import Settings
from app.core.plugin_base import ToolContext
from app.core.registry import PluginRegistry
from app.db import Database
from app.plugins import pack4_kids_media, register_all_packs


def _make_env(
    tmp_path: Path,
    music_url: str = "http://192.168.50.176:8765",
    *,
    block_private_upstreams: bool = False,
) -> tuple[Settings, Database, PluginRegistry]:
    settings = Settings(
        port=8090,
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        admin_password="",
        api_token="",
        public_base_url="",
        music_server_url=music_url,
        block_private_upstreams=block_private_upstreams,
        tz="Asia/Ho_Chi_Minh",
    )
    db = Database(settings.db_path)
    reg = PluginRegistry()
    register_all_packs(reg)
    return settings, db, reg


class _FakeStreamResp:
    def __init__(self, payload: Any, status_code: int = 200):
        self.status_code = status_code
        raw = payload if isinstance(payload, bytes) else json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._raw = raw
        self.headers = {"content-type": "application/json", "content-length": str(len(raw))}

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args: Any):
        return False

    async def aiter_bytes(self, chunk_size: int = 16384):
        for i in range(0, len(self._raw), max(1, chunk_size)):
            yield self._raw[i : i + chunk_size]


def _patch_httpx(monkeypatch: pytest.MonkeyPatch, handler: Any) -> list[tuple[str, dict[str, Any] | None]]:
    calls: list[tuple[str, dict[str, Any] | None]] = []

    class _FakeClient:
        def __init__(self, *args: Any, **kwargs: Any):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args: Any):
            return False

        def stream(self, method: str, url: str, params: dict[str, Any] | None = None, **kwargs: Any):
            calls.append((url, params))
            return handler(url, params)

    monkeypatch.setattr(httpx, "AsyncClient", _FakeClient)
    return calls


def test_pick_hybrid_urls_rules():
    base = "http://192.168.50.176:8765"
    lan = f"{base}/stream.mp3?id=abc"
    pub = "https://music.example.com/stream.mp3?id=abc&st=1900000000.deadbeef"

    # Both valid & distinct
    assert pack4_kids_media._pick_hybrid_urls(
        {"audio_url": lan, "lan_audio_url": lan, "public_audio_url": pub},
        base,
        "audio_url",
        "lan_audio_url",
        "public_audio_url",
        block_private=False,
    ) == (lan, pub)

    # Identical fallback cleared
    assert pack4_kids_media._pick_hybrid_urls(
        {"audio_url": lan, "lan_audio_url": lan, "public_audio_url": lan},
        base,
        "audio_url",
        "lan_audio_url",
        "public_audio_url",
        block_private=False,
    ) == (lan, "")

    # Invalid primary promotes valid public fallback
    assert pack4_kids_media._pick_hybrid_urls(
        {"audio_url": "http://127.0.0.1/bad", "lan_audio_url": "javascript:alert(1)", "public_audio_url": pub},
        base,
        "audio_url",
        "lan_audio_url",
        "public_audio_url",
        block_private=False,
    ) == (pub, "")

    # block_private=True rejects LAN private IP and promotes public HTTPS
    assert pack4_kids_media._pick_hybrid_urls(
        {"audio_url": lan, "lan_audio_url": lan, "public_audio_url": pub},
        base,
        "audio_url",
        "lan_audio_url",
        "public_audio_url",
        block_private=True,
    ) == (pub, "")

    # Invalid fallback cleared while keeping valid primary
    assert pack4_kids_media._pick_hybrid_urls(
        {"audio_url": lan, "public_audio_url": "http://169.254.169.254/latest/meta-data/"},
        base,
        "audio_url",
        "lan_audio_url",
        "public_audio_url",
        block_private=False,
    ) == (lan, "")

    # Both invalid -> empty tuple
    assert pack4_kids_media._pick_hybrid_urls(
        {"audio_url": "file:///etc/passwd", "public_audio_url": "http://127.0.0.1:9/x"},
        base,
        "audio_url",
        "lan_audio_url",
        "public_audio_url",
        block_private=False,
    ) == ("", "")


def test_music_play_lan_only_and_hybrid_signed_url(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    base = "http://192.168.50.176:8765"
    lan_url = f"{base}/stream.mp3?id=yt123"
    signed_pub = "https://music.example.com/stream.mp3?id=yt123&st=1900000000.a1b2c3d4"
    mode = {"type": "lan_only"}

    def _handler(url: str, params: dict[str, Any] | None):
        if url.endswith("/library/find"):
            return _FakeStreamResp(
                {
                    "title": "Ru Con",
                    "artist": "Kho Nhạc",
                    "audio_url": "/library/stream?f=Ru%20Con.mp3",
                    "lan_audio_url": f"{base}/library/stream?f=Ru%20Con.mp3",
                    "public_audio_url": "https://music.example.com/library/stream?f=Ru%20Con.mp3&st=1900000000.lib99",
                }
            )
        if url.endswith("/stream_pcm"):
            if mode["type"] == "lan_only":
                return _FakeStreamResp(
                    {
                        "title": "Con Cò Bé Bé",
                        "artist": "Xuân Mai",
                        "id": "yt123",
                        "audio_url": lan_url,
                        "lan_audio_url": lan_url,
                        "public_audio_url": "",
                    }
                )
            if mode["type"] == "hybrid_signed":
                return _FakeStreamResp(
                    {
                        "title": "Bắc Kim Thang",
                        "artist": "Thiếu Nhi",
                        "id": "yt123",
                        "audio_url": lan_url,
                        "lan_audio_url": lan_url,
                        "public_audio_url": signed_pub,
                    }
                )
            return _FakeStreamResp(
                {
                    "title": "Legacy Key",
                    "artist": "R1",
                    "id": "yt999",
                    "audio_url": lan_url,
                    "lan_audio_url": lan_url,
                    "public_audio_url": "https://music.example.com/k/secret_bridge_key_77/stream.mp3?id=yt999",
                }
            )
        return _FakeStreamResp({}, status_code=404)

    _patch_httpx(monkeypatch, _handler)
    settings, db, reg = _make_env(tmp_path, music_url=base)
    ctx = ToolContext(db=db, settings=settings, device_id="dev_hyb")

    # 1. LAN-only
    r_lan = asyncio.run(reg.execute("music_play", {"song": "Con Cò Bé Bé"}, ctx))
    assert r_lan.ok is True
    assert f'self.music.play_url(url="{lan_url}"' in r_lan.text
    assert "fallback_url=" not in r_lan.text
    assert r_lan.data["audio_url"] == lan_url
    assert "fallback_url" not in r_lan.data
    assert r_lan.device_action == {
        "type": "play_audio",
        "url": lan_url,
        "fallback_url": "",
        "title": "Con Cò Bé Bé",
        "artist": "Xuân Mai",
    }

    # 2. LAN + Public HTTPS signed ?st= preserved intact (NOT redacted!)
    mode["type"] = "hybrid_signed"
    r_hyb = asyncio.run(reg.execute("music_play", {"song": "Bắc Kim Thang"}, ctx))
    assert r_hyb.ok is True
    assert f'url="{lan_url}"' in r_hyb.text
    assert f'fallback_url="{signed_pub}"' in r_hyb.text
    assert "st=1900000000.a1b2c3d4" in r_hyb.text
    assert r_hyb.data["fallback_url"] == signed_pub
    assert r_hyb.device_action["fallback_url"] == signed_pub

    # 3. Legacy /k/<secret> redacted in text/data while preserved in device_action
    mode["type"] = "legacy_key"
    r_key = asyncio.run(reg.execute("music_play", {"song": "Legacy Key"}, ctx))
    assert r_key.ok is True
    assert "secret_bridge_key_77" not in r_key.text
    assert "/k/***" in r_key.text
    assert "secret_bridge_key_77" not in json.dumps(r_key.data)
    assert "secret_bridge_key_77" in r_key.device_action["fallback_url"]

    # 4. Local library branch (prefer_local=True) with hybrid signed URL
    r_loc = asyncio.run(reg.execute("music_play", {"song": "Ru Con", "prefer_local": True}, ctx))
    assert r_loc.ok is True
    assert r_loc.data["source"] == "library"
    assert "self.music.play_url(" in r_loc.text
    assert "st=1900000000.lib99" in r_loc.text
    assert r_loc.device_action["fallback_url"].endswith("st=1900000000.lib99")
    db.close()


def test_music_play_rejects_ssrf_and_invalid_urls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    base = "http://192.168.50.176:8765"
    payload = {"title": "Evil", "audio_url": "http://169.254.169.254/latest/meta-data/"}

    def _handler(url: str, params: dict[str, Any] | None):
        return _FakeStreamResp(payload)

    _patch_httpx(monkeypatch, _handler)
    settings, db, reg = _make_env(tmp_path, music_url=base)
    ctx = ToolContext(db=db, settings=settings)

    for bad_url in (
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/secret.mp3",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "http://evil.example.com/a\nb.mp3",
    ):
        payload["audio_url"] = bad_url
        res = asyncio.run(reg.execute("music_play", {"song": "bad"}, ctx))
        assert res.ok is False, f"Expected rejection for {bad_url}"
        assert res.device_action is None

    db.close()


def test_radio_play_hybrid_and_tool_chaining_hint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    base = "http://192.168.50.176:8765"
    lan = f"{base}/radio/stream?id=vov1"
    signed_pub = "https://music.example.com/radio/stream?id=vov1&st=1900000000.rad01"

    def _handler(url: str, params: dict[str, Any] | None):
        if url.endswith("/radio"):
            return _FakeStreamResp(
                [
                    {
                        "name": "VOV1 Tin Tức",
                        "url": lan,
                        "lan_audio_url": lan,
                        "public_audio_url": signed_pub,
                    },
                    {
                        "name": "Evil Station",
                        "url": "http://127.0.0.1:9999/admin",
                    },
                    {
                        "name": "VOV Giao Thông",
                        "stream_url": "https://radio.example.com/vovgt.mp3",
                    },
                ]
            )
        return _FakeStreamResp({}, status_code=404)

    _patch_httpx(monkeypatch, _handler)
    settings, db, reg = _make_env(tmp_path, music_url=base)
    ctx = ToolContext(db=db, settings=settings)

    res = asyncio.run(reg.execute("radio_play", {"query": "VOV"}, ctx))
    assert res.ok is True
    assert "VOV1 Tin Tức" in res.text
    assert "VOV Giao Thông" in res.text
    assert "Evil Station" not in res.text
    assert f'self.music.play_url(url="{lan}", fallback_url="{signed_pub}"' in res.text
    assert res.data["stations"][0]["fallback_url"] == signed_pub
    assert len(res.data["stations"]) == 2
    assert res.device_action == {
        "type": "play_audio",
        "url": lan,
        "fallback_url": signed_pub,
        "title": "VOV1 Tin Tức",
    }
    db.close()


def test_video_play_youtube_local_and_unsafe_rejection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    base = "http://192.168.50.176:8765"
    lan_vid = f"{base}/stream.mjpeg?id=ytVid1&w=288&h=192&fps=10&q=8"
    pub_vid = "https://music.example.com/stream.mjpeg?id=ytVid1&w=240&h=160&fps=8&q=11&st=1900000000.v1"
    lan_aud = f"{base}/stream.mp3?id=ytVid1"
    pub_aud = "https://music.example.com/stream.mp3?id=ytVid1&st=1900000000.a1"
    state = {"mode": "youtube_hybrid"}

    def _handler(url: str, params: dict[str, Any] | None):
        if url.endswith("/video_play"):
            if state["mode"] == "youtube_hybrid":
                return _FakeStreamResp(
                    {
                        "id": "ytVid1",
                        "title": "Hoạt hình Gấu Con",
                        "artist": "Kênh Thiếu Nhi",
                        "source": "youtube",
                        "video_url": lan_vid,
                        "lan_video_url": lan_vid,
                        "public_video_url": pub_vid,
                        "audio_url": lan_aud,
                        "lan_audio_url": lan_aud,
                        "public_audio_url": pub_aud,
                    }
                )
            if state["mode"] == "local_offline":
                assert params is not None and params.get("prefer_local") == "1"
                return _FakeStreamResp(
                    {
                        "id": "gau_con.mp4",
                        "title": 'Phim "Gấu Con"\nHD',
                        "artist": "Offline",
                        "source": "local",
                        "video_url": f"{base}/stream.mjpeg?f=gau_con.mp4&w=288&h=192&fps=10&q=8",
                        "audio_url": f"{base}/videos/audio.mp3?f=gau_con.mp4",
                    }
                )
            if state["mode"] == "unsafe":
                return _FakeStreamResp(
                    {
                        "title": "Evil Video",
                        "video_url": "http://127.0.0.1:8765/stream.mjpeg?id=bad",
                        "public_video_url": "javascript:alert(1)",
                    }
                )
            return _FakeStreamResp({"title": "Empty"})
        return _FakeStreamResp({}, status_code=404)

    calls = _patch_httpx(monkeypatch, _handler)
    settings, db, reg = _make_env(tmp_path, music_url=base)
    ctx = ToolContext(db=db, settings=settings)

    # 1. YouTube hybrid with all 4 signed URLs
    r_yt = asyncio.run(reg.execute("video_play", {"query": "hoat hinh gau con"}, ctx))
    assert r_yt.ok is True
    assert calls[-1][1] == {"q": "hoat hinh gau con", "prefer_local": "0"}
    assert "[YouTube]" in r_yt.text
    assert f'self.video.play(video_url="{lan_vid}"' in r_yt.text
    assert f'fallback_video_url="{pub_vid}"' in r_yt.text
    assert f'audio_url="{lan_aud}"' in r_yt.text
    assert f'fallback_audio_url="{pub_aud}"' in r_yt.text
    assert r_yt.device_action == {
        "type": "play_video",
        "video_url": lan_vid,
        "fallback_video_url": pub_vid,
        "audio_url": lan_aud,
        "fallback_audio_url": pub_aud,
        "title": "Hoạt hình Gấu Con",
        "artist": "Kênh Thiếu Nhi",
        "source": "youtube",
    }

    # 2. Local offline (prefer_local=True), optional fallback args omitted in hint, sanitized title
    state["mode"] = "local_offline"
    r_loc = asyncio.run(reg.execute("video_play", {"query": "gau con", "prefer_local": True}, ctx))
    assert r_loc.ok is True
    assert "[Offline]" in r_loc.text
    assert "fallback_video_url=" not in r_loc.text
    assert "fallback_audio_url=" not in r_loc.text
    assert "\n" not in r_loc.data["title"]
    assert r_loc.data["source"] == "local"
    assert r_loc.device_action["fallback_video_url"] == ""
    assert r_loc.device_action["fallback_audio_url"] == ""

    # 3. Unsafe video URL rejected
    state["mode"] = "unsafe"
    r_bad = asyncio.run(reg.execute("video_play", {"query": "evil"}, ctx))
    assert r_bad.ok is False
    assert r_bad.device_action is None

    # 4. Empty video URL rejected
    state["mode"] = "empty"
    r_empty = asyncio.run(reg.execute("video_play", {"query": "nothing"}, ctx))
    assert r_empty.ok is False
    assert r_empty.device_action is None
    db.close()


def test_video_search_tags_and_404_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    base = "http://192.168.50.176:8765"
    state = {"fallback": False}

    def _handler(url: str, params: dict[str, Any] | None):
        if url.endswith("/videos/search"):
            if state["fallback"]:
                return _FakeStreamResp({"error": "not found"}, status_code=404)
            return _FakeStreamResp(
                [
                    {"id": "gau.mp4", "title": "Phim Gia Đình", "channel": "Offline Library", "source": "local"},
                    {"id": "abc123", "title": "Hoạt hình Doraemon", "channel": "Cartoon VN", "source": "youtube"},
                ]
            )
        if url.endswith("/search"):
            return _FakeStreamResp(
                [
                    {"id": "old1", "title": "Bài cũ trên R1", "channel": "Legacy Channel"},
                ]
            )
        return _FakeStreamResp({}, status_code=404)

    calls = _patch_httpx(monkeypatch, _handler)
    settings, db, reg = _make_env(tmp_path, music_url=base)
    ctx = ToolContext(db=db, settings=settings)

    # 1. Normal merged search with [Offline] and [YouTube] tags + limit clamping
    r1 = asyncio.run(reg.execute("video_search", {"query": "hoạt hình", "limit": 99}, ctx))
    assert r1.ok is True
    assert calls[-1][1] == {"q": "hoạt hình", "n": 10}
    assert "1. [Offline] Phim Gia Đình (Offline Library)" in r1.text
    assert "2. [YouTube] Hoạt hình Doraemon (Cartoon VN)" in r1.text
    assert r1.data["items"][0]["source"] == "local"
    assert r1.data["items"][1]["source"] == "youtube"

    # 2. 404 fallback to /search (older Music Server)
    calls.clear()
    state["fallback"] = True
    r2 = asyncio.run(reg.execute("video_search", {"query": "doraemon", "limit": 3}, ctx))
    assert r2.ok is True
    assert len(calls) == 2
    assert calls[0][0].endswith("/videos/search")
    assert calls[1][0].endswith("/search")
    assert calls[1][1] == {"q": "doraemon", "n": 3}
    assert "1. [YouTube] Bài cũ trên R1 (Legacy Channel)" in r2.text
    db.close()
