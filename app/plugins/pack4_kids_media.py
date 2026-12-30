# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Pack 4 — Giải trí, Thiếu nhi & Nhạc R1 (kids_media):
 16. kids_story   : Truyện cổ tích, truyện đêm khuya, kỹ năng sống & tiếu lâm VN
 17. family_quiz  : Trò chơi đố vui Ai Là Triệu Phú (stateful theo thiết bị trong SQLite)
 18. music_play   : Tìm & lấy link phát nhạc MP3 trực tiếp từ TechshareVN-Music-Server-for-AI (Loa R1)
 19. music_search : Tìm danh sách bài hát trên YouTube & thư viện nhạc nội bộ của Music Server R1
 20. radio_play   : Tìm & phát kênh Radio từ TechshareVN-Music-Server-for-AI
 21. video_play   : Tìm & lấy link phát video MJPEG + âm thanh hybrid (LAN/Public) từ Music Server
 22. video_search : Tìm danh sách video (Offline & YouTube) từ Music Server
"""

from __future__ import annotations

import json
import random
from typing import Any
from urllib.parse import urlparse

import httpx

from app.core.plugin_base import ToolContext, ToolDefinition, ToolPackInfo, ToolResult
from app.core.registry import PluginRegistry
from app.security import fetch_bounded_bytes, redact_secrets, validate_outbound_url

MAX_MUSIC_HTTP_BYTES = 512 * 1024

PACK_INFO = ToolPackInfo(
    id="kids_media",
    name_vi="Giải trí, Thiếu nhi & Nhạc R1",
    description_vi="Kể chuyện cho bé, đố vui Ai Là Triệu Phú, và phát nhạc YouTube / Kho nhạc / Radio qua TechshareVN-Music-Server-for-AI.",
    icon="🎵",
    badge="Pack 4",
)

STORIES: dict[str, list[dict[str, str]]] = {
    "co_tich": [
        {
            "title": "Cây Khế (Ăn khế trả vàng)",
            "body": "Ngày xưa có hai anh em, người anh tham lam chiếm hết gia tài, chỉ để cho người em một cây khế nhỏ. "
            "Một hôm chim phượng hoàng đến ăn khế và dặn người em may túi ba gang đi lấy vàng. Nhờ thật thà, người em "
            "chỉ lấy đúng ba gang vàng và sống ấm no, hay giúp đỡ người nghèo. Người anh bắt chước may túi mười hai gang, "
            "tham lam nhét quá nặng nên bị rơi xuống biển. Bài học: Sống thật thà, nhân hậu sẽ luôn gặp điều tốt đẹp.",
        },
        {
            "title": "Thỏ và Rùa",
            "body": "Thỏ chạy rất nhanh nên hay chê Rùa chậm chạp. Rùa nhận lời thi chạy. Giữa đường, Thỏ chủ quan nằm ngủ "
            "dưới gốc cây, còn Rùa cứ kiên trì bước từng bước không nghỉ. Khi Thỏ tỉnh dậy thì Rùa đã cán đích trước. "
            "Bài học: Kiên trì, chăm chỉ và khiêm tốn quan trọng hơn tài năng mà chủ quan.",
        },
    ],
    "dem_khuya": [
        {
            "title": "Đám Mây Nhỏ Đi Ngủ",
            "body": "Khi mặt trời đỏ ửng từ từ lặn sau rặng núi, một đám mây trắng nhỏ bay chậm rãi ngang qua mái nhà. "
            "Gió nhẹ ru những chiếc lá khẽ đung đưa, từng ngôi sao nhỏ bật sáng như những chiếc đèn ngủ trên bầu trời. "
            "Đám mây khẽ ngáp, nằm gối đầu lên vầng trăng cong và chìm vào giấc ngủ thật sâu và bình yên.",
        }
    ],
    "ky_nang": [
        {
            "title": "An toàn khi ở nhà & gặp người lạ",
            "body": "3 quy tắc vàng cho bé: (1) Không tự ý mở cửa cho người lạ khi không có ba mẹ ở nhà; "
            "(2) Không chạm vào ổ điện, bếp nóng hay chai lọ hóa chất; (3) Ghi nhớ số điện thoại của ba mẹ và các số khẩn cấp "
            "Việt Nam: 113 (Công an), 114 (Cứu hỏa), 115 (Cấp cứu).",
        }
    ],
    "tieu_lam": [
        {
            "title": "Trạng Quỳnh thi vẽ giun",
            "body": "Sứ thần phương Bắc thách Trạng Quỳnh vẽ con vật gì nhanh nhất. Sứ vẽ một con chim rất nhanh, còn Trạng "
            "chấm mực lên cả mười đầu ngón tay rồi kéo hai đường ngoằn ngoèo trên giấy, cười nói: 'Đây là mười con giun đang bò!'. "
            "Cả triều đình bật cười khâm phục sự thông minh lém lỉnh của Trạng.",
        }
    ],
}

QUIZ_BANK: list[dict[str, Any]] = [
    {"id": 1, "q": "Thủ đô của Việt Nam là thành phố nào?", "opts": ["A. Đà Nẵng", "B. Hà Nội", "C. Huế", "D. Cần Thơ"], "ans": "B", "exp": "Hà Nội là thủ đô của nước CHXHCN Việt Nam."},
    {"id": 2, "q": "Hành tinh nào gần Mặt Trời nhất trong Hệ Mặt Trời?", "opts": ["A. Sao Thủy", "B. Sao Kim", "C. Trái Đất", "D. Sao Hỏa"], "ans": "A", "exp": "Sao Thủy (Mercury) nằm gần Mặt Trời nhất."},
    {"id": 3, "q": "Số điện thoại khẩn cấp gọi Cứu hỏa tại Việt Nam là số mấy?", "opts": ["A. 112", "B. 113", "C. 114", "D. 115"], "ans": "C", "exp": "113 Công an, 114 Cứu hỏa, 115 Cấp cứu."},
    {"id": 4, "q": "Đỉnh núi cao nhất Việt Nam có tên là gì?", "opts": ["A. Bà Đen", "B. Langbiang", "C. Fansipan", "D. Bạch Mã"], "ans": "C", "exp": "Fansipan (3.143 m) tại Lào Cai được mệnh danh là nóc nhà Đông Dương."},
    {"id": 5, "q": "Nước tinh khiết sôi ở nhiệt độ bao nhiêu độ C (áp suất chuẩn)?", "opts": ["A. 80°C", "B. 90°C", "C. 100°C", "D. 120°C"], "ans": "C", "exp": "Ở áp suất 1 atm, nước sôi ở 100°C."},
    {"id": 6, "q": "Ngày Giỗ Tổ Hùng Vương rơi vào ngày nào Âm lịch hàng năm?", "opts": ["A. 15/1", "B. 10/3", "C. 5/5", "D. 15/8"], "ans": "B", "exp": "Dù ai đi ngược về xuôi, nhớ ngày Giỗ Tổ mùng 10 tháng 3."},
    {"id": 7, "q": "Loài động vật nào có vú nhưng biết bay?", "opts": ["A. Chim cánh cụt", "B. Dơi", "C. Đà điểu", "D. Chuồn chuồn"], "ans": "B", "exp": "Dơi là loài thú (động vật có vú) duy nhất bay thực thụ."},
    {"id": 8, "q": "Trong bảng tuần hoàn, ký hiệu hóa học của Vàng là gì?", "opts": ["A. Ag", "B. Fe", "C. Au", "D. Cu"], "ans": "C", "exp": "Au bắt nguồn từ tiếng Latin 'Aurum'."},
    {"id": 9, "q": "Con sông nào dài nhất thế giới chảy qua châu Phi?", "opts": ["A. Sông Mê Kông", "B. Sông Nile", "C. Sông Hồng", "D. Sông Danube"], "ans": "B", "exp": "Sông Nile dài khoảng 6.650 km."},
    {"id": 10, "q": "Một năm nhuận dương lịch có bao nhiêu ngày?", "opts": ["A. 364", "B. 365", "C. 366", "D. 367"], "ans": "C", "exp": "Năm nhuận có thêm ngày 29/2 nên tổng là 366 ngày."},
]


async def _handle_kids_story(args: dict[str, Any], _ctx: ToolContext) -> ToolResult:
    cat = str(args.get("category") or "co_tich").strip().lower()
    pool = STORIES.get(cat, STORIES["co_tich"])
    chosen = random.choice(pool)
    return ToolResult(text=f"📖 {chosen['title']}\n{chosen['body']}", data=chosen)


async def _handle_family_quiz(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    action = str(args.get("action") or "start").strip().lower()
    sess = ctx.db.get_quiz_session(ctx.device_id)

    def _pick_question(asked: list[int]) -> dict[str, Any]:
        avail = [q for q in QUIZ_BANK if q["id"] not in asked]
        if not avail:
            avail = list(QUIZ_BANK)
        return random.choice(avail)

    if action == "start" or not sess or not sess.get("current_q"):
        q = _pick_question([])
        ctx.db.save_quiz_session(ctx.device_id, 1, 0, q, {"50_50": True}, [q["id"]])
        return ToolResult(
            text=f"🎯 Bắt đầu Ai Là Triệu Phú! Câu 1:\n{q['q']}\n" + " | ".join(q["opts"]),
            data={"level": 1, "score": 0, "question": q["q"], "options": q["opts"]},
        )

    cur_q = sess["current_q"]
    if action == "lifeline":
        lifelines = sess["lifelines"]
        if not lifelines.get("50_50", False):
            return ToolResult(text="Bạn đã dùng hết quyền trợ giúp 50/50 trong lượt chơi này rồi!", ok=False)
        correct_letter = cur_q["ans"]
        wrong_opts = [o for o in cur_q["opts"] if not o.startswith(correct_letter + ".")]
        keep_wrong = random.choice(wrong_opts)
        keep_correct = next(o for o in cur_q["opts"] if o.startswith(correct_letter + "."))
        remaining = sorted([keep_correct, keep_wrong])
        lifelines["50_50"] = False
        ctx.db.save_quiz_session(ctx.device_id, sess["level"], sess["score"], cur_q, lifelines, sess["asked_ids"])
        return ToolResult(text="✨ Trợ giúp 50/50! Chỉ còn 2 đáp án: " + " | ".join(remaining), data={"remaining": remaining})

    if action == "answer":
        ans = str(args.get("answer") or "").strip().upper()[:1]
        if ans not in ("A", "B", "C", "D"):
            return ToolResult(text="Hãy chọn đáp án A, B, C hoặc D nhé!", ok=False)
        if ans == cur_q["ans"]:
            new_score = sess["score"] + 10
            new_level = sess["level"] + 1
            next_q = _pick_question(sess["asked_ids"])
            asked = (sess["asked_ids"] + [next_q["id"]])[-len(QUIZ_BANK) :]
            ctx.db.save_quiz_session(ctx.device_id, new_level, new_score, next_q, sess["lifelines"], asked)
            return ToolResult(
                text=(
                    f"🎉 Chính xác! {cur_q['exp']} (Điểm: {new_score})\n"
                    f"Câu {new_level}: {next_q['q']}\n" + " | ".join(next_q["opts"])
                ),
                data={"correct": True, "score": new_score, "level": new_level},
            )
        final_score = sess["score"]
        ctx.db.clear_quiz_session(ctx.device_id)
        return ToolResult(
            text=f"😅 Tiếc quá! Đáp án đúng là {cur_q['ans']}. {cur_q['exp']} Tổng điểm của bạn: {final_score}. Nói 'chơi lại' để bắt đầu ván mới!",
            data={"correct": False, "final_score": final_score},
        )

    return ToolResult(text=f"Câu {sess['level']} hiện tại: {cur_q['q']}\n" + " | ".join(cur_q["opts"]))


# =============================================================================
# TechshareVN-Music-Server-for-AI (R1 / XiaoZhi / ES3C40P) Integration
# Preserves /k/<bridge_key> prefix seamlessly!
# =============================================================================

def _join_music_url(base: str, path: str) -> str:
    return base.rstrip("/") + "/" + path.lstrip("/")


def _validated_music_base(ctx: ToolContext) -> tuple[str | None, str | None]:
    raw_base = ctx.music_server_url()
    if not raw_base:
        return (
            None,
            "Chưa cấu hình địa chỉ TechshareVN-Music-Server-for-AI (MUSIC_SERVER_URL). Hãy nhập trong tab 'Nhạc R1 & Cài đặt' trên Web Portal.",
        )
    try:
        validated = validate_outbound_url(
            raw_base,
            allowed_schemes=("http", "https"),
            require_tls_public=True,
            block_private=ctx.settings.block_private_upstreams,
        ).rstrip("/")
    except ValueError as exc:
        return None, redact_secrets(f"Địa chỉ Music Server không hợp lệ hoặc bị chặn: {exc}")
    return validated, None


def _validate_audio_action_url(
    raw_url: str,
    base: str,
    *,
    block_private: bool = False,
    require_same_origin_base: bool = False,
) -> str | None:
    u = (raw_url or "").strip()
    if not u:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in u):
        return None
    if u.startswith("/") and not u.startswith("//"):
        u = _join_music_url(base, u)
    try:
        validated = validate_outbound_url(
            u,
            allowed_schemes=("http", "https"),
            block_private=block_private,
        )
    except ValueError:
        return None
    if require_same_origin_base:
        try:
            pu = urlparse(validated)
            pb = urlparse(base)
            if (pu.scheme.lower(), pu.netloc.lower()) != (pb.scheme.lower(), pb.netloc.lower()):
                return None
        except ValueError:
            return None
    return validated


def _clean_meta(value: Any, max_len: int = 160) -> str:
    text = "".join(ch if ord(ch) >= 32 and ord(ch) != 127 else " " for ch in str(value or ""))
    return " ".join(text.split())[:max_len]


def _pick_hybrid_urls(
    info: dict[str, Any],
    base: str,
    key_primary: str,
    key_lan: str,
    key_pub: str,
    *,
    block_private: bool,
) -> tuple[str, str]:
    primary = ""
    for k in (key_lan, key_primary):
        raw = str(info.get(k) or "").strip()
        if not raw:
            continue
        validated = _validate_audio_action_url(raw, base, block_private=block_private)
        if validated:
            primary = validated
            break

    fallback = ""
    raw_pub = str(info.get(key_pub) or "").strip()
    if raw_pub:
        validated_pub = _validate_audio_action_url(raw_pub, base, block_private=block_private)
        if validated_pub:
            fallback = validated_pub

    if not primary:
        if fallback:
            return fallback, ""
        return "", ""
    if fallback == primary:
        return primary, ""
    return primary, fallback


async def _handle_music_play(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    base, err = _validated_music_base(ctx)
    if err or not base:
        return ToolResult(text=err or "Chưa cấu hình MUSIC_SERVER_URL.", ok=False)
    song = str(args.get("song") or args.get("query") or "").strip()[:160]
    artist = str(args.get("artist") or "").strip()[:120]
    prefer_local = bool(args.get("prefer_local", False))
    if not song:
        return ToolResult(text="Vui lòng nói tên bài hát hoặc ca sĩ cần mở.", ok=False)

    async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
        # 1. Optional local library check first
        if prefer_local:
            lstatus, lbody, _ = await fetch_bounded_bytes(
                client,
                "GET",
                _join_music_url(base, "/library/find"),
                max_bytes=MAX_MUSIC_HTTP_BYTES,
                params={"q": f"{song} {artist}".strip()},
                follow_redirects=False,
            )
            if lstatus == 200:
                try:
                    ldata = json.loads(lbody.decode("utf-8", errors="replace"))
                except (ValueError, json.JSONDecodeError):
                    ldata = None
                if isinstance(ldata, dict) and any(
                    str(ldata.get(k) or "").strip() for k in ("audio_url", "lan_audio_url", "public_audio_url")
                ):
                    title = _clean_meta(ldata.get("title") or song, 160)
                    found_artist = _clean_meta(ldata.get("artist") or artist, 120)
                    primary_url, fallback_url = _pick_hybrid_urls(
                        ldata,
                        base,
                        "audio_url",
                        "lan_audio_url",
                        "public_audio_url",
                        block_private=ctx.settings.block_private_upstreams,
                    )
                    if not primary_url:
                        return ToolResult(
                            text="Kho nhạc gia đình trả về đường dẫn phát không hợp lệ (chỉ chấp nhận http:// hoặc https:// an toàn).",
                            ok=False,
                        )
                    safe_display_url = redact_secrets(primary_url)
                    safe_fallback_url = redact_secrets(fallback_url) if fallback_url else ""
                    fallback_part = (
                        f", fallback_url={json.dumps(safe_fallback_url, ensure_ascii=False)}"
                        if safe_fallback_url
                        else ""
                    )
                    by = f" - {found_artist}" if found_artist else ""
                    ldata_out: dict[str, Any] = {
                        "title": title,
                        "artist": found_artist,
                        "audio_url": safe_display_url,
                        "source": "library",
                    }
                    if safe_fallback_url:
                        ldata_out["fallback_url"] = safe_fallback_url
                    return ToolResult(
                        text=(
                            f"🎵 Đã tìm thấy bài '{title}'{by} trong kho nhạc gia đình. "
                            f"Gọi ngay self.music.play_url(url={json.dumps(safe_display_url, ensure_ascii=False)}"
                            f"{fallback_part}, title={json.dumps(title, ensure_ascii=False)}, "
                            f"artist={json.dumps(found_artist, ensure_ascii=False)}) để phát trên thiết bị."
                        ),
                        data=ldata_out,
                        device_action={
                            "type": "play_audio",
                            "url": primary_url,
                            "fallback_url": fallback_url,
                            "title": title,
                            "artist": found_artist,
                        },
                    )

        # 2. Primary YouTube search + MP3 stream URL via R1 Music Server (/stream_pcm)
        status_code, body, _ = await fetch_bounded_bytes(
            client,
            "GET",
            _join_music_url(base, "/stream_pcm"),
            max_bytes=MAX_MUSIC_HTTP_BYTES,
            params={"song": song, "artist": artist},
            follow_redirects=False,
        )
        if status_code != 200:
            return ToolResult(text=f"Music Server R1 trả về lỗi HTTP {status_code}.", ok=False)
        try:
            info = json.loads(body.decode("utf-8", errors="replace"))
        except (ValueError, json.JSONDecodeError):
            return ToolResult(text="Phản hồi từ Music Server R1 không phải JSON hợp lệ.", ok=False)

    if not isinstance(info, dict):
        return ToolResult(text="Phản hồi từ Music Server R1 không đúng định dạng.", ok=False)

    title = _clean_meta(info.get("title") or song, 160)
    found_artist = _clean_meta(info.get("artist") or artist, 120)
    has_raw_url = any(str(info.get(k) or "").strip() for k in ("audio_url", "lan_audio_url", "public_audio_url"))
    if not has_raw_url:
        return ToolResult(text=f"Music Server R1 không tìm thấy bài '{song}' lúc này.", ok=False)

    primary_url, fallback_url = _pick_hybrid_urls(
        info,
        base,
        "audio_url",
        "lan_audio_url",
        "public_audio_url",
        block_private=ctx.settings.block_private_upstreams,
    )
    if not primary_url:
        return ToolResult(
            text="Music Server R1 trả về đường dẫn phát không an toàn (chỉ chấp nhận http:// hoặc https:// hợp lệ).",
            ok=False,
        )

    safe_display_url = redact_secrets(primary_url)
    safe_fallback_url = redact_secrets(fallback_url) if fallback_url else ""
    fallback_part = (
        f", fallback_url={json.dumps(safe_fallback_url, ensure_ascii=False)}"
        if safe_fallback_url
        else ""
    )
    by = f" - {found_artist}" if found_artist else ""
    out_data: dict[str, Any] = {
        "title": title,
        "artist": found_artist,
        "id": info.get("id", ""),
        "audio_url": safe_display_url,
    }
    if safe_fallback_url:
        out_data["fallback_url"] = safe_fallback_url
    return ToolResult(
        text=(
            f"🎵 Đã tìm thấy bài '{title}'{by}. "
            f"Gọi ngay self.music.play_url(url={json.dumps(safe_display_url, ensure_ascii=False)}"
            f"{fallback_part}, title={json.dumps(title, ensure_ascii=False)}, "
            f"artist={json.dumps(found_artist, ensure_ascii=False)}) để phát trên thiết bị."
        ),
        data=out_data,
        device_action={
            "type": "play_audio",
            "url": primary_url,
            "fallback_url": fallback_url,
            "title": title,
            "artist": found_artist,
        },
    )


async def _handle_music_search(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    base, err = _validated_music_base(ctx)
    if err or not base:
        return ToolResult(text=err or "Chưa cấu hình MUSIC_SERVER_URL.", ok=False)
    query = str(args.get("query") or "").strip()[:160]
    limit = max(1, min(int(args.get("limit") or 5), 10))
    if not query:
        return ToolResult(text="Vui lòng nhập tên bài hát hoặc thể loại cần tìm.", ok=False)

    async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
        status_code, body, _ = await fetch_bounded_bytes(
            client,
            "GET",
            _join_music_url(base, "/search"),
            max_bytes=MAX_MUSIC_HTTP_BYTES,
            params={"q": query, "n": limit},
            follow_redirects=False,
        )
        if status_code != 200:
            return ToolResult(text=f"Music Server R1 trả về lỗi HTTP {status_code}.", ok=False)
        try:
            items = json.loads(body.decode("utf-8", errors="replace"))
        except (ValueError, json.JSONDecodeError):
            return ToolResult(text="Phản hồi tìm kiếm từ Music Server R1 không phải JSON hợp lệ.", ok=False)

    if not isinstance(items, list) or not items:
        return ToolResult(text=f"Không tìm thấy bài hát nào cho '{query}'.", ok=False)
    lines = [f"Tìm thấy {len(items[:limit])} bài hát cho '{query}':"]
    cleaned: list[dict[str, Any]] = []
    for i, it in enumerate(items[:limit], 1):
        if not isinstance(it, dict):
            continue
        vid = str(it.get("id") or "").strip()
        title = str(it.get("title") or "")
        channel = str(it.get("channel") or it.get("artist") or "")
        cleaned.append({"id": vid, "title": title, "channel": channel})
        lines.append(f"{i}. {title}" + (f" ({channel})" if channel else ""))
    if not cleaned:
        return ToolResult(text=f"Không tìm thấy bài hát nào cho '{query}'.", ok=False)
    return ToolResult(text="\n".join(lines), data={"items": cleaned})


async def _handle_radio_play(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    base, err = _validated_music_base(ctx)
    if err or not base:
        return ToolResult(text=err or "Chưa cấu hình MUSIC_SERVER_URL để phát Radio.", ok=False)
    query = str(args.get("query") or "vietnam").strip()[:120]
    async with httpx.AsyncClient(timeout=12.0, follow_redirects=False) as client:
        status_code, body, _ = await fetch_bounded_bytes(
            client,
            "GET",
            _join_music_url(base, "/radio"),
            max_bytes=MAX_MUSIC_HTTP_BYTES,
            params={"q": query},
            follow_redirects=False,
        )
        if status_code != 200:
            return ToolResult(text=f"Music Server R1 trả về lỗi HTTP {status_code}.", ok=False)
        try:
            stations = json.loads(body.decode("utf-8", errors="replace"))
        except (ValueError, json.JSONDecodeError):
            return ToolResult(text="Phản hồi Radio từ Music Server R1 không phải JSON hợp lệ.", ok=False)
    if not isinstance(stations, list) or not stations:
        return ToolResult(text=f"Không tìm thấy kênh radio nào khớp '{query}'.", ok=False)
    top = [st for st in stations[:5] if isinstance(st, dict)]
    if not top:
        return ToolResult(text=f"Không tìm thấy kênh radio nào khớp '{query}'.", ok=False)

    safe_stations: list[dict[str, str]] = []
    first_primary = ""
    first_fallback = ""
    first_name = _clean_meta(top[0].get("name") or top[0].get("title") or query, 120)

    for idx, st in enumerate(top):
        st_name = _clean_meta(st.get("name") or st.get("title") or "Radio", 120)
        st_raw_primary = str(st.get("url") or st.get("stream_url") or "").strip()
        st_raw_lan = str(st.get("lan_audio_url") or "").strip()
        st_raw_pub = str(st.get("public_audio_url") or "").strip()
        has_any = bool(st_raw_primary or st_raw_lan or st_raw_pub)
        if not has_any:
            continue
        st_primary, st_fallback = _pick_hybrid_urls(
            {
                "url": st_raw_primary,
                "lan_audio_url": st_raw_lan,
                "public_audio_url": st_raw_pub,
            },
            base,
            "url",
            "lan_audio_url",
            "public_audio_url",
            block_private=ctx.settings.block_private_upstreams,
        )
        if idx == 0 and not st_primary:
            return ToolResult(
                text="Kênh Radio trả về đường dẫn phát không an toàn (chỉ chấp nhận http:// hoặc https:// hợp lệ).",
                ok=False,
            )
        if st_primary:
            entry: dict[str, str] = {"name": st_name, "url": redact_secrets(st_primary)}
            if st_fallback:
                entry["fallback_url"] = redact_secrets(st_fallback)
            safe_stations.append(entry)
            if not first_primary:
                first_primary = st_primary
                first_fallback = st_fallback
                first_name = st_name

    if not safe_stations:
        return ToolResult(
            text="Không có kênh Radio nào có đường dẫn phát an toàn hợp lệ.",
            ok=False,
        )

    action: dict[str, Any] = {"type": "play_audio", "url": first_primary, "title": first_name}
    if first_fallback:
        action["fallback_url"] = first_fallback

    safe_first_url = redact_secrets(first_primary)
    safe_first_fallback = redact_secrets(first_fallback) if first_fallback else ""
    fallback_part = (
        f", fallback_url={json.dumps(safe_first_fallback, ensure_ascii=False)}"
        if safe_first_fallback
        else ""
    )
    lines = [f"📻 Kênh Radio tìm thấy cho '{query}':"]
    for i, st in enumerate(safe_stations, 1):
        lines.append(f"{i}. {st['name']}")
    lines.append(
        f"Gọi ngay self.music.play_url(url={json.dumps(safe_first_url, ensure_ascii=False)}"
        f"{fallback_part}, title={json.dumps(first_name, ensure_ascii=False)}) để phát kênh #1 trên thiết bị."
    )
    return ToolResult(text="\n".join(lines), data={"stations": safe_stations}, device_action=action)


async def _handle_video_play(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    base, err = _validated_music_base(ctx)
    if err or not base:
        return ToolResult(text=err or "Chưa cấu hình MUSIC_SERVER_URL.", ok=False)
    query = str(args.get("query") or "").strip()[:160]
    prefer_local = bool(args.get("prefer_local", False))
    if not query:
        return ToolResult(text="Vui lòng nói tên video cần mở.", ok=False)

    async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
        status_code, body, _ = await fetch_bounded_bytes(
            client,
            "GET",
            _join_music_url(base, "/video_play"),
            max_bytes=MAX_MUSIC_HTTP_BYTES,
            params={"q": query, "prefer_local": "1" if prefer_local else "0"},
            follow_redirects=False,
        )
        if status_code != 200:
            return ToolResult(text=f"Music Server R1 trả về lỗi HTTP {status_code}.", ok=False)
        try:
            info = json.loads(body.decode("utf-8", errors="replace"))
        except (ValueError, json.JSONDecodeError):
            return ToolResult(text="Phản hồi video từ Music Server R1 không phải JSON hợp lệ.", ok=False)

    if not isinstance(info, dict):
        return ToolResult(text="Phản hồi video từ Music Server R1 không đúng định dạng.", ok=False)

    has_raw_video = any(str(info.get(k) or "").strip() for k in ("video_url", "lan_video_url", "public_video_url"))
    if not has_raw_video:
        return ToolResult(text=f"Music Server R1 không tìm thấy video '{query}' lúc này.", ok=False)

    video_url, fallback_video_url = _pick_hybrid_urls(
        info,
        base,
        "video_url",
        "lan_video_url",
        "public_video_url",
        block_private=ctx.settings.block_private_upstreams,
    )
    if not video_url:
        return ToolResult(
            text="Music Server R1 trả về đường dẫn video không an toàn (chỉ chấp nhận http:// hoặc https:// hợp lệ).",
            ok=False,
        )

    audio_url, fallback_audio_url = _pick_hybrid_urls(
        info,
        base,
        "audio_url",
        "lan_audio_url",
        "public_audio_url",
        block_private=ctx.settings.block_private_upstreams,
    )

    title = _clean_meta(info.get("title") or query, 160)
    artist = _clean_meta(info.get("artist") or info.get("channel") or "", 120)
    source = _clean_meta(info.get("source") or "youtube", 32).lower()
    vid = _clean_meta(info.get("id") or "", 160)

    safe_video_url = redact_secrets(video_url)
    safe_fallback_video_url = redact_secrets(fallback_video_url) if fallback_video_url else ""
    safe_audio_url = redact_secrets(audio_url) if audio_url else ""
    safe_fallback_audio_url = redact_secrets(fallback_audio_url) if fallback_audio_url else ""

    call_parts = [f"video_url={json.dumps(safe_video_url, ensure_ascii=False)}"]
    if safe_fallback_video_url:
        call_parts.append(f"fallback_video_url={json.dumps(safe_fallback_video_url, ensure_ascii=False)}")
    if safe_audio_url:
        call_parts.append(f"audio_url={json.dumps(safe_audio_url, ensure_ascii=False)}")
    if safe_fallback_audio_url:
        call_parts.append(f"fallback_audio_url={json.dumps(safe_fallback_audio_url, ensure_ascii=False)}")
    if title:
        call_parts.append(f"title={json.dumps(title, ensure_ascii=False)}")
    if artist:
        call_parts.append(f"artist={json.dumps(artist, ensure_ascii=False)}")

    src_label = " [Offline]" if source in ("local", "offline") else " [YouTube]"
    by = f" - {artist}" if artist else ""
    out_data: dict[str, Any] = {
        "id": vid,
        "title": title,
        "artist": artist,
        "source": source,
        "video_url": safe_video_url,
    }
    if safe_fallback_video_url:
        out_data["fallback_video_url"] = safe_fallback_video_url
    if safe_audio_url:
        out_data["audio_url"] = safe_audio_url
    if safe_fallback_audio_url:
        out_data["fallback_audio_url"] = safe_fallback_audio_url

    return ToolResult(
        text=(
            f"🎬 Đã tìm thấy video '{title}'{by}{src_label}. "
            f"Gọi ngay self.video.play({', '.join(call_parts)}) để phát trên thiết bị."
        ),
        data=out_data,
        device_action={
            "type": "play_video",
            "video_url": video_url,
            "fallback_video_url": fallback_video_url,
            "audio_url": audio_url,
            "fallback_audio_url": fallback_audio_url,
            "title": title,
            "artist": artist,
            "source": source,
        },
    )


async def _handle_video_search(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    base, err = _validated_music_base(ctx)
    if err or not base:
        return ToolResult(text=err or "Chưa cấu hình MUSIC_SERVER_URL.", ok=False)
    query = str(args.get("query") or "").strip()[:160]
    try:
        raw_limit = int(args.get("limit") or 5)
    except (TypeError, ValueError):
        raw_limit = 5
    limit = max(1, min(raw_limit, 10))
    if not query:
        return ToolResult(text="Vui lòng nhập từ khóa video cần tìm.", ok=False)

    async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
        status_code, body, _ = await fetch_bounded_bytes(
            client,
            "GET",
            _join_music_url(base, "/videos/search"),
            max_bytes=MAX_MUSIC_HTTP_BYTES,
            params={"q": query, "n": limit},
            follow_redirects=False,
        )
        if status_code == 404:
            status_code, body, _ = await fetch_bounded_bytes(
                client,
                "GET",
                _join_music_url(base, "/search"),
                max_bytes=MAX_MUSIC_HTTP_BYTES,
                params={"q": query, "n": limit},
                follow_redirects=False,
            )
        if status_code != 200:
            return ToolResult(text=f"Music Server R1 trả về lỗi HTTP {status_code}.", ok=False)
        try:
            items = json.loads(body.decode("utf-8", errors="replace"))
        except (ValueError, json.JSONDecodeError):
            return ToolResult(text="Phản hồi tìm kiếm video từ Music Server R1 không phải JSON hợp lệ.", ok=False)

    if not isinstance(items, list) or not items:
        return ToolResult(text=f"Không tìm thấy video nào cho '{query}'.", ok=False)
    lines = [f"Tìm thấy {len(items[:limit])} video cho '{query}':"]
    cleaned: list[dict[str, Any]] = []
    for i, it in enumerate(items[:limit], 1):
        if not isinstance(it, dict):
            continue
        vid = _clean_meta(it.get("id") or "", 160)
        title = _clean_meta(it.get("title") or "", 160)
        channel = _clean_meta(it.get("channel") or it.get("artist") or "", 120)
        src = str(it.get("source") or "").strip().lower()
        is_local = src in ("local", "offline")
        tag = "[Offline]" if is_local else "[YouTube]"
        cleaned.append(
            {
                "id": vid,
                "title": title,
                "channel": channel,
                "source": "local" if is_local else "youtube",
            }
        )
        lines.append(f"{i}. {tag} {title}" + (f" ({channel})" if channel else ""))
    if not cleaned:
        return ToolResult(text=f"Không tìm thấy video nào cho '{query}'.", ok=False)
    return ToolResult(text="\n".join(lines), data={"items": cleaned})


def register(registry: PluginRegistry) -> None:
    registry.register_pack(
        PACK_INFO,
        [
            ToolDefinition(
                name="kids_story",
                pack_id=PACK_INFO.id,
                title_vi="Kể Chuyện Cho Bé & Tiếu Lâm",
                description="Kể truyện cổ tích giáo dục, truyện ru ngủ đêm khuya, kỹ năng sống an toàn cho bé hoặc truyện cười dân gian Việt Nam.",
                example_prompt="Kể chuyện cổ tích cho bé nghe trước khi ngủ",
                kids_safe=True,
                parameters={
                    "type": "object",
                    "properties": {
                        "category": {
                            "type": "string",
                            "enum": ["co_tich", "dem_khuya", "ky_nang", "tieu_lam"],
                            "description": "Thể loại truyện",
                        }
                    },
                },
                handler=_handle_kids_story,
            ),
            ToolDefinition(
                name="family_quiz",
                pack_id=PACK_INFO.id,
                title_vi="Đố Vui Ai Là Triệu Phú",
                description="Chơi trò chơi đố vui kiến thức Ai Là Triệu Phú cùng cả gia đình (hỗ trợ trả lời A/B/C/D và trợ giúp 50/50).",
                example_prompt="Chơi Ai Là Triệu Phú đi!",
                kids_safe=True,
                parameters={
                    "type": "object",
                    "properties": {
                        "action": {"type": "string", "enum": ["start", "answer", "lifeline", "status"], "description": "Hành động chơi"},
                        "answer": {"type": "string", "description": "Đáp án A, B, C hoặc D (khi action=answer)"},
                    },
                    "required": ["action"],
                },
                handler=_handle_family_quiz,
            ),
            ToolDefinition(
                name="music_play",
                pack_id=PACK_INFO.id,
                title_vi="Phát Nhạc YouTube / Kho Nhạc (Music Server R1)",
                description="Tìm và lấy luồng MP3 phát bài hát từ TechshareVN-Music-Server-for-AI (YouTube hoặc kho nhạc gia đình).",
                example_prompt="Mở bài nhạc thiếu nhi Con Cò Bé Bé",
                kids_safe=True,
                parameters={
                    "type": "object",
                    "properties": {
                        "song": {"type": "string", "description": "Tên bài hát cần phát"},
                        "artist": {"type": "string", "description": "Tên ca sĩ (tùy chọn)"},
                        "prefer_local": {"type": "boolean", "description": "Ưu tiên tìm trong kho nhạc nội bộ trước"},
                    },
                    "required": ["song"],
                },
                handler=_handle_music_play,
            ),
            ToolDefinition(
                name="music_search",
                pack_id=PACK_INFO.id,
                title_vi="Tìm Danh Sách Nhạc (Music Server R1)",
                description="Tìm kiếm danh sách bài hát trên YouTube qua TechshareVN-Music-Server-for-AI để cả nhà chọn.",
                example_prompt="Tìm 5 bài nhạc trữ tình cho ông bà nghe",
                kids_safe=True,
                parameters={
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "Từ khóa tìm kiếm bài hát / ca sĩ"},
                        "limit": {"type": "integer", "description": "Số kết quả (1-10, mặc định 5)"},
                    },
                    "required": ["query"],
                },
                handler=_handle_music_search,
            ),
            ToolDefinition(
                name="radio_play",
                pack_id=PACK_INFO.id,
                title_vi="Nghe Đài Radio (Music Server R1)",
                description="Tìm kênh đài phát thanh Radio Việt Nam / quốc tế qua TechshareVN-Music-Server-for-AI.",
                example_prompt="Mở đài radio Việt Nam cho bà nghe",
                kids_safe=True,
                parameters={
                    "type": "object",
                    "properties": {"query": {"type": "string", "description": "Tên đài hoặc từ khóa (VD: VOV, vietnam, jazz)"}},
                },
                handler=_handle_radio_play,
            ),
            ToolDefinition(
                name="video_play",
                pack_id=PACK_INFO.id,
                title_vi="Phát Video Hybrid (Music Server R1)",
                description="Tìm và lấy luồng video MJPEG cùng âm thanh MP3 (LAN + Public HTTPS fallback) từ TechshareVN-Music-Server-for-AI (YouTube hoặc kho video offline).",
                example_prompt="Mở video hoạt hình Gấu Con cho bé",
                kids_safe=True,
                parameters={
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "Tên video cần phát"},
                        "prefer_local": {"type": "boolean", "description": "Ưu tiên tìm trong kho video offline trước"},
                    },
                    "required": ["query"],
                },
                handler=_handle_video_play,
            ),
            ToolDefinition(
                name="video_search",
                pack_id=PACK_INFO.id,
                title_vi="Tìm Danh Sách Video (Music Server R1)",
                description="Tìm kiếm danh sách video trong kho offline và YouTube qua TechshareVN-Music-Server-for-AI.",
                example_prompt="Tìm 5 video hoạt hình thiếu nhi",
                kids_safe=True,
                parameters={
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "Từ khóa tìm kiếm video"},
                        "limit": {"type": "integer", "description": "Số kết quả (1-10, mặc định 5)"},
                    },
                    "required": ["query"],
                },
                handler=_handle_video_search,
            ),
        ],
    )
