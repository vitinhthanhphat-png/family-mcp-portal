# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Pack 1 — Đời sống Việt Nam (vietnam_life):
  1. vn_weather         : Thời tiết địa phương qua Open-Meteo (miễn phí, không cần API key)
  2. vn_lunar_calendar  : Lịch Vạn Niên Âm/Dương VN, Can-Chi, ngày lễ & tính khoảng cách ngày (offline)
  3. vn_news            : Tin tức 24h mới nhất (RSS VnExpress / Tuổi Trẻ)
  4. web_search         : Tìm kiếm Internet qua DuckDuckGo (bật SafeSearch ở kids_mode)
  5. vn_finance         : Tỷ giá ngân hàng & Bitcoin / Vàng thế giới theo thời gian thực
  6. vn_life_utils      : Tra biển số xe 63 tỉnh, tính lương Gross->Net/BHXH/TNCN, mức phạt GT cơ bản
"""

from __future__ import annotations

import datetime as dt
import json
import math
import re
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import quote_plus

import httpx
from bs4 import BeautifulSoup

from app.core.plugin_base import ToolContext, ToolDefinition, ToolPackInfo, ToolResult
from app.core.registry import PluginRegistry
from app.core.vietnamese import describe_vietnamese_date, lunar_to_solar, remove_diacritics
from app.security import fetch_bounded_bytes

MAX_API_HTTP_BYTES = 512 * 1024
MAX_HTML_HTTP_BYTES = 1024 * 1024
_FIAT_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
_XML_DANGEROUS_DECL_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_KIDS_BLOCKED_SEARCH_RE = re.compile(
    r"\b(?:sex|porn|xxx|hentai|jav|nude|nsfw|18\+|khieu\s*dam|doi\s*truy|ca\s*do|danh\s*bac|co\s*bac|"
    r"casino|ma\s*tuy|can\s*sa|tu\s*tu|tu\s*sat|chem\s*giet|bom\s*min|sung\s*dan|thuoc\s*no)\b",
    re.IGNORECASE,
)

PACK_INFO = ToolPackInfo(
    id="vietnam_life",
    name_vi="Đời sống Việt Nam",
    description_vi="Thời tiết, Lịch Vạn Niên Âm/Dương, tin tức 24h, tìm kiếm web, tỷ giá và tiện ích giao thông/lương VN.",
    icon="🇻🇳",
    badge="Pack 1",
)

WMO_WEATHER_VI: dict[int, str] = {
    0: "Trời quang đãng",
    1: "Ít mây",
    2: "Có mây rải rác",
    3: "Nhiều mây",
    45: "Có sương mù",
    48: "Sương mù dày",
    51: "Mưa phùn nhẹ",
    53: "Mưa phùn vừa",
    55: "Mưa phùn dày",
    61: "Mưa nhỏ",
    63: "Mưa vừa",
    65: "Mưa to",
    80: "Mưa rào nhẹ",
    81: "Mưa rào vừa",
    82: "Mưa rào rất to",
    95: "Có dông",
    96: "Dông kèm mưa đá nhẹ",
    99: "Dông kèm mưa đá lớn",
}

VN_PLATES: dict[int, tuple[str, str]] = {
    11: ("Cao Bằng", "Thác Bản Giốc, bánh cuốn trứng"),
    12: ("Lạng Sơn", "Mẫu Sơn, vịt quay Lạng Sơn"),
    14: ("Quảng Ninh", "Vịnh Hạ Long, chả mực"),
    15: ("Hải Phòng", "Đồ Sơn, bánh đa cua"),
    16: ("Hải Phòng", "Cát Bà, bánh mì cay"),
    17: ("Thái Bình", "Bánh cáy Làng Nguyễn"),
    18: ("Nam Định", "Phở bò Nam Định, Đền Trần"),
    19: ("Phú Thọ", "Đền Hùng, thịt chua Thanh Sơn"),
    20: ("Thái Nguyên", "Chè Tân Cương, Hồ Núi Cốc"),
    21: ("Yên Bái", "Mù Cang Chải, ruộng bậc thang"),
    22: ("Tuyên Quang", "Lễ hội Thành Tuyên, Na Hang"),
    23: ("Hà Giang", "Cao nguyên đá Đồng Văn, đèo Mã Pí Lèng"),
    24: ("Lào Cai", "Sa Pa, đỉnh Fansipan"),
    25: ("Lai Châu", "Đèo Ô Quy Hồ, Sin Suối Hồ"),
    26: ("Sơn La", "Mộc Châu, mận hậu"),
    27: ("Điện Biên", "Chiến trường Điện Biên Phủ, gạo Điện Biên"),
    28: ("Hòa Bình", "Thủy điện Hòa Bình, Mai Châu"),
    29: ("Hà Nội", "Thủ đô nghìn năm văn hiến, phở & cốm Làng Vòng"),
    30: ("Hà Nội", "Hồ Hoàn Kiếm, Văn Miếu Quốc Tử Giám"),
    31: ("Hà Nội", "Thủ đô Hà Nội"),
    32: ("Hà Nội", "Thủ đô Hà Nội"),
    33: ("Hà Nội", "Thủ đô Hà Nội (Hà Tây cũ)"),
    34: ("Hải Dương", "Bánh đậu xanh, vải thiều Thanh Hà"),
    35: ("Ninh Bình", "Tràng An, Tam Cốc, cơm cháy dê núi"),
    36: ("Thanh Hóa", "Sầm Sơn, nem chua Thanh Hóa"),
    37: ("Nghệ An", "Quê Bác Kim Liên, cháo lươn Vinh"),
    38: ("Hà Tĩnh", "Kẹo cu đơ, Ngã ba Đồng Lộc"),
    40: ("Hà Nội", "Thủ đô Hà Nội"),
    43: ("Đà Nẵng", "Cầu Rồng, Bà Nà Hills, mì Quảng"),
    47: ("Đắk Lắk", "Buôn Ma Thuột, cà phê Tây Nguyên"),
    48: ("Đắk Nông", "Hồ Tà Đùng, công viên địa chất"),
    49: ("Lâm Đồng", "Đà Lạt ngàn hoa, trà Bảo Lộc"),
    50: ("TP. Hồ Chí Minh", "Thành phố mang tên Bác"),
    51: ("TP. Hồ Chí Minh", "Chợ Bến Thành, cơm tấm Sài Gòn"),
    52: ("TP. Hồ Chí Minh", "TP. Hồ Chí Minh"),
    53: ("TP. Hồ Chí Minh", "TP. Hồ Chí Minh"),
    54: ("TP. Hồ Chí Minh", "TP. Hồ Chí Minh"),
    55: ("TP. Hồ Chí Minh", "TP. Hồ Chí Minh"),
    56: ("TP. Hồ Chí Minh", "TP. Hồ Chí Minh"),
    57: ("TP. Hồ Chí Minh", "TP. Hồ Chí Minh"),
    58: ("TP. Hồ Chí Minh", "TP. Hồ Chí Minh"),
    59: ("TP. Hồ Chí Minh", "TP. Hồ Chí Minh"),
    60: ("Đồng Nai", "Vườn quốc gia Cát Tiên, bưởi Tân Triều"),
    61: ("Bình Dương", "Gốm sứ Minh Long, Đại Nam"),
    62: ("Long An", "Làng nổi Tân Lập, gạo Nàng Thơm"),
    63: ("Tiền Giang", "Hủ tiếu Mỹ Tho, chợ nổi Cái Bè"),
    64: ("Vĩnh Long", "Cù lao An Bình, tàu hũ ky Mỹ Hòa"),
    65: ("Cần Thơ", "Chợ nổi Cái Răng, bến Ninh Kiều"),
    66: ("Đồng Tháp", "Sen Tháp Mười, quýt hồng Lai Vung"),
    67: ("An Giang", "Rừng tràm Trà Sư, mắm Châu Đốc"),
    68: ("Kiên Giang", "Đảo ngọc Phú Quốc, nước mắm Phú Quốc"),
    69: ("Cà Mau", "Đất Mũi Cà Mau, cua Năm Căn"),
    70: ("Tây Ninh", "Núi Bà Đen, bánh tráng phơi sương"),
    71: ("Bến Tre", "Xứ dừa, kẹo dừa Bến Tre"),
    72: ("Bà Rịa - Vũng Tàu", "Bãi Sau Vũng Tàu, Côn Đảo"),
    73: ("Quảng Bình", "Phong Nha - Kẻ Bàng, hang Sơn Đoòng"),
    74: ("Quảng Trị", "Thành cổ Quảng Trị, cầu Hiền Lương"),
    75: ("Thừa Thiên Huế", "Cố đô Huế, bún bò Huế"),
    76: ("Quảng Ngãi", "Đảo Lý Sơn, mạch nha"),
    77: ("Bình Định", "Quy Nhơn, võ cổ truyền, bánh ít lá gai"),
    78: ("Phú Yên", "Gành Đá Đĩa, hoa vàng trên cỏ xanh"),
    79: ("Khánh Hòa", "Nha Trang, yến sào Khánh Hòa"),
    81: ("Gia Lai", "Biển Hồ Pleiku, phở khô Gia Lai"),
    82: ("Kon Tum", "Măng Đen, nhà thờ gỗ Kon Tum"),
    83: ("Sóc Trăng", "Bánh pía, chùa Dơi"),
    84: ("Trà Vinh", "Ao Bà Om, bánh tét Trà Cuôn"),
    85: ("Ninh Thuận", "Vịnh Vĩnh Hy, nho Ninh Thuận"),
    86: ("Bình Thuận", "Mũi Né, thanh long Phan Thiết"),
    88: ("Vĩnh Phúc", "Tam Đảo, Tây Thiên"),
    89: ("Hưng Yên", "Nhãn lồng Phố Hiến"),
    90: ("Hà Nam", "Chùa Tam Chúc, cá kho Vũ Đại"),
    92: ("Quảng Nam", "Phố cổ Hội An, Thánh địa Mỹ Sơn"),
    93: ("Bình Phước", "Hạt điều Bình Phước"),
    94: ("Bạc Liêu", "Nhà Công tử Bạc Liêu, điện gió"),
    95: ("Hậu Giang", "Chợ nổi Ngã Bảy, khóm Cầu Đúc"),
    97: ("Bắc Kạn", "Hồ Ba Bể"),
    98: ("Bắc Giang", "Vải thiều Lục Ngạn, Tây Yên Tử"),
    99: ("Bắc Ninh", "Dân ca Quan họ, tranh Đông Hồ"),
}

VN_TRAFFIC_FINES: list[tuple[list[str], str]] = [
    (
        ["den do", "vuot den", "tin hieu"],
        "Vượt đèn đỏ (Nghị định 168/2024): Xe máy phạt 4–6 triệu đồng (trừ 4 điểm GPLX); Ô tô phạt 18–20 triệu đồng (trừ 4 điểm GPLX).",
    ),
    (
        ["nong do con", "uong ruou", "bia", "con"],
        "Nồng độ cồn (Nghị định 168/2024): Xe máy phạt 2–10 triệu (mức cao nhất tước GPLX 22–24 tháng); Ô tô phạt 6–40 triệu (mức cao nhất tước GPLX 22–24 tháng).",
    ),
    (
        ["mu bao hiem", "khong doi mu"],
        "Không đội mũ bảo hiểm / cài quai không đúng quy cách (xe máy): phạt 400.000 – 600.000 đồng.",
    ),
    (
        ["dien thoai", "nghe dien thoai"],
        "Dùng tay sử dụng điện thoại khi lái xe: Xe máy phạt 800.000 – 1 triệu; Ô tô phạt 4–6 triệu đồng (trừ 4 điểm GPLX).",
    ),
    (
        ["nguoc chieu", "di nguoc"],
        "Đi ngược chiều đường một chiều: Xe máy phạt 4–6 triệu; Ô tô phạt 18–20 triệu (trên cao tốc phạt 30–40 triệu).",
    ),
    (
        ["toc do", "qua toc do"],
        "Chạy quá tốc độ: Xe máy từ 400.000đ đến 8 triệu (tùy mức vượt 5–20+ km/h); Ô tô từ 800.000đ đến 14 triệu (trừ 2–6 điểm GPLX).",
    ),
]

RSS_FEEDS: dict[str, tuple[str, str]] = {
    "thoi_su": ("VnExpress Thời sự", "https://vnexpress.net/rss/thoi-su.rss"),
    "tin_moi": ("VnExpress Tin mới", "https://vnexpress.net/rss/tin-moi-nhat.rss"),
    "kinh_doanh": ("VnExpress Kinh doanh", "https://vnexpress.net/rss/kinh-doanh.rss"),
    "cong_nghe": ("VnExpress Số hóa", "https://vnexpress.net/rss/so-hoa.rss"),
    "the_thao": ("VnExpress Thể thao", "https://vnexpress.net/rss/the-thao.rss"),
    "giao_duc": ("VnExpress Giáo dục", "https://vnexpress.net/rss/giao-duc.rss"),
    "suc_khoe": ("VnExpress Sức khỏe", "https://vnexpress.net/rss/suc-khoe.rss"),
}


async def _handle_weather(args: dict[str, Any], _ctx: ToolContext) -> ToolResult:
    city = str(args.get("location") or "Hà Nội").strip()[:120]
    if not city:
        return ToolResult(text="Vui lòng nhập tên tỉnh hoặc thành phố cần xem thời tiết.", ok=False)
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
        geo_status, geo_body, _ = await fetch_bounded_bytes(
            client,
            "GET",
            "https://geocoding-api.open-meteo.com/v1/search",
            max_bytes=MAX_API_HTTP_BYTES,
            params={"name": city, "count": 1, "language": "vi", "format": "json"},
            follow_redirects=False,
        )
        if geo_status != 200:
            return ToolResult(text=f"Không thể tra cứu tọa độ thời tiết cho '{city}' (HTTP {geo_status}).", ok=False)
        geo_json = json.loads(geo_body.decode("utf-8", errors="replace"))
        results = geo_json.get("results") or [] if isinstance(geo_json, dict) else []
        if not results:
            return ToolResult(text=f"Không tìm thấy địa điểm '{city}'.", ok=False)
        place = results[0]
        lat, lon = place["latitude"], place["longitude"]
        resolved = f"{place.get('name', city)}" + (f", {place['country']}" if place.get("country") else "")

        fc_status, fc_body, _ = await fetch_bounded_bytes(
            client,
            "GET",
            "https://api.open-meteo.com/v1/forecast",
            max_bytes=MAX_API_HTTP_BYTES,
            params={
                "latitude": lat,
                "longitude": lon,
                "current": "temperature_2m,relative_humidity_2m,apparent_temperature,weather_code,wind_speed_10m",
                "daily": "weather_code,temperature_2m_max,temperature_2m_min,precipitation_probability_max",
                "timezone": "Asia/Ho_Chi_Minh",
                "forecast_days": 3,
            },
            follow_redirects=False,
        )
        if fc_status != 200:
            return ToolResult(text=f"Không thể lấy dự báo thời tiết cho '{resolved}' (HTTP {fc_status}).", ok=False)
        data = json.loads(fc_body.decode("utf-8", errors="replace"))
        if not isinstance(data, dict):
            return ToolResult(text="Phản hồi dữ liệu thời tiết không hợp lệ.", ok=False)

    cur = data.get("current", {})
    daily = data.get("daily", {})
    cond = WMO_WEATHER_VI.get(int(cur.get("weather_code", 0)), "Thời tiết ổn định")
    lines = [
        f"Thời tiết tại {resolved}: {cond}, hiện tại {cur.get('temperature_2m')}°C "
        f"(cảm giác {cur.get('apparent_temperature')}°C), độ ẩm {cur.get('relative_humidity_2m')}%, "
        f"gió {cur.get('wind_speed_10m')} km/h."
    ]
    dates = daily.get("time") or []
    tmax = daily.get("temperature_2m_max") or []
    tmin = daily.get("temperature_2m_min") or []
    rain = daily.get("precipitation_probability_max") or []
    wcodes = daily.get("weather_code") or []
    for i in range(min(3, len(dates))):
        dcond = WMO_WEATHER_VI.get(int(wcodes[i]), "")
        lines.append(f"- {dates[i]}: {tmin[i]}–{tmax[i]}°C, mưa {rain[i]}%, {dcond}.")
    return ToolResult(text="\n".join(lines), data={"location": resolved, "current": cur})


def _parse_date_str(raw: str) -> dt.date | None:
    s = raw.strip()
    for fmt in ("%Y-%m-%d", "%d/%m/%Y", "%d-%m-%Y"):
        try:
            return dt.datetime.strptime(s, fmt).date()
        except ValueError:
            continue
    return None


async def _handle_lunar_calendar(args: dict[str, Any], _ctx: ToolContext) -> ToolResult:
    mode = str(args.get("mode") or "solar_to_lunar").strip().lower()
    tz_vn = dt.timezone(dt.timedelta(hours=7))
    today = dt.datetime.now(tz_vn).date()

    if mode == "lunar_to_solar":
        try:
            ld = int(args.get("lunar_day") or 1)
            lm = int(args.get("lunar_month") or 1)
            ly = int(args.get("lunar_year") or today.year)
        except (TypeError, ValueError):
            return ToolResult(text="Ngày/tháng/năm âm lịch phải là số nguyên hợp lệ.", ok=False)
        if not (1900 <= ly <= 2100 and 1 <= lm <= 12 and 1 <= ld <= 30):
            return ToolResult(
                text="Ngày âm lịch vượt quá giới hạn hỗ trợ (năm 1900–2100, tháng 1–12, ngày 1–30).",
                ok=False,
            )
        is_leap = bool(args.get("is_leap", False))
        try:
            dd, mm, yy = lunar_to_solar(ld, lm, ly, is_leap)
            target = dt.date(yy, mm, dd)
        except ValueError:
            return ToolResult(text="Ngày âm lịch không tồn tại (kiểm tra lại tháng nhuận hoặc số ngày).", ok=False)
        info = describe_vietnamese_date(target)
        return ToolResult(
            text=f"Ngày âm lịch {info['lunar_str']} (năm {info['year_can_chi']}) là {info['weekday']}, dương lịch {info['solar']}.",
            data=info,
        )

    if mode == "diff":
        d1 = _parse_date_str(str(args.get("date") or "")) or today
        d2 = _parse_date_str(str(args.get("date_to") or ""))
        if not d2:
            return ToolResult(text="Vui lòng truyền date_to (VD: 2027-02-06 hoặc 06/02/2027).", ok=False)
        delta = (d2 - d1).days
        return ToolResult(
            text=f"Từ {d1.strftime('%d/%m/%Y')} đến {d2.strftime('%d/%m/%Y')} cách nhau {abs(delta)} ngày ({'còn' if delta >= 0 else 'đã qua'} {abs(delta)} ngày).",
            data={"days": delta},
        )

    raw_date = str(args.get("date") or "").strip()
    target = _parse_date_str(raw_date) if raw_date else today
    if not target:
        return ToolResult(text=f"Không đọc được ngày '{raw_date}'. Hãy dùng định dạng YYYY-MM-DD hoặc DD/MM/YYYY.", ok=False)
    info = describe_vietnamese_date(target)
    hol_text = f" Dịp lễ: {', '.join(info['holidays'])}." if info["holidays"] else ""
    text = (
        f"{info['weekday']}, dương lịch {info['solar']} là ngày âm lịch {info['lunar_str']} "
        f"(năm {info['year_can_chi']}, ngày {info['day_can_chi']}).{hol_text}"
    )
    return ToolResult(text=text, data=info)


async def _handle_vn_news(args: dict[str, Any], _ctx: ToolContext) -> ToolResult:
    topic_raw = remove_diacritics(str(args.get("topic") or "tin_moi")).replace(" ", "_")
    title_src, url = RSS_FEEDS.get(topic_raw, RSS_FEEDS["tin_moi"])
    limit = max(1, min(int(args.get("limit") or 5), 8))
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
        status_code, body, _ = await fetch_bounded_bytes(
            client,
            "GET",
            url,
            max_bytes=MAX_HTML_HTTP_BYTES,
            headers={"User-Agent": "FamilyMcpPortal/0.1"},
            follow_redirects=False,
        )
    if status_code != 200:
        return ToolResult(text=f"Chưa lấy được bản tin lúc này (HTTP {status_code}).", ok=False)
    xml_text = body.decode("utf-8", errors="replace")
    if _XML_DANGEROUS_DECL_RE.search(xml_text):
        return ToolResult(text="Nguồn tin RSS chứa khai báo XML không an toàn và đã bị từ chối.", ok=False)
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return ToolResult(text="Không thể đọc định dạng RSS tin tức lúc này.", ok=False)
    items: list[dict[str, str]] = []
    for item in root.findall(".//item")[:limit]:
        t = (item.findtext("title") or "").strip()
        desc_raw = (item.findtext("description") or "").strip()
        desc = BeautifulSoup(desc_raw, "html.parser").get_text(" ", strip=True)[:160]
        if t:
            items.append({"title": t, "summary": desc})
    if not items:
        return ToolResult(text="Chưa lấy được bản tin lúc này.", ok=False)
    lines = [f"Tin mới ({title_src}):"]
    for idx, it in enumerate(items, 1):
        lines.append(f"{idx}. {it['title']}" + (f" — {it['summary']}" if it["summary"] else ""))
    return ToolResult(text="\n".join(lines), data={"source": title_src, "items": items})


async def _search_google_news_rss(
    client: httpx.AsyncClient, query: str, max_results: int, *, safe_active: bool = False
) -> list[dict[str, str]]:
    safe_part = "&safe=active" if safe_active else ""
    url = f"https://news.google.com/rss/search?q={quote_plus(query)}&hl=vi&gl=VN&ceid=VN:vi{safe_part}"
    try:
        status_code, body, _ = await fetch_bounded_bytes(
            client,
            "GET",
            url,
            max_bytes=MAX_HTML_HTTP_BYTES,
            headers={"User-Agent": "FamilyMcpPortal/0.2 (+https://github.com/vitinhthanhphat-png/family-mcp-portal)"},
            follow_redirects=False,
        )
    except Exception:
        return []
    if status_code != 200:
        return []
    xml_text = body.decode("utf-8", errors="replace")
    if _XML_DANGEROUS_DECL_RE.search(xml_text):
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    results: list[dict[str, str]] = []
    for item in root.findall(".//item")[:max_results]:
        title = (item.findtext("title") or "").strip()
        source = (item.findtext("source") or "").strip()
        pub_date = (item.findtext("pubDate") or "").strip()
        if not title:
            continue
        snippet = f"Đăng: {pub_date}" if pub_date else ""
        results.append({"title": title, "snippet": snippet, "source": source or "Google News VN"})
    return results


async def _search_wikipedia_vi(
    client: httpx.AsyncClient, query: str, max_results: int
) -> list[dict[str, str]]:
    url = (
        "https://vi.wikipedia.org/w/api.php?action=query&list=search&format=json&utf8=1"
        f"&srlimit={max_results}&srsearch={quote_plus(query)}"
    )
    try:
        status_code, body, _ = await fetch_bounded_bytes(
            client,
            "GET",
            url,
            max_bytes=MAX_API_HTTP_BYTES,
            headers={"User-Agent": "FamilyMcpPortal/0.2 (+https://github.com/vitinhthanhphat-png/family-mcp-portal)"},
            follow_redirects=False,
        )
    except Exception:
        return []
    if status_code != 200:
        return []
    try:
        data = json.loads(body.decode("utf-8", errors="replace"))
    except ValueError:
        return []
    results: list[dict[str, str]] = []
    for item in (data.get("query", {}).get("search") or [])[:max_results]:
        title = str(item.get("title") or "").strip()
        raw_snip = str(item.get("snippet") or "")
        snip = BeautifulSoup(raw_snip, "html.parser").get_text(" ", strip=True)[:180]
        if title:
            results.append({"title": title, "snippet": snip, "source": "vi.wikipedia.org"})
    return results


async def _handle_web_search(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    query = str(args.get("query") or "").strip()[:200]
    if not query:
        return ToolResult(text="Vui lòng nhập từ khóa cần tìm.", ok=False)
    if ctx.kids_mode and _KIDS_BLOCKED_SEARCH_RE.search(remove_diacritics(query)):
        return ToolResult(
            text="Từ khóa tìm kiếm này không phù hợp trong Chế độ Trẻ em (Kids Mode).",
            ok=False,
        )
    max_results = max(1, min(int(args.get("max_results") or 4), 6))
    results: list[dict[str, str]] = []

    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
        if ctx.kids_mode:
            # Kids Mode: prefer encyclopedic Wikipedia VI first, then SafeSearch-enforced Google News
            results = await _search_wikipedia_vi(client, query, max_results)
            if not results:
                results = await _search_google_news_rss(client, query, max_results, safe_active=True)
        else:
            # 1. Primary: Google News RSS VN (reliable HTTP 200 real-time Vietnamese news & web topics)
            results = await _search_google_news_rss(client, query, max_results)

            # 2. Secondary: Vietnamese Wikipedia Search API (factual/encyclopedic fallback)
            if not results:
                results = await _search_wikipedia_vi(client, query, max_results)

        # 3. Last-resort fallback: DuckDuckGo HTML (skip silently on anti-bot HTTP 202; strict SafeSearch in kids_mode)
        if not results:
            ddg_url = (
                f"https://html.duckduckgo.com/html/?q={quote_plus(query)}&kl=vn-vi"
                + ("&kp=1" if ctx.kids_mode else "")
            )
            try:
                status_code, body, _ = await fetch_bounded_bytes(
                    client,
                    "GET",
                    ddg_url,
                    max_bytes=MAX_HTML_HTTP_BYTES,
                    headers={
                        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"
                    },
                    follow_redirects=False,
                )
                if status_code == 200:
                    soup = BeautifulSoup(body.decode("utf-8", errors="replace"), "html.parser")
                    for node in soup.select(".result__body")[:max_results]:
                        title_el = node.select_one(".result__a")
                        snip_el = node.select_one(".result__snippet")
                        url_el = node.select_one(".result__url")
                        if not title_el:
                            continue
                        results.append(
                            {
                                "title": title_el.get_text(" ", strip=True),
                                "snippet": snip_el.get_text(" ", strip=True) if snip_el else "",
                                "source": url_el.get_text(" ", strip=True) if url_el else "",
                            }
                        )
            except Exception:
                pass

    if not results:
        return ToolResult(text=f"Không tìm thấy kết quả công khai cho '{query}'.", ok=False)
    lines = [f"Kết quả tìm kiếm cho '{query}':"]
    for i, item in enumerate(results, 1):
        detail = f": {item['snippet']}" if item.get("snippet") else ""
        lines.append(f"{i}. {item['title']} ({item['source']}){detail}")
    return ToolResult(text="\n".join(lines), data={"query": query, "results": results})


async def _handle_vn_finance(args: dict[str, Any], _ctx: ToolContext) -> ToolResult:
    kind = remove_diacritics(str(args.get("kind") or "fx"))
    try:
        amount = float(args.get("amount") or 1.0)
    except (TypeError, ValueError):
        return ToolResult(text="Số tiền cần quy đổi không hợp lệ.", ok=False)
    if not math.isfinite(amount) or amount < 0:
        return ToolResult(text="Số tiền cần quy đổi phải là số không âm hữu hạn.", ok=False)
    currency = str(args.get("currency") or "USD").strip().upper()

    is_crypto = "btc" in kind or "crypto" in kind or "bitcoin" in kind or currency in ("BTC", "ETH")
    if not is_crypto and not _FIAT_CURRENCY_RE.fullmatch(currency):
        return ToolResult(
            text="Mã tiền tệ không hợp lệ (chỉ chấp nhận 3 chữ cái in hoa chuẩn ISO, VD: USD, EUR, JPY, KRW).",
            ok=False,
        )

    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
        if is_crypto:
            coin = "ethereum" if currency == "ETH" or "eth" in kind else "bitcoin"
            status_code, body, _ = await fetch_bounded_bytes(
                client,
                "GET",
                "https://api.coingecko.com/api/v3/simple/price",
                max_bytes=MAX_API_HTTP_BYTES,
                params={"ids": coin, "vs_currencies": "usd,vnd"},
                follow_redirects=False,
            )
            if status_code != 200:
                return ToolResult(text=f"Không thể tra cứu giá {coin.capitalize()} lúc này (HTTP {status_code}).", ok=False)
            payload = json.loads(body.decode("utf-8", errors="replace"))
            p = payload.get(coin, {}) if isinstance(payload, dict) else {}
            usd = p.get("usd", 0)
            vnd = p.get("vnd", 0)
            return ToolResult(
                text=f"Giá {coin.capitalize()} hiện tại (CoinGecko): {usd:,.2f} USD (~{vnd:,.0f} VND).",
                data={"coin": coin, "usd": usd, "vnd": vnd},
            )

        # Default: live FX rates anchored to VND via open.er-api.com (no key required)
        status_code, body, _ = await fetch_bounded_bytes(
            client,
            "GET",
            f"https://open.er-api.com/v6/latest/{currency}",
            max_bytes=MAX_API_HTTP_BYTES,
            follow_redirects=False,
        )
        if status_code != 200:
            return ToolResult(text=f"Không tìm thấy tỷ giá cho mã tiền tệ '{currency}'.", ok=False)
        payload = json.loads(body.decode("utf-8", errors="replace"))
        rates = payload.get("rates") or {} if isinstance(payload, dict) else {}
        vnd_rate = rates.get("VND")
        if not vnd_rate:
            return ToolResult(text=f"Không tìm thấy tỷ giá cho mã tiền tệ '{currency}'.", ok=False)
        total = amount * float(vnd_rate)
        updated = payload.get("time_last_update_utc", "")
        return ToolResult(
            text=f"Tỷ giá tham khảo: {amount:g} {currency} ≈ {total:,.0f} VND (1 {currency} = {float(vnd_rate):,.0f} VND, nguồn open.er-api, cập nhật {updated}).",
            data={"currency": currency, "amount": amount, "rate_vnd": vnd_rate, "total_vnd": total},
        )


def _calc_vn_net_salary(gross_vnd: float, dependents: int = 0, region_min_wage: float = 4_960_000) -> dict[str, Any]:
    """Calculate Vietnamese Gross -> Net salary (BHXH 8%, BHYT 1.5%, BHTN 1%, PIT progressive)."""
    base_salary = 2_340_000.0
    cap_bhxh_bhyt = 20 * base_salary
    cap_bhtn = 20 * region_min_wage

    bhxh = min(gross_vnd, cap_bhxh_bhyt) * 0.08
    bhyt = min(gross_vnd, cap_bhxh_bhyt) * 0.015
    bhtn = min(gross_vnd, cap_bhtn) * 0.01
    total_ins = bhxh + bhyt + bhtn

    personal_deduction = 11_000_000.0
    dependent_deduction = max(0, dependents) * 4_400_000.0
    taxable = max(0.0, gross_vnd - total_ins - personal_deduction - dependent_deduction)

    brackets = [
        (5_000_000.0, 0.05),
        (5_000_000.0, 0.10),
        (8_000_000.0, 0.15),
        (14_000_000.0, 0.20),
        (20_000_000.0, 0.25),
        (28_000_000.0, 0.30),
        (float("inf"), 0.35),
    ]
    pit = 0.0
    rem = taxable
    for width, rate in brackets:
        if rem <= 0:
            break
        chunk = min(rem, width)
        pit += chunk * rate
        rem -= chunk

    net = gross_vnd - total_ins - pit
    return {
        "gross": round(gross_vnd),
        "bhxh": round(bhxh),
        "bhyt": round(bhyt),
        "bhtn": round(bhtn),
        "total_insurance": round(total_ins),
        "taxable_income": round(taxable),
        "pit": round(pit),
        "net": round(net),
        "dependents": max(0, dependents),
    }


async def _handle_vn_life_utils(args: dict[str, Any], _ctx: ToolContext) -> ToolResult:
    action = remove_diacritics(str(args.get("action") or "plate"))

    if action in ("plate", "bien_so", "bienso"):
        raw = str(args.get("code") or args.get("query") or "")
        m = re.search(r"\d{2}", raw)
        if not m:
            return ToolResult(text="Vui lòng nhập 2 số đầu biển số xe (ví dụ: 29, 43, 51, 79).", ok=False)
        num = int(m.group(0))
        entry = VN_PLATES.get(num)
        if not entry:
            return ToolResult(text=f"Không tìm thấy tỉnh/thành nào cho mã biển số {num}.", ok=False)
        return ToolResult(
            text=f"Biển số {num} thuộc tỉnh/thành {entry[0]} — nổi tiếng với: {entry[1]}.",
            data={"code": num, "province": entry[0], "highlights": entry[1]},
        )

    if action in ("salary", "luong", "tinh_luong"):
        try:
            gross = float(args.get("gross_vnd") or 0)
        except (TypeError, ValueError):
            return ToolResult(text="Mức lương Gross không hợp lệ.", ok=False)
        if not math.isfinite(gross) or gross <= 0 or gross > 10_000_000_000:
            return ToolResult(
                text="Vui lòng cung cấp mức lương Gross hữu hạn hợp lệ (tối đa 10 tỷ VND), ví dụ 20000000.",
                ok=False,
            )
        if gross < 1000:
            gross *= 1_000_000  # Allow shorthand like 20 (= 20 triệu)
        if not math.isfinite(gross) or gross > 10_000_000_000:
            return ToolResult(text="Mức lương Gross vượt quá giới hạn hợp lệ.", ok=False)
        try:
            deps = max(0, min(20, int(args.get("dependents") or 0)))
        except (TypeError, ValueError):
            deps = 0
        res = _calc_vn_net_salary(gross, deps)
        text = (
            f"Lương Gross {res['gross']:,}đ ({res['dependents']} người phụ thuộc): "
            f"Bảo hiểm bắt buộc {res['total_insurance']:,}đ (BHXH {res['bhxh']:,}đ, BHYT {res['bhyt']:,}đ, BHTN {res['bhtn']:,}đ), "
            f"Thuế TNCN {res['pit']:,}đ → Thực nhận (Net): {res['net']:,}đ."
        )
        return ToolResult(text=text, data=res)

    if action in ("traffic_fine", "phat", "luat_gt"):
        q = remove_diacritics(str(args.get("query") or ""))
        matches = [desc for kws, desc in VN_TRAFFIC_FINES if any(k in q for k in kws)]
        if not matches:
            matches = [desc for _, desc in VN_TRAFFIC_FINES[:4]]
            return ToolResult(text="Một số mức phạt phổ biến:\n- " + "\n- ".join(matches))
        return ToolResult(text="\n".join(matches))

    return ToolResult(text="Action hỗ trợ: plate (biển số), salary (tính lương Net), traffic_fine (mức phạt GT).", ok=False)


_NOMINATIM_SEARCH_URL = "https://nominatim.openstreetmap.org/search"
_ARCGIS_EXPORT_BASE = "https://server.arcgisonline.com/ArcGIS/rest/services/World_Street_Map/MapServer/export"
_MAP_QUERY_MAX_LEN = 160
_MAP_IMG_W = 480
_MAP_IMG_H = 236
_MAP_TILE_PX = 256.0
_MAP_ZOOM_DEFAULT = 15
_MAP_ZOOM_MIN = 10
_MAP_ZOOM_MAX = 17
_MAP_MERCATOR_LAT_LIMIT = 85.0


def _parse_finite_coord(value: Any, min_val: float, max_val: float) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        coord = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(coord) or not (min_val <= coord <= max_val):
        return None
    return coord


def _build_arcgis_export_url(lat: float, lon: float, zoom: int) -> str:
    n = float(1 << zoom)
    lat_clamped = max(-_MAP_MERCATOR_LAT_LIMIT, min(_MAP_MERCATOR_LAT_LIMIT, lat))
    lat_rad = math.radians(lat_clamped)
    cx = (lon + 180.0) / 360.0 * n
    cy = (1.0 - math.asinh(math.tan(lat_rad)) / math.pi) / 2.0 * n
    half_tx = (_MAP_IMG_W / 2.0) / _MAP_TILE_PX
    half_ty = (_MAP_IMG_H / 2.0) / _MAP_TILE_PX
    lon_min = max(-180.0, (cx - half_tx) / n * 360.0 - 180.0)
    lon_max = min(180.0, (cx + half_tx) / n * 360.0 - 180.0)
    lat_max = math.degrees(math.atan(math.sinh(math.pi * (1.0 - 2.0 * max(0.0, cy - half_ty) / n))))
    lat_min = math.degrees(math.atan(math.sinh(math.pi * (1.0 - 2.0 * min(n, cy + half_ty) / n))))
    return (
        f"{_ARCGIS_EXPORT_BASE}"
        f"?bbox={lon_min:.6f},{lat_min:.6f},{lon_max:.6f},{lat_max:.6f}"
        f"&bboxSR=4326&size={_MAP_IMG_W},{_MAP_IMG_H}&imageSR=3857&format=jpg&f=image"
    )


async def _handle_vn_map_search(args: dict[str, Any], _ctx: ToolContext) -> ToolResult:
    raw_query = str(args.get("query") or "").strip()
    if not raw_query:
        return ToolResult(
            text="Vui lòng nhập tên địa điểm hoặc địa chỉ cần tìm tại Việt Nam.",
            ok=False,
        )
    city = str(args.get("city") or "").strip()
    combined_query = f"{raw_query}, {city}" if city else raw_query
    if len(combined_query) > _MAP_QUERY_MAX_LEN:
        return ToolResult(
            text=f"Truy vấn địa điểm quá dài (tối đa {_MAP_QUERY_MAX_LEN} ký tự).",
            ok=False,
        )

    raw_zoom = args.get("zoom")
    try:
        zoom_val = _MAP_ZOOM_DEFAULT if raw_zoom is None or isinstance(raw_zoom, bool) else int(raw_zoom)
    except (TypeError, ValueError):
        zoom_val = _MAP_ZOOM_DEFAULT
    zoom = max(_MAP_ZOOM_MIN, min(zoom_val, _MAP_ZOOM_MAX))

    try:
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
            status_code, body, _ = await fetch_bounded_bytes(
                client,
                "GET",
                _NOMINATIM_SEARCH_URL,
                max_bytes=MAX_API_HTTP_BYTES,
                params={
                    "q": combined_query,
                    "format": "jsonv2",
                    "addressdetails": 1,
                    "limit": 1,
                    "countrycodes": "vn",
                    "accept-language": "vi",
                },
                headers={"User-Agent": "family-mcp-portal/1.0 (Vietnam Life Pack)"},
                follow_redirects=False,
            )
    except httpx.TimeoutException:
        return ToolResult(
            text="Tra cứu bản đồ bị quá thời gian chờ. Vui lòng thử lại sau.",
            ok=False,
        )
    except (httpx.HTTPError, ValueError):
        return ToolResult(
            text="Không thể kết nối dịch vụ bản đồ lúc này. Vui lòng thử lại sau.",
            ok=False,
        )

    if status_code != 200:
        return ToolResult(
            text=f"Không thể tra cứu địa điểm '{raw_query}' (HTTP {status_code}).",
            ok=False,
        )

    try:
        payload = json.loads(body.decode("utf-8", errors="replace"))
    except (ValueError, TypeError):
        return ToolResult(
            text="Dữ liệu phản hồi từ dịch vụ bản đồ không hợp lệ.",
            ok=False,
        )

    if not isinstance(payload, list):
        return ToolResult(
            text="Dữ liệu phản hồi từ dịch vụ bản đồ không hợp lệ.",
            ok=False,
        )

    if not payload or not isinstance(payload[0], dict):
        return ToolResult(
            text=f"Không tìm thấy địa điểm '{combined_query}' tại Việt Nam.",
            ok=False,
            data={"found": False, "query": raw_query},
        )

    place = payload[0]
    lat = _parse_finite_coord(place.get("lat"), -90.0, 90.0)
    lon = _parse_finite_coord(place.get("lon"), -180.0, 180.0)
    if lat is None or lon is None:
        return ToolResult(
            text=f"Tọa độ trả về cho '{raw_query}' không hợp lệ.",
            ok=False,
            data={"found": False, "query": raw_query},
        )

    display_name = str(place.get("display_name") or "").strip()
    name = str(place.get("name") or "").strip()
    if not name and display_name:
        name = display_name.split(",", 1)[0].strip()
    if not name:
        name = raw_query
    address = display_name or name
    image_url = _build_arcgis_export_url(lat, lon, zoom)

    data = {
        "found": True,
        "query": raw_query,
        "name": name,
        "address": address,
        "lat": lat,
        "lon": lon,
        "zoom": zoom,
        "image_url": image_url,
        "source": "OpenStreetMap Nominatim / Esri",
    }
    text = (
        f"Địa điểm: {name}\n"
        f"Địa chỉ: {address}\n"
        f"Tọa độ: {lat:.6f}, {lon:.6f} (zoom {zoom})\n"
        f"Gợi ý: gọi self.map.show_location trên ES3C40P với "
        f'query="{raw_query}", label="{name}", address="{address}", '
        f"lat={lat:.6f}, lon={lon:.6f}, zoom={zoom}."
    )
    return ToolResult(text=text, data=data)


def register(registry: PluginRegistry) -> None:
    registry.register_pack(
        PACK_INFO,
        [
            ToolDefinition(
                name="vn_weather",
                pack_id=PACK_INFO.id,
                title_vi="Xem Thời Tiết",
                description="Xem thời tiết hiện tại và dự báo 3 ngày tới theo tỉnh/thành phố ở Việt Nam hoặc thế giới.",
                example_prompt="Thời tiết Hà Nội hôm nay có mưa không?",
                kids_safe=True,
                parameters={
                    "type": "object",
                    "properties": {
                        "location": {"type": "string", "description": "Tên tỉnh, thành phố hoặc địa danh (VD: Hà Nội, Đà Nẵng, TP HCM)"}
                    },
                    "required": ["location"],
                },
                handler=_handle_weather,
            ),
            ToolDefinition(
                name="vn_lunar_calendar",
                pack_id=PACK_INFO.id,
                title_vi="Lịch Vạn Niên & Tính Ngày",
                description="Đổi ngày Dương lịch ↔ Âm lịch Việt Nam, xem Can-Chi, ngày rằm/mùng 1/ngày lễ, hoặc tính khoảng cách giữa 2 ngày.",
                example_prompt="Hôm nay là ngày mùng mấy âm lịch?",
                kids_safe=True,
                parameters={
                    "type": "object",
                    "properties": {
                        "mode": {
                            "type": "string",
                            "enum": ["solar_to_lunar", "lunar_to_solar", "diff"],
                            "description": "Chế độ: solar_to_lunar (mặc định), lunar_to_solar, hoặc diff (đếm ngày)",
                        },
                        "date": {"type": "string", "description": "Ngày dương lịch YYYY-MM-DD hoặc DD/MM/YYYY (bỏ trống = hôm nay)"},
                        "date_to": {"type": "string", "description": "Ngày đích khi mode=diff"},
                        "lunar_day": {"type": "integer", "description": "Ngày âm lịch (khi mode=lunar_to_solar)"},
                        "lunar_month": {"type": "integer", "description": "Tháng âm lịch (khi mode=lunar_to_solar)"},
                        "lunar_year": {"type": "integer", "description": "Năm âm lịch (khi mode=lunar_to_solar)"},
                    },
                },
                handler=_handle_lunar_calendar,
            ),
            ToolDefinition(
                name="vn_news",
                pack_id=PACK_INFO.id,
                title_vi="Đọc Tin Tức 24h",
                description="Tổng hợp các bản tin mới nhất tại Việt Nam theo chuyên mục thời sự, kinh doanh, công nghệ, thể thao, giáo dục, sức khỏe.",
                example_prompt="Đọc tin mới nhất hôm nay",
                kids_safe=True,
                parameters={
                    "type": "object",
                    "properties": {
                        "topic": {
                            "type": "string",
                            "enum": ["tin_moi", "thoi_su", "kinh_doanh", "cong_nghe", "the_thao", "giao_duc", "suc_khoe"],
                            "description": "Chuyên mục tin tức",
                        },
                        "limit": {"type": "integer", "description": "Số tin cần lấy (1-8, mặc định 5)"},
                    },
                },
                handler=_handle_vn_news,
            ),
            ToolDefinition(
                name="web_search",
                pack_id=PACK_INFO.id,
                title_vi="Tìm Kiếm Internet",
                description="Tra cứu tin tức thời gian thực và thông tin mới nhất trên Internet (Google News VN & Wikipedia VI).",
                example_prompt="Tìm tin tức mới hôm nay hoặc lịch nghỉ lễ năm nay",
                kids_safe=True,
                parameters={
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "Từ khóa cần tìm kiếm"},
                        "max_results": {"type": "integer", "description": "Số kết quả (1-6, mặc định 4)"},
                    },
                    "required": ["query"],
                },
                handler=_handle_web_search,
            ),
            ToolDefinition(
                name="vn_finance",
                pack_id=PACK_INFO.id,
                title_vi="Tỷ Giá Ngoại Tệ & Crypto",
                description="Tra cứu tỷ giá ngoại tệ (USD, EUR, JPY, KRW...) quy đổi sang VND hoặc giá Bitcoin/Ethereum thời gian thực.",
                example_prompt="100 USD hôm nay đổi được bao nhiêu tiền Việt?",
                kids_safe=False,
                parameters={
                    "type": "object",
                    "properties": {
                        "kind": {"type": "string", "enum": ["fx", "crypto"], "description": "Loại tra cứu: fx (ngoại tệ) hoặc crypto"},
                        "currency": {"type": "string", "description": "Mã tiền tệ: USD, EUR, JPY, KRW, BTC, ETH"},
                        "amount": {"type": "number", "description": "Số tiền cần quy đổi (mặc định 1)"},
                    },
                },
                handler=_handle_vn_finance,
            ),
            ToolDefinition(
                name="vn_life_utils",
                pack_id=PACK_INFO.id,
                title_vi="Tiện Ích VN (Biển Số · Lương · Luật GT)",
                description="Tra cứu biển số xe 63 tỉnh thành Việt Nam, tính lương Gross sang Net (BHXH/TNCN), hoặc tra mức phạt giao thông phổ biến.",
                example_prompt="Biển số 79 là tỉnh nào? Hoặc lương Gross 25 triệu thực nhận bao nhiêu?",
                kids_safe=False,
                parameters={
                    "type": "object",
                    "properties": {
                        "action": {"type": "string", "enum": ["plate", "salary", "traffic_fine"], "description": "Loại tiện ích"},
                        "code": {"type": "string", "description": "Mã biển số xe (khi action=plate)"},
                        "gross_vnd": {"type": "number", "description": "Lương Gross theo VND hoặc triệu đồng (khi action=salary)"},
                        "dependents": {"type": "integer", "description": "Số người phụ thuộc (khi action=salary)"},
                        "query": {"type": "string", "description": "Lỗi vi phạm giao thông cần tra (khi action=traffic_fine)"},
                    },
                    "required": ["action"],
                },
                handler=_handle_vn_life_utils,
            ),
            ToolDefinition(
                name="vn_map_search",
                pack_id=PACK_INFO.id,
                title_vi="Tìm Địa Điểm & Bản Đồ VN",
                description="Tìm tọa độ, địa chỉ và ảnh bản đồ ArcGIS cho một địa điểm tại Việt Nam qua OpenStreetMap Nominatim.",
                example_prompt="Bệnh viện Chợ Rẫy ở đâu?",
                kids_safe=True,
                parameters={
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "description": "Tên địa điểm hoặc địa chỉ tại Việt Nam (VD: Bệnh viện Chợ Rẫy, Hồ Gươm)",
                        },
                        "zoom": {
                            "type": "integer",
                            "description": "Mức phóng bản đồ (10-17, mặc định 15)",
                        },
                        "city": {
                            "type": "string",
                            "description": "Tên tỉnh/thành phố để phân biệt địa điểm trùng tên (tùy chọn)",
                        },
                    },
                    "required": ["query"],
                },
                handler=_handle_vn_map_search,
            ),
        ],
    )
