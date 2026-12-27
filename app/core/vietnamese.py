# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Vietnamese text normalization & offline-accurate Vietnamese Lunar Calendar (UTC+7).
Based on Ho Ngoc Duc's astronomical lunar calendar algorithm (public domain / MIT).
"""

from __future__ import annotations

import datetime as dt
import math
import re
import unicodedata

CAN = ["Giáp", "Ất", "Bính", "Đinh", "Mậu", "Kỷ", "Canh", "Tân", "Nhâm", "Quý"]
CHI = ["Tý", "Sửu", "Dần", "Mão", "Thìn", "Tỵ", "Ngọ", "Mùi", "Thân", "Dậu", "Tuất", "Hợi"]
WEEKDAYS_VI = ["Thứ Hai", "Thứ Ba", "Thứ Tư", "Thứ Năm", "Thứ Sáu", "Thứ Bảy", "Chủ Nhật"]

LUNAR_HOLIDAYS: dict[tuple[int, int], str] = {
    (1, 1): "Mùng 1 Tết Nguyên Đán",
    (1, 2): "Mùng 2 Tết Nguyên Đán",
    (1, 3): "Mùng 3 Tết Nguyên Đán",
    (1, 15): "Rằm Tháng Giêng (Tết Nguyên Tiêu)",
    (3, 3): "Tết Hàn Thực",
    (3, 10): "Giỗ Tổ Hùng Vương",
    (4, 15): "Lễ Phật Đản",
    (5, 5): "Tết Đoan Ngọ",
    (7, 15): "Lễ Vu Lan (Rằm tháng Bảy)",
    (8, 15): "Tết Trung Thu",
    (10, 10): "Tết Thường Tân",
    (12, 23): "Ông Công Ông Táo",
}

SOLAR_HOLIDAYS: dict[tuple[int, int], str] = {
    (1, 1): "Tết Dương Lịch",
    (2, 14): "Lễ Tình Nhân (Valentine)",
    (3, 8): "Quốc tế Phụ nữ",
    (4, 30): "Ngày Giải phóng miền Nam",
    (5, 1): "Quốc tế Lao động",
    (6, 1): "Quốc tế Thiếu nhi",
    (9, 2): "Quốc khánh Việt Nam",
    (10, 20): "Ngày Phụ nữ Việt Nam",
    (11, 20): "Ngày Nhà giáo Việt Nam",
    (12, 24): "Đêm Giáng sinh",
    (12, 25): "Lễ Giáng sinh",
}


def remove_diacritics(text: str) -> str:
    """Strip Vietnamese diacritics and normalize đ/Đ for fuzzy search & FTS5."""
    if not text:
        return ""
    s = text.replace("đ", "d").replace("Đ", "D")
    nfkd = unicodedata.normalize("NFKD", s)
    stripped = "".join(ch for ch in nfkd if not unicodedata.combining(ch))
    return re.sub(r"\s+", " ", stripped).strip().lower()


def _jd_from_date(dd: int, mm: int, yy: int) -> int:
    a = (14 - mm) // 12
    y = yy + 4800 - a
    m = mm + 12 * a - 3
    jd = dd + (153 * m + 2) // 5 + 365 * y + y // 4 - y // 100 + y // 400 - 32045
    if jd < 2299161:
        jd = dd + (153 * m + 2) // 5 + 365 * y + y // 4 - 32083
    return jd


def _jd_to_date(jd: int) -> tuple[int, int, int]:
    if jd > 2299160:
        a = jd + 32044
        b = (4 * a + 3) // 146097
        c = a - (b * 146097) // 4
    else:
        b = 0
        c = jd + 32082
    d = (4 * c + 3) // 1461
    e = c - (1461 * d) // 4
    m = (5 * e + 2) // 153
    day = e - (153 * m + 2) // 5 + 1
    month = m + 3 - 12 * (m // 10)
    year = b * 100 + d - 4800 + (m // 10)
    return day, month, year


def _new_moon(k: int) -> float:
    T = k / 1236.85
    T2 = T * T
    T3 = T2 * T
    dr = math.pi / 180.0
    jd1 = 2415020.75933 + 29.53058868 * k + 0.0001178 * T2 - 0.000000155 * T3
    jd1 += 0.00033 * math.sin((166.56 + 132.87 * T - 0.009173 * T2) * dr)
    M = 359.2242 + 29.10535608 * k - 0.0000333 * T2 - 0.00000347 * T3
    Mpr = 306.0253 + 385.81691806 * k + 0.0107306 * T2 + 0.00001236 * T3
    F = 21.2964 + 390.67050646 * k - 0.0016528 * T2 - 0.00000239 * T3
    C1 = (0.1734 - 0.000393 * T) * math.sin(M * dr) + 0.0021 * math.sin(2 * dr * M)
    C1 = C1 - 0.4068 * math.sin(Mpr * dr) + 0.0161 * math.sin(dr * 2 * Mpr)
    C1 -= 0.0004 * math.sin(dr * 3 * Mpr)
    C1 = C1 + 0.0104 * math.sin(dr * 2 * F) - 0.0051 * math.sin(dr * (M + Mpr))
    C1 = C1 - 0.0074 * math.sin(dr * (M - Mpr)) + 0.0004 * math.sin(dr * (2 * F + M))
    C1 = C1 - 0.0004 * math.sin(dr * (2 * F - M)) - 0.0006 * math.sin(dr * (2 * F + Mpr))
    C1 = C1 + 0.0010 * math.sin(dr * (2 * F - Mpr)) + 0.0005 * math.sin(dr * (2 * Mpr + M))
    if T < -11:
        deltat = 0.001 + 0.000839 * T + 0.0002261 * T2 - 0.00000845 * T3 - 0.000000081 * T * T3
    else:
        deltat = -0.000278 + 0.000265 * T + 0.000262 * T2
    return jd1 + C1 - deltat


def _sun_longitude(jdn: float) -> float:
    T = (jdn - 2451545.0) / 36525.0
    T2 = T * T
    dr = math.pi / 180.0
    M = 357.52910 + 35999.05030 * T - 0.0001559 * T2 - 0.00000048 * T * T2
    L0 = 280.46645 + 36000.76983 * T + 0.0003032 * T2
    DL = (1.914600 - 0.004817 * T - 0.000014 * T2) * math.sin(dr * M)
    DL += (0.019993 - 0.000101 * T) * math.sin(dr * 2 * M) + 0.000290 * math.sin(dr * 3 * M)
    L = (L0 + DL) * dr
    L -= math.pi * 2 * math.floor(L / (math.pi * 2))
    return L


def _get_sun_longitude_sector(day_number: int, tz: float = 7.0) -> int:
    return int(math.floor(_sun_longitude(day_number - 0.5 - tz / 24.0) / math.pi * 6))


def _get_new_moon_day(k: int, tz: float = 7.0) -> int:
    return int(math.floor(_new_moon(k) + 0.5 + tz / 24.0))


def _get_lunar_month_11(yy: int, tz: float = 7.0) -> int:
    off = _jd_from_date(31, 12, yy) - 2415021
    k = int(math.floor(off / 29.530588853))
    nm = _get_new_moon_day(k, tz)
    sun_long = _get_sun_longitude_sector(nm, tz)
    if sun_long >= 9:
        nm = _get_new_moon_day(k - 1, tz)
    return nm


def _get_leap_month_offset(a11: int, tz: float = 7.0) -> int:
    k = int(math.floor((a11 - 2415021.076998695) / 29.530588853 + 0.5))
    i = 1
    arc = _get_sun_longitude_sector(_get_new_moon_day(k + i, tz), tz)
    while True:
        last = arc
        i += 1
        arc = _get_sun_longitude_sector(_get_new_moon_day(k + i, tz), tz)
        if arc == last or i >= 14:
            break
    return i - 1


def solar_to_lunar(dd: int, mm: int, yy: int, tz: float = 7.0) -> tuple[int, int, int, bool]:
    """Convert Solar (dd, mm, yy) to Vietnamese Lunar (day, month, year, is_leap)."""
    day_num = _jd_from_date(dd, mm, yy)
    k = int(math.floor((day_num - 2415021.076998695) / 29.530588853))
    month_start = _get_new_moon_day(k + 1, tz)
    if month_start > day_num:
        month_start = _get_new_moon_day(k, tz)
    a11 = _get_lunar_month_11(yy, tz)
    b11 = a11
    if a11 >= month_start:
        lunar_year = yy
        a11 = _get_lunar_month_11(yy - 1, tz)
    else:
        lunar_year = yy + 1
        b11 = _get_lunar_month_11(yy + 1, tz)
    lunar_day = day_num - month_start + 1
    diff = int(math.floor((month_start - a11) / 29))
    lunar_leap = False
    lunar_month = diff + 11
    if b11 - a11 > 365:
        leap_month_diff = _get_leap_month_offset(a11, tz)
        if diff >= leap_month_diff:
            lunar_month = diff + 10
            if diff == leap_month_diff:
                lunar_leap = True
    if lunar_month > 12:
        lunar_month -= 12
    if lunar_month >= 11 and diff < 4:
        lunar_year -= 1
    return lunar_day, lunar_month, lunar_year, lunar_leap


def lunar_to_solar(
    lunar_day: int, lunar_month: int, lunar_year: int, lunar_leap: bool = False, tz: float = 7.0
) -> tuple[int, int, int]:
    """Convert Vietnamese Lunar date to Solar (dd, mm, yy)."""
    if lunar_month < 11:
        a11 = _get_lunar_month_11(lunar_year - 1, tz)
        b11 = _get_lunar_month_11(lunar_year, tz)
    else:
        a11 = _get_lunar_month_11(lunar_year, tz)
        b11 = _get_lunar_month_11(lunar_year + 1, tz)
    k = int(math.floor(0.5 + (a11 - 2415021.076998695) / 29.530588853))
    off = lunar_month - 11
    if off < 0:
        off += 12
    if b11 - a11 > 365:
        leap_off = _get_leap_month_offset(a11, tz)
        leap_month = leap_off - 2
        if leap_month < 0:
            leap_month += 12
        if lunar_leap and lunar_month != leap_month:
            raise ValueError("Năm này không có tháng nhuận đó.")
        if lunar_leap or off >= leap_off:
            off += 1
    month_start = _get_new_moon_day(k + off, tz)
    return _jd_to_date(month_start + lunar_day - 1)


def can_chi_year(lunar_year: int) -> str:
    return f"{CAN[(lunar_year + 6) % 10]} {CHI[(lunar_year + 8) % 12]}"


def can_chi_day(dd: int, mm: int, yy: int) -> str:
    jd = _jd_from_date(dd, mm, yy)
    return f"{CAN[(jd + 9) % 10]} {CHI[(jd + 1) % 12]}"


def describe_vietnamese_date(target: dt.date) -> dict:
    ld, lm, ly, is_leap = solar_to_lunar(target.day, target.month, target.year)
    wd = WEEKDAYS_VI[target.weekday()]
    holidays: list[str] = []
    if (target.month, target.day) in SOLAR_HOLIDAYS:
        holidays.append(SOLAR_HOLIDAYS[(target.month, target.day)])
    if not is_leap and (lm, ld) in LUNAR_HOLIDAYS:
        holidays.append(LUNAR_HOLIDAYS[(lm, ld)])
    if ld == 1:
        holidays.append("Ngày Mùng 1 âm lịch")
    elif ld == 15 and not any("Rằm" in h or "Trung Thu" in h or "Vu Lan" in h or "Phật Đản" in h for h in holidays):
        holidays.append("Ngày Rằm âm lịch")
    return {
        "solar": target.strftime("%d/%m/%Y"),
        "weekday": wd,
        "lunar_day": ld,
        "lunar_month": lm,
        "lunar_year": ly,
        "lunar_leap": is_leap,
        "lunar_str": f"{ld:02d}/{lm:02d}{' (nhuận)' if is_leap else ''}/{ly}",
        "year_can_chi": can_chi_year(ly),
        "day_can_chi": can_chi_day(target.day, target.month, target.year),
        "holidays": holidays,
    }
