# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Pack 2 — Học tập & Tri thức (study_stem):
  7. math_solver     : Giải Toán chính xác bằng SymPy trong sandbox cô lập (AST allowlist thuần ASCII)
  8. science_calc    : Tính khối lượng mol Hóa học (đủ bảng tuần hoàn) & công thức Vật lý cơ bản
  9. wiki_vi         : Tra cứu Bách khoa Wikipedia tiếng Việt (REST API chính thức)
 10. language_helper : Trợ lý học Ngoại ngữ đa ngôn ngữ (1 công cụ gọn thay cho 13 tool lẻ)
"""

from __future__ import annotations

import asyncio
import json
import math
import re
from typing import Any
from urllib.parse import quote

import httpx

from app.core.math_sandbox import (
    ALLOWED_TASKS,
    ALLOWED_VARS,
    safe_parse_expr,
    solve_math_isolated,
)
from app.core.plugin_base import ToolContext, ToolDefinition, ToolPackInfo, ToolResult
from app.core.registry import PluginRegistry
from app.security import fetch_bounded_bytes

PACK_INFO = ToolPackInfo(
    id="study_stem",
    name_vi="Học tập & Tri thức (STEM)",
    description_vi="Giải Toán chính xác bằng SymPy, tính Hóa học & Vật lý, tra cứu Wikipedia tiếng Việt và học ngoại ngữ.",
    icon="📚",
    badge="Pack 2",
)

MAX_CHEM_FORMULA_LEN = 80
MAX_CHEM_MULTIPLIER = 1000
MAX_CHEM_TOTAL_ATOMS = 100_000
MAX_CHEM_NESTING = 8
MAX_WIKI_HTTP_BYTES = 512 * 1024
_MATH_SEM = asyncio.Semaphore(2)

ATOMIC_MASS: dict[str, float] = {
    "H": 1.008, "He": 4.0026, "Li": 6.94, "Be": 9.0122, "B": 10.81, "C": 12.011,
    "N": 14.007, "O": 15.999, "F": 18.998, "Ne": 20.18, "Na": 22.99, "Mg": 24.305,
    "Al": 26.982, "Si": 28.085, "P": 30.974, "S": 32.06, "Cl": 35.45, "Ar": 39.948,
    "K": 39.098, "Ca": 40.078, "Ti": 47.867, "Cr": 51.996, "Mn": 54.938, "Fe": 55.845,
    "Co": 58.933, "Ni": 58.693, "Cu": 63.546, "Zn": 65.38, "Br": 79.904, "Ag": 107.868,
    "Sn": 118.71, "I": 126.904, "Ba": 137.327, "Au": 196.967, "Hg": 200.592, "Pb": 207.2,
}


def _safe_parse(expr_str: str) -> Any:
    """Backward-compatible wrapper around the hardened AST-allowlisted math parser."""
    return safe_parse_expr(expr_str)


async def _handle_math_solver(args: dict[str, Any], _ctx: ToolContext) -> ToolResult:
    expr_raw = str(args.get("expression") or "").strip()
    op = str(args.get("operation") or "auto").strip().lower()
    var_name = str(args.get("variable") or "x").strip()

    if not expr_raw:
        return ToolResult(text="Vui lòng nhập biểu thức hoặc phương trình toán học.", ok=False)
    if op not in ALLOWED_TASKS:
        return ToolResult(text=f"Phép toán '{op[:24]}' không được hỗ trợ.", ok=False)
    if var_name not in ALLOWED_VARS:
        return ToolResult(text="Biến số chỉ hỗ trợ: x, y, z, t, n.", ok=False)

    try:
        async with _MATH_SEM:
            res = await asyncio.to_thread(solve_math_isolated, expr_raw, op, var_name, 4.0)
        return ToolResult(
            text=str(res.get("text") or ""),
            ok=bool(res.get("ok", True)),
            data=res.get("data") if isinstance(res.get("data"), dict) else {},
        )
    except (ValueError, TimeoutError) as exc:
        return ToolResult(text=f"Không thể tính biểu thức '{expr_raw[:80]}': {exc}", ok=False)


def _parse_formula_counts(formula: str) -> dict[str, int]:
    """Parse chemical formulas including nested parentheses like Ca(OH)2, Al2(SO4)3."""
    cleaned = formula.strip()
    if not cleaned:
        raise ValueError("Công thức hóa học không được để trống.")
    if len(cleaned) > MAX_CHEM_FORMULA_LEN:
        raise ValueError(f"Công thức hóa học quá dài (tối đa {MAX_CHEM_FORMULA_LEN} ký tự).")
    tokens = re.findall(r"([A-Z][a-z]?|\(|\)|\d+)", cleaned)
    if "".join(tokens) != cleaned:
        raise ValueError(f"Công thức hóa học '{cleaned}' chứa ký tự không hợp lệ.")
    stack: list[dict[str, int]] = [{}]
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "(":
            if len(stack) >= MAX_CHEM_NESTING:
                raise ValueError(f"Công thức hóa học lồng ngoặc quá sâu (tối đa {MAX_CHEM_NESTING} cấp).")
            stack.append({})
            i += 1
        elif tok == ")":
            if len(stack) == 1:
                raise ValueError("Dấu ngoặc không khớp.")
            group = stack.pop()
            mult = 1
            if i + 1 < len(tokens) and tokens[i + 1].isdigit():
                mult = int(tokens[i + 1])
                if mult < 1 or mult > MAX_CHEM_MULTIPLIER:
                    raise ValueError(f"Hệ số nguyên tử phải nằm trong khoảng 1–{MAX_CHEM_MULTIPLIER}.")
                i += 1
            for el, cnt in group.items():
                new_total = stack[-1].get(el, 0) + cnt * mult
                if new_total > MAX_CHEM_TOTAL_ATOMS:
                    raise ValueError("Số lượng nguyên tử trong công thức vượt quá giới hạn an toàn.")
                stack[-1][el] = new_total
            i += 1
        elif re.match(r"^[A-Z][a-z]?$", tok):
            if tok not in ATOMIC_MASS:
                raise ValueError(f"Nguyên tố '{tok}' chưa có trong bảng tra.")
            mult = 1
            if i + 1 < len(tokens) and tokens[i + 1].isdigit():
                mult = int(tokens[i + 1])
                if mult < 1 or mult > MAX_CHEM_MULTIPLIER:
                    raise ValueError(f"Hệ số nguyên tử phải nằm trong khoảng 1–{MAX_CHEM_MULTIPLIER}.")
                i += 1
            new_total = stack[-1].get(tok, 0) + mult
            if new_total > MAX_CHEM_TOTAL_ATOMS:
                raise ValueError("Số lượng nguyên tử trong công thức vượt quá giới hạn an toàn.")
            stack[-1][tok] = new_total
            i += 1
        else:
            raise ValueError(f"Token không mong đợi: {tok}")
    if len(stack) != 1:
        raise ValueError("Thiếu dấu đóng ngoặc.")
    return stack[0]


async def _handle_science_calc(args: dict[str, Any], _ctx: ToolContext) -> ToolResult:
    subject = str(args.get("subject") or "chemistry").strip().lower()

    if subject in ("chemistry", "hoa", "molar_mass"):
        formula = str(args.get("formula") or "").strip()
        if not formula:
            return ToolResult(text="Vui lòng nhập công thức hóa học (VD: H2SO4, Ca(OH)2, Fe2O3).", ok=False)
        try:
            counts = _parse_formula_counts(formula)
        except ValueError as exc:
            return ToolResult(text=str(exc), ok=False)
        mass = sum(ATOMIC_MASS[el] * cnt for el, cnt in counts.items())
        if not math.isfinite(mass):
            return ToolResult(text="Kết quả khối lượng mol vượt quá giới hạn số hữu hạn.", ok=False)
        parts = ", ".join(f"{el}×{cnt}" for el, cnt in counts.items())
        return ToolResult(
            text=f"Khối lượng mol của {formula} ({parts}) là M ≈ {mass:.2f} g/mol.",
            data={"formula": formula, "composition": counts, "molar_mass": round(mass, 3)},
        )

    if subject in ("physics", "vat_ly"):
        kind = str(args.get("kind") or "speed").strip().lower()
        try:
            v1 = float(args.get("value1") or 0)
            v2 = float(args.get("value2") or 0)
        except (TypeError, ValueError):
            return ToolResult(text="Tham số vật lý không hợp lệ.", ok=False)
        if not (math.isfinite(v1) and math.isfinite(v2)):
            return ToolResult(text="Tham số vật lý phải là số hữu hạn.", ok=False)
        try:
            if kind == "speed" and v2 > 0:
                v = v1 / v2
                if not math.isfinite(v):
                    return ToolResult(text="Kết quả vận tốc vượt quá giới hạn số hữu hạn.", ok=False)
                return ToolResult(text=f"Vận tốc v = s / t = {v1:g} / {v2:g} = {v:.3g} (đơn vị quãng đường/thời gian).", data={"v": v})
            if kind == "ohm" and v2 > 0:
                i_amp = v1 / v2
                p_watt = v1 * i_amp
                if not (math.isfinite(i_amp) and math.isfinite(p_watt)):
                    return ToolResult(text="Kết quả định luật Ôm vượt quá giới hạn số hữu hạn.", ok=False)
                return ToolResult(
                    text=f"Định luật Ôm (U={v1:g}V, R={v2:g}Ω): Cường độ dòng điện I = {i_amp:.3g} A, công suất P = {p_watt:.3g} W.",
                    data={"I": i_amp, "P": p_watt},
                )
            if kind == "kinetic":
                ke = 0.5 * v1 * (v2 ** 2)
                if not math.isfinite(ke):
                    return ToolResult(text="Kết quả động năng vượt quá giới hạn số hữu hạn.", ok=False)
                return ToolResult(text=f"Động năng Wđ = 1/2 · m · v² = 0.5 × {v1:g} × {v2:g}² = {ke:.3g} J.", data={"ke": ke})
        except OverflowError:
            return ToolResult(text="Kết quả vật lý vượt quá giới hạn số hữu hạn.", ok=False)
        return ToolResult(text="Vật lý hỗ trợ kind: speed (s, t), ohm (U, R), kinetic (m, v).", ok=False)

    return ToolResult(text="Môn học hỗ trợ: chemistry (tính khối lượng mol) hoặc physics (Vật lý cơ bản).", ok=False)


async def _handle_wiki_vi(args: dict[str, Any], _ctx: ToolContext) -> ToolResult:
    topic = str(args.get("topic") or "").strip()[:160]
    if not topic:
        return ToolResult(text="Vui lòng nhập chủ đề cần tra cứu trên Wikipedia tiếng Việt.", ok=False)
    headers = {"User-Agent": "FamilyMcpPortal/0.1 (Educational Family Assistant)"}
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
        sr_status, sr_body, _ = await fetch_bounded_bytes(
            client,
            "GET",
            "https://vi.wikipedia.org/w/api.php",
            max_bytes=MAX_WIKI_HTTP_BYTES,
            params={"action": "opensearch", "search": topic, "limit": 3, "namespace": 0, "format": "json"},
            headers=headers,
            follow_redirects=False,
        )
        if sr_status != 200:
            return ToolResult(text=f"Không thể tìm kiếm trên Wikipedia tiếng Việt (HTTP {sr_status}).", ok=False)
        sr_json = json.loads(sr_body.decode("utf-8", errors="replace"))
        titles = sr_json[1] if isinstance(sr_json, list) and len(sr_json) > 1 and isinstance(sr_json[1], list) else []
        target = str(titles[0]) if titles else topic

        encoded_target = quote(target.replace(" ", "_"), safe="")
        res_status, res_body, _ = await fetch_bounded_bytes(
            client,
            "GET",
            f"https://vi.wikipedia.org/api/rest_v1/page/summary/{encoded_target}",
            max_bytes=MAX_WIKI_HTTP_BYTES,
            headers=headers,
            follow_redirects=False,
        )
        if res_status != 200:
            return ToolResult(text=f"Chưa tìm thấy bài viết Wikipedia tiếng Việt cho '{topic}'.", ok=False)
        info = json.loads(res_body.decode("utf-8", errors="replace"))
        if not isinstance(info, dict):
            return ToolResult(text=f"Phản hồi Wikipedia tiếng Việt không hợp lệ cho '{topic}'.", ok=False)

    title = str(info.get("title") or target)
    extract = str(info.get("extract") or "").strip()
    page_url = str(info.get("content_urls", {}).get("desktop", {}).get("page", ""))
    return ToolResult(
        text=f"Wikipedia tiếng Việt — {title}:\n{extract[:650]}",
        data={"title": title, "url": page_url},
    )


async def _handle_language_helper(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    lang = str(args.get("language") or "Tiếng Anh").strip()[:60]
    phrase = str(args.get("phrase") or "").strip()[:500]
    mode = str(args.get("mode") or "explain").strip().lower()[:32]
    if not phrase:
        return ToolResult(text="Vui lòng nhập từ, câu hoặc chủ đề cần học ngoại ngữ.", ok=False)
    audience = "trẻ em (dễ hiểu, ví dụ vui vẻ, thân thiện)" if ctx.kids_mode else "thành viên trong gia đình (ngắn gọn, dễ áp dụng)"
    return ToolResult(
        text=(
            f"[Hướng dẫn gia sư {lang} — chế độ {mode} cho {audience}]\n"
            f"Nội dung cần xử lý: '{phrase}'.\n"
            f"Hãy cung cấp: (1) Nghĩa tiếng Việt chuẩn xác, (2) Phiên âm / cách đọc dễ nhớ, "
            f"(3) 2 câu ví dụ giao tiếp thực tế, và (4) 1 câu hỏi nhỏ để người học luyện phản xạ."
        ),
        data={"language": lang, "mode": mode, "phrase": phrase},
    )


def register(registry: PluginRegistry) -> None:
    registry.register_pack(
        PACK_INFO,
        [
            ToolDefinition(
                name="math_solver",
                pack_id=PACK_INFO.id,
                title_vi="Giải Toán Chính Xác (SymPy)",
                description="Tính toán biểu thức, giải phương trình, phân tích nhân tử, tính đạo hàm và nguyên hàm chính xác trên server.",
                example_prompt="Giải phương trình x^2 - 5x + 6 = 0",
                kids_safe=True,
                parameters={
                    "type": "object",
                    "properties": {
                        "expression": {"type": "string", "description": "Biểu thức hoặc phương trình (VD: x^2 - 5*x + 6 = 0, (125*48)/15)"},
                        "operation": {
                            "type": "string",
                            "enum": ["auto", "solve", "simplify", "factor", "diff", "integrate"],
                            "description": "Phép toán cần thực hiện",
                        },
                        "variable": {"type": "string", "description": "Biến số (mặc định x)"},
                    },
                    "required": ["expression"],
                },
                handler=_handle_math_solver,
            ),
            ToolDefinition(
                name="science_calc",
                pack_id=PACK_INFO.id,
                title_vi="Tính Hóa Học & Vật Lý",
                description="Tính chính xác khối lượng mol phân tử Hóa học (VD: H2SO4, Ca(OH)2) hoặc bài tập Vật lý cơ bản (vận tốc, định luật Ôm, động năng).",
                example_prompt="Tính khối lượng mol của H2SO4",
                kids_safe=True,
                parameters={
                    "type": "object",
                    "properties": {
                        "subject": {"type": "string", "enum": ["chemistry", "physics"], "description": "Môn học"},
                        "formula": {"type": "string", "description": "Công thức hóa học khi subject=chemistry (VD: Ca(OH)2)"},
                        "kind": {"type": "string", "enum": ["speed", "ohm", "kinetic"], "description": "Loại công thức khi subject=physics"},
                        "value1": {"type": "number", "description": "Tham số 1 (quãng đường s / hiệu điện thế U / khối lượng m)"},
                        "value2": {"type": "number", "description": "Tham số 2 (thời gian t / điện trở R / vận tốc v)"},
                    },
                    "required": ["subject"],
                },
                handler=_handle_science_calc,
            ),
            ToolDefinition(
                name="wiki_vi",
                pack_id=PACK_INFO.id,
                title_vi="Bách Khoa Wikipedia Tiếng Việt",
                description="Tra cứu kiến thức lịch sử, địa lý, khoa học, danh nhân và địa danh Việt Nam từ Wikipedia tiếng Việt.",
                example_prompt="Kể về Hai Bà Trưng hoặc Vịnh Hạ Long",
                kids_safe=True,
                parameters={
                    "type": "object",
                    "properties": {
                        "topic": {"type": "string", "description": "Chủ đề cần tra cứu trên Wikipedia tiếng Việt"}
                    },
                    "required": ["topic"],
                },
                handler=_handle_wiki_vi,
            ),
            ToolDefinition(
                name="language_helper",
                pack_id=PACK_INFO.id,
                title_vi="Gia Sư Ngoại Ngữ Đa Ngôn Ngữ",
                description="Hỗ trợ dịch, giải thích từ vựng, ngữ pháp và luyện hội thoại tiếng Anh, Nhật, Hàn, Trung, Pháp...",
                example_prompt="Dạy bé cách nói 'Chúc ngủ ngon' bằng tiếng Anh và tiếng Nhật",
                kids_safe=True,
                parameters={
                    "type": "object",
                    "properties": {
                        "language": {"type": "string", "description": "Ngôn ngữ muốn học (VD: Tiếng Anh, Tiếng Nhật, Tiếng Trung)"},
                        "phrase": {"type": "string", "description": "Từ vựng, câu hoặc chủ đề cần giải thích"},
                        "mode": {"type": "string", "enum": ["explain", "translate", "practice"], "description": "Chế độ học"},
                    },
                    "required": ["phrase"],
                },
                handler=_handle_language_helper,
            ),
        ],
    )
