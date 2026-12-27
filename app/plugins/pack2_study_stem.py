# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Pack 2 — Học tập & Tri thức (study_stem):
  7. math_solver     : Giải Toán chính xác bằng SymPy trên server (không eval, không bịa số)
  8. science_calc    : Tính khối lượng mol Hóa học (đủ bảng tuần hoàn) & công thức Vật lý cơ bản
  9. wiki_vi         : Tra cứu Bách khoa Wikipedia tiếng Việt (REST API chính thức)
 10. language_helper : Trợ lý học Ngoại ngữ đa ngôn ngữ (1 công cụ gọn thay cho 13 tool lẻ)
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

import httpx
import sympy as sp
from sympy.parsing.sympy_parser import (
    convert_xor,
    implicit_multiplication_application,
    parse_expr,
    standard_transformations,
)

from app.core.plugin_base import ToolContext, ToolDefinition, ToolPackInfo, ToolResult
from app.core.registry import PluginRegistry

PACK_INFO = ToolPackInfo(
    id="study_stem",
    name_vi="Học tập & Tri thức (STEM)",
    description_vi="Giải Toán chính xác bằng SymPy, tính Hóa học & Vật lý, tra cứu Wikipedia tiếng Việt và học ngoại ngữ.",
    icon="📚",
    badge="Pack 2",
)

_SAFE_SYMPY_LOCALS: dict[str, Any] = {
    "x": sp.Symbol("x"),
    "y": sp.Symbol("y"),
    "z": sp.Symbol("z"),
    "t": sp.Symbol("t"),
    "n": sp.Symbol("n"),
    "pi": sp.pi,
    "e": sp.E,
    "sqrt": sp.sqrt,
    "sin": sp.sin,
    "cos": sp.cos,
    "tan": sp.tan,
    "log": sp.log,
    "ln": sp.log,
    "exp": sp.exp,
    "abs": sp.Abs,
    "Abs": sp.Abs,
    "factorial": sp.factorial,
}

_TRANSFORMS = standard_transformations + (implicit_multiplication_application, convert_xor)

ATOMIC_MASS: dict[str, float] = {
    "H": 1.008, "He": 4.0026, "Li": 6.94, "Be": 9.0122, "B": 10.81, "C": 12.011,
    "N": 14.007, "O": 15.999, "F": 18.998, "Ne": 20.18, "Na": 22.99, "Mg": 24.305,
    "Al": 26.982, "Si": 28.085, "P": 30.974, "S": 32.06, "Cl": 35.45, "Ar": 39.948,
    "K": 39.098, "Ca": 40.078, "Ti": 47.867, "Cr": 51.996, "Mn": 54.938, "Fe": 55.845,
    "Co": 58.933, "Ni": 58.693, "Cu": 63.546, "Zn": 65.38, "Br": 79.904, "Ag": 107.868,
    "Sn": 118.71, "I": 126.904, "Ba": 137.327, "Au": 196.967, "Hg": 200.592, "Pb": 207.2,
}


_SAFE_SYMPY_GLOBALS: dict[str, Any] = {
    "__builtins__": {},
    "Symbol": sp.Symbol,
    "Integer": sp.Integer,
    "Float": sp.Float,
    "Rational": sp.Rational,
}


def _safe_parse(expr_str: str) -> sp.Expr:
    cleaned = expr_str.strip()
    if len(cleaned) > 160 or re.search(r"(__|import|lambda|exec|eval|open|os\.|sys\.)", cleaned, re.I):
        raise ValueError("Biểu thức không hợp lệ hoặc quá dài.")
    return parse_expr(
        cleaned,
        local_dict=_SAFE_SYMPY_LOCALS,
        global_dict=_SAFE_SYMPY_GLOBALS,
        transformations=_TRANSFORMS,
    )


async def _handle_math_solver(args: dict[str, Any], _ctx: ToolContext) -> ToolResult:
    expr_raw = str(args.get("expression") or "").strip()
    op = str(args.get("operation") or "auto").strip().lower()
    var_name = str(args.get("variable") or "x").strip()
    var = _SAFE_SYMPY_LOCALS.get(var_name, sp.Symbol("x"))

    if not expr_raw:
        return ToolResult(text="Vui lòng nhập biểu thức hoặc phương trình toán học.", ok=False)

    try:
        if "=" in expr_raw and op in ("auto", "solve"):
            lhs_s, rhs_s = expr_raw.split("=", 1)
            eq = sp.Eq(_safe_parse(lhs_s), _safe_parse(rhs_s))
            sols = sp.solve(eq, var)
            sol_str = ", ".join(str(s) for s in sols) if sols else "Vô nghiệm"
            return ToolResult(
                text=f"Giải phương trình {expr_raw} theo {var}: nghiệm là {sol_str}.",
                data={"solutions": [str(s) for s in sols]},
            )

        expr = _safe_parse(expr_raw)
        if op == "diff":
            res = sp.diff(expr, var)
            return ToolResult(text=f"Đạo hàm của {expr_raw} theo {var} là: {res}", data={"result": str(res)})
        if op == "integrate":
            res = sp.integrate(expr, var)
            return ToolResult(text=f"Nguyên hàm của {expr_raw} theo {var} là: {res} + C", data={"result": str(res)})
        if op == "factor":
            res = sp.factor(expr)
            return ToolResult(text=f"Phân tích nhân tử {expr_raw}: {res}", data={"result": str(res)})
        if op == "solve":
            sols = sp.solve(expr, var)
            return ToolResult(
                text=f"Nghiệm của {expr_raw} = 0 là: {', '.join(str(s) for s in sols) if sols else 'Vô nghiệm'}.",
                data={"solutions": [str(s) for s in sols]},
            )

        simplified = sp.simplify(expr)
        num_val = simplified.evalf(8) if simplified.is_number else None
        if num_val is not None and str(simplified) != str(num_val):
            return ToolResult(
                text=f"Kết quả {expr_raw} = {simplified} (xấp xỉ {float(num_val):g}).",
                data={"exact": str(simplified), "numeric": float(num_val)},
            )
        return ToolResult(text=f"Kết quả {expr_raw} = {simplified}.", data={"exact": str(simplified)})
    except Exception as exc:
        return ToolResult(text=f"Không thể tính biểu thức '{expr_raw}': {exc}", ok=False)


def _parse_formula_counts(formula: str) -> dict[str, int]:
    """Parse chemical formulas including nested parentheses like Ca(OH)2, Al2(SO4)3."""
    tokens = re.findall(r"([A-Z][a-z]?|\(|\)|\d+)", formula.strip())
    if "".join(tokens) != formula.strip():
        raise ValueError(f"Công thức hóa học '{formula}' chứa ký tự không hợp lệ.")
    stack: list[dict[str, int]] = [{}]
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "(":
            stack.append({})
            i += 1
        elif tok == ")":
            if len(stack) == 1:
                raise ValueError("Dấu ngoặc không khớp.")
            group = stack.pop()
            mult = 1
            if i + 1 < len(tokens) and tokens[i + 1].isdigit():
                mult = int(tokens[i + 1])
                i += 1
            for el, cnt in group.items():
                stack[-1][el] = stack[-1].get(el, 0) + cnt * mult
            i += 1
        elif re.match(r"^[A-Z][a-z]?$", tok):
            if tok not in ATOMIC_MASS:
                raise ValueError(f"Nguyên tố '{tok}' chưa có trong bảng tra.")
            mult = 1
            if i + 1 < len(tokens) and tokens[i + 1].isdigit():
                mult = int(tokens[i + 1])
                i += 1
            stack[-1][tok] = stack[-1].get(tok, 0) + mult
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
        counts = _parse_formula_counts(formula)
        mass = sum(ATOMIC_MASS[el] * cnt for el, cnt in counts.items())
        parts = ", ".join(f"{el}×{cnt}" for el, cnt in counts.items())
        return ToolResult(
            text=f"Khối lượng mol của {formula} ({parts}) là M ≈ {mass:.2f} g/mol.",
            data={"formula": formula, "composition": counts, "molar_mass": round(mass, 3)},
        )

    if subject in ("physics", "vat_ly"):
        kind = str(args.get("kind") or "speed").strip().lower()
        v1 = float(args.get("value1") or 0)
        v2 = float(args.get("value2") or 0)
        if kind == "speed" and v2 > 0:
            v = v1 / v2
            return ToolResult(text=f"Vận tốc v = s / t = {v1:g} / {v2:g} = {v:.3g} (đơn vị quãng đường/thời gian).", data={"v": v})
        if kind == "ohm" and v2 > 0:
            i_amp = v1 / v2
            p_watt = v1 * i_amp
            return ToolResult(
                text=f"Định luật Ôm (U={v1:g}V, R={v2:g}Ω): Cường độ dòng điện I = {i_amp:.3g} A, công suất P = {p_watt:.3g} W.",
                data={"I": i_amp, "P": p_watt},
            )
        if kind == "kinetic":
            ke = 0.5 * v1 * (v2 ** 2)
            return ToolResult(text=f"Động năng Wđ = 1/2 · m · v² = 0.5 × {v1:g} × {v2:g}² = {ke:.3g} J.", data={"ke": ke})
        return ToolResult(text="Vật lý hỗ trợ kind: speed (s, t), ohm (U, R), kinetic (m, v).", ok=False)

    return ToolResult(text="Môn học hỗ trợ: chemistry (tính khối lượng mol) hoặc physics (Vật lý cơ bản).", ok=False)


async def _handle_wiki_vi(args: dict[str, Any], _ctx: ToolContext) -> ToolResult:
    topic = str(args.get("topic") or "").strip()
    if not topic:
        return ToolResult(text="Vui lòng nhập chủ đề cần tra cứu trên Wikipedia tiếng Việt.", ok=False)
    headers = {"User-Agent": "FamilyMcpPortal/0.1 (Educational Family Assistant)"}
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
        sr = await client.get(
            "https://vi.wikipedia.org/w/api.php",
            params={"action": "opensearch", "search": topic, "limit": 3, "namespace": 0, "format": "json"},
            headers=headers,
        )
        sr.raise_for_status()
        titles = sr.json()[1] if isinstance(sr.json(), list) and len(sr.json()) > 1 else []
        target = titles[0] if titles else topic

        res = await client.get(
            f"https://vi.wikipedia.org/api/rest_v1/page/summary/{quote(target.replace(' ', '_'))}",
            headers=headers,
        )
        if res.status_code != 200:
            return ToolResult(text=f"Chưa tìm thấy bài viết Wikipedia tiếng Việt cho '{topic}'.", ok=False)
        info = res.json()

    title = info.get("title", target)
    extract = (info.get("extract") or "").strip()
    page_url = info.get("content_urls", {}).get("desktop", {}).get("page", "")
    return ToolResult(
        text=f"Wikipedia tiếng Việt — {title}:\n{extract[:650]}",
        data={"title": title, "url": page_url},
    )


async def _handle_language_helper(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    lang = str(args.get("language") or "Tiếng Anh").strip()
    phrase = str(args.get("phrase") or "").strip()
    mode = str(args.get("mode") or "explain").strip().lower()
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
