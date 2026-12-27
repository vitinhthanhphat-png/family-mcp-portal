# SPDX-License-Identifier: AGPL-3.0-or-later
"""Hardened AST-allowlisted SymPy math parser & isolated subprocess solver (SEC-01, SEC-07)."""

from __future__ import annotations

import ast
import json
import math
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import sympy as sp

MAX_EXPR_LEN = 160
MAX_AST_NODES = 64
MAX_AST_DEPTH = 12
MAX_EXPONENT = 100
MAX_POWER_TOWER_EXP = 10
MAX_FACTORIAL = 100
MAX_NUMBER_ABS = 1e12
MAX_POWER_DIGITS = 200
MAX_INT_BITS = 1500
MAX_OUTPUT_CHARS = 4000
MAX_WORKER_STDOUT_BYTES = 65536

ALLOWED_VARS = frozenset({"x", "y", "z", "t", "n"})
ALLOWED_CONSTS = frozenset({"pi", "e"})
ALLOWED_NAMES = ALLOWED_VARS | ALLOWED_CONSTS
ALLOWED_FUNCS = frozenset({"sqrt", "sin", "cos", "tan", "log", "ln", "exp", "abs", "Abs", "factorial"})
ALLOWED_TASKS = frozenset({"auto", "solve", "simplify", "factor", "diff", "integrate"})

_SAFE_ENV_KEYS = ("PATH", "TZ", "SYSTEMROOT", "LANG", "LC_ALL", "TMP", "TEMP")
_ALLOWED_EXPR_CHARS_RE = re.compile(r"^[0-9a-zA-Z+\-*/^().,\s]+$")
_TOKEN_RE = re.compile(
    r"(?P<NUM>\d+(?:\.\d+)?)"
    r"|(?P<IDENT>[a-zA-Z][a-zA-Z0-9]*)"
    r"|(?P<POW>\*\*)"
    r"|(?P<LPAREN>\()"
    r"|(?P<RPAREN>\))"
    r"|(?P<COMMA>,)"
    r"|(?P<OP>[+\-*/])"
    r"|(?P<WS>\s+)"
)

_SYMPY_FUNCS: dict[str, Any] = {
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


def _validate_ascii_expr(expr_str: str) -> str:
    """Enforce strict ASCII-only math alphabet and numeric-only decimals before parsing."""
    if not isinstance(expr_str, str):
        raise ValueError("Biểu thức toán học không hợp lệ.")
    cleaned = expr_str.strip()
    if not cleaned:
        raise ValueError("Biểu thức toán học không được để trống.")
    if len(cleaned) > MAX_EXPR_LEN:
        raise ValueError(f"Biểu thức toán học quá dài (tối đa {MAX_EXPR_LEN} ký tự).")
    if not cleaned.isascii():
        raise ValueError("Biểu thức chỉ chấp nhận ký tự toán học ASCII.")
    if not _ALLOWED_EXPR_CHARS_RE.match(cleaned):
        raise ValueError("Biểu thức chứa ký tự không được phép.")

    for idx, ch in enumerate(cleaned):
        if ch == ".":
            prev_ok = idx > 0 and cleaned[idx - 1].isdigit()
            next_ok = idx + 1 < len(cleaned) and cleaned[idx + 1].isdigit()
            if not (prev_ok and next_ok):
                raise ValueError("Dấu chấm chỉ được phép dùng trong số thập phân hợp lệ.")
    return cleaned


def _preprocess_math_expr(expr_str: str) -> str:
    """Convert ^ to ** and apply controlled implicit multiplication with strict tokenization."""
    cleaned = _validate_ascii_expr(expr_str)
    normalized = cleaned.replace("^", "**")

    tokens: list[tuple[str, str]] = []
    pos = 0
    paren_depth = 0
    length = len(normalized)
    while pos < length:
        match = _TOKEN_RE.match(normalized, pos)
        if match is None:
            raise ValueError("Biểu thức chứa cú pháp không hợp lệ.")
        kind = match.lastgroup
        val = match.group()
        pos = match.end()
        if kind == "WS" or kind is None:
            continue
        if kind == "LPAREN":
            paren_depth += 1
            if paren_depth > MAX_AST_DEPTH:
                raise ValueError(f"Biểu thức lồng ngoặc quá sâu (tối đa {MAX_AST_DEPTH} cấp).")
        elif kind == "RPAREN":
            paren_depth -= 1
            if paren_depth < 0:
                raise ValueError("Dấu ngoặc đóng không khớp.")
        tokens.append((kind, val))

    if paren_depth != 0:
        raise ValueError("Thiếu dấu ngoặc đóng trong biểu thức.")
    if not tokens:
        raise ValueError("Biểu thức toán học không được để trống.")

    out: list[str] = []
    for i, (kind, val) in enumerate(tokens):
        if i > 0:
            prev_kind, prev_val = tokens[i - 1]
            need_mul = False
            if prev_kind == "NUM" and kind in ("IDENT", "LPAREN"):
                need_mul = True
            elif prev_kind == "RPAREN" and kind in ("LPAREN", "NUM", "IDENT"):
                need_mul = True
            elif prev_kind == "IDENT" and prev_val in ALLOWED_NAMES and kind == "LPAREN":
                need_mul = True
            elif (
                prev_kind == "IDENT"
                and prev_val in ALLOWED_NAMES
                and kind == "IDENT"
                and (val in ALLOWED_NAMES or val in ALLOWED_FUNCS)
            ):
                need_mul = True
            if need_mul:
                out.append("*")
        out.append(val)
    return "".join(out)


def _unwrap_unary(node: ast.AST) -> ast.AST:
    cur = node
    while isinstance(cur, ast.UnaryOp):
        cur = cur.operand
    return cur


def _is_pow_node(node: ast.AST) -> bool:
    inner = _unwrap_unary(node)
    return isinstance(inner, ast.BinOp) and isinstance(inner.op, ast.Pow)


def _numeric_magnitude(expr: sp.Expr) -> float | None:
    if not expr.is_number:
        return None
    try:
        ev = expr.evalf(15)
        if ev.is_real:
            val = abs(float(ev))
        else:
            val = abs(complex(ev))
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(val):
        return None
    return val


def _check_integer_bits(expr: sp.Expr) -> None:
    if expr.is_Integer:
        if abs(int(expr)).bit_length() > MAX_INT_BITS:
            raise ValueError("Giá trị số nguyên trung gian vượt quá giới hạn an toàn.")
    elif expr.is_Rational:
        if max(abs(int(expr.p)).bit_length(), abs(int(expr.q)).bit_length()) > MAX_INT_BITS:
            raise ValueError("Giá trị phân số trung gian vượt quá giới hạn an toàn.")


def _compile_ast(node: ast.AST, depth: int, state: dict[str, int]) -> sp.Expr:
    if depth > MAX_AST_DEPTH:
        raise ValueError(f"Biểu thức quá sâu (tối đa {MAX_AST_DEPTH} cấp).")
    state["nodes"] += 1
    if state["nodes"] > MAX_AST_NODES:
        raise ValueError(f"Biểu thức quá phức tạp (tối đa {MAX_AST_NODES} thành phần).")

    if isinstance(node, ast.Expression):
        return _compile_ast(node.body, depth + 1, state)

    if isinstance(node, ast.Constant):
        val = node.value
        if type(val) is int:
            if abs(val) > MAX_NUMBER_ABS:
                raise ValueError("Hằng số vượt quá giới hạn an toàn.")
            return sp.Integer(val)
        if type(val) is float:
            if not math.isfinite(val) or abs(val) > MAX_NUMBER_ABS:
                raise ValueError("Hằng số thực vượt quá giới hạn an toàn.")
            return sp.Float(val)
        raise ValueError("Chỉ chấp nhận hằng số nguyên hoặc số thực.")

    if isinstance(node, ast.Name):
        if node.id not in ALLOWED_NAMES:
            raise ValueError(f"Ký hiệu '{node.id}' không được hỗ trợ.")
        if node.id == "pi":
            return sp.pi
        if node.id == "e":
            return sp.E
        return sp.Symbol(node.id)

    if isinstance(node, ast.UnaryOp):
        operand = _compile_ast(node.operand, depth + 1, state)
        if isinstance(node.op, ast.UAdd):
            return +operand
        if isinstance(node.op, ast.USub):
            return -operand
        raise ValueError("Toán tử một ngôi không được phép.")

    if isinstance(node, ast.BinOp):
        if not isinstance(node.op, (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.Pow)):
            raise ValueError("Phép toán nhị phân không được phép.")

        left = _compile_ast(node.left, depth + 1, state)
        right = _compile_ast(node.right, depth + 1, state)

        if isinstance(node.op, ast.Add):
            res = left + right
            _check_integer_bits(res)
            return res
        if isinstance(node.op, ast.Sub):
            res = left - right
            _check_integer_bits(res)
            return res
        if isinstance(node.op, ast.Mult):
            res = left * right
            _check_integer_bits(res)
            return res
        if isinstance(node.op, ast.Div):
            res = left / right
            _check_integer_bits(res)
            return res

        # ast.Pow guards against exponent bombs and nested power towers
        exp_mag = _numeric_magnitude(right)
        if right.is_number:
            if exp_mag is None or exp_mag > MAX_EXPONENT:
                raise ValueError(f"Số mũ vượt quá giới hạn an toàn (tối đa {MAX_EXPONENT}).")

        if _is_pow_node(node.left) or _is_pow_node(node.right):
            if exp_mag is None or exp_mag > MAX_POWER_TOWER_EXP:
                raise ValueError(f"Lũy thừa lồng nhau vượt quá giới hạn an toàn (số mũ tối đa {MAX_POWER_TOWER_EXP}).")

        if left.is_Rational and exp_mag is not None:
            max_bits = max(abs(int(left.p)).bit_length(), abs(int(left.q)).bit_length())
            if max_bits > 1 and (max_bits * exp_mag) > MAX_INT_BITS:
                raise ValueError("Kết quả lũy thừa vượt quá giới hạn an toàn.")

        if left.is_number and exp_mag is not None:
            base_mag = _numeric_magnitude(left)
            if base_mag is None:
                raise ValueError("Cơ số lũy thừa vượt quá giới hạn an toàn.")
            if base_mag == 0.0 and left != 0:
                raise ValueError("Cơ số lũy thừa vượt quá giới hạn an toàn.")
            if base_mag > 0.0 and (abs(math.log10(base_mag)) * exp_mag) > MAX_POWER_DIGITS:
                raise ValueError("Kết quả lũy thừa vượt quá giới hạn an toàn.")

        res = left ** right
        _check_integer_bits(res)
        return res

    if isinstance(node, ast.Call):
        if not isinstance(node.func, ast.Name):
            raise ValueError("Lời gọi hàm không hợp lệ.")
        func_name = node.func.id
        if func_name not in ALLOWED_FUNCS:
            raise ValueError(f"Hàm '{func_name}' không được phép sử dụng.")
        if node.keywords:
            raise ValueError("Không hỗ trợ tham số từ khóa trong lời gọi hàm.")
        if func_name == "log":
            if not (1 <= len(node.args) <= 2):
                raise ValueError("Hàm log() chỉ nhận 1 hoặc 2 tham số.")
        else:
            if len(node.args) != 1:
                raise ValueError(f"Hàm {func_name}() chỉ nhận đúng 1 tham số.")

        compiled_args = [_compile_ast(arg, depth + 1, state) for arg in node.args]

        if func_name == "factorial":
            arg_expr = compiled_args[0]
            if not arg_expr.is_Integer:
                raise ValueError("Hàm factorial() chỉ chấp nhận hằng số nguyên không âm.")
            n_val = int(arg_expr)
            if n_val < 0 or n_val > MAX_FACTORIAL:
                raise ValueError(f"Hàm factorial() chỉ chấp nhận số nguyên từ 0 đến {MAX_FACTORIAL}.")
            return sp.factorial(n_val)

        return _SYMPY_FUNCS[func_name](*compiled_args)

    raise ValueError(f"Thành phần biểu thức không được phép: {type(node).__name__}.")


def safe_parse_expr(expr_str: str) -> sp.Expr:
    """Safely parse a mathematical expression via strict ASCII + AST allowlist into a SymPy Expr."""
    norm = _preprocess_math_expr(expr_str)
    try:
        tree = ast.parse(norm, mode="eval")
    except (SyntaxError, RecursionError, MemoryError) as exc:
        raise ValueError("Cú pháp biểu thức toán học không hợp lệ.") from exc
    return _compile_ast(tree, depth=0, state={"nodes": 0})


def validate_math_request(expression: str, task: str = "auto", variable: str = "x") -> tuple[str, str, str]:
    """Fast-fail validate expression, task, and variable in-process before spawning a worker."""
    expr_raw = (expression or "").strip()
    op = (task or "auto").strip().lower()
    var_name = (variable or "x").strip()

    if op not in ALLOWED_TASKS:
        raise ValueError(f"Phép toán '{op}' không được hỗ trợ.")
    if var_name not in ALLOWED_VARS:
        raise ValueError("Biến số chỉ hỗ trợ: x, y, z, t, n.")
    if not expr_raw:
        raise ValueError("Vui lòng nhập biểu thức hoặc phương trình toán học.")
    if len(expr_raw) > MAX_EXPR_LEN:
        raise ValueError(f"Biểu thức toán học quá dài (tối đa {MAX_EXPR_LEN} ký tự).")
    if not expr_raw.isascii():
        raise ValueError("Biểu thức chỉ chấp nhận ký tự toán học ASCII.")

    if "=" in expr_raw:
        if expr_raw.count("=") > 1:
            raise ValueError("Chỉ hỗ trợ tối đa một dấu '=' trong phương trình.")
        if op not in ("auto", "solve"):
            raise ValueError("Phương trình chứa dấu '=' chỉ hỗ trợ phép toán 'auto' hoặc 'solve'.")
        lhs_s, rhs_s = expr_raw.split("=", 1)
        safe_parse_expr(lhs_s)
        safe_parse_expr(rhs_s)
    else:
        safe_parse_expr(expr_raw)

    return expr_raw, op, var_name


def _truncate_text(text: str) -> str:
    if len(text) > MAX_OUTPUT_CHARS:
        return text[:MAX_OUTPUT_CHARS] + "..."
    return text


def _solve_math_direct(expression: str, task: str = "auto", variable: str = "x") -> dict[str, Any]:
    """Execute validated SymPy computation (called inside the isolated subprocess worker)."""
    expr_raw, op, var_name = validate_math_request(expression, task, variable)
    var = sp.Symbol(var_name)

    if "=" in expr_raw and op in ("auto", "solve"):
        lhs_s, rhs_s = expr_raw.split("=", 1)
        eq = sp.Eq(safe_parse_expr(lhs_s), safe_parse_expr(rhs_s))
        sols = sp.solve(eq, var)
        sol_list = [str(s) for s in sols]
        sol_str = ", ".join(sol_list) if sol_list else "Vô nghiệm"
        return {
            "ok": True,
            "text": _truncate_text(f"Giải phương trình {expr_raw} theo {var}: nghiệm là {sol_str}."),
            "data": {"solutions": sol_list},
        }

    expr = safe_parse_expr(expr_raw)
    if op == "diff":
        res = sp.diff(expr, var)
        res_s = str(res)
        return {
            "ok": True,
            "text": _truncate_text(f"Đạo hàm của {expr_raw} theo {var} là: {res_s}"),
            "data": {"result": res_s},
        }
    if op == "integrate":
        res = sp.integrate(expr, var)
        res_s = str(res)
        return {
            "ok": True,
            "text": _truncate_text(f"Nguyên hàm của {expr_raw} theo {var} là: {res_s} + C"),
            "data": {"result": res_s},
        }
    if op == "factor":
        res = sp.factor(expr)
        res_s = str(res)
        return {
            "ok": True,
            "text": _truncate_text(f"Phân tích nhân tử {expr_raw}: {res_s}"),
            "data": {"result": res_s},
        }
    if op == "solve":
        sols = sp.solve(expr, var)
        sol_list = [str(s) for s in sols]
        sol_str = ", ".join(sol_list) if sol_list else "Vô nghiệm"
        return {
            "ok": True,
            "text": _truncate_text(f"Nghiệm của {expr_raw} = 0 là: {sol_str}."),
            "data": {"solutions": sol_list},
        }

    simplified = sp.simplify(expr)
    simp_s = str(simplified)
    num_val: float | None = None
    if simplified.is_number:
        try:
            ev = simplified.evalf(8)
            if ev.is_real:
                fval = float(ev)
                if math.isfinite(fval):
                    num_val = fval
        except (TypeError, ValueError, OverflowError):
            num_val = None

    if num_val is not None and simp_s != str(num_val):
        return {
            "ok": True,
            "text": _truncate_text(f"Kết quả {expr_raw} = {simp_s} (xấp xỉ {num_val:g})."),
            "data": {"exact": simp_s, "numeric": num_val},
        }
    return {
        "ok": True,
        "text": _truncate_text(f"Kết quả {expr_raw} = {simp_s}."),
        "data": {"exact": simp_s},
    }


def _build_worker_env(pkg_root: Path) -> dict[str, str]:
    """Build a minimal secret-free environment for the isolated math worker subprocess."""
    env: dict[str, str] = {}
    for key in _SAFE_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val

    existing_py_path = os.environ.get("PYTHONPATH", "").strip()
    env["PYTHONPATH"] = f"{pkg_root}{os.pathsep}{existing_py_path}" if existing_py_path else str(pkg_root)
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    return env


def solve_math_isolated(
    expression: str,
    task: str = "auto",
    variable: str = "x",
    timeout_sec: float = 4.0,
) -> dict[str, Any]:
    """Validate in-process then execute SymPy inside a bounded, secret-free subprocess."""
    expr_raw, op, var_name = validate_math_request(expression, task, variable)
    timeout = max(0.05, min(float(timeout_sec), 15.0))

    pkg_root = Path(__file__).resolve().parents[2]
    payload = json.dumps(
        {"expression": expr_raw, "task": op, "variable": var_name},
        ensure_ascii=True,
    ).encode("utf-8")

    try:
        proc = subprocess.run(
            [sys.executable, "-m", "app.core.math_sandbox"],
            input=payload,
            capture_output=True,
            timeout=timeout,
            env=_build_worker_env(pkg_root),
            cwd=str(pkg_root),
        )
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError(f"Biểu thức tính quá thời gian cho phép ({timeout:g}s).") from exc

    if len(proc.stdout) > MAX_WORKER_STDOUT_BYTES:
        raise ValueError("Kết quả toán học vượt quá giới hạn kích thước cho phép.")

    stdout_text = proc.stdout.decode("utf-8", errors="replace").strip()
    if proc.returncode != 0:
        if stdout_text:
            try:
                err_obj = json.loads(stdout_text)
                if isinstance(err_obj, dict) and err_obj.get("error"):
                    raise ValueError(str(err_obj["error"]))
            except json.JSONDecodeError:
                pass
        raise ValueError("Không thể hoàn thành phép tính toán học (vượt giới hạn tài nguyên hoặc biểu thức không hợp lệ).")

    try:
        result = json.loads(stdout_text)
    except json.JSONDecodeError as exc:
        raise ValueError("Phản hồi từ bộ giải toán không hợp lệ.") from exc

    if not isinstance(result, dict) or not result.get("ok"):
        raise ValueError(str(result.get("error") if isinstance(result, dict) else "Không thể tính biểu thức."))

    return result


def _apply_posix_limits() -> None:
    """Apply best-effort CPU and heap limits on POSIX inside the worker subprocess."""
    if os.name != "posix":
        return
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    except Exception:
        pass
    try:
        import resource

        # Limit heap/data growth (256 MB) without breaking 64-bit / QEMU arm64 virtual address mappings
        heap_bytes = 256 * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_DATA, (heap_bytes, heap_bytes))
    except Exception:
        pass


def _worker_main() -> int:
    _apply_posix_limits()
    raw = sys.stdin.buffer.read(4096)
    try:
        req = json.loads(raw.decode("utf-8"))
        if not isinstance(req, dict):
            raise ValueError("Dữ liệu đầu vào không hợp lệ.")
        result = _solve_math_direct(
            str(req.get("expression") or ""),
            str(req.get("task") or "auto"),
            str(req.get("variable") or "x"),
        )
        sys.stdout.buffer.write(json.dumps(result, ensure_ascii=False).encode("utf-8"))
        sys.stdout.buffer.flush()
        return 0
    except Exception as exc:
        err_payload = {"ok": False, "error": str(exc)[:300]}
        sys.stdout.buffer.write(json.dumps(err_payload, ensure_ascii=False).encode("utf-8"))
        sys.stdout.buffer.flush()
        return 1


if __name__ == "__main__":
    raise SystemExit(_worker_main())
