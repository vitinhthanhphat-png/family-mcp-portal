# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fast self-test executed before promoting any downloaded update bundle."""

from __future__ import annotations

import datetime as dt
import sys

from app import __version__
from app.core.math_sandbox import solve_math_isolated
from app.core.registry import PluginRegistry
from app.core.updater import compare_semver, parse_sha256sums, valid_github_repo
from app.core.vietnamese import describe_vietnamese_date, solar_to_lunar
from app.plugins import register_all_packs
from app.plugins.pack2_study_stem import _safe_parse


def run_selftest() -> None:
    if not __version__:
        raise RuntimeError("Empty __version__")

    assert compare_semver("0.2.0", "0.1.0") > 0
    assert compare_semver("1.2.0", "1.10.0") < 0
    assert valid_github_repo("vitinhthanhphat-png/family-mcp-portal")
    assert not valid_github_repo("../etc/passwd")

    h = "a" * 64
    assert parse_sha256sums(f"{h}  family-mcp-portal-bundle.tar.gz\n", "family-mcp-portal-bundle.tar.gz") == h

    assert solar_to_lunar(17, 2, 2026) == (1, 1, 2026, False)
    assert describe_vietnamese_date(dt.date(2026, 2, 17))["year_can_chi"] == "Bính Ngọ"

    # Confirm math sandbox rejects RCE (including PEP 3131 fullwidth), attribute access, and DoS bombs
    unsafe_exprs = (
        "__import__('os').system('id')",
        "\uff3f\uff3fimport\uff3f\uff3f('os')",
        "sqrt.__globals__",
        "2**999999",
    )
    for bad_expr in unsafe_exprs:
        blocked = False
        try:
            _safe_parse(bad_expr)
        except ValueError:
            blocked = True
        if not blocked:
            raise RuntimeError(f"Math sandbox failed to reject unsafe expression: {bad_expr!r}")

    solved = solve_math_isolated("x^2 - 5x + 6 = 0", timeout_sec=15.0)
    if not solved.get("ok") or "2" not in str(solved.get("text", "")) or "3" not in str(solved.get("text", "")):
        raise RuntimeError(f"Isolated math solver returned unexpected result: {solved!r}")

    reg = PluginRegistry()
    register_all_packs(reg)
    if len(reg.list_all_tools()) < 18:
        raise RuntimeError(f"Expected >= 18 tools, got {len(reg.list_all_tools())}")


if __name__ == "__main__":
    try:
        run_selftest()
    except Exception as exc:
        print(f"self-test failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
    print(f"self-test ok (v{__version__})")
