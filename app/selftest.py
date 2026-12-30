# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fast self-test executed before promoting any downloaded update bundle."""

from __future__ import annotations

import datetime as dt
import plistlib
import re
import sys
from pathlib import Path

from app import __version__
from app.core.math_sandbox import solve_math_isolated
from app.core.registry import PluginRegistry
from app.core.updater import compare_semver, parse_sha256sums, valid_github_repo
from app.core.vietnamese import describe_vietnamese_date, solar_to_lunar
from app.parental.adapters.adb_tv import parse_adb_probe_output
from app.parental.adapters.ios_profile import build_ios_mobileconfig
from app.parental.policy_engine import evaluate_child_policy
from app.plugins import register_all_packs
from app.plugins.pack2_study_stem import _safe_parse
from app.security import resolve_effective_memory_tags


def _check_web_assets() -> None:
    web_dir = Path(__file__).resolve().parent / "web"
    index_path = web_dir / "index.html"
    static_dir = web_dir / "static"
    if not index_path.is_file() or not (static_dir / "app.js").is_file() or not (static_dir / "styles.css").is_file():
        raise RuntimeError("Missing required modular Web UI assets under app/web/static/")

    html = index_path.read_text(encoding="utf-8")
    if html.count('nonce="__CSP_NONCE__"') != 2:
        raise RuntimeError("app/web/index.html must contain exactly 2 CSP nonces")

    forbidden = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "localStorage")
    for p in [index_path, *sorted(static_dir.glob("*.js"))]:
        txt = p.read_text(encoding="utf-8")
        for bad in forbidden:
            if bad in txt:
                raise RuntimeError(f"Forbidden XSS/storage token {bad!r} in {p.name}")
        if p.suffix == ".html" and re.search(r"\bon(?:click|change|input|error|load|submit)\s*=", txt, re.I):
            raise RuntimeError(f"Forbidden inline event handler in {p.name}")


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

    # Confirm 5 packs / 29 tools registered and Kids Mode strips Pack 5 admin tools
    reg = PluginRegistry()
    register_all_packs(reg)
    if len(reg.list_all_tools()) < 29:
        raise RuntimeError(f"Expected >= 29 tools, got {len(reg.list_all_tools())}")
    kids_names = {t.name for t in reg.get_tools_for_device(["parental_control"], kids_mode=True)}
    if "parental_control_device" in kids_names or "parental_my_time" not in kids_names:
        raise RuntimeError(f"Pack 5 Kids Mode filter mismatch: {kids_names!r}")

    # Confirm midnight-crossing bedtime evaluation in Asia/Ho_Chi_Minh (2026-12-27 16:00 UTC == 23:00 VN)
    ev = evaluate_child_policy(
        child={"id": "chd_test", "is_paused": False, "manual_mode": ""},
        policy={"daily_limit_minutes": 60, "weekend_limit_minutes": 120, "school_days_mask": "1,2,3,4,5"},
        schedules=[
            {
                "label": "Giờ ngủ",
                "kind": "bedtime",
                "days_mask": "1,2,3,4,5,6,7",
                "start_hhmm": "21:30",
                "end_hhmm": "06:30",
                "action": "block_all",
                "enabled": True,
            }
        ],
        now_utc=dt.datetime(2026, 12, 27, 16, 0, tzinfo=dt.timezone.utc),
        tz_name="Asia/Ho_Chi_Minh",
    )
    if ev.effective_mode != "sleep" or ev.network_action != "block_all":
        raise RuntimeError(f"Unexpected midnight bedtime evaluation: {ev!r}")

    # Confirm pure ADB dumpsys parser works without adb_shell dependency
    parsed = parse_adb_probe_output(
        "  mWakefulness=Awake\n",
        "  mCurrentFocus=Window{abc u0 com.google.android.youtube.tv/com.google.android.apps.youtube.tv.activity.ShellActivity}\n",
    )
    if not parsed["awake"] or parsed["foreground_package"] != "com.google.android.youtube.tv":
        raise RuntimeError(f"ADB probe parser failed: {parsed!r}")

    # Confirm iOS .mobileconfig generator uses plistlib and is immune to XML/Plist injection (SEC-23)
    evil_name = "iPhone </string><key>Evil</key><true/><string>"
    xml_bytes, ios_fname = build_ios_mobileconfig(
        {"id": "ep_ios_selftest", "name": evil_name, "adguard_client_id": "abcd1234efgh5678"},
        "Bé An",
        "https://dns.example.com/dns-query",
    )
    parsed_plist = plistlib.loads(xml_bytes)
    if "Evil" in parsed_plist:
        raise RuntimeError("iOS mobileconfig XML injection detected at root level")
    dns_items = parsed_plist.get("PayloadContent") or []
    if len(dns_items) != 1 or "Evil" in dns_items[0]:
        raise RuntimeError("iOS mobileconfig XML injection detected in PayloadContent")
    if dns_items[0].get("DNSSettings", {}).get("ServerURL") != "https://dns.example.com/dns-query/abcd1234efgh5678":
        raise RuntimeError(f"Unexpected iOS DoH ServerURL: {dns_items[0]!r}")
    if not ios_fname.endswith(".mobileconfig") or "/" in ios_fname or "\\" in ios_fname:
        raise RuntimeError(f"Unsafe mobileconfig filename: {ios_fname!r}")

    # Confirm Per-Device Memory Scope ACL resolution & SEC-08 Kids Mode safety ceiling
    if resolve_effective_memory_tags("all_family", "chung", [], kids_mode=False) is not None:
        raise RuntimeError("all_family scope should resolve to unrestricted (None)")
    if resolve_effective_memory_tags("member_only", "ba", [], kids_mode=False) != ("ba",):
        raise RuntimeError("member_only scope resolution mismatch")
    if resolve_effective_memory_tags("custom", "me", ["me", "be_bo", "chung"], kids_mode=False) != (
        "me",
        "be_bo",
        "chung",
    ):
        raise RuntimeError("custom memory scope resolution mismatch")
    if resolve_effective_memory_tags("all_family", "be_bo", ["ba"], kids_mode=True) != ("be_bo", "chung"):
        raise RuntimeError("Kids Mode memory scope ceiling breached")

    _check_web_assets()


if __name__ == "__main__":
    try:
        run_selftest()
    except Exception as exc:
        print(f"self-test failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
    print(f"self-test ok (v{__version__})")
