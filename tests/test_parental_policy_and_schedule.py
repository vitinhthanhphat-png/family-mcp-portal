# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit tests for Parental Policy Engine, Asia/Ho_Chi_Minh timezone boundaries & SQLite store."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

from app.db import Database
from app.parental.policy_engine import evaluate_child_policy, parse_utc_iso
from app.parental.store import ParentalStore

VECTORS_PATH = Path(__file__).resolve().parent / "fixtures" / "policy_vectors.json"


def test_golden_policy_vectors_vietnam_timezone():
    data = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    tz_name = data["timezone"]
    assert len(data["vectors"]) >= 10
    for vec in data["vectors"]:
        now_utc = parse_utc_iso(vec["now_utc"])
        assert now_utc is not None
        ev = evaluate_child_policy(
            child=vec["child"],
            policy=vec["policy"],
            schedules=vec["schedules"],
            used_seconds=vec["used_seconds"],
            bonus_minutes=vec["bonus_minutes"],
            now_utc=now_utc,
            tz_name=tz_name,
        )
        assert ev.effective_mode == vec["expected_mode"], f"Vector {vec['name']} mode mismatch: {ev}"
        assert ev.network_action == vec["expected_network"], f"Vector {vec['name']} network mismatch: {ev}"
        assert ev.date_local == vec["expected_date_local"], f"Vector {vec['name']} date mismatch: {ev}"


def test_shared_daily_quota_across_endpoints_dedup_and_retention(tmp_path: Path):
    db = Database(tmp_path / "parental_store.db")
    store = ParentalStore(db)
    try:
        # Default policy is seeded cleanly
        policies = store.list_policies()
        assert len(policies) == 1
        pol = policies[0]
        assert pol["daily_limit_minutes"] == 60

        ch = store.create_child(slug="be_bo", display_name="Bé Bo", birth_year=2017, active_policy_id=pol["id"])
        ep_tv = store.create_endpoint(
            child_id=ch["id"], name="TV Phòng khách", platform="android_tv_adb", lan_ip="192.168.1.50"
        )
        ep_pc = store.create_endpoint(
            child_id=ch["id"], name="PC Học tập", platform="windows_agent", enforce_tier="agent"
        )

        # Record 35m on TV + 25m on PC = 60m shared daily total; study_seconds does NOT consume quota
        r1 = store.record_usage_delta(
            child_id=ch["id"],
            endpoint_id=ep_tv["id"],
            date_local="2026-12-28",
            active_delta_sec=2100,
            app_deltas={"com.google.android.youtube.tv": 2100},
            source_kind="adb",
            seq=1,
        )
        assert r1["deduplicated"] is False
        # Replaying seq=1 MUST deduplicate
        r_dup = store.record_usage_delta(
            child_id=ch["id"],
            endpoint_id=ep_tv["id"],
            date_local="2026-12-28",
            active_delta_sec=2100,
            source_kind="adb",
            seq=1,
        )
        assert r_dup["deduplicated"] is True

        store.record_usage_delta(
            child_id=ch["id"],
            endpoint_id=ep_pc["id"],
            date_local="2026-12-28",
            active_delta_sec=1500,
            study_delta_sec=1800,
            app_deltas={"roblox.exe": 1500},
            source_kind="agent",
            seq=1,
        )

        usage = store.get_child_usage_today(ch["id"], "2026-12-28")
        assert usage["active_seconds"] == 3600
        assert usage["study_seconds"] == 1800

        # Evaluate at 14:00 VN -> quota_exceeded because 3600 >= 3600
        ev = evaluate_child_policy(
            child=ch,
            policy=pol,
            schedules=[],
            used_seconds=usage["active_seconds"],
            study_seconds=usage["study_seconds"],
            bonus_minutes=usage["bonus_minutes"],
            now_utc=dt.datetime(2026, 12, 28, 7, 0, tzinfo=dt.timezone.utc),
        )
        assert ev.effective_mode == "quota_exceeded"
        assert ev.remaining_seconds == 0

        # Grant +15 bonus -> remaining becomes 900s -> free!
        store.add_bonus_minutes(ch["id"], "2026-12-28", 15)
        usage2 = store.get_child_usage_today(ch["id"], "2026-12-28")
        ev2 = evaluate_child_policy(
            child=ch,
            policy=pol,
            schedules=[],
            used_seconds=usage2["active_seconds"],
            bonus_minutes=usage2["bonus_minutes"],
            now_utc=dt.datetime(2026, 12, 28, 7, 0, tzinfo=dt.timezone.utc),
        )
        assert ev2.effective_mode == "free"
        assert ev2.remaining_seconds == 900

        # Retention pruning deletes usage older than 30 days while keeping recent data
        store.record_usage_delta(
            child_id=ch["id"],
            endpoint_id=ep_tv["id"],
            date_local="2026-10-01",
            active_delta_sec=300,
            source_kind="adb",
        )
        pruned = store.prune_old_records(
            retention_days=30,
            now_utc=dt.datetime(2026, 12, 28, 12, 0, tzinfo=dt.timezone.utc),
        )
        assert pruned["usage"] == 1
        assert store.get_child_usage_today(ch["id"], "2026-12-28")["active_seconds"] == 3600
    finally:
        db.close()
