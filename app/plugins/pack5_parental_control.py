# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Pack 5 — Kiểm soát Phụ huynh (parental_control · Opt-in per device · SEC-19):
 21. parental_my_time        (Tier 0 · kids_safe=True)  : Bé hỏi thời lượng còn lại, chế độ hiện tại & điểm thưởng
 22. parental_request_bonus  (Tier 0 · kids_safe=True)  : Bé xin thêm giờ kèm lý do -> gửi Telegram phụ huynh duyệt
 23. parental_status         (Tier 1 · kids_safe=False) : Phụ huynh xem tổng quan giờ dùng & yêu cầu chờ duyệt
 24. parental_control_device (Tier 1/2 · kids_safe=False): Khóa/Giờ học/Giờ ngủ ngay; Mở khóa qua Telegram 2FA / TOTP
 25. parental_grant_time     (Tier 2 · kids_safe=False) : Duyệt xin giờ / cộng phút (qua 2FA/TOTP) / thưởng điểm
 26. parental_filter_toggle  (Tier 1/2 · kids_safe=False): Chặn YouTube/TikTok/Game ngay; Mở lại qua Telegram 2FA / TOTP
"""

from __future__ import annotations

from typing import Any

from app.core.plugin_base import ToolContext, ToolDefinition, ToolPackInfo, ToolResult
from app.core.registry import PluginRegistry
from app.parental.models import SERVICE_ALIASES, validate_service_list
from app.parental.service import ParentalService

PACK_INFO = ToolPackInfo(
    id="parental_control",
    name_vi="Quản lý Bé (Parental Control)",
    description_vi="Kiểm soát thời lượng màn hình, Giờ học, Giờ ngủ, lọc YouTube/TikTok/Game và xin thêm giờ qua Telegram.",
    icon="🛡️",
    badge="Pack 5",
)

_BLOCKED_AUTH_SCOPES = frozenset({"open_lan", "global_api"})


def _get_service(ctx: ToolContext) -> ParentalService | None:
    svc = ctx.parental
    return svc if isinstance(svc, ParentalService) else None


def _check_pack5_scope(ctx: ToolContext) -> ToolResult | None:
    if ctx.auth_scope in _BLOCKED_AUTH_SCOPES:
        return ToolResult(
            text="Pack Quản lý Bé yêu cầu thiết bị xác thực bằng device_token riêng (không cho phép open_lan/global_api).",
            ok=False,
        )
    if _get_service(ctx) is None:
        return ToolResult(text="Dịch vụ Quản lý Phụ huynh chưa được kích hoạt trên máy chủ.", ok=False)
    return None


def _require_adult_role(ctx: ToolContext) -> ToolResult | None:
    if ctx.kids_mode or ctx.device_role == "child":
        return ToolResult(
            text="Công cụ này chỉ dành cho phụ huynh (đang bị khóa trên thiết bị Trẻ em).",
            ok=False,
        )
    return None


def _is_voice_gateway(ctx: ToolContext) -> bool:
    return not (ctx.gateway == "sandbox" and ctx.auth_scope == "sandbox")


async def _handle_my_time(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    err = _check_pack5_scope(ctx)
    if err:
        return err
    svc = _get_service(ctx)
    assert svc is not None

    # SEC-08 / SEC-19: In kids_mode or child device, ignore caller child_slug and enforce exact active_member
    is_child_ctx = bool(ctx.kids_mode or ctx.device_role == "child")
    if is_child_ctx:
        target_q = ctx.active_member
    else:
        target_q = str(args.get("child_slug") or ctx.active_member or "").strip()

    child = svc.resolve_child(target_q, exact_only=is_child_ctx)
    if not child:
        return ToolResult(text=f"Chưa tìm thấy hồ sơ bé '{target_q}'. Nhờ ba mẹ tạo hồ sơ trên Portal nhé!", ok=False)

    ev = svc.evaluate_child(child["id"])
    used_m = ev.used_seconds // 60
    lim_m = ev.limit_seconds // 60
    rem_m = ev.remaining_seconds // 60 if ev.remaining_seconds >= 0 else -1
    if lim_m > 0:
        quota_txt = f"đã dùng {used_m}/{lim_m} phút, còn lại {rem_m} phút"
    else:
        quota_txt = f"đã dùng {used_m} phút hôm nay"
    text = (
        f"Hồ sơ {child['display_name']}: {ev.reason_vi} "
        f"Hôm nay {quota_txt}, hiện có {child['reward_points']} điểm thưởng."
    )
    return ToolResult(text=text, ok=True, data={"child": child["slug"], "evaluation": ev.to_dict()})


async def _handle_request_bonus(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    err = _check_pack5_scope(ctx)
    if err:
        return err
    svc = _get_service(ctx)
    assert svc is not None

    is_child_ctx = bool(ctx.kids_mode or ctx.device_role == "child")
    if is_child_ctx:
        target_q = ctx.active_member
    else:
        target_q = str(args.get("child_slug") or ctx.active_member or "").strip()

    child = svc.resolve_child(target_q, exact_only=is_child_ctx)
    if not child:
        return ToolResult(text=f"Không tìm thấy hồ sơ bé '{target_q}'.", ok=False)

    raw_min = args.get("minutes", 15)
    try:
        minutes = int(raw_min)
    except (TypeError, ValueError):
        minutes = 15
    minutes = max(5, min(60, minutes))
    reason = str(args.get("reason") or "Xin thêm thời gian sử dụng").strip()[:160]

    try:
        res = await svc.create_approval_request(
            child_id=child["id"],
            requested_minutes=minutes,
            reason=reason,
            source=ctx.gateway,
            source_device_id=ctx.device_id,
            action_kind="bonus_time",
            ttl_seconds=600,
            enforce_kid_rate_limit=True,
        )
    except ValueError as exc:
        return ToolResult(text=str(exc), ok=False)

    tg_note = "đã gửi thông báo về Telegram của ba mẹ" if res["telegram_notified"] else "đã lưu vào hàng đợi trên Web Portal"
    return ToolResult(
        text=f"Đã gửi yêu cầu xin thêm {minutes} phút cho {child['display_name']} ({tg_note}). Hãy chờ ba mẹ duyệt nhé!",
        ok=True,
        data={"request_id": res["request"]["id"], "status": "pending"},
    )


async def _handle_status(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    err = _check_pack5_scope(ctx) or _require_adult_role(ctx)
    if err:
        return err
    svc = _get_service(ctx)
    assert svc is not None

    child_q = str(args.get("child_slug") or "").strip()
    text = svc.format_status_text(child_slug=child_q)
    return ToolResult(text=text, ok=True, data={"pending_count": len(svc.store.list_time_requests("pending", 20))})


async def _handle_control_device(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    err = _check_pack5_scope(ctx) or _require_adult_role(ctx)
    if err:
        return err
    svc = _get_service(ctx)
    assert svc is not None

    action = str(args.get("action") or "").strip().lower()
    target_q = str(args.get("target") or "").strip()
    auth_code = str(args.get("auth_code") or "").strip()
    duration_raw = args.get("duration_minutes")
    duration = int(duration_raw) if isinstance(duration_raw, (int, float)) and duration_raw > 0 else None

    if not target_q:
        return ToolResult(text="Vui lòng cho biết tên bé (hoặc 'all' cho tất cả các bé).", ok=False)

    if target_q.lower() in ("all", "tat_ca", "cả nhà"):
        targets = svc.store.list_children()
    else:
        found = svc.resolve_child(target_q)
        targets = [found] if found else []
    if not targets:
        return ToolResult(text=f"Không tìm thấy hồ sơ bé khớp '{target_q}'.", ok=False)

    restrict_map = {
        "lock_now": "locked",
        "pause_all": "locked",
        "study_mode_on": "study",
        "sleep_mode_on": "sleep",
    }
    relax_actions = {"unlock_temp", "resume_all", "study_mode_off", "sleep_mode_off"}

    # Tier 1: Restrict-only actions run immediately (strictly monotonic on voice gateways); shared speaker notifies Telegram with stateful Undo
    if action in restrict_map:
        desired = restrict_map[action]
        is_voice = _is_voice_gateway(ctx)
        names: list[str] = []
        errors: list[str] = []
        for ch in targets:
            try:
                await svc.set_child_mode(
                    ch["id"],
                    mode=desired,
                    duration_minutes=duration,
                    actor=f"{ctx.gateway}:{ctx.device_id}",
                    notify_shared_undo=(ctx.device_role == "shared" and is_voice),
                    enforce_monotonic=is_voice,
                )
                names.append(ch["display_name"])
            except ValueError as exc:
                if len(targets) == 1:
                    return ToolResult(text=str(exc), ok=False)
                errors.append(f"{ch['display_name']}: {exc}")
        if not names:
            return ToolResult(text="; ".join(errors) or "Không thể áp dụng chế độ này.", ok=False)
        msg_out = f"Đã bật chế độ '{desired}' cho: {', '.join(names)}."
        if errors:
            msg_out += " Bỏ qua: " + "; ".join(errors)
        return ToolResult(
            text=msg_out,
            ok=True,
            data={"action": action, "targets": [c["slug"] for c in targets]},
        )

    # Tier 2: Relax / unlock actions NEVER run unverified from voice (SEC-19)
    if action in relax_actions:
        if _is_voice_gateway(ctx):
            verified = False
            if auth_code:
                ok_code, msg = await svc.verify_parent_code(auth_code, device_id=ctx.device_id, is_voice=True)
                if not ok_code:
                    return ToolResult(text=msg, ok=False)
                verified = True

            if not verified:
                if target_q.lower() in ("all", "tat_ca", "cả nhà") or len(targets) > 1:
                    return ToolResult(
                        text="Không cho phép mở khóa hàng loạt (target='all') qua giọng nói chưa xác thực. Vui lòng chọn cụ thể 1 bé hoặc xác thực bằng TOTP/Telegram.",
                        ok=False,
                    )
                req_ids: list[str] = []
                action_kind = "unlock_temp" if action == "unlock_temp" else "resume_auto"
                req_min = max(5, min(180, duration or 30)) if action_kind == "unlock_temp" else 0
                for ch in targets:
                    try:
                        res = await svc.create_approval_request(
                            child_id=ch["id"],
                            requested_minutes=req_min,
                            reason=f"Lệnh thoại '{action}' từ thiết bị {ctx.device_id}",
                            source=ctx.gateway,
                            source_device_id=ctx.device_id,
                            action_kind=action_kind,
                            action_payload={"action": action},
                            ttl_seconds=300,
                            enforce_kid_rate_limit=True,
                        )
                    except ValueError as exc:
                        return ToolResult(text=str(exc), ok=False)
                    req_ids.append(res["request"]["id"])
                return ToolResult(
                    text="Yêu cầu mở khóa cần xác nhận của phụ huynh — đã gửi nút duyệt tới Telegram của ba mẹ (và Web Portal).",
                    ok=True,
                    data={"status": "pending_approval", "request_ids": req_ids},
                )

        # Executed directly ONLY from authenticated Sandbox or verified single-use TOTP
        desired_mode = "free" if action == "unlock_temp" else ""
        names = []
        for ch in targets:
            await svc.set_child_mode(
                ch["id"],
                mode=desired_mode,
                duration_minutes=duration if action == "unlock_temp" else None,
                actor=f"{ctx.gateway}:{ctx.device_id}",
            )
            names.append(ch["display_name"])
        return ToolResult(
            text=f"Đã mở khóa / chuyển về bình thường cho: {', '.join(names)}.",
            ok=True,
            data={"action": action, "targets": [c["slug"] for c in targets]},
        )

    return ToolResult(
        text="Hành động không hợp lệ. Hỗ trợ: lock_now, pause_all, study_mode_on, sleep_mode_on, unlock_temp, resume_all, study_mode_off, sleep_mode_off.",
        ok=False,
    )


async def _handle_grant_time(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    err = _check_pack5_scope(ctx) or _require_adult_role(ctx)
    if err:
        return err
    svc = _get_service(ctx)
    assert svc is not None

    action = str(args.get("action") or "add_minutes").strip().lower()
    child_q = str(args.get("child_slug") or "").strip()
    req_id = str(args.get("request_id") or "").strip()
    auth_code = str(args.get("auth_code") or "").strip()
    try:
        amount = int(args.get("amount", 15))
    except (TypeError, ValueError):
        amount = 15

    if action == "deny_request":
        if not req_id:
            return ToolResult(text="Cần request_id để từ chối yêu cầu.", ok=False)
        res = await svc.decide_request(req_id, decision="deny", decided_by=f"{ctx.gateway}:{ctx.device_id}")
        return ToolResult(text=res.get("summary_vi") or res.get("detail") or "Đã xử lý.", ok=bool(res.get("ok")))

    if action == "award_points":
        if _is_voice_gateway(ctx) and ctx.device_role != "parent":
            if not auth_code:
                return ToolResult(
                    text="Thưởng điểm trên loa dùng chung yêu cầu thiết bị phụ huynh (parent) hoặc mã xác thực TOTP 6 số.",
                    ok=False,
                )
            ok_code, msg = await svc.verify_parent_code(auth_code, device_id=ctx.device_id, is_voice=True)
            if not ok_code:
                return ToolResult(text=msg, ok=False)
        child = svc.resolve_child(child_q)
        if not child:
            return ToolResult(text=f"Không tìm thấy hồ sơ bé '{child_q}'.", ok=False)
        pts = max(1, min(100, amount))
        updated = svc.store.add_reward_points(child["id"], pts)
        assert updated is not None
        svc.store.log_event(
            child_id=child["id"],
            event_type="points_awarded",
            actor=f"{ctx.gateway}:{ctx.device_id}",
            summary=f"Thưởng +{pts} điểm cho {updated['display_name']} (tổng {updated['reward_points']}).",
        )
        return ToolResult(
            text=f"Đã thưởng +{pts} điểm học tập cho {updated['display_name']} (tổng: {updated['reward_points']} điểm).",
            ok=True,
            data={"reward_points": updated["reward_points"]},
        )

    # Tier 2 relax actions: add_minutes / approve_request -> OOB Telegram 2FA or TOTP on voice (SEC-19)
    if action in ("add_minutes", "approve_request"):
        if _is_voice_gateway(ctx):
            verified = False
            if auth_code:
                ok_code, msg = await svc.verify_parent_code(auth_code, device_id=ctx.device_id, is_voice=True)
                if not ok_code:
                    return ToolResult(text=msg, ok=False)
                verified = True
            if not verified:
                if action == "approve_request" and req_id:
                    return ToolResult(
                        text="Để bảo mật, hãy bấm nút [✅ Duyệt] trực tiếp trên Telegram hoặc Web Portal (hoặc đọc mã TOTP 6 số).",
                        ok=False,
                    )
                child = svc.resolve_child(child_q)
                if not child:
                    return ToolResult(text=f"Không tìm thấy hồ sơ bé '{child_q}'.", ok=False)
                mins = max(5, min(180, amount))
                try:
                    res = await svc.create_approval_request(
                        child_id=child["id"],
                        requested_minutes=mins,
                        reason=f"Thưởng +{mins} phút qua giọng nói ({ctx.device_id})",
                        source=ctx.gateway,
                        source_device_id=ctx.device_id,
                        action_kind="bonus_time",
                        ttl_seconds=300,
                        enforce_kid_rate_limit=True,
                    )
                except ValueError as exc:
                    return ToolResult(text=str(exc), ok=False)
                return ToolResult(
                    text=f"Đã gửi yêu cầu cộng +{mins} phút cho {child['display_name']} tới Telegram của ba mẹ để xác nhận.",
                    ok=True,
                    data={"status": "pending_approval", "request_id": res["request"]["id"]},
                )

        if action == "approve_request":
            if not req_id:
                return ToolResult(text="Cần request_id để duyệt.", ok=False)
            res = await svc.decide_request(
                req_id,
                decision="approve",
                approved_minutes=max(5, min(180, amount)) if args.get("amount") else None,
                decided_by=f"{ctx.gateway}:{ctx.device_id}",
            )
            return ToolResult(text=res.get("summary_vi") or res.get("detail") or "Đã duyệt.", ok=bool(res.get("ok")))

        child = svc.resolve_child(child_q)
        if not child:
            return ToolResult(text=f"Không tìm thấy hồ sơ bé '{child_q}'.", ok=False)
        mins = max(5, min(180, amount))
        res = await svc.grant_bonus_and_unlock(child["id"], minutes=mins, actor=f"{ctx.gateway}:{ctx.device_id}")
        return ToolResult(
            text=f"Đã cộng +{mins} phút và mở khóa cho {res['child_name']}.",
            ok=True,
            data={"added_minutes": mins, "total_bonus_today": res["total_bonus_today"]},
        )

    return ToolResult(text="action phải là: add_minutes, approve_request, deny_request hoặc award_points.", ok=False)


async def _handle_filter_toggle(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    err = _check_pack5_scope(ctx) or _require_adult_role(ctx)
    if err:
        return err
    svc = _get_service(ctx)
    assert svc is not None

    child_q = str(args.get("child_slug") or "").strip()
    service_name = str(args.get("service") or "").strip().lower()
    blocked = bool(args.get("blocked", True))
    auth_code = str(args.get("auth_code") or "").strip()

    child = svc.resolve_child(child_q)
    if not child:
        return ToolResult(text=f"Không tìm thấy hồ sơ bé '{child_q}'.", ok=False)
    if not service_name:
        return ToolResult(text="Cần chọn dịch vụ (youtube, tiktok, roblox, facebook, gaming_all...).", ok=False)
    valid_targets = list(SERVICE_ALIASES.get(service_name) or validate_service_list([service_name], max_items=1))
    if not valid_targets:
        return ToolResult(text=f"Dịch vụ '{service_name[:40]}' không hợp lệ hoặc không được hỗ trợ.", ok=False)

    # Unblocking is Tier 2 relax -> require OOB Telegram 2FA or TOTP on voice (SEC-19)
    if not blocked and _is_voice_gateway(ctx):
        verified = False
        if auth_code:
            ok_code, msg = await svc.verify_parent_code(auth_code, device_id=ctx.device_id, is_voice=True)
            if not ok_code:
                return ToolResult(text=msg, ok=False)
            verified = True
        if not verified:
            try:
                res = await svc.create_approval_request(
                    child_id=child["id"],
                    requested_minutes=0,
                    reason=f"Mở chặn dịch vụ '{service_name}' qua giọng nói ({ctx.device_id})",
                    source=ctx.gateway,
                    source_device_id=ctx.device_id,
                    action_kind="unblock_service",
                    action_payload={"service": service_name},
                    ttl_seconds=300,
                    enforce_kid_rate_limit=True,
                )
            except ValueError as exc:
                return ToolResult(text=str(exc), ok=False)
            return ToolResult(
                text=f"Mở chặn '{service_name}' cần xác nhận của phụ huynh — đã gửi yêu cầu tới Telegram của ba mẹ.",
                ok=True,
                data={"status": "pending_approval", "request_id": res["request"]["id"]},
            )

    try:
        res = await svc.toggle_service_filter(
            child["id"],
            service=service_name,
            blocked=blocked,
            actor=f"{ctx.gateway}:{ctx.device_id}",
        )
    except ValueError as exc:
        return ToolResult(text=str(exc), ok=False)

    verb = "chặn" if blocked else "mở"
    return ToolResult(
        text=f"Đã {verb} {', '.join(res['services'])} cho {res['child_name']}.",
        ok=True,
        data={"services": res["services"], "blocked": blocked},
    )


def register(registry: PluginRegistry) -> None:
    tools = [
        ToolDefinition(
            name="parental_my_time",
            pack_id=PACK_INFO.id,
            title_vi="Xem thời gian còn lại của bé",
            description="Kiểm tra thời lượng sử dụng thiết bị hôm nay, số phút còn lại, chế độ hiện tại và điểm thưởng của bé.",
            example_prompt="Hôm nay con còn bao nhiêu phút xem tivi?",
            kids_safe=True,
            parameters={
                "type": "object",
                "properties": {
                    "child_slug": {
                        "type": "string",
                        "description": "Tên hoặc mã hồ sơ bé (tự động dùng thành viên đang kích hoạt ở Kids Mode).",
                    }
                },
            },
            handler=_handle_my_time,
        ),
        ToolDefinition(
            name="parental_request_bonus",
            pack_id=PACK_INFO.id,
            title_vi="Bé xin thêm giờ (gửi Telegram ba mẹ)",
            description="Gửi yêu cầu xin thêm thời gian chơi/xem TV kèm lý do tới Telegram và Web Portal để ba mẹ duyệt.",
            example_prompt="Con xin thêm 15 phút xem YouTube vì đã làm xong bài tập Toán",
            kids_safe=True,
            parameters={
                "type": "object",
                "properties": {
                    "minutes": {"type": "integer", "description": "Số phút muốn xin thêm (5 đến 60)."},
                    "reason": {"type": "string", "description": "Lý do xin thêm giờ."},
                    "child_slug": {"type": "string", "description": "Hồ sơ bé (tùy chọn)."},
                },
                "required": ["minutes", "reason"],
            },
            handler=_handle_request_bonus,
        ),
        ToolDefinition(
            name="parental_status",
            pack_id=PACK_INFO.id,
            title_vi="Tổng quan quản lý bé (Phụ huynh)",
            description="Dành cho phụ huynh xem thời lượng sử dụng hôm nay, trạng thái khóa/giờ học và yêu cầu chờ duyệt.",
            example_prompt="Hôm nay bé Bo xem tivi bao nhiêu phút rồi?",
            kids_safe=False,
            parameters={
                "type": "object",
                "properties": {
                    "child_slug": {"type": "string", "description": "Lọc theo 1 bé (bỏ trống xem tất cả)."},
                },
            },
            handler=_handle_status,
        ),
        ToolDefinition(
            name="parental_control_device",
            pack_id=PACK_INFO.id,
            title_vi="Bật Giờ học / Giờ ngủ / Khóa thiết bị bé",
            description="Phụ huynh bật/tắt chế độ Giờ học, Giờ ngủ hoặc khóa/mở khóa thiết bị của bé (mở khóa qua giọng nói sẽ gửi xác nhận Telegram 2FA).",
            example_prompt="Bật chế độ giờ học cho bé Bo ngay bây giờ",
            kids_safe=False,
            parameters={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": [
                            "lock_now",
                            "pause_all",
                            "study_mode_on",
                            "sleep_mode_on",
                            "unlock_temp",
                            "resume_all",
                            "study_mode_off",
                            "sleep_mode_off",
                        ],
                        "description": "Hành động điều khiển.",
                    },
                    "target": {"type": "string", "description": "Tên bé, slug hoặc 'all'."},
                    "duration_minutes": {"type": "integer", "description": "Thời lượng tạm thời theo phút (tùy chọn)."},
                    "auth_code": {"type": "string", "description": "Mã TOTP 6 số phụ huynh nếu cần xác thực nhanh (tùy chọn)."},
                },
                "required": ["action", "target"],
            },
            handler=_handle_control_device,
        ),
        ToolDefinition(
            name="parental_grant_time",
            pack_id=PACK_INFO.id,
            title_vi="Thưởng giờ / điểm học tập cho bé",
            description="Phụ huynh thưởng điểm học tập hoặc gửi yêu cầu cộng thêm phút chơi/duyệt xin giờ cho bé.",
            example_prompt="Thưởng cho bé Bo 10 điểm học tập",
            kids_safe=False,
            parameters={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["add_minutes", "approve_request", "deny_request", "award_points"],
                        "description": "Loại thao tác thưởng hoặc duyệt.",
                    },
                    "child_slug": {"type": "string", "description": "Tên hoặc mã hồ sơ bé."},
                    "request_id": {"type": "string", "description": "Mã yêu cầu (khi duyệt/từ chối)."},
                    "amount": {"type": "integer", "description": "Số phút (5-180) hoặc điểm (1-100)."},
                    "auth_code": {"type": "string", "description": "Mã TOTP 6 số phụ huynh (tùy chọn)."},
                },
                "required": ["action"],
            },
            handler=_handle_grant_time,
        ),
        ToolDefinition(
            name="parental_filter_toggle",
            pack_id=PACK_INFO.id,
            title_vi="Chặn / mở YouTube, TikTok, Game theo bé",
            description="Phụ huynh chặn nhanh hoặc gửi yêu cầu mở lại dịch vụ mạng (youtube, tiktok, roblox, facebook, gaming_all) cho hồ sơ bé.",
            example_prompt="Chặn YouTube và TikTok cho bé Bo",
            kids_safe=False,
            parameters={
                "type": "object",
                "properties": {
                    "child_slug": {"type": "string", "description": "Tên hoặc mã hồ sơ bé."},
                    "service": {
                        "type": "string",
                        "enum": ["youtube", "tiktok", "roblox", "facebook", "instagram", "discord", "twitch", "netflix", "gaming_all"],
                        "description": "Dịch vụ cần chặn/mở.",
                    },
                    "blocked": {"type": "boolean", "description": "true để chặn, false để mở."},
                    "auth_code": {"type": "string", "description": "Mã TOTP 6 số phụ huynh khi mở chặn (tùy chọn)."},
                },
                "required": ["child_slug", "service", "blocked"],
            },
            handler=_handle_filter_toggle,
        ),
    ]
    registry.register_pack(PACK_INFO, tools)
