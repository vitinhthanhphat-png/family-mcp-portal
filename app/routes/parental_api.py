# SPDX-License-Identifier: AGPL-3.0-or-later
"""Admin REST API for Family Parental Control (/api/parental/*) with CSRF, Auth & Audit Guards."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from app.parental.adapters.ios_profile import (
    build_doh_server_url,
    build_ios_mobileconfig,
    resolve_doh_base_url,
)
from app.parental.models import validate_hhmm
from app.parental.service import ParentalService
from app.security import (
    AuthRateLimiter,
    audit_log,
    get_client_ip,
    validate_lan_adb_target,
    verify_admin_request,
    verify_csrf_request,
)

router = APIRouter(prefix="/api/parental", tags=["parental_api"])
ios_enroll_router = APIRouter(tags=["ios_enroll"])


def _get_ios_enroll_limiter(request: Request) -> AuthRateLimiter:
    limiter = getattr(request.app.state, "ios_enroll_limiter", None)
    if not isinstance(limiter, AuthRateLimiter):
        limiter = AuthRateLimiter(max_failures=15, window_seconds=900, lockout_seconds=900)
        request.app.state.ios_enroll_limiter = limiter
    return limiter


def _svc(request: Request) -> ParentalService:
    svc = getattr(request.app.state, "parental", None)
    if not isinstance(svc, ParentalService):
        raise HTTPException(status_code=503, detail="Dịch vụ Quản lý Phụ huynh chưa sẵn sàng.")
    return svc


def _guard_read(request: Request) -> ParentalService:
    verify_admin_request(request, request.app.state.settings)
    return _svc(request)


def _guard_write(request: Request) -> ParentalService:
    settings = request.app.state.settings
    verify_csrf_request(request, settings)
    verify_admin_request(request, settings)
    return _svc(request)


# ----- Pydantic Request Models -----
class ChildCreateBody(BaseModel):
    slug: str = Field(..., min_length=1, max_length=24)
    display_name: str = Field(..., min_length=1, max_length=64)
    birth_year: int | None = None
    avatar_emoji: str = Field(default="🧒", max_length=8)
    active_policy_id: str | None = Field(default=None, max_length=40)


class ChildUpdateBody(BaseModel):
    display_name: str | None = Field(default=None, max_length=64)
    birth_year: int | None = None
    avatar_emoji: str | None = Field(default=None, max_length=8)
    active_policy_id: str | None = Field(default=None, max_length=40)
    reward_points: int | None = None


class ChildModeBody(BaseModel):
    mode: str = Field(default="", max_length=16)  # "" | study | sleep | locked | free
    duration_minutes: int | None = Field(default=None, ge=1, le=720)


class ChildBonusBody(BaseModel):
    minutes: int = Field(default=15, ge=1, le=180)
    unlock_temporarily: bool = True


class EndpointCreateBody(BaseModel):
    child_id: str = Field(..., min_length=1, max_length=40)
    name: str = Field(..., min_length=1, max_length=80)
    platform: str = Field(..., max_length=32)
    enforce_tier: str = Field(default="network", max_length=16)
    mac_address: str = Field(default="", max_length=32)
    lan_ip: str = Field(default="", max_length=64)
    adguard_client_id: str = Field(default="", max_length=48)
    adb_port: int = Field(default=5555, ge=1, le=65535)


class EndpointUpdateBody(BaseModel):
    name: str | None = Field(default=None, max_length=80)
    platform: str | None = Field(default=None, max_length=32)
    enforce_tier: str | None = Field(default=None, max_length=16)
    mac_address: str | None = Field(default=None, max_length=32)
    lan_ip: str | None = Field(default=None, max_length=64)
    adguard_client_id: str | None = Field(default=None, max_length=48)
    adb_port: int | None = Field(default=None, ge=1, le=65535)


class ScheduleBody(BaseModel):
    label: str = Field(..., min_length=1, max_length=80)
    kind: str = Field(default="study_focus", max_length=24)
    days_mask: str = Field(default="1,2,3,4,5,6,7", max_length=24)
    start_hhmm: str = Field(..., max_length=5)
    end_hhmm: str = Field(..., max_length=5)
    action: str = Field(default="block_entertainment", max_length=32)
    enabled: bool = True


class PolicyBody(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    daily_limit_minutes: int = Field(default=60, ge=0, le=1440)
    weekend_limit_minutes: int = Field(default=120, ge=0, le=1440)
    school_days_mask: str = Field(default="1,2,3,4,5", max_length=24)
    safe_search: bool = True
    adult_filter: bool = True
    blocked_services: list[str] = Field(default_factory=list)
    blocked_apps: list[str] = Field(default_factory=list)
    allowed_apps_always: list[str] = Field(default_factory=list)
    warn_before_minutes: int = Field(default=5, ge=0, le=60)
    offline_grace_minutes: int = Field(default=15, ge=1, le=120)
    enforcement_mode: str = Field(default="hard", max_length=16)
    schedules: list[ScheduleBody] | None = None


class RequestDecideBody(BaseModel):
    decision: str = Field(..., max_length=16)  # approve | deny | lockday
    approved_minutes: int | None = Field(default=None, ge=0, le=180)


class AgentCommandBody(BaseModel):
    action: str = Field(..., min_length=1, max_length=32)  # lock_now | unlock_until | kill_app | toast | sync_policy
    params: dict[str, Any] = Field(default_factory=dict)
    ttl_seconds: int = Field(default=120, ge=10, le=600)
    title: str | None = Field(default=None, max_length=120)
    body: str | None = Field(default=None, max_length=300)
    message: str | None = Field(default=None, max_length=300)
    reason: str | None = Field(default=None, max_length=200)
    minutes: int | None = Field(default=None, ge=1, le=240)
    targets: list[str] | None = Field(default=None, max_length=50)


class AdGuardSettingsBody(BaseModel):
    url: str = Field(default="", max_length=256)
    username: str = Field(default="", max_length=80)
    password: str | None = Field(default=None, max_length=128)
    doh_url: str | None = Field(default=None, max_length=256)


class TelegramSettingsBody(BaseModel):
    bot_token: str | None = Field(default=None, max_length=160)
    allowed_chat_ids: str = Field(default="", max_length=256)
    daily_report_hhmm: str | None = Field(default=None, max_length=5)


class PinSettingsBody(BaseModel):
    pin: str = Field(default="", max_length=16)
    clear: bool = False


# ----- Overview & Manual Reconcile -----
@router.get("/overview")
async def api_parental_overview(request: Request) -> dict[str, Any]:
    svc = _guard_read(request)
    return svc.get_overview()


@router.post("/reconcile")
async def api_parental_reconcile(request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    res = await svc.reconcile_all()
    audit_log("parental_reconcile_manual", ip=get_client_ip(request, request.app.state.settings))
    return {"ok": True, **res}


# ----- Child Profiles -----
@router.get("/children")
async def api_list_children(request: Request) -> dict[str, Any]:
    svc = _guard_read(request)
    return {"children": svc.get_overview()["children"]}


@router.post("/children")
async def api_create_child(body: ChildCreateBody, request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    try:
        child = svc.store.create_child(
            slug=body.slug,
            display_name=body.display_name,
            birth_year=body.birth_year,
            avatar_emoji=body.avatar_emoji,
            active_policy_id=body.active_policy_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    audit_log("parental_child_created", child_id=child["id"], slug=child["slug"], ip=get_client_ip(request, request.app.state.settings))
    return {"child": child, "evaluation": svc.evaluate_child(child["id"]).to_dict()}


@router.patch("/children/{child_id}")
async def api_update_child(child_id: str, body: ChildUpdateBody, request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    patch = body.model_dump(exclude_none=True)
    try:
        updated = svc.store.update_child(child_id, **patch)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not updated:
        raise HTTPException(status_code=404, detail="Không tìm thấy hồ sơ bé.")
    await svc.reconcile_child(child_id, enforce_adb_actions=False)
    audit_log("parental_child_updated", child_id=child_id, ip=get_client_ip(request, request.app.state.settings))
    return {"child": updated, "evaluation": svc.evaluate_child(child_id).to_dict()}


@router.delete("/children/{child_id}")
async def api_delete_child(child_id: str, request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    ok = svc.store.delete_child(child_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Không tìm thấy hồ sơ bé.")
    audit_log("parental_child_deleted", child_id=child_id, ip=get_client_ip(request, request.app.state.settings))
    return {"ok": True}


@router.post("/children/{child_id}/mode")
async def api_set_child_mode(child_id: str, body: ChildModeBody, request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    try:
        return await svc.set_child_mode(
            child_id,
            mode=body.mode,
            duration_minutes=body.duration_minutes,
            actor="portal",
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/children/{child_id}/bonus")
async def api_grant_child_bonus(child_id: str, body: ChildBonusBody, request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    try:
        return await svc.grant_bonus_and_unlock(
            child_id,
            minutes=body.minutes,
            actor="portal",
            unlock_temporarily=body.unlock_temporarily,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# ----- Managed Endpoints -----
@router.get("/endpoints")
async def api_list_endpoints(request: Request, child_id: str = "") -> dict[str, Any]:
    svc = _guard_read(request)
    return {"endpoints": svc.store.list_endpoints(child_id=child_id.strip() or None)}


@router.post("/endpoints")
async def api_create_endpoint(body: EndpointCreateBody, request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    settings = request.app.state.settings
    lan_ip = body.lan_ip.strip()
    adb_port = body.adb_port
    try:
        if body.platform == "android_tv_adb":
            lan_ip, adb_port = validate_lan_adb_target(
                lan_ip,
                adb_port,
                allowed_ports=settings.adb_allowed_ports,
                adb_enabled=settings.adb_enabled,
                block_private=settings.block_private_upstreams,
            )
        ep = svc.store.create_endpoint(
            child_id=body.child_id,
            name=body.name,
            platform=body.platform,
            enforce_tier=body.enforce_tier,
            mac_address=body.mac_address,
            lan_ip=lan_ip,
            adguard_client_id=body.adguard_client_id,
            adb_port=adb_port,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await svc.reconcile_child(ep["child_id"], enforce_adb_actions=False)
    audit_log("parental_endpoint_created", endpoint_id=ep["id"], platform=ep["platform"], ip=get_client_ip(request, settings))
    return {"endpoint": ep}


@router.patch("/endpoints/{endpoint_id}")
async def api_update_endpoint(endpoint_id: str, body: EndpointUpdateBody, request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    settings = request.app.state.settings
    existing = svc.store.get_endpoint(endpoint_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị.")
    patch = body.model_dump(exclude_none=True)
    target_platform = str(patch.get("platform", existing["platform"]))
    try:
        if target_platform == "android_tv_adb":
            ip_val = str(patch.get("lan_ip", existing["lan_ip"]))
            port_val = int(patch.get("adb_port", existing["adb_port"]))
            clean_ip, clean_port = validate_lan_adb_target(
                ip_val,
                port_val,
                allowed_ports=settings.adb_allowed_ports,
                adb_enabled=settings.adb_enabled,
                block_private=settings.block_private_upstreams,
            )
            patch["lan_ip"] = clean_ip
            patch["adb_port"] = clean_port
        updated = svc.store.update_endpoint(endpoint_id, **patch)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    assert updated is not None
    await svc.reconcile_child(updated["child_id"], enforce_adb_actions=False)
    audit_log("parental_endpoint_updated", endpoint_id=endpoint_id, ip=get_client_ip(request, settings))
    return {"endpoint": updated}


@router.delete("/endpoints/{endpoint_id}")
async def api_delete_endpoint(endpoint_id: str, request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    ok = svc.store.delete_endpoint(endpoint_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị.")
    await svc.agent_hub.disconnect_endpoint(endpoint_id, code=4003, reason="endpoint_deleted")
    audit_log("parental_endpoint_deleted", endpoint_id=endpoint_id, ip=get_client_ip(request, request.app.state.settings))
    return {"ok": True}


@router.post("/endpoints/{endpoint_id}/adb-test")
async def api_endpoint_adb_test(endpoint_id: str, request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    ep = svc.store.get_endpoint(endpoint_id)
    if not ep or ep["platform"] != "android_tv_adb":
        raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị Android TV ADB.")
    try:
        return await svc.adb.test_connect(ep["lan_ip"], ep["adb_port"])
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/endpoints/{endpoint_id}/pair-code")
async def api_endpoint_pair_code(endpoint_id: str, request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    try:
        res = svc.store.create_pairing_code(endpoint_id, ttl_seconds=300)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    audit_log("parental_pair_code_created", endpoint_id=endpoint_id, ip=get_client_ip(request, request.app.state.settings))
    return res


@router.post("/endpoints/{endpoint_id}/revoke-token")
async def api_endpoint_revoke_token(endpoint_id: str, request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    if not await svc.revoke_endpoint_token(endpoint_id):
        raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị.")
    audit_log("parental_endpoint_token_revoked", endpoint_id=endpoint_id, ip=get_client_ip(request, request.app.state.settings))
    return {"ok": True}


@router.post("/endpoints/{endpoint_id}/command")
async def api_endpoint_command(endpoint_id: str, body: AgentCommandBody, request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    ep = svc.store.get_endpoint(endpoint_id)
    if not ep:
        raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị.")
    pol_ver = svc._resolve_child_policy_version(ep["child_id"])
    merged_params = dict(body.params or {})
    if body.title is not None and "title" not in merged_params:
        merged_params["title"] = body.title
    if body.body is not None and "body" not in merged_params:
        merged_params["body"] = body.body
    if body.message is not None and "body" not in merged_params:
        merged_params["body"] = body.message
    if body.reason is not None and "reason" not in merged_params:
        merged_params["reason"] = body.reason
    if body.minutes is not None and "minutes" not in merged_params:
        merged_params["minutes"] = body.minutes
    if body.targets is not None and "targets" not in merged_params:
        merged_params["targets"] = body.targets
    try:
        res = await svc.agent_push.send_command(
            endpoint_id,
            action=body.action,
            params=merged_params,
            policy_version=pol_ver,
            ttl_seconds=body.ttl_seconds,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    svc.store.log_event(
        child_id=ep["child_id"],
        endpoint_id=endpoint_id,
        event_type="agent_command_sent",
        severity="info",
        actor="portal",
        summary=f"Gửi lệnh {body.action} tới '{ep['name']}' (online={bool(res.get('online'))}).",
        meta={"cmd_id": res.get("cmd_id", ""), "action": body.action, "delivered": bool(res.get("delivered"))},
    )
    audit_log(
        "parental_agent_command",
        endpoint_id=endpoint_id,
        action=body.action,
        online=bool(res.get("online")),
        ip=get_client_ip(request, request.app.state.settings),
    )
    return res


@router.get("/endpoints/{endpoint_id}/ios-profile")
async def api_endpoint_ios_profile(endpoint_id: str, request: Request) -> Response:
    svc = _guard_read(request)
    ep = svc.store.ensure_ios_doh_client_id(endpoint_id)
    if not ep:
        raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị.")
    ch = svc.store.get_child(ep["child_id"])
    try:
        doh_base = resolve_doh_base_url(request.app.state.settings, svc.db)
        xml_bytes, filename = build_ios_mobileconfig(
            ep,
            ch["display_name"] if ch else "Bé",
            doh_base,
            block_private=request.app.state.settings.block_private_upstreams,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return Response(
        content=xml_bytes,
        media_type="application/x-apple-aspen-config",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@router.post("/endpoints/{endpoint_id}/ios-enroll-link")
async def api_endpoint_ios_enroll_link(endpoint_id: str, request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    settings = request.app.state.settings
    ep = svc.store.ensure_ios_doh_client_id(endpoint_id)
    if not ep:
        raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị.")
    try:
        doh_base = resolve_doh_base_url(settings, svc.db)
        doh_url = build_doh_server_url(
            doh_base,
            ep["adguard_client_id"],
            block_private=settings.block_private_upstreams,
        )
        tok_info = svc.store.create_ios_enroll_token(endpoint_id, ttl_seconds=300, max_downloads=2)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    await svc.reconcile_child(ep["child_id"], enforce_adb_actions=False, push_agents=False)
    base_url = settings.public_base_url.strip().rstrip("/") or str(request.base_url).rstrip("/")
    enroll_url = f"{base_url}/enroll/ios/{tok_info['token']}.mobileconfig"
    audit_log(
        "parental_ios_enroll_link_created",
        endpoint_id=endpoint_id,
        ip=get_client_ip(request, settings),
    )
    return {
        "ok": True,
        "enroll_url": enroll_url,
        "doh_url": doh_url,
        "doh_client_id": ep["adguard_client_id"],
        "expires_at": tok_info["expires_at"],
        "ttl_seconds": tok_info["ttl_seconds"],
    }


# ----- Policies & Schedules -----
@router.get("/policies")
async def api_list_policies(request: Request) -> dict[str, Any]:
    svc = _guard_read(request)
    return {"policies": svc.store.list_policies()}


@router.post("/policies")
async def api_create_policy(body: PolicyBody, request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    try:
        pol = svc.store.create_policy(
            name=body.name,
            daily_limit_minutes=body.daily_limit_minutes,
            weekend_limit_minutes=body.weekend_limit_minutes,
            school_days_mask=body.school_days_mask,
            safe_search=body.safe_search,
            adult_filter=body.adult_filter,
            blocked_services=body.blocked_services,
            blocked_apps=body.blocked_apps,
            allowed_apps_always=body.allowed_apps_always,
            warn_before_minutes=body.warn_before_minutes,
            offline_grace_minutes=body.offline_grace_minutes,
            enforcement_mode=body.enforcement_mode,
            schedules=[s.model_dump() for s in body.schedules] if body.schedules is not None else None,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    audit_log("parental_policy_created", policy_id=pol["id"], ip=get_client_ip(request, request.app.state.settings))
    return {"policy": pol}


@router.patch("/policies/{policy_id}")
async def api_update_policy(policy_id: str, body: PolicyBody, request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    try:
        pol = svc.store.update_policy(
            policy_id,
            name=body.name,
            daily_limit_minutes=body.daily_limit_minutes,
            weekend_limit_minutes=body.weekend_limit_minutes,
            school_days_mask=body.school_days_mask,
            safe_search=body.safe_search,
            adult_filter=body.adult_filter,
            blocked_services=body.blocked_services,
            blocked_apps=body.blocked_apps,
            allowed_apps_always=body.allowed_apps_always,
            warn_before_minutes=body.warn_before_minutes,
            offline_grace_minutes=body.offline_grace_minutes,
            enforcement_mode=body.enforcement_mode,
            schedules=[s.model_dump() for s in body.schedules] if body.schedules is not None else None,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not pol:
        raise HTTPException(status_code=404, detail="Không tìm thấy chính sách.")
    for ch in svc.store.list_children():
        if ch.get("active_policy_id") == policy_id:
            await svc.reconcile_child(ch["id"], enforce_adb_actions=False, push_agents=True)
    audit_log("parental_policy_updated", policy_id=policy_id, ip=get_client_ip(request, request.app.state.settings))
    return {"policy": pol}


@router.delete("/policies/{policy_id}")
async def api_delete_policy(policy_id: str, request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    if not svc.store.delete_policy(policy_id):
        raise HTTPException(status_code=404, detail="Không tìm thấy chính sách.")
    audit_log("parental_policy_deleted", policy_id=policy_id, ip=get_client_ip(request, request.app.state.settings))
    return {"ok": True}


# ----- Approval Requests, Events & Usage -----
@router.get("/requests")
async def api_list_requests(request: Request, status_filter: str = "", limit: int = 50) -> dict[str, Any]:
    svc = _guard_read(request)
    return {"requests": svc.store.list_time_requests(status_filter=status_filter.strip(), limit=limit)}


@router.post("/requests/{request_id}/decide")
async def api_decide_request(request_id: str, body: RequestDecideBody, request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    try:
        res = await svc.decide_request(
            request_id,
            decision=body.decision,
            approved_minutes=body.approved_minutes,
            decided_by="portal",
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if res.get("not_found"):
        raise HTTPException(status_code=404, detail=res.get("detail", "Không tìm thấy yêu cầu."))
    if res.get("conflict"):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=res.get("detail", "Yêu cầu đã được xử lý."))
    return res


@router.get("/events")
async def api_list_events(request: Request, child_id: str = "", limit: int = 50) -> dict[str, Any]:
    svc = _guard_read(request)
    return {"events": svc.store.list_events(child_id=child_id.strip(), limit=limit)}


@router.get("/usage")
async def api_usage_history(request: Request, child_id: str, days: int = 7) -> dict[str, Any]:
    svc = _guard_read(request)
    return {"usage": svc.store.list_usage_history(child_id=child_id, days=days)}


# ----- Infrastructure Settings (AdGuard, Telegram, Parent PIN / TOTP) -----
@router.get("/adguard/clients")
async def api_adguard_clients(request: Request) -> dict[str, Any]:
    svc = _guard_read(request)
    return await svc.adguard.list_clients()


@router.post("/adguard/test")
async def api_adguard_test(request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    return await svc.adguard.test_connection()


@router.post("/settings/adguard")
async def api_save_adguard_settings(body: AdGuardSettingsBody, request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    if svc.adguard.is_env_locked():
        # Allow saving doh_url alone when ADGUARD_URL is ENV-locked but ADGUARD_DOH_URL is not
        if (
            body.doh_url is not None
            and not svc.adguard.is_doh_env_locked()
            and not body.url.strip()
            and not body.username.strip()
            and body.password is None
        ):
            try:
                st = svc.adguard.save_doh_url(body.doh_url)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            audit_log("parental_adguard_doh_updated", ip=get_client_ip(request, request.app.state.settings))
            return {"ok": True, "adguard": st}
        raise HTTPException(status_code=400, detail="ADGUARD_URL đang được khóa qua biến môi trường (ENV).")
    try:
        st = svc.adguard.save_db_config(body.url, body.username, body.password, doh_url=body.doh_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    audit_log("parental_adguard_updated", mode=st["mode"], ip=get_client_ip(request, request.app.state.settings))
    return {"ok": True, "adguard": st}


@router.post("/telegram/test")
async def api_telegram_test(request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    return await svc.telegram.test_send()


@router.post("/settings/telegram")
async def api_save_telegram_settings(body: TelegramSettingsBody, request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    try:
        st = svc.telegram.save_db_config(body.bot_token, body.allowed_chat_ids)
        if body.daily_report_hhmm is not None and body.daily_report_hhmm.strip():
            hhmm = validate_hhmm(body.daily_report_hhmm)
            svc.db.set_setting("parental_daily_report_hhmm", hhmm)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    audit_log("parental_telegram_updated", configured=st["configured"], ip=get_client_ip(request, request.app.state.settings))
    return {"ok": True, "telegram": st}


@router.post("/settings/pin")
async def api_save_pin_settings(body: PinSettingsBody, request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    try:
        if body.clear:
            st = svc.clear_parent_pin()
        else:
            st = svc.set_parent_pin(body.pin)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True, "pin": st}


@router.post("/settings/totp")
async def api_rotate_totp(request: Request) -> dict[str, Any]:
    svc = _guard_write(request)
    return {"ok": True, **svc.setup_parent_totp()}


# ----- Public One-Time iOS DoH Enrollment Download (SEC-23) -----
@ios_enroll_router.get("/enroll/ios/{raw_token}.mobileconfig")
async def public_ios_enroll_download(raw_token: str, request: Request) -> Response:
    settings = request.app.state.settings
    client_ip = get_client_ip(request, settings)
    limiter = _get_ios_enroll_limiter(request)
    rate_key = f"ios_enroll:{client_ip}"
    limiter.assert_not_locked(rate_key)

    svc = _svc(request)
    ep = svc.store.consume_ios_enroll_token(raw_token)
    if ep is None:
        lock_secs = limiter.record_failure(rate_key)
        audit_log("ios_enroll_invalid_token", ip=client_ip, locked=bool(lock_secs))
        raise HTTPException(
            status_code=404,
            detail="Liên kết cài đặt iOS không hợp lệ, đã hết hạn hoặc đã dùng hết lượt tải.",
        )

    limiter.reset(rate_key)
    ep = svc.store.ensure_ios_doh_client_id(ep["id"]) or ep
    ch = svc.store.get_child(ep["child_id"])
    try:
        doh_base = resolve_doh_base_url(settings, svc.db)
        xml_bytes, filename = build_ios_mobileconfig(
            ep,
            ch["display_name"] if ch else "Bé",
            doh_base,
            block_private=settings.block_private_upstreams,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail="Không thể khởi tạo cấu hình DoH iOS.") from exc

    audit_log("ios_enroll_downloaded", endpoint_id=ep["id"], ip=client_ip)
    return Response(
        content=xml_bytes,
        media_type="application/x-apple-aspen-config",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )
