# SPDX-License-Identifier: AGPL-3.0-or-later
"""Portal REST API for Web UI (Auth, Devices, Packs, Tool Sandbox, Family Hub, R1 Music Settings, Logs)."""

from __future__ import annotations

from typing import Any

import httpx
from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app import __version__
from app.core.plugin_base import ToolContext
from app.security import (
    SESSION_COOKIE_NAME,
    audit_log,
    const_eq,
    create_session_token,
    decrypt_or_legacy_plaintext,
    encrypt_stored_secret,
    fetch_bounded_bytes,
    get_client_ip,
    get_rate_limiter,
    is_https_request,
    is_misconfigured_public_mode,
    is_private_source_ip,
    redact_secrets,
    resolve_effective_memory_tags,
    validate_device_role,
    validate_member_tag,
    validate_memory_allowed_members,
    validate_memory_scope,
    validate_outbound_url,
    verify_admin_request,
    verify_csrf_request,
)

router = APIRouter(prefix="/api", tags=["portal_api"])


class LoginBody(BaseModel):
    password: str = Field(..., max_length=256)


class DeviceCreateBody(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    kind: str = Field("xiaozhi_wss", max_length=32)  # xiaozhi_wss | gemini_client | mcp_client
    wss_url: str = Field("", max_length=1024)
    enabled_packs: list[str] | None = Field(default=None, max_length=20)
    kids_mode: bool = False
    active_member: str = Field("chung", max_length=24)
    device_role: str = Field("shared", max_length=16)
    memory_scope: str | None = Field(default=None, max_length=24)
    memory_allowed_members: list[str] | None = Field(default=None, max_length=20)


class DeviceUpdateBody(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=80)
    wss_url: str | None = Field(default=None, max_length=1024)
    enabled_packs: list[str] | None = Field(default=None, max_length=20)
    kids_mode: bool | None = None
    active_member: str | None = Field(default=None, max_length=24)
    device_role: str | None = Field(default=None, max_length=16)
    memory_scope: str | None = Field(default=None, max_length=24)
    memory_allowed_members: list[str] | None = Field(default=None, max_length=20)


class SandboxTestBody(BaseModel):
    tool_name: str = Field(..., min_length=1, max_length=64)
    args: dict[str, Any] = Field(default_factory=dict)
    kids_mode: bool = False
    active_member: str = Field("chung", max_length=24)
    memory_scope: str = Field("all_family", max_length=24)
    memory_allowed_members: list[str] = Field(default_factory=list, max_length=20)


class MemoryCreateBody(BaseModel):
    member_tag: str = Field("chung", max_length=24)
    title: str = Field(..., min_length=1, max_length=120)
    content: str = Field(..., min_length=1, max_length=1500)
    category: str = Field("general", max_length=32)


class ReminderCreateBody(BaseModel):
    member_tag: str = Field("chung", max_length=24)
    title: str = Field(..., min_length=1, max_length=200)
    due_text: str = Field("", max_length=80)
    repeat_rule: str = Field("", max_length=40)


class ShoppingCreateBody(BaseModel):
    item: str = Field(..., min_length=1, max_length=120)
    qty: str = Field("", max_length=40)
    added_by: str = Field("chung", max_length=24)


class SettingsUpdateBody(BaseModel):
    music_server_url: str | None = Field(default=None, max_length=512)
    github_repo: str | None = Field(default=None, max_length=128)


def _mask_wss(url: str) -> str:
    if not url:
        return ""
    if "token=" in url:
        head, _, tok = url.partition("token=")
        tok_only, sep, tail = tok.partition("&")
        masked = tok_only[:6] + "****" + tok_only[-4:] if len(tok_only) > 12 else "****"
        return redact_secrets(head + "token=" + masked + (sep + tail if sep else ""))
    redacted = redact_secrets(url)
    return redacted[:36] + ("..." if len(redacted) > 36 else "")


def _effective_music_url(db: Any, settings: Any) -> str:
    raw = db.get_setting("music_server_url", "").strip()
    dec = decrypt_or_legacy_plaintext(settings, raw) if raw else ""
    return (dec or settings.music_server_url).rstrip("/")


def _mask_music_url(url: str) -> str:
    return redact_secrets(url) if url else ""


def _public_device(
    dev: dict[str, Any],
    status_info: dict[str, Any] | None = None,
    *,
    settings: Any = None,
    include_one_time_token: bool = False,
) -> dict[str, Any]:
    kids = bool(dev.get("kids_mode", False))
    active = str(dev.get("active_member") or "chung")
    scope = str(dev.get("memory_scope") or ("member_and_shared" if kids else "all_family"))
    allowed = list(dev.get("memory_allowed_members") or [])
    effective = resolve_effective_memory_tags(scope, active, allowed, kids_mode=kids)
    raw_wss = str(dev.get("wss_url") or "")
    dec_wss = decrypt_or_legacy_plaintext(settings, raw_wss) if (settings is not None and raw_wss) else raw_wss
    out: dict[str, Any] = {
        "id": dev["id"],
        "name": dev["name"],
        "kind": dev["kind"],
        "wss_url": "",
        "wss_url_masked": _mask_wss(dec_wss),
        "device_token_preview": str(dev.get("device_token_preview") or ""),
        "enabled_packs": list(dev.get("enabled_packs") or []),
        "kids_mode": kids,
        "active_member": active,
        "device_role": str(dev.get("device_role") or ("child" if kids else "shared")),
        "memory_scope": scope,
        "memory_allowed_members": allowed,
        "effective_memory_tags": list(effective) if effective is not None else None,
        "created_at": str(dev.get("created_at") or ""),
        "updated_at": str(dev.get("updated_at") or ""),
    }
    if status_info is not None:
        out["status"] = status_info
    if include_one_time_token and dev.get("device_token"):
        out["device_token"] = str(dev["device_token"])
    return out


def _validate_member_or_400(tag: str) -> str:
    try:
        return validate_member_tag(tag)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _validate_packs_or_400(packs: list[str] | None, request: Request) -> list[str] | None:
    if packs is None:
        return None
    valid_ids = request.app.state.registry.registered_pack_ids()
    deduped: list[str] = []
    seen: set[str] = set()
    for p in packs:
        clean = str(p).strip()
        if clean not in valid_ids:
            raise HTTPException(status_code=400, detail=f"Nhóm công cụ không hợp lệ: '{clean}'.")
        if clean not in seen:
            seen.add(clean)
            deduped.append(clean)
    return deduped


def _validate_wss_or_400(url: str, request: Request) -> str:
    settings = request.app.state.settings
    try:
        return validate_outbound_url(
            url,
            allowed_schemes=("wss", "ws"),
            require_tls_public=True,
            block_private=settings.block_private_upstreams,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# ----- Admin Session Auth -----
@router.post("/auth/login")
async def api_auth_login(body: LoginBody, request: Request) -> JSONResponse:
    settings = request.app.state.settings
    verify_csrf_request(request, settings)
    client_ip = get_client_ip(request, settings)

    if is_misconfigured_public_mode(settings):
        audit_log("admin_login_misconfigured", ip=client_ip)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="ADMIN_PASSWORD bắt buộc khi bật API_TOKEN hoặc PUBLIC_BASE_URL công cộng.",
        )

    if not settings.admin_password:
        if not is_private_source_ip(request, settings):
            audit_log("lan_login_rejected", ip=client_ip)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Chế độ LAN mở chỉ chấp nhận IP mạng nội bộ. Hãy đặt ADMIN_PASSWORD để mở ra Internet.",
            )
        return JSONResponse({"ok": True})

    limiter = get_rate_limiter(request)
    rate_key = f"admin:{client_ip}"
    limiter.assert_not_locked(rate_key)

    if not const_eq(body.password, settings.admin_password):
        lock_secs = limiter.record_failure(rate_key)
        audit_log("admin_login_failed", ip=client_ip, locked=bool(lock_secs))
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Mật khẩu quản trị không đúng.",
        )

    limiter.reset(rate_key)
    session_token = create_session_token(settings)
    audit_log("admin_login_ok", ip=client_ip)

    resp = JSONResponse({"ok": True})
    resp.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=session_token,
        max_age=settings.session_ttl_seconds,
        httponly=True,
        samesite="strict",
        secure=is_https_request(request, settings),
        path="/",
    )
    return resp


@router.post("/auth/logout")
async def api_auth_logout(request: Request) -> JSONResponse:
    settings = request.app.state.settings
    verify_csrf_request(request, settings)
    audit_log("admin_logout", ip=get_client_ip(request, settings))
    resp = JSONResponse({"ok": True})
    resp.set_cookie(
        key=SESSION_COOKIE_NAME,
        value="",
        max_age=0,
        httponly=True,
        samesite="strict",
        secure=is_https_request(request, settings),
        path="/",
    )
    return resp


@router.get("/overview")
async def api_overview(request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    verify_admin_request(request, settings)
    db = request.app.state.db
    registry = request.app.state.registry
    wss_mgr = request.app.state.wss_mgr
    devices = db.list_devices()
    online = sum(1 for d in devices if d["kind"] == "xiaozhi_wss" and wss_mgr.get_status(d["id"])["state"] == "online")
    music_url = _effective_music_url(db, settings)
    parental_svc = getattr(request.app.state, "parental", None)
    p_children = len(parental_svc.store.list_children()) if parental_svc is not None else 0
    p_pending = len(parental_svc.store.list_time_requests("pending", 50)) if parental_svc is not None else 0
    return {
        "version": __version__,
        "tool_count": len(registry.list_all_tools()),
        "pack_count": len(registry.list_packs()),
        "device_count": len(devices),
        "xiaozhi_online": online,
        "parental_children": p_children,
        "parental_pending_requests": p_pending,
        "admin_protected": bool(settings.admin_password),
        "public_base_url": settings.public_base_url,
        "music_server_url": _mask_music_url(music_url),
    }


@router.get("/packs")
async def api_packs(request: Request) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    return {"packs": request.app.state.registry.list_packs()}


@router.get("/devices")
async def api_list_devices(request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    verify_admin_request(request, settings)
    db = request.app.state.db
    wss_mgr = request.app.state.wss_mgr
    items = []
    for d in db.list_devices():
        status_info = (
            wss_mgr.get_status(d["id"])
            if d["kind"] == "xiaozhi_wss"
            else {"state": "ready", "last_error": "", "updated_at": d["updated_at"]}
        )
        items.append(_public_device(d, status_info=status_info, settings=settings, include_one_time_token=False))
    return {"devices": items}


@router.post("/devices")
async def api_create_device(body: DeviceCreateBody, request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    verify_csrf_request(request, settings)
    verify_admin_request(request, settings)
    if body.kind not in ("xiaozhi_wss", "gemini_client", "mcp_client"):
        raise HTTPException(status_code=400, detail="kind phải là xiaozhi_wss, gemini_client hoặc mcp_client")

    validated_wss = ""
    if body.kind == "xiaozhi_wss":
        validated_wss = _validate_wss_or_400(body.wss_url, request)
    elif body.wss_url.strip():
        validated_wss = _validate_wss_or_400(body.wss_url, request)

    packs = _validate_packs_or_400(body.enabled_packs, request)
    member = _validate_member_or_400(body.active_member)
    try:
        role = validate_device_role(body.device_role)
        mem_scope = (
            validate_memory_scope(body.memory_scope)
            if body.memory_scope is not None
            else ("member_and_shared" if body.kids_mode else "all_family")
        )
        mem_allowed = validate_memory_allowed_members(body.memory_allowed_members)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    db = request.app.state.db
    wss_mgr = request.app.state.wss_mgr
    stored_wss = encrypt_stored_secret(settings, validated_wss) if validated_wss else ""
    try:
        dev = db.create_device(
            name=body.name,
            kind=body.kind,
            wss_url=stored_wss,
            enabled_packs=packs,
            kids_mode=body.kids_mode,
            active_member=member,
            device_role=role,
            memory_scope=mem_scope,
            memory_allowed_members=mem_allowed,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if dev["kind"] == "xiaozhi_wss":
        wss_mgr.ensure_device_task(dev["id"])
    audit_log("device_created", device_id=dev["id"], kind=dev["kind"], ip=get_client_ip(request, settings))
    return {"device": _public_device(dev, settings=settings, include_one_time_token=True)}


@router.patch("/devices/{device_id}")
async def api_update_device(device_id: str, body: DeviceUpdateBody, request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    verify_csrf_request(request, settings)
    verify_admin_request(request, settings)
    db = request.app.state.db
    wss_mgr = request.app.state.wss_mgr

    existing = db.get_device(device_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị")

    patch: dict[str, Any] = {}
    if body.name is not None:
        patch["name"] = body.name.strip() or existing["name"]
    if body.wss_url is not None:
        if body.wss_url.strip():
            validated_wss = _validate_wss_or_400(body.wss_url, request)
            patch["wss_url"] = encrypt_stored_secret(settings, validated_wss)
        elif existing["kind"] == "xiaozhi_wss":
            raise HTTPException(status_code=400, detail="Thiết bị XiaoZhi bắt buộc có wss_url hợp lệ.")
        else:
            patch["wss_url"] = ""
    if body.enabled_packs is not None:
        patch["enabled_packs"] = _validate_packs_or_400(body.enabled_packs, request)
    if body.kids_mode is not None:
        patch["kids_mode"] = body.kids_mode
    if body.active_member is not None:
        patch["active_member"] = _validate_member_or_400(body.active_member)
    if body.device_role is not None:
        try:
            patch["device_role"] = validate_device_role(body.device_role)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    if body.memory_scope is not None:
        try:
            patch["memory_scope"] = validate_memory_scope(body.memory_scope)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    if body.memory_allowed_members is not None:
        try:
            patch["memory_allowed_members"] = validate_memory_allowed_members(body.memory_allowed_members)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    updated = db.update_device(device_id, **patch)
    if not updated:
        raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị")
    if updated["kind"] == "xiaozhi_wss":
        if "wss_url" in patch:
            wss_mgr.ensure_device_task(device_id)
        elif "kids_mode" in patch or "enabled_packs" in patch:
            await wss_mgr.notify_tools_changed(device_id)
    audit_log(
        "device_updated",
        device_id=device_id,
        fields=",".join(sorted(patch.keys())),
        ip=get_client_ip(request, settings),
    )
    return {"device": _public_device(updated, settings=settings, include_one_time_token=False)}


@router.post("/devices/{device_id}/rotate-token")
async def api_rotate_device_token(device_id: str, request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    verify_csrf_request(request, settings)
    verify_admin_request(request, settings)
    rotated = request.app.state.db.rotate_device_token(device_id)
    if not rotated:
        raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị")
    audit_log("device_token_rotated", device_id=device_id, ip=get_client_ip(request, settings))
    return {"ok": True, **rotated}


@router.post("/devices/{device_id}/reconnect")
async def api_reconnect_device(device_id: str, request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    verify_csrf_request(request, settings)
    verify_admin_request(request, settings)
    db = request.app.state.db
    if not db.get_device(device_id):
        raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị")
    request.app.state.wss_mgr.ensure_device_task(device_id)
    audit_log("device_reconnect", device_id=device_id, ip=get_client_ip(request, settings))
    return {"ok": True}


@router.delete("/devices/{device_id}")
async def api_delete_device(device_id: str, request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    verify_csrf_request(request, settings)
    verify_admin_request(request, settings)
    request.app.state.wss_mgr.stop_device_task(device_id)
    ok = request.app.state.db.delete_device(device_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị")
    audit_log("device_deleted", device_id=device_id, ip=get_client_ip(request, settings))
    return {"ok": True}


@router.post("/tools/test")
async def api_test_tool(body: SandboxTestBody, request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    verify_csrf_request(request, settings)
    verify_admin_request(request, settings)
    member = _validate_member_or_400(body.active_member)
    try:
        sb_scope = validate_memory_scope(body.memory_scope)
        sb_allowed = tuple(validate_memory_allowed_members(body.memory_allowed_members))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    ctx = ToolContext(
        db=request.app.state.db,
        settings=settings,
        device_id="sandbox",
        gateway="sandbox",
        kids_mode=body.kids_mode,
        active_member=member,
        device_role="child" if body.kids_mode else "parent",
        auth_scope="sandbox",
        memory_scope=sb_scope,
        memory_allowed_members=sb_allowed,
        parental=getattr(request.app.state, "parental", None),
    )
    res = await request.app.state.registry.execute(body.tool_name, body.args, ctx)
    return {"ok": res.ok, "text": res.text, "data": res.data, "device_action": res.device_action}


# ----- Family Hub REST (Memories / Reminders / Shopping) -----
@router.get("/family/members")
async def api_list_family_members(request: Request) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    return {"members": request.app.state.db.list_known_member_tags()}
@router.get("/family")
async def api_get_family(request: Request, q: str = "") -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    db = request.app.state.db
    return {
        "memories": db.search_memories(query=q[:200], limit=40),
        "reminders": db.list_reminders(include_done=True),
        "shopping": db.list_shopping(include_done=True),
    }


@router.post("/family/memories")
async def api_add_memory(body: MemoryCreateBody, request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    verify_csrf_request(request, settings)
    verify_admin_request(request, settings)
    member = _validate_member_or_400(body.member_tag)
    try:
        mem = request.app.state.db.save_memory(member, body.title, body.content, body.category)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"memory": mem}


@router.delete("/family/memories/{memory_id}")
async def api_del_memory(memory_id: str, request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    verify_csrf_request(request, settings)
    verify_admin_request(request, settings)
    return {"ok": request.app.state.db.delete_memory(memory_id)}


@router.post("/family/reminders")
async def api_add_reminder(body: ReminderCreateBody, request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    verify_csrf_request(request, settings)
    verify_admin_request(request, settings)
    member = _validate_member_or_400(body.member_tag)
    try:
        rem = request.app.state.db.add_reminder(body.title, body.due_text, member, body.repeat_rule)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"reminder": rem}


@router.delete("/family/reminders/{reminder_id}")
async def api_del_reminder(reminder_id: str, request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    verify_csrf_request(request, settings)
    verify_admin_request(request, settings)
    return {"ok": request.app.state.db.delete_reminder(reminder_id)}


@router.post("/family/shopping")
async def api_add_shopping(body: ShoppingCreateBody, request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    verify_csrf_request(request, settings)
    verify_admin_request(request, settings)
    added_by = _validate_member_or_400(body.added_by)
    try:
        item = request.app.state.db.add_shopping_item(body.item, body.qty, added_by)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"item": item}


@router.delete("/family/shopping/{item_id}")
async def api_del_shopping(item_id: str, request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    verify_csrf_request(request, settings)
    verify_admin_request(request, settings)
    return {"ok": request.app.state.db.delete_shopping_item(item_id)}


# ----- Settings, Updates & Music Server R1 Health Test -----
@router.post("/settings")
async def api_save_settings(body: SettingsUpdateBody, request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    verify_csrf_request(request, settings)
    verify_admin_request(request, settings)
    db = request.app.state.db

    if body.github_repo is not None:
        audit_log("settings_github_repo_rejected", ip=get_client_ip(request, settings))
        raise HTTPException(
            status_code=400,
            detail="GITHUB_REPO chỉ được cấu hình qua biến môi trường (.env / docker-compose.yml), không thể sửa qua API.",
        )

    if body.music_server_url is not None:
        cleaned_music = body.music_server_url.strip().rstrip("/")
        current_music = _effective_music_url(db, settings)
        if cleaned_music and current_music and cleaned_music == _mask_music_url(current_music) and "/k/***" in cleaned_music:
            pass
        else:
            if cleaned_music:
                try:
                    cleaned_music = validate_outbound_url(
                        cleaned_music,
                        allowed_schemes=("http", "https"),
                        require_tls_public=True,
                        block_private=settings.block_private_upstreams,
                    ).rstrip("/")
                except ValueError as exc:
                    raise HTTPException(status_code=400, detail=str(exc)) from exc
            stored_music = encrypt_stored_secret(settings, cleaned_music) if cleaned_music else ""
            db.set_setting("music_server_url", stored_music)

    effective_music = _effective_music_url(db, settings)
    audit_log("settings_updated", music_server_url=_mask_music_url(effective_music), ip=get_client_ip(request, settings))
    return {
        "ok": True,
        "music_server_url": _mask_music_url(effective_music),
        "github_repo": request.app.state.updater.github_repo(),
    }


@router.get("/updates/status")
async def api_updates_status(request: Request) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    return request.app.state.updater.status()


@router.post("/updates/check")
async def api_updates_check(request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    verify_csrf_request(request, settings)
    verify_admin_request(request, settings)
    audit_log("updates_check", ip=get_client_ip(request, settings))
    return await request.app.state.updater.check_updates()


@router.post("/updates/app")
async def api_updates_apply(request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    verify_csrf_request(request, settings)
    verify_admin_request(request, settings)
    audit_log("updates_apply_started", ip=get_client_ip(request, settings))
    res = await request.app.state.updater.apply_update()
    audit_log(
        "updates_apply_finished",
        ok=res.get("ok"),
        target_version=res.get("target_version", ""),
        ip=get_client_ip(request, settings),
    )
    return res


@router.post("/updates/rollback")
async def api_updates_rollback(request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    verify_csrf_request(request, settings)
    verify_admin_request(request, settings)
    res = request.app.state.updater.trigger_rollback()
    audit_log("updates_rollback", ok=res.get("ok"), ip=get_client_ip(request, settings))
    return res


@router.get("/music/health")
async def api_music_health(request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    verify_admin_request(request, settings)
    db = request.app.state.db
    base = _effective_music_url(db, settings)
    if not base:
        return {"ok": False, "url": "", "status": None, "detail": "Chưa cấu hình MUSIC_SERVER_URL"}

    masked_url = _mask_music_url(base)
    try:
        validated = validate_outbound_url(
            base,
            allowed_schemes=("http", "https"),
            require_tls_public=True,
            block_private=settings.block_private_upstreams,
        ).rstrip("/")
    except ValueError as exc:
        return {"ok": False, "url": masked_url, "status": None, "detail": redact_secrets(str(exc))}

    try:
        async with httpx.AsyncClient(timeout=6.0, follow_redirects=False) as client:
            status_code, _body, _headers = await fetch_bounded_bytes(
                client,
                "GET",
                f"{validated}/health",
                max_bytes=4096,
                follow_redirects=False,
            )
        detail = "Kết nối thành công" if status_code == 200 else f"Máy chủ nhạc trả mã HTTP {status_code}"
        return {"ok": status_code == 200, "url": masked_url, "status": status_code, "detail": detail}
    except ValueError as exc:
        return {"ok": False, "url": masked_url, "status": None, "detail": redact_secrets(str(exc))}
    except Exception:
        return {"ok": False, "url": masked_url, "status": None, "detail": "Không thể kết nối tới máy chủ nhạc."}


@router.get("/logs")
async def api_logs(request: Request, limit: int = 50) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    return {"logs": request.app.state.db.list_logs(limit=max(1, min(limit, 200)))}
