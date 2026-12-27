# SPDX-License-Identifier: AGPL-3.0-or-later
"""Portal REST API for Web UI (Devices, Packs, Tool Sandbox, Family Hub, R1 Music Settings, Logs)."""

from __future__ import annotations

from typing import Any

import httpx
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app import __version__
from app.core.plugin_base import ToolContext
from app.core.updater import valid_github_repo
from app.security import verify_admin_request

router = APIRouter(prefix="/api", tags=["portal_api"])


class DeviceCreateBody(BaseModel):
    name: str
    kind: str = "xiaozhi_wss"  # xiaozhi_wss | gemini_client | mcp_client
    wss_url: str = ""
    enabled_packs: list[str] | None = None
    kids_mode: bool = False
    active_member: str = "chung"


class DeviceUpdateBody(BaseModel):
    name: str | None = None
    wss_url: str | None = None
    enabled_packs: list[str] | None = None
    kids_mode: bool | None = None
    active_member: str | None = None


class SandboxTestBody(BaseModel):
    tool_name: str
    args: dict[str, Any] = {}
    kids_mode: bool = False
    active_member: str = "chung"


class MemoryCreateBody(BaseModel):
    member_tag: str = "chung"
    title: str
    content: str
    category: str = "general"


class ReminderCreateBody(BaseModel):
    member_tag: str = "chung"
    title: str
    due_text: str = ""
    repeat_rule: str = ""


class ShoppingCreateBody(BaseModel):
    item: str
    qty: str = ""
    added_by: str = "chung"


class SettingsUpdateBody(BaseModel):
    music_server_url: str | None = None
    github_repo: str | None = None


def _mask_wss(url: str) -> str:
    if not url:
        return ""
    if "token=" in url:
        head, _, tok = url.partition("token=")
        masked = tok[:6] + "****" + tok[-4:] if len(tok) > 12 else "****"
        return head + "token=" + masked
    return url[:36] + ("..." if len(url) > 36 else "")


@router.get("/overview")
async def api_overview(request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    verify_admin_request(request, settings)
    db = request.app.state.db
    registry = request.app.state.registry
    wss_mgr = request.app.state.wss_mgr
    devices = db.list_devices()
    online = sum(1 for d in devices if d["kind"] == "xiaozhi_wss" and wss_mgr.get_status(d["id"])["state"] == "online")
    music_url = db.get_setting("music_server_url", "").strip() or settings.music_server_url
    return {
        "version": __version__,
        "tool_count": len(registry.list_all_tools()),
        "pack_count": len(registry.list_packs()),
        "device_count": len(devices),
        "xiaozhi_online": online,
        "admin_protected": bool(settings.admin_password),
        "public_base_url": settings.public_base_url,
        "music_server_url": music_url,
    }


@router.get("/packs")
async def api_packs(request: Request) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    return {"packs": request.app.state.registry.list_packs()}


@router.get("/devices")
async def api_list_devices(request: Request) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    db = request.app.state.db
    wss_mgr = request.app.state.wss_mgr
    items = []
    for d in db.list_devices():
        status = wss_mgr.get_status(d["id"]) if d["kind"] == "xiaozhi_wss" else {"state": "ready", "last_error": "", "updated_at": d["updated_at"]}
        items.append(
            {
                **d,
                "wss_url_masked": _mask_wss(d["wss_url"]),
                "wss_url": "",  # Never echo secret WSS token back in full list
                "status": status,
            }
        )
    return {"devices": items}


@router.post("/devices")
async def api_create_device(body: DeviceCreateBody, request: Request) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    if body.kind not in ("xiaozhi_wss", "gemini_client", "mcp_client"):
        raise HTTPException(status_code=400, detail="kind phải là xiaozhi_wss, gemini_client hoặc mcp_client")
    if body.kind == "xiaozhi_wss" and not (body.wss_url.startswith("wss://") or body.wss_url.startswith("ws://")):
        raise HTTPException(status_code=400, detail="Link WSS của xiaozhi.me phải bắt đầu bằng wss:// hoặc ws://")

    db = request.app.state.db
    wss_mgr = request.app.state.wss_mgr
    dev = db.create_device(
        name=body.name,
        kind=body.kind,
        wss_url=body.wss_url,
        enabled_packs=body.enabled_packs,
        kids_mode=body.kids_mode,
        active_member=body.active_member,
    )
    if dev["kind"] == "xiaozhi_wss":
        wss_mgr.ensure_device_task(dev["id"])
    return {"device": dev}


@router.patch("/devices/{device_id}")
async def api_update_device(device_id: str, body: DeviceUpdateBody, request: Request) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    db = request.app.state.db
    wss_mgr = request.app.state.wss_mgr
    patch = {k: v for k, v in body.model_dump().items() if v is not None}
    updated = db.update_device(device_id, **patch)
    if not updated:
        raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị")
    if updated["kind"] == "xiaozhi_wss" and "wss_url" in patch:
        wss_mgr.ensure_device_task(device_id)
    return {"device": updated}


@router.post("/devices/{device_id}/reconnect")
async def api_reconnect_device(device_id: str, request: Request) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    db = request.app.state.db
    if not db.get_device(device_id):
        raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị")
    request.app.state.wss_mgr.ensure_device_task(device_id)
    return {"ok": True}


@router.delete("/devices/{device_id}")
async def api_delete_device(device_id: str, request: Request) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    request.app.state.wss_mgr.stop_device_task(device_id)
    ok = request.app.state.db.delete_device(device_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị")
    return {"ok": True}


@router.post("/tools/test")
async def api_test_tool(body: SandboxTestBody, request: Request) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    ctx = ToolContext(
        db=request.app.state.db,
        settings=request.app.state.settings,
        device_id="sandbox",
        gateway="sandbox",
        kids_mode=body.kids_mode,
        active_member=body.active_member,
    )
    res = await request.app.state.registry.execute(body.tool_name, body.args, ctx)
    return {"ok": res.ok, "text": res.text, "data": res.data, "device_action": res.device_action}


# ----- Family Hub REST (Memories / Reminders / Shopping) -----
@router.get("/family")
async def api_get_family(request: Request, q: str = "") -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    db = request.app.state.db
    return {
        "memories": db.search_memories(query=q, limit=40),
        "reminders": db.list_reminders(include_done=True),
        "shopping": db.list_shopping(include_done=True),
    }


@router.post("/family/memories")
async def api_add_memory(body: MemoryCreateBody, request: Request) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    return {"memory": request.app.state.db.save_memory(body.member_tag, body.title, body.content, body.category)}


@router.delete("/family/memories/{memory_id}")
async def api_del_memory(memory_id: str, request: Request) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    return {"ok": request.app.state.db.delete_memory(memory_id)}


@router.post("/family/reminders")
async def api_add_reminder(body: ReminderCreateBody, request: Request) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    return {"reminder": request.app.state.db.add_reminder(body.title, body.due_text, body.member_tag, body.repeat_rule)}


@router.delete("/family/reminders/{reminder_id}")
async def api_del_reminder(reminder_id: str, request: Request) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    return {"ok": request.app.state.db.delete_reminder(reminder_id)}


@router.post("/family/shopping")
async def api_add_shopping(body: ShoppingCreateBody, request: Request) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    return {"item": request.app.state.db.add_shopping_item(body.item, body.qty, body.added_by)}


@router.delete("/family/shopping/{item_id}")
async def api_del_shopping(item_id: str, request: Request) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    return {"ok": request.app.state.db.delete_shopping_item(item_id)}


# ----- Settings, Updates & Music Server R1 Health Test -----
@router.post("/settings")
async def api_save_settings(body: SettingsUpdateBody, request: Request) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    db = request.app.state.db
    if body.music_server_url is not None:
        db.set_setting("music_server_url", body.music_server_url.strip().rstrip("/"))
    if body.github_repo is not None:
        repo = body.github_repo.strip()
        if repo and not valid_github_repo(repo):
            raise HTTPException(status_code=400, detail="GITHUB_REPO phải theo dạng owner/repo")
        db.set_setting("github_repo", repo)
    return {
        "ok": True,
        "music_server_url": db.get_setting("music_server_url", "") or request.app.state.settings.music_server_url,
        "github_repo": request.app.state.updater.github_repo(),
    }


@router.get("/updates/status")
async def api_updates_status(request: Request) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    return request.app.state.updater.status()


@router.post("/updates/check")
async def api_updates_check(request: Request) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    return await request.app.state.updater.check_updates()


@router.post("/updates/app")
async def api_updates_apply(request: Request) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    return await request.app.state.updater.apply_update()


@router.post("/updates/rollback")
async def api_updates_rollback(request: Request) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    return request.app.state.updater.trigger_rollback()


@router.get("/music/health")
async def api_music_health(request: Request) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    db = request.app.state.db
    settings = request.app.state.settings
    base = (db.get_setting("music_server_url", "").strip() or settings.music_server_url).rstrip("/")
    if not base:
        return {"ok": False, "url": "", "detail": "Chưa cấu hình MUSIC_SERVER_URL"}
    try:
        async with httpx.AsyncClient(timeout=6.0, follow_redirects=True) as client:
            r = await client.get(f"{base}/health")
            return {"ok": r.status_code == 200, "url": base, "status": r.status_code, "body": r.text[:200]}
    except Exception as exc:
        return {"ok": False, "url": base, "detail": str(exc)}


@router.get("/logs")
async def api_logs(request: Request, limit: int = 50) -> dict[str, Any]:
    verify_admin_request(request, request.app.state.settings)
    return {"logs": request.app.state.db.list_logs(limit=max(1, min(limit, 200)))}
