# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Gemini Live REST Gateway:
  - GET  /v1/gemini/bootstrap : returns ready-to-use systemInstruction + functionDeclarations
  - POST /v1/tools/call       : executes a tool call and returns {ok, text, data, device_action}
  - POST /v1/device/member    : updates active family member (chung/ba/me/ong_ba/be) at runtime
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from pydantic import BaseModel

from app.core.plugin_base import ToolContext
from app.security import resolve_client_device

router = APIRouter(prefix="/v1", tags=["gemini_gateway"])

KIDS_SAFETY_PROMPT = (
    "CHẾ ĐỘ TRẺ EM ĐANG BẬT: Dùng ngôn ngữ tiếng Việt thân thiện, dễ hiểu, tích cực; "
    "tuyệt đối tránh nội dung bạo lực, kinh dị hoặc người lớn; không hỏi thông tin nhạy cảm; "
    "khuyến khích bé hỏi ba mẹ khi cần."
)


class ToolCallRequest(BaseModel):
    name: str
    args: dict[str, Any] = {}
    member: str | None = None


class MemberSwitchRequest(BaseModel):
    active_member: str


def _build_family_instruction(device: dict[str, Any], db: Any) -> str:
    member = str(device.get("active_member") or "chung")
    kids = bool(device.get("kids_mode", False))
    lines = [
        "Bạn là Trợ lý Gia đình thông minh, nói tiếng Việt tự nhiên, lịch sự và ngắn gọn.",
        f"Thiết bị hiện tại: {device.get('name', 'Family Device')} | Thành viên đang dùng: {member}.",
        "Hãy ưu tiên gọi các công cụ (tools) khi cần dữ liệu thực tế (thời tiết, âm lịch, toán học, tin tức, sổ nhớ gia đình, nhắc lịch, nhạc).",
    ]
    if kids:
        lines.append(KIDS_SAFETY_PROMPT)

    memories = db.search_memories(query="", member_tag=member, limit=8)
    if memories:
        lines.append("Ghi nhớ gia đình gần đây:")
        for m in memories:
            lines.append(f"- [{m['member_tag']}] {m['title']}: {m['content'][:140]}")

    reminders = db.list_reminders(include_done=False, member_tag=member)[:5]
    if reminders:
        lines.append("Lời nhắc đang chờ:")
        for r in reminders:
            due = f" ({r['due_text']})" if r["due_text"] else ""
            lines.append(f"- [{r['member_tag']}] {r['title']}{due}")

    return "\n".join(lines)


@router.get("/gemini/bootstrap")
async def gemini_bootstrap(request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    db = request.app.state.db
    registry = request.app.state.registry
    device = resolve_client_device(request, settings, db)

    decls = registry.get_gemini_declarations(
        enabled_packs=device.get("enabled_packs"),
        kids_mode=bool(device.get("kids_mode", False)),
    )
    instruction = _build_family_instruction(device, db)
    return {
        "device": {
            "id": device["id"],
            "name": device["name"],
            "kids_mode": bool(device.get("kids_mode", False)),
            "active_member": device.get("active_member", "chung"),
            "enabled_packs": device.get("enabled_packs", []),
        },
        "systemInstruction": {"parts": [{"text": instruction}]},
        "tools": [{"functionDeclarations": decls}],
        "tool_count": len(decls),
    }


@router.post("/tools/call")
async def gemini_call_tool(body: ToolCallRequest, request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    db = request.app.state.db
    registry = request.app.state.registry
    device = resolve_client_device(request, settings, db)

    ctx = ToolContext(
        db=db,
        settings=settings,
        device_id=device["id"],
        gateway="gemini_live",
        kids_mode=bool(device.get("kids_mode", False)),
        active_member=(body.member or str(device.get("active_member") or "chung")),
    )
    res = await registry.execute(
        tool_name=body.name,
        args=body.args,
        ctx=ctx,
        enabled_packs=device.get("enabled_packs"),
    )
    return {
        "ok": res.ok,
        "text": res.text,
        "data": res.data,
        "device_action": res.device_action,
    }


@router.post("/device/member")
async def switch_active_member(body: MemberSwitchRequest, request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    db = request.app.state.db
    device = resolve_client_device(request, settings, db)
    updated = db.update_device(device["id"], active_member=body.active_member)
    return {
        "ok": True,
        "device_id": device["id"],
        "active_member": updated["active_member"] if updated else body.active_member,
    }
