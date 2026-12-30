# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Pack 3 — Gia đình chung (family_hub · SQLite + FTS5 tiếng Việt):
 11. family_memory_save   : Lưu / cập nhật ghi nhớ gia đình (gắn nhãn chung / ba / me / ong_ba / be)
 12. family_memory_search : Tìm kiếm ghi nhớ không phân biệt dấu tiếng Việt
 13. family_memory_delete : Xóa ghi nhớ (TỰ ĐỘNG KHÓA trong Kids Mode!)
 14. family_reminders     : Nhắc lịch uống thuốc, học bài, sinh nhật, ngày giỗ cả nhà
 15. family_shopping_meal : Danh sách đi chợ dùng chung + gợi ý "Hôm nay ăn gì"
"""

from __future__ import annotations

import random
from typing import Any

from app.core.plugin_base import ToolContext, ToolDefinition, ToolPackInfo, ToolResult
from app.core.registry import PluginRegistry
from app.security import resolve_effective_memory_tags, validate_member_tag

PACK_INFO = ToolPackInfo(
    id="family_hub",
    name_vi="Sổ Tay Gia Đình Chung",
    description_vi="Ghi nhớ dùng chung cho cả nhà (tìm tiếng Việt không dấu), nhắc lịch uống thuốc/học bài/ngày giỗ, đi chợ và gợi ý món ăn.",
    icon="🏠",
    badge="Pack 3",
)

MAX_TITLE_LEN = 160
MAX_CONTENT_LEN = 1500
MAX_DUE_TEXT_LEN = 120
MAX_REPEAT_LEN = 40
MAX_CATEGORY_LEN = 40
MAX_ITEM_LEN = 120
MAX_QTY_LEN = 40
MAX_QUERY_LEN = 200

VN_MEAL_IDEAS: dict[str, list[str]] = {
    "sang": [
        "Phở bò tái chín nóng hổi",
        "Bánh mì ốp la pate dưa leo",
        "Xôi xéo hành phi + chả lụa",
        "Cháo sườn quẩy giòn (rất hợp cho ông bà và bé nhỏ)",
        "Bún mọc dọc mùng thanh mát",
    ],
    "trua": [
        "Thịt kho trứng cút + canh cải nấu tôm + dưa cà",
        "Cá thu sốt cà chua + rau muống luộc nước sấu + đậu phụ rán",
        "Sườn xào chua ngọt + canh bí đao nấu thịt băm",
        "Gà rang gừng + canh chua cá lóc + rau luộc chấm kho quẹt",
        "Đậu hũ nhồi thịt sốt cà + canh mồng tơi nấu cua",
    ],
    "toi": [
        "Thịt ba chỉ nướng nồi chiên không dầu + salad dưa leo + canh rau ngót",
        "Tôm rim mặn ngọt + bông cải xanh xào tỏi + canh trứng cà chua",
        "Canh sườn nấu củ quả + trứng đúc thịt + dưa cải muối",
        "Bò xào lúc lắc + canh bầu nấu tôm + khoai tây chiên nồi chiên không dầu",
        "Cá diêu hồng hấp xì dầu cuốn bánh tráng rau sống",
    ],
    "chay": [
        "Đậu phụ sốt nấm đông cô + canh bí đỏ đậu phộng",
        "Cơm chiên thập cẩm chay + rau củ luộc chấm chao",
        "Nấm đùi gà kho tiêu + canh chua chay dọc mùng",
    ],
}


def _safe_active_member(ctx: ToolContext) -> str:
    raw = (ctx.active_member or "chung").strip().lower()
    try:
        return validate_member_tag(raw)
    except ValueError:
        return "chung"


def _effective_allowed_tags(ctx: ToolContext) -> tuple[str, ...] | None:
    return resolve_effective_memory_tags(
        ctx.memory_scope,
        _safe_active_member(ctx),
        ctx.memory_allowed_members,
        kids_mode=ctx.kids_mode,
    )


def _resolve_write_member(raw_tag: Any, ctx: ToolContext) -> str:
    active = _safe_active_member(ctx)
    if ctx.kids_mode:
        return active
    allowed = _effective_allowed_tags(ctx)
    raw = str(raw_tag or "").strip()
    if allowed is None:
        return validate_member_tag(raw) if raw else active
    if not raw:
        return active if active in allowed else allowed[0]
    req = validate_member_tag(raw)
    if req not in allowed:
        raise PermissionError(
            f"Thiết bị này chỉ được phép lưu dữ liệu cho [{', '.join(allowed)}], không thể ghi vào '{req}'."
        )
    return req


def _resolve_read_allowed_members(raw_tag: Any, ctx: ToolContext) -> tuple[str, ...] | None:
    allowed = _effective_allowed_tags(ctx)
    raw = str(raw_tag or "").strip()
    if allowed is None:
        if not raw:
            return None
        req = validate_member_tag(raw)
        return (req,) if req == "chung" else (req, "chung")
    if not raw:
        return allowed
    req = validate_member_tag(raw)
    if req in allowed:
        return (req,)
    if ctx.kids_mode:
        return allowed
    raise PermissionError(
        f"Thiết bị này không có quyền đọc dữ liệu của thành viên '{req}' (chỉ được phép: {', '.join(allowed)})."
    )


async def _handle_memory_save(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    title = str(args.get("title") or "").strip()
    content = str(args.get("content") or "").strip()
    category = str(args.get("category") or "general").strip().lower()[:MAX_CATEGORY_LEN] or "general"
    if not title or not content:
        return ToolResult(text="Cần cả tiêu đề (title) và nội dung (content) để lưu ghi nhớ.", ok=False)
    if len(title) > MAX_TITLE_LEN:
        return ToolResult(text=f"Tiêu đề ghi nhớ quá dài (tối đa {MAX_TITLE_LEN} ký tự).", ok=False)
    if len(content) > MAX_CONTENT_LEN:
        return ToolResult(text=f"Nội dung ghi nhớ quá dài (tối đa {MAX_CONTENT_LEN} ký tự).", ok=False)
    try:
        member = _resolve_write_member(args.get("member_tag"), ctx)
        saved = ctx.db.save_memory(member, title, content, category)
    except (ValueError, PermissionError) as exc:
        return ToolResult(text=str(exc), ok=False)
    return ToolResult(
        text=f"Đã lưu ghi nhớ cho [{saved['member_tag']}] — {saved['title']}: {saved['content']}",
        data=saved,
    )


async def _handle_memory_search(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    query = str(args.get("query") or "").strip()[:MAX_QUERY_LEN]
    try:
        allowed_read = _resolve_read_allowed_members(args.get("member_tag"), ctx)
    except (ValueError, PermissionError) as exc:
        return ToolResult(text=str(exc), ok=False)
    items = ctx.db.search_memories(query=query, allowed_members=allowed_read, limit=8)
    if not items:
        return ToolResult(
            text="Chưa có ghi nhớ nào phù hợp trong sổ tay gia đình.",
            data={"items": []},
        )
    lines = [f"Tìm thấy {len(items)} ghi nhớ gia đình:"]
    for it in items:
        lines.append(f"- [{it['member_tag']}] {it['title']}: {it['content']} (id: {it['id']})")
    return ToolResult(text="\n".join(lines), data={"items": items})


async def _handle_memory_delete(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    if ctx.kids_mode:
        return ToolResult(
            text="Công cụ này đang khóa trong Chế độ Trẻ em (Kids Mode). Nhờ ba mẹ mở nếu cần nhé!",
            ok=False,
        )
    mem_id = str(args.get("memory_id") or "").strip()[:64]
    if not mem_id:
        return ToolResult(text="Vui lòng cung cấp memory_id cần xóa.", ok=False)
    allowed = _effective_allowed_tags(ctx)
    ok = ctx.db.delete_memory(mem_id, allowed_members=allowed)
    if not ok:
        return ToolResult(
            text=f"Không tìm thấy ghi nhớ '{mem_id}' hoặc thiết bị không có quyền xóa ghi nhớ này.",
            ok=False,
        )
    return ToolResult(text=f"Đã xóa ghi nhớ {mem_id}.", data={"deleted": mem_id})


async def _handle_reminders(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    action = str(args.get("action") or "list").strip().lower()

    if action == "add":
        title = str(args.get("title") or "").strip()
        due = str(args.get("due_text") or "").strip()
        repeat = str(args.get("repeat_rule") or "").strip()[:MAX_REPEAT_LEN]
        if not title:
            return ToolResult(text="Vui lòng cho biết nội dung cần nhắc.", ok=False)
        if len(title) > MAX_TITLE_LEN:
            return ToolResult(text=f"Nội dung lời nhắc quá dài (tối đa {MAX_TITLE_LEN} ký tự).", ok=False)
        if len(due) > MAX_DUE_TEXT_LEN:
            return ToolResult(text=f"Thời gian lời nhắc quá dài (tối đa {MAX_DUE_TEXT_LEN} ký tự).", ok=False)
        try:
            member = _resolve_write_member(args.get("member_tag"), ctx)
            rem = ctx.db.add_reminder(title=title, due_text=due, member_tag=member, repeat_rule=repeat)
        except (ValueError, PermissionError) as exc:
            return ToolResult(text=str(exc), ok=False)
        when = f" lúc {due}" if due else ""
        return ToolResult(text=f"Đã thêm lời nhắc cho [{rem['member_tag']}]: {rem['title']}{when}.", data=rem)

    if action == "done":
        rid = str(args.get("reminder_id") or "").strip()[:64]
        if not rid:
            return ToolResult(text="Không tìm thấy lời nhắc cần đánh dấu hoàn thành.", ok=False)
        if ctx.kids_mode:
            active = _safe_active_member(ctx)
            if active == "chung":
                return ToolResult(
                    text="Chế độ Trẻ em không được phép đánh dấu hoàn thành lời nhắc chung của gia đình.",
                    ok=False,
                )
            allowed: tuple[str, ...] | None = (active,)
        else:
            allowed = _effective_allowed_tags(ctx)
        completed = ctx.db.complete_reminder(rid, allowed_members=allowed)
        if not completed:
            return ToolResult(text="Không tìm thấy lời nhắc cần đánh dấu hoàn thành (hoặc ngoài phạm vi thiết bị).", ok=False)
        return ToolResult(text=f"Đã đánh dấu hoàn thành lời nhắc {rid}.", data={"done": rid})

    try:
        allowed_read = _resolve_read_allowed_members(args.get("member_tag"), ctx)
    except (ValueError, PermissionError) as exc:
        return ToolResult(text=str(exc), ok=False)
    items = ctx.db.list_reminders(include_done=False, allowed_members=allowed_read)
    if not items:
        return ToolResult(text="Hiện không có lời nhắc nào đang chờ.", data={"items": []})
    lines = ["Danh sách lời nhắc của gia đình:"]
    for it in items:
        due_s = f" ({it['due_text']})" if it["due_text"] else ""
        lines.append(f"- [{it['member_tag']}] {it['title']}{due_s} [id: {it['id']}]")
    return ToolResult(text="\n".join(lines), data={"items": items})


async def _handle_shopping_meal(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    action = str(args.get("action") or "list").strip().lower()
    if action == "add":
        item = str(args.get("item") or "").strip()
        qty = str(args.get("qty") or "").strip()
        if not item:
            return ToolResult(text="Vui lòng nhập tên món cần mua.", ok=False)
        if len(item) > MAX_ITEM_LEN:
            return ToolResult(text=f"Tên món cần mua quá dài (tối đa {MAX_ITEM_LEN} ký tự).", ok=False)
        if len(qty) > MAX_QTY_LEN:
            return ToolResult(text=f"Số lượng món mua quá dài (tối đa {MAX_QTY_LEN} ký tự).", ok=False)
        try:
            saved = ctx.db.add_shopping_item(item, qty, _safe_active_member(ctx))
        except ValueError as exc:
            return ToolResult(text=str(exc), ok=False)
        return ToolResult(text=f"Đã thêm vào danh sách đi chợ: {saved['item']}" + (f" ({qty})" if qty else "") + ".", data=saved)

    if action == "done":
        if ctx.kids_mode:
            return ToolResult(
                text="Chế độ Trẻ em không được phép gạch xóa danh sách đi chợ của gia đình.",
                ok=False,
            )
        target = str(args.get("item") or args.get("item_id") or "").strip()
        if not target:
            return ToolResult(text="Vui lòng nêu tên món đã mua xong.", ok=False)
        if len(target) > MAX_ITEM_LEN:
            return ToolResult(text=f"Tên món quá dài (tối đa {MAX_ITEM_LEN} ký tự).", ok=False)
        cnt = ctx.db.mark_shopping_done(target)
        return ToolResult(
            text=f"Đã gạch {cnt} món '{target}' khỏi danh sách cần mua." if cnt else f"Không tìm thấy hoặc từ khóa quá chung chung cho '{target}' trong danh sách.",
            ok=cnt > 0,
            data={"marked": cnt},
        )

    if action == "suggest_meal":
        meal = str(args.get("meal_type") or "toi").strip().lower()
        pool = VN_MEAL_IDEAS.get(meal, VN_MEAL_IDEAS["toi"])
        picks = random.sample(pool, k=min(3, len(pool)))
        lines = [f"Gợi ý thực đơn bữa ({meal}) cho gia đình:"] + [f"{i}. {p}" for i, p in enumerate(picks, 1)]
        return ToolResult(text="\n".join(lines), data={"meal_type": meal, "suggestions": picks})

    items = ctx.db.list_shopping(include_done=False)
    if not items:
        return ToolResult(text="Danh sách đi chợ hiện đang trống.", data={"items": []})
    lines = ["Danh sách cần mua của gia đình:"]
    for it in items:
        lines.append(f"- {it['item']}" + (f" ({it['qty']})" if it["qty"] else ""))
    return ToolResult(text="\n".join(lines), data={"items": items})


def register(registry: PluginRegistry) -> None:
    registry.register_pack(
        PACK_INFO,
        [
            ToolDefinition(
                name="family_memory_save",
                pack_id=PACK_INFO.id,
                title_vi="Lưu Ghi Nhớ Gia Đình",
                description="Lưu hoặc cập nhật thông tin quan trọng của gia đình (sở thích, dị ứng, ngày giỗ, sinh nhật, ghi chú chung).",
                example_prompt="Nhớ giúp cả nhà: bé Tin bị dị ứng tôm và thích khủng long",
                kids_safe=True,
                parameters={
                    "type": "object",
                    "properties": {
                        "member_tag": {"type": "string", "description": "Thành viên: chung, ba, me, ong_ba, be (hoặc tên thành viên)"},
                        "title": {"type": "string", "description": "Chủ đề ngắn gọn (VD: Di ung cua Tin, Ngay gio ong noi)"},
                        "content": {"type": "string", "description": "Nội dung chi tiết cần ghi nhớ"},
                        "category": {"type": "string", "description": "Phân loại: general, health, preference, schedule"},
                    },
                    "required": ["title", "content"],
                },
                handler=_handle_memory_save,
            ),
            ToolDefinition(
                name="family_memory_search",
                pack_id=PACK_INFO.id,
                title_vi="Tra Cứu Sổ Nhớ Gia Đình",
                description="Tìm kiếm ghi nhớ đã lưu của gia đình (hỗ trợ tìm tiếng Việt không dấu).",
                example_prompt="Bé Tin thích gì và có bị dị ứng món nào không?",
                kids_safe=True,
                parameters={
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "Từ khóa cần tìm (bỏ trống để xem các ghi nhớ mới nhất)"},
                        "member_tag": {"type": "string", "description": "Lọc theo thành viên (tùy chọn)"},
                    },
                },
                handler=_handle_memory_search,
            ),
            ToolDefinition(
                name="family_memory_delete",
                pack_id=PACK_INFO.id,
                title_vi="Xóa Ghi Nhớ Gia Đình",
                description="Xóa một mục ghi nhớ theo memory_id (tự động khóa trong Chế độ Trẻ em).",
                example_prompt="Xóa ghi nhớ có mã mem_xxxx",
                kids_safe=False,
                parameters={
                    "type": "object",
                    "properties": {"memory_id": {"type": "string", "description": "Mã memory_id cần xóa"}},
                    "required": ["memory_id"],
                },
                handler=_handle_memory_delete,
            ),
            ToolDefinition(
                name="family_reminders",
                pack_id=PACK_INFO.id,
                title_vi="Nhắc Lịch & Uống Thuốc",
                description="Thêm, xem hoặc đánh dấu hoàn thành lời nhắc cho cả nhà (uống thuốc của ông bà, giờ học của bé, sinh nhật, ngày giỗ).",
                example_prompt="Nhắc ông nội uống thuốc huyết áp lúc 8 giờ sáng mỗi ngày",
                kids_safe=True,
                parameters={
                    "type": "object",
                    "properties": {
                        "action": {"type": "string", "enum": ["add", "list", "done"], "description": "Thao tác"},
                        "member_tag": {"type": "string", "description": "Thành viên: chung, ong_ba, ba, me, be"},
                        "title": {"type": "string", "description": "Nội dung lời nhắc (khi action=add)"},
                        "due_text": {"type": "string", "description": "Thời gian (VD: 20:00 tối nay, 08:00 hàng ngày)"},
                        "repeat_rule": {"type": "string", "description": "Chu kỳ lặp (VD: daily, weekly, lunar_yearly)"},
                        "reminder_id": {"type": "string", "description": "Mã lời nhắc (khi action=done)"},
                    },
                    "required": ["action"],
                },
                handler=_handle_reminders,
            ),
            ToolDefinition(
                name="family_shopping_meal",
                pack_id=PACK_INFO.id,
                title_vi="Đi Chợ & Hôm Nay Ăn Gì",
                description="Quản lý danh sách mua sắm dùng chung của gia đình và gợi ý thực đơn bữa sáng/trưa/tối/chay.",
                example_prompt="Thêm 2 hộp sữa tươi vào danh sách đi chợ; hoặc tối nay nhà mình ăn gì?",
                kids_safe=True,
                parameters={
                    "type": "object",
                    "properties": {
                        "action": {"type": "string", "enum": ["add", "list", "done", "suggest_meal"], "description": "Thao tác"},
                        "item": {"type": "string", "description": "Tên đồ cần mua (khi action=add hoặc done)"},
                        "qty": {"type": "string", "description": "Số lượng (VD: 2 hộp, 500g)"},
                        "meal_type": {"type": "string", "enum": ["sang", "trua", "toi", "chay"], "description": "Loại bữa ăn (khi action=suggest_meal)"},
                    },
                    "required": ["action"],
                },
                handler=_handle_shopping_meal,
            ),
        ],
    )
