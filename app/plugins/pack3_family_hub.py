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

PACK_INFO = ToolPackInfo(
    id="family_hub",
    name_vi="Sổ Tay Gia Đình Chung",
    description_vi="Ghi nhớ dùng chung cho cả nhà (tìm tiếng Việt không dấu), nhắc lịch uống thuốc/học bài/ngày giỗ, đi chợ và gợi ý món ăn.",
    icon="🏠",
    badge="Pack 3",
)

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


async def _handle_memory_save(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    title = str(args.get("title") or "").strip()
    content = str(args.get("content") or "").strip()
    member = str(args.get("member_tag") or ctx.active_member or "chung").strip().lower()
    category = str(args.get("category") or "general").strip().lower()
    if not title or not content:
        return ToolResult(text="Cần cả tiêu đề (title) và nội dung (content) để lưu ghi nhớ.", ok=False)
    saved = ctx.db.save_memory(member, title, content, category)
    return ToolResult(
        text=f"Đã lưu ghi nhớ cho [{saved['member_tag']}] — {saved['title']}: {saved['content']}",
        data=saved,
    )


async def _handle_memory_search(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    query = str(args.get("query") or "").strip()
    member = str(args.get("member_tag") or "").strip().lower()
    items = ctx.db.search_memories(query=query, member_tag=member, limit=8)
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
    mem_id = str(args.get("memory_id") or "").strip()
    if not mem_id:
        return ToolResult(text="Vui lòng cung cấp memory_id cần xóa.", ok=False)
    ok = ctx.db.delete_memory(mem_id)
    if not ok:
        return ToolResult(text=f"Không tìm thấy ghi nhớ '{mem_id}'.", ok=False)
    return ToolResult(text=f"Đã xóa ghi nhớ {mem_id}.", data={"deleted": mem_id})


async def _handle_reminders(args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    action = str(args.get("action") or "list").strip().lower()
    member = str(args.get("member_tag") or ctx.active_member or "chung").strip().lower()

    if action == "add":
        title = str(args.get("title") or "").strip()
        due = str(args.get("due_text") or "").strip()
        repeat = str(args.get("repeat_rule") or "").strip()
        if not title:
            return ToolResult(text="Vui lòng cho biết nội dung cần nhắc.", ok=False)
        rem = ctx.db.add_reminder(title=title, due_text=due, member_tag=member, repeat_rule=repeat)
        when = f" lúc {due}" if due else ""
        return ToolResult(text=f"Đã thêm lời nhắc cho [{rem['member_tag']}]: {rem['title']}{when}.", data=rem)

    if action == "done":
        rid = str(args.get("reminder_id") or "").strip()
        if not rid or not ctx.db.set_reminder_done(rid, True):
            return ToolResult(text="Không tìm thấy lời nhắc cần đánh dấu hoàn thành.", ok=False)
        return ToolResult(text=f"Đã đánh dấu hoàn thành lời nhắc {rid}.", data={"done": rid})

    items = ctx.db.list_reminders(include_done=False, member_tag=str(args.get("member_tag") or ""))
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
        saved = ctx.db.add_shopping_item(item, qty, ctx.active_member)
        return ToolResult(text=f"Đã thêm vào danh sách đi chợ: {saved['item']}" + (f" ({qty})" if qty else "") + ".", data=saved)

    if action == "done":
        target = str(args.get("item") or args.get("item_id") or "").strip()
        if not target:
            return ToolResult(text="Vui lòng nêu tên món đã mua xong.", ok=False)
        cnt = ctx.db.mark_shopping_done(target)
        return ToolResult(
            text=f"Đã gạch {cnt} món '{target}' khỏi danh sách cần mua." if cnt else f"Không tìm thấy '{target}' trong danh sách.",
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
