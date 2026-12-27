# SPDX-License-Identifier: AGPL-3.0-or-later
"""Central PluginRegistry enforcing per-device packs, kids_mode policy, timeouts & audit logs."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Any

from app.core.plugin_base import ToolContext, ToolDefinition, ToolPackInfo, ToolResult
from app.security import redact_secrets

logger = logging.getLogger("family_mcp.registry")


class PluginRegistry:
    def __init__(self) -> None:
        self._packs: dict[str, ToolPackInfo] = {}
        self._tools: dict[str, ToolDefinition] = {}

    def register_pack(self, pack: ToolPackInfo, tools: list[ToolDefinition]) -> None:
        self._packs[pack.id] = pack
        for tool in tools:
            if tool.pack_id != pack.id:
                raise ValueError(f"Tool {tool.name} pack_id mismatch ({tool.pack_id} != {pack.id})")
            self._tools[tool.name] = tool

    def registered_pack_ids(self) -> set[str]:
        return set(self._packs.keys())

    def list_packs(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for pack in self._packs.values():
            pack_tools = [t.to_catalog_dict() for t in self._tools.values() if t.pack_id == pack.id]
            out.append(
                {
                    "id": pack.id,
                    "name_vi": pack.name_vi,
                    "description_vi": pack.description_vi,
                    "icon": pack.icon,
                    "badge": pack.badge,
                    "tool_count": len(pack_tools),
                    "tools": pack_tools,
                }
            )
        return out

    def list_all_tools(self) -> list[ToolDefinition]:
        return list(self._tools.values())

    def get_tools_for_device(self, enabled_packs: list[str] | None, kids_mode: bool = False) -> list[ToolDefinition]:
        allowed_packs = set(enabled_packs) if enabled_packs is not None else set(self._packs.keys())
        result: list[ToolDefinition] = []
        for tool in self._tools.values():
            if tool.pack_id not in allowed_packs:
                continue
            if kids_mode and not tool.kids_safe:
                continue
            result.append(tool)
        return result

    def paginate_mcp_tools(
        self,
        enabled_packs: list[str] | None,
        kids_mode: bool = False,
        cursor: str | None = None,
        max_bytes: int = 7500,
    ) -> tuple[list[dict[str, Any]], str | None]:
        """Paginate tools/list to stay safely under XiaoZhi's 8000-byte UTF-8 frame budget."""
        tools = self.get_tools_for_device(enabled_packs, kids_mode)
        start_idx = 0
        if cursor:
            for i, t in enumerate(tools):
                if t.name == cursor:
                    start_idx = i
                    break

        page: list[dict[str, Any]] = []
        used = 64
        next_cursor: str | None = None
        for idx in range(start_idx, len(tools)):
            schema = tools[idx].to_mcp_schema()
            size = len(json.dumps(schema, ensure_ascii=False).encode("utf-8")) + 2
            if page and used + size > max_bytes:
                next_cursor = tools[idx].name
                break
            page.append(schema)
            used += size
        return page, next_cursor

    def get_gemini_declarations(
        self, enabled_packs: list[str] | None, kids_mode: bool = False
    ) -> list[dict[str, Any]]:
        return [t.to_gemini_declaration() for t in self.get_tools_for_device(enabled_packs, kids_mode)]

    async def execute(
        self,
        tool_name: str,
        args: dict[str, Any] | None,
        ctx: ToolContext,
        enabled_packs: list[str] | None = None,
        timeout_sec: float = 15.0,
    ) -> ToolResult:
        t0 = time.monotonic()
        clean_name = tool_name.strip()
        if clean_name.startswith("self."):
            clean_name = clean_name[5:].replace(".", "_")

        tool = self._tools.get(clean_name)
        if not tool:
            res = ToolResult(text=f"Không tìm thấy công cụ '{redact_secrets(tool_name)[:64]}'.", ok=False)
            ctx.db.log_tool_call(ctx.device_id, ctx.gateway, clean_name[:64], False, 0, redact_secrets(res.text))
            return res

        if enabled_packs is not None and tool.pack_id not in set(enabled_packs):
            res = ToolResult(text=f"Nhóm công cụ '{tool.pack_id}' đang tắt trên thiết bị này.", ok=False)
            ctx.db.log_tool_call(ctx.device_id, ctx.gateway, tool.name, False, 0, redact_secrets(res.text))
            return res

        if ctx.kids_mode and not tool.kids_safe:
            res = ToolResult(
                text="Công cụ này đang khóa trong Chế độ Trẻ em (Kids Mode). Nhờ ba mẹ mở nếu cần nhé!",
                ok=False,
            )
            ctx.db.log_tool_call(ctx.device_id, ctx.gateway, tool.name, False, 0, redact_secrets(res.text))
            return res

        try:
            res = await asyncio.wait_for(tool.handler(args or {}, ctx), timeout=timeout_sec)
        except asyncio.TimeoutError:
            res = ToolResult(text=f"Công cụ '{tool.title_vi}' phản hồi quá thời gian ({int(timeout_sec)}s).", ok=False)
        except ValueError as exc:
            safe_detail = redact_secrets(str(exc))[:180]
            logger.warning("Tool '%s' validation/value error: %s", tool.name, safe_detail)
            res = ToolResult(text=f"Lỗi khi chạy '{tool.title_vi}': {safe_detail}", ok=False)
        except Exception as exc:
            logger.warning("Tool '%s' execution failed (%s): %s", tool.name, type(exc).__name__, redact_secrets(str(exc)))
            res = ToolResult(
                text=f"Lỗi khi chạy '{tool.title_vi}': Không thể hoàn thành yêu cầu lúc này, vui lòng thử lại sau.",
                ok=False,
            )

        elapsed = int((time.monotonic() - t0) * 1000)
        safe_summary = redact_secrets(res.text)
        ctx.db.log_tool_call(ctx.device_id, ctx.gateway, tool.name, res.ok, elapsed, safe_summary)
        return res
