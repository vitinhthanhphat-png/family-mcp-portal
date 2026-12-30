# SPDX-License-Identifier: AGPL-3.0-or-later
"""Core contracts for Family MCP Portal tool plugins (1 definition -> 3 protocols)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from app.config import Settings
from app.db import Database
from app.security import decrypt_or_legacy_plaintext


@dataclass
class ToolContext:
    db: Database
    settings: Settings
    device_id: str = "sandbox"
    gateway: str = "sandbox"
    kids_mode: bool = False
    active_member: str = "chung"
    device_role: str = "shared"
    auth_scope: str = "sandbox"
    memory_scope: str = "all_family"
    memory_allowed_members: tuple[str, ...] = ()
    parental: Any = None

    def music_server_url(self) -> str:
        raw_override = self.db.get_setting("music_server_url", "").strip()
        override = decrypt_or_legacy_plaintext(self.settings, raw_override) if raw_override else ""
        return (override or self.settings.music_server_url).rstrip("/")


@dataclass
class ToolResult:
    text: str
    ok: bool = True
    data: dict[str, Any] = field(default_factory=dict)
    device_action: dict[str, Any] | None = None


ToolHandler = Callable[[dict[str, Any], ToolContext], Awaitable[ToolResult]]


@dataclass(frozen=True)
class ToolPackInfo:
    id: str
    name_vi: str
    description_vi: str
    icon: str
    badge: str = ""


@dataclass
class ToolDefinition:
    name: str                  # Canonical Google/MCP safe name: ^[a-zA-Z_][a-zA-Z0-9_]*$
    pack_id: str
    title_vi: str
    description: str
    example_prompt: str
    parameters: dict[str, Any]
    handler: ToolHandler
    kids_safe: bool = True

    def __post_init__(self) -> None:
        if not re.match(r"^[a-zA-Z_][a-zA-Z0-9_]*$", self.name):
            raise ValueError(f"Invalid canonical tool name: {self.name}")

    def to_mcp_schema(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.parameters,
        }

    def to_gemini_declaration(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "parameters": _sanitize_for_gemini(self.parameters),
        }

    def to_catalog_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "pack_id": self.pack_id,
            "title_vi": self.title_vi,
            "description": self.description,
            "example_prompt": self.example_prompt,
            "kids_safe": self.kids_safe,
            "parameters": self.parameters,
        }


def _sanitize_for_gemini(schema: dict[str, Any]) -> dict[str, Any]:
    """Strip JSON-Schema fields rejected by Google Gemini Function Calling."""
    allowed = {"type", "description", "properties", "required", "enum", "items"}
    out: dict[str, Any] = {}
    for k, v in schema.items():
        if k not in allowed:
            continue
        if k == "properties" and isinstance(v, dict):
            out[k] = {pk: _sanitize_for_gemini(pv) for pk, pv in v.items() if isinstance(pv, dict)}
        elif k == "items" and isinstance(v, dict):
            out[k] = _sanitize_for_gemini(v)
        else:
            out[k] = v
    return out
