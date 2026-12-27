# SPDX-License-Identifier: AGPL-3.0-or-later
"""Plugin pack loader registering all 5 Family MCP Portal packs."""

from __future__ import annotations

from app.core.registry import PluginRegistry
from app.plugins.pack1_vietnam_life import register as register_pack1
from app.plugins.pack2_study_stem import register as register_pack2
from app.plugins.pack3_family_hub import register as register_pack3
from app.plugins.pack4_kids_media import register as register_pack4
from app.plugins.pack5_parental_control import register as register_pack5


def register_all_packs(registry: PluginRegistry) -> None:
    register_pack1(registry)
    register_pack2(registry)
    register_pack3(registry)
    register_pack4(registry)
    register_pack5(registry)
