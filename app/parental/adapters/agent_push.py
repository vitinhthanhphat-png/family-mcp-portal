# SPDX-License-Identifier: AGPL-3.0-or-later
"""Thin enforcement adapter pushing sync_policy, lock_now, unlock_until, kill_app & toast via AgentWssHub."""

from __future__ import annotations

from typing import Any

from app.gateways.agent_wss import AgentWssHub
from app.parental.models import PolicyEvaluation


class AgentPushAdapter:
    """Facade for ParentalService and Admin API to dispatch real-time commands to online Agents."""

    def __init__(self, hub: AgentWssHub) -> None:
        self.hub = hub

    def is_online(self, endpoint_id: str) -> bool:
        return self.hub.is_online(endpoint_id)

    def online_count(self) -> int:
        return self.hub.online_count()

    async def sync_policy(self, endpoint_id: str) -> dict[str, Any]:
        if not self.hub.is_online(endpoint_id):
            return {"ok": False, "online": False, "delivered": False, "action": "sync_policy"}
        delivered = await self.hub.push_policy_sync(endpoint_id)
        return {"ok": delivered, "online": True, "delivered": delivered, "action": "sync_policy"}

    async def lock_now(
        self,
        endpoint_id: str,
        *,
        reason: str = "",
        policy_version: int = 1,
        ttl_seconds: int = 120,
    ) -> dict[str, Any]:
        return await self.hub.send_command(
            endpoint_id,
            "lock_now",
            params={"reason": reason} if reason else {},
            policy_version=policy_version,
            ttl_seconds=ttl_seconds,
        )

    async def unlock_until(
        self,
        endpoint_id: str,
        *,
        until_iso: str = "",
        minutes: int | None = None,
        policy_version: int = 1,
        ttl_seconds: int = 120,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if until_iso:
            params["until"] = until_iso
        if minutes is not None:
            params["minutes"] = int(minutes)
        return await self.hub.send_command(
            endpoint_id,
            "unlock_until",
            params=params,
            policy_version=policy_version,
            ttl_seconds=ttl_seconds,
        )

    async def kill_app(
        self,
        endpoint_id: str,
        *,
        app_name: str,
        policy_version: int = 1,
        ttl_seconds: int = 120,
    ) -> dict[str, Any]:
        return await self.hub.send_command(
            endpoint_id,
            "kill_app",
            params={"app_name": app_name},
            policy_version=policy_version,
            ttl_seconds=ttl_seconds,
        )

    async def toast(
        self,
        endpoint_id: str,
        *,
        title: str = "Family MCP",
        message: str = "",
        policy_version: int = 1,
        ttl_seconds: int = 120,
    ) -> dict[str, Any]:
        return await self.hub.send_command(
            endpoint_id,
            "toast",
            params={"title": title, "message": message},
            policy_version=policy_version,
            ttl_seconds=ttl_seconds,
        )

    async def send_command(
        self,
        endpoint_id: str,
        *,
        action: str,
        params: dict[str, Any] | None = None,
        policy_version: int = 1,
        ttl_seconds: int = 120,
    ) -> dict[str, Any]:
        return await self.hub.send_command(
            endpoint_id,
            action,
            params=params,
            policy_version=policy_version,
            ttl_seconds=ttl_seconds,
        )

    async def enforce_endpoint(
        self,
        endpoint: dict[str, Any],
        evaluation: PolicyEvaluation,
        *,
        policy_version: int = 1,
        unlock_until_iso: str = "",
    ) -> dict[str, Any]:
        """Push policy_sync + optional lock_now/unlock_until if endpoint has an active WSS session."""
        ep_id = str(endpoint["id"])
        if not self.hub.is_online(ep_id):
            return {"ok": True, "online": False, "skipped": True}

        synced = await self.hub.push_policy_sync(ep_id)
        out: dict[str, Any] = {"ok": synced, "online": True, "policy_synced": synced}
        if evaluation.effective_mode in ("locked", "sleep", "quota_exceeded"):
            out["command"] = await self.lock_now(
                ep_id,
                reason=evaluation.reason_vi,
                policy_version=policy_version,
            )
        elif unlock_until_iso:
            out["command"] = await self.unlock_until(
                ep_id,
                until_iso=unlock_until_iso,
                policy_version=policy_version,
            )
        return out
