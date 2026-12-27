# SPDX-License-Identifier: AGPL-3.0-or-later
"""SQLite WAL + FTS5 persistent store for Family MCP Portal."""

from __future__ import annotations

import datetime as dt
import json
import secrets
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any

from app.core.vietnamese import remove_diacritics

DEFAULT_PACKS = ["vietnam_life", "study_stem", "family_hub", "kids_media"]


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


class Database:
    """Thread-safe SQLite repository with Vietnamese FTS5 search."""

    def __init__(self, db_path: Path):
        self.db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    kind TEXT NOT NULL CHECK(kind IN ('xiaozhi_wss', 'gemini_client', 'mcp_client')),
                    wss_url TEXT DEFAULT '',
                    device_token TEXT NOT NULL UNIQUE,
                    enabled_packs_json TEXT NOT NULL,
                    kids_mode INTEGER NOT NULL DEFAULT 0,
                    active_member TEXT NOT NULL DEFAULT 'chung',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS family_memories (
                    id TEXT PRIMARY KEY,
                    member_tag TEXT NOT NULL DEFAULT 'chung',
                    category TEXT NOT NULL DEFAULT 'general',
                    title TEXT NOT NULL,
                    content TEXT NOT NULL,
                    norm_text TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS family_memories_fts USING fts5(
                    memory_id UNINDEXED,
                    member_tag,
                    title,
                    content,
                    norm_text
                );

                CREATE TABLE IF NOT EXISTS family_reminders (
                    id TEXT PRIMARY KEY,
                    member_tag TEXT NOT NULL DEFAULT 'chung',
                    title TEXT NOT NULL,
                    due_text TEXT NOT NULL DEFAULT '',
                    repeat_rule TEXT NOT NULL DEFAULT '',
                    done INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS shopping_items (
                    id TEXT PRIMARY KEY,
                    item TEXT NOT NULL,
                    qty TEXT NOT NULL DEFAULT '',
                    done INTEGER NOT NULL DEFAULT 0,
                    added_by TEXT NOT NULL DEFAULT 'chung',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS quiz_sessions (
                    device_id TEXT PRIMARY KEY,
                    level INTEGER NOT NULL DEFAULT 1,
                    score INTEGER NOT NULL DEFAULT 0,
                    current_q_json TEXT NOT NULL DEFAULT '{}',
                    lifelines_json TEXT NOT NULL DEFAULT '{"50_50": true}',
                    asked_ids_json TEXT NOT NULL DEFAULT '[]',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS tool_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL DEFAULT 'sandbox',
                    gateway TEXT NOT NULL DEFAULT 'sandbox',
                    tool_name TEXT NOT NULL,
                    ok INTEGER NOT NULL DEFAULT 1,
                    latency_ms INTEGER NOT NULL DEFAULT 0,
                    summary TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    # ----- App Settings -----
    def get_setting(self, key: str, default: str = "") -> str:
        with self._lock:
            row = self._conn.execute("SELECT value FROM app_settings WHERE key=?", (key,)).fetchone()
            return row["value"] if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO app_settings(key, value) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )
            self._conn.commit()

    # ----- Devices -----
    def _row_to_device(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "name": row["name"],
            "kind": row["kind"],
            "wss_url": row["wss_url"],
            "device_token": row["device_token"],
            "enabled_packs": json.loads(row["enabled_packs_json"]),
            "kids_mode": bool(row["kids_mode"]),
            "active_member": row["active_member"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def list_devices(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM devices ORDER BY created_at DESC").fetchall()
            return [self._row_to_device(r) for r in rows]

    def get_device(self, device_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
            return self._row_to_device(row) if row else None

    def get_device_by_token(self, token: str) -> dict[str, Any] | None:
        if not token:
            return None
        with self._lock:
            row = self._conn.execute("SELECT * FROM devices WHERE device_token=?", (token,)).fetchone()
            return self._row_to_device(row) if row else None

    def create_device(
        self,
        name: str,
        kind: str,
        wss_url: str = "",
        enabled_packs: list[str] | None = None,
        kids_mode: bool = False,
        active_member: str = "chung",
    ) -> dict[str, Any]:
        now = utc_now_iso()
        dev_id = f"dev_{uuid.uuid4().hex[:10]}"
        token = f"fmp_{secrets.token_urlsafe(24)}"
        packs = enabled_packs if enabled_packs is not None else list(DEFAULT_PACKS)
        with self._lock:
            self._conn.execute(
                "INSERT INTO devices(id, name, kind, wss_url, device_token, enabled_packs_json, "
                "kids_mode, active_member, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    dev_id,
                    name.strip() or "Thiết bị mới",
                    kind,
                    wss_url.strip(),
                    token,
                    json.dumps(packs),
                    1 if kids_mode else 0,
                    active_member.strip() or "chung",
                    now,
                    now,
                ),
            )
            self._conn.commit()
        return self.get_device(dev_id)  # type: ignore[return-value]

    def update_device(self, device_id: str, **fields: Any) -> dict[str, Any] | None:
        existing = self.get_device(device_id)
        if not existing:
            return None
        name = str(fields.get("name", existing["name"])).strip() or existing["name"]
        wss_url = str(fields.get("wss_url", existing["wss_url"])).strip()
        packs = fields.get("enabled_packs", existing["enabled_packs"])
        kids_mode = bool(fields.get("kids_mode", existing["kids_mode"]))
        active_member = str(fields.get("active_member", existing["active_member"])).strip() or "chung"
        now = utc_now_iso()
        with self._lock:
            self._conn.execute(
                "UPDATE devices SET name=?, wss_url=?, enabled_packs_json=?, kids_mode=?, "
                "active_member=?, updated_at=? WHERE id=?",
                (name, wss_url, json.dumps(list(packs)), 1 if kids_mode else 0, active_member, now, device_id),
            )
            self._conn.commit()
        return self.get_device(device_id)

    def delete_device(self, device_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM devices WHERE id=?", (device_id,))
            self._conn.commit()
            return cur.rowcount > 0

    # ----- Family Memories (SQLite + FTS5 Vietnamese) -----
    def save_memory(self, member_tag: str, title: str, content: str, category: str = "general") -> dict[str, Any]:
        now = utc_now_iso()
        member = (member_tag or "chung").strip().lower()
        clean_title = title.strip()
        clean_content = content.strip()
        norm = remove_diacritics(f"{member} {category} {clean_title} {clean_content}")
        with self._lock:
            existing = self._conn.execute(
                "SELECT id, created_at FROM family_memories WHERE member_tag=? AND lower(title)=lower(?)",
                (member, clean_title),
            ).fetchone()
            if existing:
                mem_id = existing["id"]
                created_at = existing["created_at"]
                self._conn.execute(
                    "UPDATE family_memories SET category=?, content=?, norm_text=?, updated_at=? WHERE id=?",
                    (category, clean_content, norm, now, mem_id),
                )
                self._conn.execute("DELETE FROM family_memories_fts WHERE memory_id=?", (mem_id,))
            else:
                mem_id = f"mem_{uuid.uuid4().hex[:10]}"
                created_at = now
                self._conn.execute(
                    "INSERT INTO family_memories(id, member_tag, category, title, content, norm_text, "
                    "created_at, updated_at) VALUES(?,?,?,?,?,?,?,?)",
                    (mem_id, member, category, clean_title, clean_content, norm, created_at, now),
                )
            self._conn.execute(
                "INSERT INTO family_memories_fts(memory_id, member_tag, title, content, norm_text) VALUES(?,?,?,?,?)",
                (mem_id, member, clean_title, clean_content, norm),
            )
            self._conn.commit()
        return {
            "id": mem_id,
            "member_tag": member,
            "category": category,
            "title": clean_title,
            "content": clean_content,
            "created_at": created_at,
            "updated_at": now,
        }

    def search_memories(
        self, query: str = "", member_tag: str = "", limit: int = 12
    ) -> list[dict[str, Any]]:
        q_norm = remove_diacritics(query)
        m_clean = member_tag.strip().lower()
        with self._lock:
            if not q_norm:
                if m_clean:
                    rows = self._conn.execute(
                        "SELECT * FROM family_memories WHERE member_tag IN (?, 'chung') "
                        "ORDER BY updated_at DESC LIMIT ?",
                        (m_clean, limit),
                    ).fetchall()
                else:
                    rows = self._conn.execute(
                        "SELECT * FROM family_memories ORDER BY updated_at DESC LIMIT ?", (limit,)
                    ).fetchall()
            else:
                tokens = [t for t in q_norm.split() if len(t) >= 2]
                fts_query = " OR ".join(f'"{t}"*' for t in tokens[:8]) if tokens else f'"{q_norm}"*'
                try:
                    if m_clean:
                        rows = self._conn.execute(
                            "SELECT m.* FROM family_memories m "
                            "JOIN family_memories_fts f ON m.id = f.memory_id "
                            "WHERE family_memories_fts MATCH ? AND m.member_tag IN (?, 'chung') "
                            "ORDER BY bm25(family_memories_fts), m.updated_at DESC LIMIT ?",
                            (fts_query, m_clean, limit),
                        ).fetchall()
                    else:
                        rows = self._conn.execute(
                            "SELECT m.* FROM family_memories m "
                            "JOIN family_memories_fts f ON m.id = f.memory_id "
                            "WHERE family_memories_fts MATCH ? "
                            "ORDER BY bm25(family_memories_fts), m.updated_at DESC LIMIT ?",
                            (fts_query, limit),
                        ).fetchall()
                except sqlite3.OperationalError:
                    like = f"%{q_norm}%"
                    rows = self._conn.execute(
                        "SELECT * FROM family_memories WHERE norm_text LIKE ? "
                        "ORDER BY updated_at DESC LIMIT ?",
                        (like, limit),
                    ).fetchall()
            return [dict(r) for r in rows]

    def delete_memory(self, memory_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM family_memories WHERE id=?", (memory_id,))
            self._conn.execute("DELETE FROM family_memories_fts WHERE memory_id=?", (memory_id,))
            self._conn.commit()
            return cur.rowcount > 0

    # ----- Reminders -----
    def add_reminder(self, title: str, due_text: str = "", member_tag: str = "chung", repeat_rule: str = "") -> dict[str, Any]:
        rid = f"rem_{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        with self._lock:
            self._conn.execute(
                "INSERT INTO family_reminders(id, member_tag, title, due_text, repeat_rule, done, created_at) "
                "VALUES(?,?,?,?,?,0,?)",
                (rid, (member_tag or "chung").strip().lower(), title.strip(), due_text.strip(), repeat_rule.strip(), now),
            )
            self._conn.commit()
        return {
            "id": rid,
            "member_tag": (member_tag or "chung").strip().lower(),
            "title": title.strip(),
            "due_text": due_text.strip(),
            "repeat_rule": repeat_rule.strip(),
            "done": False,
            "created_at": now,
        }

    def list_reminders(self, include_done: bool = False, member_tag: str = "") -> list[dict[str, Any]]:
        m = member_tag.strip().lower()
        with self._lock:
            sql = "SELECT * FROM family_reminders WHERE 1=1"
            params: list[Any] = []
            if not include_done:
                sql += " AND done=0"
            if m:
                sql += " AND member_tag IN (?, 'chung')"
                params.append(m)
            sql += " ORDER BY done ASC, created_at DESC LIMIT 40"
            rows = self._conn.execute(sql, params).fetchall()
            return [dict(r) | {"done": bool(r["done"])} for r in rows]

    def set_reminder_done(self, reminder_id: str, done: bool = True) -> bool:
        with self._lock:
            cur = self._conn.execute("UPDATE family_reminders SET done=? WHERE id=?", (1 if done else 0, reminder_id))
            self._conn.commit()
            return cur.rowcount > 0

    def delete_reminder(self, reminder_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM family_reminders WHERE id=?", (reminder_id,))
            self._conn.commit()
            return cur.rowcount > 0

    # ----- Shopping List -----
    def add_shopping_item(self, item: str, qty: str = "", added_by: str = "chung") -> dict[str, Any]:
        sid = f"shp_{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        with self._lock:
            self._conn.execute(
                "INSERT INTO shopping_items(id, item, qty, done, added_by, created_at) VALUES(?,?,?,0,?,?)",
                (sid, item.strip(), qty.strip(), (added_by or "chung").strip().lower(), now),
            )
            self._conn.commit()
        return {"id": sid, "item": item.strip(), "qty": qty.strip(), "done": False, "added_by": added_by, "created_at": now}

    def list_shopping(self, include_done: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            sql = "SELECT * FROM shopping_items" + ("" if include_done else " WHERE done=0") + " ORDER BY done ASC, created_at DESC LIMIT 50"
            rows = self._conn.execute(sql).fetchall()
            return [dict(r) | {"done": bool(r["done"])} for r in rows]

    def mark_shopping_done(self, item_or_id: str) -> int:
        norm = remove_diacritics(item_or_id)
        with self._lock:
            cur = self._conn.execute("UPDATE shopping_items SET done=1 WHERE id=?", (item_or_id,))
            if cur.rowcount > 0:
                self._conn.commit()
                return cur.rowcount
            rows = self._conn.execute("SELECT id, item FROM shopping_items WHERE done=0").fetchall()
            matched = [r["id"] for r in rows if norm and norm in remove_diacritics(r["item"])]
            for sid in matched:
                self._conn.execute("UPDATE shopping_items SET done=1 WHERE id=?", (sid,))
            self._conn.commit()
            return len(matched)

    def delete_shopping_item(self, sid: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM shopping_items WHERE id=?", (sid,))
            self._conn.commit()
            return cur.rowcount > 0

    # ----- Quiz State -----
    def get_quiz_session(self, device_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM quiz_sessions WHERE device_id=?", (device_id,)).fetchone()
            if not row:
                return None
            return {
                "device_id": row["device_id"],
                "level": row["level"],
                "score": row["score"],
                "current_q": json.loads(row["current_q_json"]),
                "lifelines": json.loads(row["lifelines_json"]),
                "asked_ids": json.loads(row["asked_ids_json"]),
                "updated_at": row["updated_at"],
            }

    def save_quiz_session(
        self, device_id: str, level: int, score: int, current_q: dict, lifelines: dict, asked_ids: list[int]
    ) -> None:
        now = utc_now_iso()
        with self._lock:
            self._conn.execute(
                "INSERT INTO quiz_sessions(device_id, level, score, current_q_json, lifelines_json, asked_ids_json, updated_at) "
                "VALUES(?,?,?,?,?,?,?) ON CONFLICT(device_id) DO UPDATE SET "
                "level=excluded.level, score=excluded.score, current_q_json=excluded.current_q_json, "
                "lifelines_json=excluded.lifelines_json, asked_ids_json=excluded.asked_ids_json, updated_at=excluded.updated_at",
                (device_id, level, score, json.dumps(current_q, ensure_ascii=False), json.dumps(lifelines), json.dumps(asked_ids), now),
            )
            self._conn.commit()

    def clear_quiz_session(self, device_id: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM quiz_sessions WHERE device_id=?", (device_id,))
            self._conn.commit()

    # ----- Tool Logs -----
    def log_tool_call(
        self, device_id: str, gateway: str, tool_name: str, ok: bool, latency_ms: int, summary: str
    ) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO tool_logs(device_id, gateway, tool_name, ok, latency_ms, summary, created_at) "
                "VALUES(?,?,?,?,?,?,?)",
                (device_id, gateway, tool_name, 1 if ok else 0, latency_ms, summary[:240], utc_now_iso()),
            )
            # Keep last 500 log rows bounded
            self._conn.execute(
                "DELETE FROM tool_logs WHERE id NOT IN (SELECT id FROM tool_logs ORDER BY id DESC LIMIT 500)"
            )
            self._conn.commit()

    def list_logs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM tool_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) | {"ok": bool(r["ok"])} for r in rows]
