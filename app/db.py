# SPDX-License-Identifier: AGPL-3.0-or-later
"""SQLite WAL + FTS5 persistent store for Family MCP Portal."""

from __future__ import annotations

import contextlib
import datetime as dt
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any, Iterator, Sequence

from app.core.vietnamese import remove_diacritics
from app.security import (
    hash_device_token,
    make_token_preview,
    validate_device_role,
    validate_memory_allowed_members,
    validate_memory_scope,
)

DEFAULT_PACKS = ["vietnam_life", "study_stem", "family_hub", "kids_media"]

MAX_DEVICES = 50
MAX_MEMORIES = 500
MAX_REMINDERS = 200
MAX_SHOPPING_ITEMS = 200

_FTS_TOKEN_RE = re.compile(r"[a-z0-9]+")


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class Database:
    """Thread-safe SQLite repository with Vietnamese FTS5 search."""

    def __init__(self, db_path: Path):
        self.db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._harden_db_permissions()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextlib.contextmanager
    def transaction(self) -> Iterator[sqlite3.Cursor]:
        """Thread-safe shared SQLite transaction context for modular domain stores."""
        with self._lock:
            cur = self._conn.cursor()
            try:
                yield cur
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def _harden_db_permissions(self) -> None:
        if os.name != "posix":
            return
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{self.db_path}{suffix}")
            if p.exists():
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA busy_timeout=5000;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    kind TEXT NOT NULL CHECK(kind IN ('xiaozhi_wss', 'gemini_client', 'mcp_client')),
                    wss_url TEXT DEFAULT '',
                    device_token TEXT NOT NULL UNIQUE,
                    device_token_hash TEXT NOT NULL DEFAULT '',
                    token_preview TEXT NOT NULL DEFAULT '',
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
            self._migrate_device_tokens(cur)
            self._conn.commit()

    def _migrate_device_tokens(self, cur: sqlite3.Cursor) -> None:
        """Add hashed-token columns if upgrading from legacy DB and scrub plaintext tokens."""
        cols = {row["name"] for row in cur.execute("PRAGMA table_info(devices)").fetchall()}
        if "device_token_hash" not in cols:
            cur.execute("ALTER TABLE devices ADD COLUMN device_token_hash TEXT NOT NULL DEFAULT ''")
        if "token_preview" not in cols:
            cur.execute("ALTER TABLE devices ADD COLUMN token_preview TEXT NOT NULL DEFAULT ''")
        if "device_role" not in cols:
            cur.execute("ALTER TABLE devices ADD COLUMN device_role TEXT NOT NULL DEFAULT 'shared'")
        if "memory_scope" not in cols:
            cur.execute("ALTER TABLE devices ADD COLUMN memory_scope TEXT NOT NULL DEFAULT 'all_family'")
        if "memory_allowed_members_json" not in cols:
            cur.execute("ALTER TABLE devices ADD COLUMN memory_allowed_members_json TEXT NOT NULL DEFAULT '[]'")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_devices_token_hash ON devices(device_token_hash)")

        rows = cur.execute(
            "SELECT id, device_token, device_token_hash, token_preview FROM devices"
        ).fetchall()
        for row in rows:
            raw_tok = str(row["device_token"] or "")
            tok_hash = str(row["device_token_hash"] or "")
            preview = str(row["token_preview"] or "")
            if raw_tok and not raw_tok.startswith("sha256:"):
                h = hash_device_token(raw_tok)
                prev = preview or make_token_preview(raw_tok)
                cur.execute(
                    "UPDATE devices SET device_token=?, device_token_hash=?, token_preview=? WHERE id=?",
                    (f"sha256:{h}", h, prev, row["id"]),
                )
            elif raw_tok.startswith("sha256:") and not tok_hash:
                h = raw_tok[len("sha256:") :]
                cur.execute(
                    "UPDATE devices SET device_token_hash=? WHERE id=?",
                    (h, row["id"]),
                )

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
        keys = row.keys()
        role = str(row["device_role"]) if "device_role" in keys and row["device_role"] else "shared"
        kids = bool(row["kids_mode"])
        if kids:
            role = "child"
        raw_scope = str(row["memory_scope"]) if "memory_scope" in keys and row["memory_scope"] else "all_family"
        try:
            mem_scope = validate_memory_scope(raw_scope)
        except ValueError:
            mem_scope = "member_and_shared" if kids else "all_family"
        if kids and mem_scope == "all_family":
            mem_scope = "member_and_shared"
        raw_allowed = str(row["memory_allowed_members_json"]) if "memory_allowed_members_json" in keys and row["memory_allowed_members_json"] else "[]"
        try:
            parsed_allowed = json.loads(raw_allowed)
            allowed_members = list(parsed_allowed) if isinstance(parsed_allowed, list) else []
        except (ValueError, TypeError):
            allowed_members = []
        return {
            "id": row["id"],
            "name": row["name"],
            "kind": row["kind"],
            "wss_url": row["wss_url"],
            "device_token_preview": row["token_preview"],
            "enabled_packs": json.loads(row["enabled_packs_json"]),
            "kids_mode": kids,
            "active_member": row["active_member"],
            "device_role": role,
            "memory_scope": mem_scope,
            "memory_allowed_members": allowed_members,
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
        tok_hash = hash_device_token(token)
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM devices WHERE device_token_hash=?",
                (tok_hash,),
            ).fetchone()
            if not row:
                return None
            stored_hash = str(row["device_token_hash"] or "")
            if not stored_hash or not hmac.compare_digest(stored_hash, tok_hash):
                return None
            return self._row_to_device(row)

    def create_device(
        self,
        name: str,
        kind: str,
        wss_url: str = "",
        enabled_packs: list[str] | None = None,
        kids_mode: bool = False,
        active_member: str = "chung",
        device_role: str = "shared",
        memory_scope: str | None = None,
        memory_allowed_members: list[str] | None = None,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        dev_id = f"dev_{uuid.uuid4().hex[:10]}"
        raw_token = f"fmp_{secrets.token_urlsafe(24)}"
        tok_hash = hash_device_token(raw_token)
        preview = make_token_preview(raw_token)
        packs = enabled_packs if enabled_packs is not None else list(DEFAULT_PACKS)
        role = "child" if kids_mode else validate_device_role(device_role)
        default_scope = "member_and_shared" if kids_mode else "all_family"
        scope = validate_memory_scope(memory_scope if memory_scope is not None else default_scope)
        if kids_mode and scope == "all_family":
            scope = "member_and_shared"
        allowed = validate_memory_allowed_members(memory_allowed_members)
        if scope == "custom" and not allowed:
            allowed = [(active_member.strip().lower() or "chung")]
        with self._lock:
            count = self._conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
            if count >= MAX_DEVICES:
                raise ValueError(f"Đã đạt giới hạn tối đa {MAX_DEVICES} thiết bị.")
            self._conn.execute(
                "INSERT INTO devices(id, name, kind, wss_url, device_token, device_token_hash, token_preview, "
                "enabled_packs_json, kids_mode, active_member, device_role, memory_scope, memory_allowed_members_json, "
                "created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    dev_id,
                    name.strip() or "Thiết bị mới",
                    kind,
                    wss_url.strip(),
                    f"sha256:{tok_hash}",
                    tok_hash,
                    preview,
                    json.dumps(packs),
                    1 if kids_mode else 0,
                    active_member.strip() or "chung",
                    role,
                    scope,
                    json.dumps(allowed),
                    now,
                    now,
                ),
            )
            self._conn.commit()
        dev = self.get_device(dev_id)
        assert dev is not None
        dev["device_token"] = raw_token
        dev["device_token_preview"] = preview
        return dev

    def rotate_device_token(self, device_id: str) -> dict[str, Any] | None:
        raw_token = f"fmp_{secrets.token_urlsafe(24)}"
        tok_hash = hash_device_token(raw_token)
        preview = make_token_preview(raw_token)
        now = utc_now_iso()
        with self._lock:
            cur = self._conn.execute(
                "UPDATE devices SET device_token=?, device_token_hash=?, token_preview=?, updated_at=? WHERE id=?",
                (f"sha256:{tok_hash}", tok_hash, preview, now, device_id),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
        return {
            "device_id": device_id,
            "device_token": raw_token,
            "device_token_preview": preview,
        }

    def update_device(self, device_id: str, **fields: Any) -> dict[str, Any] | None:
        existing = self.get_device(device_id)
        if not existing:
            return None
        name = str(fields.get("name", existing["name"])).strip() or existing["name"]
        wss_url = str(fields.get("wss_url", existing["wss_url"])).strip()
        packs = fields.get("enabled_packs", existing["enabled_packs"])
        kids_mode = bool(fields.get("kids_mode", existing["kids_mode"]))
        active_member = str(fields.get("active_member", existing["active_member"])).strip() or "chung"
        role = "child" if kids_mode else validate_device_role(str(fields.get("device_role", existing.get("device_role", "shared"))))
        raw_scope = fields.get("memory_scope", existing.get("memory_scope", "all_family"))
        scope = validate_memory_scope(str(raw_scope or "all_family"))
        if kids_mode and scope == "all_family":
            scope = "member_and_shared"
        if "memory_allowed_members" in fields and fields["memory_allowed_members"] is not None:
            allowed = validate_memory_allowed_members(fields["memory_allowed_members"])
        else:
            allowed = list(existing.get("memory_allowed_members") or [])
        if scope == "custom" and not allowed:
            allowed = [active_member]
        now = utc_now_iso()
        with self._lock:
            self._conn.execute(
                "UPDATE devices SET name=?, wss_url=?, enabled_packs_json=?, kids_mode=?, "
                "active_member=?, device_role=?, memory_scope=?, memory_allowed_members_json=?, updated_at=? WHERE id=?",
                (
                    name,
                    wss_url,
                    json.dumps(list(packs)),
                    1 if kids_mode else 0,
                    active_member,
                    role,
                    scope,
                    json.dumps(allowed),
                    now,
                    device_id,
                ),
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
                count = self._conn.execute("SELECT COUNT(*) FROM family_memories").fetchone()[0]
                if count >= MAX_MEMORIES:
                    raise ValueError(f"Sổ nhớ gia đình đã đạt giới hạn tối đa {MAX_MEMORIES} mục.")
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

    def _normalize_member_filter(
        self,
        member_tag: str = "",
        allowed_members: Sequence[str] | None = None,
    ) -> list[str] | None:
        """
        Compute the effective member_tag filter list (None = unrestricted all family):
        - If allowed_members is explicitly provided (not None): filter strictly to those tags
          (if empty sequence -> return [] so queries return 0 rows safely).
        - Else if member_tag is non-empty: legacy convenience filter [member_tag, 'chung'].
        - Else: None (all members).
        """
        if allowed_members is not None:
            cleaned: list[str] = []
            for m in allowed_members:
                s = str(m or "").strip().lower()
                if s and s not in cleaned:
                    cleaned.append(s)
            return cleaned
        m_clean = (member_tag or "").strip().lower()
        if m_clean:
            return [m_clean] if m_clean == "chung" else [m_clean, "chung"]
        return None

    def _search_memories_like_locked(
        self, q_norm: str, tags_filter: list[str] | None, limit: int
    ) -> list[sqlite3.Row]:
        like = f"%{_escape_like(q_norm)}%"
        if tags_filter is not None:
            if not tags_filter:
                return []
            return self._conn.execute(
                "SELECT * FROM family_memories WHERE norm_text LIKE ? ESCAPE '\\' "
                "AND member_tag IN (SELECT value FROM json_each(?)) "
                "ORDER BY updated_at DESC LIMIT ?",
                (like, json.dumps(tags_filter), limit),
            ).fetchall()
        return self._conn.execute(
            "SELECT * FROM family_memories WHERE norm_text LIKE ? ESCAPE '\\' "
            "ORDER BY updated_at DESC LIMIT ?",
            (like, limit),
        ).fetchall()

    def search_memories(
        self,
        query: str = "",
        member_tag: str = "",
        limit: int = 12,
        allowed_members: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        q_norm = remove_diacritics(query).strip()
        tags_filter = self._normalize_member_filter(member_tag=member_tag, allowed_members=allowed_members)
        if tags_filter is not None and not tags_filter:
            return []
        safe_limit = max(1, min(int(limit), 100))
        tags_json = json.dumps(tags_filter) if tags_filter is not None else ""
        with self._lock:
            if not q_norm:
                if tags_filter is not None:
                    rows = self._conn.execute(
                        "SELECT * FROM family_memories "
                        "WHERE member_tag IN (SELECT value FROM json_each(?)) "
                        "ORDER BY updated_at DESC LIMIT ?",
                        (tags_json, safe_limit),
                    ).fetchall()
                else:
                    rows = self._conn.execute(
                        "SELECT * FROM family_memories ORDER BY updated_at DESC LIMIT ?", (safe_limit,)
                    ).fetchall()
            else:
                tokens = [t for t in _FTS_TOKEN_RE.findall(q_norm) if len(t) >= 2]
                if not tokens:
                    rows = self._search_memories_like_locked(q_norm, tags_filter, safe_limit)
                else:
                    fts_query = " OR ".join(f'"{t}"*' for t in tokens[:8])
                    try:
                        if tags_filter is not None:
                            rows = self._conn.execute(
                                "SELECT m.* FROM family_memories m "
                                "JOIN family_memories_fts f ON m.id = f.memory_id "
                                "WHERE family_memories_fts MATCH ? "
                                "AND m.member_tag IN (SELECT value FROM json_each(?)) "
                                "ORDER BY bm25(family_memories_fts), m.updated_at DESC LIMIT ?",
                                (fts_query, tags_json, safe_limit),
                            ).fetchall()
                        else:
                            rows = self._conn.execute(
                                "SELECT m.* FROM family_memories m "
                                "JOIN family_memories_fts f ON m.id = f.memory_id "
                                "WHERE family_memories_fts MATCH ? "
                                "ORDER BY bm25(family_memories_fts), m.updated_at DESC LIMIT ?",
                                (fts_query, safe_limit),
                            ).fetchall()
                    except sqlite3.OperationalError:
                        rows = self._search_memories_like_locked(q_norm, tags_filter, safe_limit)
            return [dict(r) for r in rows]

    def delete_memory(self, memory_id: str, allowed_members: Sequence[str] | None = None) -> bool:
        with self._lock:
            if allowed_members is not None:
                members = [str(m).strip().lower() for m in allowed_members if str(m).strip()]
                if not members:
                    return False
                cur = self._conn.execute(
                    "DELETE FROM family_memories WHERE id=? AND member_tag IN (SELECT value FROM json_each(?))",
                    (memory_id, json.dumps(members)),
                )
            else:
                cur = self._conn.execute("DELETE FROM family_memories WHERE id=?", (memory_id,))
            if cur.rowcount > 0:
                self._conn.execute("DELETE FROM family_memories_fts WHERE memory_id=?", (memory_id,))
            self._conn.commit()
            return cur.rowcount > 0

    def list_known_member_tags(self) -> list[str]:
        """Return ordered deduplicated member_tags from defaults, memories, reminders, devices & child_profiles."""
        ordered: list[str] = ["chung", "ba", "me", "ong_ba", "be"]
        seen = set(ordered)
        with self._lock:
            for query_sql in (
                "SELECT DISTINCT member_tag FROM family_memories",
                "SELECT DISTINCT member_tag FROM family_reminders",
                "SELECT DISTINCT active_member FROM devices",
            ):
                for row in self._conn.execute(query_sql).fetchall():
                    tag = str(row[0] or "").strip().lower()
                    if tag and tag not in seen:
                        seen.add(tag)
                        ordered.append(tag)
            has_children_tbl = self._conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='child_profiles'"
            ).fetchone()
            if has_children_tbl:
                for row in self._conn.execute("SELECT slug FROM child_profiles ORDER BY created_at ASC").fetchall():
                    tag = str(row[0] or "").strip().lower()
                    if tag and tag not in seen:
                        seen.add(tag)
                        ordered.append(tag)
        return ordered

    # ----- Reminders -----
    def add_reminder(self, title: str, due_text: str = "", member_tag: str = "chung", repeat_rule: str = "") -> dict[str, Any]:
        rid = f"rem_{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        member = (member_tag or "chung").strip().lower()
        with self._lock:
            count = self._conn.execute("SELECT COUNT(*) FROM family_reminders").fetchone()[0]
            if count >= MAX_REMINDERS:
                raise ValueError(f"Danh sách lời nhắc đã đạt giới hạn tối đa {MAX_REMINDERS} mục.")
            self._conn.execute(
                "INSERT INTO family_reminders(id, member_tag, title, due_text, repeat_rule, done, created_at) "
                "VALUES(?,?,?,?,?,0,?)",
                (rid, member, title.strip(), due_text.strip(), repeat_rule.strip(), now),
            )
            self._conn.commit()
        return {
            "id": rid,
            "member_tag": member,
            "title": title.strip(),
            "due_text": due_text.strip(),
            "repeat_rule": repeat_rule.strip(),
            "done": False,
            "created_at": now,
        }

    def list_reminders(
        self,
        include_done: bool = False,
        member_tag: str = "",
        allowed_members: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        tags_filter = self._normalize_member_filter(member_tag=member_tag, allowed_members=allowed_members)
        if tags_filter is not None and not tags_filter:
            return []
        with self._lock:
            if include_done:
                if tags_filter is not None:
                    rows = self._conn.execute(
                        "SELECT * FROM family_reminders WHERE member_tag IN (SELECT value FROM json_each(?)) "
                        "ORDER BY done ASC, created_at DESC LIMIT 40",
                        (json.dumps(tags_filter),),
                    ).fetchall()
                else:
                    rows = self._conn.execute(
                        "SELECT * FROM family_reminders ORDER BY done ASC, created_at DESC LIMIT 40"
                    ).fetchall()
            else:
                if tags_filter is not None:
                    rows = self._conn.execute(
                        "SELECT * FROM family_reminders WHERE done=0 AND member_tag IN (SELECT value FROM json_each(?)) "
                        "ORDER BY done ASC, created_at DESC LIMIT 40",
                        (json.dumps(tags_filter),),
                    ).fetchall()
                else:
                    rows = self._conn.execute(
                        "SELECT * FROM family_reminders WHERE done=0 ORDER BY done ASC, created_at DESC LIMIT 40"
                    ).fetchall()
            return [dict(r) | {"done": bool(r["done"])} for r in rows]

    def set_reminder_done(
        self,
        reminder_id: str,
        done: bool = True,
        allowed_members: Sequence[str] | None = None,
    ) -> bool:
        with self._lock:
            if allowed_members is not None:
                members = [str(m).strip().lower() for m in allowed_members if str(m).strip()]
                if not members:
                    return False
                cur = self._conn.execute(
                    "UPDATE family_reminders SET done=? WHERE id=? AND member_tag IN (SELECT value FROM json_each(?))",
                    (1 if done else 0, reminder_id, json.dumps(members)),
                )
            else:
                cur = self._conn.execute(
                    "UPDATE family_reminders SET done=? WHERE id=?",
                    (1 if done else 0, reminder_id),
                )
            self._conn.commit()
            return cur.rowcount > 0

    def complete_reminder(
        self,
        reminder_id: str,
        allowed_members: tuple[str, ...] | None = None,
    ) -> bool:
        return self.set_reminder_done(reminder_id, done=True, allowed_members=allowed_members)

    def delete_reminder(self, reminder_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM family_reminders WHERE id=?", (reminder_id,))
            self._conn.commit()
            return cur.rowcount > 0

    # ----- Shopping List -----
    def add_shopping_item(self, item: str, qty: str = "", added_by: str = "chung") -> dict[str, Any]:
        sid = f"shp_{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        member = (added_by or "chung").strip().lower()
        with self._lock:
            count = self._conn.execute("SELECT COUNT(*) FROM shopping_items").fetchone()[0]
            if count >= MAX_SHOPPING_ITEMS:
                raise ValueError(f"Danh sách đi chợ đã đạt giới hạn tối đa {MAX_SHOPPING_ITEMS} mục.")
            self._conn.execute(
                "INSERT INTO shopping_items(id, item, qty, done, added_by, created_at) VALUES(?,?,?,0,?,?)",
                (sid, item.strip(), qty.strip(), member, now),
            )
            self._conn.commit()
        return {"id": sid, "item": item.strip(), "qty": qty.strip(), "done": False, "added_by": member, "created_at": now}

    def list_shopping(self, include_done: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            sql = "SELECT * FROM shopping_items" + ("" if include_done else " WHERE done=0") + " ORDER BY done ASC, created_at DESC LIMIT 50"
            rows = self._conn.execute(sql).fetchall()
            return [dict(r) | {"done": bool(r["done"])} for r in rows]

    def mark_shopping_done(self, item_or_id: str) -> int:
        raw = (item_or_id or "").strip()
        if not raw:
            return 0
        norm = remove_diacritics(raw).strip()
        with self._lock:
            cur = self._conn.execute("UPDATE shopping_items SET done=1 WHERE id=?", (raw,))
            if cur.rowcount > 0:
                self._conn.commit()
                return cur.rowcount
            if len(norm) < 2:
                return 0
            rows = self._conn.execute("SELECT id, item FROM shopping_items WHERE done=0").fetchall()
            matched = [r["id"] for r in rows if norm in remove_diacritics(r["item"])]
            if not matched or len(matched) > 5:
                return 0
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
