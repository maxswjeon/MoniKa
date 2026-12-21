from __future__ import annotations

import json
import re
import sqlite3
from collections import defaultdict
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Any

from sqlcipher3 import dbapi2 as sqlcipher

CHAT_PREFIX = "chat_data\\"
IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def json_value(value: Any) -> Any:
    """Keep database values JSON-safe without guessing how BLOBs are encoded."""
    if isinstance(value, bytes):
        return {"encoding": "hex", "data": value.hex()}
    return value


@dataclass(frozen=True)
class Room:
    id: str
    available: bool
    last_change: int | None = None


@dataclass(frozen=True)
class InstanceStatus:
    session: str
    unlocked: bool
    available_rooms: int
    account: dict[str, str] | None
    observed_at: int | None


class StoreError(Exception):
    """A caller-safe diagnostic."""


class InvalidArgument(StoreError, ValueError):
    pass


ROOM_FILE = re.compile(r"chat_data\\chatLogs_([0-9]+)\.edb")
READ_ERRORS = (StoreError, sqlite3.DatabaseError, sqlcipher.DatabaseError, OSError)


def json_nodes(value):
    yield value
    if isinstance(value, (dict, list)):
        for child in value.values() if isinstance(value, dict) else value:
            yield from json_nodes(child)


def attachment_text(raw, body):
    if not raw:
        return ""
    try:
        values = (v for v in json_nodes(json.loads(raw)) if isinstance(v, str) and v and v not in body)
        return " ".join(dict.fromkeys(values))[:120]
    except (TypeError, ValueError, RecursionError):
        return raw[:120] if isinstance(raw, str) and raw not in body else ""


def collect_names(db, table, time, names):
    for (raw,) in db.execute(f'SELECT message FROM "{table}" WHERE type=0 ORDER BY "{time}"'):
        try:
            for node in json_nodes(json.loads(raw)):
                if isinstance(node, dict) and "userId" in node and isinstance(node.get("nickName"), str):
                    names[str(node["userId"])] = node["nickName"]
        except (TypeError, ValueError, RecursionError):
            continue


class MonikaStore:
    """Read-only view of MoniKa's key cache and KakaoTalk databases.

    DEKs are intentionally private to this class and are never included in MCP
    responses or exceptions.
    """

    def __init__(self, cache_db: Path, user_dir: Path):
        self.cache_db = cache_db
        self.user_dir = user_dir.resolve()

    def _cache(self) -> sqlite3.Connection:
        return sqlite3.connect(f"file:{self.cache_db.as_posix()}?mode=ro", uri=True)

    def rooms(self) -> list[Room]:
        tags: dict[str, int] = {}
        keys: set[str] = set()
        with closing(self._cache()) as db:
            keys = {str(r[0]) for r in db.execute("SELECT rel FROM dek")}
            tags = {str(r[0]): int(r[1]) for r in db.execute("SELECT rel,last_change FROM tag") if r[1] is not None}
        disk = set()
        root = self.user_dir / "chat_data"
        if root.is_dir():
            disk = {str(p.relative_to(self.user_dir)).replace("/", "\\") for p in root.rglob("*.edb")}
        ids = sorted(disk | {p for p in keys | tags.keys() if p.lower().startswith(CHAT_PREFIX)})
        return [Room(p, p in keys and p in disk, tags.get(p)) for p in ids]

    def status(self) -> InstanceStatus:
        rooms = self.rooms()
        available_rooms = sum(room.available for room in rooms)
        state = "unknown"
        profile_id = ""
        hashed_talk_user_id = ""
        observed_at = None
        with closing(self._cache()) as db:
            table = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='session'").fetchone()
            row = (
                db.execute("SELECT state,profile_id,hashed_talk_user_id,observed_at FROM session WHERE id=1").fetchone()
                if table
                else None
            )
        if row:
            state, profile_id, hashed_talk_user_id, observed_at = row
        account = None
        if state == "signed_in":
            account = {"profile_id": str(profile_id)}
            if hashed_talk_user_id:
                account["hashed_talk_user_id"] = str(hashed_talk_user_id)
        return InstanceStatus(str(state), bool(available_rooms), available_rooms, account, observed_at)

    def _key_and_path(self, room_id: str) -> tuple[str, Path]:
        if re.fullmatch("[0-9]+", room_id):
            room_id = f"{CHAT_PREFIX}chatLogs_{room_id}.edb"
        # PureWindowsPath also rejects POSIX tricks consistently on Windows.
        rel = PureWindowsPath(room_id)
        if rel.is_absolute() or ".." in rel.parts or not room_id.lower().startswith(CHAT_PREFIX):
            raise InvalidArgument("invalid room_id")
        with closing(self._cache()) as db:
            row = db.execute("SELECT dek_hex FROM dek WHERE rel=?", (room_id,)).fetchone()
        if not row:
            raise StoreError("chatroom is locked")
        path = (self.user_dir / Path(*rel.parts)).resolve()
        if self.user_dir not in path.parents or not path.is_file():
            raise StoreError("chatroom database is unavailable")
        return str(row[0]), path

    @staticmethod
    def _message_layout(db: Any) -> tuple[str, str, str | None]:
        tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        preferred = [t for t in tables if t.lower() in {"chatlog", "chatlogs", "chatloghistory"}]
        for table in preferred + tables:
            if not IDENTIFIER.fullmatch(table):
                continue
            columns = [r[1] for r in db.execute(f'PRAGMA table_info("{table}")')]
            time_col = next((c for c in ("send_at", "sendAt", "created_at", "timestamp", "time") if c in columns), None)
            id_col = next((c for c in ("id", "logId", "log_id") if c in columns), None)
            if time_col:
                return table, time_col, id_col
        raise StoreError("no supported message table/timestamp column found")

    def _room_db(self, room_id: str):
        key, path = self._key_and_path(room_id)
        db = sqlcipher.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
        try:
            db.row_factory = sqlcipher.Row
            db.execute(f"PRAGMA key=\"x'{key}'\"")
            db.execute("PRAGMA cipher_page_size=4096")
            db.execute("PRAGMA query_only=ON")
            db.execute("SELECT count(*) FROM sqlite_master").fetchone()
        except Exception:
            db.close()
            raise
        return db

    def messages_after(self, room_id: str, after: int, limit: int = 100) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        with closing(self._room_db(room_id)) as db:
            table, time_col, id_col = self._message_layout(db)
            order = f'"{time_col}" ASC' + (f', "{id_col}" ASC' if id_col else "")
            rows = db.execute(
                f'SELECT * FROM "{table}" WHERE "{time_col}" > ? ORDER BY {order} LIMIT ?',
                (int(after), limit),
            ).fetchall()
            return [{k: json_value(row[k]) for k in row.keys()} for row in rows]

    def has_new_messages(self, room_id: str, after: int) -> dict[str, Any]:
        with closing(self._room_db(room_id)) as db:
            table, time_col, _ = self._message_layout(db)
            row = db.execute(
                f'SELECT COUNT(*), MAX("{time_col}") FROM "{table}" WHERE "{time_col}" > ?', (int(after),)
            ).fetchone()
            return {"has_new": bool(row[0]), "count": int(row[0]), "latest_time": row[1]}

    def _metadata(self):
        def rows(file, table, fields):
            try:
                with closing(self._room_db(CHAT_PREFIX + file + ".edb")) as db:
                    columns = {r[1] for r in db.execute(f"PRAGMA table_info({table})")}
                    selected = ", ".join(c for c in fields.split() if c in columns)
                    if selected:
                        for row in db.execute(f"SELECT {selected} FROM {table}"):
                            yield dict(row)
            except READ_ERRORS:
                return

        links = {
            str(r["linkId"]): r.get("linkName")
            for r in rows("openLinkListInfo", "openLinkList", "linkId linkName")
            if "linkId" in r
        }
        titles = {
            str(r["chatId"]): r.get("content")
            for r in rows("chatListInfo", "chatMetas", "chatId type content")
            if "chatId" in r and r.get("type") == 3
        }
        info = {}
        members = defaultdict(set)
        for r in rows("chatListInfo", "chatMembers", "chatId userId isActive"):
            if "chatId" in r and "userId" in r and r.get("isActive", 1):
                members[str(r["chatId"])].add(str(r["userId"]))
        common = set.intersection(*members.values()) if members else set()
        me = common.pop() if len(common) == 1 else None
        for r in rows("chatListInfo", "chatRoomList", "chatId type chatRoomTitle linkId directChatMemberId"):
            if "chatId" not in r:
                continue
            rid = str(r["chatId"])
            title = r.get("chatRoomTitle") or titles.get(rid) or links.get(str(r.get("linkId")))
            info[rid] = (title, r.get("type"))
            if r.get("directChatMemberId"):
                members[rid].add(str(r["directChatMemberId"]))
        for rid, title in titles.items():
            info.setdefault(rid, (title, None))
        return info, members, me

    def find_rooms(self, query: str = "", after: int = 0):
        return self._scan(query, after, None, None, 200, "")

    def search_messages(self, text: str, after: int, room_id: str | None = None, limit: int = 100, cursor: str = ""):
        if room_id is not None and not re.fullmatch("[0-9]+", room_id):
            match = ROOM_FILE.fullmatch(room_id)
            if not match:
                raise InvalidArgument("invalid room_id")
            room_id = match[1]
        return self._scan("", after, text, room_id, max(1, min(limit, 500)), cursor)

    def _scan(self, query, after, text, room_id, limit, cursor):
        start = None
        if cursor:
            if not re.fullmatch(r"[0-9]{1,19}:[0-9]{1,19}:-?[0-9]{1,19}", cursor):
                raise InvalidArgument("invalid cursor")
            ts, rid, seq = cursor.split(":")
            start = (int(ts), rid, int(seq))
            if max(start[0], abs(start[2])) >= 2**63:
                raise InvalidArgument("invalid cursor")
        info, members, me = self._metadata()
        names = {}
        summaries = []
        messages = []
        unreadable = 0
        for room in self.rooms():
            match = ROOM_FILE.fullmatch(room.id)
            if not match or (room_id is not None and match[1] != room_id):
                continue
            rid = match[1]
            title, kind = info.get(rid, (None, None))
            summary = {"id": rid, "name": title}
            try:
                if not room.available:
                    raise StoreError("chatroom is locked")
                with closing(self._room_db(room.id)) as db:
                    table, time, _ = self._message_layout(db)
                    cols = {r[1] for r in db.execute(f'PRAGMA table_info("{table}")')}
                    if members and {"type", "message"} <= cols:
                        collect_names(db, table, time, names)
                    if text is None:
                        count, last = db.execute(
                            f'SELECT count(*),max("{time}") FROM "{table}" WHERE "{time}">?', (after,)
                        ).fetchone()
                        if after and not count:
                            continue
                        summary.update(type=kind, last=last)
                        if after:
                            summary["new"] = count
                        if not title and count and "message" in cols:
                            summary["preview"] = (
                                db.execute(
                                    f'SELECT substr(message,1,60) FROM "{table}" WHERE "{time}"=? ORDER BY rowid DESC LIMIT 1',
                                    (last,),
                                ).fetchone()[0]
                                or ""
                            )
                    else:
                        count, last, page = self._matches(db, table, time, cols, rid, text, after, start, limit, me)
                        if not count:
                            continue
                        summary.update(count=count, last=last)
                        messages.extend(page)
                        messages.sort(key=lambda item: item[0])
                        del messages[limit + 1 :]
            except READ_ERRORS:
                unreadable += 1
                if not query or not title or query.casefold() not in title.casefold():
                    continue
                summary.update(type=kind, readable=False, last=None)
            summaries.append(summary)

        rooms = []
        unnamed = 0
        for row in summaries:
            aliases = [names[u] for u in sorted(members[row["id"]]) if u != me and names.get(u)]
            if not row["name"] and aliases:
                row["name"] = ", ".join(aliases)
                row.pop("preview", None)
            if not row["name"]:
                unnamed += 1
            if not query or any(query.casefold() in name.casefold() for name in [row["name"] or "", *aliases]):
                rooms.append(row)
        rooms.sort(key=lambda r: r["last"] or 0, reverse=True)
        result = {"rooms": rooms, "unreadable": unreadable}
        if text is None:
            result.update(rooms=rooms[:limit], truncated=len(rooms) > limit)
            if query:
                result["unnamed"] = unnamed
        else:
            more = len(messages) > limit
            result.update(
                messages=[m for _, m in messages[:limit]],
                truncated=more,
                cursor=":".join(map(str, messages[limit - 1][0])) if more else "",
            )
        return result

    @staticmethod
    def _matches(db, table, time, cols, rid, text, after, start, limit, me):
        author = next((c for c in ("authorId", "author_id") if c in cols), "NULL")
        kind = "type" if "type" in cols else "1"
        attachment = next((c for c in ("attachment", "attachement") if c in cols), "NULL")
        where = f'"{time}">? AND {kind}<16384'
        params = [after]
        for word in text.split():
            where += f" AND (instr(message,?) OR ({kind} IN (71,72,100) AND instr({attachment},?)))"
            params.extend([word, word])
        source = f'FROM "{table}" WHERE {where}'
        count, last = db.execute(f'SELECT count(*),max("{time}") {source}', params).fetchone()
        page = []
        if count:
            # Apply the cursor only to the page, using the same tuple order as the global merge.
            if start:
                source += f' AND ("{time}",?,rowid) > (?,?,?)'
                params.extend([rid, *start])
            sql = f'SELECT "{time}",rowid,{author},{kind},message,{attachment} {source} ORDER BY "{time}",rowid LIMIT ?'
            for ts, seq, user, typ, body, raw in db.execute(sql, [*params, limit + 1]):
                body = body or ""
                item = {
                    "time": ts,
                    "room_id": rid,
                    "author_id": str(user) if user is not None else None,
                    "type": typ,
                    "message": body,
                }
                if me is not None and str(user) == me:
                    item["me"] = True
                extra = attachment_text(raw, body)
                if extra:
                    item["attachment"] = extra
                page.append(((ts, rid, seq), item))
        return count, last, page
