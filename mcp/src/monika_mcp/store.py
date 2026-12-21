from __future__ import annotations

import json
import logging
import re
import sqlite3
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from typing import Any

from sqlcipher3 import dbapi2 as sqlcipher

logger = logging.getLogger(__name__)

CHAT_PREFIX = "chat_data\\"
IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
ROOM_FILE = re.compile(r"chat_data\\chatLogs_([0-9]+)\.edb")
CURSOR = re.compile(r"([0-9]{1,19}):([0-9]{1,19}):(-?[0-9]{1,19})")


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
    """A failure whose message is safe to show to MCP callers."""


class InvalidArgument(StoreError, ValueError):
    pass


READ_ERRORS = (StoreError, sqlite3.DatabaseError, sqlcipher.DatabaseError, OSError)


@dataclass
class Directory:
    """What the local databases reveal about each room's name, by numeric room ID."""

    titles: dict[str, str | None]
    types: dict[str, str | None]
    members: dict[str, set[str]]
    me: str | None
    nicknames: dict[str, tuple[int, str]] = field(default_factory=dict)

    def learn(self, notices: Iterable[tuple[int, str]]) -> None:
        """Keep each participant's latest nickname from (time, body) of join and leave notices."""
        for sent, raw in notices:
            try:
                for node in json_nodes(json.loads(raw)):
                    if isinstance(node, dict) and "userId" in node and isinstance(node.get("nickName"), str):
                        user = str(node["userId"])
                        nickname = encodable(node["nickName"])
                        self.nicknames[user] = max(self.nicknames.get(user, (0, "")), (sent, nickname))
            except (TypeError, ValueError, RecursionError):
                continue  # not every notice is JSON

    def aliases(self, room: str) -> list[str]:
        others = sorted(self.members.get(room, set()) - {self.me})
        return [nickname for user in others if (nickname := self.nicknames.get(user, (0, ""))[1])]

    def name(self, room: str) -> str | None:
        if self.titles.get(room):
            return self.titles[room]
        aliases = self.aliases(room)
        rest = f" +{len(aliases) - 5}" if len(aliases) > 5 else ""
        return ", ".join(aliases[:5]) + rest or None


def room_path(room_id: str) -> str:
    """Accept a room's bare number as well as its database path."""
    return f"{CHAT_PREFIX}chatLogs_{room_id}.edb" if re.fullmatch("[0-9]+", room_id) else room_id


def encodable(text: str) -> str:
    """Replace half surrogate pairs: JSON can escape them, but neither SQLite nor the reply can encode them."""
    return text.encode("utf-8", "replace").decode()


def json_nodes(value: Any) -> Iterator[Any]:
    yield value
    if isinstance(value, (dict, list)):
        for child in value.values() if isinstance(value, dict) else value:
            yield from json_nodes(child)


def attachment_text(raw: Any, body: str = "") -> str:
    """The text values of an attachment that the message body does not already show."""
    if not raw:
        return ""
    try:
        values = (v for v in json_nodes(json.loads(raw)) if isinstance(v, str) and v and v not in body)
        return encodable(" ".join(dict.fromkeys(values)))
    except (TypeError, ValueError, RecursionError):
        return raw if isinstance(raw, str) and raw not in body else ""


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
        room_id = room_path(room_id)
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

    def _directory(self) -> Directory:
        def rows(table: str, required: list[str], optional: list[str], file: str = "chatListInfo") -> list[Any]:
            # Fail open: which of these KakaoTalk fills varies by version, and the messages stay readable without them.
            try:
                with closing(self._room_db(f"{CHAT_PREFIX}{file}.edb")) as db:
                    present = {r[1] for r in db.execute(f"PRAGMA table_info({table})")}
                    columns = required + [c if c in present else "NULL" for c in optional]
                    return db.execute(f"SELECT {', '.join(columns)} FROM {table}").fetchall()
            except READ_ERRORS as exc:
                logger.warning("room details from %s are unavailable: %s", table, type(exc).__name__)
                return []

        links = {str(link): name for link, name in rows("openLinkList", ["linkId", "linkName"], [], "openLinkListInfo")}
        titles = {
            str(chat): title for chat, kind, title in rows("chatMetas", ["chatId", "type", "content"], []) if kind == 3
        }
        members: dict[str, set[str]] = {}
        for chat, user, active in rows("chatMembers", ["chatId", "userId"], ["isActive"]):
            if active != 0:
                members.setdefault(str(chat), set()).add(str(user))
        # The account owner is in the most rooms, but an open chat may list a separate profile instead.
        rooms_of = Counter(user for users in members.values() for user in users)
        most = max(rooms_of.values(), default=0)
        owners = [user for user, count in rooms_of.items() if count == most and count * 2 > len(members)]
        me = owners[0] if len(owners) == 1 else None
        types = {}
        optional = ["type", "chatRoomTitle", "linkId", "directChatMemberId"]
        for chat, kind, title, link, partner in rows("chatRoomList", ["chatId"], optional):
            room = str(chat)
            types[room] = kind
            titles[room] = title or titles.get(room) or links.get(str(link))
            if partner:
                members.setdefault(room, set()).add(str(partner))
        return Directory(titles, types, members, me)

    def _messages(self, db: Any) -> str:
        """A subquery that gives every supported message table the same columns and leaves out deleted messages."""
        table, time_col, id_col = self._message_layout(db)
        present = {r[1] for r in db.execute(f'PRAGMA table_info("{table}")')}

        def column(*names: str, default: str = "NULL") -> str:
            return next((name for name in names if name in present), default)

        if "message" not in present:
            raise StoreError("no message text column found")
        kind = column("type", default="1")
        # Deleted messages have type 16384 and up and hold only ciphertext.
        return (
            f'(SELECT "{time_col}" AS sent, {id_col or "rowid"} AS seq, {column("authorId", "author_id")} AS author, '
            f"{kind} AS type, CAST(message AS TEXT) AS message, {column('attachment', 'attachement')} AS attachment "
            f'FROM "{table}" WHERE {kind} < 16384)'
        )

    def _scan(self, directory: Directory, read: Callable[..., dict | None], path: str | None = None):
        """Run `read` on every chat-log database (or only `path`), collecting nicknames into `directory`.

        Returns the rows `read` produced and the IDs of rooms that could not be read.
        """
        rows, unreadable = [], []
        rooms = [room for room in self.rooms() if ROOM_FILE.fullmatch(room.id) and path in (None, room.id)]
        if path and not rooms:
            raise InvalidArgument("unknown room_id")
        for room in rooms:
            number = ROOM_FILE.fullmatch(room.id)[1]
            if not room.available:
                unreadable.append(number)
                continue
            try:
                with closing(self._room_db(room.id)) as db:
                    messages = self._messages(db)
                    directory.learn(db.execute(f"SELECT sent, message FROM {messages} WHERE type = 0"))
                    row = read(db, number, messages)
            except READ_ERRORS as exc:
                logger.warning("a chatroom is unreadable: %s", type(exc).__name__)
                unreadable.append(number)
                continue
            if row:
                rows.append({"id": number, "name": None, **row})
        return rows, unreadable

    def find_rooms(self, query: str = "", after: int = 0) -> dict[str, Any]:
        directory = self._directory()

        def activity(db, room, messages):
            count, last = db.execute(f"SELECT COUNT(*), MAX(sent) FROM {messages} WHERE sent > ?", (after,)).fetchone()
            if after and not count:
                return None
            row = {"type": directory.types.get(room), "last": last}
            if after:
                row["new"] = count
            if count and not directory.titles.get(room):
                body, attachment = db.execute(
                    f"SELECT message, attachment FROM {messages} ORDER BY sent DESC, seq DESC LIMIT 1"
                ).fetchone()
                row["preview"] = (body or attachment_text(attachment))[:60]
            return row

        rows, unreadable = self._scan(directory, activity)
        wanted = query.casefold()
        if query:
            rows += [
                {"id": room, "name": None, "type": directory.types.get(room), "last": None, "readable": False}
                for room in unreadable
            ]
        rooms = []
        unnamed = 0
        for row in rows:
            row["name"] = directory.name(row["id"])
            if row["name"]:
                row.pop("preview", None)
            else:
                unnamed += row.get("readable", True)
            names = [row["name"] or "", *directory.aliases(row["id"])]
            if any(wanted in name.casefold() for name in names):
                rooms.append(row)
        rooms.sort(key=lambda row: row["last"] or 0, reverse=True)
        result = {"rooms": rooms[:200], "unreadable": len(unreadable), "truncated": len(rooms) > 200}
        if query:
            result["unnamed"] = unnamed
        return result

    def search_messages(
        self, text: str, after: int, room_id: str | None = None, limit: int = 100, cursor: str = ""
    ) -> dict[str, Any]:
        path = None if room_id is None else room_path(room_id)
        if path is not None and not ROOM_FILE.fullmatch(path):
            raise InvalidArgument("invalid room_id")
        start = None
        if cursor:
            match = CURSOR.fullmatch(cursor)
            if not match or max(int(match[1]), abs(int(match[3]))) >= 2**63:
                raise InvalidArgument("invalid cursor")
            start = (int(match[1]), match[2], int(match[3]))
        limit = max(1, min(limit, 500))
        words = text.split()
        # Types 71, 72 and 100 keep their text in the attachment.
        has_word = " AND (instr(message, ?) OR (type IN (71, 72, 100) AND instr(attachment_text(attachment), ?)))"
        where = "sent > ?" + has_word * len(words)
        params = [after, *(word for word in words for _ in range(2))]
        directory = self._directory()
        found: list[tuple[tuple[int, str, int], dict[str, Any]]] = []

        def matches(db, room, messages):
            db.create_function("attachment_text", 1, attachment_text)
            source = f"FROM {messages} WHERE {where}"
            count, last = db.execute(f"SELECT COUNT(*), MAX(sent) {source}", params).fetchone()
            if not count:
                return None
            # The cursor narrows the page only, so room totals stay complete on every page.
            source += " AND (sent, ?, seq) > (?, ?, ?)" if start else ""
            page = db.execute(
                f"SELECT sent, seq, author, type, message, attachment {source} ORDER BY sent, seq LIMIT ?",
                [*params, *([room, *start] if start else []), limit + 1],
            ).fetchall()  # fail before adding anything from this room
            for sent, seq, author, kind, body, raw in page:
                author = None if author is None else str(author)
                item = {"time": sent, "room_id": room, "author_id": author, "type": kind, "message": body or ""}
                if author is not None and author == directory.me:
                    item["me"] = True
                extra = attachment_text(raw, body or "")[:120]
                if extra:
                    item["attachment"] = extra
                found.append(((sent, room, seq), item))
            found.sort(key=lambda entry: entry[0])
            del found[limit + 1 :]
            return {"count": count, "last": last}

        rooms, unreadable = self._scan(directory, matches, path)
        for row in rooms:
            row["name"] = directory.name(row["id"])
        rooms.sort(key=lambda row: row["last"], reverse=True)
        truncated = len(found) > limit
        return {
            "rooms": rooms,
            "unreadable": len(unreadable),
            "messages": [item for _, item in found[:limit]],
            "truncated": truncated,
            "cursor": ":".join(map(str, found[limit - 1][0])) if truncated else "",
        }
