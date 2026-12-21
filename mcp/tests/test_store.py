import json
import sqlite3
from pathlib import Path

import pytest
from monika_mcp.store import MonikaStore


def cache(path: Path):
    db = sqlite3.connect(path)
    db.executescript(
        "CREATE TABLE dek(rel TEXT PRIMARY KEY, dek_hex TEXT); CREATE TABLE tag(rel TEXT PRIMARY KEY,last_change INTEGER);"
    )
    return db


def test_rooms_report_file_and_key_availability(tmp_path):
    user = tmp_path / "user"
    room = user / "chat_data" / "chatLogs_1.edb"
    room.parent.mkdir(parents=True)
    room.write_bytes(b"synthetic")
    db = cache(tmp_path / "cache.db")
    db.execute("INSERT INTO dek VALUES(?,?)", ("chat_data\\chatLogs_1.edb", "00" * 32))
    db.execute("INSERT INTO tag VALUES(?,?)", ("chat_data\\chatLogs_1.edb", 123))
    db.commit()
    db.close()
    assert MonikaStore(tmp_path / "cache.db", user).rooms()[0].available is True


def test_room_id_cannot_escape_user_dir(tmp_path):
    db = cache(tmp_path / "cache.db")
    db.close()
    with pytest.raises(ValueError):
        MonikaStore(tmp_path / "cache.db", tmp_path).messages_after("chat_data\\..\\secret.edb", 0)


def test_status_discloses_both_account_ids_only_when_signed_in(tmp_path):
    db = cache(tmp_path / "cache.db")
    db.execute(
        "CREATE TABLE session(id INTEGER PRIMARY KEY, state TEXT, profile_id TEXT, "
        "hashed_talk_user_id TEXT, observed_at INTEGER)"
    )
    db.execute(
        "INSERT INTO session VALUES(1,?,?,?,?)",
        ("signed_in", "a" * 40, "b" * 32, 123),
    )
    db.commit()
    db.close()

    status = MonikaStore(tmp_path / "cache.db", tmp_path).status()
    assert status.account == {"profile_id": "a" * 40, "hashed_talk_user_id": "b" * 32}
    assert status.observed_at == 123


def test_status_hides_stale_account_when_signed_out(tmp_path):
    db = cache(tmp_path / "cache.db")
    db.execute(
        "CREATE TABLE session(id INTEGER PRIMARY KEY, state TEXT, profile_id TEXT, "
        "hashed_talk_user_id TEXT, observed_at INTEGER)"
    )
    db.execute("INSERT INTO session VALUES(1,?,?,?,?)", ("signed_out", "a" * 40, "b" * 32, 123))
    db.commit()
    db.close()

    status = MonikaStore(tmp_path / "cache.db", tmp_path).status()
    assert status.session == "signed_out"
    assert status.account is None


def test_status_supports_cache_created_before_session_tracking(tmp_path):
    db = cache(tmp_path / "cache.db")
    db.close()

    status = MonikaStore(tmp_path / "cache.db", tmp_path).status()
    assert status.session == "unknown"
    assert status.account is None


def test_reads_and_checks_encrypted_message_rows(tmp_path):
    from sqlcipher3 import dbapi2 as sqlcipher

    user = tmp_path / "user"
    room = user / "chat_data" / "chatLogs_2.edb"
    room.parent.mkdir(parents=True)
    key = "12" * 32
    encrypted = sqlcipher.connect(room)
    encrypted.execute(f"PRAGMA key=\"x'{key}'\"")
    encrypted.execute("CREATE TABLE chatLog(id INTEGER, send_at INTEGER, message TEXT, attachment BLOB)")
    encrypted.executemany("INSERT INTO chatLog VALUES(?,?,?,?)", [(1, 100, "old", b"a"), (2, 200, "new", b"b")])
    encrypted.commit()
    encrypted.close()

    db = cache(tmp_path / "cache.db")
    db.execute("INSERT INTO dek VALUES(?,?)", ("chat_data\\chatLogs_2.edb", key))
    db.commit()
    db.close()
    store = MonikaStore(tmp_path / "cache.db", user)
    assert store.messages_after("chat_data\\chatLogs_2.edb", 100)[0]["message"] == "new"
    assert store.messages_after("chat_data\\chatLogs_2.edb", 100)[0]["attachment"] == {"encoding": "hex", "data": "62"}
    assert store.find_rooms()["rooms"][0]["preview"] == "new"
    assert store.search_messages("new", 100)["messages"] == [
        dict(time=200, room_id="2", author_id=None, type=1, message="new")
    ]
    assert store.has_new_messages("chat_data\\chatLogs_2.edb", 100) == {"has_new": True, "count": 1, "latest_time": 200}


def test_reads_kakaotalk_qt_client_layout(tmp_path):
    """KakaoTalkUI 26.x stores rows in chatLogs(logId, sendAt, ...)."""
    from sqlcipher3 import dbapi2 as sqlcipher

    user = tmp_path / "user"
    room = user / "chat_data" / "chatLogs_3.edb"
    room.parent.mkdir(parents=True)
    key = "34" * 32
    encrypted = sqlcipher.connect(room)
    encrypted.execute(f"PRAGMA key=\"x'{key}'\"")
    encrypted.execute("CREATE TABLE chatLogs(logId INTEGER, authorId INTEGER, sendAt INTEGER, message TEXT)")
    encrypted.execute("CREATE TABLE chatLogMeta(logId INTEGER, content TEXT)")
    encrypted.executemany(
        "INSERT INTO chatLogs VALUES(?,?,?,?)", [(2, 1, 300, "b"), (1, 1, 300, "a"), (3, 1, 100, "old")]
    )
    encrypted.commit()
    encrypted.close()

    db = cache(tmp_path / "cache.db")
    db.execute("INSERT INTO dek VALUES(?,?)", ("chat_data\\chatLogs_3.edb", key))
    db.commit()
    db.close()
    store = MonikaStore(tmp_path / "cache.db", user)
    assert [r["message"] for r in store.messages_after("chat_data\\chatLogs_3.edb", 100)] == ["a", "b"]
    result = store.search_messages("", 100)
    assert [m["message"] for m in result["messages"]] == ["a", "b"]
    assert result["rooms"] == [dict(id="3", name=None, count=2, last=300)]
    assert store.has_new_messages("chat_data\\chatLogs_3.edb", 100) == {"has_new": True, "count": 2, "latest_time": 300}


@pytest.fixture
def directory(tmp_path):
    from sqlcipher3 import dbapi2 as sqlcipher

    root = tmp_path / "chat_data"
    root.mkdir()
    keys = cache(tmp_path / "cache.db")

    def create(name, script, bad=False):
        key = "56" * 32
        db = sqlcipher.connect(root / (name + ".edb"))
        db.execute(f"PRAGMA key=\"x'{key}'\"")
        db.executescript(script)
        db.close()
        keys.execute("INSERT INTO dek VALUES(?,?)", ("chat_data\\" + name + ".edb", "00" * 32 if bad else key))
        keys.commit()

    create(
        "chatListInfo",
        """
    CREATE TABLE chatRoomList(chatId, type, chatRoomTitle, linkId, directChatMemberId);
    INSERT INTO chatRoomList VALUES(1,'MultiChat','First',7,NULL),(2,'MultiChat','',7,NULL),(3,'OpenChat','',7,NULL),
    (4,'DirectChat','',NULL,8),(5,'DirectChat','',NULL,NULL),(6,'MultiChat','Locked',NULL,NULL);
    CREATE TABLE chatMetas(chatId,type,content);
    INSERT INTO chatMetas VALUES(1,3,'Ignored'),(2,3,'Group');
    CREATE TABLE chatMembers(chatId,userId,isActive);
    INSERT INTO chatMembers VALUES(1,9,1),(1,8,1),(1,7,0),(2,9,1),(3,5,1),(4,9,1),(5,9,1),(5,8,1),(6,9,1),(6,8,1);
    """,
    )
    create("openLinkListInfo", "CREATE TABLE openLinkList(linkId,linkName); INSERT INTO openLinkList VALUES(7,'Open');")
    for i in (1, 2, 3, 4, 12345678901234567, 5, 6, 7):
        create(
            f"chatLogs_{i}",
            f"""
        CREATE TABLE chatLogs(logId INTEGER,authorId INTEGER,type INTEGER,sendAt INTEGER,message TEXT,attachement TEXT);
        INSERT INTO chatLogs VALUES
        (1,8,0,1,'{{"members":[{{"userId":8,"nickName":"Guest"}},{{"userId":7,"nickName":"Gone"}}]}}',NULL),
        (2,9,1,{3 if i == 1 else 2},'abc %_ def','{{"name":"report.pdf"}}'),
        (3,8,71,{3 if i == 1 else 2},'abc','{{"text":"def"}}'),
        (4,8,72,{3 if i == 1 else 2},'','{{"text":"\\u0064ef"}}'),
        (5,8,100,{3 if i == 1 else 2},'','{{"text":"def"}}'),
        (6,8,16384,3,'abc def',NULL),
        (7,8,1,4,'{"x" * 70}',NULL);
        """,
            bad=i in (5, 6, 7),
        )
    keys.close()
    return MonikaStore(tmp_path / "cache.db", tmp_path)


def edit(store, name, script):
    from sqlcipher3 import dbapi2 as sqlcipher

    key, path = store._key_and_path(f"chat_data\\{name}.edb")
    db = sqlcipher.connect(path)
    db.execute(f"PRAGMA key=\"x'{key}'\"")
    db.executescript(script)
    db.close()


def test_find_rooms(directory):
    result = directory.find_rooms(after=1)
    assert result["unreadable"] == 3
    assert [r["name"] for r in result["rooms"]] == ["First", None, "Group", "Open", "Guest"]
    assert result["rooms"][1]["preview"] == "x" * 60
    assert result["rooms"][0] == dict(id="1", name="First", type="MultiChat", new=5, last=4)
    assert directory.find_rooms(after=4)["rooms"] == []
    assert directory.find_rooms("lock")["rooms"][0]["readable"] is False
    matches = directory.find_rooms("ues")
    assert matches["unnamed"] == 1
    assert [(r["id"], r["name"], r.get("readable", True)) for r in matches["rooms"]] == [
        ("1", "First", True),
        ("4", "Guest", True),
        ("5", "Guest", False),
        ("6", "Locked", False),
    ]
    assert directory.find_rooms("gone")["rooms"] == []


def test_preview_skips_deleted_messages_and_reads_templates(directory):
    text = "notice " + "a" * 150
    script = f"INSERT INTO chatLogs VALUES(8,8,71,6,'','{json.dumps({'text': text})}'),(9,8,16385,7,'Y2lwaGVy',NULL);"
    edit(directory, "chatLogs_12345678901234567", script)
    (room,) = directory.find_rooms(after=5)["rooms"]
    assert room == dict(id="12345678901234567", name=None, type=None, last=6, new=1, preview=text[:60])
    assert directory.search_messages("notice", 5)["messages"][0]["attachment"] == text[:120]


def test_half_a_surrogate_pair_does_not_break_a_room_or_the_reply(directory):
    notice = '{"members":[{"userId":8,"nickName":"\\ud800 Guest"}]}'
    rows = f"""(8,8,71,6,'','{{"text":"\\ud800 notice"}}'),(9,8,0,7,'{notice}',NULL)"""
    edit(directory, "chatLogs_4", f"INSERT INTO chatLogs VALUES{rows};")
    found = directory.search_messages("notice", 5)
    assert [m["attachment"] for m in found["messages"]] == ["? notice"]
    assert found["rooms"][0]["name"] == "? Guest"
    json.dumps([found, directory.find_rooms()], ensure_ascii=False).encode()


def test_a_failing_room_adds_no_messages(directory):
    rows = "".join(f"(8,8,1,{5 + i},{body},NULL)," for i, body in enumerate(["'fine'", "CAST(x'ff' AS TEXT)"]))
    edit(directory, "chatLogs_2", f"INSERT INTO chatLogs VALUES{rows[:-1]};")
    result = directory.search_messages("", 0)
    assert result["unreadable"] == 4
    assert "2" not in {m["room_id"] for m in result["messages"]} | {r["id"] for r in result["rooms"]}


def test_names_from_nicknames_are_recent_and_short():
    from monika_mcp.store import Directory

    users = {str(n) for n in range(10, 18)}
    names = Directory({}, {}, {"1": users | {"9"}}, "9")
    for sent, prefix in ((20, "new"), (10, "old")):
        notice = {"members": [{"userId": int(user), "nickName": prefix + user} for user in users | {"9"}]}
        names.learn([(sent, json.dumps(notice)), (sent, "not JSON")])
    assert names.name("1") == "new10, new11, new12, new13, new14 +3"
    assert len(names.aliases("1")) == 8


def test_search(directory):
    page = directory.search_messages("abc def", 1, limit=3)
    assert page["unreadable"] == 3
    assert [(r["id"], r["count"], r["last"]) for r in page["rooms"]][0] == ("1", 2, 3)
    assert all(r["count"] == 2 and r["last"] == 2 for r in page["rooms"][1:])
    assert page["messages"][0]["me"]
    assert page["messages"][0]["attachment"] == "report.pdf"
    assert "me" not in page["messages"][1]
    assert page["messages"][1]["attachment"] == "def"
    rows = page["messages"][:]
    while page["truncated"]:
        page = directory.search_messages("abc def", 1, limit=3, cursor=page["cursor"])
        assert len(page["rooms"]) == 5
        rows.extend(page["messages"])
    assert len(rows) == 10
    assert rows == directory.search_messages("abc def", 1)["messages"]
    assert [m["time"] for m in rows] == [2] * 8 + [3] * 2
    assert len(directory.search_messages("%_", 1)["messages"]) == 5
    assert directory.search_messages("text", 1)["messages"] == []
    rid = "12345678901234567"
    assert [m["type"] for m in directory.search_messages("def", 1, rid)["messages"]] == [1, 71, 72, 100]
    assert len(directory.search_messages("", 1, rid)["messages"]) == 5
    assert directory.messages_after(rid, 3)[0]["sendAt"] == 4
    with pytest.raises(ValueError, match="unknown room_id"):
        directory.search_messages("", 0, "404")
    for invalid in ("..", "１２", "²", "12\n"):
        with pytest.raises(ValueError):
            directory.messages_after(invalid, 0)
        with pytest.raises(ValueError):
            directory.search_messages("", 0, invalid)


@pytest.mark.anyio
async def test_server_errors(directory, monkeypatch):
    from monika_mcp.server import make_server

    from mcp import Client

    monkeypatch.setenv("MONIKA_MCP_ISSUER_URL", "http://localhost/")
    async with Client(make_server(directory)) as client:
        for rid in ("..", "6"):
            reply = await client.call_tool("read_chatroom", {"room_id": rid})
            assert reply.is_error
            reason = reply.content[0].text
            assert ("invalid room_id" in reason) == (rid == "..")
            assert "not a database" not in reason and "00" * 32 not in reason
        for tool, args in [("search_messages", {"text": "", "after": 0}), ("find_rooms", {})]:
            reply = await client.call_tool(tool, args)
            assert not reply.is_error and (reply.structured_content or json.loads(reply.content[0].text))["rooms"]


def test_room_cap(directory, monkeypatch):
    from monika_mcp.store import Room

    monkeypatch.setattr(directory, "rooms", lambda: [Room(f"chat_data\\chatLogs_{i}.edb", True) for i in range(201)])
    open_db = directory._room_db
    monkeypatch.setattr(directory, "_room_db", lambda path: open_db("1" if "chatLogs_" in path else path))
    result = directory.find_rooms()
    assert result["truncated"] and len(result["rooms"]) == 200


def test_partial_metadata_and_ambiguous_identity(directory):
    from monika_mcp.store import attachment_text

    script = "DROP TABLE chatRoomList; INSERT INTO chatMembers VALUES(2,8,1),(4,8,1);"
    edit(directory, "chatListInfo", script + "ALTER TABLE chatMembers DROP COLUMN isActive;")
    result = directory.search_messages("abc", 0, "2")
    assert result["rooms"][0]["name"] == "Group"
    assert all("me" not in m for m in result["messages"])
    assert attachment_text(json.dumps({"reply": "body", "name": "a"}), "body") == "a"
    with pytest.raises(ValueError, match="invalid cursor"):
        directory.search_messages("", 0, cursor="bad")
