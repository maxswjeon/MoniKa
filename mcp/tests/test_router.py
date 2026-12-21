import asyncio
import json

import pytest
from monika_mcp import config
from monika_mcp import router as router_module
from monika_mcp.config import Instance

from mcp import Client

DESKTOP = Instance("desktop", "https://desktop.example.ts.net:8443/mcp", "t1")
LAPTOP = Instance("laptop", "https://laptop.example.ts.net:8443/mcp", "t2")


@pytest.fixture
def anyio_backend():
    return "asyncio"


def status(session="signed_in", unlocked=True):
    return {"session": session, "unlocked": unlocked, "available_rooms": int(unlocked), "observed_at": 1}


def rooms(*changes):
    return {
        "result": [
            {"id": f"chat_data\\chatLogs_{i}.edb", "available": True, "last_change": c} for i, c in enumerate(changes)
        ]
    }


@pytest.fixture
def upstream(monkeypatch):
    """Replace the network with a table of (instance, tool) -> value, exception, or awaitable."""
    monkeypatch.setenv("MONIKA_MCP_ISSUER_URL", "http://127.0.0.1:8770/")
    table: dict[tuple[str, str], object] = {}
    calls: list[tuple[str, str]] = []

    async def call(instance, tool, arguments):
        calls.append((instance.name, tool))
        value = table[(instance.name, tool)]
        if callable(value):
            value = await value()
        if isinstance(value, BaseException):
            raise value
        return value

    monkeypatch.setattr(router_module, "call", call)
    return table, calls


async def call_router(tool, arguments):
    async with Client(router_module.make_router([DESKTOP, LAPTOP])) as client:
        result = await client.call_tool(tool, arguments)
    text = " ".join(c.text for c in result.content if c.type == "text")
    if result.is_error:
        return True, text
    return False, result.structured_content if result.structured_content is not None else json.loads(text)


@pytest.mark.anyio
async def test_latest_routes_to_newest_data_even_if_session_report_is_stale(upstream):
    table, calls = upstream
    # The desktop still reports signed_in (stale), but only the laptop's data kept changing.
    table[("desktop", "instance_status")] = status("signed_in")
    table[("desktop", "list_chatrooms")] = rooms(50, 100)
    table[("laptop", "instance_status")] = status("signed_out")
    table[("laptop", "list_chatrooms")] = rooms(90, 200)
    table[("laptop", "check_new_messages")] = {"has_new": True, "count": 2, "latest_time": 199}

    error, reply = await call_router(
        "route", {"instance": "latest", "tool": "check_new_messages", "arguments": {"room_id": "x", "after": 0}}
    )

    assert not error, reply
    assert reply == {
        "instance": "laptop",
        "latest_change": 200,
        "result": {"has_new": True, "count": 2, "latest_time": 199},
    }
    assert ("desktop", "check_new_messages") not in calls


@pytest.mark.anyio
async def test_latest_tie_prefers_signed_in(upstream):
    table, _ = upstream
    table[("desktop", "instance_status")] = status("signed_out")
    table[("desktop", "list_chatrooms")] = rooms(100)
    table[("laptop", "instance_status")] = status("signed_in")
    table[("laptop", "list_chatrooms")] = rooms(100)

    error, reply = await call_router("route", {"instance": "latest", "tool": "instance_status", "arguments": {}})

    assert not error, reply
    assert reply["instance"] == "laptop"


@pytest.mark.anyio
async def test_latest_skips_unreachable_and_reports_causes_when_none_left(upstream, monkeypatch):
    table, _ = upstream
    monkeypatch.setattr(router_module, "PROBE_TIMEOUT", 0.05)
    table[("desktop", "instance_status")] = ExceptionGroup(
        "unhandled errors in a TaskGroup", [ConnectionError("502 Bad Gateway")]
    )

    async def never():
        await asyncio.sleep(1)

    table[("laptop", "instance_status")] = never

    error, text = await call_router("route", {"instance": "latest", "tool": "list_chatrooms", "arguments": {}})

    assert error
    assert "no reachable unlocked instance" in text
    assert "desktop: ConnectionError: 502 Bad Gateway" in text
    assert "laptop: TimeoutError" in text
    assert "ExceptionGroup" not in text


@pytest.mark.anyio
async def test_latest_ignores_locked_instances(upstream):
    table, _ = upstream
    table[("desktop", "instance_status")] = status("signed_in", unlocked=False)
    table[("desktop", "list_chatrooms")] = rooms(500)
    table[("laptop", "instance_status")] = status("signed_out")
    table[("laptop", "list_chatrooms")] = rooms(100)

    error, reply = await call_router("route", {"instance": "latest", "tool": "list_chatrooms", "arguments": {}})

    assert not error, reply
    assert reply["instance"] == "laptop"


@pytest.mark.anyio
async def test_named_route_reports_the_upstream_cause(upstream):
    table, _ = upstream
    table[("desktop", "list_chatrooms")] = ExceptionGroup("unhandled errors in a TaskGroup", [OSError("refused")])

    error, text = await call_router("route", {"instance": "desktop", "tool": "list_chatrooms", "arguments": {}})

    assert error
    assert "desktop: OSError: refused" in text


@pytest.mark.anyio
async def test_named_route_reports_upstream_tool_errors_as_errors(upstream):
    table, _ = upstream
    table[("desktop", "read_chatroom")] = router_module.ToolError("Error executing tool read_chatroom")

    error, text = await call_router(
        "route", {"instance": "desktop", "tool": "read_chatroom", "arguments": {"room_id": "x"}}
    )

    assert error
    assert "desktop: Error executing tool read_chatroom" in text


@pytest.mark.anyio
async def test_route_rejects_unknown_instance_and_tool_with_a_reason(upstream):
    error, text = await call_router("route", {"instance": "tablet", "tool": "list_chatrooms", "arguments": {}})
    assert error and "unknown instance 'tablet'" in text

    error, text = await call_router("route", {"instance": "desktop", "tool": "send_message", "arguments": {}})
    assert error and "'send_message' is not routable" in text
    assert all(name in text for name in router_module.ROUTABLE)


@pytest.mark.anyio
async def test_unlocked_instances_reports_freshness_and_causes(upstream):
    table, _ = upstream
    table[("desktop", "instance_status")] = status("signed_out")
    table[("desktop", "list_chatrooms")] = rooms(100, None)
    table[("laptop", "instance_status")] = ExceptionGroup("unhandled errors in a TaskGroup", [OSError("refused")])

    error, reply = await call_router("unlocked_instances", {})

    assert not error, reply
    listing = reply["result"] if isinstance(reply, dict) else reply
    assert listing[0] == {"name": "desktop", "reachable": True, "status": status("signed_out"), "latest_change": 100}
    assert listing[1]["reachable"] is False
    assert listing[1]["error"] == "OSError: refused"


def test_latest_is_a_reserved_instance_name(tmp_path, monkeypatch):
    path = tmp_path / "instances.json"
    path.write_text(json.dumps({"instances": [{"name": "latest", "url": "https://x.example/mcp", "token": "t"}]}))
    monkeypatch.setenv("MONIKA_MCP_INSTANCES", str(path))
    with pytest.raises(ValueError, match="reserved"):
        config.instance_config()


@pytest.mark.anyio
async def test_search_results_stay_on_one_line(upstream):
    table, _ = upstream
    async with Client(router_module.make_router([DESKTOP])) as client:
        for tool in ("find_rooms", "search_messages"):
            data = {"rooms": [{"id": "12345678901234567", "name": "한글"}]}
            table["desktop", tool] = data
            result = await client.call_tool("route", {"instance": "desktop", "tool": tool, "arguments": {}})
            assert result.content[0].text == json.dumps(data, ensure_ascii=False, separators=(",", ":"))


@pytest.mark.anyio
async def test_calls_use_a_30_second_http_timeout(monkeypatch):
    from mcp.server import MCPServer

    server = MCPServer("upstream")

    @server.tool()
    async def find_rooms() -> dict:
        return {"rooms": []}

    def transport(url, http_client):
        assert http_client.timeout.read == 30
        return server

    monkeypatch.setattr(router_module, "streamable_http_client", transport)
    assert await router_module.call(DESKTOP, "find_rooms", {}) == {"rooms": []}
