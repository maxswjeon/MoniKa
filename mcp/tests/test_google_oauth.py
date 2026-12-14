import base64
import hashlib
import json
import re
import time
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from monika_mcp import router as router_module
from monika_mcp.google_oauth import GoogleOAuthProvider, verify_google_claims
from monika_mcp.network import transport_security

PUBLIC = "https://router.example.ts.net/mcp"
REDIRECT = "http://localhost:9999/callback"


def _jwt(claims: dict) -> str:
    part = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    return f"e30.{part}.sig"


def _pkce() -> tuple[str, str]:
    verifier = "v" * 64
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def google_env(tmp_path, monkeypatch):
    monkeypatch.setenv("MONIKA_ROUTER_AUTH", "google")
    monkeypatch.setenv("MONIKA_ROUTER_PUBLIC_URL", PUBLIC)
    monkeypatch.setenv("MONIKA_GOOGLE_CLIENT_ID", "gid.apps.googleusercontent.com")
    monkeypatch.setenv("MONIKA_GOOGLE_CLIENT_SECRET", "gsecret")
    monkeypatch.setenv("MONIKA_ALLOWED_EMAILS", "Owner@Example.com")
    monkeypatch.setenv("MONIKA_ROUTER_STATE", str(tmp_path / "oauth.json"))
    signed_in = {"email": "owner@example.com"}
    seen = {}

    def fake_exchange(client_id, client_secret):
        async def exchange(code, verifier, redirect_uri):
            seen.update(code=code, verifier=verifier, redirect_uri=redirect_uri)
            return {"email": signed_in["email"], "email_verified": True}

        return exchange

    monkeypatch.setattr(router_module, "google_exchange", fake_exchange)
    return signed_in, seen, tmp_path / "oauth.json"


async def _sign_in(http: httpx2.AsyncClient, decision: str = "approve") -> tuple[str, dict]:
    reg = await http.post(
        "/register",
        json={"redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none", "client_name": "test"},
    )
    assert reg.status_code == 201, reg.text
    client_id = reg.json()["client_id"]
    verifier, challenge = _pkce()
    auth = await http.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": REDIRECT,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "client-state",
            "resource": PUBLIC,
        },
    )
    assert auth.status_code == 302, auth.text
    google = urlsplit(auth.headers["location"])
    google_query = parse_qs(google.query)
    assert google.netloc == "accounts.google.com"
    assert google_query["client_id"] == ["gid.apps.googleusercontent.com"]
    assert google_query["redirect_uri"] == ["https://router.example.ts.net/oauth/google/callback"]
    assert google_query["code_challenge_method"] == ["S256"]

    back = await http.get("/oauth/google/callback", params={"state": google_query["state"][0], "code": "g-code"})
    if back.status_code == 200:
        # Signed in and allowed: the user must approve this specific client before a code is issued.
        assert client_id in back.text and REDIRECT in back.text
        assert back.headers["x-frame-options"] == "DENY"
        consent_id = re.search(r'name="consent" value="([^"]+)"', back.text).group(1)
        back = await http.post("/oauth/consent", data={"consent": consent_id, "decision": decision})
        assert back.status_code == 303
        replay = await http.post("/oauth/consent", data={"consent": consent_id, "decision": "approve"})
        assert replay.status_code == 400
    else:
        assert back.status_code == 302
    client_back = parse_qs(urlsplit(back.headers["location"]).query)
    return client_id, {"verifier": verifier, "query": client_back}


@pytest.mark.anyio
async def test_google_sign_in_issues_router_tokens(google_env):
    _, seen, state_path = google_env
    # Built as main() runs it: loopback bind behind a TLS proxy on the public host.
    app = router_module.make_router([]).streamable_http_app(transport_security=transport_security("127.0.0.1", PUBLIC))
    async with app.router.lifespan_context(app):
        transport = httpx2.ASGITransport(app=app)
        async with httpx2.AsyncClient(transport=transport, base_url="https://router.example.ts.net") as http:
            prm = (await http.get("/.well-known/oauth-protected-resource/mcp")).json()
            assert prm["resource"] == PUBLIC
            assert prm["authorization_servers"][0].rstrip("/") == "https://router.example.ts.net"
            meta = (await http.get("/.well-known/oauth-authorization-server")).json()
            assert meta["registration_endpoint"] == "https://router.example.ts.net/register"
            assert "none" in meta["token_endpoint_auth_methods_supported"]

            unauthenticated = await http.post("/mcp", json={})
            assert unauthenticated.status_code == 401
            assert "resource_metadata" in unauthenticated.headers["www-authenticate"]

            client_id, result = await _sign_in(http)
            assert result["query"]["state"] == ["client-state"]
            assert seen["code"] == "g-code" and seen["verifier"]

            token = await http.post(
                "/token",
                data={
                    "grant_type": "authorization_code",
                    "code": result["query"]["code"][0],
                    "redirect_uri": REDIRECT,
                    "client_id": client_id,
                    "code_verifier": result["verifier"],
                    "resource": PUBLIC,
                },
            )
            assert token.status_code == 200, token.text
            tokens = token.json()
            assert tokens["scope"] == "monika:read"

            replay = await http.post(
                "/token",
                data={
                    "grant_type": "authorization_code",
                    "code": result["query"]["code"][0],
                    "redirect_uri": REDIRECT,
                    "client_id": client_id,
                    "code_verifier": result["verifier"],
                },
            )
            assert replay.status_code == 400

            init = await http.post(
                "/mcp",
                headers={
                    "Authorization": f"Bearer {tokens['access_token']}",
                    "Accept": "application/json, text/event-stream",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "t", "version": "0"},
                    },
                },
            )
            assert init.status_code == 200, init.text

            refreshed = await http.post(
                "/token",
                data={"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": client_id},
            )
            assert refreshed.status_code == 200, refreshed.text
            reused = await http.post(
                "/token",
                data={"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": client_id},
            )
            assert reused.status_code == 400

    stored = state_path.read_text(encoding="utf-8")
    assert tokens["access_token"] not in stored and tokens["refresh_token"] not in stored
    restarted = GoogleOAuthProvider(
        base_url="https://router.example.ts.net",
        resource_url=PUBLIC,
        google_client_id="gid",
        allowed_emails={"owner@example.com"},
        exchange=None,
        state_path=state_path,
    )
    access = await restarted.load_access_token(refreshed.json()["access_token"])
    assert access is not None and access.subject == "owner@example.com" and access.resource == PUBLIC
    assert await restarted.get_client(client_id) is not None


@pytest.mark.anyio
async def test_disallowed_google_account_is_denied(google_env):
    signed_in, _, _ = google_env
    signed_in["email"] = "someone@else.com"
    app = router_module.make_router([]).streamable_http_app()
    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="https://router.example.ts.net") as http:
        _, result = await _sign_in(http)
    assert result["query"]["error"] == ["access_denied"]
    assert "code" not in result["query"]


@pytest.mark.anyio
async def test_denied_consent_issues_no_code(google_env):
    app = router_module.make_router([]).streamable_http_app()
    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="https://router.example.ts.net") as http:
        _, result = await _sign_in(http, decision="deny")
    assert result["query"]["error"] == ["access_denied"]
    assert "code" not in result["query"]


@pytest.mark.anyio
async def test_consent_page_escapes_client_name(google_env):
    app = router_module.make_router([]).streamable_http_app()
    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="https://router.example.ts.net") as http:
        reg = await http.post(
            "/register",
            json={"redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none", "client_name": "<b>x</b>"},
        )
        _, challenge = _pkce()
        auth = await http.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": reg.json()["client_id"],
                "redirect_uri": REDIRECT,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
        )
        state = parse_qs(urlsplit(auth.headers["location"]).query)["state"][0]
        page = await http.get("/oauth/google/callback", params={"state": state, "code": "g-code"})
    assert "&lt;b&gt;x&lt;/b&gt;" in page.text and "<b>x</b>" not in page.text
    assert "frame-ancestors 'none'" in page.headers["content-security-policy"]


@pytest.mark.anyio
async def test_forged_consent_is_rejected(google_env):
    app = router_module.make_router([]).streamable_http_app()
    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="https://router.example.ts.net") as http:
        response = await http.post("/oauth/consent", data={"consent": "forged", "decision": "approve"})
    assert response.status_code == 400


@pytest.mark.anyio
async def test_removed_account_loses_stored_tokens(tmp_path):
    def provider(emails: set[str]) -> GoogleOAuthProvider:
        return GoogleOAuthProvider(
            base_url="https://router.example.ts.net",
            resource_url=PUBLIC,
            google_client_id="gid",
            allowed_emails=emails,
            exchange=None,
            state_path=tmp_path / "oauth.json",
        )

    first = provider({"owner@example.com", "gone@example.com"})
    kept = first._issue("c", ["monika:read"], PUBLIC, "owner@example.com")
    dropped = first._issue("c", ["monika:read"], PUBLIC, "gone@example.com")

    restarted = provider({"owner@example.com"})
    client = type("C", (), {"client_id": "c"})()
    assert await restarted.load_access_token(kept.access_token) is not None
    assert await restarted.load_refresh_token(client, kept.refresh_token) is not None
    assert await restarted.load_access_token(dropped.access_token) is None
    assert await restarted.load_refresh_token(client, dropped.refresh_token) is None
    # Re-adding the account later does not revive the purged grants.
    readded = provider({"owner@example.com", "gone@example.com"})
    assert await readded.load_access_token(dropped.access_token) is None


@pytest.mark.anyio
async def test_unknown_callback_state_is_rejected(google_env):
    app = router_module.make_router([]).streamable_http_app()
    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="https://router.example.ts.net") as http:
        response = await http.get("/oauth/google/callback", params={"state": "forged", "code": "x"})
    assert response.status_code == 400


def test_google_requires_configuration(monkeypatch):
    monkeypatch.setenv("MONIKA_ROUTER_AUTH", "google")
    monkeypatch.delenv("MONIKA_GOOGLE_CLIENT_ID", raising=False)
    with pytest.raises(RuntimeError):
        router_module.make_router([])


@pytest.mark.parametrize(
    "change, message",
    [
        ({"iss": "https://evil.example"}, "issued"),
        ({"aud": "other"}, "audience"),
        ({"exp": 1}, "expired"),
        ({"email_verified": False}, "verified"),
    ],
)
def test_verify_google_claims_rejects(change, message):
    claims = {"iss": "https://accounts.google.com", "aud": "gid", "exp": time.time() + 60, "email": "a@b.c"}
    claims["email_verified"] = True
    claims.update(change)
    with pytest.raises(ValueError, match=message):
        verify_google_claims(_jwt(claims), "gid")


def test_verify_google_claims_accepts():
    claims = {
        "iss": "accounts.google.com",
        "aud": "gid",
        "exp": time.time() + 60,
        "email": "a@b.c",
        "email_verified": True,
    }
    assert verify_google_claims(_jwt(claims), "gid")["email"] == "a@b.c"


def test_transport_security_allows_public_host():
    settings = transport_security("127.0.0.1", "https://desktop.tail.ts.net/mcp")
    assert "desktop.tail.ts.net" in settings.allowed_hosts
    assert "https://desktop.tail.ts.net" in settings.allowed_origins
    assert "127.0.0.1:*" in settings.allowed_hosts
    assert transport_security("100.64.0.2", None) is None
    ported = transport_security("127.0.0.1", "https://dev.tail.ts.net:10000/mcp")
    assert {"dev.tail.ts.net", "dev.tail.ts.net:*"} <= set(ported.allowed_hosts)
    assert "https://dev.tail.ts.net:10000" in ported.allowed_origins
    assert transport_security("127.0.0.1", "http://localhost:8770/mcp").allowed_hosts == [
        "127.0.0.1:*",
        "localhost:*",
        "[::1]:*",
    ]


def _tokens_env(monkeypatch, token: str) -> None:
    digest = hashlib.sha256(token.encode()).hexdigest()
    entry = {"client_id": "test", "scopes": ["monika:read"], "expires_at": int(time.time()) + 600}
    monkeypatch.setenv("MONIKA_MCP_ISSUER_URL", "http://127.0.0.1:8765/")
    monkeypatch.setenv("MONIKA_MCP_TOKENS_JSON", json.dumps({digest: entry}))


def test_build_uvicorn_server_bounds_graceful_shutdown(monkeypatch):
    import logging

    from monika_mcp.network import GRACEFUL_SHUTDOWN_SECONDS, build_uvicorn_server, drop_shutdown_cancellations
    from monika_mcp.server import make_server

    _tokens_env(monkeypatch, "t")
    server = build_uvicorn_server(make_server(None), "127.0.0.1", 8765, "https://desktop.tail.ts.net:8443/mcp")
    assert server.config.timeout_graceful_shutdown == GRACEFUL_SHUTDOWN_SECONDS <= 5
    assert (server.config.host, server.config.port) == ("127.0.0.1", 8765)
    assert drop_shutdown_cancellations in logging.getLogger("uvicorn.error").filters


def test_drop_shutdown_cancellations_is_narrow():
    import asyncio
    import logging

    from monika_mcp.network import drop_shutdown_cancellations

    def record(exc: BaseException) -> logging.LogRecord:
        return logging.LogRecord(
            "uvicorn.error", logging.ERROR, __file__, 1, "Exception in ASGI application\n", None, (type(exc), exc, None)
        )

    assert not drop_shutdown_cancellations(
        record(asyncio.CancelledError("Task cancelled, timeout graceful shutdown exceeded"))
    )
    assert drop_shutdown_cancellations(record(asyncio.CancelledError()))
    assert drop_shutdown_cancellations(record(RuntimeError("timeout graceful shutdown exceeded")))


@pytest.mark.anyio
async def test_shutdown_with_open_stream_is_quiet(monkeypatch):
    """A client holding the MCP GET stream open (as T3/Claude Code do) must not make a
    stop hang past the graceful timeout, nor log a traceback per cancelled stream."""
    import asyncio
    import logging
    import socket

    from monika_mcp import network
    from monika_mcp.server import make_server

    token = "shutdown-test-token"
    _tokens_env(monkeypatch, token)
    monkeypatch.setattr(network, "GRACEFUL_SHUTDOWN_SECONDS", 0.5)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"http://127.0.0.1:{port}/mcp"
    mcp_server = make_server(None)

    @mcp_server.custom_route("/hang", methods=["GET"])
    async def hang(request):  # stands in for an in-flight call that ignores disconnects
        await asyncio.sleep(60)

    server = network.build_uvicorn_server(mcp_server, "127.0.0.1", port, None)

    records: list[logging.LogRecord] = []
    collector = logging.Handler()
    collector.emit = records.append  # uvicorn loggers do not propagate to caplog
    uvicorn_error = logging.getLogger("uvicorn.error")
    uvicorn_error.addHandler(collector)
    task = asyncio.create_task(server.serve())
    try:
        while not server.started:
            await asyncio.sleep(0.05)
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
        async with httpx2.AsyncClient(headers=headers, timeout=10) as http:
            init = await http.post(
                url,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "t", "version": "0"},
                    },
                },
            )
            session = {"mcp-session-id": init.headers["mcp-session-id"]}
            await http.post(url, headers=session, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
            opened = asyncio.Event()

            async def hold_stream():
                async with http.stream("GET", url, headers={**session, "Accept": "text/event-stream"}) as response:
                    assert response.status_code == 200
                    opened.set()
                    async for _ in response.aiter_bytes():
                        pass

            reader = asyncio.create_task(hold_stream())
            hanging = asyncio.create_task(http.get(f"http://127.0.0.1:{port}/hang"))
            await asyncio.wait_for(opened.wait(), timeout=5)
            await asyncio.sleep(0.2)
            started = asyncio.get_running_loop().time()
            server.should_exit = True
            await asyncio.wait_for(task, timeout=10)
            elapsed = asyncio.get_running_loop().time() - started
            for pending in (reader, hanging):
                pending.cancel()
            await asyncio.gather(reader, hanging, return_exceptions=True)
    finally:
        uvicorn_error.removeHandler(collector)
        server.should_exit = True
        await asyncio.gather(task, return_exceptions=True)

    messages = [r.getMessage() for r in records]
    assert any("timeout graceful shutdown exceeded" in m for m in messages), messages  # tasks were cancelled
    assert not any("Exception in ASGI application" in m for m in messages), messages
    assert elapsed < 5


@pytest.mark.anyio
async def test_unlocked_instances_reports_failures(monkeypatch, caplog):
    import logging

    from monika_mcp.config import Instance

    _tokens_env(monkeypatch, "t")
    monkeypatch.setenv("MONIKA_ROUTER_AUTH", "tokens")

    async def fake_call(instance, tool, arguments):
        if instance.name == "down":
            raise ConnectionError("connection refused")
        return {"session": "signed_in"}

    monkeypatch.setattr(router_module, "call", fake_call)
    router = router_module.make_router(
        [Instance("up", "https://up/mcp", "a"), Instance("down", "https://down/mcp", "b")]
    )
    caplog.set_level(logging.WARNING, logger=router_module.__name__)
    result = await router.call_tool("unlocked_instances", {})
    payload = result.structured_content if hasattr(result, "structured_content") else result
    rows = payload["result"] if isinstance(payload, dict) and "result" in payload else payload
    by_name = {row["name"]: row for row in rows}
    assert by_name["up"]["reachable"] is True and "error" not in by_name["up"]
    assert by_name["down"] == {
        "name": "down",
        "reachable": False,
        "status": None,
        "error": "ConnectionError: connection refused",
    }
    assert any("down" in r.getMessage() and "connection refused" in r.getMessage() for r in caplog.records)
