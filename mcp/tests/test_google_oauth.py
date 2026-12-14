import base64
import hashlib
import json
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


async def _sign_in(http: httpx2.AsyncClient) -> tuple[str, dict]:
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


def test_serve_bounds_graceful_shutdown(monkeypatch):
    import uvicorn
    from monika_mcp.network import GRACEFUL_SHUTDOWN_SECONDS, serve
    from monika_mcp.server import make_server

    monkeypatch.setenv("MONIKA_MCP_ISSUER_URL", "http://127.0.0.1:8765/")
    seen = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kwargs: seen.update(app=app, **kwargs))
    serve(make_server(None), "127.0.0.1", 8765, "https://desktop.tail.ts.net:8443/mcp")
    assert seen["timeout_graceful_shutdown"] == GRACEFUL_SHUTDOWN_SECONDS <= 5
    assert (seen["host"], seen["port"]) == ("127.0.0.1", 8765)
