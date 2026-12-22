from __future__ import annotations

import asyncio
import html
import json
import logging
import os
from pathlib import Path
from urllib.parse import urlsplit

import httpx2
from mcp.client.streamable_http import streamable_http_client
from mcp.server import MCPServer
from mcp.server.auth import routes as auth_routes
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import AnyHttpUrl
from starlette.requests import Request
from starlette.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response

from mcp import Client

from .auth import EnvironmentTokenVerifier
from .config import LATEST, Instance, instance_config
from .google_oauth import CALLBACK_PATH, CONSENT_PATH, SCOPE, Consent, GoogleOAuthProvider, google_exchange
from .network import resolve_bind_host, serve

logger = logging.getLogger(__name__)

_sdk_build_metadata = auth_routes.build_metadata


def _build_metadata_with_public_clients(*args, **kwargs):
    # The SDK accepts token_endpoint_auth_method "none" (public PKCE clients) at /register
    # and /token but leaves it out of the advertised methods; strict clients then refuse
    # to register as public clients. Advertise what the server actually accepts.
    metadata = _sdk_build_metadata(*args, **kwargs)
    methods = list(metadata.token_endpoint_auth_methods_supported or [])
    if "none" not in methods:
        metadata.token_endpoint_auth_methods_supported = [*methods, "none"]
    return metadata


auth_routes.build_metadata = _build_metadata_with_public_clients


PROBE_TIMEOUT = 5
ROUTABLE = frozenset(
    {"find_rooms", "search_messages", "list_chatrooms", "read_chatroom", "check_new_messages", "instance_status"}
)


async def call(instance: Instance, tool: str, arguments: dict) -> object:
    headers = {"Authorization": f"Bearer {instance.token}"}
    async with httpx2.AsyncClient(headers=headers, follow_redirects=True, timeout=30) as http:
        transport = streamable_http_client(instance.url, http_client=http)
        async with Client(transport) as client:
            result = await client.call_tool(tool, arguments)
            if result.is_error:
                raise ToolError(" ".join(c.text for c in result.content if c.type == "text") or f"{tool} failed")
            if result.structured_content is not None:
                return result.structured_content
            if len(result.content) == 1 and result.content[0].type == "text":
                try:
                    return json.loads(result.content[0].text)
                except json.JSONDecodeError:
                    pass
            return [content.model_dump() for content in result.content]


def describe(exc: BaseException) -> str:
    """Name the failure that happened, not the task group the client library wrapped it in."""
    if isinstance(exc, BaseExceptionGroup):
        return "; ".join(describe(sub) for sub in exc.exceptions)
    if isinstance(exc, ToolError):
        return str(exc)
    return f"{type(exc).__name__}: {exc}".rstrip(": ")


def latest_change(rooms: object) -> int | None:
    """When MoniKa last saw this instance's chat databases change (Unix seconds)."""
    if isinstance(rooms, dict):
        rooms = rooms.get("result")
    changes = [r["last_change"] for r in rooms or [] if isinstance(r, dict) and isinstance(r.get("last_change"), int)]
    return max(changes, default=None)


async def probe(item: Instance) -> dict:
    """Status and data freshness of one instance. Never raises: one unreachable instance must
    not fail the others, so the cause is kept in the result and the log instead."""

    async def fetch() -> tuple[object, object]:
        return await call(item, "instance_status", {}), await call(item, "list_chatrooms", {})

    try:
        status, rooms = await asyncio.wait_for(fetch(), timeout=PROBE_TIMEOUT)
    except Exception as exc:
        error = describe(exc)
        logger.warning("instance %s is unreachable: %s", item.name, error)
        return {"name": item.name, "reachable": False, "status": None, "error": error}
    return {"name": item.name, "reachable": True, "status": status, "latest_change": latest_change(rooms)}


def pick_latest(probes: list[dict]) -> dict:
    """The reachable, unlocked instance whose chat data changed most recently.

    Only the signed-in KakaoTalk client keeps receiving messages, so its data is the newest;
    comparing data age rather than the reported session also holds up when that report is
    stale. Ties prefer a signed-in session, then configuration order.
    """
    candidates = [p for p in probes if p["reachable"] and isinstance(p["status"], dict) and p["status"].get("unlocked")]
    if not candidates:
        reasons = "; ".join(f"{p['name']}: {p.get('error') or 'no readable chatroom'}" for p in probes)
        raise ToolError(f"no reachable unlocked instance ({reasons or 'none configured'})")
    return max(candidates, key=lambda p: (p["latest_change"] or 0, p["status"].get("session") == "signed_in"))


def _secret(name: str) -> str | None:
    """Read NAME, or the file named by NAME_FILE (for systemd credentials)."""
    path = os.environ.get(f"{name}_FILE")
    if path:
        return Path(path).read_text(encoding="utf-8").strip()
    return os.environ.get(name)


def google_provider(origin: str, public_url: str) -> GoogleOAuthProvider:
    client_id = os.environ.get("MONIKA_GOOGLE_CLIENT_ID")
    client_secret = _secret("MONIKA_GOOGLE_CLIENT_SECRET")
    emails = {e for e in os.environ.get("MONIKA_ALLOWED_EMAILS", "").split(",") if e.strip()}
    if not client_id or not client_secret or not emails:
        raise RuntimeError(
            "Google auth needs MONIKA_GOOGLE_CLIENT_ID, MONIKA_GOOGLE_CLIENT_SECRET(_FILE) and MONIKA_ALLOWED_EMAILS"
        )
    state = os.environ.get("MONIKA_ROUTER_STATE")
    return GoogleOAuthProvider(
        base_url=origin,
        resource_url=public_url,
        google_client_id=client_id,
        allowed_emails=emails,
        exchange=google_exchange(client_id, client_secret),
        state_path=Path(state) if state else Path.home() / ".local" / "state" / "monika-router" / "oauth.json",
    )


_NO_FRAMING = {
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "frame-ancestors 'none'",
    "Cache-Control": "no-store",
}


def _consent_page(consent: Consent) -> HTMLResponse:
    name = html.escape(consent.client_name or "An unnamed application")
    body = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Allow access to MoniKa?</title></head>
<body>
<h1>Allow access to MoniKa?</h1>
<p><strong>{name}</strong> wants to read your KakaoTalk chats through MoniKa.</p>
<p>Client ID: <code>{html.escape(consent.client_id)}</code><br>
It will receive access at: <code>{html.escape(consent.redirect_uri)}</code></p>
<p>Only approve if you started this sign-in yourself from that application.</p>
<form method="post" action="{CONSENT_PATH}">
<input type="hidden" name="consent" value="{html.escape(consent.id)}">
<button type="submit" name="decision" value="approve">Approve</button>
<button type="submit" name="decision" value="deny">Deny</button>
</form>
</body></html>"""
    return HTMLResponse(body, headers=_NO_FRAMING)


def make_router(instances: list[Instance]) -> MCPServer:
    public_url = os.environ.get("MONIKA_ROUTER_PUBLIC_URL", "http://127.0.0.1:8770/mcp")
    mode = os.environ.get("MONIKA_ROUTER_AUTH", "tokens")
    if mode == "google":
        parts = urlsplit(public_url)
        origin = f"{parts.scheme}://{parts.netloc}"
        provider = google_provider(origin, public_url)
        router = MCPServer(
            "MoniKa Router",
            auth_server_provider=provider,
            auth=AuthSettings(
                issuer_url=AnyHttpUrl(origin),
                resource_server_url=AnyHttpUrl(public_url),
                validate_token_resource=True,
                required_scopes=[SCOPE],
                client_registration_options=ClientRegistrationOptions(
                    enabled=True, valid_scopes=[SCOPE], default_scopes=[SCOPE]
                ),
                revocation_options=RevocationOptions(enabled=True),
            ),
        )

        @router.custom_route(CALLBACK_PATH, methods=["GET"])
        async def google_callback(request: Request) -> Response:
            query = request.query_params
            try:
                result = await provider.complete_google_login(
                    query.get("state", ""), query.get("code"), query.get("error")
                )
            except ValueError as exc:
                logger.warning("Google sign-in failed: %s", exc)
                return PlainTextResponse(f"Sign-in failed: {exc}", status_code=400)
            if isinstance(result, Consent):
                return _consent_page(result)
            return RedirectResponse(result, status_code=302)

        @router.custom_route(CONSENT_PATH, methods=["POST"])
        async def consent(request: Request) -> Response:
            form = await request.form()
            try:
                url = await provider.finish_consent(str(form.get("consent", "")), form.get("decision") == "approve")
            except ValueError as exc:
                return PlainTextResponse(f"Sign-in failed: {exc}", status_code=400)
            return RedirectResponse(url, status_code=303)

    elif mode == "tokens":
        issuer = os.environ.get("MONIKA_MCP_ISSUER_URL")
        if not issuer:
            raise RuntimeError("MONIKA_MCP_ISSUER_URL is required")
        router = MCPServer(
            "MoniKa Router",
            token_verifier=EnvironmentTokenVerifier(),
            auth=AuthSettings(
                issuer_url=AnyHttpUrl(issuer), resource_server_url=AnyHttpUrl(public_url), required_scopes=[SCOPE]
            ),
        )
    else:
        raise RuntimeError("MONIKA_ROUTER_AUTH must be 'tokens' or 'google'")

    @router.tool()
    async def unlocked_instances() -> list[dict]:
        """Ask all configured MoniKa instances which are reachable and unlocked.

        `latest_change` is when each instance's chat data last changed (Unix seconds); only
        the signed-in KakaoTalk client keeps receiving messages.
        """
        return list(await asyncio.gather(*(probe(item) for item in instances)))

    @router.tool()
    async def route(instance: str, tool: str, arguments: dict) -> object:
        """Route an allowed read operation to one MoniKa instance.

        `instance` is a configured instance name, or "latest" for the reachable unlocked
        instance whose chat data changed most recently. With "latest" the reply is
        {"instance": name, "latest_change": unix_seconds, "result": tool_result}; pass that name
        on follow-up calls to stay on the same instance.

        Pass named arguments. Times are Unix seconds, IDs are strings.
        instance_status(), list_chatrooms(), read_chatroom(room_id, after=0, limit=100),
        check_new_messages(room_id, after), find_rooms(query="", after=0),
        search_messages(text, after, room_id=None, limit=100, cursor="").
        For updates use find_rooms(after=...) then search_messages("", after).
        Read one room with search_messages("", after, room_id). For topics try several
        search_messages(word, after) calls over at least one or two weeks. Unknown tool
        from a PC means its server is outdated.
        """
        if tool not in ROUTABLE:
            raise ToolError(f"tool {tool!r} is not routable. Allowed: {', '.join(sorted(ROUTABLE))}")
        chosen = None
        if instance == LATEST:
            chosen = pick_latest(list(await asyncio.gather(*(probe(item) for item in instances))))
            instance = chosen["name"]
        target = next((item for item in instances if item.name == instance), None)
        if target is None:
            raise ToolError(f"unknown instance {instance!r}")
        try:
            result = await call(target, tool, arguments)
        except Exception as exc:
            raise ToolError(f"{target.name}: {describe(exc)}") from exc
        if chosen is not None:
            result = {"instance": target.name, "latest_change": chosen["latest_change"], "result": result}
        if tool in {"find_rooms", "search_messages"}:
            return json.dumps(result, ensure_ascii=False, separators=(",", ":"))
        return result

    return router


def main() -> None:
    router = make_router(instance_config())
    host = resolve_bind_host(os.environ.get("MONIKA_ROUTER_HOST", "127.0.0.1"))
    serve(router, host, int(os.environ.get("MONIKA_ROUTER_PORT", "8770")), os.environ.get("MONIKA_ROUTER_PUBLIC_URL"))


if __name__ == "__main__":
    main()
