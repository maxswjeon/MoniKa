from __future__ import annotations

import asyncio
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
from pydantic import AnyHttpUrl
from starlette.requests import Request
from starlette.responses import PlainTextResponse, RedirectResponse, Response

from mcp import Client

from .auth import EnvironmentTokenVerifier
from .config import Instance, instance_config
from .google_oauth import CALLBACK_PATH, SCOPE, GoogleOAuthProvider, google_exchange
from .network import resolve_bind_host, transport_security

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


async def call(instance: Instance, tool: str, arguments: dict) -> object:
    headers = {"Authorization": f"Bearer {instance.token}"}
    async with httpx2.AsyncClient(headers=headers, follow_redirects=True) as http:
        transport = streamable_http_client(instance.url, http_client=http)
        async with Client(transport) as client:
            result = await client.call_tool(tool, arguments)
            if result.structured_content is not None:
                return result.structured_content
            if len(result.content) == 1 and result.content[0].type == "text":
                try:
                    return json.loads(result.content[0].text)
                except json.JSONDecodeError:
                    pass
            return [content.model_dump() for content in result.content]


def _secret(name: str) -> str | None:
    """Read NAME, or the file named by NAME_FILE (for systemd credentials)."""
    path = os.environ.get(f"{name}_FILE")
    if path:
        return Path(path).read_text(encoding="utf-8").strip()
    return os.environ.get(name)


def google_provider(public_url: str) -> GoogleOAuthProvider:
    client_id = os.environ.get("MONIKA_GOOGLE_CLIENT_ID")
    client_secret = _secret("MONIKA_GOOGLE_CLIENT_SECRET")
    emails = {e for e in os.environ.get("MONIKA_ALLOWED_EMAILS", "").split(",") if e.strip()}
    if not client_id or not client_secret or not emails:
        raise RuntimeError(
            "Google auth needs MONIKA_GOOGLE_CLIENT_ID, MONIKA_GOOGLE_CLIENT_SECRET(_FILE) and MONIKA_ALLOWED_EMAILS"
        )
    parts = urlsplit(public_url)
    state = os.environ.get("MONIKA_ROUTER_STATE")
    return GoogleOAuthProvider(
        base_url=f"{parts.scheme}://{parts.netloc}",
        resource_url=public_url,
        google_client_id=client_id,
        allowed_emails=emails,
        exchange=google_exchange(client_id, client_secret),
        state_path=Path(state) if state else Path.home() / ".local" / "state" / "monika-router" / "oauth.json",
    )


def make_router(instances: list[Instance]) -> MCPServer:
    public_url = os.environ.get("MONIKA_ROUTER_PUBLIC_URL", "http://127.0.0.1:8770/mcp")
    mode = os.environ.get("MONIKA_ROUTER_AUTH", "tokens")
    if mode == "google":
        parts = urlsplit(public_url)
        provider = google_provider(public_url)
        router = MCPServer(
            "MoniKa Router",
            auth_server_provider=provider,
            auth=AuthSettings(
                issuer_url=AnyHttpUrl(f"{parts.scheme}://{parts.netloc}"),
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
                url = await provider.complete_google_login(
                    query.get("state", ""), query.get("code"), query.get("error")
                )
            except ValueError as exc:
                logger.warning("Google sign-in failed: %s", exc)
                return PlainTextResponse(f"Sign-in failed: {exc}", status_code=400)
            return RedirectResponse(url, status_code=302)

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
        """Ask all configured MoniKa instances which are reachable and unlocked."""

        async def probe(item: Instance) -> dict:
            try:
                status = await asyncio.wait_for(call(item, "instance_status", {}), timeout=5)
                return {"name": item.name, "reachable": True, "status": status}
            except Exception:
                return {"name": item.name, "reachable": False, "status": None}

        return await asyncio.gather(*(probe(item) for item in instances))

    @router.tool()
    async def route(instance: str, tool: str, arguments: dict) -> object:
        """Route an allowed read operation to one named MoniKa instance."""
        allowed = {"list_chatrooms", "read_chatroom", "check_new_messages", "instance_status"}
        if tool not in allowed:
            raise ValueError("tool is not routable")
        target = next((item for item in instances if item.name == instance), None)
        if target is None:
            raise ValueError("unknown instance")
        return await call(target, tool, arguments)

    return router


def main() -> None:
    router = make_router(instance_config())
    host = resolve_bind_host(os.environ.get("MONIKA_ROUTER_HOST", "127.0.0.1"))
    router.run(
        transport="streamable-http",
        host=host,
        port=int(os.environ.get("MONIKA_ROUTER_PORT", "8770")),
        transport_security=transport_security(host, os.environ.get("MONIKA_ROUTER_PUBLIC_URL")),
    )


if __name__ == "__main__":
    main()
