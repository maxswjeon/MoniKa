from __future__ import annotations

import os
from dataclasses import asdict
from functools import wraps
from pathlib import Path

from mcp.server import MCPServer
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import AnyHttpUrl

from .auth import EnvironmentTokenVerifier
from .config import local_app_data
from .network import serve
from .store import MonikaStore, StoreError


def store_errors(func):
    """Tell the caller why the store refused; the SDK hides the reason of anything but a ToolError."""

    @wraps(func)
    def wrapped(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except StoreError as exc:
            raise ToolError(str(exc)) from None

    return wrapped


def make_server(store: MonikaStore) -> MCPServer:
    public_url = os.environ.get("MONIKA_MCP_PUBLIC_URL", "http://127.0.0.1:8765/mcp")
    issuer = os.environ.get("MONIKA_MCP_ISSUER_URL")
    if not issuer:
        raise RuntimeError("MONIKA_MCP_ISSUER_URL is required")
    server = MCPServer(
        "MoniKa",
        token_verifier=EnvironmentTokenVerifier(),
        auth=AuthSettings(
            issuer_url=AnyHttpUrl(issuer),
            resource_server_url=AnyHttpUrl(public_url),
            required_scopes=["monika:read"],
        ),
    )

    @server.tool()
    def list_chatrooms() -> list[dict]:
        """List local chatroom databases and whether MoniKa has their DEK."""
        return [asdict(room) for room in store.rooms()]

    @server.tool()
    @store_errors
    def read_chatroom(room_id: str, after: int = 0, limit: int = 100) -> list[dict]:
        """Read up to 500 decrypted message rows newer than a Unix timestamp."""
        return store.messages_after(room_id, after, limit)

    @server.tool()
    @store_errors
    def check_new_messages(room_id: str, after: int) -> dict:
        """Check decrypted message rows for messages newer than a Unix timestamp."""
        return store.has_new_messages(room_id, after)

    @server.tool()
    @store_errors
    def find_rooms(query: str = "", after: int = 0) -> dict:
        """Find rooms by name or nickname, optionally active after Unix seconds. Unnamed rooms include previews."""
        return store.find_rooms(query, after)

    @server.tool()
    @store_errors
    def search_messages(text: str, after: int, room_id: str | None = None, limit: int = 100, cursor: str = "") -> dict:
        """Match all words after Unix seconds, oldest first. Empty text reads all. Repeat with cursor for more."""
        return store.search_messages(text, after, room_id, limit, cursor)

    @server.tool()
    def instance_status() -> dict:
        """Report session, disclosed signed-in account identity, and unlocked rooms."""
        return asdict(store.status())

    return server


def main() -> None:
    base = local_app_data()
    cache = Path(os.environ.get("MONIKA_CACHE_DB", base / "MoniKa" / "cache.db"))
    user = os.environ.get("MONIKA_USER_DIR")
    if not user:
        raise SystemExit("MONIKA_USER_DIR must name the KakaoTalk user directory")
    server = make_server(MonikaStore(cache, Path(user)))
    serve(
        server,
        os.environ.get("MONIKA_MCP_HOST", "127.0.0.1"),
        int(os.environ.get("MONIKA_MCP_PORT", "8765")),
        os.environ.get("MONIKA_MCP_PUBLIC_URL"),
    )


if __name__ == "__main__":
    main()
