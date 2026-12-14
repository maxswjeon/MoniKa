from __future__ import annotations

import ipaddress
import subprocess
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from mcp.server.transport_security import TransportSecuritySettings

if TYPE_CHECKING:
    from mcp.server import MCPServer

# Open MCP streams (clients keep a GET stream open) would otherwise hold a SIGTERM'd
# uvicorn in "Waiting for connections to close" until the service manager SIGKILLs it.
GRACEFUL_SHUTDOWN_SECONDS = 2

_TAILSCALE_IPV4 = ipaddress.ip_network("100.64.0.0/10")


def resolve_bind_host(configured_host: str) -> str:
    """Resolve the special ``tailnet`` bind target to this node's Tailscale IPv4."""
    if configured_host.casefold() != "tailnet":
        return configured_host

    try:
        result = subprocess.run(
            ["tailscale", "ip", "-4"],
            capture_output=True,
            check=False,
            text=True,
            timeout=5,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("cannot resolve tailnet binding; is Tailscale installed and running?") from exc

    if result.returncode != 0:
        detail = result.stderr.strip() or "tailscale ip -4 failed"
        raise RuntimeError(f"cannot resolve tailnet binding: {detail}")

    addresses: list[ipaddress.IPv4Address] = []
    for value in result.stdout.split():
        try:
            address = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError:
            continue
        if address in _TAILSCALE_IPV4:
            addresses.append(address)

    if len(addresses) != 1:
        raise RuntimeError("cannot resolve a unique Tailscale IPv4 address")
    return str(addresses[0])


def transport_security(bind_host: str, *public_urls: str | None) -> TransportSecuritySettings | None:
    """DNS-rebinding settings that also accept the configured public URLs.

    The SDK only allows localhost Host/Origin headers when bound to loopback, which
    rejects requests forwarded by a TLS proxy such as Tailscale Serve. Returns None
    (the SDK default) when no public URL adds anything.
    """
    hosts = ["127.0.0.1:*", "localhost:*", "[::1]:*"]
    origins = ["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"]
    extra = False
    for url in public_urls:
        if not url:
            continue
        parts = urlsplit(url)
        if not parts.hostname or parts.hostname in ("127.0.0.1", "localhost", "::1"):
            continue
        hosts += [parts.netloc, f"{parts.hostname}:*"]
        origins.append(f"{parts.scheme}://{parts.netloc}")
        extra = True
    if not extra and bind_host not in ("127.0.0.1", "localhost", "::1"):
        return None
    return TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=hosts, allowed_origins=origins)


def serve(server: MCPServer, host: str, port: int, public_url: str | None) -> None:
    """Run ``server`` over streamable HTTP like ``MCPServer.run`` does, plus the
    public-URL DNS-rebinding allowlist and a bounded graceful shutdown."""
    import uvicorn

    app = server.streamable_http_app(transport_security=transport_security(host, public_url), host=host)
    uvicorn.run(
        app,
        host=host,
        port=port,
        log_level=server.settings.log_level.lower(),
        timeout_graceful_shutdown=GRACEFUL_SHUTDOWN_SECONDS,
    )
