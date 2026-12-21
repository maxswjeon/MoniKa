# MoniKa MCP

This directory provides two authenticated Streamable HTTP MCP services:

- `monika-mcp`: lists chatroom databases, reports session/account and DEK availability, reads bounded decrypted message rows, and checks for messages after a Unix timestamp.
- `monika-mcp-router`: concurrently probes several instances and routes an allow-listed read tool to a named instance, or with `instance="latest"` to the reachable unlocked instance whose chat data changed most recently. KakaoTalk keeps only one PC signed in, so that is the instance still receiving messages; the reply names the instance it used.

Both services support the following read tools (use `route` on the router). Times are Unix seconds and room IDs are strings.

- `find_rooms(query="", after=0)` matches room names and participant nicknames. A nonzero cutoff selects active rooms and adds message counts. Returns up to 200 rooms, newest first, with an unnamed count for queries.
- `search_messages(text, after, room_id=None, limit=100, cursor="")` matches every whitespace-separated word literally, including notification template text. Empty text reads all messages after the cutoff. Repeat with the returned cursor for the next page (up to 500 messages). Room totals cover all matches.
- `list_chatrooms()`, `check_new_messages(room_id, after)`, and `read_chatroom(room_id, after=0, limit=100)` provide the database listing, activity check, and raw rows.

`search_messages` returns message bodies and attachment excerpts, and `find_rooms` returns 60-character message previews for unnamed rooms. Both leave out deleted messages and report the number of unreadable rooms.

Raw DEKs never appear in MCP responses. Both services require the `monika:read` bearer-token scope. They bind to loopback by default; use a TLS reverse proxy for remote access. Plain HTTP instance URLs are rejected except on loopback.

`instance_status` discloses the 40-hex Kakao profile-directory identifier as `profile_id` and the distinct 32-hex `hashed_talk_user_id` when the process scan confirms a signed-in session. Cached identity survives logout, so `account` is deliberately `null` for signed-out, interstitial, candidate, and unknown states. The response includes `observed_at` so callers can judge freshness.

## Install

Install the released package from PyPI:

```powershell
uv tool install monika-mcp
monika-mcp
```

Run the router instead with `monika-mcp-router`. To work from a source checkout:

```powershell
uv sync --all-packages
uv run --package monika-mcp monika-mcp
```

Create an opaque token, then configure its SHA-256 digest (not the token itself):

```powershell
$token = python -c "import secrets; print(secrets.token_urlsafe(32))"
$digest = python -c "import hashlib,sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest())" $token
$env:MONIKA_MCP_TOKENS_JSON = '{"' + $digest + '":{"client_id":"local-client","scopes":["monika:read"],"expires_at":1893456000}}'
```

For an instance, set `MONIKA_USER_DIR` and `MONIKA_MCP_ISSUER_URL`; optionally set `MONIKA_CACHE_DB` and `MONIKA_MCP_PUBLIC_URL`, then run `monika-mcp`. The issuer is mandatory so a deployment cannot accidentally advertise a fake authorization server.

For the router, copy `instances.example.json` outside the repository, restrict its filesystem ACL because it contains upstream bearer tokens, set `MONIKA_MCP_INSTANCES` to that path, and run `monika-mcp-router`. Router callers use a separate token configured through `MONIKA_MCP_TOKENS_JSON`.

For private remote access, follow the [recommended tailnet router deployment](DEPLOYMENT.md). To have users sign in with Google instead of distributing router tokens, set `MONIKA_ROUTER_AUTH=google`; see [Google sign-in for the router](DEPLOYMENT.md#google-sign-in-for-the-router). The preferred layout keeps the router on loopback behind Tailscale Serve. Direct binding to the current Tailscale IPv4 is also available by setting `MONIKA_ROUTER_HOST=tailnet`; it requires the Tailscale CLI and does not provide TLS by itself.

Maintainers: see [`PUBLISHING.md`](PUBLISHING.md) for the PyPI Trusted Publishing setup and release procedure.

The included opaque-token verifier is suitable for a small private deployment when tokens are generated randomly, scoped, short-lived, and distributed securely. For centrally managed deployments, replace it with JWT signature/audience validation or RFC 7662 introspection against your OAuth 2.1 authorization server. Configure real issuer/resource URLs and terminate TLS at a trusted reverse proxy. Do not expose either default loopback HTTP port directly.
