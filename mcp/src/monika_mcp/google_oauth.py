"""OAuth 2.1 authorization server for the router that delegates sign-in to Google.

MCP clients register dynamically and run the normal authorization-code + PKCE
flow against the router. The router sends the browser to Google, checks the
returned identity against an e-mail allowlist, and then issues its own opaque
``monika:read`` tokens. Google tokens never leave the router, and router tokens
are never forwarded to instances (each instance keeps its own bearer token).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import tempfile
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlencode

import httpx2
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

SCOPE = "monika:read"
CALLBACK_PATH = "/oauth/google/callback"
CONSENT_PATH = "/oauth/consent"
GOOGLE_AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_ISSUERS = {"https://accounts.google.com", "accounts.google.com"}

ACCESS_TTL = 3600
REFRESH_TTL = 30 * 24 * 3600
CODE_TTL = 300
PENDING_TTL = 600

# exchange(code, code_verifier, redirect_uri) -> verified ID-token claims
GoogleExchange = Callable[[str, str, str], Awaitable[dict]]


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def verify_google_claims(id_token: str, client_id: str, now: float | None = None) -> dict:
    """Check an ID token received directly from Google's token endpoint over TLS.

    OpenID Connect Core 3.1.3.7 allows skipping the signature check for an ID
    token obtained this way; issuer, audience, expiry and e-mail verification
    are still enforced.
    """
    try:
        payload = id_token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError) as exc:
        raise ValueError("malformed Google ID token") from exc
    if claims.get("iss") not in GOOGLE_ISSUERS:
        raise ValueError("ID token was not issued by Google")
    if claims.get("aud") != client_id:
        raise ValueError("ID token audience does not match the Google client ID")
    if int(claims.get("exp", 0)) <= int(now if now is not None else time.time()):
        raise ValueError("ID token has expired")
    if claims.get("email_verified") is not True or not claims.get("email"):
        raise ValueError("Google account e-mail is not verified")
    return claims


def google_exchange(client_id: str, client_secret: str) -> GoogleExchange:
    async def exchange(code: str, code_verifier: str, redirect_uri: str) -> dict:
        async with httpx2.AsyncClient(timeout=10) as http:
            response = await http.post(
                GOOGLE_TOKEN_URL,
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "code_verifier": code_verifier,
                    "redirect_uri": redirect_uri,
                    "client_id": client_id,
                    "client_secret": client_secret,
                },
            )
        if response.status_code != 200:
            raise ValueError(f"Google token endpoint returned HTTP {response.status_code}")
        id_token = response.json().get("id_token")
        if not id_token:
            raise ValueError("Google did not return an ID token")
        return verify_google_claims(id_token, client_id)

    return exchange


class StoredRefreshToken(RefreshToken):
    # RefreshToken gained `resource` only in later SDK releases; keep it on every version.
    resource: str | None = None


@dataclass
class _Pending:
    client_id: str
    params: AuthorizationParams
    google_verifier: str
    expires_at: float
    email: str | None = None


@dataclass
class Consent:
    """A signed-in user still has to approve this MCP client before it gets a code."""

    id: str
    client_name: str
    client_id: str
    redirect_uri: str


class GoogleOAuthProvider:
    """OAuthAuthorizationServerProvider that authenticates users with Google."""

    def __init__(
        self,
        *,
        base_url: str,
        resource_url: str,
        google_client_id: str,
        allowed_emails: set[str],
        exchange: GoogleExchange,
        state_path: Path | None = None,
    ):
        if not allowed_emails:
            raise ValueError("at least one allowed e-mail is required")
        self.callback_url = base_url.rstrip("/") + CALLBACK_PATH
        self.resource_url = resource_url
        self.google_client_id = google_client_id
        self.allowed_emails = {email.strip().casefold() for email in allowed_emails}
        self._exchange = exchange
        self._state_path = state_path
        self._clients: dict[str, dict] = {}
        self._access: dict[str, dict] = {}  # sha256(token) -> AccessToken fields
        self._refresh: dict[str, dict] = {}  # sha256(token) -> RefreshToken fields
        self._pending: dict[str, _Pending] = {}
        self._consents: dict[str, _Pending] = {}  # consent id -> signed-in, not yet approved
        self._codes: dict[str, AuthorizationCode] = {}
        self._load()

    # -- persistence -------------------------------------------------------------------------

    def _load(self) -> None:
        if not self._state_path or not self._state_path.exists():
            return
        data = json.loads(self._state_path.read_text(encoding="utf-8"))
        self._clients = data.get("clients", {})
        self._access = data.get("access", {})
        self._refresh = data.get("refresh", {})
        self._save()  # persist the prune, so grants of removed accounts can't come back later

    def _save(self) -> None:
        if not self._state_path:
            return
        self._prune()
        data = {"clients": self._clients, "access": self._access, "refresh": self._refresh}
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self._state_path.parent, prefix=".oauth-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(data, stream)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self._state_path)
        except BaseException:
            os.unlink(tmp)
            raise

    def _prune(self) -> None:
        now = time.time()
        for store in (self._access, self._refresh):
            # Also drop grants for accounts removed from the allowlist since they were issued.
            for key in [
                k
                for k, v in store.items()
                if (v.get("expires_at") and v["expires_at"] <= now)
                or str(v.get("subject") or "").casefold() not in self.allowed_emails
            ]:
                del store[key]
        self._pending = {k: v for k, v in self._pending.items() if v.expires_at > now}
        self._consents = {k: v for k, v in self._consents.items() if v.expires_at > now}
        self._codes = {k: v for k, v in self._codes.items() if v.expires_at > now}

    # -- client registration -----------------------------------------------------------------

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        data = self._clients.get(client_id)
        return OAuthClientInformationFull.model_validate(data) if data else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        assert client_info.client_id is not None
        self._clients[client_info.client_id] = client_info.model_dump(mode="json", exclude_none=True)
        self._save()

    # -- authorization -----------------------------------------------------------------------

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        if params.resource not in (None, self.resource_url):
            raise AuthorizeError("invalid_request", "unknown resource indicator")
        self._prune()
        state = secrets.token_urlsafe(32)
        verifier, challenge = _pkce_pair()
        assert client.client_id is not None
        self._pending[state] = _Pending(client.client_id, params, verifier, time.time() + PENDING_TTL)
        query = {
            "client_id": self.google_client_id,
            "redirect_uri": self.callback_url,
            "response_type": "code",
            "scope": "openid email",
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "prompt": "select_account",
        }
        return f"{GOOGLE_AUTHORIZE_URL}?{urlencode(query)}"

    async def complete_google_login(self, state: str, code: str | None, error: str | None) -> str | Consent:
        """Finish the Google leg: an error URL for the MCP client, or a consent the user must approve.

        Google's account picker names the router, not the dynamically registered client, so
        the user approves that client and its redirect URI before any code is issued.
        """
        self._prune()
        pending = self._pending.pop(state, None)
        if pending is None:
            raise ValueError("unknown or expired sign-in state")
        params = pending.params
        client_redirect = str(params.redirect_uri)
        if error or not code:
            return construct_redirect_uri(client_redirect, error="access_denied", state=params.state)
        claims = await self._exchange(code, pending.google_verifier, self.callback_url)
        email = str(claims["email"]).casefold()
        if email not in self.allowed_emails:
            return construct_redirect_uri(
                client_redirect,
                error="access_denied",
                error_description="this Google account is not allowed",
                state=params.state,
            )
        consent_id = secrets.token_urlsafe(32)
        pending.email, pending.expires_at = email, time.time() + PENDING_TTL
        self._consents[consent_id] = pending
        client = self._clients.get(pending.client_id, {})
        return Consent(consent_id, str(client.get("client_name") or ""), pending.client_id, client_redirect)

    async def finish_consent(self, consent_id: str, approved: bool) -> str:
        """Return the URL to send the browser back to the MCP client, with a code only if approved."""
        self._prune()
        pending = self._consents.pop(consent_id, None)
        if pending is None or pending.email is None:
            raise ValueError("unknown or expired consent")
        params = pending.params
        client_redirect = str(params.redirect_uri)
        if not approved:
            return construct_redirect_uri(client_redirect, error="access_denied", state=params.state)
        email = pending.email
        our_code = secrets.token_urlsafe(32)
        self._codes[our_code] = AuthorizationCode(
            code=our_code,
            scopes=params.scopes or [SCOPE],
            expires_at=time.time() + CODE_TTL,
            client_id=pending.client_id,
            code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            resource=params.resource or self.resource_url,
            subject=email,
        )
        return construct_redirect_uri(client_redirect, code=our_code, state=params.state)

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        self._prune()
        code = self._codes.get(authorization_code)
        return code if code and code.client_id == client.client_id else None

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        if self._codes.pop(authorization_code.code, None) is None:
            raise TokenError("invalid_grant", "authorization code already used")
        return self._issue(
            authorization_code.client_id,
            authorization_code.scopes,
            authorization_code.resource,
            authorization_code.subject,
        )

    # -- tokens --------------------------------------------------------------------------------

    def _issue(self, client_id: str, scopes: list[str], resource: str | None, subject: str | None) -> OAuthToken:
        now = int(time.time())
        access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        common = {"client_id": client_id, "scopes": scopes, "resource": resource, "subject": subject}
        self._access[_digest(access)] = {**common, "expires_at": now + ACCESS_TTL}
        self._refresh[_digest(refresh)] = {**common, "expires_at": now + REFRESH_TTL}
        self._save()
        return OAuthToken(access_token=access, expires_in=ACCESS_TTL, scope=" ".join(scopes), refresh_token=refresh)

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> StoredRefreshToken | None:
        data = self._refresh.get(_digest(refresh_token))
        if not data or data["client_id"] != client.client_id or data["expires_at"] <= time.time():
            return None
        return StoredRefreshToken(token=refresh_token, **data)

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: StoredRefreshToken, scopes: list[str]
    ) -> OAuthToken:
        if self._refresh.pop(_digest(refresh_token.token), None) is None:
            raise TokenError("invalid_grant", "refresh token already used")
        if scopes and not set(scopes) <= set(refresh_token.scopes):
            raise TokenError("invalid_scope", "cannot widen scopes on refresh")
        return self._issue(
            refresh_token.client_id, scopes or refresh_token.scopes, refresh_token.resource, refresh_token.subject
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        data = self._access.get(_digest(token))
        if not data or data["expires_at"] <= time.time():
            return None
        return AccessToken(token=token, **data)

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        self._access.pop(_digest(token.token), None)
        self._refresh.pop(_digest(token.token), None)
        self._save()
