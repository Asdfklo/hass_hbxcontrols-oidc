"""OIDC (Keycloak) authentication for the HBX Controls fork.

HBX migrated SensorLinx account auth from the legacy
``POST https://mobile.sensorlinx.co/account/login`` endpoint to Keycloak at
``https://id.sensorlinx.co`` (realm ``sensorlinx``). The legacy endpoint
returns HTTP 500 for migrated accounts, which breaks upstream
``hass_hbxcontrols`` / ``pysensorlinx``.

Verified parameters (2026-12-29, live against HBX):

- Public client ``mobile``, authorization-code flow, PKCE S256.
- Only registered redirect URI is the app custom scheme
  ``com.hbxcontrols.sensorlinx://oauth/callback`` (https/localhost -> 400),
  so the config flow uses a paste-the-callback-URL step.
- Scope ``openid profile email offline_access``; access token 300 s,
  refresh token rotates on every use.
- Direct-access (password) grant is disabled for the ``mobile`` client.

This module is deliberately free of Home Assistant and aiohttp imports so it
can be unit-tested standalone. HTTP is done through a duck-typed async
session: ``session.post(url, data=..., headers=...)`` returning an async
context manager whose response has ``.status`` and ``await .json()`` /
``await .text()`` (aiohttp's interface).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional
from urllib.parse import parse_qs, urlencode, urlparse

_LOGGER = logging.getLogger(__name__)

ISSUER = "https://id.sensorlinx.co/realms/sensorlinx"
AUTHORIZATION_ENDPOINT = f"{ISSUER}/protocol/openid-connect/auth"
TOKEN_ENDPOINT = f"{ISSUER}/protocol/openid-connect/token"
CLIENT_ID = "mobile"
REDIRECT_URI = "com.hbxcontrols.sensorlinx://oauth/callback"
SCOPE = "openid profile email offline_access"
API_BASE_URL = "https://api.sensorlinx.co"

# Refresh this many seconds before the access token actually expires.
EXPIRY_SKEW_SECONDS = 60


class OIDCError(Exception):
    """Base error for OIDC failures."""


class InvalidCallbackError(OIDCError):
    """The pasted callback URL/code could not be parsed or state mismatched."""


class TokenExchangeError(OIDCError):
    """The token endpoint rejected an exchange/refresh request.

    ``error`` is the OAuth error code (e.g. ``invalid_grant``) when the
    server supplied one. ``invalid_grant`` on refresh means the refresh
    token is dead and the user must reauthenticate.
    """

    def __init__(self, message: str, error: Optional[str] = None) -> None:
        super().__init__(message)
        self.error = error

    @property
    def is_invalid_grant(self) -> bool:
        return self.error == "invalid_grant"


def generate_pkce_pair() -> tuple[str, str]:
    """Return (code_verifier, code_challenge) for PKCE S256."""
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def generate_state() -> str:
    """Return a random OAuth state value."""
    return secrets.token_urlsafe(24)


def build_authorization_url(code_challenge: str, state: str) -> str:
    """Build the Keycloak authorization URL the user opens in a browser."""
    params = {
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "response_type": "code",
        "scope": SCOPE,
        "state": state,
        "code_challenge_method": "S256",
        "code_challenge": code_challenge,
    }
    return f"{AUTHORIZATION_ENDPOINT}?{urlencode(params)}"


def parse_callback(user_input: str, expected_state: Optional[str]) -> str:
    """Extract the authorization code from pasted user input.

    Accepts either the full callback URL
    (``com.hbxcontrols.sensorlinx://oauth/callback?code=...&state=...``)
    or a bare code. When a full URL is pasted and ``expected_state`` is
    given, the state must match. A bare code carries no state, so state
    validation is skipped (PKCE still binds the code to this flow).

    Raises InvalidCallbackError on anything unusable.
    """
    text = (user_input or "").strip()
    if not text:
        raise InvalidCallbackError("Empty callback input")

    if "://" in text or "code=" in text:
        # Looks like a URL (or at least a query string). Normalise a bare
        # query string so urlparse can handle it.
        candidate = text if "://" in text else f"{REDIRECT_URI}?{text.lstrip('?')}"
        parsed = urlparse(candidate)
        qs = parse_qs(parsed.query)
        if "error" in qs:
            raise InvalidCallbackError(
                f"Authorization server returned error: {qs['error'][0]}"
            )
        codes = qs.get("code")
        if not codes or not codes[0]:
            raise InvalidCallbackError("No code parameter in callback URL")
        if expected_state is not None:
            states = qs.get("state")
            if not states or not secrets.compare_digest(states[0], expected_state):
                raise InvalidCallbackError("State mismatch in callback URL")
        return codes[0]

    # Bare code: reject anything with whitespace or URL-ish characters.
    if any(ch.isspace() for ch in text) or "/" in text or "?" in text:
        raise InvalidCallbackError("Input is neither a callback URL nor a code")
    return text


@dataclass
class TokenSet:
    """Tokens returned by the Keycloak token endpoint."""

    access_token: str
    refresh_token: str
    expires_at: float  # epoch seconds when the access token expires
    scope: str = ""
    token_type: str = "Bearer"

    @classmethod
    def from_response(cls, data: dict[str, Any], now: Optional[float] = None) -> "TokenSet":
        if "access_token" not in data or "refresh_token" not in data:
            raise TokenExchangeError(
                f"Token response missing tokens: keys={sorted(data.keys())}",
                error=data.get("error"),
            )
        issued = time.time() if now is None else now
        return cls(
            access_token=data["access_token"],
            refresh_token=data["refresh_token"],
            expires_at=issued + float(data.get("expires_in", 300)),
            scope=data.get("scope", ""),
            token_type=data.get("token_type", "Bearer"),
        )

    def is_expired(self, now: Optional[float] = None, skew: float = EXPIRY_SKEW_SECONDS) -> bool:
        current = time.time() if now is None else now
        return current >= self.expires_at - skew


class OIDCClient:
    """Minimal Keycloak token-endpoint client over a duck-typed session."""

    def __init__(self, session: Any) -> None:
        self._session = session

    async def _post_token(self, form: dict[str, str]) -> TokenSet:
        async with self._session.post(
            TOKEN_ENDPOINT,
            data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        ) as resp:
            try:
                data = await resp.json()
            except Exception:
                data = {}
            if resp.status != 200:
                error = data.get("error") if isinstance(data, dict) else None
                description = (
                    data.get("error_description") if isinstance(data, dict) else None
                )
                raise TokenExchangeError(
                    f"Token endpoint returned {resp.status}: "
                    f"{error or 'unknown error'}"
                    + (f" ({description})" if description else ""),
                    error=error,
                )
            return TokenSet.from_response(data)

    async def exchange_code(self, code: str, code_verifier: str) -> TokenSet:
        """Exchange an authorization code (+ PKCE verifier) for tokens."""
        return await self._post_token(
            {
                "grant_type": "authorization_code",
                "client_id": CLIENT_ID,
                "code": code,
                "redirect_uri": REDIRECT_URI,
                "code_verifier": code_verifier,
            }
        )

    async def refresh(self, refresh_token: str) -> TokenSet:
        """Exchange a refresh token for a fresh (rotated) token set."""
        return await self._post_token(
            {
                "grant_type": "refresh_token",
                "client_id": CLIENT_ID,
                "refresh_token": refresh_token,
            }
        )


# Callback invoked with the new refresh token whenever it rotates, so the
# caller can persist it (HA config entry). May be sync or async.
RefreshPersistCallback = Callable[[str], Optional[Awaitable[None]]]


@dataclass
class TokenManager:
    """Owns the current TokenSet and refreshes it before expiry.

    Only the refresh token needs to survive restarts; construct with the
    stored refresh token and ``on_refresh`` to persist rotations.
    """

    client: OIDCClient
    refresh_token: str
    on_refresh: Optional[RefreshPersistCallback] = None
    _tokens: Optional[TokenSet] = field(default=None, repr=False)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)

    async def async_get_access_token(self, force_refresh: bool = False) -> str:
        """Return a valid access token, refreshing if needed.

        Raises TokenExchangeError (``invalid_grant`` => reauth required).
        """
        async with self._lock:
            if (
                not force_refresh
                and self._tokens is not None
                and not self._tokens.is_expired()
            ):
                return self._tokens.access_token
            tokens = await self.client.refresh(self.refresh_token)
            self._tokens = tokens
            if tokens.refresh_token != self.refresh_token:
                self.refresh_token = tokens.refresh_token
                if self.on_refresh is not None:
                    result = self.on_refresh(tokens.refresh_token)
                    if asyncio.iscoroutine(result):
                        await result
            _LOGGER.debug("Refreshed SensorLinx access token")
            return tokens.access_token

    def adopt(self, tokens: TokenSet) -> None:
        """Adopt an already-exchanged TokenSet (e.g. from config flow)."""
        self._tokens = tokens
        self.refresh_token = tokens.refresh_token


async def request_with_auth_retry(
    token_manager: TokenManager,
    do_request: Callable[[str], Awaitable[Any]],
    *,
    is_unauthorized: Callable[[Any], bool],
) -> Any:
    """Run ``do_request(access_token)``; on a 401 result, force one token
    refresh and retry exactly once.

    ``do_request`` returns a result object; ``is_unauthorized`` decides
    whether that result represents HTTP 401. This keeps the retry policy
    testable without a real HTTP stack and is used by the vendored
    pysensorlinx client.
    """
    token = await token_manager.async_get_access_token()
    result = await do_request(token)
    if is_unauthorized(result):
        _LOGGER.debug("Got 401; forcing token refresh and retrying once")
        token = await token_manager.async_get_access_token(force_refresh=True)
        result = await do_request(token)
    return result
