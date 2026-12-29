"""Unit tests for the OIDC module. Standalone: no HA, no aiohttp.

Run: python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import base64
import hashlib
import sys
import time
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "custom_components" / "hbx_controls")
)

import oidc  # noqa: E402
from oidc import (  # noqa: E402
    InvalidCallbackError,
    OIDCClient,
    TokenExchangeError,
    TokenManager,
    TokenSet,
    build_authorization_url,
    generate_pkce_pair,
    generate_state,
    parse_callback,
    request_with_auth_retry,
)


class FakeResponse:
    def __init__(self, status: int, payload: dict):
        self.status = status
        self._payload = payload

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def json(self):
        return self._payload

    async def text(self):
        return str(self._payload)


class FakeSession:
    """Duck-typed aiohttp session recording posts, replaying responses."""

    def __init__(self, responses: list[tuple[int, dict]]):
        self._responses = list(responses)
        self.posts: list[dict] = []

    def post(self, url, data=None, headers=None):
        self.posts.append({"url": url, "data": data, "headers": headers})
        status, payload = self._responses.pop(0)
        return FakeResponse(status, payload)


def token_payload(access="access-1", refresh="refresh-1", expires_in=300):
    return {
        "access_token": access,
        "refresh_token": refresh,
        "expires_in": expires_in,
        "refresh_expires_in": 0,
        "scope": oidc.SCOPE,
        "token_type": "Bearer",
    }


class TestPKCE(unittest.TestCase):
    def test_challenge_is_s256_of_verifier(self):
        verifier, challenge = generate_pkce_pair()
        expected = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .rstrip(b"=")
            .decode()
        )
        self.assertEqual(challenge, expected)
        self.assertNotIn("=", challenge)
        self.assertGreaterEqual(len(verifier), 43)

    def test_pairs_are_unique(self):
        self.assertNotEqual(generate_pkce_pair(), generate_pkce_pair())
        self.assertNotEqual(generate_state(), generate_state())

    def test_authorization_url_parameters(self):
        _, challenge = generate_pkce_pair()
        url = build_authorization_url(challenge, "state-123")
        parsed = urlparse(url)
        self.assertEqual(
            f"{parsed.scheme}://{parsed.netloc}{parsed.path}",
            oidc.AUTHORIZATION_ENDPOINT,
        )
        qs = parse_qs(parsed.query)
        self.assertEqual(qs["client_id"], ["mobile"])
        self.assertEqual(qs["redirect_uri"], [oidc.REDIRECT_URI])
        self.assertEqual(qs["response_type"], ["code"])
        self.assertEqual(qs["scope"], ["openid profile email offline_access"])
        self.assertEqual(qs["state"], ["state-123"])
        self.assertEqual(qs["code_challenge_method"], ["S256"])
        self.assertEqual(qs["code_challenge"], [challenge])


class TestParseCallback(unittest.TestCase):
    def test_full_url(self):
        url = (
            "com.hbxcontrols.sensorlinx://oauth/callback"
            "?code=abc123&state=xyz&session_state=s1"
        )
        self.assertEqual(parse_callback(url, "xyz"), "abc123")

    def test_bare_code(self):
        self.assertEqual(parse_callback("  abc123  ", "xyz"), "abc123")

    def test_query_string_only(self):
        self.assertEqual(parse_callback("code=abc123&state=xyz", "xyz"), "abc123")

    def test_state_mismatch_rejected(self):
        url = "com.hbxcontrols.sensorlinx://oauth/callback?code=abc&state=evil"
        with self.assertRaises(InvalidCallbackError):
            parse_callback(url, "xyz")

    def test_missing_state_rejected_when_expected(self):
        url = "com.hbxcontrols.sensorlinx://oauth/callback?code=abc"
        with self.assertRaises(InvalidCallbackError):
            parse_callback(url, "xyz")

    def test_error_param_rejected(self):
        url = (
            "com.hbxcontrols.sensorlinx://oauth/callback"
            "?error=access_denied&state=xyz"
        )
        with self.assertRaises(InvalidCallbackError):
            parse_callback(url, "xyz")

    def test_empty_and_garbage_rejected(self):
        for bad in ["", "   ", "not a code", "https://example.com/nope"]:
            with self.assertRaises(InvalidCallbackError, msg=bad):
                parse_callback(bad, "xyz")


class TestTokenClient(unittest.IsolatedAsyncioTestCase):
    async def test_exchange_code_posts_expected_form(self):
        session = FakeSession([(200, token_payload())])
        client = OIDCClient(session)
        tokens = await client.exchange_code("code-1", "verifier-1")
        self.assertEqual(tokens.access_token, "access-1")
        self.assertEqual(tokens.refresh_token, "refresh-1")
        post = session.posts[0]
        self.assertEqual(post["url"], oidc.TOKEN_ENDPOINT)
        self.assertEqual(
            post["data"],
            {
                "grant_type": "authorization_code",
                "client_id": "mobile",
                "code": "code-1",
                "redirect_uri": oidc.REDIRECT_URI,
                "code_verifier": "verifier-1",
            },
        )

    async def test_refresh_posts_expected_form(self):
        session = FakeSession([(200, token_payload("a2", "r2"))])
        tokens = await OIDCClient(session).refresh("r1")
        self.assertEqual(tokens.refresh_token, "r2")
        self.assertEqual(
            session.posts[0]["data"],
            {
                "grant_type": "refresh_token",
                "client_id": "mobile",
                "refresh_token": "r1",
            },
        )

    async def test_invalid_grant_raises_typed_error(self):
        session = FakeSession(
            [(400, {"error": "invalid_grant", "error_description": "expired"})]
        )
        with self.assertRaises(TokenExchangeError) as ctx:
            await OIDCClient(session).refresh("dead")
        self.assertTrue(ctx.exception.is_invalid_grant)

    async def test_missing_tokens_rejected(self):
        session = FakeSession([(200, {"access_token": "only"})])
        with self.assertRaises(TokenExchangeError):
            await OIDCClient(session).refresh("r1")


class TestTokenManager(unittest.IsolatedAsyncioTestCase):
    async def test_refresh_persists_rotation_and_caches(self):
        session = FakeSession([(200, token_payload("a1", "r2"))])
        persisted = []
        manager = TokenManager(
            client=OIDCClient(session),
            refresh_token="r1",
            on_refresh=persisted.append,
        )
        self.assertEqual(await manager.async_get_access_token(), "a1")
        self.assertEqual(persisted, ["r2"])
        self.assertEqual(manager.refresh_token, "r2")
        # Second call uses cache: no extra HTTP post.
        self.assertEqual(await manager.async_get_access_token(), "a1")
        self.assertEqual(len(session.posts), 1)

    async def test_expired_token_refreshes_again(self):
        session = FakeSession(
            [(200, token_payload("a1", "r2")), (200, token_payload("a2", "r3"))]
        )
        manager = TokenManager(client=OIDCClient(session), refresh_token="r1")
        await manager.async_get_access_token()
        manager._tokens.expires_at = time.time() - 1  # force expiry
        self.assertEqual(await manager.async_get_access_token(), "a2")
        self.assertEqual(session.posts[1]["data"]["refresh_token"], "r2")

    async def test_force_refresh(self):
        session = FakeSession(
            [(200, token_payload("a1", "r2")), (200, token_payload("a2", "r3"))]
        )
        manager = TokenManager(client=OIDCClient(session), refresh_token="r1")
        await manager.async_get_access_token()
        self.assertEqual(
            await manager.async_get_access_token(force_refresh=True), "a2"
        )

    async def test_dead_refresh_token_propagates(self):
        session = FakeSession([(400, {"error": "invalid_grant"})])
        manager = TokenManager(client=OIDCClient(session), refresh_token="dead")
        with self.assertRaises(TokenExchangeError) as ctx:
            await manager.async_get_access_token()
        self.assertTrue(ctx.exception.is_invalid_grant)


class TestAuthRetry(unittest.IsolatedAsyncioTestCase):
    async def test_401_triggers_one_refresh_and_retry(self):
        session = FakeSession(
            [(200, token_payload("a1", "r2")), (200, token_payload("a2", "r3"))]
        )
        manager = TokenManager(client=OIDCClient(session), refresh_token="r1")
        seen_tokens = []

        async def do_request(token):
            seen_tokens.append(token)
            return 401 if len(seen_tokens) == 1 else 200

        result = await request_with_auth_retry(
            manager, do_request, is_unauthorized=lambda r: r == 401
        )
        self.assertEqual(result, 200)
        self.assertEqual(seen_tokens, ["a1", "a2"])  # refreshed token on retry
        self.assertEqual(len(session.posts), 2)

    async def test_second_401_is_returned_not_looped(self):
        session = FakeSession(
            [(200, token_payload("a1", "r2")), (200, token_payload("a2", "r3"))]
        )
        manager = TokenManager(client=OIDCClient(session), refresh_token="r1")
        calls = 0

        async def do_request(token):
            nonlocal calls
            calls += 1
            return 401

        result = await request_with_auth_retry(
            manager, do_request, is_unauthorized=lambda r: r == 401
        )
        self.assertEqual(result, 401)
        self.assertEqual(calls, 2)  # exactly one retry

    async def test_success_does_not_refresh(self):
        session = FakeSession([(200, token_payload())])
        manager = TokenManager(client=OIDCClient(session), refresh_token="r1")

        async def do_request(token):
            return 200

        result = await request_with_auth_retry(
            manager, do_request, is_unauthorized=lambda r: r == 401
        )
        self.assertEqual(result, 200)
        self.assertEqual(len(session.posts), 1)


class TestTokenSet(unittest.TestCase):
    def test_expiry_with_skew(self):
        tokens = TokenSet.from_response(token_payload(expires_in=300), now=1000.0)
        self.assertEqual(tokens.expires_at, 1300.0)
        self.assertFalse(tokens.is_expired(now=1200.0))
        self.assertTrue(tokens.is_expired(now=1250.0))  # within 60s skew


if __name__ == "__main__":
    unittest.main()
