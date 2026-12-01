"""
Tests for PromptGuard and PromptGuardAsync clients.

Covers:
- Sync/async API namespace parity
- Retry/backoff logic
- SDK version headers
"""

import inspect
from datetime import datetime, timezone
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from promptguard._version import __version__
from promptguard.client import (
    _SDK_LANG,
    PromptGuard,
    PromptGuardAsync,
    PromptGuardError,
    _ensure_proxy_suffix,
    _sdk_headers,
)
from promptguard.config import Config

# ── Helpers ────────────────────────────────────────────────────────────


def _ok_response(data=None, status=200):
    return httpx.Response(
        status_code=status,
        json=data or {"ok": True},
        request=httpx.Request("POST", "http://test"),
    )


def _err_response(status=500, msg="fail", code="ERR"):
    return httpx.Response(
        status_code=status,
        json={"error": {"message": msg, "code": code}},
        request=httpx.Request("POST", "http://test"),
    )


def _make_sync_client(**kw):
    return PromptGuard(api_key="pg_test", **kw)


def _make_async_client(**kw):
    return PromptGuardAsync(api_key="pg_test", **kw)


# ── Sync client namespace parity ──────────────────────────────────────


class TestSyncClientNamespaces:
    def test_has_all_namespaces(self):
        c = _make_sync_client()
        assert hasattr(c, "chat")
        assert hasattr(c.chat, "completions")
        assert hasattr(c, "security")
        assert hasattr(c, "agent")
        assert hasattr(c, "redteam")

    def test_chat_completions_create(self):
        c = _make_sync_client()
        assert callable(c.chat.completions.create)

    def test_security_scan_and_redact(self):
        c = _make_sync_client()
        assert callable(c.security.scan)
        assert callable(c.security.redact)

    def test_agent_validate_tool_and_stats(self):
        c = _make_sync_client()
        assert callable(c.agent.validate_tool)
        assert callable(c.agent.stats)

    def test_redteam_methods(self):
        c = _make_sync_client()
        assert callable(c.redteam.list_tests)
        assert callable(c.redteam.run_test)
        assert callable(c.redteam.run_all)
        assert callable(c.redteam.run_custom)


# ── Async client namespace parity ─────────────────────────────────────


class TestAsyncClientNamespaces:
    def test_has_all_namespaces(self):
        c = _make_async_client()
        assert hasattr(c, "chat")
        assert hasattr(c.chat, "completions")
        assert hasattr(c, "security")
        assert hasattr(c, "agent")
        assert hasattr(c, "redteam")

    def test_chat_completions_create_is_coroutine(self):
        c = _make_async_client()
        assert inspect.iscoroutinefunction(c.chat.completions.create)

    def test_security_scan_is_coroutine(self):
        c = _make_async_client()
        assert inspect.iscoroutinefunction(c.security.scan)

    def test_security_redact_is_coroutine(self):
        c = _make_async_client()
        assert inspect.iscoroutinefunction(c.security.redact)

    def test_agent_validate_tool_is_coroutine(self):
        c = _make_async_client()
        assert inspect.iscoroutinefunction(c.agent.validate_tool)

    def test_redteam_run_test_is_coroutine(self):
        c = _make_async_client()
        assert inspect.iscoroutinefunction(c.redteam.run_test)


# ── SDK headers ───────────────────────────────────────────────────────


class TestSDKHeaders:
    def test_sync_headers(self):
        c = _make_sync_client()
        h = _sdk_headers(c.config.api_key)
        assert h["X-PromptGuard-SDK"] == _SDK_LANG
        assert h["X-PromptGuard-Version"] == __version__
        assert h["X-API-Key"] == c.config.api_key

    def test_async_headers(self):
        c = _make_async_client()
        h = _sdk_headers(c.config.api_key)
        assert h["X-PromptGuard-SDK"] == _SDK_LANG
        assert h["X-PromptGuard-Version"] == __version__
        assert h["X-API-Key"] == c.config.api_key


# ── Retry logic (sync) ───────────────────────────────────────────────


class TestSyncRetry:
    @patch("time.sleep")
    def test_retries_on_500(self, mock_sleep):
        c = _make_sync_client()
        c._http = MagicMock()
        c._http.request.side_effect = [
            _err_response(500),
            _err_response(500),
            _ok_response({"result": "ok"}),
        ]
        result = c._request("POST", "/test")
        assert result == {"result": "ok"}
        assert c._http.request.call_count == 3
        assert mock_sleep.call_count == 2

    @patch("time.sleep")
    def test_retries_on_429(self, mock_sleep):
        c = _make_sync_client()
        c._http = MagicMock()
        c._http.request.side_effect = [
            _err_response(429),
            _ok_response(),
        ]
        result = c._request("POST", "/test")
        assert result == {"ok": True}
        assert mock_sleep.call_count == 1

    @patch("time.sleep")
    def test_no_retry_on_400(self, mock_sleep):
        c = _make_sync_client()
        c._http = MagicMock()
        c._http.request.return_value = _err_response(400)
        with pytest.raises(PromptGuardError) as exc:
            c._request("POST", "/test")
        assert exc.value.status_code == 400
        assert c._http.request.call_count == 1
        mock_sleep.assert_not_called()

    @patch("time.sleep")
    def test_exhausts_retries(self, mock_sleep):
        cfg = Config(api_key="pg_test", max_retries=2)
        c = PromptGuard(config=cfg)
        c._http = MagicMock()
        c._http.request.return_value = _err_response(503)
        with pytest.raises(PromptGuardError):
            c._request("POST", "/test")
        assert c._http.request.call_count == 3  # initial + 2 retries

    @patch("time.sleep")
    def test_retries_on_transport_error(self, mock_sleep):
        c = _make_sync_client()
        c._http = MagicMock()
        c._http.request.side_effect = [
            httpx.ConnectError("refused"),
            _ok_response({"recovered": True}),
        ]
        result = c._request("POST", "/test")
        assert result == {"recovered": True}

    @patch("time.sleep")
    def test_exponential_backoff(self, mock_sleep):
        cfg = Config(api_key="pg_test", max_retries=3, retry_delay=1.0)
        c = PromptGuard(config=cfg)
        c._http = MagicMock()
        c._http.request.side_effect = [
            _err_response(500),
            _err_response(500),
            _err_response(500),
            _ok_response(),
        ]
        c._request("POST", "/test")
        delays = [call.args[0] for call in mock_sleep.call_args_list]
        assert delays == [1.0, 2.0, 4.0]


# ── Retry logic (async) ──────────────────────────────────────────────


class TestAsyncRetry:
    @pytest.mark.asyncio
    @patch("asyncio.sleep", new_callable=AsyncMock)
    async def test_retries_on_500(self, mock_sleep):
        c = _make_async_client()
        c._http = AsyncMock()
        c._http.request = AsyncMock(
            side_effect=[
                _err_response(500),
                _err_response(500),
                _ok_response({"result": "ok"}),
            ]
        )
        result = await c._request("POST", "/test")
        assert result == {"result": "ok"}
        assert c._http.request.call_count == 3
        assert mock_sleep.call_count == 2

    @pytest.mark.asyncio
    @patch("asyncio.sleep", new_callable=AsyncMock)
    async def test_no_retry_on_400(self, mock_sleep):
        c = _make_async_client()
        c._http = AsyncMock()
        c._http.request = AsyncMock(return_value=_err_response(400))
        with pytest.raises(PromptGuardError) as exc:
            await c._request("POST", "/test")
        assert exc.value.status_code == 400
        mock_sleep.assert_not_called()

    @pytest.mark.asyncio
    @patch("asyncio.sleep", new_callable=AsyncMock)
    async def test_retries_on_transport_error(self, mock_sleep):
        c = _make_async_client()
        c._http = AsyncMock()
        c._http.request = AsyncMock(
            side_effect=[
                httpx.ConnectError("refused"),
                _ok_response({"recovered": True}),
            ]
        )
        result = await c._request("POST", "/test")
        assert result == {"recovered": True}


# ── 2xx with non-JSON body ────────────────────────────────────────────


def _non_json_response(status=200):
    # A 2xx with a text/plain body: ``.json()`` raises json.JSONDecodeError.
    return httpx.Response(
        status_code=status,
        text="<html>gateway hiccup</html>",
        request=httpx.Request("POST", "http://test"),
    )


class TestNonJsonBody:
    def test_sync_non_json_2xx_raises_typed_error(self):
        c = _make_sync_client()
        c._http = MagicMock()
        c._http.request.return_value = _non_json_response(200)
        with pytest.raises(PromptGuardError) as exc:
            c._request("POST", "/test")
        assert exc.value.code == "INVALID_RESPONSE"
        assert exc.value.status_code == 200

    def test_sync_non_json_204ish_raises_typed_error(self):
        c = _make_sync_client()
        c._http = MagicMock()
        c._http.request.return_value = _non_json_response(202)
        with pytest.raises(PromptGuardError) as exc:
            c._request("POST", "/test")
        assert exc.value.code == "INVALID_RESPONSE"
        assert exc.value.status_code == 202

    @pytest.mark.asyncio
    async def test_async_non_json_2xx_raises_typed_error(self):
        c = _make_async_client()
        c._http = AsyncMock()
        c._http.request = AsyncMock(return_value=_non_json_response(200))
        with pytest.raises(PromptGuardError) as exc:
            await c._request("POST", "/test")
        assert exc.value.code == "INVALID_RESPONSE"
        assert exc.value.status_code == 200


# ── Context managers ──────────────────────────────────────────────────


class TestContextManagers:
    def test_sync_context_manager(self):
        with _make_sync_client() as c:
            assert c is not None

    @pytest.mark.asyncio
    async def test_async_context_manager(self):
        async with _make_async_client() as c:
            assert c is not None


# ── Validation ────────────────────────────────────────────────────────


class TestValidation:
    def test_sync_requires_api_key(self):
        with pytest.raises(ValueError, match="API key"):
            PromptGuard(api_key="")

    def test_async_requires_api_key(self):
        with pytest.raises(ValueError, match="API key"):
            PromptGuardAsync(api_key="")


# ── Quota error parsing ──────────────────────────────────────────────


def _quota_response():
    return httpx.Response(
        status_code=429,
        json={
            "error": {
                "message": "Monthly quota of 10,000 requests exceeded.",
                "type": "quota_exceeded",
                "code": "monthly_quota_exceeded",
                "current_plan": "free",
                "requests_used": 10000,
                "requests_limit": 10000,
                "upgrade_url": "https://app.promptguard.co/billing",
            }
        },
        request=httpx.Request("POST", "http://test"),
    )


# ── Proxy base-URL suffix logic ──────────────────────────────────────


class TestEnsureProxySuffix:
    @pytest.mark.parametrize(
        ("base_url", "expected"),
        [
            # Appends /proxy when missing.
            (
                "https://api.promptguard.co/api/v1",
                "https://api.promptguard.co/api/v1/proxy",
            ),
            # Trailing slash is stripped before appending.
            (
                "https://api.promptguard.co/api/v1/",
                "https://api.promptguard.co/api/v1/proxy",
            ),
            # Already suffixed -> unchanged.
            (
                "https://api.promptguard.co/api/v1/proxy",
                "https://api.promptguard.co/api/v1/proxy",
            ),
            # Already suffixed with trailing slash -> normalized.
            (
                "https://api.promptguard.co/api/v1/proxy/",
                "https://api.promptguard.co/api/v1/proxy",
            ),
            # Host with explicit port is preserved.
            (
                "http://localhost:8080/api/v1",
                "http://localhost:8080/api/v1/proxy",
            ),
        ],
    )
    def test_examples(self, base_url, expected):
        assert _ensure_proxy_suffix(base_url) == expected

    def test_preserves_query_string(self):
        assert (
            _ensure_proxy_suffix("https://api.promptguard.co/api/v1?foo=bar")
            == "https://api.promptguard.co/api/v1/proxy?foo=bar"
        )

    def test_preserves_query_string_with_trailing_slash(self):
        assert (
            _ensure_proxy_suffix("https://api.promptguard.co/api/v1/?foo=bar")
            == "https://api.promptguard.co/api/v1/proxy?foo=bar"
        )

    def test_preserves_fragment(self):
        assert (
            _ensure_proxy_suffix("https://api.promptguard.co/api/v1#frag")
            == "https://api.promptguard.co/api/v1/proxy#frag"
        )

    def test_does_not_double_append_with_query(self):
        assert (
            _ensure_proxy_suffix("https://api.promptguard.co/api/v1/proxy?x=1")
            == "https://api.promptguard.co/api/v1/proxy?x=1"
        )

    def test_does_not_match_proxy_as_substring(self):
        # A segment that merely contains "proxy" must still get the suffix.
        assert (
            _ensure_proxy_suffix("https://api.promptguard.co/api/v1/myproxy")
            == "https://api.promptguard.co/api/v1/myproxy/proxy"
        )


# ── Quota error parsing ──────────────────────────────────────────────


class TestProxyErrorLinksToItsEvent:
    """promptguard#1148: the proxy client's error names the event's page, from
    ``error.dashboard_url`` or the ``x-promptguard-dashboard-url`` header."""

    PAGE = "https://app.promptguard.co/dashboard/projects/proj-1/interactions/evt-7"

    def _raise(self, response):
        c = _make_sync_client()
        c._http = MagicMock()
        c._http.request.return_value = response
        with pytest.raises(PromptGuardError) as exc:
            c._request("POST", "/test")
        return exc.value

    def _blocked(self, error=None, headers=None):
        return httpx.Response(
            status_code=400,
            json={"error": {"message": "Blocked", "code": "policy_violation", **(error or {})}},
            headers=headers,
            request=httpx.Request("POST", "http://test"),
        )

    def test_reads_the_error_body(self):
        err = self._raise(self._blocked({"dashboard_url": self.PAGE}))
        assert err.dashboard_url == self.PAGE

    def test_falls_back_to_the_header(self):
        err = self._raise(self._blocked(headers={"x-promptguard-dashboard-url": self.PAGE}))
        assert err.dashboard_url == self.PAGE

    def test_none_when_the_proxy_names_no_page(self):
        assert self._raise(self._blocked()).dashboard_url is None
        assert self._raise(self._blocked({"dashboard_url": "ftp://x"})).dashboard_url is None


class TestQuotaErrorParsing:
    @patch("time.sleep")
    def test_quota_error_includes_upgrade_url(self, mock_sleep):
        c = _make_sync_client()
        c._http = MagicMock()
        c._http.request.return_value = _quota_response()
        with pytest.raises(PromptGuardError) as exc:
            c._request("POST", "/test")
        assert exc.value.status_code == 429
        assert exc.value.code == "monthly_quota_exceeded"
        assert exc.value.error_type == "quota_exceeded"
        assert exc.value.upgrade_url == "https://app.promptguard.co/billing"
        assert exc.value.current_plan == "free"
        assert exc.value.requests_used == 10000
        assert exc.value.requests_limit == 10000


class TestRemovedNamespacesStayRemoved:
    """scrape, embeddings and completions called routes that do not exist.

    /api/v1/scrape and /api/v1/completions were deleted from the backend on
    2026-02-18 and nobody updated the SDK; /api/v1/embeddings was never built at
    all -- it appears only in an old scope-mapping list. All three 404'd for
    every caller. They are gone, and this fails if one comes back without the
    endpoint behind it.
    """

    @pytest.mark.parametrize("namespace", ["scrape", "embeddings", "completions"])
    def test_sync_client_does_not_offer_it(self, namespace):
        assert not hasattr(_make_sync_client(), namespace)

    @pytest.mark.parametrize("namespace", ["scrape", "embeddings", "completions"])
    def test_async_client_does_not_offer_it(self, namespace):
        assert not hasattr(_make_async_client(), namespace)

    def test_chat_completions_is_untouched(self):
        """`chat.completions` is a different thing and is very much alive."""
        assert hasattr(_make_sync_client().chat, "completions")


def test_security_scan_result_names_the_keys_the_api_sends() -> None:
    from typing import get_type_hints

    from promptguard import SecurityScanResult

    keys = set(get_type_hints(SecurityScanResult))
    assert {"blocked", "decision", "threatType", "eventId", "flagged", "threshold"} <= keys
    assert "threat_type" not in keys


# ── API keys ──────────────────────────────────────────────────────────


def _answer(status: int, body: Any = None) -> httpx.Response:
    request = httpx.Request("GET", "http://test")
    if body is None:
        return httpx.Response(status, request=request)
    return httpx.Response(status, json=body, request=request)


_MADE = {"key": "pg_live_secret", "id": "key-1", "name": "batch", "prefix": "pg_live_abc"}


class TestApiKeys:
    def test_list_reads_the_keys_of_the_calling_keys_organization(self):
        c = _make_sync_client()
        with patch.object(c._http, "request", return_value=_answer(200, [{"id": "key-1"}])) as sent:
            assert c.api_keys.list() == [{"id": "key-1"}]
        method, url = sent.call_args.args
        assert (method, url.endswith("/api-keys")) == ("GET", True)

    def test_create_sends_what_it_is_given_and_nothing_else(self):
        c = _make_sync_client()
        with patch.object(c._http, "request", return_value=_answer(200, _MADE)) as sent:
            made = c.api_keys.create(
                "batch",
                permissions=["scan:write"],
                expires_at="2026-12-31T00:00:00Z",
                monthly_request_cap=500,
            )
        assert made["key"] == "pg_live_secret"
        assert sent.call_args.kwargs["json"] == {
            "name": "batch",
            "permissions": ["scan:write"],
            "expires_at": "2026-12-31T00:00:00Z",
            "monthly_request_cap": 500,
        }

    def test_create_takes_a_datetime(self):
        c = _make_sync_client()
        with patch.object(c._http, "request", return_value=_answer(200, _MADE)) as sent:
            c.api_keys.create(
                "batch",
                permissions=["scan:write"],
                expires_at=datetime(2026, 12, 31, tzinfo=timezone.utc),
            )
        assert sent.call_args.kwargs["json"]["expires_at"] == "2026-12-31T00:00:00+00:00"

    def test_create_needs_its_scopes_named(self):
        c = _make_sync_client()
        with pytest.raises(TypeError):
            c.api_keys.create("batch")  # type: ignore[call-arg]
        with (
            patch.object(c._http, "request") as sent,
            pytest.raises(ValueError, match="permissions"),
        ):
            c.api_keys.create("batch", permissions=[])
        sent.assert_not_called()

    @pytest.mark.parametrize(
        "failure", [httpx.ReadTimeout("slow"), _answer(503, {"error": {}})], ids=["timeout", "503"]
    )
    def test_create_is_never_sent_twice(self, failure):
        """A create whose answer was lost may have made a key nobody holds."""
        c = _make_sync_client(max_retries=3, retry_delay=0)
        outcome = (
            {"side_effect": failure}
            if isinstance(failure, Exception)
            else {"return_value": failure}
        )
        with (
            patch.object(c._http, "request", **outcome) as sent,
            pytest.raises((httpx.TransportError, PromptGuardError)),
        ):
            c.api_keys.create("batch", permissions=["scan:write"])
        assert sent.call_count == 1

    def test_delete_takes_the_empty_answer(self):
        c = _make_sync_client()
        with patch.object(c._http, "request", return_value=_answer(204)) as sent:
            assert c.api_keys.delete("key/1") is None
        method, url = sent.call_args.args
        assert method == "DELETE"
        assert url.endswith("/api-keys/key%2F1")

    def test_a_refusal_is_the_typed_error(self):
        c = _make_sync_client()
        refused = _answer(403, {"error": {"message": "no", "code": "scope_denied"}})
        with (
            patch.object(c._http, "request", return_value=refused),
            pytest.raises(PromptGuardError) as err,
        ):
            c.api_keys.list()
        assert err.value.code == "scope_denied"

    @pytest.mark.asyncio
    async def test_async_parity(self):
        c = _make_async_client(max_retries=3, retry_delay=0)
        with patch.object(
            c._http, "request", AsyncMock(side_effect=[_answer(200, [{"id": "k"}]), _answer(204)])
        ):
            assert await c.api_keys.list() == [{"id": "k"}]
            assert await c.api_keys.delete("k") is None
        with (
            patch.object(
                c._http, "request", AsyncMock(side_effect=httpx.ReadTimeout("slow"))
            ) as sent,
            pytest.raises(httpx.ReadTimeout),
        ):
            await c.api_keys.create("batch", permissions=["scan:write"])
        assert sent.call_count == 1
