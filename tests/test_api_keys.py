"""``client.api_keys``: list, create and delete, on both clients."""

from datetime import datetime, timezone
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from promptguard.client import PromptGuard, PromptGuardAsync, PromptGuardError


def _make_sync_client(**kw: Any) -> PromptGuard:
    return PromptGuard(api_key="pg_test", **kw)


def _make_async_client(**kw: Any) -> PromptGuardAsync:
    return PromptGuardAsync(api_key="pg_test", **kw)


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

    def test_delete_of_no_key_is_refused_before_it_is_sent(self):
        c = _make_sync_client()
        with patch.object(c._http, "request") as sent, pytest.raises(ValueError, match="key_id"):
            c.api_keys.delete("")
        sent.assert_not_called()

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
