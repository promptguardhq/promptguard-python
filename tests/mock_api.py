"""Drive the public clients against an in-memory API, sync and async alike.

``MockApi`` swaps only the transport of a real client, so URL building,
headers, retries and the redirect policy are the ones a user gets.
"""

from __future__ import annotations

import asyncio
import inspect
from typing import TYPE_CHECKING, Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from promptguard import GuardClient, PromptGuard, PromptGuardAsync

if TYPE_CHECKING:
    from collections.abc import Callable

BASE_URL = "https://api.example.test/api/v1"
KEY = "pg_test_key"

both_clients = pytest.mark.parametrize("kind", ["sync", "async"])


class MockApi:
    """Answers with ``responses`` in order (the last one repeats) and records
    every request and every retry sleep."""

    def __init__(self, *responses: httpx.Response | Exception | Callable[..., Any]):
        self.responses = list(responses)
        self.requests: list[httpx.Request] = []
        self.sleeps: list[float] = []

    def _answer(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        answer = self.responses[min(len(self.requests), len(self.responses)) - 1]
        if isinstance(answer, Exception):
            raise answer
        if callable(answer):
            return answer(request)
        # A fresh Response each time: httpx binds one to its request.
        return httpx.Response(answer.status_code, headers=answer.headers, content=answer.content)

    def run(self, kind: str, call: Callable[[Any], Any], **client_args: Any) -> Any:
        """``call(client)`` on the client ``kind`` names, awaited if need be."""
        client_args = {"api_key": KEY, "base_url": BASE_URL, **client_args}
        if kind == "sync":
            return self._run_sync(PromptGuard(**client_args), call)
        return asyncio.run(self._run_async(client_args, call))

    def guard(self, kind: str, messages: Any) -> Any:
        """A ``GuardClient`` scan, sync or async, against this API."""
        name = "scan" if kind == "sync" else "scan_async"
        return self.guard_call(kind, lambda g: getattr(g, name)(messages))

    def scan_many(self, kind: str, items: Any, **kwargs: Any) -> Any:
        name = "scan_many" if kind == "sync" else "scan_many_async"
        return self.guard_call(kind, lambda g: getattr(g, name)(items, **kwargs))

    def guard_call(self, kind: str, call: Callable[[GuardClient], Any]) -> Any:
        """``call(guard)`` on a client of this API, awaited for ``async``."""
        with GuardClient(api_key=KEY, base_url=BASE_URL) as guard:
            transport = httpx.MockTransport(self._answer)
            if kind == "sync":
                guard._sync_client = httpx.Client(transport=transport)
                return call(guard)

            async def run() -> Any:
                async with httpx.AsyncClient(transport=transport) as client:
                    with patch.object(guard, "_ensure_async_client", return_value=client):
                        return await call(guard)

            return asyncio.run(run())

    def _run_sync(self, client: PromptGuard, call: Callable[[Any], Any]) -> Any:
        with client, patch("time.sleep", side_effect=self.sleeps.append):
            client._http._mounts = {}
            client._http._transport = httpx.MockTransport(self._answer)
            result = call(client)
            return list(result) if inspect.isgenerator(result) else result

    async def _run_async(self, client_args: dict[str, Any], call: Callable[[Any], Any]) -> Any:
        sleep = AsyncMock(side_effect=self.sleeps.append)
        async with PromptGuardAsync(**client_args) as client:
            client._http._mounts = {}
            client._http._transport = httpx.MockTransport(self._answer)
            with patch("asyncio.sleep", sleep):
                result = call(client)
                if inspect.isasyncgen(result):
                    return [item async for item in result]
                return await result


def error(status: int, code: str, headers: dict[str, str] | None = None, **fields: Any):
    body = {"error": {"message": "No.", "type": "some_type", "code": code, **fields}}
    return httpx.Response(status, json=body, headers=headers)
