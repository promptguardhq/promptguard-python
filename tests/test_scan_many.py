"""``scan_many``: every item answered, nothing sent or billed in vain."""

from __future__ import annotations

import asyncio
import json
import threading
import time
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from promptguard import GuardApiError, ScanManyResult
from tests.mock_api import MockApi, both_clients, error


def _text(request: httpx.Request) -> str:
    return json.loads(request.content)["messages"][-1]["content"]


def _allow(text: str) -> httpx.Response:
    return httpx.Response(200, json={"decision": "allow", "event_id": text})


def _answering(**special: httpx.Response | Exception) -> MockApi:
    """Allows every text, except those ``special`` names."""

    def answer(request):
        text = _text(request)
        response = special.get(text) or _allow(text)
        if isinstance(response, Exception):
            raise response
        return httpx.Response(
            response.status_code, headers=response.headers, content=response.content
        )

    return MockApi(answer)


@pytest.fixture
def pauses():
    """Every Retry-After wait, not waited for."""
    waited: list[float] = []

    def record(_stopped, seconds):
        waited.append(seconds)

    with (
        patch("promptguard.guard._pause", side_effect=record),
        patch("promptguard.guard._pause_async", AsyncMock(side_effect=record)),
    ):
        yield waited


@both_clients
class TestScanMany:
    def test_results_are_in_input_order(self, kind):
        def answer(request):
            text = _text(request)
            time.sleep(0.02 if text == "t0" else 0)
            return _allow(text)

        results = MockApi(answer).scan_many(kind, (f"t{i}" for i in range(9)))
        assert [r.index for r in results] == list(range(9))
        assert [r.decision.event_id for r in results] == [f"t{i}" for i in range(9)]
        assert all(isinstance(r, ScanManyResult) and r.error is None for r in results)

    def test_strings_and_message_lists_become_the_same_request_scan_sends(self, kind):
        api = _answering()
        messages = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]
        api.scan_many(kind, ["a", messages], concurrency=1, model="m", context={"k": 1})
        assert [json.loads(r.content) for r in api.requests] == [
            {
                "messages": [{"role": "user", "content": "a"}],
                "direction": "input",
                "model": "m",
                "context": {"k": 1},
            },
            {"messages": messages, "direction": "input", "model": "m", "context": {"k": 1}},
        ]

    def test_an_output_string_is_the_assistants(self, kind):
        api = _answering()
        api.scan_many(kind, ["a"], direction="output")
        assert json.loads(api.requests[0].content)["messages"][0]["role"] == "assistant"

    def test_no_items_no_requests(self, kind):
        api = _answering()
        assert api.scan_many(kind, []) == []
        assert api.requests == []

    @pytest.mark.parametrize("concurrency", [0, -1, 17, 2.5, True])
    def test_concurrency_is_1_to_16(self, kind, concurrency):
        with pytest.raises(ValueError, match="1 to 16"):
            _answering().scan_many(kind, ["a"], concurrency=concurrency)

    @pytest.mark.parametrize("items", ["one text", b"bytes", {"role": "user"}])
    def test_one_item_passed_as_the_items_is_refused(self, kind, items):
        # Iterating it would scan, and bill, every character.
        api = _answering()
        with pytest.raises(TypeError, match="items"):
            api.scan_many(kind, items)
        assert api.requests == []

    @pytest.mark.parametrize(
        "failure",
        [
            httpx.Response(500),
            httpx.Response(503),
            httpx.ReadTimeout("slow"),
            error(422, "x"),
            httpx.Response(400, json={"error": {"code": ["x"]}}),
        ],
    )
    def test_a_failure_is_its_items_alone_and_is_not_retried(self, kind, failure, pauses):
        api = _answering(bad=failure)
        results = api.scan_many(kind, ["a", "bad", "b"], concurrency=1)
        assert [r.decision and r.decision.event_id for r in results] == ["a", None, "b"]
        assert isinstance(results[1].error, GuardApiError)
        # An error is never an allow, whatever fail_open says elsewhere.
        assert results[1].decision is None
        assert len(api.requests) == 3
        assert pauses == []

    @pytest.mark.parametrize("item", [None, 7, {"role": "user"}, [object()]])
    def test_an_item_that_cannot_be_sent_is_its_own_error(self, kind, item):
        api = _answering()
        results = api.scan_many(kind, [item, "b"])
        assert isinstance(results[0].error, GuardApiError)
        assert results[1].decision.allowed
        assert len(api.requests) == 1

    @pytest.mark.parametrize(
        "refusal",
        [
            error(401, "invalid_api_key"),
            error(403, "scope_denied"),
            error(429, "monthly_quota_exceeded", {"Retry-After": "1209600"}),
            error(429, "spending_limit_exceeded"),
            error(429, "api_key_request_cap_exceeded"),
            error(429, "subscription_inactive"),
            error(402, "upstream_spend_cap_reached"),
            error(429, "bot_detected"),
        ],
    )
    def test_a_refusal_of_the_key_stops_the_run(self, kind, refusal, pauses):
        api = _answering(bad=refusal)
        results = api.scan_many(kind, ["a", "bad", "b", "c"], concurrency=1)
        assert len(api.requests) == 2
        assert results[0].decision.allowed
        assert results[1].error.code == refusal.json()["error"]["code"]
        assert all(r.error is results[1].error for r in results[2:])
        assert [r.index for r in results] == [0, 1, 2, 3]
        assert pauses == []

    def test_another_403_is_one_items_failure(self, kind):
        api = _answering(bad=error(403, "ip_allowlist_error"))
        results = api.scan_many(kind, ["bad", "b"], concurrency=1)
        assert results[1].decision.allowed

    @pytest.mark.parametrize(
        ("headers", "wait"), [({"Retry-After": "7"}, 7), ({"Retry-After": "900"}, 60), ({}, 1)]
    )
    def test_a_rate_limit_is_waited_out(self, kind, headers, wait, pauses):
        api = MockApi(error(429, "rate_limit_exceeded", headers), _allow("a"))
        results = api.scan_many(kind, ["a"])
        assert results[0].decision.allowed
        assert pauses == [wait]

    def test_a_rate_limit_is_retried_three_times(self, kind, pauses):
        api = _answering(bad=error(429, "rate_limit_exceeded", {"Retry-After": "1"}))
        results = api.scan_many(kind, ["bad", "b"], concurrency=1)
        assert results[0].error.code == "rate_limit_exceeded"
        assert results[1].decision.allowed
        assert len(api.requests) == 5
        assert pauses == [1, 1, 1]

    def test_a_refusal_ends_another_items_wait(self, kind):
        """The waiting item is not sent again, and does not sleep its minute out."""
        limited = error(429, "rate_limit_exceeded", {"Retry-After": "60"})
        api = _answering(slow=limited, bad=error(401, "invalid_api_key"))
        started = time.monotonic()
        results = api.scan_many(kind, ["slow", "a", "bad", "c"], concurrency=2)
        assert time.monotonic() - started < 10
        assert [_text(r) for r in api.requests].count("slow") == 1
        assert results[0].error.code == "rate_limit_exceeded"
        assert results[3].error.code == "invalid_api_key"

    def test_items_are_taken_as_they_are_sent(self, kind):
        taken, answered, ahead = [], [], []

        def items():
            for i in range(20):
                taken.append(i)
                ahead.append(len(taken) - len(answered))
                yield f"t{i}"

        def answer(request):
            time.sleep(0.002)
            answered.append(1)
            return _allow(_text(request))

        MockApi(answer).scan_many(kind, items(), concurrency=3)
        assert max(ahead) <= 3

    def test_an_iterable_that_breaks_raises(self, kind):
        def items():
            yield "a"
            raise RuntimeError("disk")

        with pytest.raises(RuntimeError, match="disk"):
            _answering().scan_many(kind, items())


def test_sync_scans_run_at_once_up_to_the_limit():
    together = threading.Barrier(4, timeout=5)

    def answer(request):
        together.wait()  # breaks unless four are in flight
        return _allow(_text(request))

    results = MockApi(answer).scan_many("sync", ["t"] * 8, concurrency=4)
    assert all(r.decision for r in results)


def test_async_scans_run_at_once_up_to_the_limit():
    active, peak = 0, 0

    async def answer(request):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.005)
        active -= 1
        return _allow(_text(request))

    class AsyncApi(MockApi):
        async def _answer(self, request):
            return await answer(request)

    assert len(AsyncApi().scan_many("async", ["t"] * 8, concurrency=4)) == 8
    assert peak == 4
