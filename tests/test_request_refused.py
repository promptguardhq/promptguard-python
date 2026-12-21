"""A request the Guard API refuses (400, 413, 422) is never let through unscanned.

``fail_open`` covers an unavailable Guard API. A refusal of the request itself
is not an outage: letting it through would let a caller pad a prompt past the
Guard's limits to skip the scan.
"""

# ruff: noqa: F811  (guard_env is a pytest fixture imported from test_wrappers)
from __future__ import annotations

from unittest.mock import patch

import pytest

from promptguard.guard import GuardApiError, GuardClient, fail_open_applies
from promptguard.patches._base import wrap_async, wrap_sync
from tests.test_wrappers import (  # noqa: F401  (guard_env is a fixture)
    StubGuard,
    _decision,
    _extract_messages,
    _extract_response,
    guard_env,
)

REFUSED = [400, 413, 422]
OUTAGES = [None, 429, 500, 502, 503, 504]
MSG = [{"role": "user", "content": "hi"}]


@pytest.mark.parametrize("status", REFUSED)
def test_refused_request_is_not_an_outage(status):
    assert GuardApiError("refused", status).request_refused
    assert not fail_open_applies(GuardApiError("refused", status), True)


@pytest.mark.parametrize("status", OUTAGES)
def test_outage_still_fails_open(status):
    assert not GuardApiError("down", status).request_refused
    assert fail_open_applies(GuardApiError("down", status), True)
    assert not fail_open_applies(GuardApiError("down", status), False)


def test_any_other_failure_still_fails_open():
    assert fail_open_applies(RuntimeError("network"), True)


@pytest.mark.parametrize("status", REFUSED)
@pytest.mark.parametrize("mode", ["enforce", "monitor"])
def test_wrapped_call_raises_on_refused_input(guard_env, status, mode):
    guard_env(StubGuard(input_error=GuardApiError("too big", status)), mode=mode, fail_open=True)
    called = []
    wrapped = wrap_sync(lambda **k: called.append(k), _extract_messages, _extract_response)
    with pytest.raises(GuardApiError):
        wrapped(messages=MSG)
    assert called == [], "the provider must not be called with an unscanned prompt"


@pytest.mark.parametrize("status", REFUSED)
def test_wrapped_call_raises_on_refused_response(guard_env, status):
    guard_env(
        StubGuard(input_decision=_decision("allow"), output_error=GuardApiError("big", status)),
        scan_responses=True,
        fail_open=True,
    )
    wrapped = wrap_sync(lambda **k: {"text": "resp"}, _extract_messages, _extract_response)
    with pytest.raises(GuardApiError):
        wrapped(messages=MSG)


@pytest.mark.asyncio
@pytest.mark.parametrize("status", REFUSED)
async def test_async_wrapped_call_raises_on_refused_input(guard_env, status):
    guard_env(StubGuard(input_error=GuardApiError("too big", status)), fail_open=True)
    called = []

    async def original(**kwargs):
        called.append(kwargs)

    wrapped = wrap_async(original, _extract_messages, _extract_response)
    with pytest.raises(GuardApiError):
        await wrapped(messages=MSG)
    assert called == []


@pytest.mark.asyncio
async def test_async_outage_still_fails_open(guard_env):
    guard_env(StubGuard(input_error=GuardApiError("down", 503)), fail_open=True)

    async def original(**kwargs):
        return "allowed"

    wrapped = wrap_async(original, _extract_messages, _extract_response)
    assert await wrapped(messages=MSG) == "allowed"


@patch.object(GuardClient, "scan")
def test_langchain_runnable_raises_on_refused(mock_scan):
    from promptguard.integrations.langchain import PromptGuardRunnable

    mock_scan.side_effect = GuardApiError("too big", 422)
    guard = PromptGuardRunnable(api_key="pg_test", base_url="http://localhost:8080/api/v1")
    with pytest.raises(GuardApiError):
        guard.guard_value("x" * 10)


@patch.object(GuardClient, "scan")
def test_llamaindex_query_guard_raises_on_refused(mock_scan):
    from promptguard.integrations.llamaindex import PromptGuardQueryGuard

    mock_scan.side_effect = GuardApiError("too big", 413)
    guard = PromptGuardQueryGuard(api_key="pg_test", base_url="http://localhost:8080/api/v1")
    with pytest.raises(GuardApiError):
        guard.guard_query("x")


@patch.object(GuardClient, "scan")
def test_crewai_guardrail_raises_on_refused(mock_scan):
    from promptguard.integrations.crewai import PromptGuardGuardrail

    mock_scan.side_effect = GuardApiError("too big", 422)
    guard = PromptGuardGuardrail(api_key="pg_test", base_url="http://localhost:8080/api/v1")
    with pytest.raises(GuardApiError):
        guard.before_kickoff({"topic": "x"})


@patch.object(GuardClient, "scan")
def test_crewai_guardrail_outage_still_fails_open(mock_scan):
    from promptguard.integrations.crewai import PromptGuardGuardrail

    mock_scan.side_effect = GuardApiError("down", 503)
    guard = PromptGuardGuardrail(api_key="pg_test", base_url="http://localhost:8080/api/v1")
    assert guard.before_kickoff({"topic": "x"}) == {"topic": "x"}
