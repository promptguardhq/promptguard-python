"""A decision says what was not looked at, and what it rests on."""

from __future__ import annotations

import httpx
import pytest

from promptguard import GuardDecision
from tests.mock_api import MockApi, both_clients

MESSAGES = [{"role": "user", "content": "hi"}]

BODY = {
    "decision": "allow",
    "event_id": "evt_1",
    "dashboard_url": "https://app.example.test/interactions/evt_1",
    "confidence": 0.4,
    "reason": "flagged by the injection detector",
    "flagged": True,
    "unscanned": [{"index": 0, "reason": "encrypted", "detail": "encrypted"}],
    "unavailable": [{"detector": "jailbreak_judge", "reason": "llm_judge_not_configured"}],
    "skipped": [{"type": "email", "reason": "reserved_domain"}],
    "basis": "detectors",
    "detectors_agreeing": 2,
    "billed_tokens": 41,
    "entitlement": {"plan": "free", "mode": "full"},
    "a_field_from_the_future": 1,
}

FIELDS = (
    "reason",
    "flagged",
    "unscanned",
    "unavailable",
    "skipped",
    "basis",
    "detectors_agreeing",
    "billed_tokens",
    "entitlement",
    "dashboard_url",
)


@both_clients
def test_scan_passes_the_fields_through(kind):
    decision = MockApi(httpx.Response(200, json=BODY)).guard(kind, MESSAGES)
    assert decision.allowed
    assert {f: getattr(decision, f) for f in FIELDS} == {f: BODY[f] for f in FIELDS}
    assert decision.raw == BODY


@pytest.mark.parametrize("body", [{}, dict.fromkeys(FIELDS)], ids=["absent", "null"])
def test_fields_the_api_does_not_send_have_quiet_defaults(body):
    decision = GuardDecision({"decision": "allow", **body})
    assert decision.reason is None
    assert decision.flagged is False
    assert (decision.unscanned, decision.unavailable, decision.skipped) == ([], [], [])
    # None, not 0: an Engine too old to send a count has not said zero.
    assert decision.basis is None
    assert decision.detectors_agreeing is None
    assert decision.billed_tokens is None
    assert decision.entitlement is None
    assert decision.dashboard_url is None
