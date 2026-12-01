"""What an error tells the program that gets it, and which ones are retried."""

from __future__ import annotations

import httpx
import pytest

from promptguard import GuardApiError, PromptGuardError
from tests.mock_api import MockApi, both_clients, error

OK = httpx.Response(200, json={"blocked": False})

# Refusals the error catalogue marks not retryable: each needs a person (a
# higher cap, a payment, a new month), and their Retry-After can be weeks.
REFUSALS = [
    (429, "monthly_quota_exceeded"),
    (429, "spending_limit_exceeded"),
    (429, "api_key_request_cap_exceeded"),
    (429, "subscription_inactive"),
    (402, "upstream_spend_cap_reached"),
    (429, "upstream_spend_cap_reached"),
    (429, "bot_detected"),
]


@both_clients
class TestRetries:
    @pytest.mark.parametrize(("status", "code"), REFUSALS)
    def test_a_refusal_waiting_cannot_fix_is_raised_at_once(self, kind, status, code):
        api = MockApi(error(status, code, {"Retry-After": "1209600"}))
        with pytest.raises(PromptGuardError) as exc:
            api.run(kind, lambda c: c.security.scan("hi"))
        assert exc.value.code == code
        assert len(api.requests) == 1
        assert api.sleeps == []

    @pytest.mark.parametrize(
        ("status", "code"),
        [(429, "rate_limit_exceeded"), (503, "upstream_spend_cap_unavailable")],
    )
    def test_a_transient_refusal_is_still_retried(self, kind, status, code):
        api = MockApi(error(status, code, {"Retry-After": "2"}), OK)
        assert api.run(kind, lambda c: c.security.scan("hi")) == {"blocked": False}
        assert len(api.requests) == 2
        assert api.sleeps == [2.0]


QUOTA = error(
    429,
    "monthly_quota_exceeded",
    {"X-Request-ID": "req_header", "Retry-After": "1209600"},
    doc_url="https://docs.example.test/errors#monthly_quota_exceeded",
    resets_at="2026-12-01T00:00:00+00:00",
    reactivate_url="https://app.example.test/billing",
    on_demand_url="https://app.example.test/on-demand",
    error_id="req_body",
)

INVALID = error(
    422,
    "invalid_request",
    details=[
        {"type": "missing", "loc": ["body", "messages", 0, "role"], "msg": "Field required"},
        {"type": "missing", "loc": ["body", "direction"], "msg": "Field required"},
    ],
    error_id="req_body",
)

MESSAGES = [{"role": "user", "content": "hi"}]


def _raised(
    surface: str, kind: str, *responses: httpx.Response
) -> PromptGuardError | GuardApiError:
    api = MockApi(*responses)
    with pytest.raises((PromptGuardError, GuardApiError)) as exc:
        if surface == "guard":
            api.guard(kind, MESSAGES)
        else:
            api.run(kind, lambda c: c.security.scan("hi"), max_retries=0)
    return exc.value


@both_clients
@pytest.mark.parametrize("surface", ["client", "guard"])
class TestErrorFields:
    def test_a_quota_error_says_when_and_where_to_fix_it(self, surface, kind):
        err = _raised(surface, kind, QUOTA)
        assert err.status_code == 429
        assert err.code == "monthly_quota_exceeded"
        assert err.doc_url == "https://docs.example.test/errors#monthly_quota_exceeded"
        assert err.resets_at == "2026-12-01T00:00:00+00:00"
        assert err.reactivate_url == "https://app.example.test/billing"
        assert err.on_demand_url == "https://app.example.test/on-demand"
        # The real wait, not the 60 s the client caps its own sleeps at.
        assert err.retry_after == 1209600
        assert err.request_id == "req_header"
        assert err.body == QUOTA.json()

    def test_a_validation_error_names_the_field(self, surface, kind):
        err = _raised(surface, kind, INVALID)
        assert err.param == "messages.0.role"
        assert err.details == INVALID.json()["error"]["details"]
        assert err.request_id == "req_body"

    def test_the_apis_own_param_wins_and_retry_after_is_read_from_the_body(self, surface, kind):
        err = _raised(surface, kind, error(400, "missing_header", param="X-Azure", retry_after=9))
        assert err.param == "X-Azure"
        assert err.retry_after == 9

    def test_a_retry_after_of_zero_is_zero(self, surface, kind):
        assert _raised(surface, kind, error(429, "c", {"Retry-After": "0"})).retry_after == 0

    @pytest.mark.parametrize(
        "response",
        [
            httpx.Response(500, json={"error": {"retry_after": -1}}),
            httpx.Response(502, text="<html>bad gateway</html>"),
            httpx.Response(500, json={"error": "text"}),
            httpx.Response(500, json={"error": {"details": "x", "doc_url": 7, "retry_after": "y"}}),
            httpx.Response(500, json=[1]),
            httpx.Response(500),
            httpx.Response(500, json={"error": {"details": [{"loc": "body"}, 3]}}),
            httpx.Response(500, headers={"Retry-After": "inf"}),
        ],
    )
    def test_any_other_body_still_raises_the_typed_error(self, surface, kind, response):
        err = _raised(surface, kind, response)
        assert err.status_code == response.status_code
        assert err.doc_url is err.param is err.request_id is err.retry_after is None
        assert err.resets_at is err.reactivate_url is err.on_demand_url is None

    def test_a_body_that_is_not_json_is_kept_as_text(self, surface, kind):
        assert _raised(surface, kind, httpx.Response(502, text="<p>bad</p>")).body == "<p>bad</p>"


@both_clients
def test_a_guard_error_carries_its_code_and_type(kind):
    err = _raised("guard", kind, QUOTA)
    assert (err.code, err.type) == ("monthly_quota_exceeded", "some_type")


def test_the_errors_are_still_built_as_before():
    guard = GuardApiError("down", 503)
    assert (str(guard), guard.status_code, guard.code, guard.body) == ("down", 503, None, None)
    err = PromptGuardError("No.", "some_code", 400)
    assert (str(err), err.details, err.body) == ("some_code: No.", None, None)
