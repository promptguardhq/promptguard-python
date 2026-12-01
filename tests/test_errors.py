"""What an error tells the program that gets it, and which ones are retried."""

from __future__ import annotations

import httpx
import pytest

from promptguard import PromptGuardError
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
