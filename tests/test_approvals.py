"""A risky write waits for a person, and the SDK never answers for them."""

from __future__ import annotations

from unittest.mock import patch

import httpx
import pytest

from promptguard import PromptGuardError
from tests.mock_api import BASE_URL, MockApi, both_clients, error

URL = "https://app.example.test/approvals/apr_1"
REQUIRED = error(
    403,
    "approval_required",
    approval_id="apr_1",
    approval_url=URL,
    expires_at="2026-12-01T00:00:00+00:00",
)
WRITES = [
    lambda c, **kw: c.request("POST", "/projects", json={}, **kw),
    lambda c, **kw: c.projects.create("bot", **kw),
    lambda c, **kw: c.projects.delete("p1", **kw),
    lambda c, **kw: c.guardrails.update("p1", {}, **kw),
    lambda c, **kw: c.overlays.apply("n", {}, **kw),
]
OK = httpx.Response(200, json={"ok": True})


def _approval(status: str, retry_after: str | None = None) -> httpx.Response:
    headers = {} if retry_after is None else {"Retry-After": retry_after}
    return httpx.Response(200, json={"id": "apr_1", "status": status}, headers=headers)


@both_clients
class TestWrites:
    @pytest.mark.parametrize("write", WRITES)
    def test_the_refusal_names_the_approval_and_is_not_retried(self, kind, write):
        api = MockApi(REQUIRED)
        with pytest.raises(PromptGuardError) as exc:
            api.run(kind, write)
        err = exc.value
        assert (err.code, err.approval_id, err.approval_url) == ("approval_required", "apr_1", URL)
        assert err.expires_at == "2026-12-01T00:00:00+00:00"
        assert len(api.requests) == 1

    @pytest.mark.parametrize("write", WRITES)
    def test_the_approval_is_sent_only_when_given(self, kind, write):
        api = MockApi(OK)
        api.run(kind, write)
        api.run(kind, lambda c: write(c, approval_id="apr_1"))
        first, second = api.requests
        assert "PromptGuard-Approval" not in first.headers
        assert second.headers["PromptGuard-Approval"] == "apr_1"
        assert (first.method, first.url, first.content) == (
            second.method,
            second.url,
            second.content,
        )

    @pytest.mark.parametrize("write", WRITES)
    @pytest.mark.parametrize("failure", [httpx.Response(503), httpx.ReadTimeout("slow")])
    def test_an_approved_write_that_may_have_run_is_not_repeated(self, kind, write, failure):
        # The approval is good for one run: a repeat would report approval_invalid
        # for a change that was made.
        api = MockApi(failure, OK)
        with pytest.raises((PromptGuardError, httpx.ReadTimeout)):
            api.run(kind, lambda c: write(c, approval_id="apr_1"))
        assert len(api.requests) == 1

    def test_an_invalid_approval_is_raised_at_once(self, kind):
        api = MockApi(error(403, "approval_invalid"))
        with pytest.raises(PromptGuardError) as exc:
            api.run(kind, lambda c: c.projects.delete("p1", approval_id="apr_1"))
        assert exc.value.code == "approval_invalid"
        assert exc.value.approval_id is exc.value.approval_url is exc.value.expires_at is None
        assert len(api.requests) == 1

    def test_only_a_web_url_is_passed_on(self, kind):
        api = MockApi(error(403, "approval_required", approval_url="javascript:alert(1)"))
        with pytest.raises(PromptGuardError) as exc:
            api.run(kind, lambda c: c.projects.create("bot"))
        assert exc.value.approval_url is None


@both_clients
class TestApprovals:
    def test_get_and_cancel(self, kind):
        api = MockApi(_approval("pending"))
        assert api.run(kind, lambda c: c.approvals.get("a/1"))["status"] == "pending"
        api.run(kind, lambda c: c.approvals.cancel("apr_1"))
        assert [(r.method, str(r.url)) for r in api.requests] == [
            ("GET", f"{BASE_URL}/approvals/a%2F1"),
            ("POST", f"{BASE_URL}/approvals/apr_1/cancel"),
        ]

    @pytest.mark.parametrize("call", ["get", "cancel", "wait"])
    @pytest.mark.parametrize("approval_id", ["", ".."])
    def test_an_id_cannot_reach_another_endpoint(self, kind, call, approval_id):
        api = MockApi(OK)
        with pytest.raises(ValueError, match=r"."):
            api.run(kind, lambda c: getattr(c.approvals, call)(approval_id))
        assert api.requests == []

    @pytest.mark.parametrize("status", ["approved", "declined", "cancelled", "used", "expired"])
    def test_wait_returns_once_it_is_no_longer_pending(self, kind, status):
        api = MockApi(_approval("pending", "7"), _approval(status))
        assert api.run(kind, lambda c: c.approvals.wait("apr_1"))["status"] == status
        assert api.sleeps == [7]
        # It reads, and nothing else: no approving and no resending.
        assert {(r.method, r.url.path) for r in api.requests} == {
            ("GET", "/api/v1/approvals/apr_1")
        }

    @pytest.mark.parametrize(
        ("retry_after", "slept"),
        [(None, 5), ("soon", 5), ("0", 1), ("-3", 1), ("900", 60), ("inf", 60), ("nan", 5)],
    )
    def test_wait_polls_at_the_apis_pace_within_bounds(self, kind, retry_after, slept):
        api = MockApi(_approval("pending", retry_after), _approval("approved"))
        api.run(kind, lambda c: c.approvals.wait("apr_1"))
        assert api.sleeps == [slept]

    def test_wait_times_out(self, kind):
        api = MockApi(_approval("pending", "20"))
        with (
            patch("promptguard._resources.monotonic", side_effect=lambda: sum(api.sleeps)),
            pytest.raises(TimeoutError, match="apr_1"),
        ):
            api.run(kind, lambda c: c.approvals.wait("apr_1", timeout=50))
        assert api.sleeps == [20, 20, 10]
        assert len(api.requests) == 4

    def test_wait_with_no_time_looks_once(self, kind):
        api = MockApi(_approval("pending"))
        with pytest.raises(TimeoutError):
            api.run(kind, lambda c: c.approvals.wait("apr_1", timeout=0))
        assert len(api.requests) == 1
        assert api.sleeps == []

    def test_wait_raises_an_api_error(self, kind):
        api = MockApi(error(404, "not_found"))
        with pytest.raises(PromptGuardError):
            api.run(kind, lambda c: c.approvals.wait("apr_1"))
