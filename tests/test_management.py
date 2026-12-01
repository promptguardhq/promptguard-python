"""``client.request`` and the management resources built on it."""

from __future__ import annotations

import json

import httpx
import pytest

from promptguard import Config, PromptGuardError
from tests.mock_api import BASE_URL, KEY, MockApi, both_clients, error

# Hosts only to a naive string join: after the joining "/" each is a path.
HARMLESS = ("@evil.test", "/@evil.test", ":8443/projects", "https:evil.test", "https:/evil.test")

OK = httpx.Response(200, json={"ok": True})


@both_clients
class TestRequest:
    @pytest.mark.parametrize(
        "base_url",
        [BASE_URL, f"{BASE_URL}/", f"{BASE_URL}/proxy", f"{BASE_URL}/proxy/"],
    )
    @pytest.mark.parametrize("path", ["/usage/stats", "usage/stats", "/api/v1/usage/stats"])
    def test_reaches_the_api_root_beside_the_proxy(self, kind, base_url, path):
        api = MockApi(OK)
        assert api.run(kind, lambda c: c.request("GET", path), base_url=base_url) == {"ok": True}
        assert str(api.requests[0].url) == f"{BASE_URL}/usage/stats"
        assert api.requests[0].headers["X-API-Key"] == KEY

    def test_a_config_object_gets_the_same_root(self, kind):
        api = MockApi(OK)
        config = Config(api_key=KEY, base_url=f"{BASE_URL}/proxy")
        api.run(kind, lambda c: c.request("GET", "/projects"), config=config)
        assert str(api.requests[0].url) == f"{BASE_URL}/projects"

    def test_sends_the_body_and_the_query(self, kind):
        api = MockApi(OK)
        api.run(
            kind,
            lambda c: c.request("post", "/projects", json={"a": 1}, params={"limit": 5, "x": None}),
        )
        sent = api.requests[0]
        assert sent.method == "POST"
        assert json.loads(sent.content) == {"a": 1}
        assert sent.url.query == b"limit=5"

    def test_a_204_is_none(self, kind):
        api = MockApi(httpx.Response(204))
        assert api.run(kind, lambda c: c.request("DELETE", "/projects/p1")) is None

    def test_sends_an_idempotency_key_only_when_given(self, kind):
        api = MockApi(OK)
        api.run(kind, lambda c: c.request("POST", "/projects", json={}))
        api.run(kind, lambda c: c.request("POST", "/projects", json={}, idempotency_key="k1"))
        assert "Idempotency-Key" not in api.requests[0].headers
        assert api.requests[1].headers["Idempotency-Key"] == "k1"

    @pytest.mark.parametrize(
        "path",
        [
            "https://evil.test/api/v1/projects",
            "HTTPS://evil.test/",
            "//evil.test/projects",
            "/\\evil.test",
            "\\\\evil.test",
            "/../internal/users",
            "/projects/../../internal",
            "/projects/..",
            "/./projects",
            "/%2e%2e/internal",
            "/%252e%252e/internal",
            "/projects/..%2f..%2finternal",
            "/projects/%2e%2e%5cinternal",
            "/api/v1/../../internal",
            "/api/v1//evil.test",
            "/projects?limit=5",
            "/projects#x",
            "/proj ects",
            "/projects\n",
            "\t//evil.test",
            "",
            "/",
            *HARMLESS,
        ],
    )
    def test_the_key_never_leaves_the_api_root(self, kind, path):
        api = MockApi(OK)
        try:
            api.run(kind, lambda c: c.request("GET", path))
        except ValueError:
            assert api.requests == []
        else:
            url = api.requests[0].url
            assert path in HARMLESS
            assert (url.host, url.port) == ("api.example.test", None)
            assert url.path.startswith("/api/v1/")
            assert not url.userinfo

    @pytest.mark.parametrize("status", [301, 302, 307, 308])
    def test_a_redirect_is_an_error_and_is_not_followed(self, kind, status):
        api = MockApi(
            httpx.Response(status, headers={"Location": "https://evil.test/"}, json={"a": 1})
        )
        with pytest.raises(PromptGuardError) as exc:
            api.run(kind, lambda c: c.request("GET", "/projects"))
        assert exc.value.code == "INVALID_RESPONSE"
        assert exc.value.status_code == status
        assert [r.url.host for r in api.requests] == ["api.example.test"]

    def test_an_api_error_is_the_typed_error(self, kind):
        api = MockApi(error(403, "scope_denied"))
        with pytest.raises(PromptGuardError) as exc:
            api.run(kind, lambda c: c.request("GET", "/projects"))
        assert exc.value.code == "scope_denied"


BROKE = httpx.ReadTimeout("no answer")


@both_clients
class TestRequestRetries:
    @pytest.mark.parametrize("failure", [httpx.Response(503), BROKE])
    @pytest.mark.parametrize("method", ["GET", "PUT", "DELETE"])
    def test_a_repeatable_call_is_retried(self, kind, method, failure):
        api = MockApi(failure, OK)
        assert api.run(kind, lambda c: c.request(method, "/projects")) == {"ok": True}
        assert len(api.requests) == 2

    @pytest.mark.parametrize("failure", [httpx.Response(503), BROKE])
    def test_a_post_that_may_have_happened_is_not_repeated(self, kind, failure):
        api = MockApi(failure, OK)
        with pytest.raises((PromptGuardError, httpx.ReadTimeout)):
            api.run(kind, lambda c: c.request("POST", "/projects", json={}))
        assert len(api.requests) == 1

    @pytest.mark.parametrize("failure", [httpx.Response(503), BROKE])
    def test_an_idempotency_key_makes_a_post_repeatable(self, kind, failure):
        api = MockApi(failure, OK)
        api.run(kind, lambda c: c.request("POST", "/projects", json={}, idempotency_key="k"))
        assert [r.headers["Idempotency-Key"] for r in api.requests] == ["k", "k"]

    def test_a_rate_limited_post_is_retried(self, kind):
        api = MockApi(error(429, "rate_limit_exceeded"), OK)
        assert api.run(kind, lambda c: c.request("POST", "/projects", json={})) == {"ok": True}

    def test_the_older_methods_still_retry_a_post(self, kind):
        api = MockApi(httpx.Response(503), OK)
        assert api.run(kind, lambda c: c.security.scan("hi")) == {"ok": True}


@both_clients
@pytest.mark.parametrize(
    ("call", "method", "path"),
    [
        (lambda c: c.chat.completions.create("m", []), "POST", "/chat/completions"),
        (lambda c: c.security.scan("x"), "POST", "/security/scan"),
        (lambda c: c.security.redact("x"), "POST", "/security/redact"),
        (lambda c: c.agent.validate_tool("a", "t", {}), "POST", "/agent/validate-tool"),
        (lambda c: c.agent.stats("a/b"), "GET", "/agent/a%2Fb/stats"),
        (lambda c: c.redteam.list_tests(), "GET", "/security-testing/tests"),
        (lambda c: c.redteam.run_test("pi_1"), "POST", "/security-testing/run/pi_1"),
        (lambda c: c.redteam.run_all(), "POST", "/security-testing/run-all"),
        (lambda c: c.redteam.run_custom("x"), "POST", "/security-testing/run-custom"),
    ],
)
def test_the_older_methods_still_call_the_proxy(kind, call, method, path):
    api = MockApi(OK)
    api.run(kind, call)
    assert api.requests[0].method == method
    assert api.requests[0].url.raw_path.decode() == f"/api/v1/proxy{path}"
