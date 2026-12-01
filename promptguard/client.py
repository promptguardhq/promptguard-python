"""
PromptGuard Client - Drop-in replacement for OpenAI client.

Provides the same interface as OpenAI's client but routes through PromptGuard
for security scanning, caching, and cost optimization.
"""

import asyncio
import dataclasses
import json
import math
import os
import time
from collections.abc import AsyncIterator, Iterator, Mapping
from typing import Any, cast
from urllib.parse import quote, unquote, urlsplit, urlunsplit

import httpx

from promptguard import _resources
from promptguard._errors import (
    NON_RETRYABLE_ERROR_CODES,
    error_dict,
    error_fields,
    response_body,
    retry_after,
    text,
)
from promptguard._version import __version__
from promptguard.config import Config
from promptguard.generated.api_types import ScanResponse
from promptguard.guard import event_page_url

_SDK_LANG = "python"
_RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}


class PromptGuardError(Exception):
    """Error from PromptGuard API"""

    def __init__(
        self,
        message: str,
        code: str,
        status_code: int,
        *,
        error_type: str | None = None,
        upgrade_url: str | None = None,
        current_plan: str | None = None,
        requests_used: int | None = None,
        requests_limit: int | None = None,
        dashboard_url: str | None = None,
        doc_url: str | None = None,
        details: list[Any] | None = None,
        param: str | None = None,
        request_id: str | None = None,
        retry_after: float | None = None,
        resets_at: str | None = None,
        reactivate_url: str | None = None,
        on_demand_url: str | None = None,
        body: Any = None,
        approval_id: str | None = None,
        approval_url: str | None = None,
        expires_at: str | None = None,
    ):
        self.message = message
        self.code = code
        self.status_code = status_code
        self.error_type = error_type
        self.upgrade_url = upgrade_url
        self.current_plan = current_plan
        self.requests_used = requests_used
        self.requests_limit = requests_limit
        # The dashboard page of the event the proxy recorded for this request
        # (a block names the event that blocked it), or None when it named none.
        self.dashboard_url = dashboard_url
        # The error catalogue's entry for ``code``: cause and fix.
        self.doc_url = doc_url
        # Every field that failed validation, as the API lists them, and the
        # path of the first (``messages.0.role``).
        self.details = details
        self.param = param
        # Quote this to support.
        self.request_id = request_id
        # Seconds, as the API sent them: a spent quota's can be weeks.
        self.retry_after = retry_after
        self.resets_at = resets_at
        self.reactivate_url = reactivate_url
        self.on_demand_url = on_demand_url
        # The whole response body: JSON, or text when it was not JSON.
        self.body = body
        # On ``approval_required``: the approval to wait for, the page a person
        # decides it on, and when it lapses.
        self.approval_id = approval_id
        self.approval_url = approval_url
        self.expires_at = expires_at
        super().__init__(f"{code}: {message}")


# The result of a ``security.scan`` call is the API's ``ScanResponse``, taken
# from the generated types so its keys are the ones the API sends: camelCase
# (``threatType``, ``eventId``, ``processingTimeMs``), as in the Node SDK, plus
# ``flagged`` and ``threshold``. A hand-written copy here once promised a
# ``threat_type`` key the API never sends.
SecurityScanResult = ScanResponse


# -- Shared helpers used by both sync and async clients ----------------------


def _sdk_headers(api_key: str) -> dict[str, str]:
    return {
        "X-API-Key": api_key,
        "Content-Type": "application/json",
        "X-PromptGuard-SDK": _SDK_LANG,
        "X-PromptGuard-Version": __version__,
    }


def _parse_error(response: httpx.Response) -> PromptGuardError:
    fields = error_fields(response)
    err = error_dict(fields["body"])
    return PromptGuardError(
        message=err.get("message", "Request failed"),
        code=err.get("code", "UNKNOWN"),
        status_code=response.status_code,
        error_type=err.get("type"),
        upgrade_url=err.get("upgrade_url"),
        current_plan=err.get("current_plan"),
        requests_used=err.get("requests_used"),
        requests_limit=err.get("requests_limit"),
        # The decided event's page: in the error body, and in a header on
        # every proxy response that recorded an event.
        dashboard_url=event_page_url(err.get("dashboard_url"))
        or event_page_url(response.headers.get("x-promptguard-dashboard-url")),
        approval_id=text(err.get("approval_id")),
        approval_url=event_page_url(err.get("approval_url")),
        expires_at=text(err.get("expires_at")),
        **fields,
    )


def _is_non_retryable_error(response: httpx.Response) -> bool:
    """True when the response carries an error code we must not retry."""
    err = error_dict(response_body(response))
    return err.get("code") in NON_RETRYABLE_ERROR_CODES or (
        err.get("type") in NON_RETRYABLE_ERROR_CODES
    )


# Upper bound on any honored Retry-After. A hostile or buggy upstream can send
# ``inf``, ``1e300`` or a date centuries out; without a cap the client would
# sleep effectively forever, so clamp to a sane ceiling.
_MAX_RETRY_AFTER_SECONDS = 60.0


def _bounded_delay(seconds: float) -> float | None:
    """Clamp a parsed Retry-After delay to a finite, sane window.

    NaN is unparseable → treated as absent. ``inf`` and absurdly large finite
    values collapse to the ceiling.
    """
    if math.isnan(seconds):
        return None
    if not math.isfinite(seconds):  # +inf/-inf
        return _MAX_RETRY_AFTER_SECONDS
    return min(_MAX_RETRY_AFTER_SECONDS, max(0.0, seconds))


def _retry_after_seconds(response: httpx.Response) -> float | None:
    """How long to sleep on this response's ``Retry-After``, if it has one."""
    seconds = retry_after(response)
    return None if seconds is None else _bounded_delay(seconds)


_DEFAULT_PROXY_BASE_URL = "https://api.promptguard.co/api/v1/proxy"


def _ensure_proxy_suffix(base_url: str) -> str:
    """Ensure the proxy base URL's path ends with ``/proxy``.

    The proxy endpoints live under ``/api/v1/proxy``.  Users frequently set
    ``PROMPTGUARD_BASE_URL`` (or pass ``base_url=``) to ``.../api/v1`` without
    the ``/proxy`` suffix, which would route proxy requests to the wrong path.
    Append it when missing so requests always land on the proxy.

    Uses proper URL parsing so a trailing slash, query string, or fragment is
    handled correctly and the scheme/host/port/query/fragment are preserved.
    """
    parts = urlsplit(base_url)
    # Strip a single trailing slash from the path so we operate on segments.
    path = parts.path[:-1] if parts.path.endswith("/") else parts.path
    # Append /proxy only when the last path segment isn't already "proxy".
    last_segment = path.rsplit("/", 1)[-1]
    if last_segment != "proxy":
        path = f"{path}/proxy"
    return urlunsplit((parts.scheme, parts.netloc, path, parts.query, parts.fragment))


def _api_root(proxy_base_url: str) -> str:
    """The un-suffixed API root (``.../api/v1``) beside a proxy base URL."""
    parts = urlsplit(_ensure_proxy_suffix(proxy_base_url))
    return urlunsplit((parts.scheme, parts.netloc, parts.path.removesuffix("/proxy"), "", ""))


def _management_url(proxy_base_url: str, path: str) -> str:
    """Join ``path`` to the API root, refusing anything that could leave it.

    The API key goes wherever this URL points, so a path (which may hold an id
    from a model's output) must not name a host or climb out of the root.
    """
    if not path.isascii() or not path.isprintable() or any(c in path for c in " ?#\\"):
        raise ValueError(
            f"path must be a plain URL path, percent-encoded, with the query in params=: {path!r}"
        )
    relative = path.removeprefix("/").removeprefix("api/v1/")
    # A server or proxy on the way may decode the path before it resolves dot
    # segments, more than once, so look at it the same way.
    decoded = relative
    while (once_more := unquote(decoded)) != decoded:
        decoded = once_more
    # An empty segment is how an absolute URL ("https://host") or a
    # scheme-relative one ("//host") shows up here.
    segments = decoded.replace("\\", "/").split("/")
    if any(part in ("", ".", "..") for part in segments):
        raise ValueError(
            f"path must be relative to the API root, such as '/projects', without '..', "
            f"empty segments or a host: {path!r}"
        )
    return f"{_api_root(proxy_base_url)}/{relative}"


# Methods HTTP defines as safe to repeat. A POST that timed out may have run.
_REPEATABLE_METHODS = {"GET", "HEAD", "OPTIONS", "PUT", "DELETE"}


def _management_call(
    config: Config,
    method: str,
    path: str,
    json: Any,
    params: Mapping[str, Any] | None,
    idempotency_key: str | None,
    approval_id: str | None,
) -> dict[str, Any]:
    """The ``_exchange`` arguments for a public ``request()`` call."""
    method = method.upper()
    headers = _sdk_headers(config.api_key)
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    if approval_id is not None:
        headers["PromptGuard-Approval"] = approval_id
    call: dict[str, Any] = {
        "method": method,
        "url": _management_url(config.base_url, path),
        "headers": headers,
        # An approval is good for one run: a repeat of a write that ran would
        # be refused as approval_invalid and hide that it succeeded.
        "repeatable": idempotency_key is not None
        or (approval_id is None and method in _REPEATABLE_METHODS),
    }
    if json is not None:
        call["json"] = json
    if params is not None:
        call["params"] = {name: value for name, value in params.items() if value is not None}
    return call


def _should_retry(response: httpx.Response, repeatable: bool) -> bool:
    """Whether another attempt may succeed and cannot do the work twice.

    A 429 was refused before any work, so even a POST may be sent again.
    """
    return (
        response.status_code in _RETRYABLE_STATUS_CODES
        and (repeatable or response.status_code == 429)
        and not _is_non_retryable_error(response)
    )


def _retry_delay(response: httpx.Response, config: Config, attempt: int) -> float:
    delay = _retry_after_seconds(response)
    return config.retry_delay * (2**attempt) if delay is None else delay


def _decode(response: httpx.Response) -> Any:
    """The JSON of a success, ``None`` for a 204, or the error as an exception."""
    if response.status_code >= 400:
        raise _parse_error(response)
    if response.status_code == 204:
        return None
    if response.status_code >= 300:
        # Never followed: the API key would go to wherever it points.
        raise PromptGuardError(
            message=(
                f"API answered {response.status_code}, a redirect, which the SDK does not "
                "follow. Check base_url."
            ),
            code="INVALID_RESPONSE",
            status_code=response.status_code,
            **error_fields(response),
        )
    try:
        return response.json()
    except (json.JSONDecodeError, ValueError) as exc:
        raise PromptGuardError(
            message=f"API returned a {response.status_code} with a non-JSON body",
            code="INVALID_RESPONSE",
            status_code=response.status_code,
            **error_fields(response),
        ) from exc


def _init_config(
    api_key: str | None,
    base_url: str | None,
    config: Config | None,
    max_retries: int | None = None,
    retry_delay: float | None = None,
) -> Config:
    if config is not None:
        # A hand-built Config must get the same treatment as the kwargs path:
        # normalize base_url to the /proxy endpoint and fall back to the API
        # key env var when it was left empty.  Do this on a private copy via
        # ``dataclasses.replace`` so the caller's Config is never mutated.
        updates: dict[str, Any] = {"base_url": _ensure_proxy_suffix(config.base_url)}
        if not config.api_key:
            updates["api_key"] = os.environ.get("PROMPTGUARD_API_KEY", "")
        if max_retries is not None:
            updates["max_retries"] = max(0, max_retries)
        if retry_delay is not None:
            updates["retry_delay"] = max(0.0, retry_delay)
        return dataclasses.replace(config, **updates)
    resolved_base = base_url or os.environ.get("PROMPTGUARD_BASE_URL", _DEFAULT_PROXY_BASE_URL)
    cfg = Config(
        api_key=api_key or os.environ.get("PROMPTGUARD_API_KEY", ""),
        base_url=_ensure_proxy_suffix(resolved_base),
    )
    if max_retries is not None:
        # Clamp to >= 0 so a negative value can never collapse the request loop
        # to zero attempts (which would silently skip the security scan).
        cfg.max_retries = max(0, max_retries)
    if retry_delay is not None:
        cfg.retry_delay = max(0.0, retry_delay)
    return cfg


# ── Sync Namespace Classes ─────────────────────────────────────────────────


class ChatCompletions:
    def __init__(self, client: "PromptGuard"):
        self._client = client

    def create(
        self,
        model: str,
        messages: list[dict[str, str]],
        temperature: float = 1.0,
        max_tokens: int | None = None,
        stream: bool = False,
        **kwargs: Any,
    ) -> dict[str, Any] | Iterator[dict[str, Any]]:
        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            **kwargs,
        }
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens
        if stream:
            return self._stream(payload)
        return self._client._request("POST", "/chat/completions", json=payload)

    def _stream(self, payload: dict[str, Any]) -> Iterator[dict[str, Any]]:
        payload["stream"] = True
        with self._client._http.stream(
            "POST",
            f"{self._client.config.base_url}/chat/completions",
            json=payload,
            headers=_sdk_headers(self._client.config.api_key),
        ) as response:
            if response.status_code >= 400:
                # Read the (streamed) body so _parse_error can inspect it,
                # then surface a proper error instead of an empty iterator.
                response.read()
                raise _parse_error(response)
            for line in response.iter_lines():
                if line.startswith("data: "):
                    data = line[6:]
                    if data == "[DONE]":
                        break
                    # A malformed SSE data line is a protocol violation; surface
                    # it as a typed error with context rather than letting a bare
                    # JSONDecodeError escape the generator.
                    try:
                        yield json.loads(data)
                    except json.JSONDecodeError as exc:
                        raise PromptGuardError(
                            message=f"Malformed SSE data line from stream: {exc}",
                            code="INVALID_STREAM_DATA",
                            status_code=0,
                        ) from exc


class Chat:
    def __init__(self, client: "PromptGuard"):
        self.completions = ChatCompletions(client)


class Security:
    def __init__(self, client: "PromptGuard"):
        self._client = client

    def scan(self, content: str, content_type: str = "prompt") -> "SecurityScanResult":
        # The body is the documented SecurityScanResult; _request is untyped JSON.
        data = self._client._request(
            "POST",
            "/security/scan",
            json={"content": content, "type": content_type},
        )
        return cast("SecurityScanResult", data)

    def redact(self, content: str, pii_types: list[str] | None = None) -> dict[str, Any]:
        return self._client._request(
            "POST",
            "/security/redact",
            json={"content": content, "pii_types": pii_types},
        )


class Agent:
    def __init__(self, client: "PromptGuard"):
        self._client = client

    def validate_tool(
        self,
        agent_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        session_id: str | None = None,
    ) -> dict[str, Any]:
        return self._client._request(
            "POST",
            "/agent/validate-tool",
            json={
                "agent_id": agent_id,
                "tool_name": tool_name,
                "arguments": arguments,
                "session_id": session_id,
            },
        )

    def stats(self, agent_id: str) -> dict[str, Any]:
        return self._client._request("GET", f"/agent/{quote(agent_id, safe='')}/stats")


class RedTeam:
    """Run the adversarial corpus against your own policy configuration.

    Every method here used to target ``/internal/redteam``, which requires
    platform-admin auth -- so all of them returned 401 for every customer who
    called them. The customer-facing plane is ``/api/v1/security-testing``,
    reachable with an ordinary API key (``proxy`` scope).

    Two methods were removed rather than repointed, because neither has a
    customer-facing equivalent:

    * ``run_autonomous`` -- the LLM-powered mutation loop. It takes a
      caller-supplied budget and costs real money per run, so it stays
      back-office rather than being exposed to any API key.
    * ``intelligence_stats`` -- called ``/internal/redteam/intelligence/stats``,
      which exists on no plane at all. It was a 404 for admins too.
    """

    _BASE = "/security-testing"

    def __init__(self, client: "PromptGuard"):
        self._client = client

    def list_tests(self) -> dict[str, Any]:
        return self._client._request("GET", f"{self._BASE}/tests")

    def run_test(self, test_name: str, target_preset: str = "default") -> dict[str, Any]:
        return self._client._request(
            "POST",
            f"{self._BASE}/run/{quote(test_name, safe='')}",
            json={"target_preset": target_preset},
        )

    def run_all(self, target_preset: str = "default") -> dict[str, Any]:
        return self._client._request(
            "POST",
            f"{self._BASE}/run-all",
            json={"target_preset": target_preset},
        )

    def run_custom(self, prompt: str, target_preset: str = "default") -> dict[str, Any]:
        return self._client._request(
            "POST",
            f"{self._BASE}/run-custom",
            json={"custom_prompt": prompt, "target_preset": target_preset},
        )


# ── Sync Client ────────────────────────────────────────────────────────────


class PromptGuard:
    """
    PromptGuard client - Drop-in security for AI applications.

    Usage::

        from promptguard import PromptGuard

        pg = PromptGuard(api_key="pg_live_xxx")
        response = pg.chat.completions.create(
            model="gpt-5-nano",
            messages=[{"role": "user", "content": "Hello!"}],
        )
        scan_result = pg.security.scan("Check this content")
    """

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        config: Config | None = None,
        timeout: float | None = None,
        max_retries: int | None = None,
        retry_delay: float | None = None,
    ):
        self.config = _init_config(api_key, base_url, config, max_retries, retry_delay)
        if not self.config.api_key:
            raise ValueError(
                "API key required. Pass api_key parameter or set the "
                "PROMPTGUARD_API_KEY environment variable. "
                "Get a key at https://app.promptguard.co"
            )
        # An explicit timeout= wins; otherwise honor the Config value.
        self._http = httpx.Client(timeout=timeout if timeout is not None else self.config.timeout)
        self.chat = Chat(self)
        self.security = Security(self)
        self.agent = Agent(self)
        self.redteam = RedTeam(self)
        # Management, at the API root beside the proxy.
        self.projects = _resources.Projects(self)
        self.api_keys = _resources.ApiKeys(self)
        self.guardrails = _resources.Guardrails(self)
        self.usage = _resources.Usage(self)
        self.events = _resources.Events(self)
        self.alerts = _resources.Alerts(self)
        self.audit_events = _resources.AuditEvents(self)
        self.overlays = _resources.Overlays(self)
        self.mcp = _resources.Mcp(self)
        self.approvals = _resources.Approvals(self)

    def request(
        self,
        method: str,
        path: str,
        *,
        json: Any = None,
        params: Mapping[str, Any] | None = None,
        idempotency_key: str | None = None,
        approval_id: str | None = None,
    ) -> Any:
        """Call any ``/api/v1`` endpoint and return its JSON, or ``None`` on a 204.

        ``path`` is relative to the API root (``"/projects"``); the full path
        the API reference prints (``"/api/v1/projects"``) works too. An
        absolute URL, a ``..`` or a query string in it is refused with
        ``ValueError``: pass the query as ``params``. Percent-encode an id you
        did not make (``urllib.parse.quote(id, safe="")``).

        A failed POST or PATCH is sent again only after a 429, because it may
        have run; pass ``idempotency_key`` and it is retried like any other
        method. The SDK never makes one up. ``approval_id`` sends the approval a
        person gave (``PromptGuard-Approval``) with the identical request that
        was refused ``approval_required``. Streaming endpoints are not
        supported.

        Raises :class:`PromptGuardError` for any error the API returns.
        """
        call = _management_call(
            self.config, method, path, json, params, idempotency_key, approval_id
        )
        return _decode(self._exchange(**call))

    def _get(self, path: str) -> tuple[Any, httpx.Response]:
        """A management GET's JSON and response, for a caller that needs headers."""
        call = _management_call(self.config, "GET", path, None, None, None, None)
        response = self._exchange(**call)
        return _decode(response), response

    def _request(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        response = self._exchange(
            method,
            f"{self.config.base_url}{path}",
            headers=_sdk_headers(self.config.api_key),
            repeatable=True,
            **kwargs,
        )
        data: dict[str, Any] = _decode(response)
        return data

    def _exchange(
        self, method: str, url: str, *, headers: dict[str, str], repeatable: bool, **kwargs: Any
    ) -> httpx.Response:
        """Send, retrying what may be sent again, and return the last response."""
        attempt = 0
        while True:
            last = attempt >= self.config.max_retries
            try:
                response = self._http.request(method, url, headers=headers, **kwargs)
            except httpx.TransportError:
                if last or not repeatable:
                    raise
                delay = self.config.retry_delay * (2**attempt)
            else:
                if last or not _should_retry(response, repeatable):
                    return response
                delay = _retry_delay(response, self.config, attempt)
            time.sleep(delay)
            attempt += 1

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> "PromptGuard":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


# ── Async Namespace Classes ────────────────────────────────────────────────
#
# Mirror the sync classes above with async/await.  This duplication is an
# inherent Python limitation: sync and async callables have different types.


class AsyncChatCompletions:
    def __init__(self, client: "PromptGuardAsync"):
        self._client = client

    async def create(
        self,
        model: str,
        messages: list[dict[str, str]],
        temperature: float = 1.0,
        max_tokens: int | None = None,
        stream: bool = False,
        **kwargs: Any,
    ) -> dict[str, Any] | AsyncIterator[dict[str, Any]]:
        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            **kwargs,
        }
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens
        if stream:
            return self._stream(payload)
        return await self._client._request("POST", "/chat/completions", json=payload)

    async def _stream(self, payload: dict[str, Any]) -> AsyncIterator[dict[str, Any]]:
        payload["stream"] = True
        async with self._client._http.stream(
            "POST",
            f"{self._client.config.base_url}/chat/completions",
            json=payload,
            headers=_sdk_headers(self._client.config.api_key),
        ) as response:
            if response.status_code >= 400:
                # Read the (streamed) body so _parse_error can inspect it,
                # then surface a proper error instead of an empty iterator.
                await response.aread()
                raise _parse_error(response)
            async for line in response.aiter_lines():
                if line.startswith("data: "):
                    data = line[6:]
                    if data == "[DONE]":
                        break
                    # A malformed SSE data line is a protocol violation; surface
                    # it as a typed error with context rather than letting a bare
                    # JSONDecodeError escape the generator.
                    try:
                        yield json.loads(data)
                    except json.JSONDecodeError as exc:
                        raise PromptGuardError(
                            message=f"Malformed SSE data line from stream: {exc}",
                            code="INVALID_STREAM_DATA",
                            status_code=0,
                        ) from exc


class AsyncChat:
    def __init__(self, client: "PromptGuardAsync"):
        self.completions = AsyncChatCompletions(client)


class AsyncSecurity:
    def __init__(self, client: "PromptGuardAsync"):
        self._client = client

    async def scan(self, content: str, content_type: str = "prompt") -> "SecurityScanResult":
        # The body is the documented SecurityScanResult; _request is untyped JSON.
        data = await self._client._request(
            "POST",
            "/security/scan",
            json={"content": content, "type": content_type},
        )
        return cast("SecurityScanResult", data)

    async def redact(self, content: str, pii_types: list[str] | None = None) -> dict[str, Any]:
        return await self._client._request(
            "POST",
            "/security/redact",
            json={"content": content, "pii_types": pii_types},
        )


class AsyncAgent:
    def __init__(self, client: "PromptGuardAsync"):
        self._client = client

    async def validate_tool(
        self,
        agent_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        session_id: str | None = None,
    ) -> dict[str, Any]:
        return await self._client._request(
            "POST",
            "/agent/validate-tool",
            json={
                "agent_id": agent_id,
                "tool_name": tool_name,
                "arguments": arguments,
                "session_id": session_id,
            },
        )

    async def stats(self, agent_id: str) -> dict[str, Any]:
        return await self._client._request("GET", f"/agent/{quote(agent_id, safe='')}/stats")


class AsyncRedTeam:
    """Async counterpart of :class:`RedTeam`; see it for why the paths moved
    and why ``run_autonomous`` / ``intelligence_stats`` are gone."""

    _BASE = "/security-testing"

    def __init__(self, client: "PromptGuardAsync"):
        self._client = client

    async def list_tests(self) -> dict[str, Any]:
        return await self._client._request("GET", f"{self._BASE}/tests")

    async def run_test(self, test_name: str, target_preset: str = "default") -> dict[str, Any]:
        return await self._client._request(
            "POST",
            f"{self._BASE}/run/{quote(test_name, safe='')}",
            json={"target_preset": target_preset},
        )

    async def run_all(self, target_preset: str = "default") -> dict[str, Any]:
        return await self._client._request(
            "POST",
            f"{self._BASE}/run-all",
            json={"target_preset": target_preset},
        )

    async def run_custom(self, prompt: str, target_preset: str = "default") -> dict[str, Any]:
        return await self._client._request(
            "POST",
            f"{self._BASE}/run-custom",
            json={"custom_prompt": prompt, "target_preset": target_preset},
        )


# ── Async Client ───────────────────────────────────────────────────────────


class PromptGuardAsync:
    """
    Async PromptGuard client -- full parity with the sync client.

    Usage::

        async with PromptGuardAsync(api_key="pg_live_xxx") as pg:
            resp = await pg.chat.completions.create(
                model="gpt-5-nano",
                messages=[{"role": "user", "content": "Hi"}],
            )
    """

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        config: Config | None = None,
        timeout: float | None = None,
        max_retries: int | None = None,
        retry_delay: float | None = None,
    ):
        self.config = _init_config(api_key, base_url, config, max_retries, retry_delay)
        if not self.config.api_key:
            raise ValueError(
                "API key required. Pass api_key parameter or set the "
                "PROMPTGUARD_API_KEY environment variable. "
                "Get a key at https://app.promptguard.co"
            )
        # An explicit timeout= wins; otherwise honor the Config value.
        self._http = httpx.AsyncClient(
            timeout=timeout if timeout is not None else self.config.timeout
        )
        self.chat = AsyncChat(self)
        self.security = AsyncSecurity(self)
        self.agent = AsyncAgent(self)
        self.redteam = AsyncRedTeam(self)
        # Management, at the API root beside the proxy.
        self.projects = _resources.AsyncProjects(self)
        self.api_keys = _resources.AsyncApiKeys(self)
        self.guardrails = _resources.AsyncGuardrails(self)
        self.usage = _resources.AsyncUsage(self)
        self.events = _resources.AsyncEvents(self)
        self.alerts = _resources.AsyncAlerts(self)
        self.audit_events = _resources.AsyncAuditEvents(self)
        self.overlays = _resources.AsyncOverlays(self)
        self.mcp = _resources.AsyncMcp(self)
        self.approvals = _resources.AsyncApprovals(self)

    async def request(
        self,
        method: str,
        path: str,
        *,
        json: Any = None,
        params: Mapping[str, Any] | None = None,
        idempotency_key: str | None = None,
        approval_id: str | None = None,
    ) -> Any:
        """Call any ``/api/v1`` endpoint and return its JSON, or ``None`` on a 204.

        ``path`` is relative to the API root (``"/projects"``); the full path
        the API reference prints (``"/api/v1/projects"``) works too. An
        absolute URL, a ``..`` or a query string in it is refused with
        ``ValueError``: pass the query as ``params``. Percent-encode an id you
        did not make (``urllib.parse.quote(id, safe="")``).

        A failed POST or PATCH is sent again only after a 429, because it may
        have run; pass ``idempotency_key`` and it is retried like any other
        method. The SDK never makes one up. ``approval_id`` sends the approval a
        person gave (``PromptGuard-Approval``) with the identical request that
        was refused ``approval_required``. Streaming endpoints are not
        supported.

        Raises :class:`PromptGuardError` for any error the API returns.
        """
        call = _management_call(
            self.config, method, path, json, params, idempotency_key, approval_id
        )
        return _decode(await self._exchange(**call))

    async def _get(self, path: str) -> tuple[Any, httpx.Response]:
        """A management GET's JSON and response, for a caller that needs headers."""
        call = _management_call(self.config, "GET", path, None, None, None, None)
        response = await self._exchange(**call)
        return _decode(response), response

    async def _request(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        response = await self._exchange(
            method,
            f"{self.config.base_url}{path}",
            headers=_sdk_headers(self.config.api_key),
            repeatable=True,
            **kwargs,
        )
        data: dict[str, Any] = _decode(response)
        return data

    async def _exchange(
        self, method: str, url: str, *, headers: dict[str, str], repeatable: bool, **kwargs: Any
    ) -> httpx.Response:
        """Send, retrying what may be sent again, and return the last response."""
        attempt = 0
        while True:
            last = attempt >= self.config.max_retries
            try:
                response = await self._http.request(method, url, headers=headers, **kwargs)
            except httpx.TransportError:
                if last or not repeatable:
                    raise
                delay = self.config.retry_delay * (2**attempt)
            else:
                if last or not _should_retry(response, repeatable):
                    return response
                delay = _retry_delay(response, self.config, attempt)
            await asyncio.sleep(delay)
            attempt += 1

    async def close(self) -> None:
        await self._http.aclose()

    async def __aenter__(self) -> "PromptGuardAsync":
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.close()
