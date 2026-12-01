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
from collections.abc import AsyncIterator, Iterator, Sequence
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, cast
from urllib.parse import quote, urlsplit, urlunsplit

import httpx

from promptguard._version import __version__
from promptguard.config import Config
from promptguard.generated.api_types import ScanResponse
from promptguard.guard import event_page_url

_SDK_LANG = "python"
_RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}
# Codes signalling a hard quota exhaustion that won't recover within the retry
# window: retrying just burns latency, so surface the error immediately.
# Keep in sync with the generated QuotaErrorDetail codes (api_types.py).
_NON_RETRYABLE_ERROR_CODES = {"monthly_quota_exceeded", "spending_limit_exceeded"}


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


def _error_dict(response: httpx.Response) -> dict[str, Any]:
    """Return the ``error`` object from a response body, tolerating non-dict
    bodies (string/array/null) that would otherwise raise ``AttributeError``
    and mask the real HTTP error."""
    try:
        data = response.json() if response.content else {}
    except (json.JSONDecodeError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    err = data.get("error", {})
    return err if isinstance(err, dict) else {}


def _parse_error(response: httpx.Response) -> PromptGuardError:
    err = _error_dict(response)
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
    )


def _is_non_retryable_error(response: httpx.Response) -> bool:
    """True when the response carries an error code we must not retry."""
    err = _error_dict(response)
    return err.get("code") in _NON_RETRYABLE_ERROR_CODES or (
        err.get("type") in _NON_RETRYABLE_ERROR_CODES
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
    """Parse a ``Retry-After`` header (delta-seconds or HTTP-date) if present."""
    value = response.headers.get("Retry-After")
    if not value:
        return None
    value = value.strip()
    try:
        return _bounded_delay(float(value))
    except ValueError:
        pass
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when is None:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return _bounded_delay((when - datetime.now(timezone.utc)).total_seconds())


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


def _new_key_body(
    name: str,
    permissions: Sequence[str],
    project_id: str | None,
    expires_at: datetime | str | None,
    monthly_request_cap: int | None,
) -> dict[str, Any]:
    # The API reads no permissions as full access, until 2027-02-06. A key made
    # from code names what it may reach.
    if not permissions:
        raise ValueError(
            "permissions must name at least one scope, such as ['scan:write', 'proxy:write']"
        )
    body: dict[str, Any] = {"name": name, "permissions": [*permissions]}
    if project_id is not None:
        body["project_id"] = project_id
    if expires_at is not None:
        body["expires_at"] = (
            expires_at.isoformat() if isinstance(expires_at, datetime) else expires_at
        )
    if monthly_request_cap is not None:
        body["monthly_request_cap"] = monthly_request_cap
    return body


class ApiKeys:
    """Manage API keys, in the organization the client's own key acts in.

    Needs a key with ``keys:read`` to list and ``keys:write`` to create and
    delete. A key creates only keys within its own scopes, expiry and caps.

    For a first key, or one you approve by hand, use ``promptguard key create``
    in the CLI: an SDK has no browser to ask you in.
    """

    def __init__(self, client: "PromptGuard"):
        self._client = client

    def list(self) -> "list[dict[str, Any]]":
        """The keys you created in this organization. Never their secrets."""
        return cast("list[dict[str, Any]]", self._client._request("GET", "/api-keys"))

    def create(
        self,
        name: str,
        *,
        permissions: Sequence[str],
        project_id: str | None = None,
        expires_at: datetime | str | None = None,
        monthly_request_cap: int | None = None,
    ) -> dict[str, Any]:
        """Create a key. Its secret is ``["key"]``, returned this once.

        Never retried: a create whose answer was lost may have made a key, and
        a second one would leave the first with nobody holding it.
        """
        body = _new_key_body(name, permissions, project_id, expires_at, monthly_request_cap)
        return self._client._request("POST", "/api-keys", retry=False, json=body)

    def delete(self, key_id: str) -> None:
        """Delete a key. It stops working at once."""
        self._client._request("DELETE", f"/api-keys/{quote(key_id, safe='')}")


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
        self.api_keys = ApiKeys(self)

    def _request(
        self, method: str, path: str, *, retry: bool = True, **kwargs: Any
    ) -> dict[str, Any]:
        url = f"{self.config.base_url}{path}"
        headers = _sdk_headers(self.config.api_key)
        last_exc: Exception | None = None

        max_retries = self.config.max_retries if retry else 0

        for attempt in range(max_retries + 1):
            try:
                response = self._http.request(method, url, headers=headers, **kwargs)
            except httpx.TransportError as exc:
                last_exc = exc
                if attempt < max_retries:
                    time.sleep(self.config.retry_delay * (2**attempt))
                    continue
                raise

            if (
                response.status_code in _RETRYABLE_STATUS_CODES
                and attempt < max_retries
                and not _is_non_retryable_error(response)
            ):
                delay = _retry_after_seconds(response)
                if delay is None:
                    delay = self.config.retry_delay * (2**attempt)
                time.sleep(delay)
                continue

            if response.status_code >= 400:
                raise _parse_error(response)

            if response.status_code == 204:
                return {}

            try:
                data: dict[str, Any] = response.json()
            except (json.JSONDecodeError, ValueError) as exc:
                raise PromptGuardError(
                    message=f"API returned a {response.status_code} with a non-JSON body",
                    code="INVALID_RESPONSE",
                    status_code=response.status_code,
                ) from exc
            return data

        if last_exc:
            raise last_exc
        raise PromptGuardError(message="Max retries exceeded", code="MAX_RETRIES", status_code=0)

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


class AsyncApiKeys:
    """Async counterpart of :class:`ApiKeys`."""

    def __init__(self, client: "PromptGuardAsync"):
        self._client = client

    async def list(self) -> "list[dict[str, Any]]":
        return cast("list[dict[str, Any]]", await self._client._request("GET", "/api-keys"))

    async def create(
        self,
        name: str,
        *,
        permissions: Sequence[str],
        project_id: str | None = None,
        expires_at: datetime | str | None = None,
        monthly_request_cap: int | None = None,
    ) -> dict[str, Any]:
        body = _new_key_body(name, permissions, project_id, expires_at, monthly_request_cap)
        return await self._client._request("POST", "/api-keys", retry=False, json=body)

    async def delete(self, key_id: str) -> None:
        await self._client._request("DELETE", f"/api-keys/{quote(key_id, safe='')}")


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
        self.api_keys = AsyncApiKeys(self)

    async def _request(
        self, method: str, path: str, *, retry: bool = True, **kwargs: Any
    ) -> dict[str, Any]:
        url = f"{self.config.base_url}{path}"
        headers = _sdk_headers(self.config.api_key)
        last_exc: Exception | None = None

        max_retries = self.config.max_retries if retry else 0

        for attempt in range(max_retries + 1):
            try:
                response = await self._http.request(method, url, headers=headers, **kwargs)
            except httpx.TransportError as exc:
                last_exc = exc
                if attempt < max_retries:
                    await asyncio.sleep(self.config.retry_delay * (2**attempt))
                    continue
                raise

            if (
                response.status_code in _RETRYABLE_STATUS_CODES
                and attempt < max_retries
                and not _is_non_retryable_error(response)
            ):
                delay = _retry_after_seconds(response)
                if delay is None:
                    delay = self.config.retry_delay * (2**attempt)
                await asyncio.sleep(delay)
                continue

            if response.status_code >= 400:
                raise _parse_error(response)

            if response.status_code == 204:
                return {}

            try:
                data: dict[str, Any] = response.json()
            except (json.JSONDecodeError, ValueError) as exc:
                raise PromptGuardError(
                    message=f"API returned a {response.status_code} with a non-JSON body",
                    code="INVALID_RESPONSE",
                    status_code=response.status_code,
                ) from exc
            return data

        if last_exc:
            raise last_exc
        raise PromptGuardError(message="Max retries exceeded", code="MAX_RETRIES", status_code=0)

    async def close(self) -> None:
        await self._http.aclose()

    async def __aenter__(self) -> "PromptGuardAsync":
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.close()
