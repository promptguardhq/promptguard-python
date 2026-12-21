"""
Guard client - Calls the PromptGuard Guard API for content scanning.

This is used internally by auto-instrumentation patches and framework
integrations. It sends messages to POST /api/v1/guard and returns the
decision (allow / block / redact).
"""

import asyncio
import contextlib
import logging
import threading
import weakref
from collections.abc import AsyncIterator, Iterable, Mapping
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import httpx

from promptguard._errors import NON_RETRYABLE_ERROR_CODES, error_dict, error_fields, text
from promptguard._resolve import resolve_credentials
from promptguard._version import __version__

if TYPE_CHECKING:
    from promptguard.generated.api_types import (
        GuardEntitlement,
        UnavailableCheck,
        UnscannedAttachment,
    )

logger = logging.getLogger("promptguard")


def event_page_url(value: object) -> str | None:
    """A recorded event's dashboard page as the API returned it, or ``None``
    when it is absent, empty or not an absolute http(s) URL.

    Only a web URL is passed on: the value ends up in error messages and logs,
    and in whatever UI renders them as a link.
    """
    if not isinstance(value, str) or not value:
        return None
    # urlsplit silently drops tabs and newlines before parsing, but the raw
    # value is what gets returned: a URL carrying whitespace or a control
    # character could forge a log line, so it is refused outright.
    if any(ch.isspace() or not ch.isprintable() for ch in value):
        return None
    try:
        parts = urlsplit(value)
    except ValueError:
        return None
    return value if parts.scheme in ("http", "https") and parts.netloc else None


def event_ref(decision: "GuardDecision") -> str:
    """How a log line names a decision's event: its id, and its dashboard page
    when the Guard API returned one."""
    page = f", {decision.dashboard_url}" if decision.dashboard_url else ""
    return f"event={decision.event_id}{page}"


class GuardDecision:
    """Result of a guard API call.

    ``allowed`` is not "this content is clean" on its own: read ``flagged``
    (found, reported, not enforced), ``unscanned`` (parts that were never read)
    and ``unavailable`` (detectors that could not run) beside it. ``raw`` is the
    response body as the API sent it, for a field this version does not name.
    """

    __slots__ = (
        "basis",
        "billed_tokens",
        "confidence",
        "dashboard_url",
        "decision",
        "detectors_agreeing",
        "entitlement",
        "event_id",
        "flagged",
        "latency_ms",
        "raw",
        "reason",
        "redacted_messages",
        "skipped",
        "threat_type",
        "threats",
        "unavailable",
        "unscanned",
    )

    def __init__(self, data: dict[str, Any]):
        decision = data.get("decision")
        if decision not in ("allow", "block", "redact"):
            # Contract v1.4.0: a malformed/empty body must NOT silently
            # default to allow. Raise the API-error type so the caller's
            # explicit fail-open / fail-closed policy governs instead.
            raise GuardApiError(f"Guard API returned an unknown decision: {decision!r}")
        self.decision: str = decision
        self.event_id: str = data.get("event_id", "")
        # The recorded event's page in the dashboard, to open it from a log or
        # an error. None when the Guard API recorded no event (a pgshadow
        # doctor probe) or is an Engine too old to return the field.
        self.dashboard_url: str | None = event_page_url(data.get("dashboard_url"))
        self.confidence: float = data.get("confidence", 0.0)
        self.threat_type: str | None = data.get("threat_type")
        self.redacted_messages: list[dict[str, str]] | None = data.get("redacted_messages")
        self.threats: list[dict[str, Any]] = data.get("threats", [])
        self.latency_ms: float = data.get("latency_ms", 0.0)
        # Why the decision was made, in words.
        self.reason: str | None = data.get("reason")
        # A finding flagged: reported, not enforced.
        self.flagged: bool = bool(data.get("flagged"))
        # Parts of the request that were never read, and why.
        self.unscanned: list[UnscannedAttachment] = data.get("unscanned") or []
        # Detectors this deployment could not run, and why.
        self.unavailable: list[UnavailableCheck] = data.get("unavailable") or []
        # Matches found and deliberately left in the text: ``type``, ``reason``.
        self.skipped: list[dict[str, Any]] = data.get("skipped") or []
        # What a block rests on, ``secret``, ``organisation_rule`` or
        # ``detectors``, and how many detectors agreed on it.
        self.basis: str | None = data.get("basis")
        self.detectors_agreeing: int | None = data.get("detectors_agreeing")
        self.billed_tokens: int | None = data.get("billed_tokens")
        # None means unknown, not unentitled.
        self.entitlement: GuardEntitlement | None = data.get("entitlement")
        self.raw: dict[str, Any] = data

    @property
    def blocked(self) -> bool:
        return self.decision == "block"

    @property
    def redacted(self) -> bool:
        return self.decision == "redact"

    @property
    def allowed(self) -> bool:
        return self.decision == "allow"


class PromptGuardBlockedError(Exception):
    """Raised when PromptGuard blocks a request in enforce mode.

    ``dashboard_url`` is the blocked request's event page in the dashboard, also
    named at the end of the message; ``None`` when the Guard API returned none
    (see ``GuardDecision.dashboard_url``).
    """

    def __init__(self, decision: GuardDecision):
        self.decision = decision
        self.dashboard_url: str | None = decision.dashboard_url
        threat = decision.threat_type or "policy_violation"
        page = f". Event: {decision.dashboard_url}" if decision.dashboard_url else ""
        super().__init__(
            f"PromptGuard blocked this request: {threat} "
            f"(confidence={decision.confidence:.2f}, event_id={decision.event_id}){page}"
        )


# Guard API statuses that mean the request itself is the problem (too large,
# malformed), not an outage. Failing open on these would let a caller pad a
# prompt past the Guard's limits to get it through unscanned.
REQUEST_FAULT_STATUSES = frozenset({400, 413, 422})


class GuardApiError(Exception):
    """Raised when the Guard API is unreachable or returns an error.

    With ``fail_open=True`` (the default), callers treat an outage as an allow
    decision. An error where the Guard API refused the request itself
    (``request_refused``) is raised in every mode.

    ``code`` is what to branch on. It and every field after it are ``None``
    when the API was unreachable or did not send them.
    """

    def __init__(
        self,
        message: str,
        status_code: int | None = None,
        *,
        code: str | None = None,
        type: str | None = None,
        doc_url: str | None = None,
        details: list[Any] | None = None,
        param: str | None = None,
        request_id: str | None = None,
        retry_after: float | None = None,
        resets_at: str | None = None,
        reactivate_url: str | None = None,
        on_demand_url: str | None = None,
        body: Any = None,
    ):
        self.status_code = status_code
        self.code = code
        self.type = type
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
        super().__init__(message)

    @property
    def request_refused(self) -> bool:
        """The Guard API refused this request itself (400, 413 or 422).

        That is not an outage: ``fail_open`` never lets such a request through.
        """
        return self.status_code in REQUEST_FAULT_STATUSES


def fail_open_applies(exc: BaseException, fail_open: bool) -> bool:
    """Whether a failed scan may let the request through unscanned."""
    return fail_open and not (isinstance(exc, GuardApiError) and exc.request_refused)


@dataclass(frozen=True)
class ScanManyResult:
    """One item's answer from ``scan_many``: a ``decision`` or an ``error``.

    Exactly one of the two is set. ``index`` is the item's position in the
    input.
    """

    index: int
    decision: GuardDecision | None = None
    error: GuardApiError | None = None


_MAX_CONCURRENCY = 16
_MAX_RATE_LIMIT_RETRIES = 3
_MAX_RATE_LIMIT_WAIT = 60.0


def _check_scan_many(items: object, concurrency: object) -> None:
    if (
        isinstance(concurrency, bool)
        or not isinstance(concurrency, int)
        or not 1 <= concurrency <= _MAX_CONCURRENCY
    ):
        raise ValueError(
            f"concurrency must be a whole number from 1 to {_MAX_CONCURRENCY}, got {concurrency!r}"
        )
    if isinstance(items, str | bytes | Mapping):
        raise TypeError("items must be an iterable of strings or message lists, not one item")


def _item_messages(item: object, direction: str) -> list[dict[str, str]]:
    if isinstance(item, str):
        return [{"role": "assistant" if direction == "output" else "user", "content": item}]
    if isinstance(item, list | tuple):
        return list(item)
    raise GuardApiError(
        f"An item must be a string or a list of messages, got {type(item).__name__}"
    )


def _as_guard_error(exc: Exception) -> GuardApiError:
    if isinstance(exc, GuardApiError):
        return exc
    error = GuardApiError(f"Scan failed: {exc}")
    error.__cause__ = exc
    return error


def _refuses_the_key(error: GuardApiError) -> bool:
    """Whether every other item would be refused the same way."""
    return (
        error.status_code == 401
        or (error.status_code == 403 and error.code == "scope_denied")
        or error.code in NON_RETRYABLE_ERROR_CODES
    )


def _rate_limit_wait(error: GuardApiError, attempt: int) -> float | None:
    """Seconds before this item may be sent again, or ``None`` to give up on it.

    Only a rate limit is waited out: a timeout or a 5xx may have been scanned,
    and a second call would bill it twice.
    """
    if error.status_code != 429 or attempt >= _MAX_RATE_LIMIT_RETRIES:
        return None
    seconds = float(2**attempt) if error.retry_after is None else error.retry_after
    return min(seconds, _MAX_RATE_LIMIT_WAIT)


def _pause(stopped: threading.Event, seconds: float) -> None:
    stopped.wait(seconds)


async def _pause_async(stopped: asyncio.Event, seconds: float) -> None:
    with contextlib.suppress(asyncio.TimeoutError):
        await asyncio.wait_for(stopped.wait(), seconds)


class _BulkRun:
    """Whether a ``scan_many`` may still send, and why not once it may not."""

    def __init__(self, stopped: threading.Event | asyncio.Event):
        self._stopped = stopped
        self.refusal: GuardApiError | None = None

    def stop(self, refusal: GuardApiError) -> None:
        if self.refusal is None:
            self.refusal = refusal
        self._stopped.set()

    def next_wait(self, error: GuardApiError, attempt: int) -> float | None:
        """What a failed attempt means: how long to wait, or ``None``: it is final."""
        if _refuses_the_key(error):
            self.stop(error)
            return None
        return None if self.refusal else _rate_limit_wait(error, attempt)


async def _silent_aclose(client: httpx.AsyncClient) -> None:
    """Await ``client.aclose()``, swallowing any failure (best-effort)."""
    try:
        await client.aclose()
    except Exception:
        logger.debug("Async Guard client close failed", exc_info=True)


async def _close_when_loop_shuts_down(
    owner: "weakref.ref[GuardClient]", loop_ref: "weakref.ref[asyncio.AbstractEventLoop]"
) -> AsyncIterator[None]:
    """Suspended until ``loop`` shuts down, then closes that loop's client on it.

    An event loop finalizes the async generators it is running before it
    closes: ``asyncio.run`` and ``asyncio.Runner`` call ``shutdown_asyncgens()``
    while the loop still runs. That is the last moment the client's sockets,
    which belong to that loop, can be closed cleanly; once the loop is closed
    no other loop can close them. ``asyncio.run(guard.scan_async(...))`` per
    request is the pattern that needs it.
    """
    try:
        yield
    finally:
        guard, loop = owner(), loop_ref()
        if guard is not None and loop is not None:
            with guard._client_lock:
                client = guard._async_clients.pop(loop, None)
                # Drop this generator: it holds the loop (through the loop's
                # asyncgen finalizer), so keeping it would keep the loop alive.
                guard._loop_closers.pop(id(loop), None)
            if client is not None:
                await _silent_aclose(client)


def _best_effort_close_orphan(client: httpx.AsyncClient) -> None:
    """Best-effort close of a client whose event loop is gone.

    Called from ``close()`` and from the ``weakref.finalize`` hook when a
    loop is garbage-collected.  Runs the aclose on the current loop if one
    is running here, otherwise on a throwaway loop; failures are swallowed.
    """
    if client.is_closed:
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None
    try:
        if loop is not None and loop.is_running():
            loop.create_task(_silent_aclose(client))
        else:
            asyncio.run(client.aclose())
    except Exception:
        logger.debug("Best-effort async Guard client close failed", exc_info=True)


class GuardClient:
    """HTTP client for the PromptGuard Guard API.

    Provides both sync and async methods.  The client itself never
    swallows errors; callers (patches, integrations) decide whether
    to fail open or closed based on configuration.

    ``timeout`` defaults to ``10.0`` seconds, the Guard scan is a fast,
    standalone call.  (The proxy client / ``Config`` default is ``30.0`` because
    it fronts the full upstream LLM call.)  ``api_key`` / ``base_url`` fall back
    to ``PROMPTGUARD_API_KEY`` / ``PROMPTGUARD_BASE_URL`` when omitted.
    """

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        timeout: float = 10.0,
    ):
        # Route through the shared resolver so a missing key falls back to
        # PROMPTGUARD_API_KEY and, if still absent, raises the same actionable
        # ValueError as every other entry point (rather than a bare TypeError).
        resolved_key, resolved_url = resolve_credentials(api_key, base_url)
        self._api_key = resolved_key
        self._guard_url = f"{resolved_url.rstrip('/')}/guard"
        self._timeout = timeout
        self._sync_client: httpx.Client | None = None
        # An httpx.AsyncClient is bound to the event loop it was created on,
        # so keep one client per live loop.  Two loops scanning concurrently
        # (e.g. threads each running asyncio.run) each get their own client
        # instead of displacing, and killing in-flight scans of: the other.
        # Weak keys let a garbage-collected loop drop its entry; the paired
        # ``weakref.finalize`` best-effort closes the evicted client.
        self._async_clients: weakref.WeakKeyDictionary[
            asyncio.AbstractEventLoop, httpx.AsyncClient
        ] = weakref.WeakKeyDictionary()
        # One suspended _close_when_loop_shuts_down generator per loop, keyed
        # by id(loop). Each holds its loop strongly (the loop's asyncgen
        # finalizer), so it must not be a value keyed weakly by that loop; it
        # removes itself when the loop shuts down, and close() drops the rest.
        # An id cannot be reused while its entry stands, because the entry
        # keeps the loop alive.
        self._loop_closers: dict[int, AsyncIterator[None]] = {}
        self._client_lock = threading.Lock()

    def _get_headers(self) -> dict[str, str]:
        return {
            "X-API-Key": self._api_key,
            "Content-Type": "application/json",
            "X-PromptGuard-SDK": "python-auto",
            "X-PromptGuard-Version": __version__,
        }

    def _ensure_sync_client(self) -> httpx.Client:
        # Double-checked locking: avoid two threads each building a client and
        # leaking one.
        if self._sync_client is None:
            with self._client_lock:
                if self._sync_client is None:
                    self._sync_client = httpx.Client(timeout=self._timeout)
        return self._sync_client

    def _ensure_async_client(self) -> httpx.AsyncClient:
        """Return the async client bound to the *current* running loop.

        Each live event loop gets its own client (per-loop map), so a scan on
        loop B never closes a client with in-flight scans on loop A.
        """
        try:
            current_loop = asyncio.get_running_loop()
        except RuntimeError as exc:
            # scan_async() is always awaited inside a loop; anything else is
            # a caller bug that must not silently build an unbound client.
            raise GuardApiError("GuardClient async API used outside a running event loop") from exc
        with self._client_lock:
            client = self._async_clients.get(current_loop)
            if client is None or client.is_closed:
                client = httpx.AsyncClient(timeout=self._timeout)
                try:
                    self._async_clients[current_loop] = client
                    # Best-effort close when the loop itself is evicted
                    # (garbage-collected) so its connection pool isn't leaked.
                    weakref.finalize(current_loop, _best_effort_close_orphan, client)
                except TypeError:
                    # Exotic non-weakrefable loop: fall back to an uncached
                    # client (closed by the httpx finalizer / GC).
                    logger.debug("Event loop is not weak-referenceable; client not cached")
        return client

    async def _close_with_loop(self) -> None:
        """Arrange for this loop's client to close when the loop shuts down."""
        loop = asyncio.get_running_loop()
        try:
            loop_ref = weakref.ref(loop)
        except TypeError:
            return  # non-weakrefable loop: the uncached client path applies
        with self._client_lock:
            if id(loop) in self._loop_closers:
                return
            closer = _close_when_loop_shuts_down(weakref.ref(self), loop_ref)
            self._loop_closers[id(loop)] = closer
        # Advancing it once registers it with this loop (the asyncgen hooks)
        # and parks it at its ``yield``.
        await closer.__anext__()

    @staticmethod
    def _schedule_aclose(client: httpx.AsyncClient, loop: asyncio.AbstractEventLoop | None) -> None:
        """Best-effort close of ``client`` on the ``loop`` it was bound to.

        Only attempts anything when that loop is still alive and running; the
        aclose() is scheduled thread-safely so it runs inside that loop.
        """
        if loop is None or loop.is_closed() or not loop.is_running():
            return
        try:
            loop.call_soon_threadsafe(lambda: loop.create_task(_silent_aclose(client)))
        except RuntimeError:
            # Loop stopped/closed between the check and the schedule.
            logger.debug("Could not schedule aclose on client's loop", exc_info=True)

    def _check_response(self, resp: httpx.Response) -> GuardDecision:
        """Validate response status and parse into a GuardDecision.

        A malformed 200 body (non-JSON, or JSON that isn't an object, or an
        unknown ``decision``) is converted to a ``GuardApiError`` so callers'
        fail-open / fail-closed handling applies instead of an unhandled
        ``JSONDecodeError`` / ``AttributeError`` escaping the wrapper.
        """
        if resp.status_code >= 400:
            fields = error_fields(resp)
            err = error_dict(fields["body"])
            raise GuardApiError(
                f"Guard API returned {resp.status_code}: {resp.text[:200]}",
                status_code=resp.status_code,
                code=text(err.get("code")),
                type=text(err.get("type")),
                **fields,
            )
        try:
            data = resp.json()
        except (ValueError, TypeError) as exc:
            raise GuardApiError(
                f"Guard API returned a non-JSON body: {exc}",
                status_code=resp.status_code,
                **error_fields(resp),
            ) from exc
        if not isinstance(data, dict):
            raise GuardApiError(
                f"Guard API returned an unexpected body type: {type(data).__name__}",
                status_code=resp.status_code,
                **error_fields(resp),
            )
        # GuardDecision itself rejects unknown decisions (contract v1.4.0);
        # attach the HTTP status for callers that inspect it.
        try:
            return GuardDecision(data)
        except GuardApiError as exc:
            raise GuardApiError(
                str(exc), status_code=resp.status_code, **error_fields(resp)
            ) from exc

    def scan(
        self,
        messages: list[dict[str, str]],
        direction: str = "input",
        model: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> GuardDecision:
        """Synchronous scan via the guard API."""
        payload = self._build_payload(messages, direction, model, context)
        client = self._ensure_sync_client()
        try:
            resp = client.post(self._guard_url, json=payload, headers=self._get_headers())
        except Exception as exc:
            raise GuardApiError(f"Guard API call failed: {exc}") from exc
        return self._check_response(resp)

    async def scan_async(
        self,
        messages: list[dict[str, str]],
        direction: str = "input",
        model: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> GuardDecision:
        """Asynchronous scan via the guard API."""
        payload = self._build_payload(messages, direction, model, context)
        client = self._ensure_async_client()
        await self._close_with_loop()
        try:
            resp = await client.post(self._guard_url, json=payload, headers=self._get_headers())
        except Exception as exc:
            raise GuardApiError(f"Guard API call failed: {exc}") from exc
        return self._check_response(resp)

    def scan_many(
        self,
        items: Iterable[str | list[dict[str, Any]]],
        *,
        direction: str = "input",
        concurrency: int = 4,
        model: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> list[ScanManyResult]:
        """Scan many items, several at a time; results come back in input order.

        ``items`` yields strings (one user message each, or the assistant's for
        ``direction="output"``) or message lists, and is read no further ahead
        than ``concurrency`` (1 to 16). Every item is one billed scan.

        An item's failure is its own ``error``, never an allow, whatever
        ``fail_open`` says: that setting does not apply here. A rate limit is
        waited out, up to three times an item; a timeout or a 5xx is not
        retried, because it may have been scanned and billed. A refusal that
        meets every item (a 401, ``scope_denied``, a spent quota) stops the
        run: the items not yet sent get that same error, unsent and unbilled.
        """
        _check_scan_many(items, concurrency)
        stopped = threading.Event()
        run = _BulkRun(stopped)

        def scan_item(index: int, item: object) -> ScanManyResult:
            attempt = 0
            error: GuardApiError | None = None
            while run.refusal is None:
                try:
                    messages = _item_messages(item, direction)
                    decision = self.scan(messages, direction, model, context)
                    return ScanManyResult(index, decision=decision)
                except Exception as exc:
                    error = _as_guard_error(exc)
                seconds = run.next_wait(error, attempt)
                if seconds is None:
                    break
                _pause(stopped, seconds)
                attempt += 1
            return ScanManyResult(index, error=error or run.refusal)

        results: list[Future[ScanManyResult] | ScanManyResult] = []
        running: set[Future[ScanManyResult]] = set()
        source = iter(items)
        with ThreadPoolExecutor(concurrency, thread_name_prefix="promptguard-scan") as pool:
            try:
                while True:
                    if len(running) >= concurrency:
                        running = wait(running, return_when=FIRST_COMPLETED).not_done
                    # Read in the caller's thread: the iterable may belong to it.
                    try:
                        item = next(source)
                    except StopIteration:
                        break
                    if run.refusal is not None:
                        results.append(ScanManyResult(len(results), error=run.refusal))
                        continue
                    future = pool.submit(scan_item, len(results), item)
                    running.add(future)
                    results.append(future)
                wait(running)
            except BaseException:
                # The iterable raised, or Ctrl-C: end the waits and send no more.
                run.stop(GuardApiError("scan_many was interrupted"))
                raise
        return [r if isinstance(r, ScanManyResult) else r.result() for r in results]

    async def scan_many_async(
        self,
        items: Iterable[str | list[dict[str, Any]]],
        *,
        direction: str = "input",
        concurrency: int = 4,
        model: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> list[ScanManyResult]:
        """Async counterpart of :meth:`scan_many`, which documents it."""
        _check_scan_many(items, concurrency)
        stopped = asyncio.Event()
        run = _BulkRun(stopped)

        async def scan_item(index: int, item: object) -> ScanManyResult:
            attempt = 0
            error: GuardApiError | None = None
            while run.refusal is None:
                try:
                    messages = _item_messages(item, direction)
                    decision = await self.scan_async(messages, direction, model, context)
                    return ScanManyResult(index, decision=decision)
                except Exception as exc:
                    error = _as_guard_error(exc)
                seconds = run.next_wait(error, attempt)
                if seconds is None:
                    break
                await _pause_async(stopped, seconds)
                attempt += 1
            return ScanManyResult(index, error=error or run.refusal)

        results: list[asyncio.Task[ScanManyResult] | ScanManyResult] = []
        running: set[asyncio.Task[ScanManyResult]] = set()
        source = iter(items)
        try:
            while True:
                if len(running) >= concurrency:
                    _, running = await asyncio.wait(running, return_when=asyncio.FIRST_COMPLETED)
                try:
                    item = next(source)
                except StopIteration:
                    break
                if run.refusal is not None:
                    results.append(ScanManyResult(len(results), error=run.refusal))
                    continue
                task = asyncio.create_task(scan_item(len(results), item))
                running.add(task)
                results.append(task)
            if running:
                await asyncio.wait(running)
        finally:
            # Only non-empty when the iterable raised or this call was cancelled.
            unfinished = [task for task in running if not task.done()]
            for task in unfinished:
                task.cancel()
            await asyncio.gather(*unfinished, return_exceptions=True)
        return [r if isinstance(r, ScanManyResult) else r.result() for r in results]

    @staticmethod
    def _build_payload(
        messages: list[dict[str, str]],
        direction: str,
        model: str | None,
        context: dict[str, Any] | None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "messages": messages,
            "direction": direction,
        }
        if model:
            payload["model"] = model
        if context:
            payload["context"] = context
        return payload

    def __enter__(self) -> "GuardClient":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    async def __aenter__(self) -> "GuardClient":
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    def close(self) -> None:
        """Close the sync client and best-effort close all async clients.

        Safe to call from sync code (e.g. ``init()`` re-init and
        ``shutdown()``): each async client is closed on the loop it belongs
        to if that loop is still running, otherwise via a throwaway loop, and
        any failure is swallowed.
        """
        if self._sync_client:
            self._sync_client.close()
            self._sync_client = None
        for loop, client in self._drain_async_clients():
            self._best_effort_close_async(client, loop)

    def _drain_async_clients(
        self,
    ) -> list[tuple[asyncio.AbstractEventLoop, httpx.AsyncClient]]:
        """Atomically take ownership of every cached (loop, client) pair.

        Also drops the loop-shutdown closers: their clients are being closed
        here, and a closer left behind would keep its loop alive.
        """
        with self._client_lock:
            items = list(self._async_clients.items())
            self._async_clients.clear()
            self._loop_closers.clear()
        return items

    def _best_effort_close_async(
        self,
        client: httpx.AsyncClient,
        loop: asyncio.AbstractEventLoop | None,
    ) -> None:
        """Close ``client`` on its own ``loop`` when possible, else orphan-close."""
        if loop is not None and not loop.is_closed() and loop.is_running():
            self._schedule_aclose(client, loop)
            return
        _best_effort_close_orphan(client)

    async def aclose(self) -> None:
        """Async close: awaits the current loop's client, best-effort for others."""
        try:
            current_loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            current_loop = None
        for loop, client in self._drain_async_clients():
            if loop is current_loop:
                await _silent_aclose(client)
            else:
                self._best_effort_close_async(client, loop)
