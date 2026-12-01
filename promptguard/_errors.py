"""What an API error response says, read once for both error classes."""

import json
import math
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, TypedDict

import httpx

# Refusals no retry window cures: each waits for a person (a payment, a higher
# cap, a new month), so retrying only delays the error the caller needs to see.
# ``bot_detected`` is here because an automatic retry is the behaviour it
# flagged. The Retry column of the error catalogue decides what belongs:
# https://docs.promptguard.co/production/error-handling
NON_RETRYABLE_ERROR_CODES = {
    "monthly_quota_exceeded",
    "spending_limit_exceeded",
    "api_key_request_cap_exceeded",
    "subscription_inactive",
    "upstream_spend_cap_reached",
    "bot_detected",
}


class ErrorFields(TypedDict):
    """The fields ``PromptGuardError`` and ``GuardApiError`` have in common."""

    doc_url: str | None
    details: list[Any] | None
    param: str | None
    request_id: str | None
    retry_after: float | None
    resets_at: str | None
    reactivate_url: str | None
    on_demand_url: str | None
    body: Any


def response_body(response: httpx.Response) -> Any:
    """The response's JSON, its text when it is not JSON, ``None`` when empty."""
    if not response.content:
        return None
    try:
        return response.json()
    except (json.JSONDecodeError, ValueError):
        return response.text


def error_dict(body: Any) -> dict[str, Any]:
    """Return the ``error`` object from a response body, tolerating non-dict
    bodies (string/array/null) that would otherwise raise ``AttributeError``
    and mask the real HTTP error."""
    err = body.get("error") if isinstance(body, dict) else None
    return err if isinstance(err, dict) else {}


def retry_after(response: httpx.Response) -> float | None:
    """Parse a ``Retry-After`` header (delta-seconds or HTTP-date) if present.

    The value as sent: ``inf`` included, so a caller that sleeps on it must
    bound it first.
    """
    value = response.headers.get("Retry-After")
    if not isinstance(value, str) or not value:
        return None
    value = value.strip()
    try:
        seconds = float(value)
    except ValueError:
        pass
    else:
        return None if math.isnan(seconds) else seconds
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when is None:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return (when - datetime.now(timezone.utc)).total_seconds()


def error_fields(response: httpx.Response) -> ErrorFields:
    """Read every field an error carries, ``None`` for one the API did not send.

    Nothing in here may raise: a malformed error body must not hide the error.
    """
    body = response_body(response)
    err = error_dict(body)
    details = err.get("details")
    header_wait = _seconds(retry_after(response))
    return ErrorFields(
        doc_url=text(err.get("doc_url")),
        details=details if isinstance(details, list) else None,
        param=text(err.get("param")) or _first_field(details),
        # error_id equals the header; it is all a proxy that drops headers leaves.
        request_id=text(response.headers.get("X-Request-ID")) or text(err.get("error_id")),
        retry_after=_seconds(err.get("retry_after")) if header_wait is None else header_wait,
        resets_at=text(err.get("resets_at")),
        reactivate_url=text(err.get("reactivate_url")),
        on_demand_url=text(err.get("on_demand_url")),
        body=body,
    )


def text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _seconds(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    # Not math.isfinite: it raises on an int too large to be a float.
    return value if 0 <= value < math.inf else None


def _first_field(details: object) -> str | None:
    """The path of the first field that failed validation: ``messages.0.role``."""
    first = details[0] if isinstance(details, list) and details else None
    loc = first.get("loc") if isinstance(first, dict) else None
    if not isinstance(loc, list):
        return None
    if loc and loc[0] == "body":
        loc = loc[1:]
    return ".".join(str(part) for part in loc) or None
