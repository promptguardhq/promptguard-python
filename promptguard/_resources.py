"""Management resources: thin methods over ``client.request``.

Each method is one documented endpoint and returns its JSON, typed with the
generated API types. The docstrings name the API key scope each needs, as the
dashboard's **Restrict key** names them; an unrestricted key holds them all
except ``export``, which only a SIEM export key has.
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any, Generic, TypeVar, cast
from urllib.parse import quote

from promptguard.generated.api_types import (
    AuditEventRecord,
    AuditExportPage,
    ExportPage,
    ProjectResponse,
    SiemEventRecord,
)

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Iterator

    from promptguard.client import PromptGuard, PromptGuardAsync
    from promptguard.generated.api_types import GuardrailsResponse, UsageStatsResponse

# Spelled out here because a class with a ``list`` method cannot name the
# builtin in its own annotations.
ProjectList = list[ProjectResponse]

PageT = TypeVar("PageT", ExportPage, AuditExportPage)
RecordT = TypeVar("RecordT", SiemEventRecord, AuditEventRecord)


def _project_path(project_id: str, suffix: str = "") -> str:
    if not project_id:
        raise ValueError("project_id is empty")
    return f"/projects/{quote(project_id, safe='')}{suffix}"


def _export_params(
    since: str | datetime | None,
    until: str | datetime | None,
    cursor: str | None,
    limit: int | None,
) -> dict[str, Any]:
    return {
        "since": since.isoformat() if isinstance(since, datetime) else since,
        "until": until.isoformat() if isinstance(until, datetime) else until,
        "cursor": cursor,
        "limit": limit,
    }


def _next_page(page: Any, params: dict[str, Any]) -> dict[str, Any] | None:
    """The next page's parameters, or ``None`` after the last one.

    The cursor replaces ``since``. A cursor that did not move would serve the
    same page forever, so it ends the read too.
    """
    cursor = page.get("next_cursor")
    if not page.get("has_more") or not cursor or cursor == params["cursor"]:
        return None
    return {**params, "since": None, "cursor": cursor}


class Projects:
    """The projects of the Organization the API key belongs to."""

    def __init__(self, client: PromptGuard):
        self._client = client

    def list(self) -> ProjectList:
        """Every project. Needs ``projects:read``."""
        return cast("ProjectList", self._client.request("GET", "/projects"))

    def get(self, project_id: str) -> ProjectResponse:
        """One project. Needs ``projects:read``."""
        data = self._client.request("GET", _project_path(project_id))
        return cast("ProjectResponse", data)


class Guardrails:
    """A project's guardrail configuration."""

    def __init__(self, client: PromptGuard):
        self._client = client

    def get(self, project_id: str) -> GuardrailsResponse:
        """The guardrails in effect, under ``guardrails``. Needs ``policies:read``."""
        data = self._client.request("GET", _project_path(project_id, "/guardrails"))
        return cast("GuardrailsResponse", data)


class Usage:
    """Usage against the plan's allowance."""

    def __init__(self, client: PromptGuard):
        self._client = client

    def stats(self) -> UsageStatsResponse:
        """This month's usage, the allowance and when it resets. Needs ``usage:read``."""
        return cast("UsageStatsResponse", self._client.request("GET", "/usage/stats"))


class _Export(Generic[PageT, RecordT]):
    """Cursor-paged reads, oldest first, of one SIEM export endpoint."""

    _PATH: str

    def __init__(self, client: PromptGuard):
        self._client = client

    def list(
        self,
        *,
        since: str | datetime | None = None,
        until: str | datetime | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> PageT:
        """One page: ``events``, ``next_cursor`` and ``has_more``.

        Needs a SIEM export key (the ``export`` scope). ``since`` defaults to
        24 hours ago, ``limit`` to 100 (at most 1000). Store ``next_cursor``
        and pass it as ``cursor`` next time, in place of ``since``.
        """
        params = _export_params(since, until, cursor, limit)
        return cast("PageT", self._client.request("GET", self._PATH, params=params))

    def iter(
        self,
        *,
        since: str | datetime | None = None,
        until: str | datetime | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> Iterator[RecordT]:
        """Every record from here to the newest one, page after page.

        Needs a SIEM export key (the ``export`` scope). ``limit`` is the size
        of a page, not of the read. To resume later, page with ``list``, which
        returns the cursor.
        """
        params: dict[str, Any] | None = _export_params(since, until, cursor, limit)
        while params is not None:
            page: Any = self.list(**params)
            yield from page["events"]
            params = _next_page(page, params)


class Events(_Export[ExportPage, SiemEventRecord]):
    """Every security event in the Organization, threat or not.

    Needs a SIEM export key (the ``export`` scope); no other key can read it.
    """

    _PATH = "/interactions"


class Alerts(_Export[ExportPage, SiemEventRecord]):
    """The Organization's alerts: the events a webhook delivery is sent for.

    Needs a SIEM export key (the ``export`` scope); no other key can read it.
    """

    _PATH = "/alerts"


class AuditEvents(_Export[AuditExportPage, AuditEventRecord]):
    """The Organization's audit trail.

    Needs a SIEM export key (the ``export`` scope), and a plan that includes
    the audit trail.
    """

    _PATH = "/audit-events"


# Async mirrors of the classes above.


class AsyncProjects:
    """The projects of the Organization the API key belongs to."""

    def __init__(self, client: PromptGuardAsync):
        self._client = client

    async def list(self) -> ProjectList:
        """Every project. Needs ``projects:read``."""
        return cast("ProjectList", await self._client.request("GET", "/projects"))

    async def get(self, project_id: str) -> ProjectResponse:
        """One project. Needs ``projects:read``."""
        data = await self._client.request("GET", _project_path(project_id))
        return cast("ProjectResponse", data)


class AsyncGuardrails:
    """A project's guardrail configuration."""

    def __init__(self, client: PromptGuardAsync):
        self._client = client

    async def get(self, project_id: str) -> GuardrailsResponse:
        """The guardrails in effect, under ``guardrails``. Needs ``policies:read``."""
        data = await self._client.request("GET", _project_path(project_id, "/guardrails"))
        return cast("GuardrailsResponse", data)


class AsyncUsage:
    """Usage against the plan's allowance."""

    def __init__(self, client: PromptGuardAsync):
        self._client = client

    async def stats(self) -> UsageStatsResponse:
        """This month's usage, the allowance and when it resets. Needs ``usage:read``."""
        return cast("UsageStatsResponse", await self._client.request("GET", "/usage/stats"))


class _AsyncExport(Generic[PageT, RecordT]):
    """Cursor-paged reads, oldest first, of one SIEM export endpoint."""

    _PATH: str

    def __init__(self, client: PromptGuardAsync):
        self._client = client

    async def list(
        self,
        *,
        since: str | datetime | None = None,
        until: str | datetime | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> PageT:
        """One page: ``events``, ``next_cursor`` and ``has_more``.

        Needs a SIEM export key (the ``export`` scope). ``since`` defaults to
        24 hours ago, ``limit`` to 100 (at most 1000). Store ``next_cursor``
        and pass it as ``cursor`` next time, in place of ``since``.
        """
        params = _export_params(since, until, cursor, limit)
        return cast("PageT", await self._client.request("GET", self._PATH, params=params))

    async def iter(
        self,
        *,
        since: str | datetime | None = None,
        until: str | datetime | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> AsyncIterator[RecordT]:
        """Every record from here to the newest one, page after page.

        Needs a SIEM export key (the ``export`` scope). ``limit`` is the size
        of a page, not of the read. To resume later, page with ``list``, which
        returns the cursor.
        """
        params: dict[str, Any] | None = _export_params(since, until, cursor, limit)
        while params is not None:
            page: Any = await self.list(**params)
            for record in page["events"]:
                yield record
            params = _next_page(page, params)


class AsyncEvents(_AsyncExport[ExportPage, SiemEventRecord]):
    """Every security event in the Organization, threat or not.

    Needs a SIEM export key (the ``export`` scope); no other key can read it.
    """

    _PATH = "/interactions"


class AsyncAlerts(_AsyncExport[ExportPage, SiemEventRecord]):
    """The Organization's alerts: the events a webhook delivery is sent for.

    Needs a SIEM export key (the ``export`` scope); no other key can read it.
    """

    _PATH = "/alerts"


class AsyncAuditEvents(_AsyncExport[AuditExportPage, AuditEventRecord]):
    """The Organization's audit trail.

    Needs a SIEM export key (the ``export`` scope), and a plan that includes
    the audit trail.
    """

    _PATH = "/audit-events"
