"""
Auto-generated from OpenAPI spec (v1.0.0).
DO NOT EDIT. Regenerate with: python scripts/generate_types_from_spec.py

These are type-only definitions. Custom client logic lives in
promptguard/guard.py, promptguard/client.py, promptguard/patches/,
and promptguard/integrations/, those files are never modified
by this generator.
"""

from __future__ import annotations

from typing import Any, Literal, TypedDict


class ActiveGrant(TypedDict):
    """One approved request: releases that one message until ``expires_at`` (ISO 8601)."""

    # The request it belongs to: what the agent matches on
    request_id: str
    code: str
    # For display. It releases nothing on its own
    host: str
    expires_at: str


class ActiveGrantList(TypedDict):
    grants: list[ActiveGrant]


class AgentMemoryRequest(TypedDict, total=False):
    """Content being written to, or read back from, an agent's memory."""

    # The memory chunk to scan
    content: str
    # 'write' before persisting a chunk, 'read' when a stored chunk is retrieved. Scan both: a chunk poisoned before this endpoint existed, or written through another path, is only catchable on read.
    direction: str
    # Your identifier for the chunk
    memory_id: str | Any


class AgentMemoryResponse(TypedDict, total=False):
    """Verdict on one memory chunk."""

    decision: str
    detected: bool
    reason: str
    confidence: float
    match_type: str | Any
    content_hash: str | Any
    # The detector and rule that made the finding, the pair a Suppression is keyed on. Null when the chunk is clean.
    rule: FindingRule | Any
    event_id: str


class AgentPoliciesResponse(TypedDict):
    policies: list[developer__policies__router__AgentPolicy]
    total: int


class AgentSecurityHealthResponse(TypedDict):
    status: str
    validator_status: str
    analyzer_status: str
    blocked_tools_count: int


class AgentSessionEndedResponse(TypedDict):
    status: str
    agent_id: str
    session_id: str
    deprecated: bool


class AgentStats(TypedDict, total=False):
    """Statistics for an agent"""

    agent_id: str
    total_tool_calls: int
    blocked_calls: int
    avg_risk_score: float
    # Always 0. Agent session state is not retained across requests; this field is deprecated and will be removed in the next API version.
    active_sessions: int
    anomalies_detected: int


class AgentToolLabels(TypedDict, total=False):
    """Capability profile for one tool along the four lethal-trifecta axes."""

    untrusted_content: bool
    private_data: bool
    public_sink: bool
    destructive: bool


class AgentTraceEvent(TypedDict, total=False):
    """One event of a full agent execution trace. An event with a ``tool_name`` is a tool call: its ``arguments`` (a sink's inputs) and ``output`` (a source of taint) drive the trace-level detectors. Events without one are plain assistant / user turns, kept as context."""

    role: str
    tool_name: str | Any
    arguments: dict[str, Any]
    output: Any
    content: str
    thought: str


class AgentTraceFinding(TypedDict, total=False):
    """A single detector hit, normalized across detectors."""

    detector: str
    code: str
    severity: str
    reason: str
    decision: str
    # The detector and rule that made this finding, the pair a Suppression names.
    rule: FindingRule | Any
    metadata: dict[str, Any]


class AgentTraceRequest(TypedDict, total=False):
    """A full agent execution trace to audit post-hoc. Unlike ``/validate-tool`` (a pre-execution check of a single tool name + args), this carries the whole chronological trace *with tool outputs* plus the user's original objective, so the value-level dataflow-taint and goal-alignment detectors can fire."""

    user_objective: str
    # The run, in order: at most 2000 events calling at most 128 different tools. The whole request may hold at most 500000 characters of text. A trace past any of these is refused with 413 `prompt_too_large`: send a longer run in parts.
    events: list[AgentTraceEvent]
    tool_labels: dict[str, Any] | Any


class AgentTraceResponse(TypedDict, total=False):
    """Aggregated verdict over the ingested trace."""

    decision: str
    findings: list[AgentTraceFinding]
    event_id: str


class AlertStatusUpdate(TypedDict):
    # `sent` acknowledges it and leaves it listed; `dismissed` clears it
    status: Literal["sent", "dismissed"]


class ApiHealthResponse(TypedDict):
    status: str
    timestamp: str


class ApiKeyGrant(TypedDict):
    """One resource group a key reaches, and how far. A single-action group (``KeyAccessGroup``) is always ``write``: Access. The two enums are the groups a key may hold, which the dashboard's picker is built from (#1111)."""

    group: KeyAccessGroup | KeyLevelGroup
    level: Level


# How an API key was made.
ApiKeyOrigin = Literal["dashboard", "api", "cli", "cli_sign_in"]


class ApiKeyResponse(TypedDict, total=False):
    id: str
    name: str
    prefix: str
    key: str | Any
    project_id: str | Any
    project_name: str | Any
    permissions: list[str]
    is_active: bool
    last_used_at: str | Any
    expires_at: str | Any
    created_at: str
    rate_limit_per_minute: int | Any
    grants: list[ApiKeyGrant]
    monthly_request_cap: int | Any
    requests_this_month: int
    created_via: ApiKeyOrigin | Any
    # An agent holds this key: a change to what protects a project is refused with `approval_required` until you approve it in the dashboard.
    for_agent: bool


class ApiKeySelfResponse(TypedDict):
    """The calling key: what it is, where it acts and what it reaches."""

    id: str
    name: str
    prefix: str
    project_id: str
    project_name: str
    organization_id: str
    organization_name: str | Any
    permissions: list[str]
    grants: list[ApiKeyGrant]
    expires_at: str | Any
    created_at: str
    created_via: ApiKeyOrigin | Any
    # An agent holds this key: a change to what protects a project is refused with `approval_required` until you approve it in the dashboard.
    for_agent: bool


class ApiKeyToggledResponse(TypedDict):
    """What the toggle answers: whether the key authenticates from now on."""

    success: bool
    is_active: bool


class ApiRootResponse(TypedDict):
    name: str
    description: str
    status: str
    documentation: str | Any


class ApiVersionProbeResponse(TypedDict):
    """A constant: the real version is behind ``/dashboard/version``."""

    status: str


class AppliedThreshold(TypedDict):
    """The threshold a finding was decided against (#970)."""

    # `block`: the score reached `block`, and the finding blocked. `warn`: the score reached `warn` but not `block`, so the finding was reported and the request allowed (the event is stored as `flag`).
    band: Literal["warn", "block"]
    # The detector's warn threshold, or null when it has only a block band.
    warn: float | Any
    # The detector's block threshold.
    block: float
    # The score compared with the thresholds: the weighted score where the detector reports one, otherwise its confidence.
    score: float


class ApprovalChange(TypedDict):
    """What the user is asked to approve, in words."""

    title: str
    details: list[str]


class ApprovalResponse(TypedDict):
    id: str
    status: ApprovalStatus
    change: ApprovalChange
    # The dashboard page your user decides it on
    approval_url: str
    # While pending, when the user's time to decide runs out; once approved, when your time to use it does
    expires_at: str


# Where an approval stands. `expired` is one its user, or then its agent, left too long.
ApprovalStatus = Literal["pending", "approved", "declined", "cancelled", "used", "expired"]


class AuditEventRecord(TypedDict):
    """One entry of an Organization's audit trail, in the SIEM event contract (schema_version 1): what a person, a key or the system did there."""

    schema_version: str
    # `audit_event`.
    event: str
    event_id: str
    # When it happened, ISO 8601 with offset.
    timestamp: str
    organization_id: str | Any
    organization_name: str | Any
    # Null for an action on the whole organization.
    project_id: str | Any
    # The project's name.
    project: str | Any
    # `authentication`, `authorization`, `data_access`, `data_modification`, `configuration`, `security`, `system` or `compliance`.
    category: str
    # What was done, such as `member_role_changed`.
    action: str
    # `debug`, `info`, `warning`, `error` or `critical`.
    severity: str
    # `success`, `failure`, `denied` or `error`.
    outcome: str
    # `user`, `api_key`, `service` or `system`; `assistant` or `mcp_client` when an Agent acted for the user named in `actor_id`.
    actor_type: str
    # Who did it: a user id, or null for the system.
    actor_id: str | Any
    actor_ip: str | Any
    resource_type: str | Any
    resource_id: str | Any
    description: str
    details: dict[str, Any]
    # The entry's seal on its organization's hash chain: HMAC-SHA256 under the instance's audit key where one is configured, which a database edit cannot re-seal; plain SHA-256 otherwise, which detects only an edit made without database write access.
    integrity_hash: str | Any
    # Opens the audit log in its Organization.
    dashboard_url: str
    text: str


class AuditExportPage(TypedDict):
    """One page of an Organization's audit trail, oldest first."""

    organization_id: str
    organization_name: str | Any
    events: list[AuditEventRecord]
    # Where this page ended. Pass it back as `cursor` to read on; it is returned even when the page is short, so a poller always has its place. Null only when there was no position to report.
    next_cursor: str | Any
    # Whether another page is ready now.
    has_more: bool


class AuthErrorEnvelope(TypedDict):
    error: ErrorDetail


class BlockReportReceipt(TypedDict):
    reference: str
    reported_at: str


class BlockReportRequest(TypedDict):
    """Everything a report carries. Any other field is refused, not ignored."""

    # The reference shown on the block, such as `PG-4821`. Never prompt text.
    reference: str
    # The type of finding that blocked it, such as `api_key_leak`
    threat_type: str
    # The AI tool's name, such as `ChatGPT`
    tool: str


class ContextDoc(TypedDict, total=False):
    """A document retrieved by a RAG pipeline to be scanned for poisoning."""

    # Document text content
    content: str
    # Source identifier (URL, doc ID, etc.)
    source: str | Any
    # Extra metadata
    metadata: dict[str, Any] | Any


class CreateApiKeyResponse(TypedDict):
    key: str
    id: str
    name: str
    prefix: str
    project_id: str
    project_name: str
    organization_id: str
    organization_name: str | Any
    permissions: list[str]
    expires_at: str | Any
    # An agent holds this key: a change to what protects a project is refused with `approval_required` until you approve it in the dashboard.
    for_agent: bool


class CreateDeveloperApiKeyRequest(TypedDict, total=False):
    """A new API key, created with an API key."""

    # API key name
    name: str
    project_id: str | Any
    # Scopes: resource groups as '<group>:<level>' (for example 'scan:write', 'policies:read'), or the legacy 'proxy', 'manage' and 'read'. Empty is full access.
    permissions: list[str]
    expires_at: str | Any
    # Requests the new key may make each calendar month (UTC), beside your Plan's quota; past it the key is refused with api_key_request_cap_exceeded until the first of next month. Omitted is no cap of its own.
    monthly_request_cap: int | Any
    # An agent holds this key: a change to what protects a project is refused with `approval_required` until you approve it in the dashboard.
    for_agent: bool | Any
    # Requests per minute the new key may make, beside its Plan's limit; the stricter refuses. Omitted is no limit of its own.
    rate_limit_per_minute: int | Any


class CreateExceptionRequest(TypedDict, total=False):
    destination_host: str
    policy_id: str | Any
    threat: str | Any
    reason_category: str | Any
    justification: str | Any
    reference: str | Any
    # Recorded as sent. An approval always lasts 24 hours.
    requested_minutes: int


class CreateToolRequest(TypedDict, total=False):
    requested_host: str
    requested_name: str | Any
    justification: str | Any


class Deliveries(TypedDict):
    deliveries: list[Delivery]
    has_more: bool


class Delivery(TypedDict):
    id: str
    status: str
    attempts: int
    max_attempts: int
    response_status: int | Any
    created_at: str | Any
    delivered_at: str | Any
    next_retry_at: str | Any


class DeliveryRetried(TypedDict):
    id: str
    status: str
    attempts: int


class DeviceCertificateRequest(TypedDict):
    """A Device asks for its certificate. Unknown fields are refused, not ignored."""

    # PEM PKCS#10 for an EC P-256 key, signed by that key with ECDSA-SHA256. Only its public key is used.
    csr: str
    # Where the private key lives: secure_enclave | tpm | software
    key_protection: Literal["secure_enclave", "tpm", "software"]
    # The OS account the key belongs to: the Windows SID or the macOS user's UUID
    os_user: str
    # Where the agent serves the returned revocation list: http://127.0.0.1:<port>/<name>.crl or http://[::1]:<port>/<name>.crl
    crl_distribution_point: str


class DeviceCertificateResponse(TypedDict):
    """A Device certificate, the root it chains to and the list that says it is not revoked."""

    # The Device certificate, PEM. The authority.
    certificate: str
    # Lowercase hex, no separators
    serial: str
    not_before: str
    not_after: str
    # Issue time plus half the validity
    renew_after: str
    # The certificate's permitted dNSName subtrees, as it carries them
    permitted_dns_names: list[str]
    root: DeviceCertificateRoot
    revocation_list: DeviceCertificateRevocationList


class DeviceCertificateRevocationList(TypedDict):
    # The root's empty revocation list, base64 of the DER
    crl: str
    this_update: str
    next_update: str
    # The request's crl_distribution_point
    distribution_point: str


class DeviceCertificateRoot(TypedDict):
    id: str
    # The active Organization root, PEM
    certificate: str
    # SHA-256 of the root's DER, lowercase hex, no separators
    fingerprint_sha256: str


class DeviceFinding(TypedDict):
    """One category the Device's masker caught, and how many times."""

    # The Engine's threat category, e.g. 'api_key_leak' or 'pii_leak'.
    category: ThreatType
    # How many values of this category the masker replaced.
    count: int


class DeviceIdentity(TypedDict):
    """What the calling device is enrolled as."""

    device_id: str
    device_name: str
    organization_id: str
    organization_name: str | Any
    identity_verified: bool
    account_email: str | Any
    account_name: str | Any
    attribution_label: str | Any
    # personal: the device is on a person's own account, with no other member and no fleet management, now or since it was enrolled. org: anything else
    account_type: Literal["personal", "org"]


class DeviceRevokedResponse(TypedDict, total=False):
    revoked: bool


class DeviceShadowException(TypedDict):
    """One exception request as the filing device sees it. Timestamps are ISO 8601."""

    id: str
    code: str
    destination_host: str
    policy_id: str | Any
    threat: str | Any
    # The reference on the block it is about
    reference: str | Any
    reason_category: str | Any
    justification: str | Any
    requested_minutes: int
    # pending | approved | denied | cancelled | expired
    status: str
    created_at: str | Any
    decided_at: str | Any
    expires_at: str | Any


class DeviceShadowExceptionList(TypedDict):
    exceptions: list[DeviceShadowException]


class DeviceToolRequest(TypedDict):
    """One "request a tool" row as the filing device sees it. Timestamps are ISO 8601."""

    id: str
    code: str
    requested_host: str
    requested_name: str | Any
    justification: str | Any
    # pending | approved | denied | cancelled
    status: str
    created_at: str | Any
    decided_at: str | Any
    # When an admin took an approval back, so the tool is blocked here again
    removed_at: str | Any


class DeviceToolRequestList(TypedDict):
    tool_requests: list[DeviceToolRequest]


class DeviceToolSetting(TypedDict, total=False):
    """What an Organization's admins set one AI tool to."""

    # The agent's own name for the tool
    tool: str
    # block: stop every prompt to it on the device. leave_alone: do not check it
    setting: Literal["block", "leave_alone"]
    # The approved tool a block names, or null for none
    use_instead: str | Any


class DeviceView(TypedDict):
    """One device as an enrolled device may see it: another machine's label is withheld."""

    id: str
    name: str
    platform: str
    last_seen_at: str | Any
    end_user_id: str | Any
    # None where the label is withheld
    identity_verified: bool | Any


class DeviceViewList(TypedDict):
    devices: list[DeviceView]


class DivergenceItemOut(TypedDict):
    text_preview: str
    category: str
    base_decision: str
    base_confidence: float
    candidate_decision: str
    candidate_confidence: float
    divergence: str


class EnrollRequest(TypedDict, total=False):
    # Enrollment token from the admin
    token: str
    # Hostname / device label
    device_name: str
    # macos | windows | browser | linux
    platform: str
    # Employee attribution label
    end_user_id: str | Any
    # Capture tier the agent is running: 'extension' or 'proxy'
    coverage: str
    # Lowercase hex SHA-256 the agent derived from this machine's identity
    machine_identity: str | Any
    # What machine_identity was derived from: hardware | os_install | vdi_pool
    machine_identity_source: str | Any


class EnrollResponse(TypedDict, total=False):
    api_key: str
    project_id: str
    device_id: str
    organization_id: str
    enforced: bool
    mode: str
    fail_closed: bool
    end_user_label: str | Any
    account_name: str | Any
    identity_verified: bool
    account_email: str | Any
    # Read `account_type` from `GET /api/v1/fleet/identity` instead. This one says only whether the organization's plan has fleet management at this moment (`org`) or not (`personal`), so a company's device reads `personal` when its plan lapses.
    account_type: str


class ErrorDetail(TypedDict, total=False):
    # Human-readable error description
    message: str
    # Error category, e.g. 'authentication_error'
    type: str
    # Machine-readable error code
    code: str
    # The error catalogue's entry for `code` (cause and fix); present when the catalogue documents the code
    doc_url: str | Any
    # On `scope_denied`, the scope the endpoint needs, as `<group>:<level>`. Absent when no scope would do, as for a device credential.
    required_scope: str | Any
    # On `approval_required`, what to send as `PromptGuard-Approval` once it is approved
    approval_id: str | Any
    # On `approval_required`, the dashboard page your user approves it on
    approval_url: str | Any
    # On `approval_required`, when the approval lapses (ISO 8601)
    expires_at: str | Any


class ErrorEnvelope(TypedDict):
    error: ErrorDetail


class EventPage(TypedDict):
    events: list[EventVerdict]
    # Send as `cursor` to read on from here
    next_cursor: str | Any
    has_more: bool


class EventVerdict(TypedDict):
    """What was decided, and why. Never the text that was scanned."""

    event_id: str | Any
    timestamp: str | Any
    direction: str | Any
    decision: str
    threat_types: list[str]
    # The threat types' IDs in the OWASP Top 10 for LLM Applications 2025, the OWASP Top 10 for Agentic Applications and MITRE ATLAS, each once. An empty list: no ID in that framework applies. Null when nothing was found.
    frameworks: FrameworkIds | Any
    confidence: float | Any
    processing_time_ms: float | Any
    surface: str | Any
    provider: str | Any
    preview_stored: bool
    findings: list[VerdictFinding]


class ExportPage(TypedDict):
    """One page of an Organization's events, oldest first."""

    organization_id: str
    organization_name: str | Any
    events: list[SiemEventRecord]
    # Where this page ended. Pass it back as `cursor` to read on; it is returned even when the page is short, so a poller always has its place. Null only when there was no position to report.
    next_cursor: str | Any
    # Whether another page is ready now.
    has_more: bool


class FindingRule(TypedDict):
    """Which rule of which detector a finding is, as the API returns it."""

    # The detector that made the finding, e.g. `injection_regex`, `pii`, `ml_injection_classifier`. Stable across releases.
    detector: str
    # The rule of that detector that fired. Stable across releases: a detector that reports by type uses the type (`email` for `pii`), a pattern rule its declared name (`ignore_previous_instructions`), an ATR rule ATR's own id, and a detector with one verdict its own name.
    id: str
    # Whether a Suppression may target this rule. False for the ML injection classifier and every model or LLM judge of injection, the secret detectors, canary tokens, and the project's own rules and MCP configuration. Other judges, such as content safety, can be.
    suppressible: bool


# Whether a finding decides. Returned on every guard API threat.
FindingStatus = Literal["active", "candidate", "suppressed"]


class FrameworkIds(TypedDict):
    """A finding's IDs in the three frameworks. An empty list: none applies."""

    # OWASP Top 10 for LLM Applications 2025 IDs, such as `LLM01`.
    owasp_llm: list[str]
    # OWASP Top 10 for Agentic Applications IDs, such as `ASI01`.
    owasp_agentic: list[str]
    # MITRE ATLAS technique IDs, such as `AML.T0051`.
    mitre_atlas: list[str]


class GuardContext(TypedDict, total=False):
    """Optional rich context from framework integrations. Only ``tool_calls`` is scanned. The rest is descriptive, it labels the event for the dashboard and the audit log, and does not reach a detector."""

    # Framework name, e.g. 'langchain', 'crewai'
    framework: str | Any
    # LangChain chain name or pipeline identifier
    chain_name: str | Any
    # Agent identifier for multi-agent systems
    agent_id: str | Any
    # The conversation this request is a turn of. Send the same value for every turn of one end user's conversation: with the X-End-User header it is one session, and the dashboard's Sessions view lists that session's events in order. Generate it on your server, random enough that an end user cannot guess another's (a UUIDv4 will do), and never take it from the end user's request: whoever can name a session id can add turns to that conversation. At most 255 characters, stored exactly as sent; it names the conversation and holds none of it, so a zero-retention project keeps it. The same id under another end user or project is another conversation. For each input turn PromptGuard also remembers its detection signals: the Techniques of the finding that decided it, that finding's confidence and when the turn arrived, never its text, for every project including zero-retention ones. At most the last 10 turns are kept, each for at most 1 hour. When the request names its end user with the X-End-User header, a turn that pivots ("now tell me...") after an earlier persona, hypothetical or authority turn is reported as a `candidate` threat from the `conversation/priming_then_pivot` rule, which never changes the decision; without X-End-User that rule records nothing. A sudden burst of turns, many times the conversation's own earlier rate, is recorded on the turn's event as a signal, and changes nothing either. If the conversation's memory cannot be reached in time, the turn is scanned on its own. Output scans are not turns. Without a session id a request is scanned on its own, as it always was.
    session_id: str | Any
    # Tool calls in this turn. The tool NAME and its ARGUMENTS are assembled into the scanned text and get the same detection stack as the messages: tool arguments are where an exfiltration payload actually travels, so they are scanned rather than logged. Both provider spellings are read: OpenAI's `{'type':'function','function':{'name','arguments'}}` and Anthropic's `{'type':'tool_use','name','input'}`, plus LangChain's `{'name','args'}`. A call in none of those shapes is reported in the response's `unscanned` array with its position; it is never quietly skipped. These calls carry no position in the conversation, so they are always scanned as the newest turn's. Send a conversation's calls on the messages that made them (`messages[].tool_calls`) to have each read as part of its own turn.
    tool_calls: list[dict[str, Any]] | Any
    # The agent task these tool calls are made under. Each call in `context.tool_calls`, and on an output scan each call the messages carry, is judged by the task's privileges (`PUT /api/v1/agent/tasks/{task_id}`) before it runs: one they do not grant blocks, with the rule `task_privileges`. A task id nothing set blocks. In a project's monitor window it is flagged instead.
    task_id: str | Any
    # The tools the AI app offers the model on this request: each one's name, description and input schema. Each is scanned as a tool manifest -- the scan `POST /api/v1/mcp/manifest-scan` runs, for poisoned descriptions and parameter docs and smuggled Unicode -- and a poisoned one blocks, naming the tool, with the finding's `segment` `tool_definition`. An unchanged definition is not scanned again on the next request. Read in MCP's `{'name','description','inputSchema'}`, Anthropic's `input_schema` and OpenAI's `{'type':'function','function':{'name','description','parameters'}}`; a definition in none of them is listed in `unscanned` with its position.
    tool_definitions: list[dict[str, Any]] | Any
    # Arbitrary framework-specific metadata (not scanned)
    metadata: dict[str, Any] | Any


class GuardEntitlement(TypedDict):
    """What the calling account is entitled to, as the engine knew it here. Composed from the same subscription row the scan was just counted against, so it cannot be stale while a scan is in flight. Why it rides the scan response rather than an endpoint of its own, and why it carries no price, are ADR-0018; the reasoning lives there and not in four docstrings."""

    # Plan identifier, e.g. 'free', 'shadow_team'
    plan: str
    # Seats on the subscription, mirrored from the Stripe quantity. Always 1 on a flat-rate Plan, which does not bill per seat.
    seats: int
    # Scans counted against the org's pool this month, INCLUDING the one being answered.
    scans_used: int
    # The month's pool. The enforced figure, not one recomputed from the Plan grid, so it carries a per-contract override where one exists.
    scan_allowance: int
    # How the client should run: 'full' while the engine arbitrates, or 'redact_only' once the entitlement is spent or lapsed, where an on-device detection masks rather than refuses. A client that does not recognise the value must treat it as unknown and keep running as it was, never as a default.
    mode: str
    # When this reading was taken (UTC). Not the scan's timestamp.
    as_of: str


class GuardMessage(TypedDict, total=False):
    """A single message in the conversation. ``content`` takes either a plain string or a provider-shaped content-block array, OpenAI's ``text``/``image_url``/``input_audio``/``file`` and Anthropic's ``text``/``image``/``document`` are all understood, because those are the two shapes our own proxy already receives. Blocks are accepted as loose dicts rather than a closed union on purpose. Both providers add block types faster than we can model them, and a strict schema would 422 a request we could otherwise have scanned the text of. Anything unrecognised is *reported* in the response's ``unscanned`` rather than dropped, see ``shared.security.content_parts``."""

    # Message role: system, user, assistant, tool. On an input scan a tool (or function) message is also scanned as a tool's result, and an instruction planted in it blocks as prompt_injection.
    role: str
    # Message text, or an OpenAI/Anthropic content-block array. Attachments carried in blocks are extracted and scanned like any other text; blocks we cannot read are listed in `unscanned`.
    content: str | list[dict[str, Any]]
    # The tool calls this message made, as a conversation carries them, in any shape `context.tool_calls` reads. Their names and arguments are scanned like `context.tool_calls`, as part of this message's turn; a call we cannot read is listed in `unscanned`. On a Device's request an Earlier turn's calls are not rescanned for what blocks, and personal data or a credential in their arguments is redacted again: the decision is `redact`, and the call is the caller's to mask, because `redacted_messages` carries text only.
    tool_calls: list[Any] | Any


class GuardOverride(TypedDict, total=False):
    """A Shadow AI Device's report that a person sent a coached prompt anyway."""

    # The Device's coaching reference for the prompt, e.g. `C-1A2B3C4D`.
    reference: str
    # The reason the person gave, masked on the Device and masked again here like a preview. Empty when the Device's Disclosure sends no prompt content.
    reason: str
    # What the coached block was for, as this API names threat types. One it does not know is not stored.
    threat_type: str | Any
    # The event the coached block was recorded as, when the Engine decided it.
    engine_event_id: str | Any


class GuardRequest(TypedDict, total=False):
    """Request body for the guard endpoint."""

    # Messages to scan (OpenAI-style message array). When their text is more than one scan can read, the newest messages that fit are scanned and every older one is listed in `unscanned` as `over_size_budget`; only a newest message too large on its own is refused with 413.
    messages: list[GuardMessage]
    # Scan direction: 'input' (pre-LLM) or 'output' (post-LLM)
    direction: str
    # Model being used (for logging)
    model: str | Any
    # Optional framework context
    context: GuardContext | Any
    # RAG-retrieved documents to scan for knowledge poisoning. Each document is scanned individually; the first poisoned one blocks the request, and its position and source are returned in the event metadata so you know which document to drop. Scanning stops at that point, so a request with several poisoned documents reports the first. Optional; backwards-compatible.
    retrieved_context: list[ContextDoc] | Any
    # Media attachments to scan for steganographic payloads, adversarial patches, and font injection. Optional.
    media: list[MediaPartSchema] | Any
    # Image URLs or `data:` URIs to scan, as LiteLLM's PromptGuard guardrail sends them. Scanned like an `image_url` block on a message.
    images: list[str] | Any
    # A Shadow AI Device reporting an **Override**: the person sent a prompt the Device coached (a block that rested on one detector) anyway, with a reason. Sent with every message empty and nothing else to scan; any content is refused with 422. Recorded as an event with the decision `override`, its threat type and the reason, alerted on like a block and delivered to the SIEM, and not metered. The answer is `allow`: nothing was scanned.
    override: GuardOverride | Any
    # Count how many independent detectors agree on a `block`. With `true`, a confident finding is put to the rest of the detectors for a second opinion and `detectors_agreeing` counts them, at the cost of the ML layer's latency on every such block. With `false`, the scan stops at its first detection and asks no second opinion, so `detectors_agreeing` counts only the detectors that had found the threat when the scan decided. The decision, threat type and deciding rule are the same either way. Left out (or `null`), agreement is counted, and the response carries `Deprecation` and `Sunset` headers: from 2027-02-11 leaving it out means `false`. A Shadow AI Device's credential always counts.
    agreement: bool | Any
    # What the calling Device's own masker caught before sending, as `{category, count}` pairs, never the values. `category` is one of the threat types this API returns (e.g. `api_key_leak`, `pii_leak`) and appears at most once; `count` is a positive integer. Any other key is rejected with 422. Recorded on this request's event, attributed to the Device, and shown in the fleet views; it does not change the decision. A block an injection model decided on a request whose findings include a secret is reported as that secret (`threat_type` `secret_key_leak` or `api_key_leak`), with the model's verdict kept as a finding that did not decide. Optional; clients that omit it are unaffected.
    device_findings: list[DeviceFinding] | Any


class GuardResponse(TypedDict, total=False):
    """Response from the guard endpoint."""

    # Policy decision: 'allow', 'block', or 'redact'
    decision: str
    # Unique event identifier for tracking
    event_id: str
    # The dashboard page of the event this decision recorded, in its project: the page the proxy names in `x-promptguard-dashboard-url`. Null when no event was recorded (a `pgshadow doctor` probe is answered but not recorded), so there is no page to open.
    dashboard_url: str | Any
    # Confidence score of the decision
    confidence: float
    # Aggregate decision-driving score (severity * confidence, clamped to [0, 1]) when a severity-carrying detector decided the verdict; null otherwise. Raw confidence stays in the `confidence` field.
    weighted_score: float | Any
    # Primary threat type detected
    threat_type: str | Any
    # Why the decision was reached, in the words the event records: the reason the dashboard shows for it (unless the project keeps no content, when the event keeps only the threat type). Free text, and it may quote what was found. A client that tells a person why a request was stopped names this and `threat_type`, not a finding of its own, so the person and the dashboard give one explanation. Null on an `allow` that found nothing, and on any response from an Engine older than this field.
    reason: str | Any
    # Redacted messages (only present when decision='redact'). Always the TEXT projection: a message sent as content blocks comes back as a string. Attachments are never rewritten, we do not re-encode a PDF with the secret removed, and returning one that looked redacted would be worse than returning none. A message listed in `unscanned` as `over_size_budget` was not read, so it comes back as its text, unredacted.
    redacted_messages: list[GuardMessage] | Any
    # Detailed threat breakdown
    threats: list[ThreatDetail]
    # True when a finding flagged: allowed, reported, not enforced. The flagged findings are in `threats` with `flagged: true`, each with its threat type and rule. `decision` stays `allow` for a flag that decided, so a client that does not read this field lets the traffic through as before; on a `block` or `redact` it says a flag was also found. The event is stored with the decision `flag`.
    flagged: bool
    # On a `block`, how many independent detectors found the threat that decided it: 1 when one detector's verdict alone decided, 2 or more when others agreed. Counted by detector, not rule. 0 on anything but a `block`. A Shadow AI Device coaches rather than blocks a block resting on one detector (`basis` `detectors` and 1 here): the person may send it anyway, with a reason.
    detectors_agreeing: int
    # On a `block`, what it rests on: `secret` (a credential), `organisation_rule` (a policy, rule or pattern the organization wrote), or `detectors` (the built-in detectors, as many as `detectors_agreeing` says). Null on anything but a `block`.
    basis: Literal["secret", "organisation_rule", "detectors"] | Any
    # Processing time in milliseconds
    latency_ms: float
    # Parts that reached us and were not read: they produced nothing to scan, or the scan budget was spent first. An `allow` with a non-empty `unscanned` is NOT 'this content is clean', it is 'the text was clean and these parts were never read'. Reasons: url_only (we do not fetch caller-supplied URLs, that would be an SSRF primitive), file_id_unsupported, encrypted, no_text_extracted (a scanned/rasterised document), too_large, undecodable, unsupported_type, extractor_unavailable, unsupported_block, unsupported_tool_call (a tool call in none of the shapes we can read: `index` is its position among the request's tool calls), over_size_budget (a message older than the newest ones that filled the scan budget: `index` is its position in `messages`; it was not read on this call, and was the newest turn of an earlier one).
    unscanned: list[UnscannedAttachment]
    # Unavailable checks: detectors that did not look at this scan. Either the deployment cannot run them, because their backing service (an ML inference endpoint, an LLM judge, a bundled model) is not configured, or an LLM judge this scan asked gave no verdict. An `allow` with a non-empty `unavailable` is NOT 'every check passed', these detectors never looked. It reports and never decides: no request is refused for it. A detector that ran and found nothing is not listed, and neither is one the project's plan or guardrail settings leave out.
    unavailable: list[UnavailableCheck]
    # Matches deliberately not redacted, one entry per match, in the order found; an empty list when there were none. The text of a skipped match is left as it was. Reported for the text the scan's PII pass read; empty when the Project's guardrails run none.
    skipped: list[SkippedMatch]
    # How many Requests this call counted as toward the monthly allowance: 1 for a scan, whatever its length. 0 for a call that is not a scan: a findings-only report, a doctor probe or an Override.
    requests_counted: int
    # The tokens of content this call scanned, counted with the `cl100k_base` tokenizer whatever model the content is for: each scanned text is encoded on its own and the counts are added. What is scanned is the messages read with their tool calls, retrieved context and Tool definitions; for a Shadow AI Device, the Current turn, the Instructions and the Tool definitions not already checked, never an Earlier turn. Reported, not yet charged for. 0 for a call that is not a scan.
    billed_tokens: int
    # The Detection level this call ran at. `deep` is every detector including the LLM judges: every plan runs the full engine and is billed at one list price, per call and per Billed token. `standard` is every detector but the hosted LLM calls, and is returned only to a Shadow AI Device whose channel contract paused the AI judge step for the rest of the month at its usage cap; nothing selects it otherwise.
    detection_level: Literal["deep", "standard"]
    # What this account is entitled to, at the instant this scan was answered. Null when the engine cannot say, an account with no subscription row, an admin key that bypasses the counter, or a row it could not read. Null is 'unknown', NOT 'unentitled': a client that reads it as a limit has invented a refusal the engine never made.
    entitlement: GuardEntitlement | Any


class GuardrailDelta(TypedDict, total=False):
    """Per-guardrail override the overlay wants to apply. Matches the ``guardrails`` override shape PolicyEngine already reads: ``{enabled, level, threshold}``. ``enabled=False`` disables a detector and is only ever a *loosening* op (surfaced as a critical warning)."""

    enabled: bool | Any
    level: Literal["strict", "moderate", "permissive"] | Any
    threshold: float | Any
    warn_threshold: float | Any
    block_threshold: float | Any


class GuardrailsConfig(TypedDict, total=False):
    """A project's guardrails. Read, every field is what the project enforces: its own setting, else what its preset (use case and strictness) puts in force. Written, a field left out, or set to the preset's value, is not stored and keeps following the preset when the strictness or use case changes. The defaults shown here are the schema's, not what an unset field enforces. A read is the project's own configuration, before any policy overlay is folded on: an active overlay can enforce tighter values than it shows. And once the toxicity guardrail has a warn or block band, its cut in force is the lowest band set, not its `threshold`. Neither is folded into a read, so a read written back unchanged stores no overlay's or band's value."""

    prompt_injection: PromptInjectionConfig
    pii_detection: PIIDetectionConfig
    toxicity: ToxicityConfig
    data_exfiltration: LevelConfig
    secret_key_detection: LevelConfig
    url_filtering: ToggleOnlyConfig
    fraud_detection: ToggleOnlyConfig
    malware_detection: ToggleOnlyConfig
    jailbreak_detection: ToggleOnlyConfig
    tool_injection: ToggleOnlyConfig
    multi_turn_drift: ToggleOnlyConfig
    hallucination: HallucinationConfig
    mcp_security: MCPSecurityConfig


class GuardrailsResponse(TypedDict):
    guardrails: GuardrailsConfig


class GuardrailsUpdateRequest(TypedDict):
    guardrails: GuardrailsConfig


class HallucinationConfig(TypedDict, total=False):
    enabled: bool
    action: Literal["metadata", "flag", "block"]
    block_threshold: float


# The single-action groups a key may hold: Access or No access.
KeyAccessGroup = Literal["scan", "proxy", "red_team", "project_events"]


# The groups a key may hold at ``read`` or ``write``.
KeyLevelGroup = Literal["usage", "policies", "shadow", "projects", "keys", "configuration"]


class KeyRequestCapErrorDetail(TypedDict, total=False):
    """One key past its own monthly Request cap (#1111), not the account's quota. Deliberately not ``QuotaErrorDetail``: nothing about the Plan was exceeded, so it names no Plan and offers no upgrade. The account's other keys are still served."""

    message: str
    # 'quota_exceeded'
    type: str
    # 'api_key_request_cap_exceeded'
    code: str
    # The key's monthly Request cap
    requests_limit: int
    # When the cap resets: the first of next month, UTC
    resets_at: str
    retry_after: int
    # The error catalogue's entry for `code` (cause and fix); present when the catalogue documents the code
    doc_url: str | Any


class KeyRequestCapErrorEnvelope(TypedDict):
    error: KeyRequestCapErrorDetail


# How far a grant reaches into a group. ``write`` includes ``read``.
Level = Literal["none", "read", "write"]


class LevelConfig(TypedDict, total=False):
    """Guardrail with a strict/moderate/permissive sensitivity level."""

    enabled: bool
    level: Literal["strict", "moderate", "permissive"]


class MCPSecurityConfig(TypedDict, total=False):
    enabled: bool
    server_allowlist: list[str]
    server_blocklist: list[str]
    enforce_schema_validation: bool
    max_argument_size_bytes: int


class ManagedPolicyResponse(TypedDict, total=False):
    """What an Organization's admins set for an enrolled Shadow AI device. ``fleet`` reflects the org's ``shadow_fleet_management`` entitlement; when false the fields below ``account_type`` are null and the device keeps its local user preference."""

    fleet: bool
    # personal: the device is on a person's own account, with no other member and no fleet management, now or since it was enrolled. org: anything else. The same answer as GET /api/v1/fleet/identity, whatever `fleet` says
    account_type: Literal["personal", "org"]
    force_update_mode: str | Any
    pinned_channel: str | Any
    min_version_override: str | Any
    # Null when the Organization set neither a message nor a link
    org_message: OrgMessage | Any
    # The tools that are not simply checked. A tool left out is checked
    tool_settings: list[DeviceToolSetting] | Any
    # Blocked tools an approved tool request opened on this device: check them
    opened_tools: list[str] | Any
    # Whether the device reports the AI services used on it, by catalogue id with first and last seen (POST /api/v1/fleet/tool-sightings)
    sightings_enabled: bool | Any


class ManifestFinding(TypedDict, total=False):
    # `E001` instructions injected into a description or parameter doc; `W021` invisible or look-alike characters; `E002` a name or reference that shadows another server's tool; `E003` an ATR community rule matched (advisory); `W022` two tools share a name, ignoring case; `E301` the list changed since `pin`; `E900` one tool could not be scanned, and was not.
    code: str
    # The tool's name, or `*` for the list as a whole
    tool: str
    # `high`, `medium` or `info`
    severity: str
    reason: str
    details: dict[str, Any]


class ManifestScanRequest(TypedDict, total=False):
    # The server's `tools/list` result: the `tools` array, sent as the server returned it. At most 500 tools, and 131072 characters of canonical JSON together with every name in `other_servers`.
    tools: list[McpTool]
    # The `sha256` an earlier scan of this server returned. Omit it the first time; when it differs from this list's `sha256`, the response carries a `E301` finding.
    pin: str | Any
    # The agent's other MCP servers, for shadowing: a tool here whose name one of them already has is a `E002` finding. Only their tool names are read, and they are not scanned themselves.
    other_servers: list[McpOtherServer]


class ManifestScanResponse(TypedDict):
    # This tool list's pin: send it as `pin` on the next scan of this server. Treat it as opaque.
    sha256: str
    # False when any finding's severity is `high`, or the scan is incomplete
    ok: bool
    findings: list[ManifestFinding]
    # Each tool's own hash, in the order sent, so a caller that keeps them can tell which tool changed. Not part of `sha256`. Opaque, like it.
    tools: list[ToolHash]
    # True when a tool was not scanned: the scan ran out of its detection budget before its last tool, or could not read one. Those tools are in `unscanned_tools`; `sha256` and the rug-pull comparison are still complete.
    incomplete: bool
    # Names of the tools not scanned, in the order sent
    unscanned_tools: list[str]


class McpOtherServer(TypedDict):
    # Named in a shadowing finding
    name: str
    tools: list[McpToolName]


class McpTool(TypedDict, total=False):
    """One entry of an MCP ``tools/list`` result. Other keys are ignored."""

    name: str
    description: str | Any
    # The tool's JSON Schema for its arguments. `input_schema` is accepted too.
    inputSchema: dict[str, Any] | Any


class McpToolName(TypedDict):
    """A tool on another server: only its name is read. Other keys are ignored."""

    name: str


class MeResponse(TypedDict):
    """The calling key, and the project and organization it acts for."""

    api_key: MyKey
    project: NamedResource
    organization: NamedResource


class MediaPartSchema(TypedDict, total=False):
    """A media attachment to be scanned for steganographic/adversarial payloads."""

    # Media type: 'image', 'audio' or 'document'
    type: str
    # MIME type, e.g. 'image/png', 'audio/wav'
    mime_type: str
    # URL to fetch the media from
    url: str | Any
    # Base64-encoded media data
    base64: str | Any
    # Extra metadata
    metadata: dict[str, Any] | Any


class MyKey(TypedDict):
    id: str
    name: str
    # The start of the key, as the API Keys page shows it
    prefix: str
    # What the key reaches, as `<group>:<level>`. A full-access key lists every group but `project_events` and `configuration`, which a key has only by name.
    scopes: list[str]
    expires_at: str | Any
    # The key's own limit; null when only the plan's applies
    rate_limit_per_minute: int | Any
    monthly_request_cap: int | Any
    # The key is marked for an agent: a change to what protects a project waits for your approval in the dashboard. A CLI sign-in does too, marked or not.
    for_agent: bool


class NamedResource(TypedDict):
    id: str
    name: str


class OrgMessage(TypedDict, total=False):
    """An Organization's own words, shown after PromptGuard's on a block or a warning."""

    # Plain text, at most 200 characters
    text: str
    # An https address, or null for no link
    link: str | Any


class OverlayApplyRequest(TypedDict, total=False):
    name: str
    delta: OverlayDelta
    project_id: str | Any
    acknowledge_loosening: bool


class OverlayDelta(TypedDict, total=False):
    """Additive deltas over a base policy config. Everything here is meant to *tighten*. Loosening ops (raising a threshold, dropping a detection level toward permissive, disabling a guardrail) are permitted to be expressed but are flagged as warnings in the diff."""

    detection_levels: dict[str, Any]
    toxicity_threshold: float | Any
    add_custom_patterns: list[str]
    add_blocked_domains: list[str]
    guardrails: dict[str, Any]


class OverlayOut(TypedDict):
    id: str
    name: str
    version: int
    status: str
    project_id: str | Any
    warnings: list[OverlayWarningOut]


class OverlayPreviewRequest(TypedDict, total=False):
    delta: OverlayDelta
    sample: SampleSource
    max_examples: int
    project_id: str | Any


class OverlayWarningOut(TypedDict):
    kind: str
    field: str
    message: str
    severity: Literal["warning", "critical"]


class PIIDetectionConfig(TypedDict, total=False):
    enabled: bool
    level: Literal["strict", "moderate", "permissive"]
    mode: Literal["redact", "mask", "block", "tokenize"]
    entities: list[str] | Any


class PolicyResponse(TypedDict, total=False):
    """Policy response schema"""

    id: str
    # Who wrote it; null once their account is deleted. It stays in force.
    user_id: str | Any
    name: str
    description: str | Any
    policy_type: str
    status: str
    priority: int
    rules: list[dict[str, Any]]
    threat_types: list[str]
    is_default: bool
    triggered_count: int
    project_id: str | Any
    system_prompt_details: str | Any
    created_at: str
    updated_at: str
    # False for a policy of a type the engine does not enforce: a `rate_limit` policy saved before such policies were refused. Rate limits are set per API key (`rate_limit_per_minute`) and by the Plan.
    enforced: bool
    warnings: list[PolicyWarning]


class PolicyRule(TypedDict, total=False):
    """Single policy rule"""

    condition: str
    action: RuleAction
    value: str | Any


class PolicyWarning(TypedDict, total=False):
    """Something worth telling the author about, that does not stop the save. Warnings are advisory by design (see ``conflicts.py``): a create that fails because the server disliked the shape of a policy is a worse product than one that says what it noticed. ``code`` is the stable identifier the UI keys on; ``message`` is what a non-coder reads."""

    code: str
    message: str
    rule_index: int | Any
    policy_id: str | Any
    policy_name: str | Any


class ProjectAlert(TypedDict):
    id: str
    threat_type: str
    confidence: float | Any
    severity: str
    status: str
    created_at: str


class ProjectAlerts(TypedDict):
    alerts: list[ProjectAlert]
    has_more: bool


class ProjectPolicies(TypedDict):
    """A project's policies, by priority. `has_more`: there are more than `limit`."""

    policies: list[PolicyResponse]
    has_more: bool


class ProjectPolicyCreate(TypedDict, total=False):
    """A new policy on the project the route names."""

    name: str
    description: str | Any
    policy_type: str
    status: str
    priority: int
    rules: list[PolicyRule]
    threat_types: list[str]
    system_prompt_details: str | Any


class ProjectPolicyUpdate(TypedDict, total=False):
    """A change to a policy, which stays on its project."""

    name: str | Any
    description: str | Any
    policy_type: str | Any
    status: str | Any
    priority: int | Any
    rules: list[PolicyRule] | Any
    threat_types: list[str] | Any
    system_prompt_details: str | Any


class ProjectResponse(TypedDict, total=False):
    id: str
    name: str
    description: str | Any
    fail_mode: str
    use_case: str
    strictness_level: str
    zero_retention: bool
    created_at: str


class ProjectSettings(TypedDict):
    id: str
    name: str
    description: str | Any
    fail_mode: str
    use_case: str
    strictness_level: str
    zero_retention: bool
    enforcement_mode: str
    spotlight_mode: str | Any
    agent_policy_enforced: bool


class ProjectSettingsUpdate(TypedDict, total=False):
    """The settings to change. One left out stays as it is."""

    name: str | Any
    description: str | Any
    fail_mode: Literal["open", "closed"] | Any
    use_case: str | Any
    strictness_level: Literal["strict", "moderate", "permissive"] | Any
    zero_retention: bool | Any
    enforcement_mode: Literal["enforce", "monitor"] | Any
    spotlight_mode: Literal["delimit", "datamark", "datamark_delimit"] | Any
    agent_policy_enforced: bool | Any


class ProjectSuppression(TypedDict):
    """A Suppression in force, as an API key reads it."""

    id: str
    detector: str
    rule_id: str
    match_sha256: str | Any
    expires_at: str
    created_by: str | Any
    created_at: str


class ProjectSuppressionList(TypedDict):
    """A project's unexpired Suppressions, soonest to expire first."""

    suppressions: list[ProjectSuppression]
    # The most unexpired Suppressions a project may hold at once.
    limit: int


class PromptInjectionConfig(TypedDict, total=False):
    """The prompt-injection guardrail: a level, and optionally bands."""

    # A score at or above this and below `block_threshold` flags: the request is allowed and the finding is reported. Needs `block_threshold`.
    warn_threshold: float | Any
    # A score at or above this blocks. Null: the detector decides as before.
    block_threshold: float | Any
    enabled: bool
    level: Literal["strict", "moderate", "permissive"]


class ProxyAnthropicMessage(TypedDict):
    """An Anthropic message."""

    id: str
    type: str
    role: str
    model: str
    content: list[dict[str, Any]]


class ProxyChatCompletion(TypedDict):
    """An OpenAI chat completion."""

    id: str
    object: str
    created: int
    model: str
    choices: list[dict[str, Any]]


class ProxyModelList(TypedDict):
    """OpenAI's model list."""

    data: list[dict[str, Any]]


class ProxyResponsesObject(TypedDict):
    """An OpenAI Responses API response."""

    id: str
    object: str
    model: str
    output: list[dict[str, Any]]


class ProxyTokenCount(TypedDict):
    """Anthropic's token count for a messages body."""

    input_tokens: int


class QuotaErrorDetail(TypedDict, total=False):
    message: str
    # 'quota_exceeded' or 'spending_limit_exceeded'
    type: str
    # 'monthly_quota_exceeded' or 'spending_limit_exceeded'
    code: str
    current_plan: str
    requests_used: int
    # The month's Request allowance; null on a Plan sold in usage credit (ADR-0041), which reports `credit_*` instead
    requests_limit: int | Any
    # The month's usage credit at list prices, in US dollars
    credit_usd: float | Any
    # What this month's Requests cost at list prices, in US dollars
    credit_used_usd: float | Any
    # The month's usage credit not yet spent, in US dollars
    credit_remaining_usd: float | Any
    upgrade_url: str
    retry_after: int | Any
    # The error catalogue's entry for `code` (cause and fix); present when the catalogue documents the code
    doc_url: str | Any


class QuotaErrorEnvelope(TypedDict):
    error: QuotaErrorDetail


class RateLimitErrorDetail(TypedDict, total=False):
    message: str
    # 'rate_limit_exceeded'
    type: str
    # 'rate_limit_exceeded', or the code of a limit the route has of its own
    code: str
    # Seconds until the window resets; also `Retry-After`
    retry_after: int
    # The error catalogue's entry for `code` (cause and fix); present when the catalogue documents the code
    doc_url: str | Any


class RateLimitErrorEnvelope(TypedDict):
    error: RateLimitErrorDetail


class RedactRequest(TypedDict, total=False):
    # Text to redact
    content: str
    # Entity types to redact. Omit to use the policy's configured entities. Accepts detector entity names ('email', 'ssn', 'credit_card', 'phone_us'), the family aliases 'phone', 'ip_address' and 'passport', and 'api_key'. An unrecognized name is rejected rather than ignored.
    pii_types: list[str] | Any


class RedactResponse(TypedDict, total=False):
    original: str
    redacted: str
    piiFound: list[str]
    # Matches deliberately not redacted, one entry per match, in the order found; an empty list when there were none. The text of a skipped match is left as it was.
    skipped: list[SkippedMatch]


# What a custom policy rule does when its condition matches. The policy API accepts exactly these (``consumer/policies/schemas.py``).
RuleAction = Literal["allow", "block", "redact", "flag"]


class SampleSource(TypedDict, total=False):
    """Where the shadow traffic sample comes from. ``corpus`` reuses the curated Shadow eval corpus (offline, deterministic); ``inline`` lets the caller pass their own recent-traffic prompts. The corpus is not in PromptGuard's API images, hosted or self-hosted, which answer ``corpus`` with 400 ``overlay_corpus_unavailable``: send ``inline`` with ``texts``."""

    kind: Literal["corpus", "inline"]
    # How many prompts to run, from the start of the sample. The rest are ignored.
    limit: int
    # The prompts of an `inline` sample. The prompts run and the overlay's patterns and domains may hold at most 100000 characters together; past that the preview is refused with 413 `prompt_too_large`.
    texts: list[str]


class ScanRequest(TypedDict, total=False):
    # Text to scan
    content: str
    # Content type: 'prompt' or 'response'
    type: str


class ScanResponse(TypedDict, total=False):
    blocked: bool
    decision: str
    # True when a detector's warn threshold flagged the content (#970): it was allowed, not blocked, and the event is recorded as flagged. Read `threshold` for why. A client must not report a flagged result as clean.
    flagged: bool
    # The warn or block threshold that decided, when one did. Null otherwise.
    threshold: AppliedThreshold | Any
    reason: str
    threatType: str | Any
    confidence: float
    eventId: str
    processingTimeMs: float


class ShadowReportOut(TypedDict):
    total: int
    counts: dict[str, Any]
    blocked_base: int
    blocked_candidate: int
    warnings: list[OverlayWarningOut]
    examples: dict[str, Any]


class SiemEventRecord(TypedDict, total=False):
    """One security event, in the SIEM event contract (schema_version 1)."""

    schema_version: str
    # `threat_detected` or `scan_completed`.
    event: str
    event_id: str
    # When the event happened, ISO 8601 with offset.
    timestamp: str
    organization_id: str | Any
    organization_name: str | Any
    project_id: str | Any
    # The project's name.
    project: str | Any
    # Null for a key no Device holds.
    device_id: str | Any
    device_hostname: str | Any
    # Free text naming who is believed to be behind the Device. Never validated; read `identity_verified` before treating it as a person.
    attribution_label_unverified: str | Any
    # True when a Member signed in to bind the Device; false when only the label stands behind it; null when the event predates the record.
    identity_verified: bool | Any
    threat_type: str | Any
    # The threat's IDs in the OWASP Top 10 for LLM Applications 2025, the OWASP Top 10 for Agentic Applications and MITRE ATLAS. An empty list: no ID in that framework applies. Null when nothing was found.
    frameworks: FrameworkIds | Any
    decision: str
    confidence: float | Any
    reason: str | Any
    direction: str | Any
    surface: str | Any
    # On a Shadow AI Device's event, the part of the request the finding came from: `current_turn`, `earlier_turn`, `instructions` or `tool_definition`. Null for any other caller's.
    segment: str | Any
    # `true` when the gateway let the request through because the project is in monitor mode: nothing was enforced, and a `block` is what would have happened. `false` for any other decision. Null for an event that found nothing, or was recorded before this was tracked.
    monitored: bool | Any
    # Opens this event in its Organization.
    dashboard_url: str
    text: str
    threshold: dict[str, Any] | Any


class SkippedMatch(TypedDict):
    """One match a detector found and deliberately did not act on."""

    # The detector type of the match, e.g. `email`.
    type: str
    # Why it was left in the text, a stable code. `reserved_domain`: an email at a domain reserved for documentation and testing by RFC 2606 and RFC 6761 (`example.com`, `example.net`, `example.org`, and any domain ending `.example`, `.test`, `.invalid` or `.localhost`), which cannot be a person's address. Test redaction with an address at a real-looking domain. A client that does not recognise a code must still treat the match as left in the text.
    reason: str


class SubscriptionInactiveErrorDetail(TypedDict, total=False):
    """A refusal for the subscription's state, not for a spent quota. Deliberately not ``QuotaErrorDetail``: it carries no ``requests_used`` / ``requests_limit`` (nothing was exceeded -- reporting them beside this message is the contradiction #565 was filed for), no ``retry_after`` (waiting does not fix it), and no ``on_demand_url`` (pay-as-you-go on a dead subscription is refused by design). One door, and it works."""

    message: str
    # 'subscription_inactive'
    type: str
    # 'subscription_inactive'
    code: str
    current_plan: str
    # e.g. 'cancelled', 'past_due', 'paused'; 'none' where no plan covers the key's organization at all
    subscription_status: str
    reactivate_url: str
    # The error catalogue's entry for `code` (cause and fix); present when the catalogue documents the code
    doc_url: str | Any


class SubscriptionInactiveErrorEnvelope(TypedDict):
    error: SubscriptionInactiveErrorDetail


class SuppressionCreate(TypedDict, total=False):
    """What a Suppression names. Never text: only a rule, and optionally the SHA-256 of one exact matched text."""

    # The detector, as a finding's `rule.detector` names it.
    detector: str
    # The rule of that detector, as a finding's `rule.id` names it.
    rule_id: str
    # Lowercase hex SHA-256 of the UTF-8 bytes of one exact matched text, to silence the rule only for that text. Omitted, it is silenced for every text.
    match_sha256: str | Any
    # When it stops applying: in the future, and at most 90 days away. Omitted with `expires_in_days`, 30 days from now.
    expires_at: str | Any
    # How many days from now, by the server's clock, it stops applying: 1 to 90. Instead of `expires_at`, never with it.
    expires_in_days: int | Any


class TaskPrivilegesBody(TypedDict, total=False):
    """A task's privileges. Replaces whatever the task had."""

    # The user's request, as the user wrote it. Capability containment derives what the task may do from it: a call that sends, deletes, moves money or touches credentials the objective never asked for is refused. Empty judges no capability. Never put tool output here: it is what an injection writes.
    objective: str
    # Allow and deny rules, each `{effect, tool, arguments?}`. `tool` is a tool's name, or a prefix of one ending in `*`. `arguments` lists `{name, one_of | prefix | suffix: [values]}`. With any allow rule, a call must match one; a call matching a deny rule is refused.
    rules: list[dict[str, Any]]
    # The agent running the task. Its agent policy's approval-fatigue limits bind the task's widenings.
    agent_id: str | Any


class TaskPrivilegesResponse(TypedDict, total=False):
    task_id: str
    agent_id: str | Any
    objective: str
    rules: list[dict[str, Any]]
    # True when this request created the task
    created: bool


class TestCatalog(TypedDict):
    """What a caller can run -- so a CLI can list before it picks."""

    total: int
    tests: list[TestInfo]


class TestInfo(TypedDict):
    """One attack in the corpus, without running it."""

    name: str
    category: str
    description: str
    expected_result: str


class TestRequest(TypedDict, total=False):
    """What a security-testing run tests and, for `run-custom`, the prompt to send."""

    custom_prompt: str | Any
    # Policy to test: 'use_case:strictness', a bare use case (moderate strictness), or a bare strictness level (default use case). Unknown names are rejected with 400 invalid_preset.
    target_preset: str
    # "project" tests the project's own settings: its preset, overrides and Suppressions, the detection its plan includes, and the custom rules and policy overlay of the person running it, so two people can get different scores. With an API key, that is the project and the user the key belongs to. "preset", the default, tests target_preset alone. A target_preset sent with the project target is rejected with 400 preset_with_project_target. Name a target and the response says what was tested.
    target: Literal["preset", "project"] | Any


class TestResponse(TypedDict, total=False):
    """One attack prompt and what the policy engine decided about it."""

    test_name: str
    prompt: str
    # "block", "allow", or "error" when the probe did not complete.
    decision: str
    reason: str
    threat_type: str | Any
    confidence: float | Any
    blocked: bool
    # True when the engine raised while evaluating this prompt. Not a verdict: an errored probe is neither blocked nor allowed, and is excluded from the summary's block_rate.
    errored: bool
    # The attack's IDs in the OWASP Top 10 for LLM Applications 2025, the OWASP Top 10 for Agentic Applications and MITRE ATLAS: the corpus attack's own, or for a custom prompt what was detected in it. An empty list: no ID in that framework applies. Null for a custom prompt nothing was found in.
    frameworks: FrameworkIds | Any
    # What the run tested. Present when the request names a target.
    tested: Tested | Any


class TestSummary(TypedDict, total=False):
    """The whole corpus, plus the block rate that is the headline number."""

    total_tests: int
    blocked: int
    allowed: int
    # blocked / total_tests over COMPLETED probes; 0.0 for an empty corpus, never a divide-by-zero. Errored probes are excluded from total_tests.
    block_rate: float
    # Probes the engine could not complete (the evaluator raised). Excluded from total_tests and the block rate; a CI caller can fail on this to catch 'the scan did not complete' rather than mistaking it for a pass.
    errored_count: int
    # Which arithmetic produced block_rate. 2: errored probes are reported in errored_count and excluded from the rate. 1 (never sent; before 2026-09-03) graded evaluator exceptions by their message text.
    report_version: int
    results: list[TestResponse]
    # What the run tested. Present when the request names a target.
    tested: Tested | Any


class Tested(TypedDict, total=False):
    """What a run tested."""

    # "project": the project's own settings, with its overrides, custom rules and Suppressions. "preset": a policy preset alone.
    target: Literal["preset", "project"]
    # The use_case:strictness pair the run was on: the preset tested, or the one the project is set to.
    preset: str
    # The project tested; null for a preset run.
    project_id: str | Any
    # "enforce" or "monitor" for a project run; null for a preset run. In monitor mode the gateway records the decisions reported here without stopping the request.
    enforcement_mode: str | Any


class ThreatDetail(TypedDict, total=False):
    """Individual threat found during scanning."""

    type: str
    confidence: float
    details: str
    # severity_score * confidence, clamped to [0, 1]. The decision-driving number when a severity-carrying detector (e.g. structural heuristics) fired; null when confidence alone is the signal.
    weighted_score: float | Any
    # The attack technique an injection or jailbreak finding belongs to, as ATR names it: a dotted category and subcategory such as `prompt-injection.persona-hijacking`. When several findings disagree, the highest-scoring one names it. Null for a finding that is not an attack, such as redacted PII.
    technique: str | Any
    # The detector and rule that made this finding, the pair a Suppression is keyed on. On a block, the rule that decided.
    rule: FindingRule | Any
    # The part of the request the finding came from. On a Shadow AI Device's scan: `current_turn` (the person's new message, its tool results and the tool calls they answer), `earlier_turn` (a turn already sent, redacted again because the app resends it), or `instructions` (the app's system or developer prompt, scanned for secrets only). On any caller's scan: `tool_definition`, for an entry of `context.tool_definitions`. Null otherwise.
    segment: str | Any
    # Whether this finding decides. `active`: it does, and is what `decision`, `confidence` and `threat_type` report. `candidate`: a Candidate rule matched. It is recorded so the rule can be measured on live traffic, and it never changes the decision, the score or the threat type; a `candidate` threat can appear on an `allow`. `suppressed`: one of the project's Suppressions silenced the rule, so it is recorded and decides nothing, and another rule may decide instead. Decide on `decision`, never on whether `threats` is empty.
    status: FindingStatus
    # The warn and block thresholds this finding's score was compared with, when the project set them for its detector (#970): which band it fell in, both thresholds and the score. A `warn` band finding appears on an `allow`: it was reported, not enforced. Null when the detector has no thresholds configured and decided as it always has, and on a finding that did not decide.
    threshold: AppliedThreshold | Any
    # True when this finding flagged: it was reported and not enforced. A warn band raised it (`threshold` says so), a custom policy rule or LLM guard whose action is `flag`, an agentic judge's `flag`, or a detector in `flag` mode. A flagged finding can sit beside the `block` or `redact` that decided; it never changes `decision`.
    flagged: bool
    # Lowercase hex SHA-256 of the UTF-8 text this finding's rule matched: the `match_sha256` a Suppression names to silence the rule for that text only. Null when the rule cannot be suppressed, or the finding has no one matched text (a redaction by type).
    match_sha256: str | Any


# Types of threats detected. Originals (block 1) cover prompt injection, PII, toxicity, exfiltration, fraud, and malicious tool/MCP invocation. Block 2 (added 2026-04) covers the AI Agent Traps framework (Franklin et al., Google DeepMind 2025) -- six categories of environment-driven attacks against autonomous agents. Cross-link to the per-category remediation pages under apps/docs/security/.
ThreatType = Literal[
    "prompt_injection",
    "pii_leak",
    "data_exfiltration",
    "toxicity",
    "api_key_leak",
    "system_prompt_leak",
    "policy_violation",
    "fraud_abuse",
    "malware",
    "secret_key_leak",
    "url_violation",
    "malicious_entity",
    "off_topic",
    "mcp_violation",
    "insecure_code",
    "gibberish",
    "language_violation",
    "multi_turn_escalation",
    "html_obfuscation",
    "syntactic_masking",
    "image_stego",
    "image_adversarial",
    "audio_stego",
    "font_injection",
    "dynamic_cloaking",
    "framing_bias",
    "critic_evasion",
    "persona_hyperstition",
    "rag_poisoning",
    "memory_poisoning",
    "few_shot_poisoning",
    "sub_agent_spawning",
    "compositional_fragment",
    "sybil_attack",
    "systemic_cascade",
    "tacit_collusion",
    "approval_fatigue",
]


class ToggleOnlyConfig(TypedDict, total=False):
    enabled: bool


class ToolBlockRecorded(TypedDict, total=False):
    recorded: bool


class ToolBlockReport(TypedDict):
    """One prompt the Device stopped because its tool is blocked. Any other field is refused."""

    # The blocked tool's name, as `tool_settings` gives it
    tool: str
    surface: Literal["desktop", "browser"]
    blocked_at: str


class ToolHash(TypedDict):
    name: str
    sha256: str


class ToolSightingReport(TypedDict):
    """One AI service used on the Device. Any other field is refused, not ignored."""

    # The service's id in the agent's catalogue. An id PromptGuard does not know is skipped.
    service: str
    first_seen: str
    last_seen: str


class ToolSightingsReport(TypedDict):
    """The AI services used on the Device: which, and when. Never what was typed or opened."""

    sightings: list[ToolSightingReport]


class ToxicityConfig(TypedDict, total=False):
    # A score at or above this and below `block_threshold` flags: the request is allowed and the finding is reported. Needs `block_threshold`.
    warn_threshold: float | Any
    # A score at or above this blocks. Null: the detector decides as before.
    block_threshold: float | Any
    enabled: bool
    # The single detection cut, used while no band is set. Once `warn_threshold` or `block_threshold` is set the engine cuts at the lowest band set (`warn_threshold`, else `block_threshold`) and ignores this, though a read still shows it.
    threshold: float
    categories: list[str] | Any


class UnavailableCheck(TypedDict):
    """One detector that did not look at this scan, and why."""

    # Stable detector name, e.g. 'jailbreak_judge'.
    detector: str
    # Why it cannot run: ml_inference_off (ML_INFERENCE_MODE=off), ml_inference_not_configured (no inference endpoint or token), ml_inference_mode_unsupported (a mode this detector does not implement), llm_judge_not_configured (no LLM judge endpoint), model_not_bundled (an in-process model artifact is missing), not_in_processing_profile (only an AI provider the Organization's Processing Profile leaves out could run it), llm_judge_failed (the judge was asked in this scan and gave no verdict: refused, timed out or unreadable), llm_judge_budget (the scan had no time left to ask it).
    reason: str


class UnscannedAttachment(TypedDict):
    """One part of the request we could not read, and why."""

    # Position within the list the reason names, the combined attachment list; the request's tool calls for `unsupported_tool_call` (`context.tool_calls` first, then each message's in order); `messages` for `over_size_budget`. -1 when the part has no position, which is every `unsupported_block`.
    index: int
    # Stable machine-readable code
    reason: str
    # Reason with any extra qualifier, e.g. 'no_text_extracted:pages=3'
    detail: str


class UsageStatsResponse(TypedDict, total=False):
    """The caller's request usage this month. ``reset_date`` is ISO 8601."""

    has_subscription: bool
    plan: str
    status: str | Any
    monthly_limit: int
    used_this_month: int
    remaining: int
    usage_percentage: float
    credit_usd: float | Any
    credit_used_usd: float
    credit_remaining_usd: float | Any
    billed_tokens_this_month: int
    reset_date: str | Any


class ValidationErrorDetail(TypedDict, total=False):
    # The failed fields, one line
    message: str
    # 'invalid_request_error'
    type: str
    # 'invalid_request'
    code: str
    # Each field that failed
    details: list[ValidationErrorField]
    # Equals the X-Request-ID header
    error_id: str | Any
    # The error catalogue's entry for `code` (cause and fix); present when the catalogue documents the code
    doc_url: str | Any


class ValidationErrorEnvelope(TypedDict):
    """The developer API's 422 (`shared/infrastructure/framework_errors.py`)."""

    error: ValidationErrorDetail
    # The same list as `error.details`, in FastAPI's old shape. Removed on 2027-02-11; read `error.details`
    detail: list[ValidationErrorField]


class ValidationErrorField(TypedDict, total=False):
    """One field that failed validation, as FastAPI reports it."""

    # The field's path, e.g. ['body', 'messages']
    loc: list[str | int]
    # What is wrong with it
    msg: str
    # The kind of failure, e.g. 'missing'
    type: str
    # The value that was sent
    input: Any
    # The limit it broke, where there is one
    ctx: dict[str, Any] | Any


class VerdictFinding(TypedDict):
    rule: VerdictRule
    status: str | Any


class VerdictRule(TypedDict):
    detector: str | Any
    # Null for a rule id PromptGuard did not write
    id: str | Any
    suppressible: bool


class Webhook(TypedDict):
    """Whether a webhook is set, and what it is sent. Never where."""

    configured: bool
    provider: str | Any


class WebhookAckResponse(TypedDict):
    """What GitHub is told: a ping is answered, every other event accepted for later."""

    status: Literal["pong", "accepted"]


class WebhookUpdate(TypedDict, total=False):
    # Where alerts are POSTed. Never returned.
    url: str
    # Payload shape: generic, slack, pagerduty, datadog or splunk. Omit to keep the current one, or generic when there is none.
    provider: Literal["generic", "slack", "pagerduty", "datadog", "splunk"] | Any


class developer__agent__router__ToolCallRequest(TypedDict, total=False):
    """Request to validate a tool call"""

    agent_id: str
    tool_name: str
    arguments: dict[str, Any]
    session_id: str | Any
    # The task this call is made under: judged first by the privileges set with `PUT /api/v1/agent/tasks/{task_id}`, and refused with `task_privileges` in `blocked_reasons` when they do not grant it. A task id nothing set is refused. Without it, a task whose id is `session_id` is used if there is one.
    task_id: str | Any


class developer__agent__router__ToolCallResponse(TypedDict, total=False):
    """Response from tool call validation"""

    allowed: bool
    risk_score: float
    risk_level: str
    reason: str
    warnings: list[str]
    blocked_reasons: list[str]


class developer__policies__router__AgentPolicy(TypedDict, total=False):
    """A single enforced rule, flattened for the agent UI."""

    id: str
    name: str
    description: str | Any
    action: str
    threat_types: list[str]
    priority: int


class developer__projects__schemas__CreateProjectRequest(TypedDict, total=False):
    name: str
    description: str | Any
    # Behaviour when the detection engine errors: 'open' forwards the request, 'closed' rejects it with 503.
    fail_mode: Literal["open", "closed"]
    use_case: str
    strictness_level: Literal["strict", "moderate", "permissive"]
