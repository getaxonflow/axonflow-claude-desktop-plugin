# Changelog

All notable changes to the AxonFlow Governance Claude Desktop extension are
documented here. The format follows [Keep a Changelog](https://keepachangelog.com/),
and the project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.4.2] - 2026-12-09

A limit refusal from Hosted now names the plan, says when the limit resets and links the upgrade. The proxy still fails closed at a limit.

### Changed

- A limit refusal from a server that names the plan now names it: "This tool call was refused: Hosted Team limit reached; it resumes at <time> or with an upgrade: <link>". The resume time is `period_resets_at` (not used for per-minute limits), and a feature gate says only that the plan reached a limit. The plan name keeps only letters, digits and spaces (at most 40 characters); the reset time is printed only when it is at most 40 characters, in the exact RFC 3339 shape with an offset of at most 23:59, and a real date and time; the upgrade link only when it is at most 200 characters and an https link on getaxonflow.com (the Hosted pricing page otherwise). A server without `plan_display_name` gets the previous wording. A `resets_at` that fails these checks is no longer echoed in a refusal, and a feature gate never shows a reset time. The refusal stays JSON-RPC `-32003` and the tool call is still not run.

### Documentation

- The README lists the four Hosted plans (Free, Hosted Starter, Hosted Team, Hosted Scale) and what happens at a limit.
- The README leads with the hosted connector (Add to Claude, and Add to Cursor beside it).
- The README explains verified Hosted Starter signup and the separate Portal-linked API credential for the Desktop extension; governed calls stay fail-closed.

## [0.4.1] - 2026-10-27

### Fixed

- A policy deny now shows every reason returned by AxonFlow, in order, instead
  of showing only the first reason code.
- Platform refusals now name their cause without changing the fail-closed
  contract: credential, tier-limit, rate-limit, endpoint, and organization
  errors remain JSON-RPC `-32003` and are never forwarded under either fail
  mode. A quota no longer reads like an expired credential.
- A `/decide` error envelope carrying `verdict: deny` is no longer rendered as
  a policy decision, and a check-output 403 is treated as a policy block only
  when its body is an output decision.
- Output-governance refusal messages now use fixed local text and never quote
  the upstream error body, preventing an error response from reflecting an
  unredacted tool result into Claude or the extension log.
- The CLI harness now requires its organization and leader identity instead of
  silently using repository-specific defaults.

## [0.4.0] - 2026-09-05

### Added
- **The proxy now declares what it can enforce, and the platform refuses to
  hand it an obligation it has said it cannot discharge** (ADR-065 capability
  handshake; axonflow-enterprise#3763). On every governed call the proxy
  presents `X-Axonflow-PEP-Handshake`, a short document naming this enforcement
  point and the exact obligation types and schema versions it can carry out.
  Where a platform running v10.4.0 or later attaches a mandatory obligation this
  proxy has declared it cannot discharge, the request is **denied** rather than
  allowed on the assumption that the proxy will handle it.

  **OPT-IN, and off by default.** Set `AXONFLOW_PEP_AUDIENCE` to the audience
  your decision proofs are bound to. Leave it unset and no header is sent and
  nothing changes: the proxy behaves byte for byte as it did in 0.3.2 against
  every platform version.

  **The declaration is honest about your configuration, and that is the point.**
  A `field_redact` obligation is discharged by calling the platform's
  fulfillment endpoint (`/api/v1/mcp/check-output`) and forwarding the
  engine-redacted content; ADR-056 forbids the proxy from redacting for itself.
  So with `AXONFLOW_REDACT_RESPONSES` at its default `always`, or at
  `on-obligation`, the proxy declares `field_redact@1`. With
  `AXONFLOW_REDACT_RESPONSES=off` it never calls that endpoint, so it declares
  **nothing** - and a platform that would have attached a mandatory redaction
  now denies the request instead of allowing it in the belief that a redaction
  was coming that never was. **If you run with response redaction off AND set an
  audience, expect denials where you previously got allows.** That is the
  intended behaviour and it is the reason the header is opt-in.

  A malformed `AXONFLOW_PEP_AUDIENCE` makes the proxy **refuse to start**,
  rather than quietly disabling the handshake and leaving an operator believing
  a control is in force when it is not.

  Older platforms ignore the header entirely and behave exactly as before.

### Changed
- **Wire identity renamed — `X-Axonflow-Client` now sends `claude-desktop-plugin/<version>`, was `mcp-proxy/<version>`.** The old id named the binary and matched neither this repository nor the product, so AxonFlow-side distribution telemetry filed this extension under a name no dashboard, docs page or support conversation would look for. **0.3.2 is the last version that sends `mcp-proxy`.** The header is telemetry attribution only and is never used for authentication, so this changes nothing about how a request is authorised; the AxonFlow platform continues to accept the old id for one release so proxies already in the field are not dropped mid-upgrade. No configuration change is required.

- **Behavior change — local audit rows carry split tool identity.** Each Layer-1 audit line now includes a `server` field (the backend id), and in multi-backend mode `tool_name` records the backend-local tool name (e.g. `lookup`) instead of the namespaced exposed name (e.g. `crm__lookup`). SIEM queries keyed on namespaced `tool_name` values must move to `server` + `tool_name`; single-backend deployments see no `tool_name` change. The `/decide` request additionally sends `target.server` — additive, ignored by platforms older than 9.10.0, policy matching on `tool` unchanged on every platform version.

- **`AXONFLOW_USER_TOKEN` documented against the per-user token contract**
  (docs only — no behavior change, no release): the README and the extension
  UI description now say where the token comes from (admin mint API
  `POST /api/v1/admin/organizations/{org_id}/user-tokens`; admin-minted
  HS256 tokens only — the planes this proxy calls reject OIDC/RS256 tokens;
  see the platform's per-user token provisioning guide) and
  what each token state does — verified live against a current-main
  enterprise stack (getaxonflow/axonflow-enterprise#2946): a valid minted
  token attributes decide **and** check-output audit rows to the token's
  user; absent falls back to the org service identity; an expired / revoked /
  malformed token is a platform 401 (`security_event: user_token_rejected`)
  the proxy surfaces as a structured `-32003` deny — never fail-open, even
  under `AXONFLOW_FAIL_MODE=open`.

## [0.3.2] - 2026-07-11

### Fixed
- **Corrected the per-leader platform-attribution claim** (docs + comments
  only — no behavior change; the proxy emits the exact same headers as
  0.3.0/0.3.1). Since 0.3.0, this changelog, `checkoutput.go`, and the README
  claimed the platform's check-output path maps `X-User-Email` into
  `audit_logs.user_email`, so the customer-portal **User** column shows the
  Desktop leader. That was **wrong**: `/api/v1/decide` and
  `/api/v1/mcp/check-output` — the only two platform calls this proxy makes —
  ignored the header on every platform release before 9.9.0, so per-leader
  attribution never landed in the *platform* audit trail via these headers —
  gate-off rows carry the validated identity: the license org, or the
  `AXONFLOW_USER_TOKEN` user when that JWT identifies a person (the default
  fleet config sends none). The proxy's local Layer-1 JSONL and the
  decide-row `x_leader_identity` key in `policy_details` were always correct.
  From platform **9.9.0** (the release carrying axonflow-enterprise#2896) both
  planes attribute `X-User-Email` / `X-Session-Id` to
  `audit_logs.user_email` / `session_id` — **only when the agent is started
  with `AXONFLOW_TRUST_IDENTITY_HEADERS=true`** (default off; the headers are
  attribution-only and never influence a verdict). See the README
  "Per-leader attribution in the *platform* audit trail (trust gate)"
  section. (#2896 WS2)

## [0.3.1] - 2026-07-10

### Added
- **Version identifier on governed calls.** The proxy now sends
  `X-Axonflow-Client: mcp-proxy/<version>` on every `/api/v1/decide` and
  `/api/v1/mcp/check-output` call, so the platform's per-client distribution
  telemetry can report which desktop-proxy versions are deployed across a
  fleet (the same way it does for the AxonFlow Claude Code plugin).
  Telemetry-only: the header is never used for authentication, and a
  missing/mangled value never affects a decision. The value derives from the
  single `proxyVersion` constant.
- **Version-alignment CI gate** (`scripts/validate-version-alignment.sh`):
  `proxyVersion` (main.go), `manifest.json`, and the latest CHANGELOG release
  heading must agree — a version-drift class that can no longer ship silently
  now that the version is on the wire.
- **cli-harness wire assertion** (`runtime-e2e/cli-harness/client_header.sh` +
  `recorder/`): drives the real proxy through a header-recording reverse proxy
  in front of a live enterprise agent and asserts the header on both calls,
  plus fail-open (garbage/absent header → decision unaffected).

## [0.3.0] - 2026-07-02 — per-developer + per-session identity on governed calls

> **Correction (2026-07-11, axonflow-enterprise#2896):** the platform-side
> claims below were wrong. Platform 9.3.0's header ingest (migration
> `core/129`) covered *other* governance planes (MCP-server `tools/call` for
> both headers, check-input for `X-User-Email` only) — **not** the `decide` /
> `check-output` planes this proxy calls, which ignored `X-User-Email`
> entirely until platform 9.9.0 (the release carrying #2896), and from 9.9.0
> honor it only when the agent sets `AXONFLOW_TRUST_IDENTITY_HEADERS=true`.
> The header *emission* shipped in 0.3.0 exactly as described; the
> platform-side mapping did not exist. See `[0.3.2]` above.

Pairs with platform **≥ 9.3.0**, which ingests `X-User-Email` / `X-Session-Id`
into the canonical audit row (migration `core/129`).

### Added
- **First-class per-developer + per-session identity on governed calls.**
  The proxy now emits `X-User-Email` (`AXONFLOW_LEADER_EMAIL`) and `X-Session-Id`
  (`AXONFLOW_SESSION_ID`) on the `/api/v1/decide` and `/api/v1/mcp/check-output`
  calls, in addition to the existing `x-leader-identity` decide-context key
  (retained for SIEM join continuity). The check-output path maps `X-User-Email`
  into the canonical `audit_logs.user_email` column, so the customer-portal
  **User** column now shows the Desktop leader instead of a synthetic id.
  Identity is *asserted*, not verified.

## [0.2.1] - 2026-06-10

### Fixed
- **A restarted backend MCP server no longer forces a Claude Desktop restart.**
  When a backend stdio MCP server restarted out-of-band (operator redeploy,
  crash), the proxy's stdio session dropped permanently: the reader goroutine
  hit EOF, the `sync.Once`-guarded start never respawned, and **every**
  subsequent `tools/call` failed until Claude Desktop itself was restarted. For
  a fleet deployment, a single backend redeploy would break every user's
  session. The proxy is now connection-aware: each child process is an isolated
  connection, and on the next call after a drop it transparently re-spawns and
  re-handshakes (`initialize` + `notifications/initialized`); an in-flight call
  that sees the drop reconnects and retries once. Consecutive failed reconnects
  back off exponentially (500 ms → 30 s) so a genuinely-down backend isn't
  busy-respawned, and a call inside the backoff window gets a clean, retryable
  error instead of a hard dead-session. The handshake is bounded by a 15 s
  timeout (the old code could hang boot forever on a backend that stalled during
  `initialize`). (#16)

### Security
- **Governance is unaffected by reconnect.** The forward/reconnect path runs only
  **after** the decide verdict, so nothing is ever forwarded ungoverned during a
  reconnect window. The in-flight retry is at-least-once — a retried call can
  re-run a tool that already executed (a double side-effect for write tools);
  this is inherent to transparent MCP reconnect without an idempotency key, is
  acceptable for the read/lookup tools fronted today, and an at-most-once
  contract for write tools is tracked as a follow-up (#17).

## [0.2.0] - 2026-06-09

### Changed
- **Response PII redaction now runs through AxonFlow's authoritative engine
  (`POST /api/v1/mcp/check-output`) instead of a local regex.** The proxy
  submits each allowed backend response to the engine (HTTP Basic auth, the same
  credentials as the decide call) and forwards the engine's redacted text, so
  redaction coverage now tracks the platform's detectors (NIK + SSN + email +
  phone …, #2565) and improves with the platform — with no proxy change. The
  divergent hand-rolled redactor (`redact.go`, a regex subset that missed
  whole categories such as US SSN) is **deleted**. (#2563)

### Security
- **The response plane is now unconditionally fail-CLOSED.** Because redaction is
  a network call, an unreachable/erroring engine means the (already-executed)
  response is **not forwarded** — a network hiccup can never leak un-redacted PII
  into Claude's context. This holds even under request-plane fail-open
  (`AXONFLOW_FAIL_MODE=open`). The deleted local redactor used to "redact" even
  with the PDP down, which masked this failure mode. An engine hard-block on a
  response (critical-PII deny / response SQLi / exfiltration) surfaces as a deny
  (`-32001`); engine-unavailable surfaces as `-32003`.

## [0.1.3] - 2026-06-09

### Fixed
- **Stateful HTTP backend MCP servers no longer fail with `400` after a `200`
  initialize.** The MCP Streamable HTTP spec lets a server run stateful: it
  returns an `Mcp-Session-Id` header on the `initialize` response and then
  rejects any later request that doesn't echo it with **`400 Bad Request`**
  ("No valid session ID provided"). The official MCP SDK does this by default.
  The proxy treated HTTP backends as stateless — it never captured or replayed
  the session id — so `initialize` succeeded (200) but `tools/list` was
  rejected (400), the backend was skipped, and **0 tools** were exposed (Claude
  Desktop showed the extension enabled but with no tools). The proxy now
  captures `Mcp-Session-Id` from the `initialize` response, replays it on every
  subsequent request, and sends the `notifications/initialized` lifecycle
  notification (matching the stdio backend). Stateless backends omit the header
  and are unaffected. Follow-on to the v0.1.2 `406` fix.

## [0.1.2] - 2026-06-09

### Fixed
- **HTTP backends with spec-compliant MCP servers no longer fail with `406 Not
  Acceptable`.** The proxy sent `Accept: application/json` to HTTP backend MCP
  servers, but the MCP Streamable HTTP spec requires the client to accept
  `text/event-stream` too — so a strict server (the official MCP SDK transport)
  returned **406 Not Acceptable**, the backend's `initialize`/`tools/list`
  failed, the backend was skipped, and **zero tools were exposed**. In Claude
  Desktop that surfaced as the extension being installed + enabled but Claude
  seeing no tools ("never heard of it"). The proxy now sends
  `Accept: application/json, text/event-stream` and parses **both** an
  `application/json` single response and a `text/event-stream` SSE response
  (extracting the JSON-RPC message from the `data:` field). No configuration
  change needed; re-enable the extension after upgrading.
- Corrected a version drift: the proxy binary now reports its real version
  (`0.1.2`) instead of a stale `0.1.0`.

## [0.1.1] - 2026-06-06

### Fixed
- **Response PII redaction is now unconditional (the §4.3 control).** The proxy
  previously redacted a tool response **only** when the request tripped a
  `redact_pii` obligation. A clean request (e.g. `lookup_customer
  {customer_id:"CUST-001"}`) returns `allow` with no obligation, so its PII-laden
  response — NIK, email, `+62` phone, NIK-keyed map — was forwarded to Claude
  **raw**. Since the agent never sees the response, stripping PII out of it is
  unconditionally the proxy's job: the proxy now scans **every** tool response by
  default. Verified live against in-vpc-enterprise (#2530).

### Added
- **`AXONFLOW_REDACT_RESPONSES`** config knob: `always` (default — scan every
  response), `on-obligation` (legacy: scan only on a `redact_pii` obligation or a
  fail-open forward), `off` (explicit opt-out). An unknown value is rejected at
  boot, never silently ignored.
- **Deterministic governance matrix** (`runtime-e2e/cli-harness/matrix.sh` +
  `matrix_gen.py` + `matrix_assert.py`) — drives the real proxy + real SDK
  backend + live in-vpc-enterprise PDP through a deterministic MCP client over 16
  core cases + fail-closed + tenant-isolation, every governance behaviour
  exercised with its trigger **present and absent**. A **universal PII-leak
  detector** runs on every case's response-to-Claude (not just the redact ones),
  plus a **negative control** that reproduces the old leak under the legacy mode
  to prove the detector is not vacuous.
- Backend (`runtime-e2e/cli-harness/backend`) gained `get_sales_summary`,
  `get_bank_details`, `list_contacts`, `run_command`; `lookup_customer` now takes
  a clean `customer_id` (the response-only redaction case) instead of requiring an
  Aadhaar in the request — the schema that structurally hid the §4.3 leak.

## [0.1.0] - 2026-06-06

First release. The AxonFlow MCP governance proxy as a one-click `.mcpb` Claude
Desktop Extension.

### Fixed
- **Enterprise PDP authentication.** The proxy now authenticates to
  `POST /api/v1/decide` with HTTP **Basic auth** (`base64(clientID:clientSecret)`),
  matching the canonical Decision Mode client. It previously sent custom
  `X-Client-Id` / `X-Client-Secret` headers, which the agent ignores in
  enterprise / **in-vpc-enterprise** mode (BukuWarung's deployment mode) — so
  every decide call returned `401` and the proxy fail-closed-denied *every* tool
  call. `clientID` must be the license's org id; `clientSecret` is the Enterprise
  license key. Community mode (no secret) sends no auth header, unchanged.
  Surfaced by the #2528 CLI harness against a live in-vpc-enterprise agent.

### Added
- **CLI-harness runtime-e2e** (`runtime-e2e/cli-harness/`) — drives the real
  proxy with **Claude Code as a real MCP client** (`--mcp-config
  --strict-mcp-config`) in front of a **real backend MCP server built on the
  official MCP Go SDK**, against a **live in-vpc-enterprise** agent. Asserts
  allow / deny (`-32001`) / redact (incl. a NIK-keyed map, the §4.3 key
  redaction) / fail-closed (`-32003`), each cross-checked against the proxy's
  Layer-1 JSONL **and** the platform `audit_logs` DB row (`gateway_id`,
  `x_leader_identity`) correlated by `decision_id`. `DESKTOP_SMOKE.md` adds a
  shipped-`.mcpb`-binary launch-contract check plus the manual GUI runbook.
- **AxonFlow MCP governance proxy** (`cmd/axonflow-mcp-proxy`) — a stdio MCP
  server that Claude Desktop launches via a `.mcpb` Desktop Extension. It fronts
  one or more backend MCP servers, aggregates and re-exposes their tools, and
  governs every `tools/call`:
  - calls AxonFlow Decision Mode (`POST /api/v1/decide`) before forwarding;
  - maps verdicts allow → forward, deny → `-32001`, needs_approval → `-32002`;
  - **fails closed by default** (PDP unreachable → block); opt-in fail-open;
  - applies the `redact_pii` obligation to tool responses, masking PII before it
    reaches Claude's context;
  - writes a Layer-1 audit row per call (`session_id`, `leader_email`,
    `tool_name`, `parameters_hash`, `response_record_count`, `duration_ms`,
    `decision_id`, `trace_id`, `gateway_id=claude_desktop.*`).
- **Backend transports**: stdio (the proxy launches the backend) and http, each
  bounded by a per-call timeout (`AXONFLOW_BACKEND_TIMEOUT`, default 30s) so a
  hung backend can't wedge a tool call.
- Redaction masks PII in string and numeric **values** and in object **keys**
  (a record keyed by a NIK can't leak the key), and runs unconditionally on a
  fail-open forward. Known limits (array-split / base64-encoded PII) are stated
  in `redact.go` and the README "Scope & boundaries".
- **Aggregation** with `<id>__<tool>` namespacing for multiple backends;
  unprefixed pass-through for the single-backend (per-server) mode.
- **`.mcpb` packaging** (`manifest.json` + `build.sh`) producing multi-arch
  binaries: macOS universal (arm64 + amd64), Linux amd64 + arm64, Windows amd64.
- **runtime-e2e** harness asserting allow / deny / redact / fail-closed against a
  live AxonFlow agent with real Layer-1 audit rows.
- Unit tests (≥80% coverage) for verdict mapping, aggregation/routing,
  fail-closed posture, PII redaction, audit schema, and both backend transports.

[0.3.1]: https://github.com/getaxonflow/axonflow-claude-desktop-plugin/compare/v0.3.0...v0.3.1
[0.1.1]: https://github.com/getaxonflow/axonflow-claude-desktop-plugin/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/getaxonflow/axonflow-claude-desktop-plugin/releases/tag/v0.1.0
