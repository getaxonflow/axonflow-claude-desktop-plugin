# AxonFlow Governance for Claude Desktop

Runtime governance for **Claude Desktop** at the MCP layer: an AxonFlow MCP
proxy, packaged as a one-click `.mcpb` Desktop Extension, that fronts your
internal MCP servers and enforces policy on every tool call — **block**
policy-violating calls, **redact** PII from responses before it reaches the
conversation, and **audit** everything.

> Source-available (MIT). Self-hosted: tool calls are evaluated by *your*
> AxonFlow deployment — no data leaves your infrastructure.

## Try it in one minute, no deployment

**AxonFlow Agent Guardrails** is AxonFlow's hosted MCP connector at `https://mcp.getaxonflow.com/mcp`. Add it to your assistant and sign in with your email address. You do not need an AxonFlow deployment, policies or agents first; your first connection creates a Hosted organization with a monthly trial, and no card is needed.

**[Add to Claude](https://claude.ai/directory/axonflow)** · **[Add to Cursor](https://cursor.com/install-mcp?name=axonflow&config=eyJ1cmwiOiJodHRwczovL21jcC5nZXRheG9uZmxvdy5jb20vbWNwIn0%3D)**

It gives your assistant four read-only checks: review an MCP or agent setup for risky tools and secrets written into the configuration, mask personal data and secrets in text, check whether an agent action would be allowed, blocked or need approval (with the rule that decided it), and list the rule sets it checks against.

**Add to Claude** opens the connector's listing in the Claude directory. Once it is added to your claude.ai account, it is available in Claude Desktop too. **Add to Cursor** adds the same connector to the Cursor editor.

Every answer from the connector is **advisory**: it says what AxonFlow's built-in rules would decide. To enforce policy on your own internal MCP servers' tool calls, use this extension with your AxonFlow deployment, as described below. See the [connector reference](https://docs.getaxonflow.com/docs/mcp/public-connector/).

---

## Quickstart

```text
1. Build the extension:        ./build.sh        →  build/axonflow-governance-<v>.mcpb
2. Claude Desktop → Settings → Extensions → Install from file → pick the .mcpb
3. Fill the config fields:      AxonFlow endpoint, Client ID/secret, Tenant,
                                Fail mode (keep "closed"), Backend servers file
4. Point "Backend MCP servers" at a JSON file (see config.example.json)
5. Restart Claude Desktop. Your backend tools now appear — governed.
```

That's it. Every `tools/call` is now checked against AxonFlow Decision Mode
before it runs.

### Hosted plans

Hosted has four plans, all billed monthly. The paid plans carry a 14-day refund. Prices and plan details: [getaxonflow.com/saas-pricing](https://getaxonflow.com/saas-pricing/).

| Plan | Price | Governed events | Requests per minute | Seats | Audit retention | Cases |
|------|-------|-----------------|---------------------|-------|-----------------|-------|
| Free | $0 | 1,000 per UTC day | 25 | 1 | 3 days | not included |
| Hosted Starter | $9.99/month | 100,000 per month | 120 | 2 | 30 days | 100 per month |
| Hosted Team | $99.99/month | 1,500,000 per month | 750 | 5 | 90 days | 2,000 per month |
| Hosted Scale | $499.99/month | 10,000,000 per month | 5,000 | 25 | 365 days | 20,000 per month |

At a limit, AxonFlow stops governing that account until the period resets (the UTC month for paid plans, the UTC day for Free) or until an upgrade. This proxy fails closed, so it refuses the tool call with JSON-RPC `-32003` instead of running it ungoverned. When the server names the plan, the refusal names it too, with the time governance resumes and the upgrade link.

### Hosted account and credential

If your organization is eligible for Hosted enrollment, begin at [the Hosted account page](https://portal.try.getaxonflow.com/hosted/start): verify your email, review the plan, and activate the account. If enrollment is not offered, use a self-hosted AxonFlow endpoint or wait until Hosted enrollment opens more broadly. In the Portal, download the Hosted API link command, run it locally, and approve its code from your signed-in owner session. It saves a separate revocable client credential in a protected `~/.config/axonflow/hosted-api.json` file. The Desktop proxy does not create a Hosted tenant or call anonymous `/api/v1/register`.

In the Desktop Extension configuration, set **AxonFlow endpoint** from the file's `endpoint` (normally `https://try.getaxonflow.com`), **Client ID** and **Tenant ID** to its `clientId`, and **Client secret** to its `clientSecret`. Leave Org ID empty unless your deployment owner instructs otherwise, and keep Fail mode `closed` for governed Hosted use. The proxy defaults response redaction to `always`; there is no Response redaction field in the Desktop Extension configuration. If your deployment owner needs a different proxy setting, configure `AXONFLOW_REDACT_RESPONSES` in the proxy environment. Do not enter your Portal password or a Stripe value as the client secret. A 402 payment refusal or 429 allowance refusal blocks the tool call; resolve the plan or allowance in the Portal before retrying. Use one linked credential per installation so the owner can revoke it independently.

**Desktop proxy setup & usage walkthrough** — install the governance proxy and see PII redaction + tool-call governance on a real MCP backend: [Watch on YouTube](https://youtu.be/_dlnX_xLYmU)

## Why a proxy, not a hook

Claude **Desktop has no PreToolUse/PostToolUse hooks** — those are a Claude
**Code** feature. On Desktop the only pre-execution interception point is the
**MCP layer**. So enforcement cannot be a hook; it is this proxy, which sits
between Claude Desktop and your backend MCP servers:

```
Claude Desktop ──stdio MCP──▶ AxonFlow proxy ──POST /api/v1/decide──▶ AxonFlow (PDP)
                                   │  allow → forward, redact response
                                   │  deny  → block (-32001)
                                   ▼
                            backend MCP servers (CRM / BigQuery / back-office)
```

The proxy is **both** an MCP server (to Claude Desktop) and an MCP client (to
each backend). It aggregates the backends' tools and re-exposes them as one
extension.

## What it enforces

| On every `tools/call` | Behaviour |
|---|---|
| **allow** | forwarded to the backend unchanged |
| **deny** | blocked with JSON-RPC `-32001`; the message is every reason the platform gave, in order, joined with `; ` (for example `unknown_constraint; ceiling.refund (organization, document version 1) could not be evaluated: ...`), and `decision_id`/`trace_id`/`reasons` are in the error data; the backend is never called |
| **approval required** | on AxonFlow v11, `/api/v1/decide` has no hold: a call that needs approval is refused as a **deny** whose reason starts `approval_required` (`-32001`). The proxy still handles the verdict `needs_approval` if a platform sends it: refused with `-32002` `tool call refused pending approval: <reasons>`, not forwarded |
| **response redaction** | every allowed backend response is sent to AxonFlow's authoritative engine (`POST /api/v1/mcp/check-output`) and PII is masked before it reaches Claude's context — the cross-border-data control. Coverage tracks the platform's detectors (NIK + SSN + email + phone …); the proxy never re-implements redaction locally. |
| **response blocked** | if the engine hard-blocks a response (critical-PII deny, response SQLi, exfiltration), the call is denied (`-32001`) and the response is never forwarded |
| **policy service refused the request** (any 4xx from decide, and any check-output 4xx except a block) | always `-32003`, never forwarded, under either fail mode; the message names the cause and quotes the platform (see **When a call is refused** below). A decide error body says `verdict: deny` on every 4xx; that is a fail-closed envelope, not a policy decision, so it is never shown as a `-32001` deny |
| **PDP / engine unreachable** | **fail-closed by default** (`-32003`): the call is blocked. The response plane is *unconditionally* fail-closed — if the redaction engine is unreachable the (already-executed) response is **not** forwarded, even under fail-open. Opt into request-plane fail-open only with eyes open. |

Every call writes one **Layer-1 audit row** (`session_id`, `leader_email`,
`tool_name`, `parameters_hash`, `response_record_count`, `duration_ms`, plus
`decision_id` / `trace_id` / `gateway_id` for SIEM correlation). That row is
the **proxy's local JSONL** — it always carries `leader_email`.

### Per-leader attribution in the *platform* audit trail (trust gate)

The proxy also *asserts* the leader identity to AxonFlow on every governed
call: `X-User-Email` (= `AXONFLOW_LEADER_EMAIL`) and `X-Session-Id` on both
`/api/v1/decide` and `/api/v1/mcp/check-output`. Whether that identity lands
in the **platform's** audit trail (`audit_logs.user_email` / `session_id` —
what the customer-portal **User** column shows) is decided by the platform,
not the proxy:

- **Requires platform ≥ 9.9.0 (the release carrying axonflow-enterprise#2896)
  with `AXONFLOW_TRUST_IDENTITY_HEADERS=true` set on the AxonFlow agent.**
  The operator is declaring the proxy a trusted identity source. Scope that
  honestly: the running conversation/model can never alter `leader_email`
  mid-session, but in a self-service install the Desktop user sets it
  themselves in Settings → Extensions — so turn the gate on only where
  `leader_email` provisioning is controlled (e.g. MDM-managed extension
  settings), or where self-asserted attribution is acceptable.
- **Without the flag (the default), the platform ignores the headers**: its
  audit rows are attributed to the validated identity — the license org, or
  the `AXONFLOW_USER_TOKEN` user when that JWT identifies a person — not the
  asserted leader. Per-leader attribution then exists only in the proxy's
  local Layer-1 JSONL and, on **decide** rows, in the `x_leader_identity` key
  inside `policy_details` (recorded regardless of the flag; gate-off
  check-output rows carry no leader marker platform-side).
- Either way the headers are **attribution-only** — they never influence a
  policy verdict.

## Configuration

The Desktop Extension UI maps these fields to proxy environment variables
(see `manifest.json`):

| Field | Env var | Notes |
|---|---|---|
| AxonFlow endpoint | `AXONFLOW_ENDPOINT` | e.g. `https://app.getaxonflow.com:8090` |
| Client ID / secret | `AXONFLOW_CLIENT_ID` / `AXONFLOW_CLIENT_SECRET` | secret is masked + stored securely |
| User token (JWT) | `AXONFLOW_USER_TOKEN` | optional; enterprise validated-user audit — an admin-minted per-user token (see below) |
| Tenant / Org | `AXONFLOW_TENANT_ID` / `AXONFLOW_ORG_ID` | |
| Fail mode | `AXONFLOW_FAIL_MODE` | `closed` (default) or `open` — request plane only; response redaction is always fail-closed |
| Leader email | `AXONFLOW_LEADER_EMAIL` | stamped on the proxy's local Layer-1 audit rows; asserted to the platform as `X-User-Email` — attributed into the platform audit trail only under the trust gate (see above) |
| Backend servers file | `AXONFLOW_BACKENDS_FILE` | JSON map — see `config.example.json` |
| Audit log path | `AXONFLOW_AUDIT_LOG` | optional JSONL sink |

The proxy also supports these environment options. They are not Desktop
Extension UI fields; set them in the proxy's environment if needed:

| Option | Env var | Notes |
|---|---|---|
| Response redaction | `AXONFLOW_REDACT_RESPONSES` | `always` (default) · `on-obligation` (legacy: only on a `redact_pii` obligation / fail-open forward) · `off` (explicit opt-out footgun — disables the whole response-governance call, i.e. PII redaction **and** response-side SQLi/exfil hard-blocks) |
| Capability handshake | `AXONFLOW_PEP_AUDIENCE` | unset (default) sends no header and changes nothing · set to the audience your decision proofs are bound to, and the proxy declares what it can enforce on every governed call. See "Declaring what this proxy can enforce" below. A malformed value makes the proxy refuse to start. |

### User token (`AXONFLOW_USER_TOKEN`): per-user validated attribution

`AXONFLOW_USER_TOKEN` is a **per-user token** your AxonFlow admin mints from
the customer portal's admin API
(`POST /api/v1/admin/organizations/{org_id}/user-tokens`) — see the platform's
[per-user token provisioning guide](https://github.com/getaxonflow/axonflow-enterprise/blob/main/docs/enterprise/per-user-token-provisioning.md)
(access-gated: the enterprise repo is private; ask your AxonFlow contact if
the link 404s for you).
The proxy forwards it as the body `user_token` on both governed planes
(`/api/v1/decide` and `/api/v1/mcp/check-output`), and the platform — not the
proxy — validates it: HS256 signature, expiry, and the revocation deny-list.
Only **admin-minted (HS256) tokens** work here: the planes this proxy calls
pin the accepted algorithm to HS256, so a tenant-OIDC access token (RS256) is
rejected — OIDC per-user tokens apply to the platform's `X-User-Token` header
planes (MCP-server and agent-proxied REST), not to this proxy.

Unlike `AXONFLOW_LEADER_EMAIL` (asserted, honored only under the trust gate
above), the user token is **cryptographically validated**: no platform flag is
needed for its attribution to land. (If the trust gate **is** on and
`AXONFLOW_LEADER_EMAIL` is also set, the asserted leader email takes
precedence in the audit row's `user_email` — the role stays the token's.)

| Token state | Request plane (`decide`) | Platform audit row |
|---|---|---|
| **valid minted token** | verdict per policy | attributed to the token's user (email + role) on decide **and** check-output rows |
| **absent** (left blank) | verdict per policy | attributed to the org's service identity (`<org>@axonflow.local`) |
| **expired / revoked / malformed** | the platform 401s with `verdict: deny`; the proxy surfaces a JSON-RPC `-32003` refusal, `policy service rejected the proxy's credentials (HTTP 401): <platform text>. Check AXONFLOW_CLIENT_ID, AXONFLOW_CLIENT_SECRET and AXONFLOW_USER_TOKEN`, and the backend is **never called**. This is never fail-open — a rejected token is a governance verdict, not an outage, so `AXONFLOW_FAIL_MODE=open` does not forward it. | `blocked` with `security_event: user_token_rejected` |

So: leave it blank for service-identity attribution, set it to a minted token
for per-user attribution — and when calls suddenly start failing with
`-32003` `policy service rejected the proxy's credentials (HTTP 401)`, an
**expired or revoked user token** is the first thing to check (rotate it via
the same admin API).

### When a call is refused

Every refusal below is JSON-RPC `-32003`, fails closed, and never reaches the
backend. The message says which refusal it is and quotes the platform's own
text, so read it before changing credentials:

| HTTP | Message starts | What to check |
|---|---|---|
| 401 | `policy service rejected the proxy's credentials (HTTP 401): ...` | `AXONFLOW_CLIENT_ID`, `AXONFLOW_CLIENT_SECRET`, and an expired or revoked `AXONFLOW_USER_TOKEN` |
| 402 | `policy service refused the request: a tier limit of this deployment was reached (HTTP 402): ...` | the deployment's licence tier (for example the service-principal limit); not a credential problem |
| 429 | `policy service refused the request: a rate limit was reached (HTTP 429, limit_type "...", resets at ..., retry after N s): ...` | a quota or rate limit; each detail appears only when the platform sends it. Not a credential problem |
| 404, 405 | `policy service rejected the request (HTTP <status>): .... Check AXONFLOW_ENDPOINT: ...` | `AXONFLOW_ENDPOINT` points at something that is not an AxonFlow agent serving this route, or at a platform too old for it |
| other 4xx | `policy service rejected the request (HTTP <status>): ...` | the quoted text (for example a 403 `caller_identity.org_id does not match authenticated identity`: `AXONFLOW_ORG_ID` does not match the credential) |

The same refusals from response governance (`/api/v1/mcp/check-output`) start
`response governance ...` and end `; response not forwarded (fail-closed)`. A
check-output 403 whose body is a decision (`allowed: false`) is a block
(`-32001`, the engine's `block_reason`); a 403 without one is a refusal
(`-32003`).

### PII posture: redact (chat default) vs. block

What the engine **does** when it finds critical PII (NIK, NPWP, SSN, …) — mask
it, block it, or forward it untouched — is decided by the connected AxonFlow
deployment's `PII_ACTION`, **not** by a proxy env var. `PII_ACTION` is read at
boot and applies on **both planes**: the request (the `/api/v1/decide` verdict)
*and* the response (the `check-output` redaction the proxy runs on every allowed
backend response).

| `PII_ACTION` | Request plane (`decide` verdict) | Response plane (`check-output`) | Net for chat |
|---|---|---|---|
| `redact` **(chat default)** | **allow** — the call is forwarded, not denied | critical PII is **masked** (e.g. NIK → `[REDACTED]`) and the masked response is forwarded | call proceeds; PII is stripped out of Claude's context |
| `block` | **deny** (`-32001`) — backend never called | a critical-PII **response is blocked** (`-32001`) — the engine returns 403, the proxy drops it; nothing reaches Claude | every critical-PII match hard-stops |
| `warn` / `log` | allow | response is **forwarded unredacted** (detect-don't-modify) | PII reaches Claude — detection signal only |

**This change exists because of the response plane.** The block a partner saw —
`[MCP] Response blocked by Indonesia PII detection` — fired on `check-output`
under `PII_ACTION=block`: a backend tool returned a NIK, and the engine blocked
the whole response instead of masking it. Flipping the deployment to
`PII_ACTION=redact` is exactly what turns that response-plane **block → mask**,
which is the right behaviour for a chat assistant. For self-hosted deployments
set this in the install bundle's `.env` (`PII_ACTION=redact`) — see
[`axonflow-install`](https://github.com/getaxonflow/axonflow-install).

Two **separate** knobs — don't conflate them:

### Declaring what this proxy can enforce (ADR-065 capability handshake)

Set `AXONFLOW_PEP_AUDIENCE` and the proxy presents `X-Axonflow-PEP-Handshake` on
every governed call: a short document naming this enforcement point and the
exact obligation types and schema versions it can carry out. A platform running
v10.4.0 or later that would attach a **mandatory** obligation this proxy has
declared it cannot discharge **denies** the request instead of allowing it and
assuming the proxy will cope.

**It is opt-in and off by default.** Unset, no header is sent and the proxy
behaves exactly as it did before, against every platform version. Older
platforms ignore the header entirely.

**The declaration follows your redaction setting, and this is the part to read
before you enable it.** A `field_redact` obligation is discharged by calling the
platform's fulfillment endpoint and forwarding the engine-redacted content; the
proxy is not permitted to redact for itself (ADR-056).

| `AXONFLOW_REDACT_RESPONSES` | The proxy declares | Effect on an Enterprise platform |
|---|---|---|
| `always` (default) | `field_redact@1` | unchanged: it can discharge a redaction, and does |
| `on-obligation` | `field_redact@1` | unchanged |
| `off` | nothing (`[]`) | a request carrying a mandatory redaction is **denied** |

That last row is the whole point and it is a real behaviour change: a proxy
configured never to redact was previously handed the obligation and allowed, and
the redaction simply never happened. Declaring the truth turns that silent
outcome into a visible denial. **If you run with `off` and set an audience,
expect denials where you previously got allows.**

On a Community platform nothing is denied either way; the declaration is
recorded and counted so an operator can see the gap.

- **`AXONFLOW_REDACT_RESPONSES`** (proxy, table above): controls *whether* the
  proxy **sends** each allowed response to `check-output` at all (`always`
  default · `on-obligation` · `off`). It does **not** decide block-vs-mask.
- **`PII_ACTION`** (engine): controls *what* `check-output` then **does** with
  critical PII — `block` → response blocked, `redact` → response masked,
  `warn`/`log` → response forwarded unredacted.

So `AXONFLOW_REDACT_RESPONSES=always` only guarantees the response is *checked*;
whether a NIK in it is masked or the response is blocked is the engine's
`PII_ACTION`. On the request plane the proxy forwards the original arguments to
the backend **unchanged** (it does not mask outbound arguments) — under `redact`
the request is simply allowed through.

> **Known limitation / roadmap:** `PII_ACTION` is deployment-global — there is
> no per-tenant or per-team override today, so a team that needs `redact` while
> another needs `block` currently requires separate deployments. Per-tenant
> policy posture is tracked on the Decision Mode policy-hierarchy roadmap
> (axonflow-enterprise #2426, WS5).

### Backend map

Each backend is fronted over **stdio** (the proxy launches it: `command` +
`args` + `env`) or **http** (`url`). With more than one backend, tool names are
namespaced `<id>__<tool>` to avoid collisions; with a single backend, names pass
through unchanged. See [`config.example.json`](./config.example.json).

## Aggregation vs. per-server

The proxy ships as an **aggregator** (one extension fronts N backends — the
recommended mode). The aggregation contract (initialize → `tools/list` →
`tools/call` routing across backends) is validated end-to-end in
[`runtime-e2e/`](./runtime-e2e). If you prefer **one proxy per backend** (e.g.
to isolate a high-risk server), run the same binary with a single-backend config
— no code change; tool names are then unprefixed. The choice is config, not a
rebuild.

## Scope & boundaries (be honest with your Risk Committee)

- AxonFlow on a **Team** plan governs the **MCP/tool surface** — which is where
  the data-exfiltration and tool-action risk lives.
- Plain **chat** content (no MCP) is **not** interceptable without Anthropic's
  **Enterprise Compliance API**. This proxy does not claim otherwise.
- Response redaction is performed by AxonFlow's **authoritative engine**
  (`POST /api/v1/mcp/check-output`), not a local regex — the proxy submits each
  backend response and forwards the engine's redacted text. Coverage therefore
  tracks the platform's detectors (NIK + SSN + email + phone …) and improves
  with the platform, with no proxy change. Because it is a network call, the
  response plane is **fail-closed**: if the engine is unreachable or errors, the
  response is **not** forwarded (a network hiccup must never leak un-redacted PII
  into the context). The platform (PDP) at the gate remains the authoritative
  detector; block-at-the-gate (or a backend that never emits the data) is the
  fix for data the engine can't see (e.g. PII split across separate JSON array
  elements, or base64/hex-encoded), not a last-line proxy filter.
- HTTP backends speak MCP Streamable HTTP: the proxy accepts both
  `application/json` and `text/event-stream` responses (sending an `Accept`
  header that covers both, so spec-compliant servers don't reject with 406).
- If a backend MCP server is restarted **mid-session** (redeploy, crash), the
  proxy transparently re-establishes the dropped stdio session — re-spawning and
  re-handshaking it on the next call — so a backend redeploy no longer forces a
  Claude Desktop restart. A genuinely-down backend is retried with bounded
  exponential backoff and surfaces a clean, retryable error meanwhile. Reconnect
  runs only **after** the policy verdict, so it never forwards an ungoverned call.
  **Caveat (at-least-once):** if a `tools/call` executed on the backend but the
  process died before its response returned, the transparent retry re-runs it — a
  tool with side effects (writes/mutations) can therefore execute twice. The
  reconnect is intended for the read/lookup tools this proxy fronts today; an
  at-most-once gate for write tools is tracked in #17. (Backends down at
  *startup* are skipped cleanly and never exposed.)

## Build & test

```bash
go test ./cmd/... -cover          # unit tests
./build.sh                        # multi-arch .mcpb (darwin universal, linux amd64/arm64, win amd64)
cd runtime-e2e && docker compose up -d && ./run.sh   # live end-to-end
```

## Repository layout

```
cmd/axonflow-mcp-proxy/   the proxy (stdio MCP server + aggregation + decide enforcement + redaction + audit)
manifest.json             .mcpb Desktop Extension manifest
build.sh                  multi-arch build + .mcpb packaging
config.example.json       backend-map example
runtime-e2e/              live end-to-end test (proxy + stub backend + real AxonFlow agent)
```

## License

MIT — see [LICENSE](./LICENSE).
