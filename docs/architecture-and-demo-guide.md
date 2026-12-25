# Agent Gateway: Architecture, Data Flow, and Demo Guide

This guide describes the current repository as implemented. It is intended to
help readers understand the security boundary, follow one tool request from
input to output, prepare and adapt the Docker demo, and distinguish reusable
gateway components from sample configuration and data.

## 1. What the project does

The gateway sits between an agent and the tools the agent wants to use. The
agent does not receive direct access to the demo's file service, database, or
fake mail service. Instead, it sends tool calls to the gateway. The gateway
authenticates the agent/task, validates and normalizes the call, evaluates
policy, writes an audit intent, and only then executes an allowed tool.

The main security properties demonstrated here are:

- Tool calls are mediated by policy rather than dispatched directly by the
  agent.
- The SQL adapter uses read-only SQLite access and restricts queries to
  configured tables.
- Email credentials are supplied to the adapter by the gateway, not by the
  agent.
- Risky calls can become pending approvals. An approved retry is bound to the
  same canonical call and is single-use.
- The `agent` container cannot connect directly to `fake-mail` or `admin-api`
  in the Compose topology.
- An `INTENT` audit write must succeed before the tool is invoked.

This is a permission and audit boundary, not a way to eliminate prompt
injection or make arbitrary tools safe. Use synthetic data for the demo.

## 2. Architecture at a glance

```mermaid
flowchart LR
    A["Agent / MCP client"] -->|Streamable HTTP| M["MCP front end"]
    M --> I["IngressService"]
    I --> AUTH["Authenticator"]
    I --> RL["Request and concurrency limits"]
    I --> P["Pipeline"]

    P --> N["Normalize, validate, derive facts"]
    N --> T["Load task labels"]
    T --> POL["Policy decision"]
    POL --> INT["Append INTENT"]
    INT -->|BLOCK| B["Audit not-executed outcome"]
    INT -->|ASK| AP["Persist pending approval"]
    AP --> API["Approver API"]
    API --> CLI["gatewayctl on approver host"]
    CLI -->|signed decision| API
    API -->|approved state| RETRY["Agent retries with approval_id"]
    RETRY --> P
    INT -->|ALLOW| CRED["Credential broker"]
    CRED --> AD["Tool adapter"]
    AD --> FILTER["Filter response and classify labels"]
    FILTER --> TAINT["Persist task labels"]
    TAINT --> OUT["Append OUTCOME"]
    OUT --> M
    M --> A

    M --> SNAP["Metadata-only dashboard snapshot"]
    SNAP --> DASH["Local interactive dashboard"]
    DASH -->|fixed predefined action| M

    AD --> FILE["Seeded files"]
    AD --> DB["Read-only demo database"]
    AD --> MAIL["Fake mail service"]
```

The main source areas are:

| Area | Responsibility |
| --- | --- |
| [`src/gateway/ingress/`](../src/gateway/ingress/) | MCP transport, identity checks, request limits, and normalization |
| [`src/gateway/core/pipeline.py`](../src/gateway/core/pipeline.py) | In-process policy, audit, approval, execution, and response orchestration |
| [`src/gateway/decision/`](../src/gateway/decision/) | Tool-call models, policy evaluation, approvals, and task labels |
| [`src/gateway/execution/`](../src/gateway/execution/) | Adapter contracts, file/SQL/email adapters, credential broker, and output filtering |
| [`src/gateway/evidence/`](../src/gateway/evidence/) | Hash-chained audit entries, signatures, anchors, and verification |
| [`src/gateway/identity/`](../src/gateway/identity/) | Agent tokens, operator proofs, and approver public-key trust |
| [`src/gateway/infra/`](../src/gateway/infra/) | Policy/manifest loading and SQLite migrations |
| [`src/gatewayclt/`](../src/gatewayclt/) | Operator and approver command-line tools |
| [`src/gateway/dashboard_snapshot.py`](../src/gateway/dashboard_snapshot.py) | Metadata-only audit, task-label, approval, and KPI projection |
| [`demo/dashboard/`](../demo/dashboard/) | Local interactive presentation UI and fixed MCP actions |

The reusable execution assembly is exposed by
[`src/gateway/app.py`](../src/gateway/app.py). The concrete executable in
[`src/gateway/main.py`](../src/gateway/main.py) currently wires the demo's
three adapters, demo policy/manifests, and demo credential provider. A
production deployment should supply its own settings, adapters, secrets, and
process configuration instead of treating that demo assembly as a universal
deployment recipe.

## 3. One request, from input to output

### Example input

A client sends an MCP `tools/call` request. For example:

```json
{
  "name": "db_query",
  "arguments": {
    "sql": "SELECT month, revenue_cents FROM sales_summary ORDER BY month",
    "max_rows": 10
  }
}
```

The MCP front end publishes each registered adapter as an MCP tool using its
manifest schema. It also adds an optional `approval_id` argument for retries.
If supplied, the front end removes it from the tool's ordinary arguments and
places it on the `ToolCall` metadata. It must not change the arguments whose
hash is being approved.

### Processing stages

1. **MCP transport and tool dispatch**

   [`GatewayMcpFrontEnd`](../src/gateway/ingress/mcp_front_end.py) lists the
   registered tools and accepts tool calls over Streamable HTTP. The callback
   constructs a `ToolCall` with an agent ID, task ID, tool name, arguments,
   and optional approval ID. Synchronous ingress execution runs in a worker
   thread so it does not block the async MCP event loop.

   The HTTP endpoint is not a general OAuth-protected remote MCP service. In
   the demo, the process is configured for one agent/task and injects its
   configured token into `IngressService`; Docker network membership is the
   additional boundary around the endpoint. A multi-agent or remotely
   reachable deployment should add transport-level client authentication and
   bind each authenticated client to its own identity.

2. **Authenticate agent and task**

   [`IngressService`](../src/gateway/ingress/service.py) asks
   [`Authenticator`](../src/gateway/ingress/authenticator.py) to validate the
   token against the task. The database stores a token hash rather than the
   plaintext token. Authentication checks that the token is active and
   unexpired, the task is open and unexpired, and the agent is active.
   Ingress also checks that the authenticated agent/task match the `ToolCall`.
   The authenticated role and limits are passed to later stages.

3. **Apply admission limits**

   [`RateLimiter`](../src/gateway/ingress/rate_limiter.py) enforces a
   per-agent rolling request limit over 60 seconds and a concurrent execution
   limit. These counters are in process and reset on restart. The maximum
   number of open approvals is enforced separately in SQLite by
   [`ApprovalManager`](../src/gateway/decision/approvals.py), so that approval
   limit is shared with the approval lifecycle.

4. **Normalize the call and derive facts**

   [`RequestNormalizer`](../src/gateway/ingress/normalizer.py) copies JSON
   inputs, validates them against the tool manifest, freezes the normalized
   values against accidental mutation, and canonicalizes the call. When a
   manifest marks an argument with `format: path`, configured roots constrain
   its normalized location. The demo file adapter separately enforces the
   `/data/shared` virtual root and safe filesystem traversal.

   The demo's request normalizer is assembled in
   [`src/gateway/execution/runner.py`](../src/gateway/execution/runner.py).
   For database calls it derives facts such as `statement_type` and the set of
   referenced tables using SQL parsing. The policy can inspect those facts
   without trusting an agent-supplied claim about the query.

   The `ToolCall` hash uses canonical JSON: stable key ordering and compact
   encoding, prefixed with `gwcall-v1\n` before SHA-256. `approval_id` is
   deliberately excluded from `ToolCall.to_dict()`, so the initial call and
   its retry have the same hash when the actual arguments are unchanged.

5. **Load task context and evaluate policy**

   The pipeline gets the task's owner and accumulated labels from
   [`TaintTracker`](../src/gateway/decision/taint.py), verifies the task belongs
   to the requesting agent, and evaluates the call with
   [`PolicyEngine`](../src/gateway/decision/policy_engine.py). The inputs are:

   - normalized tool name and arguments;
   - authenticated role;
   - manifest properties such as risk and whether the tool is an external
     sink;
   - parser-derived facts; and
   - labels accumulated earlier in the task.

   A policy with no matching rule is **default deny**. If several rules match,
   the most restrictive result wins: `BLOCK` over `ASK` over `ALLOW`.
   Evaluation failures also resolve conservatively rather than granting
   access.

6. **Write `INTENT` before effects**

   After policy evaluation and before the decision branch can execute a tool,
   [`Pipeline`](../src/gateway/core/pipeline.py) appends an `INTENT` entry with
   the task, tool, call hash, decision, policy version, and matching rule IDs.
   [`AuditWriter`](../src/gateway/evidence/audit.py) appends entries
   transactionally to a per-agent hash chain.

   If the `INTENT` write fails, the pipeline raises before invoking the
   adapter: the tool call is blocked. An outcome-log failure after a tool has
   already performed an external side effect cannot undo that side effect; the
   gateway reports the failure, but external effects are not transactionally
   reversible. [`ChainVerifier`](../src/gateway/evidence/verifier.py) checks
   the stored sequence and hashes. To detect someone replacing the entire
   database chain, compare it with an independently protected signed anchor;
   [`AnchorPublisher`](../src/gateway/evidence/anchor.py) is optional tooling
   and is not automatically run by the Compose demo.

7. **Take the decision branch**

   - **BLOCK:** write an `OUTCOME` marked `not_executed`, then return a tool
     error. The adapter is not called.
   - **ASK:** create a `PENDING` approval record containing the canonical call,
     its hash, risk/summary, and a decision deadline. Write
     `APPROVAL_PENDING`, then return the approval ID, call hash, and deadline.
     The adapter is not called yet.
   - **ALLOW:** continue to credential resolution and adapter execution.
   - **Approved ASK retry:** the retry must contain the same call and approval
     ID. The manager verifies that the approval is approved, unexpired,
     unused, belongs to this agent, and has the same call hash. It consumes the
     approval once and writes `APPROVAL_CONSUMED` before execution.

8. **Resolve credentials and execute the adapter**

   [`CredentialBroker`](../src/gateway/execution/broker.py) asks its provider
   for a role/tool-specific credential only when that tool requires one. The
   email adapter receives the fake-mail token this way. The agent never
   supplies the service credential.

   [`AdapterRegistry`](../src/gateway/execution/adapters/registry.py) resolves
   the tool to an adapter. The demo adapters are:

   - [`FilesAdapter`](../src/gateway/execution/adapters/file_adapter.py):
     reads beneath the configured shared directory, rejects unsafe traversal
     and symlinks, and limits response size. File paths under the
     `confidential` and `secrets` directories receive corresponding labels.
   - [`DatabaseAdapter`](../src/gateway/execution/adapters/database_adapter.py):
     opens SQLite in read-only mode, permits only read operations, applies a
     row limit, and uses [`SqlGuard`](../src/gateway/execution/adapters/sql_guard.py)
     to reject stacked statements, writes, unapproved tables, and other
     forbidden SQL constructs. The demo marks query results `CONFIDENTIAL`
     and `UNTRUSTED`.
   - [`EmailAdapter`](../src/gateway/execution/adapters/email_adapter.py):
     sends the message to the configured HTTP endpoint with the brokered
     bearer credential. In Compose that endpoint is the fake-mail service,
     not a real mail provider.

9. **Filter the result, record labels, and append outcome**

   [`ResponseFilter`](../src/gateway/execution/response_filter.py) converts
   supported results (including dataclasses) into JSON-safe values, redacts
   sensitive fields from manifests and known credential strings, and adds the
   `UNTRUSTED` label to returned data. The adapter's labels and manifest
   defaults are included as well.

   The pipeline persists returned labels to the task through
   [`TaintTracker`](../src/gateway/decision/taint.py), then writes an
   `OUTCOME` success entry. Later calls in the same task see those labels and
   can be blocked by policy. Finally, the MCP front end returns both text
   content and structured content to the client.

10. **Project metadata for the presentation dashboard**

   The gateway also exposes `GET /demo/dashboard/snapshot`. The snapshot
   endpoint uses the gateway's SQLite connection and returns only bounded,
   redacted presentation fields: audit sequence metadata, tool name, decision,
   outcome, short call-hash prefix, policy version, rule IDs, task labels,
   approval status summaries, and aggregate counters. It does not expose raw
   audit bodies or arguments and does not accept SQL or arbitrary filters.

   The dashboard container joins `dashboard-net` and `agent-net`, but it does
   not mount `gateway.sqlite3` or join `tool-net` or `admin-net`. Its browser
   JavaScript polls `/api/snapshot` every second, while a server-side proxy
   forwards the request to the gateway snapshot endpoint. Dashboard action
   routes accept one fixed action name and map it to a predefined MCP tool call;
   they do not accept tool arguments from the browser.

### Expected response shapes

The MCP result has `structuredContent` (exposed by the SDK as
`structured_content`) and text content. The important statuses are:

```json
{
  "status": "completed",
  "data": { "adapter-specific": "filtered result" },
  "labels": ["UNTRUSTED"]
}
```

```json
{
  "status": "approval_pending",
  "approval_id": "…",
  "call_hash": "…",
  "decision_deadline": "…"
}
```

Errors are returned as an MCP tool error with structured content similar to:

```json
{ "status": "error", "error": "tool call denied by policy" }
```

### Example policy outcomes

The demo policy is in [`demo/policy.yaml`](../demo/policy.yaml):

- Reading a file under `/data/shared` is allowed by the demo file rule.
- A `SELECT` against the allowlisted sales/product tables is allowed.
- Email to `example.test` is allowed and reaches fake mail.
- Email to an external domain is normally `ASK`.
- If the task has already touched `CONFIDENTIAL` or `SECRET` data, the
  external-email `BLOCK` rule outranks the `ASK` rule.

This last case is useful for explaining why an approval is not a blanket
permission: the current policy is evaluated again on retry, and a more
restrictive result still prevents execution.

## 4. Approval round trip

1. The agent makes a call that evaluates to `ASK`; no tool side effect occurs.
2. The MCP response returns `approval_id`, `call_hash`, and
   `decision_deadline`.
3. The approver authenticates to the separate approval API and uses
   `gatewayctl approvals list`, `show`, or `watch` to review pending calls.
4. For an approve/reject command, the CLI loads the approver's Ed25519 private
   key locally. It reads the stored canonical call, recomputes the call hash,
   and refuses to sign if the recomputed and stored hashes differ.
5. The CLI sends the decision signature, key ID, approval ID, approver ID, and
   decision to the API. It does **not** send the private key.
6. The API verifies the signature against an active, time-valid public key in
   the gateway trust store and updates the approval state.
7. On approval, the agent retries the original tool with the same arguments
   plus `approval_id`. The pipeline recomputes the same call hash, re-evaluates
   current policy, and consumes the approval once if the call still requires
   approval. A current `BLOCK` still prevents execution.

The demo bootstrap creates an approver identity and API token, but it does
not generate or enroll a signing key. Before demonstrating approval decisions,
complete the trusted host-side public-key enrollment step for your approver.
Keep the private key on the approver's machine and out of every container.

## 5. Preparing and running the Docker demo

### Prerequisites

- Docker Engine/Desktop with the Compose plugin.
- A working Docker image build environment.
- `uv` is needed for local development and tests, but not to run the built
  Compose images.

Start the stack from the repository root:

```bash
docker compose up --build
```

The one-shot `db-init` service applies the ordered SQLite migrations, seeds
the synthetic database and identity/task records, and writes random tokens
into separate named volumes. The `gateway` waits for initialization and
fake-mail health; the `agent` waits for gateway health, calls the MCP tools,
and checks that fake mail and the admin API are unreachable directly.

The interactive dashboard is available at
[`http://localhost:3000`](http://localhost:3000). It submits only predefined
demo actions and reads a metadata-only snapshot route from the gateway; the
dashboard container does not mount the gateway database. It shows the current
task labels, policy decision path, audit metadata, and approval status. Approval
decisions remain host-side because they require an enrolled signing key.

The dashboard presentation features are:

- a four-node policy flow: agent, policy engine, approval gate, tool/service;
- an accumulated-label banner that changes when the task becomes tainted;
- a four-step guided scenario for safe read, approval, taint, and policy block;
- live counters for total calls, allowed calls, pending approvals, and blocks;
- filterable, searchable audit cards with expandable call hash, policy version,
  and matched rule metadata;
- a live/pause control that freezes the local timeline while the presenter
  explains an event; and
- green, amber, and red route highlights for allowed, approval-required, and
  blocked calls.

These are presentation features over persisted gateway state, not a second
policy engine. The UI derives route status from real MCP responses and audit
metadata. Browser JavaScript does not receive the gateway token, approver
token, signing key, or database credentials.

The dashboard does not delete audit records or reset the live task. For a
repeatable presentation, stop the demo and use `docker compose down -v` before
starting it again; this removes the disposable demo volumes and starts a fresh
audit chain.

Useful follow-up commands:

```bash
docker compose ps
docker compose logs agent
docker compose logs -f gateway
docker compose down
docker compose down -v
```

`down` retains the named volumes. `down -v` removes the demo database and
generated tokens, giving the next run a fresh task and taint state. The
approver API is published only on host loopback at `127.0.0.1:8080`. No fake
tool port is published. The agent network is internal and has no external
model-provider egress; the demo client is deterministic and does not call an
LLM.

The actual Docker startup and inter-container checks should be run on a
Docker-capable host before recording. Unit/integration tests validate the
local MCP transport, pipeline branches, and Compose network declarations, but
they do not replace a live Compose reachability test.

## 6. Changing the demo for a scenario

Keep demo changes in `demo/` whenever they are sample data, scenario policy,
or container wiring. If behavior changes the reusable security boundary,
implement it in `src/gateway/` and add tests under `tests/`.

### Change file data or paths

1. Add synthetic files under [`demo/seed_files/`](../demo/seed_files/).
2. The gateway sees that directory read-only as `/data/shared`.
3. Update `allowed_folders` or the file rules in
   [`demo/policy.yaml`](../demo/policy.yaml) if the scenario should have
   different authorization.
4. `FilesAdapter` assigns confidentiality labels from the virtual path. If
   the scenario uses a new classification convention, update that adapter's
   classifier and test the resulting task labels.

### Change database tables or records

1. Edit [`demo/test_db/schema.sql`](../demo/test_db/schema.sql) and
   [`demo/test_db/seed.sql`](../demo/test_db/seed.sql).
2. Add the table to the allowlist in
   [`src/gateway/main.py`](../src/gateway/main.py) and the policy list
   `analyst_tables` in [`demo/policy.yaml`](../demo/policy.yaml).
3. Keep the manifest's SQL argument schema and `derived_facts` aligned in
   [`demo/manifests.yaml`](../demo/manifests.yaml).
4. Test both an allowed `SELECT` and a denied write, stacked query, or
   disallowed table.

The database adapter and SQL guard are part of the gateway implementation;
the schema and rows in `demo/test_db/` are disposable scenario data.

### Change email policy

Edit the `internal_domains` list and `DEMO-EMAIL-*` rules in
[`demo/policy.yaml`](../demo/policy.yaml). Keep the endpoint pointed at
`fake-mail` for a safe demo. Use a new task (or remove demo volumes) to show
an `ASK` before any confidential data has been read; after confidential data
is added to task context, the external-email `BLOCK` rule wins. Do not replace
the fake mail endpoint with a real mail provider for a public recording.

### Add another tool

1. Implement a `ToolAdapter` in `src/gateway/execution/adapters/` with a
   manifest, argument validation, execution method, and output classifier.
2. Register it in the application composition in
   [`src/gateway/main.py`](../src/gateway/main.py).
3. Add a matching manifest document to
   [`demo/manifests.yaml`](../demo/manifests.yaml). The runtime verifies that
   each manifest's argument schema matches the adapter.
4. Add explicit policy rules and tests for allow, block, malformed input,
   output filtering, and any external side effects.
5. If the adapter calls a separate service, put that service on `tool-net`;
   keep the agent off that network and expose the service only through the
   gateway.

## 7. Reusable gateway versus demo-only material

### Core gateway and operator capabilities

These are the reusable parts of the project structure:

- `src/gateway/core/`: policy-to-execution orchestration and result types.
- `src/gateway/ingress/`: authentication, rate limiting, normalizer, and MCP
  transport. The MCP class is reusable, but the demo's one-agent binding is
  not a complete remote authentication design.
- `src/gateway/decision/`: calls/manifests, policy decisions, approval
  lifecycle, and persistent task labels.
- `src/gateway/execution/`: adapter interfaces and the current file, database,
  and email examples; credential handling and response filtering.
- `src/gateway/evidence/`: audit chain, signing, anchor publishing, and
  verification. The gateway appends audit entries; anchor publishing and
  verification are separate operations.
- `src/gateway/identity/`: token authentication, operator proofs, and
  approver-key trust checks.
- `src/gateway/infra/`: configuration validation/loading and schema
  migrations.
- `src/gateway/approval_api.py`: HTTP API for approver decisions.
- `src/gatewayclt/`: operator/approver command-line interface.
- `pyproject.toml` and `uv.lock`: package metadata and dependency resolution.

### Demo-specific configuration and deployment

These files describe one synthetic scenario, not required product behavior:

- `demo/policy.yaml`, `demo/manifests.yaml`: demo policy and tool contracts.
- `demo/test_db/`, `demo/seed_files/`: disposable synthetic data.
- `demo/fake_mail/`: isolated fake external service.
- `demo/bootstrap.py`: demo identities, task, database, and random secret
  volume initialization.
- `demo/agent.py`: deterministic MCP client and network-isolation checks.
- `demo/dashboard/`: loopback-published presentation UI, fixed predefined MCP
  actions, and server-side gateway snapshot proxy.
- `Dockerfile`, `demo/fake_mail/Dockerfile`, `docker-compose.yml`, and
  `.dockerignore`: local demo images and network/volume layout.

The dashboard's snapshot implementation is split by trust boundary:
[`src/gateway/dashboard_snapshot.py`](../src/gateway/dashboard_snapshot.py)
builds metadata-only projections inside the gateway, while
[`demo/dashboard/app.py`](../demo/dashboard/app.py) exposes a localhost UI and
calls the gateway snapshot/MCP routes from the container. The dashboard does
not directly own or mount the gateway database.

`src/gateway/main.py` is currently the demo's application composition even
though it is inside the installed package. Reuse its building blocks, not its
hard-coded demo IDs, policy paths, or adapter list, when creating another
deployment.

The `spec/` directory contains reference policy/schema material and
specification tests; it is not seeded runtime data. `tests/` and `docs/` are
development/documentation material and are not needed inside production
containers.

## 8. Suggested LinkedIn video flow

Aim for a short, concrete walkthrough rather than a broad security claim:

1. **Hook (0:00-0:10):** “The agent can request a tool, but it cannot connect
   to the tool service directly.”
2. **Topology (0:10-0:25):** show the Compose diagram or network list:
   agent-net -> gateway -> internal tool-net; admin API is on a separate
   network.
3. **Allowed calls (0:25-0:50):** open `http://localhost:3000` and click
   **Read synthetic public file** or **Query read-only sales data**. Point out
   the green pipeline path, live counters, task labels, and structured audit
   event.
4. **Fake external service (0:50-1:05):** show an internal-domain email
   routed through the gateway to fake mail; emphasize that no real email is
   sent.
5. **Policy branch (1:05-1:30):** request external email on a clean task to
   show amber approval-pending state. Then query sales to add
   `CONFIDENTIAL`/`UNTRUSTED` context and retry external email to show a red
   policy block. Use the label banner and expandable event metadata to explain
   that approval is not a blanket permission.
6. **Isolation check (1:30-1:45):** show the agent's direct connection checks
   fail for fake mail and admin API.
7. **Audit and close (1:45-2:00):** pause the dashboard timeline, filter
   allowed/blocked/approval events, and verify the local hash chain:

   ```bash
   docker compose exec gateway python -m gateway.verify \
     /var/lib/gateway/gateway.sqlite3 demo-agent
   ```

   Explain that independent signed anchoring is a separate step. Close with
   the boundary: policy enforcement and auditing, not prompt-injection
   elimination.

The checked-in deterministic agent script covers file/database calls, internal
fake-mail delivery, and network reachability checks. The `ASK`/approval story
requires a separate MCP call; approval requires the host-side key enrollment
described above. Before recording, use fresh demo volumes, verify the actual
Compose run, and hide generated tokens, private-key paths, host usernames, and
unrelated terminal history. Use only the repository's synthetic data. Avoid
claiming that the demo has general-purpose MCP OAuth, production-ready key
enrollment, or LLM egress controls; those are separate deployment concerns.

The dashboard snapshot behavior is covered by
[`tests/unit/test_dashboard_data.py`](../tests/unit/test_dashboard_data.py):
it checks bounded metadata-only events, aggregate counters, invalid cursors,
and the gateway snapshot route. The snapshot must continue to omit raw
arguments and sensitive audit bodies.
