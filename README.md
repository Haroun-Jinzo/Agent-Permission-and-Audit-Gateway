# agent-gateway

A permission and audit gateway that sits between AI agents and their tools.
It limits what a manipulated agent can do and records every decision.
It does **not** prevent prompt injection. See `docs/threat-model.md` for what it
does and does not protect against.

## Development setup (WSL2 + Docker Desktop)

```bash
# keep the repository inside the WSL file system, for example ~/projects/agent-gateway
uv sync                 # create .venv and install everything, including dev tools
uv run pytest           # run the tests
```

## Checks (the same ones CI runs)

```bash
uv run ruff check .             # lint
uv run ruff format --check .    # formatting
uv run mypy                     # type check
uv run pytest                   # tests
```

## Rate limiting (V1)

The `RateLimiter` component tracks request rate, concurrent executions, and
pending approvals in process and independently per agent. A rolling 60-second
request window is used, and requests that exceed a limit are rejected rather
than queued. Pending-approval capacity remains occupied while an approval is
`PENDING` or `APPROVED`, and should be released when it reaches a terminal
state. `build_ingress_service` composes authentication, request admission,
execution concurrency, and the tool runner; the deployment entry point must
route tool calls through it. Pending-approval reservations are not yet wired to
an approval lifecycle, so that cap is not enforced end to end. The limiter is
not coordinated between gateway instances; running multiple instances can
exceed configured limits. In-memory counters also reset on process restart,
so startup must restore reservations for existing open approvals if they
should count toward the cap.

## Approver CLI

The approval API uses a distinct bearer token for each approver. Configure
the gateway with a JSON object mapping registered approver IDs to unique
tokens, then start the API against the gateway database:

```bash
export GATEWAY_APPROVER_API_TOKENS='{"approver-1":"replace-with-a-long-random-token"}'
uv run gateway-approval-api --database ./gateway.sqlite3
```

For local development, set `GATEWAY_URL=http://127.0.0.1:8080` and
`GATEWAY_APPROVER_API_TOKEN` to the matching token before running
`gatewayctl approvals`. For remote approvers, expose the HTTP API only through
a trusted TLS endpoint and set `GATEWAY_URL` to its HTTPS URL. Keep the
approver's Ed25519 private key on the approver's machine; only its signature
is submitted to the API.
