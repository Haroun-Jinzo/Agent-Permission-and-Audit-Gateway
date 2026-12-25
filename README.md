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

`IngressService` applies a per-agent rolling 60-second request limit and
concurrent-execution limit in process. Requests over either limit are rejected,
not queued. These counters reset at process restart and are not shared between
gateway instances. The open-approval cap is enforced transactionally by
`ApprovalManager` in SQLite; it is independent of the in-memory pending
reservation helpers on `RateLimiter`.

## Isolated Docker demo

The local demo starts with one command:

```bash
docker compose up --build
```

The `agent` container calls the gateway over Streamable HTTP. Its only network
is `agent-net`; the gateway joins `agent-net` and `tool-net`; `fake-mail` joins
only `tool-net`; and `admin-api` joins only `admin-net`. Both `tool-net` and
`agent-net` are declared internal. The admin API is published only on host
loopback at `127.0.0.1:8080`; no fake tool port is published. The demo agent
also checks that `fake-mail` and `admin-api` cannot be reached from its
container.

The demo uses synthetic data in `demo/seed_files/` and SQL scripts in
`demo/test_db/`. A one-shot bootstrap service applies migrations, seeds the
demo database and identity records, and writes generated tokens to private
named volumes. Do not copy those demo credentials into production. The
approver signing private key is not generated or mounted by Compose; keep it
on the approver's host. Bootstrap creates the demo approver identity and API
token, but a trusted host-side enrollment step must register the approver's
public signing key before that identity can approve decisions.

```bash
docker compose down       # stop services; retain demo state
docker compose down -v    # remove the disposable demo state and generated tokens
```

The agent network is internal so the deterministic demo client has no external
model-service dependency. A real agent that needs model-provider access should
use an explicit egress route or proxy; do not attach it to `tool-net`.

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
