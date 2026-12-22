# Enterprise MCP Gateway

One controlled entry point between AI agents and Model Context Protocol (MCP) servers. The gateway checks
who is calling, decides which tools they may use, and records every tool call.

- **One URL for every server.** Tools from all servers appear in one list, named `server__tool`.
- **Access rules.** Nothing is allowed until a rule allows it. Rules can test arguments, such as `project = "demo"`.
- **Audit log.** Each call is recorded before it is forwarded, with argument values hidden by default.
- **Approved tools only.** If a server changes a tool's description or schema, the tool is blocked until an
  admin approves it again.
- **Separate credentials.** A caller's token never reaches a server. The gateway uses its own credential for each one.
- **Kill switch.** Turning off a server or tool applies to the next request on every instance.

**[See recorded calls on the demo page](https://ravirs.github.io/enterprise-mcp-gateway/)**

It supports MCP 2026-07-28 and the earlier versions with a handshake, on both sides.

## Try it

You need Docker and `openssl`.

```sh
scripts/setup.sh                            # writes random demo secrets to .env
docker compose up --build --detach --wait   # gateway, Keycloak, Postgres, Redis, 3 sample servers
docker compose run --rm demo                # walks through every feature
```

The gateway is at `http://localhost:8080/mcp`. A second instance on port 8081 shares its configuration.
The Keycloak realm uses fixed client secrets, so use this setup only on your own computer.

## Manage it

The `mcpgw` command calls the admin API. It needs a token with the `mcpgw-admin` role.

```sh
export MCPGW_TOKEN_URL=http://localhost:8180/realms/demo/protocol/openid-connect/token
export MCPGW_CLIENT_ID=platform-admin MCPGW_CLIENT_SECRET=platform-admin-demo-secret

uv run mcpgw servers list
uv run mcpgw tools list --status pending
uv run mcpgw tools review tickets/search          # shows the definition and its hash
uv run mcpgw tools approve tickets/search HASH
uv run mcpgw rules allow support 'tickets/search' --when project eq '"demo"'
uv run mcpgw servers disable tickets              # the kill switch
uv run mcpgw audit --decision deny
```

To add a server that needs a credential, put the full header value in an environment variable:

```sh
export CRM_AUTH="Bearer ..."
uv run mcpgw servers add crm https://crm.example.com/mcp --owner sales --credential-env CRM_AUTH
```

New tools stay hidden until you approve them.

## How rules work

A call is allowed when at least one allow rule matches and no deny rule does. A rule names a role, a server and
a tool. The server and tool accept `*` and `?`, and the role can be `*` for any signed-in caller.

Conditions test one top-level argument with `eq`, `ne`, `in`, `not_in`, `lt`, `lte`, `gt` or `gte`. If the argument
is missing or has the wrong type, the rule takes the safe side: an allow rule does not apply, and a deny rule does.

## Settings

| Variable | Meaning |
|---|---|
| `MCPGW_DATABASE_URL`, `MCPGW_REDIS_URL` | Required |
| `MCPGW_ISSUER` | Required. The identity provider's issuer, exactly as it appears in tokens |
| `MCPGW_ENCRYPTION_KEYS` | Required. Fernet keys, separated by commas. To rotate, put the new key first |
| `MCPGW_PUBLIC_URL` | The address agents use. Tokens must carry `<public URL>/mcp` as their audience |
| `MCPGW_INTERNAL_HOSTS` | Servers allowed to use plain HTTP and private addresses. Empty by default |
| `MCPGW_ROLES_CLAIM` | Where roles are in the token. The default, `realm_access.roles`, suits Keycloak |
| `MCPGW_REFRESH_SECONDS` | How often tool definitions are checked. Default 30 |
| `MCPGW_CALLER_CALLS_PER_MINUTE` | Limit for each caller. Default 600 |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Where to send OpenTelemetry traces and metrics. Off by default |

The rest are in [`config.py`](src/mcpgw/config.py).

## Limits of version 1

- Tools only. MCP resources, prompts, subscriptions, tasks and requests for more input are not forwarded.
- Servers see the gateway's credential, not the person's. The person is in the audit log.
- Definition changes are found by a check every 30 seconds. Until then a changed tool can still be called, but
  agents see the approved description, never the new one. The gateway cannot detect a server that changes its
  behaviour without changing its definition.
- Tool results are passed on without looking for prompt injection.
- If Postgres or Redis is down, calls are refused.
- Rate limits count calls in each clock minute, so a caller can use two minutes' worth across a boundary.
- The database blocks changes to audit rows, but its owner can remove that protection.

## Develop

```sh
uv sync
docker run -d -p 55432:5432 -e POSTGRES_HOST_AUTH_METHOD=trust postgres:17-alpine
docker run -d -p 56379:6379 redis:8-alpine
uv run pytest
uv run ruff check && uv run mypy
```

Tests use real Postgres, Redis and HTTP. [`tests/test_release_checks.py`](tests/test_release_checks.py) follows the
release checks in the PRD. See [`docs/loadtest.md`](docs/loadtest.md) for the load test and
[`docs/design.md`](docs/design.md) for how a call is handled.
