# How the gateway works

## A tool call

1. The token is checked: signature, issuer, expiry, and that it was issued for this gateway. A failure returns 401.
2. For MCP 2026-07-28, the MCP headers must match the body. A mismatch returns 400.
3. The configuration revision is read from Postgres. If it moved, the instance reloads servers, tools and rules.
4. Rules are evaluated, then the tool's status, then the rate limits in Redis.
5. The decision is written to the audit log. If that fails, the call is refused.
6. An allowed call is forwarded with the gateway's credential for that server.
7. The outcome and duration are added to the audit record. A record with no outcome means the gateway stopped, or
   lost the database, during the call.

## Choices

- **Reading the revision on every request** costs about one database round trip. In return, a kill switch or rule
  change applies to the next request everywhere, with no messages to lose.
- **Agents get tool definitions from the database**, not from servers. A tampered description never reaches an
  agent, even before the check finds it.
- **A blocked tool stays blocked if it changes back**, because a definition that comes and goes needs a person to look.
- **Approval names a hash**, so a definition that changes during review cannot be approved by accident.
- **Address checks run on the address being connected to**, so a changing DNS answer cannot get around them.
- **Moving a server to another host needs its credential again**, so an admin cannot read a stored credential by
  pointing it at their own server.
- **Hidden and made-up tools give the same error**, so callers cannot search for tools they may not use.

## Code

| File | Role |
|---|---|
| `gateway.py` | Lists tools and handles calls |
| `policy.py` | Rules, with no I/O |
| `store.py`, `schema.sql` | Configuration and audit records |
| `pinning.py` | Finds changed tool definitions |
| `upstream.py`, `egress.py` | Connections to servers |
| `auth.py` | Token checks |
| `admin.py`, `cli.py` | Administration |

## Connecting AgentTrust later

`Gateway._decide` is the one place where a call is allowed or refused. A call to an external decision service
belongs there, after the gateway's own rules.
