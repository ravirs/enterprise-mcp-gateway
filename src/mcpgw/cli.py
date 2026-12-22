"""`mcpgw`: a command-line tool for the admin API.

Set MCPGW_URL, and either MCPGW_TOKEN or MCPGW_TOKEN_URL, MCPGW_CLIENT_ID and MCPGW_CLIENT_SECRET.
"""

import argparse
import json
import os
import sys
from typing import Any
from urllib.parse import quote

import httpx2


def _token(client: httpx2.Client) -> str:
    if token := os.environ.get("MCPGW_TOKEN"):
        return token
    try:
        url = os.environ["MCPGW_TOKEN_URL"]
        secret = (os.environ["MCPGW_CLIENT_ID"], os.environ["MCPGW_CLIENT_SECRET"])
    except KeyError as error:
        sys.exit(f"Set MCPGW_TOKEN, or {error.args[0]} and the other client settings")
    response = client.post(url, data={"grant_type": "client_credentials"}, auth=secret)
    if response.is_error:
        sys.exit(f"Could not get a token: HTTP {response.status_code}")
    return str(response.json()["access_token"])


def _table(rows: list[dict[str, Any]], columns: list[str]) -> None:
    cells = [columns] + [
        ["-" if row.get(column) is None else str(row[column]) for column in columns] for row in rows
    ]
    widths = [max(len(line[i]) for line in cells) for i in range(len(columns))]
    for line in cells:
        print("  ".join(cell.ljust(width) for cell, width in zip(line, widths, strict=True)).rstrip())


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mcpgw", description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--json", action="store_true", help="print the raw response")
    groups = parser.add_subparsers(dest="group", required=True)

    servers = groups.add_parser("servers").add_subparsers(dest="action", required=True)
    servers.add_parser("list")
    add = servers.add_parser("add")
    add.add_argument("name")
    add.add_argument("url")
    add.add_argument("--owner", required=True)
    add.add_argument("--timeout", type=float, default=30)
    add.add_argument("--auth-header", default="authorization")
    add.add_argument(
        "--credential-env", metavar="NAME", help="environment variable holding the header value to send"
    )
    for action in ("enable", "disable", "refresh"):
        servers.add_parser(action).add_argument("name")

    tools = groups.add_parser("tools").add_subparsers(dest="action", required=True)
    listing = tools.add_parser("list")
    listing.add_argument("--status", choices=["pending", "approved", "blocked"])
    review = tools.add_parser("review", help="show what an approval would change")
    review.add_argument("tool", metavar="server/tool")
    approve = tools.add_parser("approve")
    approve.add_argument("tool", metavar="server/tool")
    approve.add_argument("hash", help="the hash shown by `tools review`")
    for action in ("enable", "disable"):
        tools.add_parser(action).add_argument("tool", metavar="server/tool")
    configure = tools.add_parser("set")
    configure.add_argument("tool", metavar="server/tool")
    configure.add_argument("--calls-per-minute", type=int)
    configure.add_argument("--audit-field", action="append", metavar="ARGUMENT")

    rules = groups.add_parser("rules").add_subparsers(dest="action", required=True)
    rules.add_parser("list")
    for effect in ("allow", "deny"):
        rule = rules.add_parser(effect)
        rule.add_argument("role")
        rule.add_argument("tool", metavar="server/tool", help="both parts accept * and ?")
        rule.add_argument(
            "--when", action="append", nargs=3, metavar=("ARGUMENT", "OP", "JSON"), default=[],
            help='for example: --when project eq \'"demo"\'',
        )  # fmt: skip
    rules.add_parser("delete").add_argument("id", type=int)

    audit = groups.add_parser("audit")
    audit.add_argument("--caller")
    audit.add_argument("--server")
    audit.add_argument("--tool")
    audit.add_argument("--decision", choices=["allow", "deny"])
    audit.add_argument("--since", metavar="ISO-TIME")
    audit.add_argument("--limit", type=int, default=20)
    return parser


def _tool_path(value: str) -> str:
    server, slash, tool = value.partition("/")
    if not slash:
        sys.exit("Write the tool as server/tool")
    return f"/admin/tools/{quote(server, safe='')}/{quote(tool, safe='')}"


def main() -> None:
    args = _parser().parse_args()
    with httpx2.Client(base_url=os.environ.get("MCPGW_URL", "http://localhost:8080"), timeout=60) as client:
        client.headers["authorization"] = f"Bearer {_token(client)}"

        def send(method: str, path: str, **kwargs: Any) -> Any:
            response = client.request(method, path, **kwargs)
            if response.is_error:
                sys.exit(f"HTTP {response.status_code}: {response.text}")
            return response.json() if response.content else None

        columns: list[str] = []
        match args.group, getattr(args, "action", None):
            case "servers", "list":
                result = send("GET", "/admin/servers")
                columns = ["name", "url", "owner", "enabled", "protocol", "last_error"]
            case "servers", "add":
                body = {
                    "name": args.name,
                    "url": args.url,
                    "owner": args.owner,
                    "timeout_seconds": args.timeout,
                }
                if args.credential_env:
                    if args.credential_env not in os.environ:
                        sys.exit(f"{args.credential_env} is not set")
                    body["auth"] = {"header": args.auth_header, "value": os.environ[args.credential_env]}
                result = send("POST", "/admin/servers", json=body)
            case "servers", "refresh":
                result = send("POST", f"/admin/servers/{quote(args.name, safe='')}/refresh")
            case "servers", action:
                path = f"/admin/servers/{quote(args.name, safe='')}"
                result = send("PATCH", path, json={"enabled": action == "enable"})
            case "tools", "list":
                result = send("GET", "/admin/tools", params={"status": args.status} if args.status else {})
                columns = ["server", "name", "status", "enabled", "present", "calls_per_minute"]
            case "tools", "review":
                _tool_path(args.tool)
                server, _, name = args.tool.partition("/")
                rows = send("GET", "/admin/tools", params={"server": server})
                row = next((row for row in rows if row["name"] == name), None)
                if row is None:
                    sys.exit("No such tool")
                keys = ("status", "definition", "pending_definition", "pending_hash")
                result = {key: row[key] for key in keys}
            case "tools", "approve":
                result = send("POST", _tool_path(args.tool) + "/approve", json={"hash": args.hash})
            case "tools", "set":
                change: dict[str, Any] = {}
                if args.calls_per_minute is not None:
                    change["calls_per_minute"] = args.calls_per_minute
                if args.audit_field is not None:
                    change["audit_fields"] = args.audit_field
                result = send("PATCH", _tool_path(args.tool), json=change)
            case "tools", action:
                result = send("PATCH", _tool_path(args.tool), json={"enabled": action == "enable"})
            case "rules", "list":
                result = send("GET", "/admin/rules")
                columns = ["id", "role", "server", "tool", "effect", "conditions"]
            case "rules", "delete":
                result = send("DELETE", f"/admin/rules/{args.id}")
            case "rules", effect:
                server, slash, tool = args.tool.partition("/")
                if not slash:
                    sys.exit("Write the tool as server/tool")
                try:
                    conditions = [
                        {"arg": arg, "op": op, "value": json.loads(value)} for arg, op, value in args.when
                    ]
                except ValueError:
                    sys.exit("The value after --when must be JSON. Put quotes around text: '\"demo\"'")
                rule = {"role": args.role, "server": server, "tool": tool, "effect": effect}
                result = send("POST", "/admin/rules", json={**rule, "conditions": conditions})
            case _:
                names = ("caller", "server", "tool", "decision", "since", "limit")
                params = {name: getattr(args, name) for name in names if getattr(args, name) is not None}
                result = send("GET", "/admin/audit", params=params)
                columns = ["occurred_at", "caller_name", "agent", "server", "tool", "decision", "reason",
                           "outcome", "duration_ms"]  # fmt: skip

    if args.json or not columns:
        if result is not None:
            print(json.dumps(result, indent=2))
    else:
        _table(result, columns)


if __name__ == "__main__":
    main()
