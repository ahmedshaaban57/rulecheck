"""Minimal MCP stdio client for the locally installed REA server.

This session's harness has no REA MCP server registered, so this script is the
project-local remedy: it launches `rea mcp` (pinned rea-agents in tools/rea)
over stdio with the official `mcp` Python SDK and makes real JSON-RPC tool calls.
Every request and the full response are saved under docs/evidence/rea/ so the call can
be audited.

Usage:
  python3 tools/rea_mcp.py list-tools
  python3 tools/rea_mcp.py call <tool_name> '<json arguments>' [--save NAME]
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parent.parent
REA_BIN = ROOT / "tools" / "rea" / "node_modules" / ".bin" / "rea"
EVIDENCE = ROOT / "docs" / "evidence" / "rea"


def _g(obj, *names):
    """Read an attribute under either SDK naming style (mcp 1.x camelCase, 2.x snake_case)."""
    for n in names:
        if hasattr(obj, n):
            return getattr(obj, n)
    return None


def _server() -> StdioServerParameters:
    return StdioServerParameters(command=str(REA_BIN), args=["mcp"], cwd=str(ROOT))


async def _run(cmd: str, tool: str | None, args: dict, save: str | None) -> int:
    async with stdio_client(_server()) as (r, w):
        async with ClientSession(r, w) as s:
            init = await s.initialize()
            info = _g(init, "server_info", "serverInfo")
            meta = {"server": info.name, "server_version": info.version,
                    "protocol": _g(init, "protocol_version", "protocolVersion"),
                    "at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")}
            if cmd == "list-tools":
                tools = (await s.list_tools()).tools
                out = {"meta": meta, "tools": [{"name": t.name, "description": (t.description or "")[:300],
                                                "inputSchema": _g(t, "input_schema", "inputSchema"),
                                                "readOnlyHint": _g(t.annotations, "read_only_hint", "readOnlyHint")
                                                if t.annotations else None} for t in tools]}
            else:
                res = await s.call_tool(tool, args)
                content = []
                for c in res.content:
                    if getattr(c, "type", "") == "text":
                        try:
                            content.append(json.loads(c.text))
                        except json.JSONDecodeError:
                            content.append(c.text)
                    else:
                        content.append(c.model_dump())
                out = {"meta": meta, "request": {"tool": tool, "arguments": args},
                       "isError": _g(res, "is_error", "isError"),
                       "structuredContent": _g(res, "structured_content", "structuredContent"),
                       "content": content}
    text = json.dumps(out, indent=2, default=str)
    if save:
        EVIDENCE.mkdir(parents=True, exist_ok=True)
        (EVIDENCE / f"{save}.json").write_text(text)
        print(f"saved docs/evidence/rea/{save}.json", file=sys.stderr)
    print(text)
    return 1 if out.get("isError") else 0


def main() -> int:
    a = sys.argv[1:]
    save = None
    if "--save" in a:
        i = a.index("--save")
        save = a[i + 1]
        del a[i:i + 2]
    if not a or a[0] not in ("list-tools", "call"):
        print(__doc__)
        return 2
    if a[0] == "call":
        return asyncio.run(_run("call", a[1], json.loads(a[2]) if len(a) > 2 else {}, save))
    return asyncio.run(_run("list-tools", None, {}, save))


if __name__ == "__main__":
    sys.exit(main())
