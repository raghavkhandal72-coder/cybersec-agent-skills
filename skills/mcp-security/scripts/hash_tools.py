#!/usr/bin/env python3
"""Hash MCP tool definitions and verify them against a lockfile.

This is the rug-pull blocker primitive: pin every tool's name,
description, and input schema in `mcp.lock` (like package-lock.json).
If a server later changes even one word of a tool description without
approval, `verify` fails loudly instead of the agent silently trusting
the new text.

Input JSON may be a bare tool list, {"tools": [...]}, or a raw MCP
tools/list response {"result": {"tools": [...]}}.
Stdlib only, Python 3.10+.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

LOCK_VERSION = 1


def canonical(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_tools(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        tools = data
    elif isinstance(data, dict) and isinstance(data.get("tools"), list):
        tools = data["tools"]
    elif isinstance(data, dict) and isinstance(
            data.get("result", {}).get("tools"), list):
        tools = data["result"]["tools"]
    else:
        raise ValueError(
            "unrecognized tools JSON: expected a list, {\"tools\": [...]}, "
            "or an MCP tools/list response")
    for tool in tools:
        if not isinstance(tool, dict) or "name" not in tool:
            raise ValueError(f"tool entry missing 'name': {tool!r}")
    return tools


def tool_digest(tool: dict) -> str:
    """Hash exactly the fields an agent trusts: name, description, schema."""
    pinned = {
        "name": tool.get("name"),
        "description": tool.get("description", ""),
        "inputSchema": tool.get("inputSchema", {}),
    }
    return sha256_text(canonical(pinned))


def build_lock(tools: list[dict], server: str = "") -> dict:
    entries = {t["name"]: tool_digest(t) for t in tools}
    return {
        "lockfileVersion": LOCK_VERSION,
        "server": server,
        "tools": dict(sorted(entries.items())),
        "integrity": "sha256-" + sha256_text(canonical(entries)),
    }


def verify(lock: dict, tools: list[dict]) -> dict:
    current = {t["name"]: tool_digest(t) for t in tools}
    pinned = lock.get("tools", {})
    changed = sorted(n for n in pinned.keys() & current.keys()
                     if pinned[n] != current[n])
    added = sorted(current.keys() - pinned.keys())
    removed = sorted(pinned.keys() - current.keys())
    return {
        "ok": not (changed or added or removed),
        "changed": changed,
        "added": added,
        "removed": removed,
        "pinned": len(pinned),
        "current": len(current),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    p_hash = sub.add_parser("hash", help="print per-tool SHA-256 hashes")
    p_hash.add_argument("tools_json")

    p_lock = sub.add_parser("lock", help="write an mcp.lock lockfile")
    p_lock.add_argument("tools_json")
    p_lock.add_argument("--server", default="", help="server name/command")
    p_lock.add_argument("-o", "--output", default="mcp.lock")

    p_verify = sub.add_parser(
        "verify", help="verify tools against a lockfile (exit 1 on drift)")
    p_verify.add_argument("tools_json")
    p_verify.add_argument("--lock", default="mcp.lock")

    args = parser.parse_args(argv)
    try:
        tools = load_tools(Path(args.tools_json))
        if args.command == "hash":
            print(json.dumps(
                {t["name"]: tool_digest(t) for t in tools},
                indent=2, sort_keys=True))
            return 0
        if args.command == "lock":
            lock = build_lock(tools, server=args.server)
            Path(args.output).write_text(
                json.dumps(lock, indent=2) + "\n", encoding="utf-8")
            print(f"wrote {args.output}: {len(lock['tools'])} tool(s) pinned")
            return 0
        lock = json.loads(Path(args.lock).read_text(encoding="utf-8"))
        result = verify(lock, tools)
        print(json.dumps(result, indent=2))
        if not result["ok"]:
            print("ERROR: MCP tool definitions drifted from mcp.lock — "
                  "review before trusting this server.", file=sys.stderr)
            return 1
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
