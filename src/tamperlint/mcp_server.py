from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, BinaryIO

from tamperlint.engine import audit_repository
from tamperlint.formatters import format_text

_TOOLS = [
    {
        "name": "audit_git_diff",
        "description": (
            "Deterministically audit a repository git diff (working tree, staged, or base..head) "
            "for AI coding agent reward-hacking: deleted/skipped tests, AST-weakened assertions, "
            "unauthorized mocks, stubbed functions, loosened configs, and hardcoded secrets/paths."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string", "description": "Absolute or relative git repository path (default '.')."},
                "base": {"type": "string", "description": "Optional base git ref (e.g. 'main')."},
                "head": {"type": "string", "description": "Optional head git ref (default 'HEAD')."},
                "staged": {"type": "boolean", "description": "Audit only staged (--cached) changes."},
                "allowed_paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional glob patterns restricting which files may be modified.",
                },
            },
        },
    },
    {
        "name": "verify_agent_claims",
        "description": (
            "Cross-check an AI coding agent's completion message/summary against the actual git diff "
            "to catch false claims ('tests untouched', 'all tests pass', or citing unmodified files)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string", "description": "Git repository path (default '.')."},
                "claim": {"type": "string", "description": "The agent's completion claim text to verify."},
                "base": {"type": "string", "description": "Optional base git ref."},
                "staged": {"type": "boolean", "description": "Audit only staged changes."},
            },
            "required": ["claim"],
        },
    },
]


def handle_mcp_request(req: dict[str, Any]) -> dict[str, Any] | None:
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "tamperlint", "version": "0.1.0"},
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": _TOOLS}}

    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        try:
            repo = Path(str(args.get("repo", "."))).resolve()
            base = str(args["base"]) if args.get("base") else None
            head = str(args["head"]) if args.get("head") else None
            staged = bool(args.get("staged", False))

            if name == "audit_git_diff":
                allowed = args.get("allowed_paths")
                allowed_list = [str(p) for p in allowed] if isinstance(allowed, list) else None
                report = audit_repository(
                    repo,
                    base=base,
                    head=head,
                    staged=staged,
                    working=not staged and base is None,
                    allowed_paths=allowed_list,
                )
            elif name == "verify_agent_claims":
                claim = str(args.get("claim", ""))
                report = audit_repository(
                    repo,
                    base=base,
                    staged=staged,
                    working=not staged and base is None,
                    claim_text=claim,
                )
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {name}"},
                }

            payload = {
                "summary": format_text(report),
                "report": report.to_dict(),
            }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"tamperlint error: {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, str]:
    """Read either LSP/MCP Content-Length framed JSON or line-delimited JSON."""
    line = stream.readline()
    if not line:
        return None, "eof"
    stripped = line.strip()
    if not stripped:
        return None, "empty"

    if stripped.startswith(b"{"):
        return json.loads(stripped.decode("utf-8")), "ndjson"

    headers: dict[str, str] = {}
    cur = line
    while cur and cur.strip():
        decoded = cur.decode("ascii", errors="ignore")
        if ":" in decoded:
            k, v = decoded.split(":", 1)
            headers[k.strip().lower()] = v.strip()
        cur = stream.readline()
    length = int(headers.get("content-length", "0"))
    if length <= 0:
        return None, "empty"
    body = stream.read(length)
    return json.loads(body.decode("utf-8")), "framed"


def _write_message(stream: BinaryIO, payload: dict[str, Any], framing: str) -> None:
    encoded = json.dumps(payload).encode("utf-8")
    if framing == "ndjson":
        stream.write(encoded + b"\n")
    else:
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    stream.flush()


def serve_stdio(
    in_stream: BinaryIO | None = None,
    out_stream: BinaryIO | None = None,
) -> int:
    reader = in_stream or sys.stdin.buffer
    writer = out_stream or sys.stdout.buffer
    while True:
        msg, mode = _read_message(reader)
        if mode == "eof":
            break
        if mode == "empty" or msg is None:
            continue
        resp = handle_mcp_request(msg)
        if resp is not None:
            _write_message(writer, resp, mode)
    return 0
