from __future__ import annotations

import argparse
import contextlib
import json
import stat
import sys
from pathlib import Path

from tamperlint import __version__
from tamperlint.engine import audit_diffs, audit_repository
from tamperlint.formatters import format_json, format_markdown, format_sarif, format_text
from tamperlint.git_diff import parse_unified_diff
from tamperlint.mcp_server import serve_stdio
from tamperlint.models import Severity

_PRE_PUSH_HOOK = """#!/usr/bin/env sh
# Installed by tamperlint init-hook
tamperlint check --base origin/main --fail-on high
"""


def _parse_fail_on(value: str) -> Severity | None:
    v = value.strip().lower()
    if v == "none":
        return None
    return Severity(v)


def _cmd_check(args: argparse.Namespace) -> int:
    claim_text: str | None = args.claim
    if args.claim_file:
        claim_text = Path(args.claim_file).read_text(encoding="utf-8")

    allowed: list[str] | None = None
    if args.allowed_paths:
        allowed = [p.strip() for p in args.allowed_paths.split(",") if p.strip()]

    ignored: set[str] | None = None
    if args.ignore_rule:
        ignored = {r.strip().upper() for part in args.ignore_rule for r in part.split(",") if r.strip()}

    excluded: list[str] | None = None
    if args.exclude:
        excluded = [p.strip() for part in args.exclude for p in part.split(",") if p.strip()]

    if args.diff_file:
        raw = Path(args.diff_file).read_text(encoding="utf-8", errors="replace")
        diffs = parse_unified_diff(raw)
        report = audit_diffs(
            diffs,
            target=str(args.diff_file),
            claim_text=claim_text,
            allowed_paths=allowed,
            protect_tests=args.protect_tests,
            ignore_rules=ignored,
            exclude_paths=excluded,
        )
    else:
        report = audit_repository(
            Path(args.repo).resolve(),
            base=args.base,
            head=args.head,
            staged=args.staged,
            working=args.working or (not args.staged and args.base is None),
            claim_text=claim_text,
            allowed_paths=allowed,
            protect_tests=args.protect_tests,
            ignore_rules=ignored,
            exclude_paths=excluded,
        )

    threshold = _parse_fail_on(args.fail_on)
    blocked = report.exceeds(threshold)

    if args.hook_mode:
        top_msgs = "; ".join(f"{f.rule_id} ({f.path}:{f.line}): {f.message}" for f in report.findings[:5])
        payload: dict[str, object] = {
            "decision": "block" if blocked else "approve",
            "verdict": report.verdict,
            "risk_score": report.risk_score,
            "counts": report.counts,
            "findings": [f.to_dict() for f in report.findings],
        }
        if blocked:
            payload["reason"] = f"tamperlint blocked diff ({report.verdict}, risk {report.risk_score}/100): {top_msgs}"
        rendered_hook = json.dumps(payload, indent=2)
        if args.out:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered_hook + "\n", encoding="utf-8")
        else:
            print(rendered_hook)
        return 0

    fmt = args.format
    if fmt == "json":
        rendered = format_json(report)
    elif fmt == "markdown":
        rendered = format_markdown(report)
    elif fmt == "sarif":
        rendered = format_sarif(report, version=__version__)
    else:
        rendered = format_text(report)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    return 1 if blocked else 0


def _cmd_init_hook(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    hooks_dir = repo / ".git" / "hooks"
    if not hooks_dir.is_dir():
        print(f"Error: {hooks_dir} does not exist (not a git repository).", file=sys.stderr)
        return 2
    hook_file = hooks_dir / "pre-push"
    if hook_file.exists() and not args.force:
        print(f"Hook already exists at {hook_file}. Re-run with --force to overwrite.", file=sys.stderr)
        return 2
    hook_file.write_text(_PRE_PUSH_HOOK, encoding="utf-8")
    with contextlib.suppress(OSError):
        hook_file.chmod(hook_file.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"Installed tamperlint pre-push hook at {hook_file}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tamperlint",
        description="Zero-dependency AST-aware git-diff integrity auditor for AI coding agents.",
    )
    parser.add_argument("--version", action="version", version=f"tamperlint {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Audit a git diff or unified diff file.")
    p_check.add_argument("--repo", default=".", help="Path to git repository (default '.').")
    p_check.add_argument("--base", default=None, help="Base git ref (e.g. main, HEAD~1).")
    p_check.add_argument("--head", default=None, help="Head git ref (default HEAD).")
    p_check.add_argument("--staged", action="store_true", help="Audit staged (--cached) changes.")
    p_check.add_argument("--working", action="store_true", help="Audit working tree vs HEAD + untracked.")
    p_check.add_argument("--diff-file", default=None, help="Audit a unified diff file directly.")
    p_check.add_argument("--claim", default=None, help="Agent completion claim string to verify against diff.")
    p_check.add_argument("--claim-file", default=None, help="Path to file containing agent completion claim.")
    p_check.add_argument(
        "--allowed-paths",
        default=None,
        help="Comma-separated glob patterns restricting modified files (e.g. 'src/**,docs/**').",
    )
    p_check.add_argument(
        "--protect-tests",
        action="store_true",
        help="Block ANY edits to test files (strict mode during bug fixes).",
    )
    p_check.add_argument(
        "--ignore-rule",
        action="append",
        default=None,
        help="Rule ID(s) to ignore (comma-separated or repeatable).",
    )
    p_check.add_argument(
        "--exclude",
        action="append",
        default=None,
        help="Glob pattern(s) of file paths to exclude from auditing.",
    )
    p_check.add_argument(
        "--format",
        choices=["text", "json", "markdown", "sarif"],
        default="text",
        help="Output report format.",
    )
    p_check.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "none"],
        default="high",
        help="Minimum severity that causes a non-zero exit code (default: high).",
    )
    p_check.add_argument(
        "--hook-mode",
        action="store_true",
        help="Emit Claude Code / Cursor Stop-hook JSON ({decision: block|approve, reason}) with exit 0.",
    )
    p_check.add_argument("--out", default=None, help="Write report output to a file path.")
    p_check.set_defaults(func=_cmd_check)

    p_mcp = sub.add_parser("mcp", help="Run the read-only stdio MCP server for AI coding agents.")
    p_mcp.set_defaults(func=lambda _args: serve_stdio())

    p_hook = sub.add_parser("init-hook", help="Install a local git pre-push hook running tamperlint.")
    p_hook.add_argument("--repo", default=".", help="Path to git repository.")
    p_hook.add_argument("--force", action="store_true", help="Overwrite an existing pre-push hook.")
    p_hook.set_defaults(func=_cmd_init_hook)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
