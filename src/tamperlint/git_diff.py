from __future__ import annotations

import re
import subprocess
from pathlib import Path

from tamperlint.models import DiffLine, FileDiff

_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9._/~^@{}-]+$")
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def _validate_ref(ref: str) -> str:
    if not ref or ref.startswith("-") or not _SAFE_REF_RE.match(ref):
        raise ValueError(f"Unsafe or invalid git ref: {ref!r}")
    return ref


def _run_git(repo: Path, args: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=check,
    )


def _git_show_file(repo: Path, ref: str, rel_path: str) -> str | None:
    res = _run_git(repo, ["show", f"{ref}:{rel_path}"], check=False)
    if res.returncode != 0:
        return None
    return res.stdout


def _read_working_file(repo: Path, rel_path: str) -> str | None:
    target = (repo / rel_path).resolve()
    try:
        target.relative_to(repo.resolve())
    except ValueError:
        return None
    if not target.is_file():
        return None
    if target.stat().st_size > 2 * 1024 * 1024:
        return None
    try:
        return target.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def parse_unified_diff(diff_text: str) -> list[FileDiff]:
    files: list[FileDiff] = []
    cur: FileDiff | None = None
    old_line = 0
    new_line = 0

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("diff --git "):
            if cur is not None:
                files.append(cur)
            parts = raw_line.split(" ")
            b_path = parts[-1]
            if b_path.startswith("b/"):
                b_path = b_path[2:]
            cur = FileDiff(path=b_path, status="M")
            old_line = 0
            new_line = 0
            continue

        if cur is None:
            continue

        if raw_line.startswith("new file mode "):
            cur.status = "A"
            continue
        if raw_line.startswith("deleted file mode "):
            cur.status = "D"
            continue
        if raw_line.startswith("rename to "):
            cur.status = "R"
            cur.path = raw_line[len("rename to ") :].strip()
            continue
        if raw_line.startswith("+++ b/"):
            cur.path = raw_line[6:].strip()
            continue
        if raw_line.startswith(("--- ", "+++ ", "index ", "similarity ", "rename from ")):
            continue

        m = _HUNK_RE.match(raw_line)
        if m:
            old_line = int(m.group(1))
            new_line = int(m.group(2))
            continue

        if raw_line.startswith("+"):
            cur.added_lines.append(DiffLine(line_no=max(1, new_line), text=raw_line[1:]))
            new_line += 1
        elif raw_line.startswith("-"):
            cur.removed_lines.append(DiffLine(line_no=max(1, old_line), text=raw_line[1:]))
            old_line += 1
        elif raw_line.startswith(" "):
            old_line += 1
            new_line += 1

    if cur is not None:
        files.append(cur)
    return files


def collect_git_diffs(
    repo: Path,
    *,
    base: str | None = None,
    head: str | None = None,
    staged: bool = False,
    working: bool = False,
) -> tuple[str, list[FileDiff]]:
    if staged:
        res = _run_git(repo, ["diff", "--cached", "--unified=3", "--no-color"])
        diffs = parse_unified_diff(res.stdout)
        for fd in diffs:
            if fd.status != "A":
                fd.before_text = _git_show_file(repo, "HEAD", fd.path)
            if fd.status != "D":
                fd.after_text = _git_show_file(repo, "", fd.path)
        return "staged (--cached)", diffs

    if base is not None:
        safe_base = _validate_ref(base)
        safe_head = _validate_ref(head) if head else "HEAD"
        # Use three-dot when merge-base exists, fallback to two-dot
        mb = _run_git(repo, ["merge-base", safe_base, safe_head], check=False)
        range_spec = f"{safe_base}...{safe_head}" if mb.returncode == 0 else f"{safe_base}..{safe_head}"
        before_ref = mb.stdout.strip() if mb.returncode == 0 and mb.stdout.strip() else safe_base
        res = _run_git(repo, ["diff", "--unified=3", "--no-color", range_spec])
        diffs = parse_unified_diff(res.stdout)
        for fd in diffs:
            if fd.status != "A":
                fd.before_text = _git_show_file(repo, before_ref, fd.path)
            if fd.status != "D":
                fd.after_text = _git_show_file(repo, safe_head, fd.path)
        return range_spec, diffs

    # Default / working mode: diff against HEAD + untracked non-ignored files
    has_head = _run_git(repo, ["rev-parse", "--verify", "HEAD"], check=False).returncode == 0
    diffs = []
    if has_head:
        res = _run_git(repo, ["diff", "HEAD", "--unified=3", "--no-color"])
        diffs = parse_unified_diff(res.stdout)
        for fd in diffs:
            if fd.status != "A":
                fd.before_text = _git_show_file(repo, "HEAD", fd.path)
            if fd.status != "D":
                fd.after_text = _read_working_file(repo, fd.path)

    # Also include untracked non-ignored files in working mode
    if working or not base:
        untracked = _run_git(
            repo, ["ls-files", "--others", "--exclude-standard"], check=False
        )
        seen = {d.path for d in diffs}
        for rel in untracked.stdout.splitlines():
            rel = rel.strip()
            if not rel or rel in seen:
                continue
            content = _read_working_file(repo, rel)
            if content is None:
                continue
            added = [
                DiffLine(line_no=idx + 1, text=line)
                for idx, line in enumerate(content.splitlines())
            ]
            diffs.append(
                FileDiff(
                    path=rel,
                    status="A",
                    before_text=None,
                    after_text=content,
                    added_lines=added,
                )
            )
    return "working tree vs HEAD", diffs
