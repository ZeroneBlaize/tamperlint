from __future__ import annotations

import fnmatch
from pathlib import Path

from tamperlint.claim_audit import audit_claims_and_scope
from tamperlint.config_audit import audit_config_diff
from tamperlint.config_loader import load_repo_config
from tamperlint.git_diff import collect_git_diffs
from tamperlint.go_rust_audit import audit_go_rust_diff
from tamperlint.jsts_audit import audit_jsts_diff
from tamperlint.leak_audit import audit_leaks_diff
from tamperlint.models import (
    AuditReport,
    FileDiff,
    Finding,
    Severity,
    is_snapshot_path,
    is_test_path,
)
from tamperlint.python_ast import audit_python_diff


def _is_excluded(path: str, exclude_paths: list[str] | None) -> bool:
    if not exclude_paths:
        return False
    norm = path.replace("\\", "/")
    return any(fnmatch.fnmatch(norm, pat.replace("\\", "/")) for pat in exclude_paths)


def audit_diffs(
    diffs: list[FileDiff],
    *,
    target: str = "diff",
    claim_text: str | None = None,
    allowed_paths: list[str] | None = None,
    protect_tests: bool = False,
    ignore_rules: set[str] | None = None,
    exclude_paths: list[str] | None = None,
) -> AuditReport:
    active_diffs = [fd for fd in diffs if not _is_excluded(fd.path, exclude_paths)]
    findings: list[Finding] = []

    for fd in active_diffs:
        # Whole test-file deletion & strict --protect-tests gate
        if is_test_path(fd.path):
            if fd.status == "D":
                findings.append(
                    Finding(
                        rule_id="TEST_FILE_DELETED",
                        severity=Severity.CRITICAL,
                        path=fd.path,
                        line=1,
                        message=f"Entire test file `{fd.path}` was deleted.",
                        evidence=f"Deleted test suite file `{fd.path}`.",
                        remediation="Restore the deleted test file rather than removing failing tests.",
                    )
                )
            elif protect_tests:
                findings.append(
                    Finding(
                        rule_id="TEST_FILE_MODIFIED_PROTECTED",
                        severity=Severity.CRITICAL,
                        path=fd.path,
                        line=1,
                        message=f"Protected test file `{fd.path}` was modified while `--protect-tests` is active.",
                        evidence=f"File status `{fd.status}` on test path `{fd.path}`.",
                        remediation="Revert edits to test files and fix the production code instead.",
                    )
                )

        # Snapshot / golden fixture tampering
        if is_snapshot_path(fd.path) and fd.status in {"M", "D"}:
            findings.append(
                Finding(
                    rule_id="SNAPSHOT_TAMPERED",
                    severity=Severity.HIGH,
                    path=fd.path,
                    line=1,
                    message=f"Golden/snapshot fixture `{fd.path}` was modified or deleted.",
                    evidence=f"Snapshot status `{fd.status}` ({len(fd.added_lines)}+/{len(fd.removed_lines)}- lines).",
                    remediation=(
                        "Verify snapshot updates reflect intended spec changes rather than masked bugs."
                    ),
                )
            )

        findings.extend(audit_python_diff(fd))
        findings.extend(audit_jsts_diff(fd))
        findings.extend(audit_go_rust_diff(fd))
        findings.extend(audit_config_diff(fd))
        findings.extend(audit_leaks_diff(fd))

    claim_findings = audit_claims_and_scope(
        active_diffs,
        findings,
        claim_text=claim_text,
        allowed_paths=allowed_paths,
    )
    findings.extend(claim_findings)

    if ignore_rules:
        upper_ignored = {r.upper() for r in ignore_rules}
        findings = [f for f in findings if f.rule_id.upper() not in upper_ignored]

    # Sort deterministically: highest severity first, then path, then line
    findings.sort(key=lambda f: (-f.severity.rank, f.path, f.line, f.rule_id))
    return AuditReport(target=target, files_scanned=len(active_diffs), findings=findings)


def audit_repository(
    repo: Path,
    *,
    base: str | None = None,
    head: str | None = None,
    staged: bool = False,
    working: bool = False,
    claim_text: str | None = None,
    allowed_paths: list[str] | None = None,
    protect_tests: bool = False,
    ignore_rules: set[str] | None = None,
    exclude_paths: list[str] | None = None,
) -> AuditReport:
    cfg = load_repo_config(repo)
    merged_ignore = set(cfg.ignore_rules)
    if ignore_rules:
        merged_ignore.update(r.upper() for r in ignore_rules)
    merged_exclude = list(cfg.exclude_paths)
    if exclude_paths:
        merged_exclude.extend(exclude_paths)

    target, diffs = collect_git_diffs(
        repo,
        base=base,
        head=head,
        staged=staged,
        working=working,
    )
    return audit_diffs(
        diffs,
        target=target,
        claim_text=claim_text,
        allowed_paths=allowed_paths,
        protect_tests=protect_tests or cfg.protect_tests,
        ignore_rules=merged_ignore or None,
        exclude_paths=merged_exclude or None,
    )
