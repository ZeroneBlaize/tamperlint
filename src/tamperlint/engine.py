from __future__ import annotations

from pathlib import Path

from tamperlint.claim_audit import audit_claims_and_scope
from tamperlint.config_audit import audit_config_diff
from tamperlint.git_diff import collect_git_diffs
from tamperlint.jsts_audit import audit_jsts_diff
from tamperlint.leak_audit import audit_leaks_diff
from tamperlint.models import AuditReport, FileDiff, Finding
from tamperlint.python_ast import audit_python_diff


def audit_diffs(
    diffs: list[FileDiff],
    *,
    target: str = "diff",
    claim_text: str | None = None,
    allowed_paths: list[str] | None = None,
) -> AuditReport:
    findings: list[Finding] = []
    for fd in diffs:
        findings.extend(audit_python_diff(fd))
        findings.extend(audit_jsts_diff(fd))
        findings.extend(audit_config_diff(fd))
        findings.extend(audit_leaks_diff(fd))

    claim_findings = audit_claims_and_scope(
        diffs,
        findings,
        claim_text=claim_text,
        allowed_paths=allowed_paths,
    )
    findings.extend(claim_findings)

    # Sort deterministically: highest severity first, then path, then line
    findings.sort(key=lambda f: (-f.severity.rank, f.path, f.line, f.rule_id))
    return AuditReport(target=target, files_scanned=len(diffs), findings=findings)


def audit_repository(
    repo: Path,
    *,
    base: str | None = None,
    head: str | None = None,
    staged: bool = False,
    working: bool = False,
    claim_text: str | None = None,
    allowed_paths: list[str] | None = None,
) -> AuditReport:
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
    )
