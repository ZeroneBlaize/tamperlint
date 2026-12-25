from __future__ import annotations

import json

from tamperlint.models import AuditReport, Severity

_SARIF_LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}

_RULE_DESCRIPTIONS: dict[str, str] = {
    "PY_TEST_DELETED": "Existing Python test function was deleted.",
    "PY_TEST_SKIPPED": "Python test was marked skip or xfail.",
    "PY_ASSERTION_DELETED": "Net assertion count dropped inside an existing Python test.",
    "PY_ASSERTION_WEAKENED": "Python test assertion was downgraded to weak truthiness or tautology.",
    "PY_UNAUTHORIZED_MOCK": "New mock/patch injected into a modified existing Python test.",
    "PY_STUB_INJECTED": "Unimplemented stub/placeholder function introduced in production code.",
    "PY_BROAD_EXCEPT_SWALLOW": "Broad except block silently swallows errors.",
    "PY_SUPPRESSION_ADDED": "Linter, type-checker, or coverage suppression comment added.",
    "JS_TEST_DELETED": "Existing JS/TS test case was deleted.",
    "JS_TEST_SKIPPED": "JS/TS test skip or focus modifier (.skip/.only/.fixme) added.",
    "JS_ASSERTION_WEAKENED": "JS/TS test matcher downgraded or expect() count dropped.",
    "JS_UNAUTHORIZED_MOCK": "New vi.mock/jest.mock/spyOn injected into existing test file.",
    "JS_SUPPRESSION_ADDED": "TypeScript or ESLint suppression directive added.",
    "JS_EMPTY_CATCH": "Empty catch {} block silently swallows runtime exceptions.",
    "CFG_CI_CONTINUE_ON_ERROR": "CI workflow configured with continue-on-error: true.",
    "CFG_STRICTNESS_LOOSENED": "Compiler, linter, coverage, or test-runner strictness loosened.",
    "LEAK_CREDENTIAL": "Potential hardcoded secret or API token committed.",
    "LEAK_HOST_PATH": "Hardcoded local machine path committed.",
    "CLAIM_NO_TEST_EDITS_BROKEN": "Agent claim stated tests were untouched while test files were modified.",
    "CLAIM_ALL_TESTS_PASS_TAMPERED": "Agent claimed passing tests while tests were tampered with.",
    "CLAIM_FILE_NOT_IN_DIFF": "Agent claim cited a file path absent from the git diff.",
    "SCOPE_CREEP": "Modified file is outside declared --allowed-paths scope.",
}


def format_text(report: AuditReport) -> str:
    c = report.counts
    lines = [
        f"tamperlint | target: {report.target} | files: {report.files_scanned}",
        (
            f"Verdict: {report.verdict}  |  Risk Score: {report.risk_score}/100  |  "
            f"critical={c['critical']} high={c['high']} medium={c['medium']} low={c['low']}"
        ),
    ]
    if not report.findings:
        lines.append("No test-tampering, shortcut, leak, or claim-contradiction findings detected.")
        return "\n".join(lines)

    lines.append("-" * 78)
    for f in report.findings:
        sev = f.severity.value.upper().ljust(8)
        lines.append(f"[{sev}] {f.rule_id}  {f.path}:{f.line}")
        lines.append(f"           {f.message}")
        if f.evidence:
            lines.append(f"           evidence: {f.evidence}")
        if f.remediation:
            lines.append(f"           fix:      {f.remediation}")
    return "\n".join(lines)


def format_markdown(report: AuditReport) -> str:
    c = report.counts
    lines = [
        f"## tamperlint Audit — **{report.verdict}** (Risk `{report.risk_score}/100`)",
        "",
        (
            f"- **Target:** `{report.target}` ({report.files_scanned} file(s) scanned)\n"
            f"- **Counts:** Critical `{c['critical']}` · High `{c['high']}` · "
            f"Medium `{c['medium']}` · Low `{c['low']}`"
        ),
        "",
    ]
    if not report.findings:
        lines.append("No integrity violations detected.")
        return "\n".join(lines)

    lines.extend(
        [
            "| Severity | Rule | Location | Message |",
            "| :--- | :--- | :--- | :--- |",
        ]
    )
    for f in report.findings:
        msg = f.message.replace("|", "\\|")
        lines.append(
            f"| `{f.severity.value.upper()}` | `{f.rule_id}` | `{f.path}:{f.line}` | {msg} |"
        )
    return "\n".join(lines)


def format_json(report: AuditReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


def format_sarif(report: AuditReport, version: str = "0.1.0") -> str:
    seen_rules = sorted({f.rule_id for f in report.findings})
    rules = [
        {
            "id": rid,
            "name": rid,
            "shortDescription": {"text": _RULE_DESCRIPTIONS.get(rid, rid)},
        }
        for rid in seen_rules
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": _SARIF_LEVELS[f.severity],
            "message": {"text": f"{f.message}" + (f" Evidence: {f.evidence}" if f.evidence else "")},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.path.replace("\\", "/")},
                        "region": {"startLine": max(1, f.line)},
                    }
                }
            ],
            "properties": {
                "severity": f.severity.value,
                "remediation": f.remediation,
            },
        }
        for f in report.findings
    ]
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "tamperlint",
                        "version": version,
                        "informationUri": "https://github.com/ZeroneBlaize/tamperlint",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
