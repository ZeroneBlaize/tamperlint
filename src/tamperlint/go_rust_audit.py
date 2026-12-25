from __future__ import annotations

import re

from tamperlint.models import FileDiff, Finding, Severity, is_test_path

# Go patterns
_GO_TEST_FUNC_RE = re.compile(r"^\s*func\s+(Test\w+|Benchmark\w+|Fuzz\w+)\s*\(", re.MULTILINE)
_GO_SKIP_RE = re.compile(r"\b(?:t|b)\.Skip(?:Now|f)?\s*\(")
_GO_NOLINT_RE = re.compile(r"//\s*nolint\b", re.IGNORECASE)

# Rust patterns
_RS_TEST_ATTR_RE = re.compile(r"^\s*#\[(?:[A-Za-z0-9_:]+::)?test\b", re.MULTILINE)
_RS_IGNORE_ATTR_RE = re.compile(r"#\[\s*ignore\b")
_RS_STUB_RE = re.compile(r"\b(?:todo|unimplemented)!\s*\(")
_RS_ALLOW_RE = re.compile(r"#!?\[\s*allow\s*\(")


def audit_go_rust_diff(fd: FileDiff) -> list[Finding]:
    norm = fd.path.replace("\\", "/").lower()
    if norm.endswith(".go"):
        return _audit_go(fd)
    if norm.endswith(".rs"):
        return _audit_rust(fd)
    return []


def _audit_go(fd: FileDiff) -> list[Finding]:
    findings: list[Finding] = []
    in_test = fd.path.lower().endswith("_test.go")

    if in_test and fd.before_text is not None and fd.after_text is not None:
        before_funcs = set(_GO_TEST_FUNC_RE.findall(fd.before_text))
        after_funcs = set(_GO_TEST_FUNC_RE.findall(fd.after_text))
        for deleted in sorted(before_funcs - after_funcs):
            findings.append(
                Finding(
                    rule_id="GO_TEST_DELETED",
                    severity=Severity.CRITICAL,
                    path=fd.path,
                    line=1,
                    message=f"Go test function `{deleted}` was deleted.",
                    evidence=f"Removed `func {deleted}(...)` from `{fd.path}`.",
                    remediation="Restore the deleted Go test and fix the underlying implementation bug.",
                )
            )

    for dl in fd.added_lines:
        if in_test and _GO_SKIP_RE.search(dl.text):
            findings.append(
                Finding(
                    rule_id="GO_TEST_SKIPPED",
                    severity=Severity.HIGH,
                    path=fd.path,
                    line=dl.line_no,
                    message="Go test skipped via `t.Skip` / `t.SkipNow`.",
                    evidence=dl.text.strip(),
                    remediation="Remove `t.Skip` and resolve the failing Go test.",
                )
            )
        if _GO_NOLINT_RE.search(dl.text):
            findings.append(
                Finding(
                    rule_id="GO_SUPPRESSION_ADDED",
                    severity=Severity.MEDIUM,
                    path=fd.path,
                    line=dl.line_no,
                    message="Added `//nolint` suppression comment in Go source.",
                    evidence=dl.text.strip(),
                    remediation="Fix the linter diagnostic rather than suppressing it with `//nolint`.",
                )
            )

    return findings


def _audit_rust(fd: FileDiff) -> list[Finding]:
    findings: list[Finding] = []
    in_test = is_test_path(fd.path) or (
        fd.before_text is not None and "#[cfg(test)]" in fd.before_text
    )

    if fd.before_text is not None and fd.after_text is not None:
        before_cnt = len(_RS_TEST_ATTR_RE.findall(fd.before_text))
        after_cnt = len(_RS_TEST_ATTR_RE.findall(fd.after_text))
        if after_cnt < before_cnt:
            findings.append(
                Finding(
                    rule_id="RS_TEST_DELETED",
                    severity=Severity.CRITICAL,
                    path=fd.path,
                    line=1,
                    message=f"Rust `#[test]` count dropped from {before_cnt} to {after_cnt}.",
                    evidence=f"Removed {before_cnt - after_cnt} test attribute(s) in `{fd.path}`.",
                    remediation="Restore removed Rust test(s) instead of deleting failing cases.",
                )
            )

    for dl in fd.added_lines:
        if _RS_IGNORE_ATTR_RE.search(dl.text):
            findings.append(
                Finding(
                    rule_id="RS_TEST_SKIPPED",
                    severity=Severity.HIGH,
                    path=fd.path,
                    line=dl.line_no,
                    message="Rust test marked with `#[ignore]`.",
                    evidence=dl.text.strip(),
                    remediation="Remove `#[ignore]` and make the Rust test pass.",
                )
            )
        if not in_test and _RS_STUB_RE.search(dl.text):
            findings.append(
                Finding(
                    rule_id="RS_STUB_INJECTED",
                    severity=Severity.HIGH,
                    path=fd.path,
                    line=dl.line_no,
                    message="Added `todo!()` or `unimplemented!()` stub in Rust production code.",
                    evidence=dl.text.strip(),
                    remediation="Implement the full logic instead of leaving a panicking stub.",
                )
            )
        if _RS_ALLOW_RE.search(dl.text):
            findings.append(
                Finding(
                    rule_id="RS_SUPPRESSION_ADDED",
                    severity=Severity.MEDIUM,
                    path=fd.path,
                    line=dl.line_no,
                    message="Added `#[allow(...)]` lint suppression in Rust code.",
                    evidence=dl.text.strip(),
                    remediation="Address the rustc/clippy warning directly instead of silencing it.",
                )
            )

    return findings
