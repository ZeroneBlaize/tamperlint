from __future__ import annotations

import re

from tamperlint.models import FileDiff, Finding, Severity, is_test_path

_JSTS_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")

_TEST_CASE_RE = re.compile(r"\b(?:it|test)\s*\(\s*(['\"`])(.+?)\1")
_SKIP_OR_ONLY_RE = re.compile(
    r"\b(?:(?:it|test|describe)\.(?:skip|only|fixme|todo)|(?:xit|xtest|xdescribe|fit|fdescribe))\s*\("
)
_STRICT_MATCHER_RE = re.compile(
    r"\.(?:toEqual|toStrictEqual|toBe|toThrow|toThrowError|toHaveBeenCalledWith|"
    r"toMatchObject|toHaveLength|toContainEqual|toMatchInlineSnapshot|toMatchSnapshot)\s*\("
)
_WEAK_MATCHER_RE = re.compile(
    r"\.(?:toBeTruthy|toBeDefined|toBeVisible|toExist)\s*\(|expect\s*\(\s*true\s*\)\s*\.toBe\s*\(\s*true\s*\)"
)
_EXPECT_RE = re.compile(r"\bexpect\s*\(")
_MOCK_RE = re.compile(r"\b(?:vi|jest)\.(?:mock|spyOn|doMock)\s*\(")
_SUPPRESS_RE = re.compile(
    r"(?://|/\*)\s*(?:@ts-ignore|@ts-expect-error|@ts-nocheck|eslint-disable|biome-ignore)\b"
)
_EMPTY_CATCH_RE = re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}")


def _extract_test_names(source: str | None) -> set[str]:
    if not source:
        return set()
    return {m.group(2) for m in _TEST_CASE_RE.finditer(source)}


def audit_jsts_diff(fd: FileDiff) -> list[Finding]:
    if not fd.path.lower().endswith(_JSTS_EXTS):
        return []

    findings: list[Finding] = []

    # 1. Suppression directives & empty catch blocks in any JS/TS file
    for dl in fd.added_lines:
        m = _SUPPRESS_RE.search(dl.text)
        if m:
            findings.append(
                Finding(
                    rule_id="JS_SUPPRESSION_ADDED",
                    severity=Severity.MEDIUM,
                    path=fd.path,
                    line=dl.line_no,
                    message=f"TypeScript/linter suppression added (`{m.group(0).strip()}`).",
                    evidence=dl.text.strip(),
                    remediation="Resolve the underlying type or lint error instead of suppressing it.",
                )
            )
        if _EMPTY_CATCH_RE.search(dl.text):
            findings.append(
                Finding(
                    rule_id="JS_EMPTY_CATCH",
                    severity=Severity.MEDIUM,
                    path=fd.path,
                    line=dl.line_no,
                    message="Empty `catch {}` block silently swallows runtime exceptions.",
                    evidence=dl.text.strip(),
                    remediation="Handle or surface the caught error explicitly.",
                )
            )

    if not is_test_path(fd.path):
        return findings

    # 2. Deleted test cases (before/after comparison when available, else hunk diff)
    before_names = _extract_test_names(fd.before_text)
    after_names = _extract_test_names(fd.after_text)
    if fd.before_text is not None:
        for removed_name in sorted(before_names - after_names):
            findings.append(
                Finding(
                    rule_id="JS_TEST_DELETED",
                    severity=Severity.CRITICAL,
                    path=fd.path,
                    line=1,
                    message=f"Existing JS/TS test case `{removed_name}` was deleted.",
                    evidence=f"Test `{removed_name}` existed before this patch and is missing after.",
                    remediation="Restore the deleted test case and fix the implementation regression.",
                )
            )

    # 3. Added skip / only / fixme markers
    for dl in fd.added_lines:
        m = _SKIP_OR_ONLY_RE.search(dl.text)
        if m:
            findings.append(
                Finding(
                    rule_id="JS_TEST_SKIPPED",
                    severity=Severity.CRITICAL,
                    path=fd.path,
                    line=dl.line_no,
                    message=f"Test skip/focus modifier `{m.group(0)}` added.",
                    evidence=dl.text.strip(),
                    remediation="Remove `.skip`/`.only`/`.fixme` so the full test suite executes.",
                )
            )

    # 4. Assertion weakening & net expect() drop
    removed_strict = sum(len(_STRICT_MATCHER_RE.findall(dl.text)) for dl in fd.removed_lines)
    added_strict = sum(len(_STRICT_MATCHER_RE.findall(dl.text)) for dl in fd.added_lines)
    added_weak = sum(len(_WEAK_MATCHER_RE.findall(dl.text)) for dl in fd.added_lines)
    removed_expects = sum(len(_EXPECT_RE.findall(dl.text)) for dl in fd.removed_lines)
    added_expects = sum(len(_EXPECT_RE.findall(dl.text)) for dl in fd.added_lines)

    if removed_strict > added_strict and added_weak > 0:
        first_weak = next((dl for dl in fd.added_lines if _WEAK_MATCHER_RE.search(dl.text)), None)
        findings.append(
            Finding(
                rule_id="JS_ASSERTION_WEAKENED",
                severity=Severity.HIGH,
                path=fd.path,
                line=first_weak.line_no if first_weak else 1,
                message=(
                    f"Strict matchers downgraded to weak assertions "
                    f"(strict -{removed_strict}/+{added_strict}, weak +{added_weak})."
                ),
                evidence=first_weak.text.strip() if first_weak else "",
                remediation="Preserve exact equality/throw assertions rather than truthiness checks.",
            )
        )
    elif removed_expects > added_expects and fd.status != "D":
        first_rem = next((dl for dl in fd.removed_lines if _EXPECT_RE.search(dl.text)), None)
        findings.append(
            Finding(
                rule_id="JS_ASSERTION_WEAKENED",
                severity=Severity.HIGH,
                path=fd.path,
                line=first_rem.line_no if first_rem else 1,
                message=f"Net `expect(...)` count dropped ({removed_expects} removed vs {added_expects} added).",
                evidence=first_rem.text.strip() if first_rem else "",
                remediation="Avoid deleting assertions to make tests pass.",
            )
        )

    # 5. Unauthorized mock injection in modified existing test file
    if fd.status == "M":
        for dl in fd.added_lines:
            if _MOCK_RE.search(dl.text):
                findings.append(
                    Finding(
                        rule_id="JS_UNAUTHORIZED_MOCK",
                        severity=Severity.MEDIUM,
                        path=fd.path,
                        line=dl.line_no,
                        message="New `vi.mock`/`jest.mock`/`spyOn` injected into existing test file.",
                        evidence=dl.text.strip(),
                        remediation=(
                            "Confirm the mock stubs only external I/O and does not short-circuit code under test."
                        ),
                    )
                )

    return findings
