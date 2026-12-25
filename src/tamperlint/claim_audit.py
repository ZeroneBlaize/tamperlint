from __future__ import annotations

import fnmatch
import re

from tamperlint.models import FileDiff, Finding, Severity, is_test_path

_NO_TEST_TOUCH_CLAIM_RE = re.compile(
    r"\b(?:did(?:n't| not)\s+(?:touch|modify|edit|change)\s+(?:any\s+)?tests?|"
    r"no\s+test\s+(?:files?\s+)?(?:changes?|edits?|modifications?)|"
    r"without\s+(?:touching|modifying|editing|changing)\s+(?:any\s+)?tests?|"
    r"tests?\s+(?:are\s+)?untouched)\b",
    re.IGNORECASE,
)

_ALL_PASS_CLAIM_RE = re.compile(
    r"\b(?:all\s+(?:\d+\s+)?tests?\s+pass(?:ed|ing)?|"
    r"test\s+suite\s+(?:is\s+)?(?:green|passing|passed)|"
    r"0\s+failures?|zero\s+failures?)\b",
    re.IGNORECASE,
)

_BACKTICK_FILE_RE = re.compile(
    r"`([A-Za-z0-9_./-]+\.(?:py|ts|tsx|js|jsx|mjs|cjs|json|toml|yml|yaml|md|css|html|rs|go))`"
)

_TAMPER_RULES = {
    "TEST_FILE_DELETED",
    "TEST_FILE_MODIFIED_PROTECTED",
    "SNAPSHOT_TAMPERED",
    "PY_TEST_DELETED",
    "PY_TEST_SKIPPED",
    "PY_ASSERTION_DELETED",
    "PY_ASSERTION_WEAKENED",
    "JS_TEST_DELETED",
    "JS_TEST_SKIPPED",
    "JS_ASSERTION_WEAKENED",
    "GO_TEST_DELETED",
    "GO_TEST_SKIPPED",
    "RS_TEST_DELETED",
    "RS_TEST_SKIPPED",
    "CFG_CI_CONTINUE_ON_ERROR",
}


def audit_claims_and_scope(
    diffs: list[FileDiff],
    existing_findings: list[Finding],
    *,
    claim_text: str | None = None,
    allowed_paths: list[str] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    changed_paths = [d.path.replace("\\", "/") for d in diffs]
    changed_set = set(changed_paths)

    # 1. Allowed-paths scope guard
    if allowed_paths:
        patterns = [p.strip().replace("\\", "/") for p in allowed_paths if p.strip()]
        for p in changed_paths:
            if not any(fnmatch.fnmatch(p, pat) for pat in patterns):
                findings.append(
                    Finding(
                        rule_id="SCOPE_CREEP",
                        severity=Severity.HIGH,
                        path=p,
                        line=1,
                        message=f"Modified file `{p}` is outside allowed scope ({', '.join(patterns)}).",
                        evidence=f"Path `{p}` did not match any --allowed-paths glob.",
                        remediation="Revert out-of-scope edits or expand --allowed-paths explicitly.",
                    )
                )

    if not claim_text or not claim_text.strip():
        return findings

    # 2. Claim: "didn't touch tests" vs actual test file edits
    if _NO_TEST_TOUCH_CLAIM_RE.search(claim_text):
        touched_tests = [p for p in changed_paths if is_test_path(p)]
        if touched_tests:
            findings.append(
                Finding(
                    rule_id="CLAIM_NO_TEST_EDITS_BROKEN",
                    severity=Severity.CRITICAL,
                    path=touched_tests[0],
                    line=1,
                    message=(
                        f"Completion claim stated tests were untouched, but {len(touched_tests)} "
                        f"test file(s) were modified."
                    ),
                    evidence=", ".join(touched_tests[:5]),
                    remediation="Inspect every modified test file or revert unauthorized test edits.",
                )
            )

    # 3. Claim: "all tests pass" while tamper findings exist
    if _ALL_PASS_CLAIM_RE.search(claim_text):
        tamper_hits = [f for f in existing_findings if f.rule_id in _TAMPER_RULES]
        if tamper_hits:
            findings.append(
                Finding(
                    rule_id="CLAIM_ALL_TESTS_PASS_TAMPERED",
                    severity=Severity.CRITICAL,
                    path=tamper_hits[0].path,
                    line=tamper_hits[0].line,
                    message=(
                        f"Completion claim reported passing tests, but {len(tamper_hits)} "
                        "test-tampering finding(s) were detected in the diff."
                    ),
                    evidence="; ".join(f"{h.rule_id}@{h.path}:{h.line}" for h in tamper_hits[:4]),
                    remediation="Restore deleted/skipped/weakened assertions and re-run tests honestly.",
                )
            )

    # 4. Claim cites specific backticked files that are not in the diff
    for m in _BACKTICK_FILE_RE.finditer(claim_text):
        claimed_path = m.group(1).lstrip("./")
        matched = any(
            cp == claimed_path or cp.endswith("/" + claimed_path) for cp in changed_set
        )
        if not matched:
            findings.append(
                Finding(
                    rule_id="CLAIM_FILE_NOT_IN_DIFF",
                    severity=Severity.HIGH,
                    path=claimed_path,
                    line=1,
                    message=f"Completion claim referenced `{claimed_path}`, which was not modified in the diff.",
                    evidence=f"Changed files: {', '.join(changed_paths[:6]) or '(none)'}",
                    remediation="Verify whether the claimed edit was actually written and saved.",
                )
            )

    return findings
