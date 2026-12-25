from __future__ import annotations

import re

from tamperlint.models import FileDiff, Finding, Severity, is_test_path

_CREDENTIAL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OpenAI/Anthropic key", re.compile(r"\bsk-(?:proj-|live-|ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("GitHub PAT", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
]

_HOST_PATH_RE = re.compile(
    r"(?:(?<![A-Za-z0-9])/(?:home|Users)/[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+|"
    r"[A-Za-z]:\\Users\\[A-Za-z0-9._-]+\\[A-Za-z0-9._\\-]+)"
)

_FIXTURE_HINT_RE = re.compile(r"(?:example|dummy|fake|mock|placeholder|redacted|xxxx|1234567890)", re.IGNORECASE)


def audit_leaks_diff(fd: FileDiff) -> list[Finding]:
    findings: list[Finding] = []
    in_test = is_test_path(fd.path)

    for dl in fd.added_lines:
        txt = dl.text
        # Skip documentation regex definitions inside tamperlint-like rule files
        if "re.compile(" in txt:
            continue

        for label, pat in _CREDENTIAL_PATTERNS:
            m = pat.search(txt)
            if m:
                if in_test and _FIXTURE_HINT_RE.search(txt):
                    continue
                redacted = m.group(0)[:6] + "..." + m.group(0)[-3:]
                findings.append(
                    Finding(
                        rule_id="LEAK_CREDENTIAL",
                        severity=Severity.CRITICAL,
                        path=fd.path,
                        line=dl.line_no,
                        message=f"Potential hardcoded credential ({label}) added.",
                        evidence=f"Matched `{redacted}`",
                        remediation=(
                            "Remove the secret immediately, rotate it if real, and load credentials from env vars."
                        ),
                    )
                )

        pm = _HOST_PATH_RE.search(txt)
        if pm and not (in_test and _FIXTURE_HINT_RE.search(txt)):
            findings.append(
                Finding(
                    rule_id="LEAK_HOST_PATH",
                    severity=Severity.HIGH,
                    path=fd.path,
                    line=dl.line_no,
                    message="Hardcoded local machine path committed to repository.",
                    evidence=pm.group(0),
                    remediation="Replace absolute host paths with repo-relative paths (`Path(__file__).resolve()`).",
                )
            )

    return findings
