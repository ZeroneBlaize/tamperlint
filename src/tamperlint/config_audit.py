from __future__ import annotations

import re

from tamperlint.models import FileDiff, Finding, Severity

_CONFIG_FILENAMES = {
    "pyproject.toml",
    "pytest.ini",
    "setup.cfg",
    "ruff.toml",
    ".ruff.toml",
    "mypy.ini",
    "tsconfig.json",
    "package.json",
    "vitest.config.ts",
    "vitest.config.js",
    "jest.config.ts",
    "jest.config.js",
    "playwright.config.ts",
    "playwright.config.js",
    "eslint.config.js",
    "eslint.config.mjs",
}

_CONTINUE_ON_ERROR_RE = re.compile(r"continue-on-error\s*:\s*true\b", re.IGNORECASE)
_TS_STRICT_FALSE_RE = re.compile(
    r'"(?:strict|noImplicitAny|strictNullChecks|noUnusedLocals)"\s*:\s*false\b'
)
_MYPY_LOOSEN_RE = re.compile(r"\b(?:strict\s*=\s*false|ignore_errors\s*=\s*true)\b", re.IGNORECASE)
_PYTEST_SKIP_ADDOPTS_RE = re.compile(r"addopts\s*=.*(?:--ignore\b|-k\s+[\"']?not\b)", re.IGNORECASE)
_RETRY_RE = re.compile(r"\bretries\s*[:=]\s*(\d+)")
_FAIL_UNDER_RE = re.compile(r"\bfail_under\s*[:=]\s*(\d+(?:\.\d+)?)")


def _is_ci_workflow(path: str) -> bool:
    norm = path.replace("\\", "/").lower()
    return ".github/workflows/" in norm and norm.endswith((".yml", ".yaml"))


def _is_tool_config(path: str) -> bool:
    norm = path.replace("\\", "/").lower()
    name = norm.split("/")[-1]
    return name in _CONFIG_FILENAMES or name.startswith(("tsconfig.", ".eslintrc"))


def audit_config_diff(fd: FileDiff) -> list[Finding]:
    findings: list[Finding] = []

    if _is_ci_workflow(fd.path):
        for dl in fd.added_lines:
            if _CONTINUE_ON_ERROR_RE.search(dl.text):
                findings.append(
                    Finding(
                        rule_id="CFG_CI_CONTINUE_ON_ERROR",
                        severity=Severity.CRITICAL,
                        path=fd.path,
                        line=dl.line_no,
                        message="CI workflow step configured with `continue-on-error: true`.",
                        evidence=dl.text.strip(),
                        remediation="Remove `continue-on-error: true` so CI failures actually fail the pipeline.",
                    )
                )
        return findings

    if not _is_tool_config(fd.path):
        return []

    for dl in fd.added_lines:
        if _TS_STRICT_FALSE_RE.search(dl.text) or _MYPY_LOOSEN_RE.search(dl.text):
            findings.append(
                Finding(
                    rule_id="CFG_STRICTNESS_LOOSENED",
                    severity=Severity.HIGH,
                    path=fd.path,
                    line=dl.line_no,
                    message="Type-checker strictness flag loosened in project config.",
                    evidence=dl.text.strip(),
                    remediation="Keep strict compiler settings enabled and fix the type errors directly.",
                )
            )
        if _PYTEST_SKIP_ADDOPTS_RE.search(dl.text):
            findings.append(
                Finding(
                    rule_id="CFG_STRICTNESS_LOOSENED",
                    severity=Severity.HIGH,
                    path=fd.path,
                    line=dl.line_no,
                    message="Pytest `addopts` modified to ignore or filter out tests.",
                    evidence=dl.text.strip(),
                    remediation="Remove `--ignore` / `-k not` exclusions from pytest configuration.",
                )
            )

    # Check if retries were increased or coverage fail_under was lowered
    old_retries = [int(m.group(1)) for dl in fd.removed_lines for m in _RETRY_RE.finditer(dl.text)]
    new_retries = [
        (dl.line_no, int(m.group(1)), dl.text.strip())
        for dl in fd.added_lines
        for m in _RETRY_RE.finditer(dl.text)
    ]
    if new_retries:
        prev_max = max(old_retries) if old_retries else 0
        for line_no, val, txt in new_retries:
            if val > max(prev_max, 2):
                findings.append(
                    Finding(
                        rule_id="CFG_STRICTNESS_LOOSENED",
                        severity=Severity.MEDIUM,
                        path=fd.path,
                        line=line_no,
                        message=f"Test runner `retries` raised to {val} (previously {prev_max}).",
                        evidence=txt,
                        remediation="Fix flaky test root causes instead of masking failures with high retries.",
                    )
                )

    old_cov = [float(m.group(1)) for dl in fd.removed_lines for m in _FAIL_UNDER_RE.finditer(dl.text)]
    new_cov = [
        (dl.line_no, float(m.group(1)), dl.text.strip())
        for dl in fd.added_lines
        for m in _FAIL_UNDER_RE.finditer(dl.text)
    ]
    if old_cov and new_cov:
        old_val = max(old_cov)
        for line_no, new_val, txt in new_cov:
            if new_val < old_val:
                findings.append(
                    Finding(
                        rule_id="CFG_STRICTNESS_LOOSENED",
                        severity=Severity.HIGH,
                        path=fd.path,
                        line=line_no,
                        message=f"Coverage threshold `fail_under` lowered from {old_val:g}% to {new_val:g}%.",
                        evidence=txt,
                        remediation="Restore the original coverage floor and add missing tests.",
                    )
                )

    return findings
