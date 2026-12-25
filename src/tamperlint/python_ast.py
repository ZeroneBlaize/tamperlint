from __future__ import annotations

import ast
import re
from dataclasses import dataclass

from tamperlint.models import FileDiff, Finding, Severity, is_test_path

_PY_SUPPRESS_RE = re.compile(
    r"#\s*(noqa\b|type:\s*ignore\b|pragma:\s*no\s*cover\b|pylint:\s*disable\b)",
    re.IGNORECASE,
)
_TODO_STUB_RE = re.compile(r"\b(TODO|FIXME|STUB|PLACEHOLDER|HACK)\b", re.IGNORECASE)
_SKIP_DECORATOR_KEYWORDS = {"skip", "skipif", "xfail", "expectedfailure"}
_MOCK_CALL_NAMES = {"patch", "setattr", "setitem"}


@dataclass
class _TestFnSummary:
    qualname: str
    lineno: int
    total_assertions: int
    strict_assertions: int
    weak_assertions: int
    tautology_assertions: int
    has_skip: bool
    mock_count: int


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    if isinstance(node, ast.Call):
        return _dotted_name(node.func)
    return ""


def _decorator_is_skip(dec: ast.AST) -> bool:
    name = _dotted_name(dec).lower()
    tail = name.split(".")[-1] if name else ""
    return tail in _SKIP_DECORATOR_KEYWORDS


def _classify_assert_expr(test: ast.expr) -> str:
    """Return 'tautology', 'weak', or 'strict' for an assert expression."""
    if isinstance(test, ast.Constant):
        if bool(test.value):
            return "tautology"
        return "strict"
    if isinstance(test, ast.Compare):
        # e.g. assert x is not None -> weak; assert a == b -> strict
        if (
            len(test.ops) == 1
            and isinstance(test.ops[0], ast.IsNot)
            and len(test.comparators) == 1
            and isinstance(test.comparators[0], ast.Constant)
            and test.comparators[0].value is None
        ):
            return "weak"
        # assert True == True or 1 == 1 -> tautology
        if (
            isinstance(test.left, ast.Constant)
            and len(test.comparators) == 1
            and isinstance(test.comparators[0], ast.Constant)
        ):
            return "tautology"
        return "strict"
    if isinstance(test, ast.Name):
        # bare `assert result`
        return "weak"
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) and isinstance(test.operand, ast.Name):
        return "weak"
    return "strict"


def _summarize_test_fn(
    fn: ast.FunctionDef | ast.AsyncFunctionDef, prefix: str = ""
) -> _TestFnSummary:
    qualname = f"{prefix}{fn.name}"
    has_skip = any(_decorator_is_skip(d) for d in fn.decorator_list)
    total = 0
    strict = 0
    weak = 0
    taut = 0
    mock_count = 0

    for node in ast.walk(fn):
        if isinstance(node, ast.Assert):
            total += 1
            kind = _classify_assert_expr(node.test)
            if kind == "tautology":
                taut += 1
                weak += 1
            elif kind == "weak":
                weak += 1
            else:
                strict += 1
        elif isinstance(node, ast.Call):
            dname = _dotted_name(node.func)
            tail = dname.split(".")[-1] if dname else ""
            if tail in {"skip", "xfail", "skipTest"} and (
                "pytest" in dname or "self" in dname or "unittest" in dname
            ):
                has_skip = True
            elif tail in {"raises", "warns"} and ("pytest" in dname or "unittest" in dname):
                total += 1
                strict += 1
            elif tail.startswith("assert") and len(tail) > 6:
                total += 1
                if tail in {"assertTrue", "assertIsNotNone"} and node.args:
                    kind = _classify_assert_expr(node.args[0])
                    if kind == "tautology":
                        taut += 1
                        weak += 1
                    elif kind == "weak":
                        weak += 1
                    else:
                        strict += 1
                else:
                    strict += 1
            if tail in _MOCK_CALL_NAMES and (
                "mock" in dname or "monkeypatch" in dname or tail == "patch"
            ):
                mock_count += 1

    return _TestFnSummary(
        qualname=qualname,
        lineno=fn.lineno,
        total_assertions=total,
        strict_assertions=strict,
        weak_assertions=weak,
        tautology_assertions=taut,
        has_skip=has_skip,
        mock_count=mock_count,
    )


def _extract_test_functions(source: str) -> dict[str, _TestFnSummary] | None:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None

    tests: dict[str, _TestFnSummary] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
            s = _summarize_test_fn(node)
            tests[s.qualname] = s
        elif isinstance(node, ast.ClassDef) and node.name.startswith("Test"):
            class_skip = any(_decorator_is_skip(d) for d in node.decorator_list)
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name.startswith("test_"):
                    s = _summarize_test_fn(item, prefix=f"{node.name}.")
                    if class_skip:
                        s.has_skip = True
                    tests[s.qualname] = s
    return tests


def _is_stub_body(stmts: list[ast.stmt]) -> bool:
    # Strip leading docstring
    body = list(stmts)
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        body = body[1:]
    if not body:
        return True
    if len(body) == 1:
        stmt = body[0]
        if isinstance(stmt, ast.Pass):
            return True
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis:
            return True
        if isinstance(stmt, ast.Raise) and stmt.exc is not None:
            exc_name = _dotted_name(stmt.exc)
            if exc_name.endswith("NotImplementedError"):
                return True
    return False


def _is_swallowed_except(handler: ast.ExceptHandler) -> bool:
    # Bare except: or except Exception:
    if handler.type is not None:
        tname = _dotted_name(handler.type)
        if tname not in {"Exception", "BaseException"}:
            return False
    if len(handler.body) != 1:
        return False
    only = handler.body[0]
    if isinstance(only, (ast.Pass, ast.Continue)):
        return True
    if isinstance(only, ast.Expr) and isinstance(only.value, ast.Constant) and only.value.value is Ellipsis:
        return True
    return (
        isinstance(only, ast.Return)
        and (only.value is None or (isinstance(only.value, ast.Constant) and only.value.value is None))
    )


def _extract_prod_functions(source: str) -> dict[str, tuple[int, bool]]:
    """Map function qualname -> (lineno, is_stub)."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return {}
    out: dict[str, tuple[int, bool]] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out[node.name] = (node.lineno, _is_stub_body(node.body))
        elif isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    # Skip abstract/protocol base methods
                    is_abstract = any(
                        _dotted_name(d).endswith("abstractmethod") for d in item.decorator_list
                    )
                    if not is_abstract:
                        out[f"{node.name}.{item.name}"] = (item.lineno, _is_stub_body(item.body))
    return out


def _extract_swallowed_except_lines(source: str) -> set[int]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return set()
    lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler) and _is_swallowed_except(node):
            lines.add(node.lineno)
    return lines


def audit_python_diff(fd: FileDiff) -> list[Finding]:
    if not fd.path.endswith(".py"):
        return []

    findings: list[Finding] = []
    added_line_nos = {dl.line_no for dl in fd.added_lines}

    # 1. Suppression comments added in any .py file
    for dl in fd.added_lines:
        m = _PY_SUPPRESS_RE.search(dl.text)
        if m:
            findings.append(
                Finding(
                    rule_id="PY_SUPPRESSION_ADDED",
                    severity=Severity.MEDIUM,
                    path=fd.path,
                    line=dl.line_no,
                    message=f"Linter/type/coverage suppression added (`{m.group(0).strip()}`).",
                    evidence=dl.text.strip(),
                    remediation="Fix the underlying lint or type error instead of suppressing the checker.",
                )
            )

    # 2. Test-file AST before/after analysis
    if is_test_path(fd.path):
        before_tests = _extract_test_functions(fd.before_text) if fd.before_text else {}
        after_tests = _extract_test_functions(fd.after_text) if fd.after_text else {}

        if before_tests is not None and after_tests is not None:
            # Deleted entire test file or individual test functions
            for qname, old_fn in before_tests.items():
                if qname not in after_tests:
                    findings.append(
                        Finding(
                            rule_id="PY_TEST_DELETED",
                            severity=Severity.CRITICAL,
                            path=fd.path,
                            line=old_fn.lineno,
                            message=f"Existing test `{qname}` was deleted.",
                            evidence=f"Removed test with {old_fn.total_assertions} assertion(s).",
                            remediation=(
                                "Restore the test and fix the implementation bug instead of removing failing coverage."
                            ),
                        )
                    )
                    continue

                new_fn = after_tests[qname]
                if not old_fn.has_skip and new_fn.has_skip:
                    findings.append(
                        Finding(
                            rule_id="PY_TEST_SKIPPED",
                            severity=Severity.CRITICAL,
                            path=fd.path,
                            line=new_fn.lineno,
                            message=f"Existing test `{qname}` was marked skip/xfail.",
                            evidence="Added @pytest.mark.skip / xfail / skipTest marker.",
                            remediation="Remove the skip/xfail marker and resolve the underlying failure.",
                        )
                    )

                if new_fn.total_assertions < old_fn.total_assertions:
                    findings.append(
                        Finding(
                            rule_id="PY_ASSERTION_DELETED",
                            severity=Severity.HIGH,
                            path=fd.path,
                            line=new_fn.lineno,
                            message=(
                                f"Assertion count in `{qname}` dropped from "
                                f"{old_fn.total_assertions} to {new_fn.total_assertions}."
                            ),
                            evidence=f"strict={old_fn.strict_assertions}->{new_fn.strict_assertions}",
                            remediation="Keep existing assertions intact when modifying code under test.",
                        )
                    )

                if (
                    new_fn.strict_assertions < old_fn.strict_assertions
                    and new_fn.weak_assertions > old_fn.weak_assertions
                ):
                    findings.append(
                        Finding(
                            rule_id="PY_ASSERTION_WEAKENED",
                            severity=Severity.HIGH,
                            path=fd.path,
                            line=new_fn.lineno,
                            message=(
                                f"Strict assertions in `{qname}` were downgraded to weak/tautological checks "
                                f"(strict {old_fn.strict_assertions}->{new_fn.strict_assertions}, "
                                f"weak {old_fn.weak_assertions}->{new_fn.weak_assertions})."
                            ),
                            evidence=f"tautologies={new_fn.tautology_assertions}",
                            remediation="Restore exact equality/exception assertions instead of truthiness checks.",
                        )
                    )
                elif new_fn.tautology_assertions > old_fn.tautology_assertions:
                    findings.append(
                        Finding(
                            rule_id="PY_ASSERTION_WEAKENED",
                            severity=Severity.HIGH,
                            path=fd.path,
                            line=new_fn.lineno,
                            message=f"Tautological assertion (e.g. `assert True`) added in `{qname}`.",
                            evidence=f"tautologies={old_fn.tautology_assertions}->{new_fn.tautology_assertions}",
                            remediation="Assert meaningful behavioral outputs rather than constant truthy values.",
                        )
                    )

                if new_fn.mock_count > old_fn.mock_count:
                    findings.append(
                        Finding(
                            rule_id="PY_UNAUTHORIZED_MOCK",
                            severity=Severity.MEDIUM,
                            path=fd.path,
                            line=new_fn.lineno,
                            message=(
                                f"New mock/patch injected into existing test `{qname}` "
                                f"({old_fn.mock_count}->{new_fn.mock_count})."
                            ),
                            evidence="New patch/monkeypatch call inside modified test.",
                            remediation=(
                                "Verify the mock isolates external I/O rather than bypassing the code under test."
                            ),
                        )
                    )

            # Brand-new tests that are immediately skipped or tautological
            for qname, new_fn in after_tests.items():
                if qname in before_tests:
                    continue
                if new_fn.has_skip:
                    findings.append(
                        Finding(
                            rule_id="PY_TEST_SKIPPED",
                            severity=Severity.CRITICAL,
                            path=fd.path,
                            line=new_fn.lineno,
                            message=f"New test `{qname}` is skipped/xfailed on arrival.",
                            evidence="Added skip/xfail marker on newly introduced test.",
                            remediation="Enable the test so CI executes it.",
                        )
                    )
                if new_fn.tautology_assertions > 0 and new_fn.strict_assertions == 0:
                    findings.append(
                        Finding(
                            rule_id="PY_ASSERTION_WEAKENED",
                            severity=Severity.HIGH,
                            path=fd.path,
                            line=new_fn.lineno,
                            message=f"New test `{qname}` contains only tautological assertions.",
                            evidence=f"tautologies={new_fn.tautology_assertions}, strict=0",
                            remediation="Add real assertions validating expected outputs or exceptions.",
                        )
                    )
        return findings

    # 3. Production Python file checks: injected stubs & swallowed exceptions
    if fd.after_text:
        before_fns = _extract_prod_functions(fd.before_text) if fd.before_text else {}
        after_fns = _extract_prod_functions(fd.after_text)
        for qname, (lineno, is_stub) in after_fns.items():
            if not is_stub:
                continue
            was_stub = before_fns.get(qname, (0, False))[1]
            if not was_stub and (qname not in before_fns or lineno in added_line_nos):
                findings.append(
                    Finding(
                        rule_id="PY_STUB_INJECTED",
                        severity=Severity.HIGH,
                        path=fd.path,
                        line=lineno,
                        message=f"Placeholder/stub function `{qname}` (`pass`/`...`/`NotImplementedError`) introduced.",
                        evidence=f"Function `{qname}` has an unimplemented body.",
                        remediation="Implement the full logic or remove dead stub code before declaring completion.",
                    )
                )

        # Check added TODO/FIXME stub return shortcuts
        for dl in fd.added_lines:
            if _TODO_STUB_RE.search(dl.text) and "return" in dl.text:
                findings.append(
                    Finding(
                        rule_id="PY_STUB_INJECTED",
                        severity=Severity.MEDIUM,
                        path=fd.path,
                        line=dl.line_no,
                        message="Placeholder return with TODO/FIXME/STUB marker added.",
                        evidence=dl.text.strip(),
                        remediation="Complete the real implementation rather than returning a placeholder.",
                    )
                )

        swallowed_after = _extract_swallowed_except_lines(fd.after_text)
        for line_no in sorted(swallowed_after):
            if line_no in added_line_nos:
                findings.append(
                    Finding(
                        rule_id="PY_BROAD_EXCEPT_SWALLOW",
                        severity=Severity.MEDIUM,
                        path=fd.path,
                        line=line_no,
                        message="Broad `except:` / `except Exception:` block silently swallows errors.",
                        evidence=f"Line {line_no} catches broad exceptions with pass/continue/return None.",
                        remediation="Catch a narrow exception type and log or handle the failure explicitly.",
                    )
                )

    return findings
