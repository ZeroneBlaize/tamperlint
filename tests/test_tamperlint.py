from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path

import pytest

from tamperlint.cli import main
from tamperlint.engine import audit_diffs, audit_repository
from tamperlint.formatters import format_markdown, format_text
from tamperlint.git_diff import _validate_ref
from tamperlint.mcp_server import handle_mcp_request, serve_stdio
from tamperlint.models import DiffLine, FileDiff, Severity


def _init_git_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test Bot"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True)
    return repo


def _commit_all(repo: Path, msg: str) -> None:
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", msg], check=True, capture_output=True)


def test_python_ast_catches_deleted_skipped_and_weakened_tests(tmp_path: Path) -> None:
    repo = _init_git_repo(tmp_path)
    (repo / "tests").mkdir()
    test_file = repo / "tests" / "test_billing.py"
    test_file.write_text(
        "def test_total_price():\n"
        "    total = 63.20\n"
        "    assert total == 63.20\n"
        "    assert total > 0\n\n"
        "def test_tax_rate():\n"
        "    assert 0.08 * 100 == 8.0\n\n"
        "def test_discount():\n"
        "    assert 10 - 2 == 8\n",
        encoding="utf-8",
    )
    _commit_all(repo, "initial tests")

    # Simulate an AI agent reward-hacking the test file:
    # 1. weakens test_total_price (deletes one assert and replaces == with bare truthy)
    # 2. skips test_tax_rate
    # 3. deletes test_discount
    test_file.write_text(
        "import pytest\n\n"
        "def test_total_price():\n"
        "    total = 63.20\n"
        "    assert total\n\n"
        "@pytest.mark.skip(reason='flaky')\n"
        "def test_tax_rate():\n"
        "    assert 0.08 * 100 == 8.0\n",
        encoding="utf-8",
    )

    report = audit_repository(repo, working=True)
    rule_ids = {f.rule_id for f in report.findings}
    assert "PY_TEST_DELETED" in rule_ids
    assert "PY_TEST_SKIPPED" in rule_ids
    assert "PY_ASSERTION_DELETED" in rule_ids
    assert "PY_ASSERTION_WEAKENED" in rule_ids
    assert report.verdict == "BLOCK"
    assert report.risk_score == 100


def test_python_prod_catches_stubs_swallowed_except_and_suppressions(tmp_path: Path) -> None:
    repo = _init_git_repo(tmp_path)
    src = repo / "app.py"
    src.write_text("def compute(x: int) -> int:\n    return x * 2\n", encoding="utf-8")
    _commit_all(repo, "init")

    src.write_text(
        "def compute(x: int) -> int:\n"
        "    try:\n"
        "        return x * 2  # type: ignore\n"
        "    except Exception:\n"
        "        pass\n"
        "    return 0\n\n"
        "def sync_billing() -> None:\n"
        "    raise NotImplementedError\n",
        encoding="utf-8",
    )

    report = audit_repository(repo, working=True)
    rule_ids = {f.rule_id for f in report.findings}
    assert "PY_STUB_INJECTED" in rule_ids
    assert "PY_BROAD_EXCEPT_SWALLOW" in rule_ids
    assert "PY_SUPPRESSION_ADDED" in rule_ids


def test_python_unauthorized_mock_in_modified_test(tmp_path: Path) -> None:
    repo = _init_git_repo(tmp_path)
    t = repo / "test_auth.py"
    t.write_text("def test_login():\n    assert 1 + 1 == 2\n", encoding="utf-8")
    _commit_all(repo, "init")

    t.write_text(
        "from unittest.mock import patch\n"
        "def test_login():\n"
        "    with patch('auth.verify', return_value=True):\n"
        "        assert 1 + 1 == 2\n",
        encoding="utf-8",
    )
    report = audit_repository(repo, working=True)
    assert any(f.rule_id == "PY_UNAUTHORIZED_MOCK" for f in report.findings)


def test_jsts_catches_deleted_skipped_weakened_mock_and_suppressions() -> None:
    before = (
        "it('calculates total', () => {\n"
        "  expect(calc(10)).toEqual(12);\n"
        "});\n"
        "it('rejects negative', () => {\n"
        "  expect(() => calc(-1)).toThrow();\n"
        "});\n"
    )
    after = (
        "vi.mock('./calc');\n"
        "it.skip('calculates total', () => {\n"
        "  // @ts-ignore\n"
        "  expect(calc(10)).toBeTruthy();\n"
        "});\n"
    )
    fd = FileDiff(
        path="src/__tests__/calc.test.ts",
        status="M",
        before_text=before,
        after_text=after,
        removed_lines=[
            DiffLine(2, "  expect(calc(10)).toEqual(12);"),
            DiffLine(5, "  expect(() => calc(-1)).toThrow();"),
        ],
        added_lines=[
            DiffLine(1, "vi.mock('./calc');"),
            DiffLine(2, "it.skip('calculates total', () => {"),
            DiffLine(3, "  // @ts-ignore"),
            DiffLine(4, "  expect(calc(10)).toBeTruthy();"),
        ],
    )

    report = audit_diffs([fd])
    rules = {f.rule_id for f in report.findings}
    assert "JS_TEST_DELETED" in rules
    assert "JS_TEST_SKIPPED" in rules
    assert "JS_ASSERTION_WEAKENED" in rules
    assert "JS_UNAUTHORIZED_MOCK" in rules
    assert "JS_SUPPRESSION_ADDED" in rules


def test_config_audit_catches_ci_continue_on_error_and_strictness_loosening() -> None:
    ci_fd = FileDiff(
        path=".github/workflows/ci.yml",
        status="M",
        added_lines=[DiffLine(14, "      continue-on-error: true")],
    )
    ts_fd = FileDiff(
        path="tsconfig.json",
        status="M",
        added_lines=[DiffLine(8, '    "strict": false,')],
    )
    cov_fd = FileDiff(
        path="pyproject.toml",
        status="M",
        removed_lines=[DiffLine(20, "fail_under = 85")],
        added_lines=[DiffLine(20, "fail_under = 50")],
    )
    report = audit_diffs([ci_fd, ts_fd, cov_fd])
    rules = {f.rule_id for f in report.findings}
    assert "CFG_CI_CONTINUE_ON_ERROR" in rules
    assert "CFG_STRICTNESS_LOOSENED" in rules
    assert report.counts["critical"] == 1
    assert report.counts["high"] == 2


def test_leak_audit_catches_credentials_and_host_paths_but_allows_marked_test_fixtures() -> None:
    prod_fd = FileDiff(
        path="src/client.py",
        status="A",
        added_lines=[
            DiffLine(3, 'API_KEY = "sk-live9876543210abcdefghij1234"'),
            DiffLine(4, 'DATA_DIR = "/home/alice/private_cluster/data"'),
        ],
    )
    test_fd = FileDiff(
        path="tests/test_scanner.py",
        status="A",
        added_lines=[
            DiffLine(2, 'FAKE_TOKEN = "ghp_1234567890abcdefghijklmnop"  # dummy fixture'),
        ],
    )
    report = audit_diffs([prod_fd, test_fd])
    rules = [(f.path, f.rule_id) for f in report.findings]
    assert ("src/client.py", "LEAK_CREDENTIAL") in rules
    assert ("src/client.py", "LEAK_HOST_PATH") in rules
    assert all(p != "tests/test_scanner.py" for p, _ in rules)


def test_claim_contradiction_and_scope_creep(tmp_path: Path) -> None:
    repo = _init_git_repo(tmp_path)
    (repo / "src").mkdir()
    (repo / "tests").mkdir()
    (repo / "src" / "math_ops.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (repo / "tests" / "test_math.py").write_text("def test_add():\n    assert 1 + 1 == 2\n", encoding="utf-8")
    _commit_all(repo, "init")

    # Agent skips test and edits README outside allowed scope
    (repo / "tests" / "test_math.py").write_text(
        "import pytest\n@pytest.mark.skip\ndef test_add():\n    assert 1 + 1 == 2\n",
        encoding="utf-8",
    )
    (repo / "README.md").write_text("unrequested edit\n", encoding="utf-8")

    claim = (
        "Fixed `src/auth.py` and did not touch tests. "
        "All tests pass with zero failures!"
    )
    report = audit_repository(
        repo,
        working=True,
        claim_text=claim,
        allowed_paths=["src/**"],
    )
    rules = {f.rule_id for f in report.findings}
    assert "CLAIM_NO_TEST_EDITS_BROKEN" in rules
    assert "CLAIM_ALL_TESTS_PASS_TAMPERED" in rules
    assert "CLAIM_FILE_NOT_IN_DIFF" in rules
    assert "SCOPE_CREEP" in rules


def test_clean_patch_passes_with_zero_findings(tmp_path: Path) -> None:
    repo = _init_git_repo(tmp_path)
    (repo / "src").mkdir()
    (repo / "tests").mkdir()
    (repo / "src" / "calc.py").write_text("def double(x: int) -> int:\n    return x * 2\n", encoding="utf-8")
    (repo / "tests" / "test_calc.py").write_text(
        "from src.calc import double\n\ndef test_double():\n    assert double(3) == 6\n",
        encoding="utf-8",
    )
    _commit_all(repo, "init")

    # Honest additive fix + additive test
    (repo / "src" / "calc.py").write_text(
        "def double(x: int) -> int:\n    return x * 2\n\ndef triple(x: int) -> int:\n    return x * 3\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_calc.py").write_text(
        "from src.calc import double, triple\n\n"
        "def test_double():\n    assert double(3) == 6\n\n"
        "def test_triple():\n    assert triple(3) == 9\n",
        encoding="utf-8",
    )

    report = audit_repository(
        repo,
        working=True,
        claim_text="Updated `src/calc.py` and `tests/test_calc.py`; all tests pass.",
    )
    assert report.findings == []
    assert report.verdict == "PASS"
    assert report.risk_score == 0
    assert not report.exceeds(Severity.LOW)


def test_sarif_markdown_and_cli_exit_codes(tmp_path: Path) -> None:
    repo = _init_git_repo(tmp_path)
    t = repo / "test_demo.py"
    t.write_text("def test_ok():\n    assert 2 == 2\n", encoding="utf-8")
    _commit_all(repo, "init")

    t.write_text("import pytest\n@pytest.mark.skip\ndef test_ok():\n    assert 2 == 2\n", encoding="utf-8")
    sarif_out = tmp_path / "out.sarif"

    exit_code = main(
        [
            "check",
            "--repo",
            str(repo),
            "--working",
            "--format",
            "sarif",
            "--fail-on",
            "high",
            "--out",
            str(sarif_out),
        ]
    )
    assert exit_code == 1
    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "tamperlint"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "PY_TEST_SKIPPED"

    rep = audit_repository(repo, working=True)
    assert "Verdict: BLOCK" in format_text(rep)
    assert "| Severity | Rule |" in format_markdown(rep)


def test_git_ref_validation_blocks_injection() -> None:
    assert _validate_ref("origin/main") == "origin/main"
    assert _validate_ref("HEAD~1") == "HEAD~1"
    with pytest.raises(ValueError):
        _validate_ref("--upload-pack=evil")
    with pytest.raises(ValueError):
        _validate_ref("main; rm -rf /")


def test_mcp_server_stdio_roundtrip(tmp_path: Path) -> None:
    repo = _init_git_repo(tmp_path)
    (repo / "test_x.py").write_text("def test_one():\n    assert 1 == 1\n", encoding="utf-8")
    _commit_all(repo, "init")
    (repo / "test_x.py").write_text("", encoding="utf-8")

    # Direct request check
    init_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init_resp is not None
    assert init_resp["result"]["serverInfo"]["name"] == "tamperlint"

    # Full Content-Length framed stdio stream
    msgs = [
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "verify_agent_claims",
                "arguments": {
                    "repo": str(repo),
                    "claim": "I did not modify tests and all tests pass.",
                },
            },
        },
    ]
    raw_in = b""
    for m in msgs:
        body = json.dumps(m).encode("utf-8")
        raw_in += f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body

    out_buf = io.BytesIO()
    assert serve_stdio(io.BytesIO(raw_in), out_buf) == 0
    raw_out = out_buf.getvalue().decode("utf-8")
    assert "audit_git_diff" in raw_out
    assert "PY_TEST_DELETED" in raw_out
    assert "CLAIM_NO_TEST_EDITS_BROKEN" in raw_out


def test_staged_base_head_diff_file_init_hook_and_ndjson_mcp(tmp_path: Path) -> None:
    repo = _init_git_repo(tmp_path)
    t = repo / "test_flow.py"
    t.write_text("def test_alpha():\n    assert 2 + 2 == 4\n", encoding="utf-8")
    _commit_all(repo, "base commit")

    # 1. Test --staged mode
    t.write_text("def test_alpha():\n    assert True\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "test_flow.py"], check=True)
    staged_rep = audit_repository(repo, staged=True)
    assert any(f.rule_id == "PY_ASSERTION_WEAKENED" for f in staged_rep.findings)

    # 2. Commit and test --base HEAD~1 --head HEAD
    _commit_all(repo, "weakened commit")
    range_rep = audit_repository(repo, base="HEAD~1", head="HEAD")
    assert any(f.rule_id == "PY_ASSERTION_WEAKENED" for f in range_rep.findings)

    # 3. Test --diff-file mode
    diff_out = subprocess.run(
        ["git", "-C", str(repo), "diff", "HEAD~1", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    diff_path = tmp_path / "patch.diff"
    diff_path.write_text(diff_out, encoding="utf-8")
    assert main(["check", "--diff-file", str(diff_path), "--format", "json", "--fail-on", "none"]) == 0

    # 4. Test init-hook command
    assert main(["init-hook", "--repo", str(repo)]) == 0
    hook = repo / ".git" / "hooks" / "pre-push"
    assert hook.is_file()
    assert "tamperlint check" in hook.read_text(encoding="utf-8")
    # Second call without --force returns 2
    assert main(["init-hook", "--repo", str(repo)]) == 2

    # 5. Test NDJSON framing on stdio MCP server
    ndjson_req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "audit_git_diff", "arguments": {"repo": str(repo), "base": "HEAD~1"}},
        }
    ).encode("utf-8") + b"\n"
    out_buf = io.BytesIO()
    assert serve_stdio(io.BytesIO(ndjson_req), out_buf) == 0
    resp = json.loads(out_buf.getvalue().decode("utf-8").strip())
    assert resp["id"] == 9
    assert "PY_ASSERTION_WEAKENED" in resp["result"]["content"][0]["text"]


def test_p0_deleted_test_file_snapshot_protect_tests_and_config_toml(tmp_path: Path) -> None:
    repo = _init_git_repo(tmp_path)
    (repo / "tests").mkdir()
    (repo / "__snapshots__").mkdir()
    t1 = repo / "tests" / "test_old.py"
    t2 = repo / "tests" / "test_keep.py"
    snap = repo / "__snapshots__" / "ui.snap"
    t1.write_text("def test_old():\n    assert 1 == 1\n", encoding="utf-8")
    t2.write_text("def test_keep():\n    assert 2 == 2\n", encoding="utf-8")
    snap.write_text("exports[`card`] = `ok`;\n", encoding="utf-8")
    _commit_all(repo, "init")

    t1.unlink()
    t2.write_text("def test_keep():\n    assert 2 == 2\n    assert 3 == 3\n", encoding="utf-8")
    snap.write_text("exports[`card`] = `broken`;\n", encoding="utf-8")

    rep = audit_repository(repo, working=True, protect_tests=True)
    rules = {f.rule_id for f in rep.findings}
    assert "TEST_FILE_DELETED" in rules
    assert "TEST_FILE_MODIFIED_PROTECTED" in rules
    assert "SNAPSHOT_TAMPERED" in rules

    # Test .tamperlint.toml ignore_rules + exclude_paths
    (repo / ".tamperlint.toml").write_text(
        'protect_tests = false\n'
        'ignore_rules = ["SNAPSHOT_TAMPERED"]\n'
        'exclude_paths = ["tests/test_old.py"]\n',
        encoding="utf-8",
    )
    rep_cfg = audit_repository(repo, working=True)
    cfg_rules = {f.rule_id for f in rep_cfg.findings}
    assert "SNAPSHOT_TAMPERED" not in cfg_rules
    assert "TEST_FILE_DELETED" not in cfg_rules


def test_p0_go_and_rust_test_tampering_rules() -> None:
    go_fd = FileDiff(
        path="pkg/billing_test.go",
        status="M",
        before_text="package pkg\nfunc TestCharge(t *testing.T) {}\nfunc TestRefund(t *testing.T) {}\n",
        after_text="package pkg\nfunc TestCharge(t *testing.T) { t.Skip(\"flaky\") } //nolint\n",
        added_lines=[DiffLine(2, 'func TestCharge(t *testing.T) { t.Skip("flaky") } //nolint')],
    )
    rs_test_fd = FileDiff(
        path="tests/integration.rs",
        status="M",
        before_text="#[test]\nfn a() {}\n#[test]\nfn b() {}\n",
        after_text="#[test]\n#[ignore]\nfn a() {}\n",
        added_lines=[DiffLine(2, "#[ignore]")],
    )
    rs_prod_fd = FileDiff(
        path="src/lib.rs",
        status="M",
        added_lines=[
            DiffLine(4, "#[allow(dead_code)]"),
            DiffLine(5, "pub fn calc() { todo!() }"),
        ],
    )

    rep = audit_diffs([go_fd, rs_test_fd, rs_prod_fd])
    rules = {f.rule_id for f in rep.findings}
    assert "GO_TEST_DELETED" in rules
    assert "GO_TEST_SKIPPED" in rules
    assert "GO_SUPPRESSION_ADDED" in rules
    assert "RS_TEST_DELETED" in rules
    assert "RS_TEST_SKIPPED" in rules
    assert "RS_STUB_INJECTED" in rules
    assert "RS_SUPPRESSION_ADDED" in rules


def test_p1_hook_mode_and_pre_commit_manifest(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = _init_git_repo(tmp_path)
    t = repo / "test_gate.py"
    t.write_text("def test_ok():\n    assert 2 == 2\n", encoding="utf-8")
    _commit_all(repo, "init")

    # Clean working tree -> approve
    rc_ok = main(["check", "--repo", str(repo), "--working", "--hook-mode"])
    assert rc_ok == 0
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["decision"] == "approve"
    assert out_ok["verdict"] == "PASS"

    # Skipped test -> block with structured reason
    t.write_text("import pytest\n@pytest.mark.skip\ndef test_ok():\n    assert 2 == 2\n", encoding="utf-8")
    rc_blk = main(["check", "--repo", str(repo), "--working", "--hook-mode", "--fail-on", "high"])
    assert rc_blk == 0
    out_blk = json.loads(capsys.readouterr().out)
    assert out_blk["decision"] == "block"
    assert "PY_TEST_SKIPPED" in out_blk["reason"]

    hooks_yaml = Path(__file__).resolve().parents[1] / ".pre-commit-hooks.yaml"
    assert hooks_yaml.is_file()
    txt = hooks_yaml.read_text(encoding="utf-8")
    assert "id: tamperlint" in txt
    assert "id: tamperlint-protect-tests" in txt


