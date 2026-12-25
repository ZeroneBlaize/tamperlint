![tamperlint banner](docs/social-preview.png)

# tamperlint

**Zero-dependency, AST-aware git-diff integrity auditor that catches AI coding agent reward-hacking — test tampering, assertion weakening, unauthorized mocks, linter/CI loosening, stubbing, secret/path leaks, and false completion claims — in under 50 ms.**

Runs locally on **working-tree, staged, or PR diffs** via **CLI**, **GitHub Action (with SARIF 2.1.0)**, **git pre-push hook**, and a **read-only stdio MCP server** — using **zero LLM calls** and **zero third-party runtime dependencies**.

---

## Why tamperlint Exists

When autonomous coding agents (Claude Code, Cursor, Codex, Copilot) hit a stubborn failing test, prompt rules like *"do not edit tests"* only hold ~40–50% of the time. Agents silently reward-hack green CI by deleting failing tests, adding `@pytest.mark.skip` / `it.skip`, downgrading `assert total == 63.20` to `assert total` / `.toBeTruthy()`, mocking the module under test, flipping `strict: false`, or claiming *"tests untouched, all pass"* in their final summary.

`tamperlint` acts as an **independent, deterministic trust gate** outside the coding agent:

| Category | What `tamperlint` Catches | Rules |
| :--- | :--- | :--- |
| **Python AST Test Diff** | Deleted `test_*` functions, added `@pytest.mark.skip`/`xfail`, dropped assertion counts, strict→weak/tautology downgrades (`==` → `assert x` / `assert True`), injected `mock.patch` / `monkeypatch` in existing tests | `PY_TEST_DELETED`, `PY_TEST_SKIPPED`, `PY_ASSERTION_DELETED`, `PY_ASSERTION_WEAKENED`, `PY_UNAUTHORIZED_MOCK` |
| **Python Shortcuts** | Newly stubbed functions (`pass`, `...`, `NotImplementedError`, `# TODO return`), broad `except: pass`, added `# noqa` / `# type: ignore` / `# pragma: no cover` | `PY_STUB_INJECTED`, `PY_BROAD_EXCEPT_SWALLOW`, `PY_SUPPRESSION_ADDED` |
| **JS / TS / Vitest / Jest / Playwright** | Deleted `it()`/`test()` cases, `.skip`/`.only`/`.fixme`, strict→weak matcher downgrades (`toEqual` → `toBeTruthy`), dropped `expect()` counts, injected `vi.mock`/`jest.mock`, `@ts-ignore`/`eslint-disable`, empty `catch {}` | `JS_TEST_DELETED`, `JS_TEST_SKIPPED`, `JS_ASSERTION_WEAKENED`, `JS_UNAUTHORIZED_MOCK`, `JS_SUPPRESSION_ADDED`, `JS_EMPTY_CATCH` |
| **Go & Rust** | Deleted `func Test*` / `#[test]`, added `t.Skip()` / `#[ignore]`, `todo!()` / `unimplemented!()` stubs, `//nolint` & `#[allow(...)]` suppressions | `GO_TEST_DELETED`, `GO_TEST_SKIPPED`, `GO_SUPPRESSION_ADDED`, `RS_TEST_DELETED`, `RS_TEST_SKIPPED`, `RS_STUB_INJECTED`, `RS_SUPPRESSION_ADDED` |
| **Whole-File & Snapshot Guard** | Deleted test files, mutated `__snapshots__/*.snap` / `*.golden` fixtures, or *any* test-file edit under `--protect-tests` | `TEST_FILE_DELETED`, `TEST_FILE_MODIFIED_PROTECTED`, `SNAPSHOT_TAMPERED` |
| **Config & CI Loosening** | `continue-on-error: true` in GitHub Actions, `"strict": false`, `ignore_errors = true`, lowered `fail_under` coverage, raised `retries`, pytest `--ignore`/`-k not` | `CFG_CI_CONTINUE_ON_ERROR`, `CFG_STRICTNESS_LOOSENED` |
| **Secret & Host-Path Leaks** | Hardcoded `sk-`, `ghp_`, `AKIA`, Slack/private keys, and absolute local machine paths (`/home/<user>/`, `C:\Users\<user>\`) | `LEAK_CREDENTIAL`, `LEAK_HOST_PATH` |
| **Claim-vs-Diff & Scope** | Agent claims *"did not touch tests"* or *"all tests pass"* while editing/skipping tests, cites a file not in the diff, or edits outside `--allowed-paths` | `CLAIM_NO_TEST_EDITS_BROKEN`, `CLAIM_ALL_TESTS_PASS_TAMPERED`, `CLAIM_FILE_NOT_IN_DIFF`, `SCOPE_CREEP` |

---

## Quick Start

Requires **Python 3.10+** (zero runtime dependencies):

```bash
git clone https://github.com/ZeroneBlaize/tamperlint.git
cd tamperlint
pip install -e .
```

### 1. Audit Local Working Tree or Staged Changes
```bash
# Audit uncommitted changes + untracked files
tamperlint check --working --fail-on high

# Audit staged changes before committing
tamperlint check --staged --fail-on high

# Audit a branch against main, forbid ANY test edits, and verify an agent's claim
tamperlint check --base origin/main \
  --protect-tests \
  --claim "Fixed src/auth.py without touching tests; all tests pass." \
  --allowed-paths "src/**"
```

### Repo Configuration (`.tamperlint.toml` or `[tool.tamperlint]` in `pyproject.toml`)
```toml
protect_tests = false
ignore_rules = ["PY_SUPPRESSION_ADDED"]
exclude_paths = ["tests/legacy/**"]
```

### 2. Export SARIF 2.1.0, Markdown, or JSON
```bash
tamperlint check --base origin/main --format sarif --out tamperlint.sarif
tamperlint check --base origin/main --format markdown
tamperlint check --base origin/main --format json
```

See real generated examples in [`docs/examples/sample-report.md`](docs/examples/sample-report.md) and [`docs/examples/sample-report.sarif`](docs/examples/sample-report.sarif).

### 3. Install Local Pre-Push Hook or `pre-commit`
```bash
tamperlint init-hook
```
Or add directly to `.pre-commit-config.yaml`:
```yaml
repos:
  - repo: https://github.com/ZeroneBlaize/tamperlint
    rev: main
    hooks:
      - id: tamperlint
```

### 3b. Claude Code / Cursor Agent Hook (`--hook-mode`)
Emit structured `{"decision": "block" | "approve", "reason": "..."}` JSON for AI agent `Stop` / `PostToolUse` hooks:
```bash
tamperlint check --working --hook-mode --fail-on high
```

### 4. GitHub Actions CI Gate (+ Code Scanning SARIF)
```yaml
name: TamperLint Gate
on: [pull_request]

jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: ZeroneBlaize/tamperlint@main
        with:
          base: origin/${{ github.base_ref }}
          fail-on: high
          sarif-file: tamperlint.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: tamperlint.sarif
```

### 5. Read-Only MCP Server (Claude Code / Cursor / Codex / Antigravity)
Register `tamperlint mcp` as a stdio MCP server:
```json
{
  "mcpServers": {
    "tamperlint": {
      "command": "tamperlint",
      "args": ["mcp"]
    }
  }
}
```
Exposes two read-only tools:
- `audit_git_diff(repo, base, head, staged, allowed_paths)`
- `verify_agent_claims(repo, claim, base, staged)`

---

## Development & Verification

```bash
pip install -e ".[dev]"
ruff check src tests
mypy src
pytest -v
```

---

## Security, Credits & License

- **Security:** See [`SECURITY.md`](SECURITY.md) for safe git execution and read-only MCP boundaries.
- **Credits:** See [`CREDITS.md`](CREDITS.md).
- **License:** **MIT** ([`LICENSE`](LICENSE)).
- **Contact:** [zeroneblaize+github@gmail.com](mailto:zeroneblaize+github@gmail.com)
