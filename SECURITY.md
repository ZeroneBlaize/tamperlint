# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability, git argument-handling flaw, or rule-bypass bug in **tamperlint**, please report it responsibly before filing a public issue:

- **Contact:** [zeroneblaize+github@gmail.com](mailto:zeroneblaize+github@gmail.com)
- **Expected response:** Initial acknowledgment within 72 hours.

## Security & Trust Boundaries

- **Zero External Runtime Dependencies & Zero Network Calls:** `tamperlint` uses only the Python 3.10+ standard library (`ast`, `subprocess`, `json`, `re`, `pathlib`). It never phones home, sends source code to external LLMs, or executes untrusted code from the inspected repository.
- **Safe Git Execution (`src/tamperlint/git_diff.py`):** Every `git` invocation runs with `shell=False`, explicit argument lists, a 30-second timeout, and strict git-ref validation (`_validate_ref`) rejecting option injection (e.g. `--upload-pack=...`) and shell metacharacters.
- **Path Traversal Guard:** Working-tree reads resolve target paths relative to the repository root and cap file size at 2 MB.
- **GitHub Action Injection Hygiene (`action.yml`):** Workflow inputs are passed exclusively through `env:` bindings rather than inline shell interpolation.
- **Read-Only MCP Server (`tamperlint mcp`):** Exposes strictly read-only inspection tools (`audit_git_diff`, `verify_agent_claims`) with no filesystem write or shell-execution primitives.
