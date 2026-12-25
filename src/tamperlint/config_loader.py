from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class TamperlintConfig:
    ignore_rules: set[str] = field(default_factory=set)
    exclude_paths: list[str] = field(default_factory=list)
    protect_tests: bool = False
    fail_on: str | None = None


_LIST_LINE_RE = re.compile(r"^([A-Za-z0-9_]+)\s*=\s*\[(.*)\]\s*$")
_BOOL_LINE_RE = re.compile(r"^([A-Za-z0-9_]+)\s*=\s*(true|false)\s*$", re.IGNORECASE)
_STR_LINE_RE = re.compile(r'^([A-Za-z0-9_]+)\s*=\s*["\']([^"\']*)["\']\s*$')
_QUOTED_ITEM_RE = re.compile(r'["\']([^"\']+)["\']')


def _parse_simple_toml(text: str) -> dict[str, object]:
    """Zero-dependency TOML subset parser (uses stdlib tomllib on Python 3.11+)."""
    if sys.version_info >= (3, 11):
        import tomllib

        data = tomllib.loads(text)
        if isinstance(data, dict):
            return data

    out: dict[str, object] = {}
    in_section = ""
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            in_section = line[1:-1].strip()
            continue
        if in_section not in {"", "tamperlint", "tool.tamperlint"}:
            continue
        m_list = _LIST_LINE_RE.match(line)
        if m_list:
            out[m_list.group(1)] = _QUOTED_ITEM_RE.findall(m_list.group(2))
            continue
        m_bool = _BOOL_LINE_RE.match(line)
        if m_bool:
            out[m_bool.group(1)] = m_bool.group(2).lower() == "true"
            continue
        m_str = _STR_LINE_RE.match(line)
        if m_str:
            out[m_str.group(1)] = m_str.group(2)
    return out


def load_repo_config(repo: Path) -> TamperlintConfig:
    cfg = TamperlintConfig()
    raw_dict: dict[str, object] = {}

    dotfile = repo / ".tamperlint.toml"
    if dotfile.is_file():
        parsed = _parse_simple_toml(dotfile.read_text(encoding="utf-8", errors="replace"))
        nested = parsed.get("tamperlint")
        raw_dict = nested if isinstance(nested, dict) else parsed
    else:
        pyproj = repo / "pyproject.toml"
        if pyproj.is_file():
            parsed = _parse_simple_toml(pyproj.read_text(encoding="utf-8", errors="replace"))
            tool = parsed.get("tool")
            if isinstance(tool, dict) and isinstance(tool.get("tamperlint"), dict):
                raw_dict = tool["tamperlint"]

    ignore = raw_dict.get("ignore_rules")
    if isinstance(ignore, list):
        cfg.ignore_rules = {str(r).strip().upper() for r in ignore if str(r).strip()}

    excl = raw_dict.get("exclude_paths")
    if isinstance(excl, list):
        cfg.exclude_paths = [str(p).strip() for p in excl if str(p).strip()]

    prot = raw_dict.get("protect_tests")
    if isinstance(prot, bool):
        cfg.protect_tests = prot

    fail_on = raw_dict.get("fail_on")
    if isinstance(fail_on, str) and fail_on.strip():
        cfg.fail_on = fail_on.strip().lower()

    return cfg
