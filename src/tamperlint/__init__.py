"""tamperlint: Zero-dependency AST-aware git-diff integrity auditor for AI coding agents."""

from tamperlint.engine import audit_diffs, audit_repository
from tamperlint.models import AuditReport, FileDiff, Finding, Severity

__version__ = "0.1.0"
__all__ = [
    "AuditReport",
    "FileDiff",
    "Finding",
    "Severity",
    "__version__",
    "audit_diffs",
    "audit_repository",
]
