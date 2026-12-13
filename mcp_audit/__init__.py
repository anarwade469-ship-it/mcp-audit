"""mcp-audit: Zero-cost AI Agent & MCP Security Scanner."""

from mcp_audit.engine import scan_code, scan_path
from mcp_audit.github_fetcher import scan_github_url
from mcp_audit.models import AuditReport, Finding, Severity
from mcp_audit.scoring import calculate_score, score_to_grade

__version__ = "0.1.0"

__all__ = [
    "AuditReport",
    "Finding",
    "Severity",
    "calculate_score",
    "scan_code",
    "scan_github_url",
    "scan_path",
    "score_to_grade",
    "__version__",
]
