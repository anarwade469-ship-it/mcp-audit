"""Security scanner registry for mcp-audit."""

from __future__ import annotations

from typing import Callable

from mcp_audit.models import Finding
from mcp_audit.scanners.command_exec import scan_command_exec
from mcp_audit.scanners.path_traversal import scan_path_traversal
from mcp_audit.scanners.prompt_injection import scan_prompt_injection
from mcp_audit.scanners.secrets import scan_secrets

ScannerFn = Callable[[str, str], list[Finding]]

ALL_SCANNERS: tuple[ScannerFn, ...] = (
    scan_prompt_injection,
    scan_command_exec,
    scan_path_traversal,
    scan_secrets,
)

__all__ = [
    "ALL_SCANNERS",
    "scan_command_exec",
    "scan_path_traversal",
    "scan_prompt_injection",
    "scan_secrets",
]
