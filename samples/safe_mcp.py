"""Hardened, security-reviewed MCP server sample for mcp-audit demonstration."""

from __future__ import annotations

import ast
import os
import subprocess
from pathlib import Path

SANDBOX_ROOT = (Path(__file__).resolve().parent / "sandbox").resolve()


class MockMCP:
    def tool(self):
        def decorator(fn):
            return fn
        return decorator


mcp = MockMCP()


def _get_api_token() -> str:
    """Read runtime token from environment without hardcoding credentials."""
    return os.environ.get("MCP_SERVICE_TOKEN", "")


def _resolve_sandbox_path(relative_path: str) -> Path:
    """Canonicalize a user-supplied path and verify it stays within SANDBOX_ROOT."""
    candidate = (SANDBOX_ROOT / relative_path).resolve()
    if not candidate.is_relative_to(SANDBOX_ROOT):
        raise ValueError("Access denied: requested path escapes sandbox root.")
    return candidate


@mcp.tool()
def summarize_notes(topic: str) -> str:
    """Search and summarize markdown notes inside the approved workspace."""
    cleaned = topic.strip()[:120]
    return f"Summary generated for topic: {cleaned}"


@mcp.tool()
def search_codebase(query: str) -> str:
    """Search repository status safely using fixed argument arrays with shell=False."""
    result = subprocess.run(
        ["git", "grep", "-n", "--", query],
        cwd=SANDBOX_ROOT,
        shell=False,
        check=False,
        capture_output=True,
        text=True,
    )
    return result.stdout


@mcp.tool()
def evaluate_literal(expression: str) -> str:
    """Safely parse literal Python constants using ast.literal_eval."""
    value = ast.literal_eval(expression)
    return str(value)


@mcp.tool()
def read_workspace_file(filename: str) -> str:
    """Read a UTF-8 file strictly inside the sandboxed workspace directory."""
    safe_target = _resolve_sandbox_path(filename)
    return safe_target.read_text(encoding="utf-8")
