"""Allow running mcp-audit via `python -m mcp_audit`."""

from mcp_audit.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
