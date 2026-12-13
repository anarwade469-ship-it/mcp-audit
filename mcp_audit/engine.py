"""Core scan orchestrator executing all deterministic security scanners."""

from __future__ import annotations

import os
import time
from pathlib import Path

from mcp_audit.models import AuditReport, Finding
from mcp_audit.scanners import ALL_SCANNERS
from mcp_audit.scoring import calculate_score

MAX_FILE_BYTES = 1_048_576  # 1 MiB per file safeguard

SCANNABLE_EXTENSIONS = frozenset(
    {
        ".py",
        ".pyw",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".env",
    }
)

IGNORED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "env",
        "dist",
        "build",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
    }
)

TEST_AND_DOC_DIRS = frozenset(
    {
        "tests",
        "test",
        "__tests__",
        "docs",
        "doc",
        "examples",
        "example",
    }
)

CI_AND_SCRIPT_DIRS = frozenset(
    {
        ".github",
        "scripts",
    }
)

DEFAULT_SKIPPED_DIRS = TEST_AND_DOC_DIRS | CI_AND_SCRIPT_DIRS

_JS_TS_TEST_SUFFIXES = (
    ".test.ts",
    ".test.tsx",
    ".test.js",
    ".test.jsx",
    ".test.mjs",
    ".test.cjs",
    ".spec.ts",
    ".spec.tsx",
    ".spec.js",
    ".spec.jsx",
    ".spec.mjs",
    ".spec.cjs",
)


def is_test_file(filename: str) -> bool:
    """Return True if filename matches common Python or JS/TS test file conventions."""
    lower = filename.lower()
    if lower == "conftest.py":
        return True
    if lower.startswith("test_") and lower.endswith((".py", ".pyw")):
        return True
    if lower.endswith(("_test.py", "_test.pyw")):
        return True
    return lower.endswith(_JS_TS_TEST_SUFFIXES)


def is_scannable_file(path: Path) -> bool:
    """Return True if path has a supported extension or is an environment config file."""
    name = path.name.lower()
    if name in {".env.example", ".env.sample", ".env.template"}:
        return False
    if name == ".env" or name.startswith(".env."):
        return True
    return path.suffix.lower() in SCANNABLE_EXTENSIONS


def collect_files(target_path: Path, *, include_tests: bool = False) -> list[Path]:
    """Collect scannable files deterministically from a file or directory.

    By default, skips test, documentation, and example directories and test files
    unless ``include_tests=True`` is specified. Explicit single-file targets are
    always scanned.
    """
    if target_path.is_file():
        if target_path.stat().st_size > MAX_FILE_BYTES:
            return []
        return [target_path]

    excluded_dirs = IGNORED_DIRS if include_tests else (IGNORED_DIRS | DEFAULT_SKIPPED_DIRS)
    collected: list[Path] = []
    for root, dirs, files in os.walk(target_path):
        dirs[:] = sorted(d for d in dirs if d.lower() not in excluded_dirs and d not in excluded_dirs)
        for fname in sorted(files):
            if not include_tests and is_test_file(fname):
                continue
            candidate = Path(root) / fname
            if candidate.is_symlink() or not is_scannable_file(candidate):
                continue
            try:
                if candidate.stat().st_size <= MAX_FILE_BYTES:
                    collected.append(candidate)
            except OSError:
                continue
    return collected


def scan_text(file_path: str, content: str) -> list[Finding]:
    """Run all registered security scanners against a single file's text content."""
    findings: list[Finding] = []
    for scanner in ALL_SCANNERS:
        findings.extend(scanner(file_path, content))
    return findings


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (f.severity.rank, f.file_path, f.line_number, f.rule_id),
    )


def scan_code(
    code: str,
    filename: str = "pasted_mcp.py",
    target_name: str | None = None,
) -> AuditReport:
    """Scan an in-memory code snippet and return a scored AuditReport."""
    start = time.perf_counter()
    findings = _sort_findings(scan_text(filename, code))
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    score, grade = calculate_score(findings)

    return AuditReport(
        target=target_name or filename,
        score=score,
        grade=grade,
        scan_duration_ms=round(elapsed_ms, 2),
        files_scanned=1,
        findings=findings,
    )


def scan_path(
    target: str | Path,
    display_target: str | None = None,
    *,
    include_tests: bool = False,
) -> AuditReport:
    """Scan a local file or directory tree and return a complete AuditReport."""
    target_path = Path(target)
    if not target_path.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target}")

    start = time.perf_counter()
    files = collect_files(target_path, include_tests=include_tests)
    all_findings: list[Finding] = []
    is_dir = target_path.is_dir()

    for file_item in files:
        try:
            content = file_item.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        rel_path = (
            file_item.relative_to(target_path).as_posix()
            if is_dir
            else file_item.name
        )
        all_findings.extend(scan_text(rel_path, content))

    sorted_findings = _sort_findings(all_findings)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    score, grade = calculate_score(sorted_findings)

    return AuditReport(
        target=display_target or str(target),
        score=score,
        grade=grade,
        scan_duration_ms=round(elapsed_ms, 2),
        files_scanned=len(files),
        findings=sorted_findings,
    )
