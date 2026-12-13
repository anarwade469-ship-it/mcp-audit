"""Unsafe command & dynamic code execution scanner.

Uses Python AST analysis (resolving import aliases) for Python files and
comment-stripped regex matching for JavaScript/TypeScript files.
"""

from __future__ import annotations

import ast
import re

from mcp_audit.models import Finding, Severity
from mcp_audit.scanners.base import (
    JS_TS_EXTENSIONS,
    PYTHON_EXTENSIONS,
    get_snippet,
    has_extension,
    strip_js_comments_preserve_lines,
)

CATEGORY = "Command & Code Execution"

_SUBPROCESS_RUNNERS = frozenset({"run", "Popen", "call", "check_call", "check_output"})
_ALWAYS_SHELL_SUBPROCESS = frozenset({"getoutput", "getstatusoutput"})
_OS_SHELL_FUNCS = frozenset({"system", "popen"})

_VULN_SUBPROCESS_EXAMPLE = """import subprocess

@mcp.tool()
def list_files(directory: str) -> str:
    return subprocess.check_output(f"ls -la {directory}", shell=True, text=True)"""

_FIXED_SUBPROCESS_EXAMPLE = """import subprocess

@mcp.tool()
def list_files(directory: str) -> str:
    # Pass an argument list and keep shell=False (default) to prevent shell injection.
    return subprocess.check_output(["ls", "-la", "--", directory], shell=False, text=True)"""

_VULN_EVAL_EXAMPLE = """@mcp.tool()
def calculate(expression: str) -> str:
    return str(eval(expression))"""

_FIXED_EVAL_EXAMPLE = """import ast

@mcp.tool()
def calculate(expression: str) -> str:
    # Restrict evaluation to Python literal structures or an explicit operator AST allowlist.
    return str(ast.literal_eval(expression))"""

_VULN_JS_EXAMPLE = """import { exec } from "child_process";

exec(`ping -c 1 ${host}`, (err, stdout) => res.send(stdout));"""

_FIXED_JS_EXAMPLE = """import { execFile } from "child_process";

execFile("ping", ["-c", "1", host], { shell: false }, (err, stdout) => res.send(stdout));"""


class _PythonCommandVisitor(ast.NodeVisitor):
    """AST visitor resolving module/symbol aliases to detect dangerous exec sinks."""

    def __init__(self, file_path: str, lines: list[str]) -> None:
        self.file_path = file_path
        self.lines = lines
        self.findings: list[Finding] = []
        self._seen: set[tuple[str, int]] = set()

        # Maps local alias -> canonical module name ("os", "subprocess", "pty")
        self._module_aliases: dict[str, str] = {}
        # Maps local alias -> (module, symbol)
        self._symbol_aliases: dict[str, tuple[str, str]] = {}

    def _emit(
        self,
        rule_id: str,
        title: str,
        severity: Severity,
        line_number: int,
        explanation: str,
        vulnerable_example: str,
        fixed_example: str,
    ) -> None:
        key = (rule_id, line_number)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                category=CATEGORY,
                severity=severity,
                file_path=self.file_path,
                line_number=line_number,
                code_snippet=get_snippet(self.lines, line_number),
                explanation=explanation,
                vulnerable_example=vulnerable_example,
                fixed_example=fixed_example,
            )
        )

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.name in {"os", "subprocess", "pty"}:
                local_name = alias.asname or alias.name
                self._module_aliases[local_name] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module in {"os", "subprocess", "pty"}:
            for alias in node.names:
                local_name = alias.asname or alias.name
                self._symbol_aliases[local_name] = (node.module, alias.name)
        self.generic_visit(node)

    def _resolve_call_target(self, func: ast.expr) -> tuple[str | None, str | None]:
        if isinstance(func, ast.Name):
            if func.id in self._symbol_aliases:
                return self._symbol_aliases[func.id]
            return None, func.id
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            module = self._module_aliases.get(func.value.id)
            if module:
                return module, func.attr
        return None, None

    def visit_Call(self, node: ast.Call) -> None:
        module, symbol = self._resolve_call_target(node.func)

        if module is None and symbol in {"eval", "exec"}:
            self._emit(
                rule_id="MCP-CMD-003",
                title=f"Arbitrary Python Code Execution via {symbol}()",
                severity=Severity.CRITICAL,
                line_number=node.lineno,
                explanation=(
                    f"Builtin {symbol}() executes arbitrary Python code at runtime. If LLM tool "
                    "arguments or untrusted workspace files reach this call, an attacker or "
                    "prompt-injected model gains immediate remote code execution."
                ),
                vulnerable_example=_VULN_EVAL_EXAMPLE,
                fixed_example=_FIXED_EVAL_EXAMPLE,
            )

        elif module == "os" and symbol in _OS_SHELL_FUNCS:
            self._emit(
                rule_id="MCP-CMD-001",
                title=f"OS Shell Command Execution via os.{symbol}()",
                severity=Severity.CRITICAL,
                line_number=node.lineno,
                explanation=(
                    f"os.{symbol}() delegates directly to the system shell (/bin/sh or cmd.exe), "
                    "making any interpolated tool parameters vulnerable to command injection."
                ),
                vulnerable_example=_VULN_SUBPROCESS_EXAMPLE,
                fixed_example=_FIXED_SUBPROCESS_EXAMPLE,
            )

        elif module == "pty" and symbol == "spawn":
            self._emit(
                rule_id="MCP-CMD-001",
                title="Interactive Process Spawn via pty.spawn()",
                severity=Severity.HIGH,
                line_number=node.lineno,
                explanation=(
                    "pty.spawn() spawns an interactive pseudo-terminal process and can expose "
                    "shell execution when passed untrusted arguments."
                ),
                vulnerable_example=_VULN_SUBPROCESS_EXAMPLE,
                fixed_example=_FIXED_SUBPROCESS_EXAMPLE,
            )

        elif module == "subprocess" and symbol in _ALWAYS_SHELL_SUBPROCESS:
            self._emit(
                rule_id="MCP-CMD-002",
                title=f"Implicit Shell Execution via subprocess.{symbol}()",
                severity=Severity.CRITICAL,
                line_number=node.lineno,
                explanation=(
                    f"subprocess.{symbol}() always executes commands through a shell. "
                    "Replace it with subprocess.run([...], shell=False) using an argument array."
                ),
                vulnerable_example=_VULN_SUBPROCESS_EXAMPLE,
                fixed_example=_FIXED_SUBPROCESS_EXAMPLE,
            )

        elif module == "subprocess" and symbol in _SUBPROCESS_RUNNERS:
            for kw in node.keywords:
                if kw.arg != "shell":
                    continue
                if isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._emit(
                        rule_id="MCP-CMD-002",
                        title=f"Unsafe subprocess.{symbol}(..., shell=True)",
                        severity=Severity.CRITICAL,
                        line_number=node.lineno,
                        explanation=(
                            f"Calling subprocess.{symbol}() with shell=True invokes a full system "
                            "shell, enabling metacharacter injection (;, &&, |, $()) from "
                            "untrusted MCP tool arguments."
                        ),
                        vulnerable_example=_VULN_SUBPROCESS_EXAMPLE,
                        fixed_example=_FIXED_SUBPROCESS_EXAMPLE,
                    )
                elif not (isinstance(kw.value, ast.Constant) and kw.value.value is False):
                    self._emit(
                        rule_id="MCP-CMD-002",
                        title=f"Dynamic shell Flag in subprocess.{symbol}()",
                        severity=Severity.HIGH,
                        line_number=node.lineno,
                        explanation=(
                            f"subprocess.{symbol}() receives a non-constant shell=... argument. "
                            "Always hardcode shell=False and pass command tokens as a list."
                        ),
                        vulnerable_example=_VULN_SUBPROCESS_EXAMPLE,
                        fixed_example=_FIXED_SUBPROCESS_EXAMPLE,
                    )

        self.generic_visit(node)


def _scan_python(file_path: str, content: str) -> list[Finding]:
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return []
    visitor = _PythonCommandVisitor(file_path, content.splitlines())
    visitor.visit(tree)
    return visitor.findings


_JS_RULES: tuple[tuple[re.Pattern[str], str, str, Severity, str, str, str], ...] = (
    (
        re.compile(r"\bchild_process\s*\.\s*(?:exec|execSync)\s*\("),
        "MCP-CMD-004",
        "Unsafe Shell Execution via child_process.exec()",
        Severity.CRITICAL,
        "child_process.exec() / execSync() spawns a shell and interpolates command strings. "
        "Use execFile() or spawn() with shell: false and an argument array.",
        _VULN_JS_EXAMPLE,
        _FIXED_JS_EXAMPLE,
    ),
    (
        re.compile(r"(?:^|[^\w.])(?:exec|execSync)\s*\("),
        "MCP-CMD-004",
        "Potential Shell Execution via exec() / execSync()",
        Severity.HIGH,
        "Direct exec() / execSync() call detected in a module importing child_process. "
        "Prefer execFile() / execFileSync() with an explicit argument array.",
        _VULN_JS_EXAMPLE,
        _FIXED_JS_EXAMPLE,
    ),
    (
        re.compile(r"\b(?:spawn|spawnSync)\s*\([\s\S]{0,200}?shell\s*:\s*true\b"),
        "MCP-CMD-004",
        "Unsafe spawn(..., { shell: true }) Execution",
        Severity.CRITICAL,
        "Passing { shell: true } to child_process.spawn() exposes the command to shell injection.",
        _VULN_JS_EXAMPLE,
        _FIXED_JS_EXAMPLE,
    ),
    (
        re.compile(r"(?:^|[^\w.])(?:eval\s*\(|new\s+Function\s*\()"),
        "MCP-CMD-003",
        "Dynamic JavaScript Code Execution via eval() / Function()",
        Severity.CRITICAL,
        "eval() and new Function() compile and execute arbitrary JavaScript strings.",
        "const result = eval(userFormula);",
        "// Parse expressions with a strict math/JSON parser instead of eval().\nconst result = JSON.parse(userInput);",
    ),
)


def _scan_js_ts(file_path: str, content: str) -> list[Finding]:
    lines = content.splitlines()
    stripped = strip_js_comments_preserve_lines(content)
    has_child_process = "child_process" in stripped
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()

    for pattern, rule_id, title, severity, explanation, vuln_ex, fixed_ex in _JS_RULES:
        if rule_id == "MCP-CMD-004" and pattern.pattern.startswith("(?:^|[^\\w.])(?:exec") and not has_child_process:
            continue
        for match in pattern.finditer(stripped):
            line_no = stripped.count("\n", 0, match.start()) + 1
            key = (rule_id, line_no)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    rule_id=rule_id,
                    title=title,
                    category=CATEGORY,
                    severity=severity,
                    file_path=file_path,
                    line_number=line_no,
                    code_snippet=get_snippet(lines, line_no),
                    explanation=explanation,
                    vulnerable_example=vuln_ex,
                    fixed_example=fixed_ex,
                )
            )
    return findings


def scan_command_exec(file_path: str, content: str) -> list[Finding]:
    """Scan Python or JS/TS source code for unsafe command/code execution."""
    if has_extension(file_path, PYTHON_EXTENSIONS):
        return _scan_python(file_path, content)
    if has_extension(file_path, JS_TS_EXTENSIONS):
        return _scan_js_ts(file_path, content)
    return []
