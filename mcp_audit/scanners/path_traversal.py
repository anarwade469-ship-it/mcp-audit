"""Path traversal & unsanitized filesystem access scanner.

Uses Python AST analysis to trace unvalidated file path construction and I/O
calls without canonicalization + root-directory boundary checks, plus regex checks
for Node.js `fs.readFile` / `fs.writeFile` flows.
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

CATEGORY = "Path Traversal"

_PATH_IO_METHODS = frozenset(
    {"read_text", "read_bytes", "write_text", "write_bytes", "open", "unlink", "rmdir"}
)
_CANONICAL_FUNCS = frozenset({"resolve", "realpath", "abspath"})
_SAFE_BASE_NAMES = frozenset({"__file__", "Path", "os"})
_MCP_TOOL_DECORATOR_ATTRS = frozenset(
    {"tool", "call_tool", "resource", "read_resource", "prompt", "get_prompt"}
)
_MCP_TOOL_DECORATOR_NAMES = frozenset({"tool", "mcp_tool"})
_TEMPFILE_DIR_FUNCS = frozenset({"mkdtemp", "TemporaryDirectory"})

_VULN_PYTHON_EXAMPLE = """@mcp.tool()
def read_note(filename: str) -> str:
    path = os.path.join(BASE_DIR, filename)
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()"""

_FIXED_PYTHON_EXAMPLE = """from pathlib import Path

BASE_DIR = Path("/srv/mcp/notes").resolve()

@mcp.tool()
def read_note(filename: str) -> str:
    candidate = (BASE_DIR / filename).resolve()
    if not candidate.is_relative_to(BASE_DIR):
        raise ValueError("Access denied: path escapes sandbox directory")
    return candidate.read_text(encoding="utf-8")"""

_VULN_JS_EXAMPLE = """import fs from "fs";
import path from "path";

export function readDoc(name) {
  return fs.readFileSync(path.join(BASE_DIR, name), "utf8");
}"""

_FIXED_JS_EXAMPLE = """import fs from "fs";
import path from "path";

export function readDoc(name) {
  const root = path.resolve(BASE_DIR);
  const target = path.resolve(root, name);
  if (target !== root && !target.startsWith(root + path.sep)) {
    throw new Error("Path traversal blocked");
  }
  return fs.readFileSync(target, "utf8");
}"""


def _is_constant_safe_path(node: ast.expr) -> bool:
    """Return True if expression is a static literal without parent traversal."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return ".." not in node.value.split("/") and ".." not in node.value.split("\\")
    return False


def _all_trailing_segments_constant_safe(call: ast.Call) -> bool:
    """Return True for Path(base, 'lit', ...) or os.path.join(base, 'lit', ...)."""
    return len(call.args) >= 2 and all(
        _is_constant_safe_path(arg) for arg in call.args[1:]
    )


def _only_static_path_base(node: ast.expr) -> bool:
    """Return True for idioms like Path(__file__).resolve().parent / 'static'."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return _is_constant_safe_path(node)
    if isinstance(node, ast.Name) and node.id in _SAFE_BASE_NAMES:
        return True
    if isinstance(node, ast.Attribute):
        return _only_static_path_base(node.value)
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Name) and func.id == "Path":
            return all(_only_static_path_base(arg) for arg in node.args)
        if isinstance(func, ast.Attribute) and func.attr in {"resolve", "cwd", "home"}:
            return _only_static_path_base(func.value)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return _only_static_path_base(node.left) and _only_static_path_base(node.right)
    return False


def _scope_has_boundary_check(nodes: list[ast.stmt]) -> bool:
    """Detect canonicalization + root-containment verification inside a statement list."""
    has_is_relative_to = False
    has_commonpath = False
    has_canonicalize = False
    has_startswith = False

    wrapper = ast.Module(body=nodes, type_ignores=[])
    for node in ast.walk(wrapper):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute):
                if func.attr == "is_relative_to":
                    has_is_relative_to = True
                elif func.attr in _CANONICAL_FUNCS:
                    has_canonicalize = True
                elif func.attr == "startswith":
                    has_startswith = True
            elif isinstance(func, ast.Name):
                if func.id == "commonpath":
                    has_commonpath = True
                elif func.id in _CANONICAL_FUNCS:
                    has_canonicalize = True
            if (
                isinstance(func, ast.Attribute)
                and func.attr == "commonpath"
                and isinstance(func.value, ast.Attribute)
            ):
                has_commonpath = True
            if (
                isinstance(func, ast.Attribute)
                and func.attr == "commonpath"
                and isinstance(func.value, ast.Name)
            ):
                has_commonpath = True

    return has_is_relative_to or has_commonpath or (has_canonicalize and has_startswith)


def _is_mcp_tool_function(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Return True if the function is decorated as an MCP tool/resource/prompt handler."""
    for dec in fn.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, ast.Attribute) and target.attr in _MCP_TOOL_DECORATOR_ATTRS:
            return True
        if isinstance(target, ast.Name) and target.id in _MCP_TOOL_DECORATOR_NAMES:
            return True
    return False


def _get_param_names(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    names = {arg.arg for arg in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs}
    if fn.args.vararg:
        names.add(fn.args.vararg.arg)
    if fn.args.kwarg:
        names.add(fn.args.kwarg.arg)
    names.discard("self")
    names.discard("cls")
    return names


class _ScopeScanner:
    """Analyzes a single function or module scope for unsanitized path operations."""

    def __init__(
        self,
        file_path: str,
        lines: list[str],
        param_names: set[str],
        validated_helpers: set[str],
        path_aliases: set[str],
        os_aliases: set[str],
        os_path_aliases: set[str],
        join_aliases: set[str],
        *,
        tempfile_aliases: set[str] | None = None,
        mkdtemp_aliases: set[str] | None = None,
        tempdir_cls_aliases: set[str] | None = None,
        initial_temp_dirs: set[str] | None = None,
        is_tool_handler: bool = False,
    ) -> None:
        self.file_path = file_path
        self.lines = lines
        self.param_names = param_names
        self.validated_helpers = validated_helpers
        self.path_aliases = path_aliases
        self.os_aliases = os_aliases
        self.os_path_aliases = os_path_aliases
        self.join_aliases = join_aliases
        self.tempfile_aliases = tempfile_aliases or set()
        self.mkdtemp_aliases = mkdtemp_aliases or set()
        self.tempdir_cls_aliases = tempdir_cls_aliases or set()
        self.is_tool_handler = is_tool_handler

        self.temp_dir_vars: set[str] = set(initial_temp_dirs or set()) - param_names
        self.tainted_vars: set[str] = set(param_names)
        self.validated_vars: set[str] = set()
        self.findings: list[Finding] = []
        self._seen: dict[tuple[str, int], int] = {}

    def _emit(
        self,
        rule_id: str,
        title: str,
        line_no: int,
        explanation: str,
        severity: Severity = Severity.HIGH,
    ) -> None:
        key = (rule_id, line_no)
        finding = Finding(
            rule_id=rule_id,
            title=title,
            category=CATEGORY,
            severity=severity,
            file_path=self.file_path,
            line_number=line_no,
            code_snippet=get_snippet(self.lines, line_no),
            explanation=explanation,
            vulnerable_example=_VULN_PYTHON_EXAMPLE,
            fixed_example=_FIXED_PYTHON_EXAMPLE,
        )
        if key in self._seen:
            existing_idx = self._seen[key]
            if severity.rank < self.findings[existing_idx].severity.rank:
                self.findings[existing_idx] = finding
            return
        self._seen[key] = len(self.findings)
        self.findings.append(finding)

    def _is_os_path_join(self, call: ast.Call) -> bool:
        func = call.func
        if isinstance(func, ast.Name) and func.id in self.join_aliases:
            return True
        if isinstance(func, ast.Attribute) and func.attr == "join":
            if isinstance(func.value, ast.Name) and func.value.id in self.os_path_aliases:
                return True
            if (
                isinstance(func.value, ast.Attribute)
                and func.value.attr == "path"
                and isinstance(func.value.value, ast.Name)
                and func.value.value.id in self.os_aliases
            ):
                return True
        return False

    def _is_path_constructor(self, call: ast.Call) -> bool:
        func = call.func
        if isinstance(func, ast.Name) and func.id in self.path_aliases:
            return True
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "Path"
            and isinstance(func.value, ast.Name)
            and func.value.id == "pathlib"
        ):
            return True
        return False

    def _expr_uses_validated_helper(self, expr: ast.expr) -> bool:
        if isinstance(expr, ast.Call):
            if isinstance(expr.func, ast.Name) and expr.func.id in self.validated_helpers:
                return True
            if isinstance(expr.func, ast.Attribute) and expr.func.attr in self.validated_helpers:
                return True
        return False

    def _is_tempfile_call(self, expr: ast.expr) -> bool:
        """Return True if expr creates a dedicated temp directory via tempfile."""
        if not isinstance(expr, ast.Call):
            return False
        func = expr.func
        if isinstance(func, ast.Attribute):
            return (
                isinstance(func.value, ast.Name)
                and func.value.id in self.tempfile_aliases
                and func.attr in _TEMPFILE_DIR_FUNCS
            )
        if isinstance(func, ast.Name):
            return func.id in self.mkdtemp_aliases or func.id in self.tempdir_cls_aliases
        return False

    def _is_temp_dir_expr(self, expr: ast.expr) -> bool:
        """Return True if expr resolves directly under a tempfile.mkdtemp/TemporaryDirectory root."""
        if self._is_tempfile_call(expr):
            return True
        if isinstance(expr, ast.Name):
            return expr.id in self.temp_dir_vars
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div):
            return self._is_temp_dir_expr(expr.left) and _is_constant_safe_path(expr.right)
        if isinstance(expr, ast.Call):
            if self._is_path_constructor(expr) or self._is_os_path_join(expr):
                return bool(expr.args) and self._is_temp_dir_expr(expr.args[0])
            if isinstance(expr.func, ast.Attribute) and expr.func.attr in {
                "resolve",
                "expanduser",
                "absolute",
                "joinpath",
            }:
                if expr.func.attr == "joinpath" and not all(
                    _is_constant_safe_path(arg) for arg in expr.args
                ):
                    return False
                return self._is_temp_dir_expr(expr.func.value)
        return False

    def _collect_temp_dir_vars(self, wrapper: ast.Module) -> None:
        """Track variables bound to tempfile.mkdtemp() / tempfile.TemporaryDirectory()."""
        changed = True
        while changed:
            changed = False
            for node in ast.walk(wrapper):
                if isinstance(node, (ast.With, ast.AsyncWith)):
                    for item in node.items:
                        if self._is_tempfile_call(item.context_expr) and isinstance(
                            item.optional_vars, ast.Name
                        ):
                            name = item.optional_vars.id
                            if name not in self.temp_dir_vars:
                                self.temp_dir_vars.add(name)
                                self.tainted_vars.discard(name)
                                changed = True
                elif (
                    isinstance(node, ast.Assign)
                    and len(node.targets) == 1
                    and isinstance(node.targets[0], ast.Name)
                    and self._is_temp_dir_expr(node.value)
                ):
                    name = node.targets[0].id
                    if name not in self.temp_dir_vars:
                        self.temp_dir_vars.add(name)
                        self.tainted_vars.discard(name)
                        changed = True
                elif (
                    isinstance(node, ast.AnnAssign)
                    and isinstance(node.target, ast.Name)
                    and node.value is not None
                    and self._is_temp_dir_expr(node.value)
                ):
                    name = node.target.id
                    if name not in self.temp_dir_vars:
                        self.temp_dir_vars.add(name)
                        self.tainted_vars.discard(name)
                        changed = True

    def _is_tainted_expr(self, expr: ast.expr) -> bool:
        if _is_constant_safe_path(expr) or _only_static_path_base(expr) or self._is_temp_dir_expr(expr):
            return False
        if isinstance(expr, ast.Name):
            if expr.id in self.validated_vars or expr.id in self.temp_dir_vars:
                return False
            return expr.id in self.tainted_vars
        if isinstance(expr, ast.JoinedStr):
            return True
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Div, ast.Mod)):
            return not _only_static_path_base(expr)
        if isinstance(expr, ast.Call):
            if self._expr_uses_validated_helper(expr):
                return False
            if self._is_os_path_join(expr) or self._is_path_constructor(expr):
                if _all_trailing_segments_constant_safe(expr):
                    return False
                return not _only_static_path_base(expr)
            if isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
                return True
        return False

    def _collect_expanduser_resolved_path_ids(self, wrapper: ast.Module) -> set[int]:
        """Identify Path(...) call nodes chained with .expanduser()/.resolve()."""
        path_ids: set[int] = set()
        for node in ast.walk(wrapper):
            if not isinstance(node, ast.Call):
                continue
            if not isinstance(node.func, ast.Attribute):
                continue
            if node.func.attr not in {"resolve", "expanduser"}:
                continue

            saw_expanduser = node.func.attr == "expanduser"
            cur: ast.expr = node.func.value
            while isinstance(cur, ast.Call) and isinstance(cur.func, ast.Attribute):
                if cur.func.attr == "expanduser":
                    saw_expanduser = True
                if cur.func.attr in {"resolve", "expanduser", "absolute"}:
                    cur = cur.func.value
                else:
                    break
            if saw_expanduser and isinstance(cur, ast.Call) and self._is_path_constructor(cur):
                path_ids.add(id(cur))
        return path_ids

    def _collect_io_context(self, wrapper: ast.Module) -> tuple[set[str], set[int]]:
        """Collect variable names and line numbers involved in open() or Path file I/O."""
        io_vars: set[str] = set()
        io_lines: set[int] = set()
        for node in ast.walk(wrapper):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if (
                (isinstance(func, ast.Name) and func.id == "open")
                or (
                    isinstance(func, ast.Attribute)
                    and func.attr == "open"
                    and isinstance(func.value, ast.Name)
                    and func.value.id == "io"
                )
            ) and node.args:
                io_lines.add(node.lineno)
                if isinstance(node.args[0], ast.Name):
                    io_vars.add(node.args[0].id)
            elif isinstance(func, ast.Attribute) and func.attr in _PATH_IO_METHODS:
                io_lines.add(node.lineno)
                if isinstance(func.value, ast.Name):
                    io_vars.add(func.value.id)
        return io_vars, io_lines

    def scan_statements(self, stmts: list[ast.stmt]) -> None:
        if _scope_has_boundary_check(stmts):
            return

        wrapper = ast.Module(body=stmts, type_ignores=[])
        self._collect_temp_dir_vars(wrapper)
        expanduser_path_ids = self._collect_expanduser_resolved_path_ids(wrapper)
        io_vars, io_lines = self._collect_io_context(wrapper)

        # Track taint and assigned Path variables across simple assignments.
        assigned_path_targets: dict[int, str] = {}
        for node in ast.walk(wrapper):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                target = node.targets[0].id
                if self._expr_uses_validated_helper(node.value):
                    self.validated_vars.add(target)
                    self.tainted_vars.discard(target)
                elif self._is_tainted_expr(node.value):
                    self.tainted_vars.add(target)
                if isinstance(node.value, ast.Call) and self._is_path_constructor(node.value):
                    assigned_path_targets[id(node.value)] = target
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value:
                target = node.target.id
                if self._expr_uses_validated_helper(node.value):
                    self.validated_vars.add(target)
                    self.tainted_vars.discard(target)
                elif self._is_tainted_expr(node.value):
                    self.tainted_vars.add(target)
                if isinstance(node.value, ast.Call) and self._is_path_constructor(node.value):
                    assigned_path_targets[id(node.value)] = target

        join_lines: set[int] = set()
        for node in ast.walk(wrapper):
            if not isinstance(node, ast.Call):
                continue

            if self._is_os_path_join(node):
                if self._is_temp_dir_expr(node) or _all_trailing_segments_constant_safe(node):
                    continue
                dynamic_args = [arg for arg in node.args[1:] if not _is_constant_safe_path(arg)]
                if dynamic_args:
                    join_lines.add(node.lineno)
                    self._emit(
                        "MCP-PATH-002",
                        "os.path.join() Without Root Boundary Check",
                        node.lineno,
                        "os.path.join() silently discards the base directory if an untrusted "
                        "argument starts with '/' or contains '../' traversal sequences. Resolve "
                        "the final path and verify containment with is_relative_to() or commonpath().",
                    )
                continue

            if self._is_path_constructor(node):
                if (
                    node.args
                    and not _only_static_path_base(node)
                    and not _all_trailing_segments_constant_safe(node)
                    and not self._is_temp_dir_expr(node)
                    and not (
                        len(node.args) == 1
                        and isinstance(node.args[0], ast.Call)
                        and (
                            self._is_os_path_join(node.args[0])
                            or self._is_path_constructor(node.args[0])
                        )
                        and (
                            self._is_temp_dir_expr(node.args[0])
                            or _all_trailing_segments_constant_safe(node.args[0])
                        )
                    )
                ):
                    if any(
                        isinstance(arg, (ast.Name, ast.JoinedStr, ast.BinOp, ast.Call))
                        and not _only_static_path_base(arg)
                        for arg in node.args
                    ):
                        target_var = assigned_path_targets.get(id(node))
                        used_in_io = (node.lineno in io_lines) or (
                            target_var is not None and target_var in io_vars
                        )
                        is_expanduser_chain = id(node) in expanduser_path_ids

                        # Outside MCP tool handlers and without direct file I/O, do not flag
                        # standard CLI/config `.expanduser().resolve()` canonicalization.
                        if is_expanduser_chain and not self.is_tool_handler and not used_in_io:
                            continue

                        sev = (
                            Severity.HIGH
                            if (self.is_tool_handler or used_in_io)
                            else Severity.LOW
                        )
                        self._emit(
                            "MCP-PATH-003",
                            "Unvalidated pathlib.Path() Construction",
                            node.lineno,
                            "Constructing pathlib.Path() from dynamic input without calling "
                            ".resolve().is_relative_to(ROOT) allows '../' or absolute-path escape "
                            "outside the intended workspace root.",
                            severity=sev,
                        )
                continue

            func = node.func
            if (
                (isinstance(func, ast.Name) and func.id == "open")
                or (
                    isinstance(func, ast.Attribute)
                    and func.attr == "open"
                    and isinstance(func.value, ast.Name)
                    and func.value.id == "io"
                )
            ) and node.args:
                arg0 = node.args[0]
                if (
                    node.lineno not in join_lines
                    and not _is_constant_safe_path(arg0)
                    and self._is_tainted_expr(arg0)
                ):
                    self._emit(
                        "MCP-PATH-001",
                        "Unsanitized File Path Passed to open()",
                        node.lineno,
                        "open() receives a file path derived without canonicalizing and "
                        "verifying that it remains inside an allowed root directory.",
                    )
                continue

            if isinstance(func, ast.Attribute) and func.attr in _PATH_IO_METHODS:
                receiver = func.value
                if (
                    not _only_static_path_base(receiver)
                    and not self._is_temp_dir_expr(receiver)
                    and self._is_tainted_expr(receiver)
                ):
                    self._emit(
                        "MCP-PATH-003",
                        f"Unvalidated Path.{func.attr}() Filesystem Access",
                        node.lineno,
                        f"Path.{func.attr}() is invoked on an unvalidated path expression without "
                        "a root-directory boundary check.",
                    )


def _scan_python(file_path: str, content: str) -> list[Finding]:
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return []

    lines = content.splitlines()
    path_aliases: set[str] = set()
    os_aliases: set[str] = set()
    os_path_aliases: set[str] = set()
    join_aliases: set[str] = set()
    tempfile_aliases: set[str] = set()
    mkdtemp_aliases: set[str] = set()
    tempdir_cls_aliases: set[str] = set()

    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "os":
                    os_aliases.add(alias.asname or "os")
                elif alias.name == "os.path":
                    os_path_aliases.add(alias.asname or "os.path")
                elif alias.name == "tempfile":
                    tempfile_aliases.add(alias.asname or "tempfile")
        elif isinstance(node, ast.ImportFrom):
            if node.module == "pathlib":
                for alias in node.names:
                    if alias.name == "Path":
                        path_aliases.add(alias.asname or "Path")
            elif node.module == "os":
                for alias in node.names:
                    if alias.name == "path":
                        os_path_aliases.add(alias.asname or "path")
            elif node.module == "os.path":
                for alias in node.names:
                    if alias.name == "join":
                        join_aliases.add(alias.asname or "join")
            elif node.module == "tempfile":
                for alias in node.names:
                    if alias.name == "mkdtemp":
                        mkdtemp_aliases.add(alias.asname or "mkdtemp")
                    elif alias.name == "TemporaryDirectory":
                        tempdir_cls_aliases.add(alias.asname or "TemporaryDirectory")

    validated_helpers: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if _scope_has_boundary_check(node.body):
                validated_helpers.add(node.name)

    findings: list[Finding] = []
    module_temp_dirs: set[str] = set()
    module_stmts = [
        stmt
        for stmt in tree.body
        if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    ]
    if module_stmts:
        mod_scanner = _ScopeScanner(
            file_path,
            lines,
            set(),
            validated_helpers,
            path_aliases,
            os_aliases,
            os_path_aliases,
            join_aliases,
            tempfile_aliases=tempfile_aliases,
            mkdtemp_aliases=mkdtemp_aliases,
            tempdir_cls_aliases=tempdir_cls_aliases,
        )
        mod_scanner.scan_statements(module_stmts)
        module_temp_dirs = mod_scanner.temp_dir_vars
        findings.extend(mod_scanner.findings)

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn_scanner = _ScopeScanner(
                file_path,
                lines,
                _get_param_names(node),
                validated_helpers,
                path_aliases,
                os_aliases,
                os_path_aliases,
                join_aliases,
                tempfile_aliases=tempfile_aliases,
                mkdtemp_aliases=mkdtemp_aliases,
                tempdir_cls_aliases=tempdir_cls_aliases,
                initial_temp_dirs=module_temp_dirs,
                is_tool_handler=_is_mcp_tool_function(node),
            )
            fn_scanner.scan_statements(node.body)
            findings.extend(fn_scanner.findings)

    deduped: dict[tuple[str, int], Finding] = {}
    for finding in findings:
        key = (finding.rule_id, finding.line_number)
        existing = deduped.get(key)
        if existing is None or finding.severity.rank < existing.severity.rank:
            deduped[key] = finding

    return list(deduped.values())


_JS_FS_CALL_RE = re.compile(
    r"\bfs\s*(?:\.\s*promises)?\s*\.\s*(readFile|readFileSync|writeFile|writeFileSync|"
    r"createReadStream|unlink|unlinkSync)\s*\(\s*([^,\)\n]+)"
)
_JS_BOUNDARY_RE = re.compile(
    r"path\s*\.\s*resolve[\s\S]*?(?:\.startsWith\s*\(|path\s*\.\s*relative\s*\()"
)
_JS_FD_ARG_FUNCS = frozenset({"readFile", "writeFile", "readFileSync", "writeFileSync"})
_JS_FD_IDENTIFIERS = frozenset({"fd", "fileDescriptor", "fileHandle"})


def _scan_js_ts(file_path: str, content: str) -> list[Finding]:
    lines = content.splitlines()
    stripped = strip_js_comments_preserve_lines(content)
    if _JS_BOUNDARY_RE.search(stripped):
        return []

    findings: list[Finding] = []
    seen_lines: set[int] = set()
    for match in _JS_FS_CALL_RE.finditer(stripped):
        func_name = match.group(1)
        arg = match.group(2).strip()
        if (arg.startswith(("'", '"')) and arg.endswith(("'", '"')) and ".." not in arg):
            continue
        if func_name in _JS_FD_ARG_FUNCS and arg in _JS_FD_IDENTIFIERS:
            continue
        line_no = stripped.count("\n", 0, match.start()) + 1
        if line_no in seen_lines:
            continue
        seen_lines.add(line_no)
        findings.append(
            Finding(
                rule_id="MCP-PATH-004",
                title=f"Unsanitized Path in fs.{match.group(1)}()",
                category=CATEGORY,
                severity=Severity.HIGH,
                file_path=file_path,
                line_number=line_no,
                code_snippet=get_snippet(lines, line_no),
                explanation=(
                    f"fs.{match.group(1)}() accesses a dynamic path without verifying that "
                    "path.resolve(root, input) starts with the canonical workspace root."
                ),
                vulnerable_example=_VULN_JS_EXAMPLE,
                fixed_example=_FIXED_JS_EXAMPLE,
            )
        )
    deduped: dict[tuple[str, int], Finding] = {}
    for finding in findings:
        key = (finding.rule_id, finding.line_number)
        existing = deduped.get(key)
        if existing is None or finding.severity.rank < existing.severity.rank:
            deduped[key] = finding

    return list(deduped.values())


def scan_path_traversal(file_path: str, content: str) -> list[Finding]:
    """Scan Python or JS/TS source files for unvalidated filesystem access."""
    if has_extension(file_path, PYTHON_EXTENSIONS):
        return _scan_python(file_path, content)
    if has_extension(file_path, JS_TS_EXTENSIONS):
        return _scan_js_ts(file_path, content)
    return []
