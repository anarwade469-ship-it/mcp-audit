"""Shared utilities for deterministic security scanners."""

from __future__ import annotations

import re

JS_TS_EXTENSIONS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
PYTHON_EXTENSIONS = frozenset({".py", ".pyw"})
CONFIG_EXTENSIONS = frozenset({".json", ".yaml", ".yml", ".toml"})

INVISIBLE_CHAR_NAMES: dict[int, str] = {
    0x00AD: "SOFT HYPHEN",
    0x034F: "COMBINING GRAPHEME JOINER",
    0x180E: "MONGOLIAN VOWEL SEPARATOR",
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
    0x200E: "LEFT-TO-RIGHT MARK",
    0x200F: "RIGHT-TO-LEFT MARK",
    0x202A: "LEFT-TO-RIGHT EMBEDDING",
    0x202B: "RIGHT-TO-LEFT EMBEDDING",
    0x202C: "POP DIRECTIONAL FORMATTING",
    0x202D: "LEFT-TO-RIGHT OVERRIDE",
    0x202E: "RIGHT-TO-LEFT OVERRIDE",
    0x2060: "WORD JOINER",
    0x2061: "FUNCTION APPLICATION",
    0x2062: "INVISIBLE TIMES",
    0x2063: "INVISIBLE SEPARATOR",
    0x2064: "INVISIBLE PLUS",
    0x2066: "LEFT-TO-RIGHT ISOLATE",
    0x2067: "RIGHT-TO-LEFT ISOLATE",
    0x2068: "FIRST STRONG ISOLATE",
    0x2069: "POP DIRECTIONAL ISOLATE",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE (BOM)",
}


def has_extension(file_path: str, extensions: frozenset[str]) -> bool:
    """Return True if the lowercased file path ends with one of extensions."""
    lower = file_path.lower()
    return any(lower.endswith(ext) for ext in extensions)


def is_invisible_or_bidi(codepoint: int, *, allow_leading_bom: bool = False) -> bool:
    """Return True if codepoint is a dangerous invisible, bidi, or tag character."""
    if allow_leading_bom and codepoint == 0xFEFF:
        return False
    if codepoint in INVISIBLE_CHAR_NAMES:
        return True
    return 0xE0001 <= codepoint <= 0xE007F


def visualize_invisible_chars(text: str) -> str:
    """Replace invisible, bidi, and tag Unicode characters with explicit markers."""
    rendered: list[str] = []
    for ch in text:
        cp = ord(ch)
        if cp in INVISIBLE_CHAR_NAMES or (0xE0001 <= cp <= 0xE007F):
            rendered.append(f"[U+{cp:04X}]")
        else:
            rendered.append(ch)
    return "".join(rendered)


def get_snippet(lines: list[str], line_number: int, max_len: int = 160) -> str:
    """Extract a concise, single-line snippet for a 1-based line number."""
    if not lines or line_number < 1 or line_number > len(lines):
        return ""
    raw = lines[line_number - 1].strip()
    visualized = visualize_invisible_chars(raw)
    if len(visualized) <= max_len:
        return visualized
    return visualized[: max_len - 3] + "..."


def strip_js_comments_preserve_lines(source: str) -> str:
    """Strip JS/TS // and /* */ comments while preserving newline line numbers."""
    pattern = re.compile(
        r"""
        (?P<str>'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`)
        |(?P<line_comment>//[^\n]*)
        |(?P<block_comment>/\*[\s\S]*?\*/)
        """,
        re.VERBOSE,
    )

    def _replace(match: re.Match[str]) -> str:
        if match.group("str") is not None:
            return match.group("str")
        comment = match.group(0)
        return "".join("\n" if ch == "\n" else " " for ch in comment)

    return pattern.sub(_replace, source)
