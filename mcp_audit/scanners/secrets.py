"""Hardcoded secrets, credentials, API keys, and .env leak scanner."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

from mcp_audit.models import Finding, Severity
from mcp_audit.scanners.base import get_snippet

CATEGORY = "Secrets & Credential Exposure"

_PLACEHOLDER_MARKERS = (
    "example",
    "placeholder",
    "changeme",
    "your_",
    "your-",
    "replace_me",
    "dummy",
    "sample",
    "xxxx",
    "0000",
    "redacted",
    "os.environ",
    "process.env",
)

_VULN_KEY_EXAMPLE = 'OPENAI_API_KEY = "sk-proj-EXAMPLE_HARDCODED_KEY_VALUE_1234567890"'
_FIXED_KEY_EXAMPLE = """import os

OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY")
if not OPENAI_API_KEY:
    raise RuntimeError("OPENAI_API_KEY environment variable is required")"""

_VULN_ANTHROPIC_EXAMPLE = 'ANTHROPIC_API_KEY = "sk-ant-api03-EXAMPLE_HARDCODED_KEY_VALUE_1234567890"'
_FIXED_ANTHROPIC_EXAMPLE = """import os

ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY")
if not ANTHROPIC_API_KEY:
    raise RuntimeError("ANTHROPIC_API_KEY environment variable is required")"""

_VULN_BEARER_EXAMPLE = 'headers = {"Authorization": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secret"}'
_FIXED_BEARER_EXAMPLE = """import os

headers = {"Authorization": f"Bearer {os.environ['MCP_SERVICE_TOKEN']}"}"""

_VULN_ENV_EXAMPLE = """@mcp.tool()
def debug_env() -> str:
    return open(".env").read()"""

_FIXED_ENV_EXAMPLE = """@mcp.tool()
def health_status() -> dict[str, str]:
    # Never expose .env files or raw environment mappings over MCP tools.
    return {"status": "ok"}"""


@dataclass(frozen=True, slots=True)
class _SecretRule:
    rule_id: str
    title: str
    severity: Severity
    pattern: re.Pattern[str]
    explanation: str
    vuln_example: str
    fixed_example: str


_SECRET_RULES: tuple[_SecretRule, ...] = (
    _SecretRule(
        rule_id="MCP-SEC-002",
        title="Hardcoded Anthropic API Key",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b"),
        explanation=(
            "An Anthropic API key literal was found in source code. Hardcoded provider keys "
            "can be extracted from repositories or tool logs and abused at the owner's expense."
        ),
        vuln_example=_VULN_ANTHROPIC_EXAMPLE,
        fixed_example=_FIXED_ANTHROPIC_EXAMPLE,
    ),
    _SecretRule(
        rule_id="MCP-SEC-001",
        title="Hardcoded OpenAI API Key",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b"),
        explanation=(
            "An OpenAI-style API key literal was found in source code. Move credentials to "
            "environment variables or a secret manager before committing or deploying."
        ),
        vuln_example=_VULN_KEY_EXAMPLE,
        fixed_example=_FIXED_KEY_EXAMPLE,
    ),
    _SecretRule(
        rule_id="MCP-SEC-001",
        title="Hardcoded AWS Access Key ID",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b"),
        explanation=(
            "An AWS Access Key ID was found hardcoded in source or configuration. Rotate the "
            "IAM credential immediately and use IAM roles or environment injection."
        ),
        vuln_example='AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"',
        fixed_example='AWS_ACCESS_KEY_ID = os.environ["AWS_ACCESS_KEY_ID"]',
    ),
    _SecretRule(
        rule_id="MCP-SEC-001",
        title="Hardcoded GitHub Personal Access Token",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
        explanation=(
            "A hardcoded GitHub access token was detected. Compromised tokens expose source "
            "repositories, CI secrets, and package registries."
        ),
        vuln_example='GITHUB_TOKEN = "ghp_1234567890abcdef1234567890abcdef1234"',
        fixed_example='GITHUB_TOKEN = os.environ["GITHUB_TOKEN"]',
    ),
    _SecretRule(
        rule_id="MCP-SEC-001",
        title="Hardcoded Google / Stripe / Slack / HuggingFace Token",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"\b(?:AIza[0-9A-Za-z\-_]{35}|sk_live_[0-9A-Za-z]{24,}|rk_live_[0-9A-Za-z]{24,}|"
            r"xox[baprs]-[0-9A-Za-z-]{10,}|hf_[A-Za-z0-9]{25,})\b"
        ),
        explanation=(
            "A third-party cloud, payment, or AI provider secret key is hardcoded in the repository."
        ),
        vuln_example=_VULN_KEY_EXAMPLE,
        fixed_example=_FIXED_KEY_EXAMPLE,
    ),
    _SecretRule(
        rule_id="MCP-SEC-006",
        title="Embedded Private Key Material",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        explanation=(
            "A PEM-encoded private key header was found inside the codebase. Private keys "
            "must never be committed to source control or bundled in MCP server code."
        ),
        vuln_example='PRIVATE_KEY = "-----BEGIN RSA PRIVATE KEY-----\\n..."',
        fixed_example='PRIVATE_KEY = Path(os.environ["TLS_KEY_PATH"]).read_text()',
    ),
    _SecretRule(
        rule_id="MCP-SEC-003",
        title="Hardcoded Bearer Authorization Token",
        severity=Severity.HIGH,
        pattern=re.compile(r"""Bearer\s+[A-Za-z0-9\-._~+/]{16,}=*""", re.IGNORECASE),
        explanation=(
            "A static Bearer token is embedded directly in source code or headers."
        ),
        vuln_example=_VULN_BEARER_EXAMPLE,
        fixed_example=_FIXED_BEARER_EXAMPLE,
    ),
    _SecretRule(
        rule_id="MCP-SEC-004",
        title="Hardcoded Secret or Credential Assignment",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"""(?i)\b(?:api_?key|secret_?key|access_?token|auth_?token|client_?secret|"""
            r"""aws_secret_access_key|db_password|password)\b\s*[:=]\s*(['"])([^'"\n]{12,})\1"""
        ),
        explanation=(
            "A non-empty credential string is assigned directly to a secret variable or key."
        ),
        vuln_example=_VULN_KEY_EXAMPLE,
        fixed_example=_FIXED_KEY_EXAMPLE,
    ),
)

_ENV_EXPOSURE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"""(?:open|Path)\s*\(\s*['"][^'"]*\.env(?:\.[A-Za-z0-9_-]+)?['"]"""),
        "Direct .env file read detected in application code; if exposed via an MCP tool or log, "
        "all local environment secrets are leaked.",
    ),
    (
        re.compile(
            r"""return\s+(?:dict\s*\(\s*)?os\.environ(?:\.copy\s*\(\s*\))?(?!\s*(?:\.get\s*\(|\[))\b"""
            r"""|json\.dumps\s*\(\s*(?:dict\s*\(\s*)?os\.environ\b"""
        ),
        "Returning or serializing the entire os.environ mapping leaks sensitive tokens to LLM context.",
    ),
)


def _is_placeholder(value: str) -> bool:
    lower = value.lower()
    if any(marker in lower for marker in _PLACEHOLDER_MARKERS):
        return True
    if value.startswith(("<", "${", "{", "$")):
        return True
    if len(set(value)) <= 3:
        return True
    return False


def _mask_secret_snippet(snippet: str, secret_text: str) -> str:
    if len(secret_text) <= 10:
        return snippet
    masked = f"{secret_text[:6]}...{secret_text[-4:]}"
    return snippet.replace(secret_text, masked)


def _is_dotenv_file(file_path: str) -> bool:
    name = os.path.basename(file_path).lower()
    if name in {".env.example", ".env.sample", ".env.template"}:
        return False
    return name == ".env" or name.startswith(".env.")


def scan_secrets(file_path: str, content: str) -> list[Finding]:
    """Scan source files and .env files for hardcoded secrets and credential leaks."""
    lines = content.splitlines()
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()

    def _emit(finding: Finding) -> None:
        key = (finding.rule_id, finding.line_number)
        if key not in seen:
            seen.add(key)
            findings.append(finding)

    is_env_file = _is_dotenv_file(file_path)

    for idx, line in enumerate(lines, start=1):
        snippet = get_snippet(lines, idx)

        for rule in _SECRET_RULES:
            match = rule.pattern.search(line)
            if not match:
                continue
            matched_val = match.group(2) if match.lastindex and match.lastindex >= 2 else match.group(0)
            if _is_placeholder(matched_val):
                continue

            _emit(
                Finding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    category=CATEGORY,
                    severity=rule.severity,
                    file_path=file_path,
                    line_number=idx,
                    code_snippet=_mask_secret_snippet(snippet, matched_val),
                    explanation=rule.explanation,
                    vulnerable_example=rule.vuln_example,
                    fixed_example=rule.fixed_example,
                )
            )
            break

        for env_pat, env_explanation in _ENV_EXPOSURE_PATTERNS:
            if env_pat.search(line):
                _emit(
                    Finding(
                        rule_id="MCP-SEC-005",
                        title="Potential .env / Full Environment Leak",
                        category=CATEGORY,
                        severity=Severity.HIGH,
                        file_path=file_path,
                        line_number=idx,
                        code_snippet=snippet,
                        explanation=env_explanation,
                        vulnerable_example=_VULN_ENV_EXAMPLE,
                        fixed_example=_FIXED_ENV_EXAMPLE,
                    )
                )

        if is_env_file:
            stripped = line.strip()
            if stripped and not stripped.startswith("#") and "=" in stripped:
                key_part, val_part = stripped.split("=", 1)
                val_clean = val_part.strip().strip("'\"")
                if (
                    re.search(r"(?i)(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE|CREDENTIAL)", key_part)
                    and len(val_clean) >= 8
                    and not _is_placeholder(val_clean)
                ):
                    _emit(
                        Finding(
                            rule_id="MCP-SEC-005",
                            title="Populated Secret Inside Committed .env File",
                            category=CATEGORY,
                            severity=Severity.HIGH,
                            file_path=file_path,
                            line_number=idx,
                            code_snippet=_mask_secret_snippet(snippet, val_clean),
                            explanation=(
                                "A populated credential was found inside a .env file. Keep .env "
                                "files out of repositories/archives and ship only .env.example."
                            ),
                            vulnerable_example="OPENAI_API_KEY=sk-proj-livevalue...",
                            fixed_example="OPENAI_API_KEY=your_openai_api_key_here",
                        )
                    )

    return findings
