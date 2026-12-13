"""Safe public GitHub repository zipball fetcher with strict SSRF, OOM, and zip-bomb guards."""

from __future__ import annotations

import io
import ipaddress
import os
import re
import shutil
import stat
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from mcp_audit.engine import (
    DEFAULT_SKIPPED_DIRS,
    IGNORED_DIRS,
    is_scannable_file,
    is_test_file,
    scan_path,
)
from mcp_audit.models import AuditReport

MAX_ZIP_BYTES = 20 * 1024 * 1024  # 20 MiB download cap
MAX_UNCOMPRESSED_BYTES = 40 * 1024 * 1024  # 40 MiB extracted cap (512 MB RAM safety)
MAX_ARCHIVE_FILES = 2500
MAX_TOTAL_ARCHIVE_ENTRIES = 25000
REQUEST_TIMEOUT_SECONDS = 15

_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_REF_RE = re.compile(r"^[A-Za-z0-9_./-]{1,120}$")
_ALLOWED_HOSTS = frozenset(
    {
        "github.com",
        "api.github.com",
        "codeload.github.com",
    }
)


class GitHubFetchError(ValueError):
    """Raised when a GitHub repository URL is invalid or cannot be fetched safely."""


class _ArchiveNotFoundError(GitHubFetchError):
    """Internal marker raised when a candidate archive URL returns HTTP 404."""


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


class _SafeGitHubRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Ensure redirects only ever target trusted GitHub HTTPS download hosts."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlparse(newurl)
        host = (parsed.hostname or "").lower()
        if (
            parsed.scheme != "https"
            or parsed.port is not None
            or parsed.username is not None
            or parsed.password is not None
            or _is_ip_literal(host)
            or host not in _ALLOWED_HOSTS
        ):
            raise GitHubFetchError(f"Blocked untrusted redirect target: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def parse_github_repo_url(url: str) -> tuple[str, str, str | None, str]:
    """Parse and strictly validate a public https://github.com/owner/repo URL.

    Rejects non-HTTPS schemes, userinfo spoofing, custom ports, IP literals,
    localhost, query strings, and non-GitHub hosts.
    """
    raw = url.strip()
    if not raw or any(ch.isspace() for ch in raw):
        raise GitHubFetchError("GitHub URL cannot be empty or contain whitespace.")

    parsed = urllib.parse.urlparse(raw)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https":
        raise GitHubFetchError("Only https://github.com/<owner>/<repo> URLs are supported.")
    if (
        parsed.username is not None
        or parsed.password is not None
        or parsed.port is not None
        or parsed.netloc.lower() != "github.com"
        or _is_ip_literal(host)
    ):
        raise GitHubFetchError("URL host must strictly be https://github.com.")
    if parsed.query or parsed.fragment:
        raise GitHubFetchError("Query parameters and fragments are not allowed in repository URLs.")

    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        raise GitHubFetchError("GitHub URL must include both owner and repository name.")

    owner = parts[0]
    repo = parts[1][:-4] if parts[1].endswith(".git") else parts[1]
    if (
        not _OWNER_RE.match(owner)
        or not _REPO_RE.match(repo)
        or repo in {".", ".."}
    ):
        raise GitHubFetchError("Invalid GitHub owner or repository name.")

    ref: str | None = None
    if len(parts) == 2:
        pass
    elif len(parts) >= 4 and parts[2] == "tree":
        candidate_ref = "/".join(parts[3:])
        if not _REF_RE.match(candidate_ref) or ".." in candidate_ref:
            raise GitHubFetchError("Invalid branch or tag reference in GitHub URL.")
        ref = candidate_ref
    else:
        raise GitHubFetchError(
            "Unsupported GitHub path; provide https://github.com/<owner>/<repo>."
        )

    canonical = f"https://github.com/{owner}/{repo}"
    return owner, repo, ref, canonical


def _build_archive_urls(owner: str, repo: str, ref: str | None) -> list[str]:
    """Build ordered archive URLs preferring non-API GitHub zip archives first."""
    if ref:
        encoded_ref = urllib.parse.quote(ref, safe="")
        encoded_path_ref = urllib.parse.quote(ref, safe="/")
        return [
            f"https://github.com/{owner}/{repo}/archive/refs/heads/{encoded_path_ref}.zip",
            f"https://api.github.com/repos/{owner}/{repo}/zipball/{encoded_ref}",
        ]
    return [
        f"https://github.com/{owner}/{repo}/archive/refs/heads/main.zip",
        f"https://github.com/{owner}/{repo}/archive/refs/heads/master.zip",
        f"https://api.github.com/repos/{owner}/{repo}/zipball",
    ]


def _download_zip_bytes(archive_url: str, max_bytes: int, timeout: int) -> bytes:
    opener = urllib.request.build_opener(_SafeGitHubRedirectHandler())
    headers: dict[str, str] = {"User-Agent": "mcp-audit/0.1.0"}
    parsed_url = urllib.parse.urlparse(archive_url)
    if (parsed_url.hostname or "").lower() == "api.github.com":
        headers["Accept"] = "application/vnd.github+json"
        token = os.getenv("GITHUB_TOKEN", "").strip()
        if token:
            headers["Authorization"] = f"Bearer {token}"

    request = urllib.request.Request(archive_url, headers=headers)

    try:
        with opener.open(request, timeout=timeout) as response:
            final_parsed = urllib.parse.urlparse(response.geturl())
            if (
                final_parsed.scheme != "https"
                or (final_parsed.hostname or "").lower() not in _ALLOWED_HOSTS
            ):
                raise GitHubFetchError("Blocked response from untrusted host.")

            content_length = response.headers.get("Content-Length")
            if content_length and content_length.isdigit() and int(content_length) > max_bytes:
                raise GitHubFetchError(
                    f"Repository archive exceeds maximum allowed size ({max_bytes // (1024 * 1024)} MB)."
                )

            buffer = io.BytesIO()
            total_read = 0
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                total_read += len(chunk)
                if total_read > max_bytes:
                    raise GitHubFetchError(
                        f"Repository archive download aborted: exceeded {max_bytes // (1024 * 1024)} MB limit."
                    )
                buffer.write(chunk)
            return buffer.getvalue()
    except GitHubFetchError:
        raise
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise _ArchiveNotFoundError(
                "Repository or branch was not found (ensure the GitHub repository is public)."
            ) from exc
        if exc.code in {403, 429}:
            raise GitHubFetchError(
                "GitHub rate limit or access restriction encountered while fetching zipball."
            ) from exc
        raise GitHubFetchError(f"GitHub HTTP error {exc.code}: {exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise GitHubFetchError(f"Network error fetching repository: {exc.reason}") from exc


def _download_with_fallbacks(archive_urls: list[str], max_bytes: int, timeout: int) -> bytes:
    """Try each archive URL in order, falling back only when an endpoint returns 404."""
    last_not_found: _ArchiveNotFoundError | None = None
    for archive_url in archive_urls:
        try:
            return _download_zip_bytes(archive_url, max_bytes=max_bytes, timeout=timeout)
        except _ArchiveNotFoundError as exc:
            last_not_found = exc
            continue
    assert last_not_found is not None
    raise last_not_found


def _should_extract_entry(rel: Path, *, include_tests: bool = False) -> bool:
    """Return True only for scannable source/config files outside ignored/test/doc paths."""
    excluded_dirs = IGNORED_DIRS if include_tests else (IGNORED_DIRS | DEFAULT_SKIPPED_DIRS)
    for part in rel.parts[:-1]:
        if part in excluded_dirs or part.lower() in excluded_dirs:
            return False
    if not include_tests and is_test_file(rel.name):
        return False
    return is_scannable_file(rel)


def _safe_extract_zip(
    zip_bytes: bytes,
    destination: Path,
    *,
    max_files: int = MAX_ARCHIVE_FILES,
    max_uncompressed_bytes: int = MAX_UNCOMPRESSED_BYTES,
    include_tests: bool = False,
) -> Path:
    dest_resolved = destination.resolve()
    declared_uncompressed = 0
    actual_uncompressed = 0
    file_count = 0
    total_entries = 0

    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    except zipfile.BadZipFile as exc:
        raise GitHubFetchError("Downloaded archive is not a valid ZIP file.") from exc

    with zf:
        for info in zf.infolist():
            total_entries += 1
            if total_entries > MAX_TOTAL_ARCHIVE_ENTRIES:
                raise GitHubFetchError(
                    f"Archive exceeds maximum total entry limit ({MAX_TOTAL_ARCHIVE_ENTRIES} entries)."
                )

            # Skip symlinks stored in Unix external_attr mode bits.
            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode == stat.S_IFLNK:
                continue

            if info.is_dir():
                continue

            rel = Path(info.filename)
            if rel.is_absolute() or ".." in rel.parts:
                raise GitHubFetchError(f"Unsafe path detected inside archive: {info.filename}")

            target_file = (dest_resolved / rel).resolve()
            if not target_file.is_relative_to(dest_resolved):
                raise GitHubFetchError(f"Zip slip traversal blocked: {info.filename}")

            if not _should_extract_entry(rel, include_tests=include_tests):
                continue

            file_count += 1
            if file_count > max_files:
                raise GitHubFetchError(
                    f"Repository exceeds maximum file limit ({max_files} files)."
                )

            declared_uncompressed += max(0, info.file_size)
            if declared_uncompressed > max_uncompressed_bytes:
                raise GitHubFetchError(
                    f"Repository archive exceeds maximum extracted size limit ({max_uncompressed_bytes // (1024 * 1024)} MB)."
                )

            target_file.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, target_file.open("wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    actual_uncompressed += len(chunk)
                    if actual_uncompressed > max_uncompressed_bytes:
                        raise GitHubFetchError(
                            f"Zip bomb detected: extracted bytes exceeded {max_uncompressed_bytes // (1024 * 1024)} MB limit."
                        )
                    dst.write(chunk)

    entries = [p for p in dest_resolved.iterdir() if p.is_dir()]
    if len(entries) == 1 and len(list(dest_resolved.iterdir())) == 1:
        return entries[0]
    return dest_resolved


@contextmanager
def fetch_github_repo(
    url: str,
    max_bytes: int = MAX_ZIP_BYTES,
    timeout: int = REQUEST_TIMEOUT_SECONDS,
    *,
    include_tests: bool = False,
) -> Iterator[tuple[Path, str]]:
    """Download and extract a public GitHub repository into an isolated temp folder.

    Automatically cleans up the temporary directory inside finally even on errors.
    """
    owner, repo, ref, canonical = parse_github_repo_url(url)
    archive_urls = _build_archive_urls(owner, repo, ref)

    tmp_dir = Path(tempfile.mkdtemp(prefix="mcp_audit_gh_"))
    try:
        zip_bytes = _download_with_fallbacks(archive_urls, max_bytes=max_bytes, timeout=timeout)
        repo_root = _safe_extract_zip(zip_bytes, tmp_dir, include_tests=include_tests)
        yield repo_root, canonical
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def scan_github_url(url: str, *, include_tests: bool = False) -> AuditReport:
    """Fetch a public GitHub repository safely and run the full security scan."""
    with fetch_github_repo(url, include_tests=include_tests) as (repo_root, canonical_url):
        return scan_path(repo_root, display_target=canonical_url, include_tests=include_tests)
