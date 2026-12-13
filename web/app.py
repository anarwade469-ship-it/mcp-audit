"""FastAPI backend powering the mcp-audit live security dashboard."""

from __future__ import annotations

from collections import OrderedDict, deque
import math
from pathlib import Path, PurePosixPath
import re
import threading
import time
from typing import Literal
import urllib.parse
import uuid

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from mcp_audit import __version__
from mcp_audit.engine import scan_code, scan_path
from mcp_audit.github_fetcher import GitHubFetchError, scan_github_url
from mcp_audit.models import AuditReport
from mcp_audit.pdf_report import generate_pdf_bytes

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = Path(__file__).resolve().parent / "static"
SAMPLES_DIR = BASE_DIR / "samples"
_MAX_CACHED_PDFS = 30
_PDF_CACHE_TTL_SECONDS = 600
_PDF_CACHE_LOCK = threading.Lock()
_PDF_CACHE: OrderedDict[str, tuple[bytes, str, float]] = OrderedDict()

RATE_LIMIT_MAX_SCANS = 10
RATE_LIMIT_WINDOW_SECONDS = 60
_MAX_TRACKED_IPS = 2048


class _InMemoryRateLimiter:
    """Thread-safe sliding-window per-IP rate limiter with bounded memory."""

    def __init__(self, max_requests: int, window_seconds: int) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def clear(self) -> None:
        with self._lock:
            self._buckets.clear()

    def check_and_record(self, client_ip: str, now: float | None = None) -> tuple[bool, int]:
        ts = time.monotonic() if now is None else now
        cutoff = ts - self.window_seconds

        with self._lock:
            if len(self._buckets) > _MAX_TRACKED_IPS:
                stale = [
                    ip
                    for ip, dq in self._buckets.items()
                    if not dq or dq[-1] <= cutoff
                ]
                for ip in stale:
                    del self._buckets[ip]
                if len(self._buckets) > _MAX_TRACKED_IPS:
                    self._buckets.clear()

            bucket = self._buckets.setdefault(client_ip, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(math.ceil(bucket[0] + self.window_seconds - ts)))
                return False, retry_after

            bucket.append(ts)
            return True, 0


_url_rate_limiter = _InMemoryRateLimiter(
    max_requests=RATE_LIMIT_MAX_SCANS,
    window_seconds=RATE_LIMIT_WINDOW_SECONDS,
)


def _get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        first_hop = forwarded.split(",")[0].strip()
        if first_hop:
            return first_hop[:64]
    return request.client.host if request.client else "unknown"

app = FastAPI(
    title="mcp-audit Security Dashboard",
    description="Zero-cost deterministic AI Agent & MCP Security Scanner API",
    version=__version__,
)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class ScanUrlRequest(BaseModel):
    url: str = Field(..., min_length=10, max_length=500, description="Public GitHub repository URL")


class ScanCodeRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=512_000, description="Source code to scan")
    filename: str = Field(default="pasted_mcp.py", min_length=1, max_length=120)


class ScanDemoRequest(BaseModel):
    sample: Literal["vulnerable", "safe"]


class FindingPayload(BaseModel):
    rule_id: str
    title: str
    category: str
    severity: str
    file_path: str
    line_number: int
    code_snippet: str = ""
    explanation: str = ""
    vulnerable_example: str = ""
    fixed_example: str = ""


class PdfReportRequest(BaseModel):
    target: str
    score: int = Field(..., ge=0, le=100)
    grade: str
    scan_duration_ms: float = 0.0
    files_scanned: int = 0
    findings: list[FindingPayload] = Field(default_factory=list)


@app.get("/", include_in_schema=False)
def serve_dashboard() -> FileResponse:
    """Serve the dark-mode cybersecurity web dashboard with no-store caching."""
    index_file = STATIC_DIR / "index.html"
    if not index_file.exists():
        raise HTTPException(status_code=404, detail="Dashboard UI not found.")
    return FileResponse(
        index_file,
        headers={
            "Cache-Control": "no-store, no-cache, must-revalidate",
            "Pragma": "no-cache",
        },
    )


@app.get("/api/health")
def health_check() -> dict[str, str]:
    """Return service status metadata."""
    return {"status": "ok", "version": __version__}


@app.post("/api/scan/url")
def api_scan_url(payload: ScanUrlRequest, request: Request) -> dict:
    """Safely download a public GitHub repository zipball and scan it."""
    allowed, retry_after = _url_rate_limiter.check_and_record(_get_client_ip(request))
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail=(
                f"Rate limit exceeded: maximum {RATE_LIMIT_MAX_SCANS} repository scans "
                f"per minute per IP. Retry in {retry_after}s."
            ),
            headers={"Retry-After": str(retry_after)},
        )
    try:
        report = scan_github_url(payload.url)
    except GitHubFetchError as exc:
        msg = str(exc)
        status = 502 if ("Network error" in msg or "HTTP error" in msg or "rate limit" in msg) else 400
        raise HTTPException(status_code=status, detail=msg) from exc
    return report.to_dict()


@app.post("/api/scan/code")
def api_scan_code(payload: ScanCodeRequest) -> dict:
    """Scan pasted Python, JavaScript, TypeScript, or JSON MCP code."""
    if not payload.code.strip():
        raise HTTPException(status_code=400, detail="Code input cannot be blank.")
    safe_name = Path(payload.filename).name or "pasted_mcp.py"
    report = scan_code(payload.code, filename=safe_name, target_name=f"inline:{safe_name}")
    return report.to_dict()


@app.post("/api/scan/demo")
def api_scan_demo(payload: ScanDemoRequest) -> dict:
    """Run the scanner live on the bundled vulnerable or hardened MCP sample."""
    sample_file = (
        SAMPLES_DIR / "vulnerable_mcp.py"
        if payload.sample == "vulnerable"
        else SAMPLES_DIR / "safe_mcp.py"
    )
    if not sample_file.exists():
        raise HTTPException(status_code=404, detail=f"Sample file missing: {sample_file.name}")

    report = scan_path(sample_file, display_target=f"samples/{sample_file.name}")
    data = report.to_dict()
    data["source_code"] = sample_file.read_text(encoding="utf-8", errors="replace")
    return data


def _build_pdf_filename(target: str) -> str:
    """Derive a clean, header-safe PDF filename from the scanned target name."""
    raw = (target or "").strip()
    if not raw:
        return "mcp-audit-report.pdf"

    if raw.startswith("inline:") or raw in {"inline-snippet", "pasted_mcp.py"}:
        return "mcp-audit-pasted-code.pdf"

    slug = ""
    lower = raw.lower()
    if lower.startswith(("http://", "https://")):
        parsed = urllib.parse.urlparse(raw)
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) >= 2:
            repo = parts[1][:-4] if parts[1].endswith(".git") else parts[1]
            slug = repo
        elif len(parts) == 1:
            slug = parts[0]
    else:
        normalized = raw.replace("\\", "/").rstrip("/")
        leaf = PurePosixPath(normalized).name
        if "." in leaf and not leaf.startswith("."):
            slug = PurePosixPath(leaf).stem
        else:
            slug = leaf

    safe_slug = re.sub(r"[^A-Za-z0-9._-]+", "-", slug)
    safe_slug = re.sub(r"-{2,}", "-", safe_slug).strip(".-_")[:64]
    if not safe_slug:
        safe_slug = "report"
    return f"mcp-audit-{safe_slug}.pdf"


def _prune_expired_pdfs_locked(now: float) -> None:
    expired = [
        tok
        for tok, (_, _, created_at) in _PDF_CACHE.items()
        if (now - created_at) > _PDF_CACHE_TTL_SECONDS
    ]
    for tok in expired:
        del _PDF_CACHE[tok]


def _store_cached_pdf(pdf_bytes: bytes, filename: str) -> str:
    token = uuid.uuid4().hex
    now = time.monotonic()
    with _PDF_CACHE_LOCK:
        _prune_expired_pdfs_locked(now)
        _PDF_CACHE[token] = (pdf_bytes, filename, now)
        while len(_PDF_CACHE) > _MAX_CACHED_PDFS:
            _PDF_CACHE.popitem(last=False)
    return token


def _get_cached_pdf(token: str) -> tuple[bytes, str] | None:
    now = time.monotonic()
    with _PDF_CACHE_LOCK:
        _prune_expired_pdfs_locked(now)
        entry = _PDF_CACHE.get(token)
        if not entry:
            return None
        pdf_bytes, filename, _ = entry
        return pdf_bytes, filename


def _pdf_response(
    pdf_bytes: bytes,
    filename: str,
    *,
    inline: bool = False,
    head_only: bool = False,
    extra_headers: dict[str, str] | None = None,
) -> Response:
    disposition = (
        f'inline; filename="{filename}"'
        if inline
        else f'attachment; filename="{filename}"'
    )
    headers = {
        "Content-Disposition": disposition,
        "Content-Length": str(len(pdf_bytes)),
        "Cache-Control": "no-store",
        "Access-Control-Expose-Headers": "Content-Type, Content-Disposition, Content-Length, X-Report-Download-Url",
    }
    if extra_headers:
        headers.update(extra_headers)
    body = b"" if head_only else pdf_bytes
    return Response(content=body, media_type="application/pdf", headers=headers)


@app.post("/api/report/pdf/prepare")
def api_prepare_pdf(payload: PdfReportRequest) -> dict[str, str | int]:
    """Generate and stage a PDF report, returning a direct HTTP GET download URL."""
    report = AuditReport.from_dict(payload.model_dump())
    pdf_bytes = generate_pdf_bytes(report)
    filename = _build_pdf_filename(report.target)
    token = _store_cached_pdf(pdf_bytes, filename)
    return {
        "download_url": f"/api/report/pdf/{token}",
        "filename": filename,
        "size": len(pdf_bytes),
    }


@app.post("/api/report/pdf")
def api_report_pdf(payload: PdfReportRequest, inline: bool = False) -> Response:
    """Render an executive PDF Security Audit Report and return it as a download."""
    report = AuditReport.from_dict(payload.model_dump())
    pdf_bytes = generate_pdf_bytes(report)
    filename = _build_pdf_filename(report.target)
    token = _store_cached_pdf(pdf_bytes, filename)
    return _pdf_response(
        pdf_bytes,
        filename,
        inline=inline,
        extra_headers={"X-Report-Download-Url": f"/api/report/pdf/{token}"},
    )


@app.api_route("/api/report/pdf/{token}", methods=["GET", "HEAD"])
def api_download_cached_pdf(token: str, request: Request, inline: bool = False) -> Response:
    """Serve a previously generated PDF report over standard HTTP GET or HEAD."""
    entry = _get_cached_pdf(token)
    if not entry:
        raise HTTPException(status_code=404, detail="PDF download link expired or not found.")
    pdf_bytes, filename = entry
    return _pdf_response(
        pdf_bytes,
        filename,
        inline=inline,
        head_only=(request.method == "HEAD"),
    )
