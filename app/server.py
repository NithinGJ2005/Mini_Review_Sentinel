from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
import threading
import time
import uuid
from typing import Any

from .config import load_config
from .git_repo import GitError, GitUnavailableError, acquire_github_archive, acquire_repository, get_diff_python_files, is_git_url, validate_git_url
from .llm import DisabledLLM, GeminiLLM, UnavailableLLM
from .reporting import format_result
from .reporting_pdf import to_pdf_bytes
from .reviewer import ReviewEngine, build_snippets_map, collect_python_files
from .storage import ReviewStorage

_REVIEW_ID_RE = re.compile(r"^[0-9a-f]{16,64}$")
_CSP_HEADER = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
)

try:
    from pydantic import BaseModel, Field

    class ReviewRequest(BaseModel):
        target_type: str = Field(pattern="^(local|git_url)$")
        target: str = Field(min_length=1, max_length=500)
        ref: str | None = Field(default=None, max_length=120)
        diff_only: bool = False
        use_llm: bool = True
        exclude: list[str] = Field(default_factory=list)
        async_mode: bool = False
except ImportError:
    ReviewRequest = Any  # type: ignore[misc, assignment]


def resolve_workspace_target(target: str, workspace_root: Path | None) -> Path:
    if workspace_root is None:
        return Path(target).resolve(strict=True)
    root = workspace_root.resolve(strict=True)
    candidate = (root / target).resolve(strict=True) if not Path(target).is_absolute() else Path(target).resolve(strict=True)
    if not candidate.is_relative_to(root):
        raise PermissionError("Target path escapes configured workspace root")
    return candidate


def _pdf_available() -> bool:
    try:
        import reportlab  # noqa: F401
        return True
    except ImportError:
        return False


def create_app(
    workspace_root: Path | str | None = ".",
    db_path: str = "review_history.db",
    port: int = 8765,
    session_token: str | None = None,
    allow_testclient_host: bool = False,
    hosted_mode: bool | None = None,
) -> Any:
    try:
        from fastapi import FastAPI, HTTPException, Query, Request, Response
        from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
        from fastapi.staticfiles import StaticFiles
    except ImportError as exc:
        raise RuntimeError("Web UI requires fastapi and uvicorn. Install with: pip install fastapi uvicorn") from exc

    is_serverless = any(os.getenv(k) for k in ("VERCEL", "VERCEL_ENV", "VERCEL_URL", "AWS_LAMBDA_FUNCTION_NAME"))
    is_hosted = (is_serverless or not os.access(".", os.W_OK)) if hosted_mode is None else hosted_mode
    effective_db = str(Path(tempfile.gettempdir()) / "review_history.db") if (is_hosted or not os.access(".", os.W_OK)) and db_path == "review_history.db" else db_path
    root_path: Path | None = Path(workspace_root).resolve() if workspace_root is not None else None
    token = session_token or secrets.token_urlsafe(32)
    hosted_api_token = os.getenv("SENTINEL_API_TOKEN", "").strip()
    allow_hosted_local = os.getenv("SENTINEL_ALLOW_HOSTED_LOCAL", "").strip() == "1"
    try:
        rate_limit_per_min = max(1, int(os.getenv("SENTINEL_RATE_LIMIT_PER_MIN", "20")))
    except ValueError:
        rate_limit_per_min = 20
    rate_buckets: dict[str, list[float]] = {}
    rate_lock = threading.Lock()
    configured_origins = {
        o.strip().rstrip("/")
        for o in os.getenv("SENTINEL_ALLOWED_ORIGINS", "").split(",")
        if o.strip()
    }
    configured_hosts = {
        h.strip().lower()
        for h in os.getenv("SENTINEL_ALLOWED_HOSTS", "").split(",")
        if h.strip()
    }
    storage = ReviewStorage(db_path=effective_db)
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}
    if allow_testclient_host:
        allowed_hosts.add("testserver")
    vercel_url = os.getenv("VERCEL_URL")
    if vercel_url:
        allowed_hosts.add(vercel_url.lower())
    allowed_hosts |= configured_hosts

    jobs: dict[str, dict[str, Any]] = {}
    jobs_lock = threading.Lock()
    _MAX_JOBS = 100
    _JOB_TTL_SECONDS = 600
    scan_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="sentinel_scan")
    scan_semaphore = asyncio.Semaphore(2)

    def _prune_jobs() -> None:
        now = time.time()
        with jobs_lock:
            expired = [
                jid
                for jid, j in jobs.items()
                if j.get("done") and (now - j.get("updated_at", now)) > _JOB_TTL_SECONDS
            ]
            for jid in expired:
                jobs.pop(jid, None)
            if len(jobs) > _MAX_JOBS:
                done_jobs = sorted(
                    ((j.get("updated_at", 0.0), jid) for jid, j in jobs.items() if j.get("done")),
                )
                for _, jid in done_jobs[: max(0, len(jobs) - _MAX_JOBS)]:
                    jobs.pop(jid, None)

    app = FastAPI(title="Mini ReviewSentinel UI", version="1.0.0")

    def _check_hosted_token(request: Request) -> bool:
        if not (is_hosted and hosted_api_token):
            return True
        hdr_tok = request.headers.get("x-sentinel-token") or ""
        auth_hdr = request.headers.get("authorization") or ""
        bearer_tok = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else ""
        cookie_tok = request.cookies.get("sentinel_session") or ""
        return (
            secrets.compare_digest(hdr_tok, hosted_api_token)
            or secrets.compare_digest(bearer_tok, hosted_api_token)
            or secrets.compare_digest(cookie_tok, hosted_api_token)
        )

    def _check_rate_limit(client_key: str) -> int | None:
        """Returns Retry-After seconds if rate-limited, otherwise None."""
        now = time.time()
        window_start = now - 60.0
        with rate_lock:
            hits = [ts for ts in rate_buckets.get(client_key, []) if ts > window_start]
            if len(hits) >= rate_limit_per_min:
                retry_after = max(1, int(60 - (now - hits[0])) + 1)
                rate_buckets[client_key] = hits
                return retry_after
            hits.append(now)
            rate_buckets[client_key] = hits
            # Opportunistic cleanup so bucket map stays bounded
            if len(rate_buckets) > 1000:
                stale = [k for k, v in rate_buckets.items() if not v or v[-1] <= window_start]
                for k in stale:
                    rate_buckets.pop(k, None)
        return None

    def _is_allowed_host(host: str) -> bool:
        h = host.strip().lower()
        if not h:
            return False
        if is_hosted:
            if configured_hosts:
                return h in allowed_hosts
            return True
        return h in allowed_hosts

    @app.middleware("http")
    async def security_middleware(request: Request, call_next: Any) -> Response:
        host = request.headers.get("host", "")
        if not _is_allowed_host(host):
            return JSONResponse({"detail": "Forbidden Host header"}, status_code=403)

        path = request.url.path
        sec_fetch = request.headers.get("sec-fetch-site", "").lower()
        sec_mode = request.headers.get("sec-fetch-mode", "").lower()
        sec_dest = request.headers.get("sec-fetch-dest", "").lower()
        is_safe_top_level_nav = (
            request.method in ("GET", "HEAD")
            and not path.startswith("/api/")
            and sec_mode == "navigate"
            and sec_dest == "document"
        )
        if sec_fetch == "cross-site" and not is_safe_top_level_nav:
            return JSONResponse({"detail": "Cross-site requests are forbidden"}, status_code=403)
        is_protected_api = path.startswith("/api/review") or path.startswith("/api/jobs/")

        if is_hosted and hosted_api_token and is_protected_api:
            if not _check_hosted_token(request):
                return JSONResponse({"detail": "Missing or invalid API token"}, status_code=401)

        if request.method == "POST":
            origin = request.headers.get("origin")
            if is_hosted:
                if configured_origins:
                    allowed_origins = set(configured_origins)
                elif host:
                    allowed_origins = {f"https://{host}", f"http://{host}"}
                else:
                    allowed_origins = set()
            else:
                allowed_origins = {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}
            if origin and origin.rstrip("/") not in allowed_origins:
                return JSONResponse({"detail": "Forbidden Origin"}, status_code=403)
            if not is_hosted:
                hdr_tok = request.headers.get("x-sentinel-token")
                cookie_tok = request.cookies.get("sentinel_session")
                if not secrets.compare_digest(hdr_tok or "", token) and not secrets.compare_digest(cookie_tok or "", token):
                    return JSONResponse({"detail": "Missing or invalid session token"}, status_code=403)
            elif path == "/api/review":
                fwd_for = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
                client_ip = fwd_for or (request.client.host if request.client else "unknown")
                retry_after = _check_rate_limit(client_ip)
                if retry_after is not None:
                    return JSONResponse(
                        {"detail": "Rate limit exceeded. Please retry shortly."},
                        status_code=429,
                        headers={"Retry-After": str(retry_after)},
                    )

        response = await call_next(request)
        response.headers["Content-Security-Policy"] = _CSP_HEADER
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        fwd_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        if request.url.scheme == "https" or fwd_proto == "https":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    def _execute_scan(req: ReviewRequest, job_id: str | None = None) -> dict[str, Any]:
        def _update(stage: str) -> None:
            if job_id:
                with jobs_lock:
                    if job_id in jobs:
                        jobs[job_id]["stages"].append(stage)
                        jobs[job_id]["stage"] = stage
                        jobs[job_id]["updated_at"] = time.time()

        cfg = load_config(search_dir=root_path)
        extra_excl = cfg.exclude_dirs | {e.strip() for e in req.exclude if e.strip()}

        llm: Any = DisabledLLM()
        if req.use_llm and os.getenv("GOOGLE_API_KEY"):
            try:
                llm = GeminiLLM()
            except Exception:
                llm = UnavailableLLM()

        engine = ReviewEngine(
            llm,
            db_path=effective_db,
            max_file_bytes=cfg.max_file_bytes,
            max_total_bytes=cfg.max_total_bytes,
            max_files=cfg.max_files,
        )

        _update("acquiring")
        snippets: dict[str, dict[str, object]] = {}
        if req.target_type == "git_url":
            git_target = req.target.strip()
            if git_target.lower().startswith(("github.com/", "www.github.com/", "gitlab.com/", "bitbucket.org/")):
                git_target = "https://" + git_target
            if not is_git_url(git_target):
                raise ValueError("Invalid Git URL")
            validate_git_url(git_target, allow_file_url=not is_hosted, check_ssrf=is_hosted, hosted_allowlist=is_hosted)
            try:
                with acquire_repository(git_target, ref=req.ref) as (repo_path, base_dir):
                    _update("static_scan")
                    py_files = collect_python_files([str(repo_path)], extra_excluded_dirs=extra_excl)
                    _update("llm_review")
                    result = engine.review_files(py_files, base_dir=str(base_dir) if base_dir else None)
                    snippets = build_snippets_map(result.findings, base_dir or repo_path)
            except GitUnavailableError:
                if not is_hosted:
                    raise
                with acquire_github_archive(git_target, ref=req.ref) as (repo_path, base_dir):
                    _update("static_scan")
                    py_files = collect_python_files([str(repo_path)], extra_excluded_dirs=extra_excl)
                    _update("llm_review")
                    result = engine.review_files(py_files, base_dir=str(base_dir) if base_dir else None)
                    snippets = build_snippets_map(result.findings, base_dir or repo_path)
        else:
            if is_hosted and not allow_hosted_local:
                raise PermissionError("Local path scanning is disabled in hosted mode. Submit a public Git repository URL instead.")
            target_path = resolve_workspace_target(req.target, root_path)
            _update("static_scan")
            if req.diff_only:
                repo_dir = target_path if target_path.is_dir() else target_path.parent
                py_files = get_diff_python_files(repo_dir, base_ref=req.ref or "HEAD")
                base_dir_str: str | None = str(repo_dir)
                snippet_root: Path | None = repo_dir
            else:
                py_files = collect_python_files([str(target_path)], extra_excluded_dirs=extra_excl)
                base_dir_str = str(root_path) if root_path is not None else str(target_path if target_path.is_dir() else target_path.parent)
                snippet_root = Path(base_dir_str)
            _update("llm_review")
            result = engine.review_files(py_files, base_dir=base_dir_str)
            snippets = build_snippets_map(result.findings, snippet_root)

        _update("deciding")
        storage.save_review(result, target=req.target, git_ref=req.ref, file_count=len(py_files))
        _update("complete")
        payload = result.as_dict()
        payload["metadata"] = {"target": req.target, "git_ref": req.ref, "file_count": len(py_files)}
        payload["snippets"] = snippets
        return payload

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": "1.0.0",
            "llm_configured": bool(os.getenv("GOOGLE_API_KEY")),
            "pdf_available": _pdf_available(),
            "hosted": is_hosted,
            "auth_required": bool(is_hosted and hosted_api_token),
            "local_scan_enabled": (not is_hosted) or allow_hosted_local,
            "workspace_root": str(root_path) if root_path is not None else "unrestricted (local loopback)",
        }

    @app.post("/api/review")
    async def start_review(req: ReviewRequest) -> JSONResponse:
        if req.async_mode:
            if is_hosted:
                raise HTTPException(
                    status_code=400,
                    detail="Asynchronous SSE jobs are not supported in stateless hosted mode; set async_mode=false.",
                )
            _prune_jobs()
            job_id = uuid.uuid4().hex
            with jobs_lock:
                jobs[job_id] = {
                    "stage": "queued",
                    "stages": ["queued"],
                    "done": False,
                    "result": None,
                    "error": None,
                    "updated_at": time.time(),
                }

            async def _async_runner() -> None:
                async with scan_semaphore:
                    loop = asyncio.get_running_loop()
                    try:
                        res_dict = await loop.run_in_executor(scan_pool, lambda: _execute_scan(req, job_id=job_id))
                        with jobs_lock:
                            jobs[job_id]["result"] = res_dict
                            jobs[job_id]["done"] = True
                            jobs[job_id]["updated_at"] = time.time()
                    except Exception as exc:
                        with jobs_lock:
                            jobs[job_id]["error"] = str(exc)
                            jobs[job_id]["done"] = True
                            jobs[job_id]["updated_at"] = time.time()

            asyncio.create_task(_async_runner())
            return JSONResponse({"job_id": job_id, "stream_url": f"/api/jobs/{job_id}/events"}, status_code=202)

        try:
            async with scan_semaphore:
                loop = asyncio.get_running_loop()
                res_dict = await loop.run_in_executor(scan_pool, lambda: _execute_scan(req))
            return JSONResponse(res_dict, status_code=200)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (FileNotFoundError, ValueError, GitError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/jobs/{job_id}/events")
    async def job_events(job_id: str) -> StreamingResponse:
        if job_id not in jobs:
            raise HTTPException(status_code=404, detail="Job not found")

        async def _gen():
            sent_idx = 0
            while True:
                with jobs_lock:
                    job = jobs.get(job_id)
                    if not job:
                        break
                    stages = list(job["stages"])
                    done = job["done"]
                    result = job["result"]
                    error = job["error"]
                while sent_idx < len(stages):
                    yield f"event: stage\ndata: {json.dumps({'stage': stages[sent_idx]})}\n\n"
                    sent_idx += 1
                if done:
                    payload = {"result": result, "error": error}
                    yield f"event: done\ndata: {json.dumps(payload)}\n\n"
                    break
                await asyncio.sleep(0.1)

        return StreamingResponse(_gen(), media_type="text/event-stream")

    @app.get("/api/reviews")
    def list_reviews(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        decision: str | None = None,
        target: str | None = None,
    ) -> dict[str, Any]:
        return storage.list_reviews(limit=limit, offset=offset, decision=decision, target=target)

    @app.get("/api/reviews/compare")
    def compare_reviews(base_id: str, head_id: str) -> dict[str, Any]:
        if not _REVIEW_ID_RE.match(base_id) or not _REVIEW_ID_RE.match(head_id):
            raise HTTPException(status_code=400, detail="Invalid review_id format")
        diff = storage.compare_reviews(base_id, head_id)
        if not diff:
            raise HTTPException(status_code=404, detail="One or both reviews not found")
        return diff

    @app.get("/api/reviews/{review_id}")
    def get_review(review_id: str, include_snippets: bool = False) -> dict[str, Any]:
        if not _REVIEW_ID_RE.match(review_id):
            raise HTTPException(status_code=400, detail="Invalid review_id format")
        loaded = storage.get_review_result(review_id)
        if not loaded:
            raise HTTPException(status_code=404, detail="Review not found")
        res, meta = loaded
        snippets: dict[str, Any] = {}
        if include_snippets:
            for f in res.findings:
                key = f"{f.file}:{f.line}"
                if key in snippets:
                    continue
                try:
                    fpath = resolve_workspace_target(f.file, root_path)
                    lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
                    lo = max(0, f.line - 6)
                    hi = min(len(lines), f.line + 5)
                    snippets[key] = {"start": lo + 1, "lines": lines[lo:hi]}
                except Exception:
                    continue
        payload = res.as_dict()
        payload["metadata"] = meta
        payload["snippets"] = snippets
        return payload

    @app.get("/api/reviews/{review_id}/export")
    async def export_review(
        review_id: str,
        format: str = Query(default="html", pattern="^(pdf|html|markdown|sarif|json)$"),
    ) -> Response:
        if not _REVIEW_ID_RE.match(review_id):
            raise HTTPException(status_code=400, detail="Invalid review_id format")
        loaded = storage.get_review_result(review_id)
        if not loaded:
            raise HTTPException(status_code=404, detail="Review not found")
        res, meta = loaded
        target_label = str(meta.get("target", "local"))
        ext = "md" if format == "markdown" else format
        filename = f"sentinel-{review_id[:12]}.{ext}"

        if format == "pdf":
            try:
                loop = asyncio.get_running_loop()
                content = await loop.run_in_executor(scan_pool, lambda: to_pdf_bytes(res, target_label=target_label))
            except RuntimeError as exc:
                raise HTTPException(status_code=501, detail=str(exc)) from exc
            media = "application/pdf"
        else:
            content = format_result(res, format, target_label=target_label).encode("utf-8")
            media = {
                "html": "text/html; charset=utf-8",
                "markdown": "text/markdown; charset=utf-8",
                "sarif": "application/sarif+json",
                "json": "application/json",
            }[format]

        return Response(
            content=content,
            media_type=media,
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "X-Content-Type-Options": "nosniff",
            },
        )

    static_dir = Path(__file__).resolve().parent / "web" / "static"
    if static_dir.is_dir():
        @app.get("/")
        def index(tok: str | None = Query(default=None, alias="token")) -> FileResponse:
            resp = FileResponse(static_dir / "index.html")
            if tok == token or is_hosted:
                resp.set_cookie("sentinel_session", token, httponly=True, samesite="strict")
            return resp

        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    return app


app = create_app(workspace_root=".")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.server:app", host="127.0.0.1", port=8765)
