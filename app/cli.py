from __future__ import annotations

import argparse
from collections import Counter
import os
from pathlib import Path
import sys
import tempfile

from .config import SentinelConfig, load_config
from .git_repo import (
    GitCloneError,
    GitError,
    GitInvalidUrlError,
    GitRepoNotFoundError,
    GitUnavailableError,
    acquire_repository,
    get_diff_python_files,
    is_git_url,
)
from .llm import DisabledLLM, GeminiLLM, UnavailableLLM
from .models import Decision, ReviewResult, Severity
from .reporting import format_result
from .reporting_pdf import to_pdf_bytes
from .reviewer import ReviewEngine, collect_python_files

_EXT_FORMAT_MAP = {
    ".pdf": "pdf",
    ".html": "html",
    ".htm": "html",
    ".md": "markdown",
    ".sarif": "sarif",
    ".json": "json",
    ".txt": "text",
}


def _infer_format(out_path: str, explicit_fmt: str | None) -> str:
    ext = Path(out_path).suffix.lower()
    inferred = _EXT_FORMAT_MAP.get(ext)
    if explicit_fmt:
        if inferred and inferred != explicit_fmt:
            print(f"Warning: --format {explicit_fmt} differs from {out_path} extension; using {explicit_fmt}.", file=sys.stderr)
        return explicit_fmt
    return inferred or "text"


def _write_atomic(dest: Path, data: bytes) -> None:
    if dest.exists() and dest.is_symlink():
        raise OSError(f"Refusing to overwrite symlink output target: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".sentinel_tmp_", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp_name, dest)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _load_dotenv() -> None:
    """Loads key=value pairs from .env (CWD, project root, or parent) without overriding existing env vars."""
    if "PYTEST_CURRENT_TEST" in os.environ:
        return
    repo_root = Path(__file__).resolve().parent.parent
    candidates = [Path(".env"), repo_root / ".env", repo_root.parent / ".env"]
    seen: set[Path] = set()
    for path in candidates:
        resolved = path.resolve()
        if resolved in seen or not resolved.is_file():
            continue
        seen.add(resolved)
        try:
            content = resolved.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError):
            continue
        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value
        break


def _should_fail(result: ReviewResult, fail_on: str) -> bool:
    if fail_on == "rejected":
        return result.decision == Decision.REJECTED
    if fail_on == "review_required":
        return result.decision in (Decision.REJECTED, Decision.REVIEW_REQUIRED, Decision.DEGRADED_REVIEW_REQUIRED)
    if fail_on == "high":
        return any(f.severity == Severity.HIGH for f in result.findings)
    if fail_on == "medium":
        return result.decision in (Decision.REJECTED, Decision.REVIEW_REQUIRED, Decision.DEGRADED_REVIEW_REQUIRED)
    return False


def run_review(
    py_files: list[str],
    args: argparse.Namespace,
    base_dir: str | None = None,
    cfg: SentinelConfig | None = None,
) -> int:
    _load_dotenv()
    if os.getenv("GOOGLE_API_KEY"):
        try:
            llm = GeminiLLM()
        except Exception:
            llm = UnavailableLLM()
    else:
        llm = DisabledLLM()

    active_cfg = cfg or SentinelConfig()
    engine = ReviewEngine(
        llm,
        db_path=args.db,
        max_file_bytes=active_cfg.max_file_bytes,
        max_total_bytes=active_cfg.max_total_bytes,
        max_files=active_cfg.max_files,
    )
    result = engine.review_files(py_files, base_dir=base_dir)
    target_label = getattr(args, "files", ["local"])[0] if getattr(args, "files", None) else "local"
    outputs: list[str] = getattr(args, "output", None) or []
    explicit_fmt: str | None = "json" if getattr(args, "json", False) else getattr(args, "format", None)

    if outputs:
        for out_str in outputs:
            fmt = _infer_format(out_str, explicit_fmt)
            dest = Path(out_str)
            try:
                if fmt == "pdf":
                    payload_bytes = to_pdf_bytes(result, target_label=target_label)
                else:
                    payload_bytes = format_result(result, fmt, target_label=target_label).encode("utf-8")
                _write_atomic(dest, payload_bytes)
            except (OSError, RuntimeError) as exc:
                print(f"Error writing report '{out_str}': {exc}", file=sys.stderr)
                return 2
            counts = Counter(f.severity.value for f in result.findings)
            print(
                f"Mini ReviewSentinel | Target: {target_label} ({len(py_files)} files) | Review ID: {result.review_id[:12]}\n"
                f"Decision: {result.decision.value} | Static: {result.static_risk.value} | LLM: {result.llm_risk.value} | "
                f"Findings: {counts.get('HIGH', 0)} HIGH, {counts.get('MEDIUM', 0)} MEDIUM, {counts.get('LOW', 0)} LOW\n"
                f"Report written: {dest} ({fmt}, {len(payload_bytes) / 1024:.1f} KB)"
            )
    else:
        fmt = explicit_fmt or "text"
        if fmt == "pdf":
            print("Error: --format pdf requires --output <path.pdf>.", file=sys.stderr)
            return 2
        print(format_result(result, fmt, target_label=target_label))

    fail_on = getattr(args, "fail_on", None) or active_cfg.fail_on
    return 1 if _should_fail(result, fail_on) else 0


def _serve_command(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(description="Launch the local Mini ReviewSentinel Web UI.")
    parser.add_argument("--port", type=int, default=8765, help="Localhost port (default: 8765)")
    parser.add_argument("--workspace", default=None, help="Optional workspace root directory to jail local scans")
    parser.add_argument("--db", default="review_history.db", help="SQLite history database path")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open the default web browser")
    s_args = parser.parse_args(argv)

    _load_dotenv()
    import secrets
    import threading
    import webbrowser
    try:
        import uvicorn
    except ImportError:
        print("Web UI requires fastapi and uvicorn. Install with: pip install fastapi uvicorn", file=sys.stderr)
        sys.exit(1)

    from .server import create_app

    token = secrets.token_urlsafe(32)
    app = create_app(workspace_root=s_args.workspace, db_path=s_args.db, port=s_args.port, session_token=token)
    url = f"http://127.0.0.1:{s_args.port}/?token={token}"
    print(f"Mini ReviewSentinel UI: {url}")
    if not s_args.no_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    uvicorn.run(app, host="127.0.0.1", port=s_args.port, workers=1)


def main() -> None:
    if len(sys.argv) >= 2 and sys.argv[1] == "serve":
        _serve_command(sys.argv[2:])
        return

    parser = argparse.ArgumentParser(
        description="Mini ReviewSentinel - Automated code review for Python files and Git repositories.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Review a single Python file
  python -m app.cli examples/payments.py

  # Review a directory of Python files
  python -m app.cli examples/

  # Review only changed Python files against HEAD
  python -m app.cli . --diff

  # Review with SARIF output and CI exit code on rejection
  python -m app.cli . --format sarif --fail-on rejected

  # Review a remote Git repository (clones into temporary directory, reviews Python source, cleans up)
  python -m app.cli https://github.com/user/repository.git
  python -m app.cli https://github.com/user/repository.git --ref main
""",
    )
    parser.add_argument("files", nargs="+", help="Python files, directories, or Git repository URL to review")
    parser.add_argument("--ref", "--branch", default=None, help="Optional branch, tag, or ref to checkout after cloning")
    parser.add_argument("--db", default="review_history.db")
    parser.add_argument("--json", action="store_true", help="Output JSON (alias for --format json)")
    parser.add_argument("--format", choices=["text", "json", "sarif", "markdown", "html", "pdf"], default=None, help="Output format")
    parser.add_argument("-o", "--output", action="append", default=None, metavar="PATH", help="Write report to file (repeatable; infers format from extension)")
    parser.add_argument("--diff", nargs="?", const="HEAD", default=None, metavar="BASE_REF", help="Review only changed Python files vs BASE_REF (default: HEAD)")
    parser.add_argument("--fail-on", choices=["none", "rejected", "review_required", "high", "medium"], default=None, help="Exit with code 1 when threshold is met")
    parser.add_argument("--config", default=None, help="Path to .reviewsentinel.toml or pyproject.toml")
    args = parser.parse_args()

    cfg = load_config(args.config)

    # Determine if input is a Git repository URL
    if len(args.files) == 1 and is_git_url(args.files[0]):
        target_url = args.files[0]
        try:
            with acquire_repository(target_url, ref=args.ref) as (repo_path, base_dir):
                py_files = collect_python_files([str(repo_path)], extra_excluded_dirs=cfg.exclude_dirs)
                exit_code = run_review(py_files, args, base_dir=str(base_dir) if base_dir else None, cfg=cfg)
                if exit_code:
                    sys.exit(exit_code)
        except GitUnavailableError:
            print("Git executable was not found. Install Git and try again.")
            sys.exit(1)
        except GitInvalidUrlError:
            print("Unable to clone repository: invalid repository URL.")
            sys.exit(1)
        except GitRepoNotFoundError:
            print("Unable to clone repository: repository not found or inaccessible.")
            sys.exit(1)
        except GitCloneError as exc:
            print(str(exc))
            sys.exit(1)
        except Exception as exc:
            print(f"Unable to clone repository: {exc}")
            sys.exit(1)
        return

    # Check for invalid URL passed that didn't match git url schemes
    if len(args.files) == 1 and any(args.files[0].startswith(prefix) for prefix in ("http:/", "https:/", "git@", "ssh:/", "git:/")):
        print("Unable to clone repository: invalid repository URL.")
        sys.exit(1)

    missing = [f for f in args.files if not os.path.exists(f)]
    if missing:
        print(f"Error: File(s) not found: {', '.join(missing)}")
        sys.exit(1)

    if args.diff is not None:
        repo_target = Path(args.files[0]) if len(args.files) == 1 and Path(args.files[0]).is_dir() else Path(".")
        try:
            py_files = get_diff_python_files(repo_target, base_ref=args.diff)
        except GitError as exc:
            print(str(exc))
            sys.exit(1)
        exit_code = run_review(py_files, args, base_dir=str(repo_target.resolve()), cfg=cfg)
    else:
        py_files = collect_python_files(args.files, extra_excluded_dirs=cfg.exclude_dirs)
        exit_code = run_review(py_files, args, base_dir=None, cfg=cfg)

    if exit_code:
        sys.exit(exit_code)


if __name__ == "__main__":
    main()
