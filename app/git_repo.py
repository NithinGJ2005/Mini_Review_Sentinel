from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import io
import ipaddress
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import tempfile
from typing import Generator
import urllib.error
from urllib.parse import quote, urlparse
import urllib.request
import zipfile


class GitError(Exception):
    """Base exception for Git repository operations."""
    pass


class GitUnavailableError(GitError):
    """Raised when git executable is not found."""
    pass


class GitInvalidUrlError(GitError):
    """Raised when repository URL is invalid."""
    pass


class GitRepoNotFoundError(GitError):
    """Raised when repository does not exist or is inaccessible."""
    pass


class GitCloneError(GitError):
    """Raised when git clone fails due to network or other errors."""
    pass


def is_git_url(target: str) -> bool:
    """
    Determines if the given target string is a Git repository URL
    rather than a local filesystem path.
    """
    if not isinstance(target, str):
        return False
    target = target.strip()
    if not target:
        return False

    # Check for SCP-style SSH Git URL: git@host:user/repo.git or git@host:repo
    if target.startswith("git@") and ":" in target:
        return True

    # Check standard URL schemes
    if target.startswith(("https://", "http://", "git://", "ssh://", "file://")):
        return True

    return False


def _is_unsafe_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Returns True if an IP address is loopback, private, link-local, metadata, multicast, reserved, or unspecified."""
    if ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local:
        return True
    if ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
        return True
    # Also guard IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_unsafe_ip(ip_obj.ipv4_mapped)
    return False


def validate_remote_host_ssrf(host: str) -> None:
    """
    Validates that a remote hostname/IP does not resolve to private, loopback,
    link-local (e.g. cloud metadata 169.254.169.254), or reserved address spaces.
    """
    cleaned = host.strip().strip("[]").lower()
    if not cleaned:
        raise GitInvalidUrlError("Unable to clone repository: invalid repository host.")

    if cleaned in {"localhost", "localhost.localdomain", "metadata.google.internal"}:
        raise GitInvalidUrlError("Blocked repository host: local or internal hosts are not allowed.")

    # Direct IP literal check
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        if _is_unsafe_ip(ip_obj):
            raise GitInvalidUrlError("Blocked repository host: private, loopback, or internal IP addresses are not allowed.")
        return

    # DNS resolution check (if resolvable right now)
    try:
        addr_infos = socket.getaddrinfo(cleaned, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        # Unresolvable hostnames will fail cleanly during clone/fetch
        return
    for info in addr_infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = sockaddr[0]
        try:
            resolved_ip = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if _is_unsafe_ip(resolved_ip):
            raise GitInvalidUrlError("Blocked repository host: hostname resolves to a private or internal IP address.")


HOSTED_ALLOWED_HOSTS = frozenset({
    "github.com",
    "www.github.com",
    "api.github.com",
    "codeload.github.com",
    "raw.githubusercontent.com",
    "gitlab.com",
    "bitbucket.org",
})


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validates redirect targets to prevent SSRF via HTTP redirects."""

    def __init__(self, allowed_hosts: frozenset[str] | None = HOSTED_ALLOWED_HOSTS) -> None:
        super().__init__()
        self._allowed_hosts = allowed_hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlparse(newurl)
        if parsed.scheme != "https":
            raise GitInvalidUrlError("Blocked redirect to non-HTTPS URL.")
        host = (parsed.hostname or "").strip().lower()
        if self._allowed_hosts is not None and host not in self._allowed_hosts:
            raise GitInvalidUrlError("Blocked redirect to disallowed host.")
        if host:
            validate_remote_host_ssrf(host)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _safe_urlopen(req: urllib.request.Request, timeout: int, *, allowed_hosts: frozenset[str] | None = HOSTED_ALLOWED_HOSTS):
    opener = urllib.request.build_opener(_SafeRedirectHandler(allowed_hosts=allowed_hosts))
    return opener.open(req, timeout=timeout)


def _github_headers(accept: str | None = None) -> dict[str, str]:
    headers = {"User-Agent": "Mini-ReviewSentinel/1.0"}
    if accept:
        headers["Accept"] = accept
    gh_token = os.getenv("GITHUB_TOKEN", "").strip()
    if gh_token:
        headers["Authorization"] = f"Bearer {gh_token}"
    return headers


def validate_git_url(
    url: str,
    *,
    allow_file_url: bool = True,
    check_ssrf: bool = False,
    hosted_allowlist: bool = False,
) -> None:
    """
    Validates the structure and character safety of a Git repository URL.
    Raises GitInvalidUrlError if the URL is malformed or contains dangerous shell characters.
    When check_ssrf=True, blocks private/loopback/link-local/metadata addresses.
    When allow_file_url=False, rejects file:// repository URLs.
    When hosted_allowlist=True, restricts remote hosts to HOSTED_ALLOWED_HOSTS.
    """
    url = url.strip()
    # Reject null bytes or line breaks
    if any(c in url for c in "\0\r\n\t"):
        raise GitInvalidUrlError("Unable to clone repository: invalid repository URL.")

    if url.startswith("file://"):
        if not allow_file_url:
            raise GitInvalidUrlError("Unable to clone repository: file:// URLs are not allowed.")
        # file:// URLs represent local repositories (e.g. in tests or local workflows)
        path_part = url[7:]
        if not path_part.strip("/"):
            raise GitInvalidUrlError("Unable to clone repository: invalid repository URL.")
        return

    # Reject shell injection characters, quotes, and whitespace in remote URLs
    if any(c in url for c in " \"'<>|;$`"):
        raise GitInvalidUrlError("Unable to clone repository: invalid repository URL.")

    if url.startswith("git@"):
        parts = url.split(":", 1)
        if len(parts) != 2:
            raise GitInvalidUrlError("Unable to clone repository: invalid repository URL.")
        host, repo = parts[0][4:], parts[1].strip("/")
        if not host or not repo:
            raise GitInvalidUrlError("Unable to clone repository: invalid repository URL.")
        if hosted_allowlist and host.strip().lower() not in HOSTED_ALLOWED_HOSTS:
            raise GitInvalidUrlError("Blocked repository host: only allowlisted public Git hosts are permitted in hosted mode.")
        if check_ssrf:
            validate_remote_host_ssrf(host)
        return

    parsed = urlparse(url)
    if parsed.scheme in ("https", "http", "git", "ssh"):
        if not parsed.netloc:
            raise GitInvalidUrlError("Unable to clone repository: invalid repository URL.")
        # Reject embedded credentials in userinfo (parser-differential SSRF defense, e.g. github.com@127.0.0.1)
        if parsed.username or parsed.password:
            raise GitInvalidUrlError("Unable to clone repository: embedded credentials in URL are not allowed.")
        # Path should contain at least a repository identifier (e.g. /user/repo or /repo)
        path = parsed.path.strip("/")
        if not path:
            raise GitInvalidUrlError("Unable to clone repository: invalid repository URL.")
        if hosted_allowlist and (parsed.hostname or "").strip().lower() not in HOSTED_ALLOWED_HOSTS:
            raise GitInvalidUrlError("Blocked repository host: only allowlisted public Git hosts are permitted in hosted mode.")
        if check_ssrf and parsed.hostname:
            validate_remote_host_ssrf(parsed.hostname)
        return

    raise GitInvalidUrlError("Unable to clone repository: invalid repository URL.")


def safe_rmtree(path: Path | str) -> None:
    """
    Safely removes a directory tree, handling Windows read-only file attributes
    (commonly placed on .git files/packfiles) so cleanup never fails or leaves files behind.
    """
    target = Path(path)
    if not target.exists():
        return

    def _remove_readonly(func, subpath, _):
        try:
            os.chmod(subpath, stat.S_IWRITE | stat.S_IREAD)
            func(subpath)
        except Exception:
            pass

    try:
        shutil.rmtree(target, onerror=_remove_readonly)
    except Exception:
        shutil.rmtree(target, ignore_errors=True)


def validate_git_ref(ref: str) -> str:
    """Validates a Git branch, tag, or ref name to prevent option injection."""
    cleaned = ref.strip()
    if not cleaned or cleaned.startswith("-"):
        raise GitInvalidUrlError("Unable to clone repository: invalid branch or ref.")
    if any(c in cleaned for c in "\0\r\n\t ") or ".." in cleaned:
        raise GitInvalidUrlError("Unable to clone repository: invalid branch or ref.")
    return cleaned


def _sanitized_git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_CONFIG_")}
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_ASKPASS"] = ""
    env["GCM_INTERACTIVE"] = "never"
    return env


def clone_repository(
    url: str,
    dest_dir: Path | str,
    ref: str | None = None,
    timeout_seconds: int = 60,
) -> Path:
    """
    Clones a remote Git repository into dest_dir safely and reliably without executing
    arbitrary repository code.
    """
    git_bin = shutil.which("git")
    if not git_bin:
        raise GitUnavailableError("Git executable was not found. Install Git and try again.")

    validate_git_url(url)
    validated_ref = validate_git_ref(ref) if ref is not None else None

    dest_path = Path(dest_dir)
    dest_path.parent.mkdir(parents=True, exist_ok=True)

    env = _sanitized_git_env()
    cleaned_url = url.strip()
    file_allow = "always" if cleaned_url.startswith("file://") else "never"

    # Assemble clone command with protocol allowlist, disabled hooks/fsmonitor/LFS, and no submodules.
    cmd = [
        git_bin,
        "-c", "core.hooksPath=/dev/null",
        "-c", "core.fsmonitor=false",
        "-c", "protocol.allow=never",
        "-c", "protocol.https.allow=always",
        "-c", "protocol.http.allow=always",
        "-c", "protocol.ssh.allow=always",
        "-c", "protocol.git.allow=always",
        "-c", f"protocol.file.allow={file_allow}",
        "-c", "filter.lfs.smudge=",
        "-c", "filter.lfs.clean=",
        "-c", "filter.lfs.process=",
        "-c", "filter.lfs.required=false",
        "clone",
        "--depth", "1",
        "--no-recurse-submodules",
    ]
    if validated_ref:
        cmd.extend(["--branch", validated_ref])
    cmd.extend(["--", cleaned_url, str(dest_path)])

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        raise GitCloneError("Unable to clone repository: operation timed out.")
    except OSError as exc:
        raise GitCloneError(f"Unable to clone repository: {exc}")

    if proc.returncode != 0:
        stderr = (proc.stderr or "").strip()
        stderr_lower = stderr.lower()

        # Check for invalid URL errors from git
        if (
            "is not a valid repository name" in stderr_lower
            or ("protocol" in stderr_lower and "is not supported" in stderr_lower)
            or "malformed url" in stderr_lower
            or "invalid url" in stderr_lower
        ):
            raise GitInvalidUrlError("Unable to clone repository: invalid repository URL.")

        # Check for not found / inaccessible / auth errors
        if (
            "not found" in stderr_lower
            or "does not exist" in stderr_lower
            or "could not resolve host" in stderr_lower
            or "authentication failed" in stderr_lower
            or "permission denied" in stderr_lower
            or "access denied" in stderr_lower
            or "terminal prompts disabled" in stderr_lower
            or "remote branch" in stderr_lower
        ):
            raise GitRepoNotFoundError("Unable to clone repository: repository not found or inaccessible.")

        # Generic clone failure - prefer the fatal:/error: diagnostic line over trailing boilerplate.
        lines = [ln.strip() for ln in stderr.splitlines() if ln.strip()]
        fatal_lines = [ln for ln in lines if ln.lower().startswith(("fatal:", "error:"))]
        err_msg = fatal_lines[-1] if fatal_lines else (lines[-1] if lines else f"exit code {proc.returncode}")
        raise GitCloneError(f"Unable to clone repository: {err_msg}")

    return dest_path


@contextmanager
def acquire_repository(
    target: str,
    ref: str | None = None,
) -> Generator[tuple[Path, Path | None], None, None]:
    """
    Context manager that acquires a target (file, directory, or remote Git repository).
    Yields (path_to_review, base_dir_for_relative_paths).
    If target is a remote Git URL:
      - Creates a temporary directory
      - Clones the repository
      - Yields (clone_path, clone_path)
      - Safely cleans up the temporary directory in finally block
    If target is a local path:
      - Yields (Path(target), None)
    """
    if is_git_url(target):
        temp_dir = tempfile.mkdtemp(prefix="review_sentinel_")
        clone_dest = Path(temp_dir) / "repo"
        try:
            clone_repository(target, clone_dest, ref=ref)
            yield clone_dest, clone_dest
        finally:
            safe_rmtree(temp_dir)
    else:
        yield Path(target), None


def _extract_safe_py_from_zip(
    zip_path: Path,
    resolved_root: Path,
    *,
    max_files: int = 1000,
    max_file_bytes: int = 2_000_000,
    max_uncompressed_bytes: int = 100_000_000,
    max_compression_ratio: float = 100.0,
) -> int:
    """Safely extracts .py files from a zipball with strict zip-bomb, symlink, and traversal guards."""
    extracted = 0
    total_uncompressed = 0
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            if info.is_dir() or not info.filename.endswith(".py"):
                continue
            if info.file_size > max_file_bytes:
                continue
            if info.compress_size > 0 and (info.file_size / info.compress_size) > max_compression_ratio:
                raise GitCloneError("Unable to extract GitHub archive: suspicious compression ratio (zip-bomb guard).")
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                continue
            rel_parts = Path(info.filename).parts
            if len(rel_parts) <= 1:
                continue
            stripped_rel = Path(*rel_parts[1:])
            dest = (resolved_root / stripped_rel).resolve()
            if not dest.is_relative_to(resolved_root):
                continue
            extracted += 1
            if extracted > max_files:
                raise GitCloneError(f"Unable to extract GitHub archive: Python file count exceeds {max_files} limit.")
            total_uncompressed += info.file_size
            if total_uncompressed > max_uncompressed_bytes:
                raise GitCloneError(
                    f"Unable to extract GitHub archive: uncompressed size exceeds {max_uncompressed_bytes // 1_000_000} MB limit."
                )
            dest.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, open(dest, "wb") as dst:
                shutil.copyfileobj(src, dst)
    return extracted


@contextmanager
def acquire_github_archive(
    url: str,
    ref: str | None = None,
    max_zip_bytes: int = 60_000_000,
    max_uncompressed_bytes: int = 100_000_000,
    max_files: int = 1000,
) -> Generator[tuple[Path, Path], None, None]:
    """
    Pure-Python fallback for serverless environments (e.g. Vercel) without the git binary.
    Primary path: single-request streaming zipball (avoids raw.githubusercontent.com throttling).
    Fallback path: GitHub recursive Trees API fetching only .py files (if zipball fails or exceeds size limit).
    """
    validate_git_url(url, allow_file_url=False, check_ssrf=True, hosted_allowlist=True)
    parsed = urlparse(url.strip())
    if parsed.scheme != "https" or parsed.netloc.lower() not in {"github.com", "www.github.com"}:
        raise GitUnavailableError("Git executable was not found, and archive fallback only supports https://github.com/ URLs.")
    parts = [p for p in parsed.path.strip("/").split("/") if p]
    if len(parts) < 2:
        raise GitInvalidUrlError("Unable to clone repository: invalid repository URL.")
    owner, repo = parts[0], parts[1].removesuffix(".git")
    validated_ref = validate_git_ref(ref) if ref else "HEAD"

    temp_dir = tempfile.mkdtemp(prefix="review_sentinel_zip_")
    extract_root = Path(temp_dir) / "repo"
    extract_root.mkdir(parents=True, exist_ok=True)
    resolved_root = extract_root.resolve()

    try:
        # 1. Primary fast path: single-request streaming zipball download (1 HTTP request vs N raw fetches).
        zip_url = f"https://api.github.com/repos/{owner}/{repo}/zipball/{quote(validated_ref, safe='')}"
        zip_req = urllib.request.Request(zip_url, headers=_github_headers("application/vnd.github+json"))
        zip_path = Path(temp_dir) / "archive.zip"
        zip_err: Exception | None = None
        total_read = 0
        try:
            with _safe_urlopen(zip_req, timeout=25) as resp, open(zip_path, "wb") as zout:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total_read += len(chunk)
                    if total_read > max_zip_bytes:
                        raise GitCloneError(
                            f"Unable to download GitHub archive: repository exceeds {max_zip_bytes // 1_000_000} MB serverless limit."
                        )
                    zout.write(chunk)
            _extract_safe_py_from_zip(
                zip_path,
                resolved_root,
                max_files=max_files,
                max_uncompressed_bytes=max_uncompressed_bytes,
            )
            zip_path.unlink(missing_ok=True)
            yield extract_root, extract_root
            return
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise GitRepoNotFoundError("Unable to clone repository: repository not found or inaccessible.") from exc
            zip_err = exc
        except GitInvalidUrlError:
            raise
        except GitCloneError as exc:
            if "zip-bomb" in str(exc):
                raise
            zip_err = exc
        except Exception as exc:
            zip_err = exc
        finally:
            zip_path.unlink(missing_ok=True)

        # 2. Fallback: GitHub Trees API (useful when repo archive exceeds 60 MB due to large non-Python assets).
        tree_url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/{quote(validated_ref, safe='')}?recursive=1"
        tree_req = urllib.request.Request(
            tree_url,
            headers=_github_headers("application/vnd.github+json"),
        )
        tree_data = None
        try:
            with _safe_urlopen(tree_req, timeout=15) as resp:
                tree_data = json.loads(resp.read(5_000_000).decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise GitRepoNotFoundError("Unable to clone repository: repository not found or inaccessible.") from exc
        except GitInvalidUrlError:
            raise
        except Exception:
            tree_data = None

        if isinstance(tree_data, dict) and isinstance(tree_data.get("tree"), list) and not tree_data.get("truncated"):
            py_items = [
                item
                for item in tree_data["tree"]
                if item.get("type") == "blob"
                and str(item.get("path", "")).endswith(".py")
                and int(item.get("size") or 0) <= 1_048_576
            ][:300]

            def _fetch_py(item: dict[str, object]) -> None:
                rel_str = str(item["path"])
                dest = (resolved_root / rel_str).resolve()
                if not dest.is_relative_to(resolved_root):
                    return
                raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{quote(validated_ref, safe='')}/{quote(rel_str, safe='/')}"
                r = urllib.request.Request(raw_url, headers=_github_headers())
                with _safe_urlopen(r, timeout=15) as resp:
                    data = resp.read(1_048_577)
                if len(data) <= 1_048_576:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(data)

            if py_items:
                with ThreadPoolExecutor(max_workers=8) as pool:
                    list(pool.map(_fetch_py, py_items))
            yield extract_root, extract_root
            return

        raise GitCloneError(f"Unable to download GitHub archive: {zip_err or 'fallback unavailable'}")
        yield extract_root, extract_root
    finally:
        safe_rmtree(temp_dir)


def get_diff_python_files(repo_dir: Path | str, base_ref: str = "HEAD") -> list[str]:
    """
    Returns sorted Python file paths changed relative to base_ref (plus untracked .py files)
    within a local Git repository. Validates base_ref to prevent option injection.
    """
    git_bin = shutil.which("git")
    if not git_bin:
        raise GitUnavailableError("Git executable was not found. Install Git and try again.")
    validated_ref = validate_git_ref(base_ref)
    root = Path(repo_dir).resolve()

    env = _sanitized_git_env()
    diff_cmd = [
        git_bin,
        "-c", "core.fsmonitor=false",
        "-c", "core.hooksPath=/dev/null",
        "-c", "diff.external=",
        "-c", "core.pager=cat",
        "-C", str(root),
        "diff",
        "--name-only",
        "--no-ext-diff",
        "--no-textconv",
        "--diff-filter=ACMRTUXB",
        validated_ref,
        "--",
    ]
    proc = subprocess.run(diff_cmd, capture_output=True, text=True, env=env, timeout=30)
    if proc.returncode != 0:
        err = (proc.stderr or "").strip()
        raise GitError(f"Unable to compute git diff: {err or f'exit code {proc.returncode}'}")

    untracked_cmd = [
        git_bin,
        "-c", "core.fsmonitor=false",
        "-c", "core.hooksPath=/dev/null",
        "-C", str(root),
        "ls-files",
        "--others",
        "--exclude-standard",
        "--",
        "*.py",
    ]
    untracked = subprocess.run(untracked_cmd, capture_output=True, text=True, env=env, timeout=30)

    candidates: set[str] = set()
    for output in (proc.stdout, untracked.stdout if untracked.returncode == 0 else ""):
        for line in (output or "").splitlines():
            rel = line.strip()
            if rel.endswith(".py"):
                full = (root / rel).resolve()
                if full.is_relative_to(root) and full.is_file() and not full.is_symlink():
                    candidates.add(str(full))
    return sorted(candidates)
