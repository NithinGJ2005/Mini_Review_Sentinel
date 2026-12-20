from __future__ import annotations

import ast
import hashlib
import json
import math
import re
from pathlib import Path

from .models import Finding, Severity

TIER1_PATTERNS: list[tuple[str, str, re.Pattern[str], float]] = [
    ("SEC-T1-AWS-KEY", "AWS Access Key ID", re.compile(r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"), 0.95),
    (
        "SEC-T1-GH-PAT",
        "GitHub Personal/App Token",
        re.compile(r"\b((?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}))\b"),
        0.98,
    ),
    ("SEC-T1-STRIPE-LIVE", "Stripe Live Secret Key", re.compile(r"\b((?:sk|rk)_live_[0-9a-zA-Z]{24,})\b"), 0.98),
    ("SEC-T1-OPENAI", "OpenAI API Key", re.compile(r"\b(sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,})\b"), 0.92),
    ("SEC-T1-ANTHROPIC", "Anthropic API Key", re.compile(r"\b(sk-ant-api03-[A-Za-z0-9_-]{40,})\b"), 0.96),
    (
        "SEC-T1-SLACK",
        "Slack Token",
        re.compile(r"\b(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{20,})\b"),
        0.96,
    ),
    (
        "SEC-T1-PEM",
        "Private Key PEM Block",
        re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----)"),
        0.98,
    ),
    ("SEC-T1-GOOGLE", "Google API Key", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"), 0.95),
    (
        "SEC-T1-DB-URI",
        "Database URI with credentials",
        re.compile(r"(?i)\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp)://[^:\s/'\"]+:[^@\s/'\"]{6,}@[^\s'\"]+)"),
        0.93,
    ),
]

KNOWN_EXAMPLE_LITERALS = {
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
}

PLACEHOLDER_TOKENS = (
    "example",
    "sample",
    "dummy",
    "fake",
    "mock",
    "stub",
    "placeholder",
    "changeme",
    "change_me",
    "change-me",
    "replace_me",
    "replace-me",
    "your_",
    "your-",
    "<secret>",
    "<api_key>",
    "<password>",
    "<token>",
    "todo",
    "fixme",
    "test",
    "testing",
    "staging-test",
    "dev-only",
    "local-dev",
    "not-a-secret",
    "redacted",
    "hunter2",
    "password123",
    "secret123",
    "admin123",
    "qwerty",
    "foobar",
    "xxxx",
    "0000",
    "1111",
    "1234",
)

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
TEMPLATE_RE = re.compile(r"^(\$\{[^}]+\}|\{\{[^}]+\}\}|<[^>]+>|%[A-Z0-9_]+%|\$[A-Z0-9_]+)$")
SQL_OR_PROSE_RE = re.compile(
    r"(?:\b(?:SELECT|UNION|DROP|INSERT|DELETE|UPDATE|WHERE|FROM|MATCH|NEAR)\b|--|/\*|\*/|;\s*$|'\s*OR\s*')",
    re.IGNORECASE,
)
SENSITIVE_VAR_RE = re.compile(
    r"(?:^|_)(?:password|passwd|pwd|secret|api_?key|access_?key|auth_?token|access_?token|"
    r"refresh_?token|bearer_?token|private_?key|client_?secret|signing_?key|jwt_?secret|"
    r"db_?pass|database_?password)(?:$|_)",
    re.IGNORECASE,
)
INLINE_SUPPRESS_SAME = re.compile(
    r"(?:#|//)\s*(?:pragma:\s*allowlist\s+secret|gitleaks:allow|nosec(?:\s+[A-Z0-9,\s]+)?|"
    r"sentinel:\s*ignore(?:\[([^\]]+)\])?\s*(.*))$",
    re.IGNORECASE,
)
INLINE_SUPPRESS_NEXT = re.compile(
    r"(?:#|//)\s*pragma:\s*allowlist\s+nextline\s+secret",
    re.IGNORECASE,
)

_REPEATED_CHAR_RE = re.compile(r"^(.)\1{5,}$")
_INLINE_IGNORE_RE = re.compile(r"#\s*sentinel:\s*ignore(?:\[([^\]]+)\])?\s+(.+)$", re.IGNORECASE)
_RULE_TAG_MATCHERS = {
    "sqli": ("sql injection",),
    "eval": ("dangerous use of eval",),
    "exec": ("dangerous use of exec",),
    "cmd": ("command injection",),
    "deser": ("unsafe deserialization", "unsafe yaml deserialization"),
    "mktemp": ("insecure temporary file",),
    "secret": ("hard-coded", "possible synthetic secret", "possible hard-coded secret", "high-specificity"),
    "tls": ("disabled tls verification",),
    "tarslip": ("tar slip",),
    "ssti": ("template injection", "disabled template autoescape"),
    "trojan": ("trojan source",),
}

SQL_EXEC_METHODS = {"execute", "executemany", "executescript"}
SUBPROCESS_SHELL_FUNCS = {"run", "Popen", "call", "check_output", "check_call"}
SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"}
HTTP_CLIENT_MODULES = {"requests", "httpx"}
_TROJAN_OR_TAG_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def is_test_or_fixture_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lower().lstrip("./")
    parts = norm.split("/")
    test_dirs = {"test", "tests", "__tests__", "spec", "specs", "fixtures", "fixture", "mocks", "mock", "testing"}
    if any(p in test_dirs for p in parts[:-1]):
        return True
    fname = parts[-1]
    return (
        fname.startswith("test_")
        or fname.endswith(("_test.py", ".test.ts", ".test.tsx", ".spec.ts", ".spec.js"))
        or fname == "conftest.py"
    )


def is_docs_or_template_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lower()
    return (
        norm.startswith("docs/")
        or norm.endswith((".md", ".example", ".sample", ".template", ".tmpl"))
        or ".env.example" in norm
    )


def load_detect_secrets_baseline(repo_root: Path) -> set[tuple[str, str]]:
    """Honor non-confirmed baseline hashes in .secrets.baseline (Tier-2 only)."""
    baseline_path = repo_root / ".secrets.baseline"
    entries: set[tuple[str, str]] = set()
    if not baseline_path.exists():
        return entries
    try:
        data = json.loads(baseline_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return entries
    for fname, items in data.get("results", {}).items():
        norm = fname.replace("\\", "/").lstrip("./")
        for item in items:
            if item.get("is_secret") is not True and item.get("hashed_secret"):
                entries.add((norm, item["hashed_secret"]))
    return entries


def _is_non_secret_literal(val: str) -> tuple[bool, str]:
    s = val.strip()
    if len(s) < 8:
        return True, "too_short"
    if TEMPLATE_RE.match(s) or "${" in s or "{{" in s:
        return True, "template_placeholder"
    if UUID_RE.match(s):
        return True, "uuid"
    if len(set(s)) <= 3 or _REPEATED_CHAR_RE.match(s):
        return True, "low_charset_diversity"
    if SQL_OR_PROSE_RE.search(s) or s.count(" ") >= 2:
        return True, "sql_or_prose_payload"
    low = s.lower()
    for tok in PLACEHOLDER_TOKENS:
        if tok in low:
            return True, f"placeholder:{tok}"
    if low in "abcdefghijklmnopqrstuvwxyz0123456789" or low in "0123456789abcdefghijklmnopqrstuvwxyz":
        return True, "sequential_string"
    return False, ""


def _extract_python_secret_assignments(tree: ast.AST) -> list[tuple[int, str, str]]:
    """Extract (line, var_name, literal) strictly from Python AST nodes (skips comments & env lookups)."""
    results: list[tuple[int, str, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            for target in node.targets:
                if isinstance(target, ast.Name) and SENSITIVE_VAR_RE.search(target.id):
                    results.append((node.lineno, target.id, node.value.value))
                elif isinstance(target, ast.Attribute) and SENSITIVE_VAR_RE.search(target.attr):
                    results.append((node.lineno, target.attr, node.value.value))
                elif (
                    isinstance(target, ast.Subscript)
                    and isinstance(target.slice, ast.Constant)
                    and isinstance(target.slice.value, str)
                    and SENSITIVE_VAR_RE.search(target.slice.value)
                ):
                    results.append((node.lineno, target.slice.value, node.value.value))
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            if isinstance(node.target, ast.Name) and SENSITIVE_VAR_RE.search(node.target.id):
                results.append((node.lineno, node.target.id, node.value.value))
        elif (
            isinstance(node, ast.keyword)
            and node.arg
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            if SENSITIVE_VAR_RE.search(node.arg):
                results.append((node.lineno, node.arg, node.value.value))
        elif isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if (
                    isinstance(k, ast.Constant)
                    and isinstance(k.value, str)
                    and isinstance(v, ast.Constant)
                    and isinstance(v.value, str)
                    and SENSITIVE_VAR_RE.search(k.value)
                ):
                    results.append((v.lineno, k.value, v.value))
    return results


def _is_line_secret_suppressed(lines: list[str], line_no: int, finding_name: str = "hard-coded secret") -> str | None:
    idx = line_no - 1
    if 0 <= idx < len(lines):
        m = INLINE_SUPPRESS_SAME.search(lines[idx])
        if m:
            matched_text = m.group(0).strip()
            if "sentinel:" in matched_text.lower():
                tags_raw, reason = m.group(1), (m.group(2) or "").strip()
                if len(reason) >= 5 and _rule_matches_tag(finding_name, tags_raw):
                    return f"inline:{matched_text}"
            else:
                return f"inline:{matched_text}"
    if idx - 1 >= 0:
        m = INLINE_SUPPRESS_NEXT.search(lines[idx - 1])
        if m:
            return f"prevline:{m.group(0).strip()}"
        if lines[idx - 1].lstrip().startswith("#"):
            m_ign = _INLINE_IGNORE_RE.search(lines[idx - 1])
            if m_ign and len(m_ign.group(2).strip()) >= 5 and _rule_matches_tag(finding_name, m_ign.group(1)):
                return f"prevline:{m_ign.group(0).strip()}"
    return None


def _attr_chain(node: ast.AST) -> str | None:
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return None


class _StaticAnalyzer(ast.NodeVisitor):
    """Single-pass, scope-aware AST analyzer for deterministic Python security checks."""

    def __init__(self, file: str) -> None:
        self.file = file
        self.findings: list[Finding] = []
        self._scopes: list[dict[str, tuple[ast.AST, int]]] = [{}]
        self._aliases: dict[str, str] = {}

    def _resolve_chain(self, node: ast.AST) -> str | None:
        raw = _attr_chain(node)
        if not raw:
            return None
        head, *rest = raw.split(".")
        mapped = self._aliases.get(head, head)
        return ".".join([mapped, *rest]) if rest else mapped

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            bound = alias.asname or alias.name.split(".")[0]
            self._aliases[bound] = alias.name if alias.asname else bound

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            if alias.name == "*":
                continue
            bound = alias.asname or alias.name
            self._aliases[bound] = f"{mod}.{alias.name}" if mod else alias.name

    def _push_scope(self) -> None:
        self._scopes.append({})

    def _pop_scope(self) -> None:
        self._scopes.pop()

    def _set_var(self, name: str, value: ast.AST, line: int) -> None:
        self._scopes[-1][name] = (value, line)

    def _get_var(self, name: str) -> tuple[ast.AST, int] | None:
        for scope in reversed(self._scopes):
            if name in scope:
                return scope[name]
        return None

    def _resolve_expr(self, node: ast.AST, default_line: int, depth: int = 0) -> tuple[ast.AST, int]:
        if depth >= 5 or not isinstance(node, ast.Name):
            return node, getattr(node, "lineno", default_line)
        bound = self._get_var(node.id)
        if bound is None:
            return node, getattr(node, "lineno", default_line)
        target_node, target_line = bound
        if isinstance(target_node, ast.Name) and target_node.id != node.id:
            return self._resolve_expr(target_node, target_line, depth + 1)
        return target_node, target_line

    def _is_safe_placeholder_expr(self, node: ast.AST, depth: int = 0) -> bool:
        """Returns True only for provably safe SQL placeholder builders like ','.join('?' for _ in x)."""
        resolved, _ = self._resolve_expr(node, 0, depth)
        if not (
            isinstance(resolved, ast.Call)
            and isinstance(resolved.func, ast.Attribute)
            and resolved.func.attr == "join"
            and len(resolved.args) == 1
        ):
            return False
        sep = resolved.func.value
        if not (isinstance(sep, ast.Constant) and isinstance(sep.value, str) and sep.value.strip() == ","):
            return False

        arg = resolved.args[0]
        # Pattern 1: ",".join("?" for _ in items) or ",".join(["?" for _ in items])
        if isinstance(arg, (ast.GeneratorExp, ast.ListComp)):
            elt = arg.elt
            return isinstance(elt, ast.Constant) and elt.value in {"?", "%s"}
        # Pattern 2: ",".join(["?"] * len(items))
        if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Mult):
            for side in (arg.left, arg.right):
                if (
                    isinstance(side, ast.List)
                    and len(side.elts) == 1
                    and isinstance(side.elts[0], ast.Constant)
                    and side.elts[0].value in {"?", "%s"}
                ):
                    return True
        return False

    def _is_static_expr(self, node: ast.AST, depth: int = 0) -> bool:
        if depth >= 5:
            return False
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return True
        if isinstance(node, ast.Name):
            bound = self._get_var(node.id)
            if bound is None:
                return False
            return self._is_static_expr(bound[0], depth + 1)
        if isinstance(node, ast.JoinedStr):
            return not any(isinstance(v, ast.FormattedValue) for v in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self._is_static_expr(node.left, depth + 1) and self._is_static_expr(node.right, depth + 1)
        return False

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._push_scope()
        self.generic_visit(node)
        self._pop_scope()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._push_scope()
        self.generic_visit(node)
        self._pop_scope()

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._push_scope()
        self.generic_visit(node)
        self._pop_scope()

    def _is_dynamic_sql_candidate(self, node: ast.AST) -> bool:
        resolved, _ = self._resolve_expr(node, 0)
        if isinstance(resolved, ast.JoinedStr):
            interpolations = [v for v in resolved.values if isinstance(v, ast.FormattedValue)]
            return any(not self._is_safe_placeholder_expr(v.value) for v in interpolations)
        if isinstance(resolved, ast.BinOp) and isinstance(resolved.op, ast.Add):
            return not self._is_static_expr(resolved)
        if isinstance(resolved, ast.BinOp) and isinstance(resolved.op, ast.Mod):
            return True
        if isinstance(resolved, ast.Call) and isinstance(resolved.func, ast.Attribute) and resolved.func.attr == "format":
            return True
        return False

    def _visit_branch_groups(self, groups: list[list[ast.stmt]]) -> None:
        base = dict(self._scopes[-1])
        branch_scopes: list[dict[str, tuple[ast.AST, int]]] = []
        for stmts in groups:
            if not stmts:
                continue
            self._scopes[-1] = dict(base)
            for stmt in stmts:
                self.visit(stmt)
            branch_scopes.append(dict(self._scopes[-1]))

        merged = dict(base)
        all_vars: set[str] = set()
        for sc in branch_scopes:
            all_vars.update(sc.keys())
        for name in all_vars:
            candidates = [sc[name] for sc in branch_scopes if name in sc]
            # Lattice-join: preserve any tainted/dynamic SQL binding over clean static literals.
            unsafe_hit = next((c for c in candidates if self._is_dynamic_sql_candidate(c[0])), None)
            merged[name] = unsafe_hit if unsafe_hit is not None else candidates[-1]
        self._scopes[-1] = merged

    def visit_If(self, node: ast.If) -> None:
        self.visit(node.test)
        self._visit_branch_groups([node.body, node.orelse])

    def visit_Try(self, node: ast.Try) -> None:
        groups = [node.body] + [h.body for h in node.handlers] + [node.orelse, node.finalbody]
        self._visit_branch_groups(groups)

    def visit_Match(self, node: ast.Match) -> None:
        self.visit(node.subject)
        self._visit_branch_groups([c.body for c in node.cases])

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.visit(node.value)
        if isinstance(node.target, ast.Name):
            self._set_var(node.target.id, node.value, getattr(node, "lineno", 1))

    def visit_For(self, node: ast.For) -> None:
        self.visit(node.iter)
        self._visit_loop([*node.body, *node.orelse])

    def visit_While(self, node: ast.While) -> None:
        self.visit(node.test)
        self._visit_loop([*node.body, *node.orelse])

    def _visit_loop(self, stmts: list[ast.stmt]) -> None:
        if not stmts:
            return
        # Two-pass loop-carried taint propagation.
        self._visit_branch_groups([stmts, []])
        self._visit_branch_groups([stmts, []])

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                self._set_var(target.id, node.value, node.lineno)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if isinstance(node.target, ast.Name) and node.value is not None:
            self._set_var(node.target.id, node.value, node.lineno)
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if isinstance(node.target, ast.Name) and isinstance(node.op, ast.Add):
            synth = ast.BinOp(left=ast.Name(id=node.target.id, ctx=ast.Load()), op=ast.Add(), right=node.value)
            self._set_var(node.target.id, synth, node.lineno)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        self._check_eval_exec(node)
        self._check_sql_injection(node)
        self._check_command_injection(node)
        self._check_unsafe_deserialization(node)
        self._check_insecure_tempfile(node)
        self._check_tls_verification(node)
        self._check_archive_and_template(node)
        self.generic_visit(node)

    def _check_eval_exec(self, node: ast.Call) -> None:
        if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
            name = node.func.id
            self.findings.append(
                Finding(
                    file=self.file,
                    line=node.lineno,
                    finding=f"Dangerous use of {name}()",
                    severity=Severity.HIGH,
                    evidence=f"The call invokes built-in {name}(), which can execute attacker-controlled Python code.",
                    recommendation=f"Avoid {name}(); use a safe parser or a constrained API for the required operation.",
                    source="deterministic:ast",
                )
            )

    def _check_sql_injection(self, node: ast.Call) -> None:
        if not (isinstance(node.func, ast.Attribute) and node.func.attr in SQL_EXEC_METHODS and node.args):
            return
        query = node.args[0]
        query_node, query_line = self._resolve_expr(query, node.lineno)

        unsafe = False
        evidence = ""
        if isinstance(query_node, ast.JoinedStr):
            interpolations = [v for v in query_node.values if isinstance(v, ast.FormattedValue)]
            if any(not self._is_safe_placeholder_expr(v.value) for v in interpolations):
                unsafe = True
                evidence = "The SQL query is an f-string containing interpolated expressions before execute()."
        elif isinstance(query_node, ast.BinOp) and isinstance(query_node.op, ast.Add) and not self._is_static_expr(query_node):
            unsafe = True
            evidence = "The SQL query is built by concatenating expressions before execute()."
        elif isinstance(query_node, ast.BinOp) and isinstance(query_node.op, ast.Mod):
            unsafe = True
            evidence = "The SQL query uses '%' string interpolation before execute()."
        elif isinstance(query_node, ast.Call) and isinstance(query_node.func, ast.Attribute) and query_node.func.attr == "format":
            unsafe = True
            evidence = "The SQL query uses str.format() interpolation before execute()."

        if unsafe:
            if query_line != node.lineno:
                evidence += f" Unsafe query constructed at line {query_line} and executed at line {node.lineno}."
            if len(node.args) >= 2:
                evidence += " Passing separate parameters does not neutralize dynamic query interpolation."
            self.findings.append(
                Finding(
                    file=self.file,
                    line=query_line,
                    finding="SQL Injection",
                    severity=Severity.HIGH,
                    evidence=evidence,
                    recommendation="Use a parameterized query with placeholders and pass user-controlled values separately.",
                    source="deterministic:ast",
                )
            )

    def _check_command_injection(self, node: ast.Call) -> None:
        chain = self._resolve_chain(node.func)
        if not chain:
            return
        if chain in {"os.system", "os.popen"} and node.args:
            cmd_node, _ = self._resolve_expr(node.args[0], node.lineno)
            if not self._is_static_expr(cmd_node):
                self.findings.append(
                    Finding(
                        file=self.file,
                        line=node.lineno,
                        finding="Command Injection",
                        severity=Severity.HIGH,
                        evidence=f"Dynamic command passed to {chain}() executes via the system shell.",
                        recommendation="Use subprocess.run([...], shell=False) with an argument list instead of a shell command string.",
                        source="deterministic:ast",
                    )
                )
            return

        if chain.startswith("subprocess.") and chain.split(".", 1)[1] in SUBPROCESS_SHELL_FUNCS:
            shell_true = False
            for kw in node.keywords:
                if kw.arg == "shell":
                    resolved_kw, _ = self._resolve_expr(kw.value, node.lineno)
                    if isinstance(resolved_kw, ast.Constant) and resolved_kw.value is True:
                        shell_true = True
                        break
                elif kw.arg is None:
                    resolved_dict, _ = self._resolve_expr(kw.value, node.lineno)
                    if isinstance(resolved_dict, ast.Dict):
                        for k_node, v_node in zip(resolved_dict.keys, resolved_dict.values):
                            if isinstance(k_node, ast.Constant) and k_node.value == "shell":
                                rv, _ = self._resolve_expr(v_node, node.lineno)
                                if isinstance(rv, ast.Constant) and rv.value is True:
                                    shell_true = True
                                    break
            if shell_true and node.args:
                cmd_node, _ = self._resolve_expr(node.args[0], node.lineno)
                if not self._is_static_expr(cmd_node):
                    self.findings.append(
                        Finding(
                            file=self.file,
                            line=node.lineno,
                            finding="Command Injection",
                            severity=Severity.HIGH,
                            evidence=f"Dynamic command passed to {chain}() with shell=True.",
                            recommendation="Pass an argument list with shell=False to avoid shell interpretation.",
                            source="deterministic:ast",
                        )
                    )

    def _check_unsafe_deserialization(self, node: ast.Call) -> None:
        chain = self._resolve_chain(node.func)
        if not chain:
            return
        if chain in {
            "pickle.load",
            "pickle.loads",
            "cPickle.load",
            "cPickle.loads",
            "marshal.loads",
            "joblib.load",
            "dill.load",
            "dill.loads",
            "cloudpickle.load",
            "cloudpickle.loads",
        }:
            self.findings.append(
                Finding(
                    file=self.file,
                    line=node.lineno,
                    finding="Unsafe deserialization",
                    severity=Severity.HIGH,
                    evidence=f"{chain}() can execute arbitrary code when deserializing untrusted data.",
                    recommendation="Use a safe data format such as JSON instead of pickle/dill/joblib for untrusted input.",
                    source="deterministic:ast",
                )
            )
        elif chain == "torch.load":
            has_weights_only = any(
                kw.arg == "weights_only" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if not has_weights_only:
                self.findings.append(
                    Finding(
                        file=self.file,
                        line=node.lineno,
                        finding="Unsafe deserialization",
                        severity=Severity.HIGH,
                        evidence="torch.load() without weights_only=True uses pickle and can execute arbitrary code.",
                        recommendation="Pass weights_only=True (on PyTorch >= 2.6.0) or use safetensors.",
                        source="deterministic:ast",
                    )
                )
        elif chain == "yaml.unsafe_load":
            self.findings.append(
                Finding(
                    file=self.file,
                    line=node.lineno,
                    finding="Unsafe YAML deserialization",
                    severity=Severity.HIGH,
                    evidence="yaml.unsafe_load() allows arbitrary Python object construction.",
                    recommendation="Use yaml.safe_load() or yaml.load(..., Loader=yaml.SafeLoader).",
                    source="deterministic:ast",
                )
            )
        elif chain == "yaml.load":
            loader_kw = next((kw for kw in node.keywords if kw.arg == "Loader"), None)
            loader_name = None
            if loader_kw is not None:
                if isinstance(loader_kw.value, ast.Attribute):
                    loader_name = loader_kw.value.attr
                elif isinstance(loader_kw.value, ast.Name):
                    loader_name = loader_kw.value.id
            if loader_name not in SAFE_YAML_LOADERS:
                self.findings.append(
                    Finding(
                        file=self.file,
                        line=node.lineno,
                        finding="Unsafe YAML deserialization",
                        severity=Severity.HIGH,
                        evidence="yaml.load() without SafeLoader can instantiate arbitrary objects.",
                        recommendation="Use yaml.safe_load() or pass Loader=yaml.SafeLoader.",
                        source="deterministic:ast",
                    )
                )

    def _check_insecure_tempfile(self, node: ast.Call) -> None:
        chain = self._resolve_chain(node.func)
        if chain == "tempfile.mktemp":
            self.findings.append(
                Finding(
                    file=self.file,
                    line=node.lineno,
                    finding="Insecure temporary file creation",
                    severity=Severity.MEDIUM,
                    evidence="tempfile.mktemp() is vulnerable to race conditions (TOCTOU) between name generation and file creation.",
                    recommendation="Use tempfile.NamedTemporaryFile() or tempfile.mkstemp() instead.",
                    source="deterministic:ast",
                )
            )

    def _check_tls_verification(self, node: ast.Call) -> None:
        chain = self._resolve_chain(node.func)
        if not chain:
            return
        if chain == "ssl._create_unverified_context":
            self.findings.append(
                Finding(
                    file=self.file,
                    line=node.lineno,
                    finding="Disabled TLS Verification",
                    severity=Severity.HIGH,
                    evidence="ssl._create_unverified_context() disables TLS certificate validation.",
                    recommendation="Use ssl.create_default_context() with valid CA verification.",
                    source="deterministic:ast",
                )
            )
            return
        if chain.split(".")[0] in HTTP_CLIENT_MODULES:
            for kw in node.keywords:
                if kw.arg == "verify":
                    rv, _ = self._resolve_expr(kw.value, node.lineno)
                    if isinstance(rv, ast.Constant) and rv.value is False:
                        self.findings.append(
                            Finding(
                                file=self.file,
                                line=node.lineno,
                                finding="Disabled TLS Verification",
                                severity=Severity.HIGH,
                                evidence=f"{chain}(..., verify=False) disables TLS certificate validation.",
                                recommendation="Remove verify=False or pass a valid CA bundle path.",
                                source="deterministic:ast",
                            )
                        )
                        break

    def _check_archive_and_template(self, node: ast.Call) -> None:
        chain = self._resolve_chain(node.func)
        if isinstance(node.func, ast.Attribute) and node.func.attr == "extractall":
            is_tarfile_call = bool(chain and ("tar" in chain.lower() or chain.startswith("tarfile.")))
            if not is_tarfile_call and isinstance(node.func.value, ast.Call):
                inner_chain = self._resolve_chain(node.func.value.func)
                is_tarfile_call = bool(inner_chain and inner_chain.startswith("tarfile."))
            if is_tarfile_call:
                has_filter = any(kw.arg == "filter" for kw in node.keywords)
                if not has_filter:
                    self.findings.append(
                        Finding(
                            file=self.file,
                            line=node.lineno,
                            finding="Tar Slip / Unsafe Archive Extraction",
                            severity=Severity.HIGH,
                            evidence="tarfile extractall() without filter='data' allows path traversal during archive extraction.",
                            recommendation="Pass filter='data' (PEP 706) when calling tarfile extractall().",
                            source="deterministic:ast",
                        )
                    )
        if not chain:
            return
        if chain == "jinja2.Environment":
            for kw in node.keywords:
                if kw.arg == "autoescape":
                    rv, _ = self._resolve_expr(kw.value, node.lineno)
                    if isinstance(rv, ast.Constant) and rv.value is False:
                        self.findings.append(
                            Finding(
                                file=self.file,
                                line=node.lineno,
                                finding="Disabled Template Autoescape",
                                severity=Severity.HIGH,
                                evidence="jinja2.Environment(autoescape=False) disables XSS escaping.",
                                recommendation="Enable autoescape=True or jinja2.select_autoescape().",
                                source="deterministic:ast",
                            )
                        )
        elif chain == "flask.render_template_string" and node.args:
            arg_node, _ = self._resolve_expr(node.args[0], node.lineno)
            if not self._is_static_expr(arg_node):
                self.findings.append(
                    Finding(
                        file=self.file,
                        line=node.lineno,
                        finding="Server-Side Template Injection",
                        severity=Severity.HIGH,
                        evidence="Dynamic string passed to flask.render_template_string() enables SSTI/RCE.",
                        recommendation="Render a static template file via render_template() with context variables.",
                        source="deterministic:ast",
                    )
                )


def scan_python(
    file: str,
    source: str,
    *,
    rel_path: str | None = None,
    baseline_entries: set[tuple[str, str]] | None = None,
    notes_out: list[str] | None = None,
) -> list[Finding]:
    if "\x00" in source:
        return []
    try:
        tree = ast.parse(source, filename=file)
    except (SyntaxError, ValueError):
        return []  # analysis failure is non-fatal; caller records it
    return _scan_python_ast(
        file,
        source,
        tree,
        rel_path=rel_path,
        baseline_entries=baseline_entries,
        notes_out=notes_out,
    )


def _rule_matches_tag(finding_name: str, tags_raw: str | None) -> bool:
    if not tags_raw:
        return True
    fname = finding_name.lower()
    for raw_tag in tags_raw.split(","):
        tag = raw_tag.strip().lower()
        if not tag:
            continue
        if tag in fname:
            return True
        for prefix in _RULE_TAG_MATCHERS.get(tag, ()):
            if prefix in fname:
                return True
    return False


def _has_justified_ignore(lines: list[str], line_no: int, finding_name: str) -> bool:
    if 0 <= line_no - 1 < len(lines):
        m = _INLINE_IGNORE_RE.search(lines[line_no - 1])
        if m and len(m.group(2).strip()) >= 5 and _rule_matches_tag(finding_name, m.group(1)):
            return True
    if 0 <= line_no - 2 < len(lines) and lines[line_no - 2].lstrip().startswith("#"):
        m = _INLINE_IGNORE_RE.search(lines[line_no - 2])
        if m and len(m.group(2).strip()) >= 5 and _rule_matches_tag(finding_name, m.group(1)):
            return True
    return False


def _scan_python_ast(
    file: str,
    source: str,
    tree: ast.AST,
    *,
    rel_path: str | None = None,
    baseline_entries: set[tuple[str, str]] | None = None,
    notes_out: list[str] | None = None,
) -> list[Finding]:
    analyzer = _StaticAnalyzer(file)
    analyzer.visit(tree)
    findings = analyzer.findings
    lines = source.splitlines()
    notes: list[str] = notes_out if notes_out is not None else []
    norm_path = (rel_path or file).replace("\\", "/").lstrip("./")
    test_path = is_test_or_fixture_path(norm_path)
    doc_path = is_docs_or_template_path(norm_path)
    baseline = baseline_entries or set()

    # Trojan Source / invisible Unicode Tag characters:
    for line_no, line in enumerate(lines, start=1):
        if _TROJAN_OR_TAG_RE.search(line):
            findings.append(
                Finding(
                    file=file,
                    line=line_no,
                    finding="Hidden Unicode / Trojan Source",
                    severity=Severity.HIGH,
                    evidence="Line contains invisible Unicode bidi override or Tag smuggling characters.",
                    recommendation="Remove all bidirectional override and Unicode Tag characters from source code.",
                    source="deterministic:regex",
                    confidence=0.95,
                    tier=1,
                    is_test_path=test_path,
                    rule_id="SEC-TROJAN-UNICODE",
                )
            )

    # Pass 1: Tier-1 provider/PEM secrets (scanned everywhere, including tests/)
    tier1_lines: set[int] = set()
    for line_no, line in enumerate(lines, start=1):
        for rule_id, title, pattern, base_conf in TIER1_PATTERNS:
            for match in pattern.finditer(line):
                val = match.group(1)
                if val in KNOWN_EXAMPLE_LITERALS:
                    notes.append(f"Ignored known example literal for {rule_id} at {norm_path}:{line_no}")
                    continue
                supp = _is_line_secret_suppressed(lines, line_no, "hard-coded secret")
                if supp:
                    notes.append(f"Suppressed {rule_id} at {norm_path}:{line_no} ({supp})")
                    continue
                ent = shannon_entropy(val)
                if rule_id != "SEC-T1-PEM" and ent < 3.0:
                    continue
                tier1_lines.add(line_no)
                conf = round(max(0.85, base_conf - (0.05 if test_path else 0.0)), 2)
                sev = Severity.MEDIUM if doc_path else Severity.HIGH
                findings.append(
                    Finding(
                        file=file,
                        line=line_no,
                        finding="Hard-coded secret",
                        severity=sev,
                        evidence=f"High-specificity {title} pattern matched (entropy={ent:.2f}).",
                        recommendation="Revoke/rotate immediately if active and migrate to a secret manager.",
                        source="deterministic:provider-regex",
                        confidence=conf,
                        tier=1,
                        is_test_path=test_path,
                        entropy=ent,
                        rule_id=rule_id,
                    )
                )

    # Pass 2: Tier-2 generic secret assignments (Python AST + entropy + path weighting)
    if not doc_path:
        for line_no, var_name, literal in _extract_python_secret_assignments(tree):
            if line_no in tier1_lines:
                continue
            supp = _is_line_secret_suppressed(lines, line_no, "hard-coded secret")
            if supp:
                notes.append(f"Suppressed SEC-T2-GENERIC at {norm_path}:{line_no} ({supp})")
                continue
            sha1 = hashlib.sha1(literal.encode("utf-8")).hexdigest()
            if (norm_path, sha1) in baseline:
                notes.append(f"Baseline-allowlisted SEC-T2-GENERIC at {norm_path}:{line_no} (.secrets.baseline)")
                continue
            skip, _reason = _is_non_secret_literal(literal)
            if skip:
                continue
            ent = shannon_entropy(literal)
            if ent < 3.5:
                if not test_path and len(literal) >= 10 and ent >= 2.8:
                    findings.append(
                        Finding(
                            file=file,
                            line=line_no,
                            finding="Possible hard-coded secret (low entropy)",
                            severity=Severity.LOW,
                            evidence=f"Literal assigned to '{var_name}' has low entropy ({ent:.2f}).",
                            recommendation="Verify whether this is a real credential; load from environment if sensitive.",
                            source="deterministic:ast+entropy",
                            confidence=0.35,
                            tier=2,
                            is_test_path=False,
                            entropy=ent,
                            rule_id="SEC-T2-GENERIC-LOWENT",
                        )
                    )
                continue

            if test_path:
                # Asymmetric path weighting: NEVER HIGH, NEVER 1.00, NEVER blocking REJECTED
                findings.append(
                    Finding(
                        file=file,
                        line=line_no,
                        finding="Possible synthetic secret in test fixture",
                        severity=Severity.LOW,
                        evidence=f"High-entropy literal ({ent:.2f}) assigned to '{var_name}' inside test path.",
                        recommendation="Use runtime generation (secrets.token_urlsafe) or '# pragma: allowlist secret'.",
                        source="deterministic:ast+entropy",
                        confidence=0.40,
                        tier=2,
                        is_test_path=True,
                        entropy=ent,
                        rule_id="SEC-T2-GENERIC-TEST",
                    )
                )
            else:
                sev, conf = (Severity.HIGH, 0.80) if (ent >= 4.2 and len(literal) >= 20) else (Severity.MEDIUM, 0.65)
                findings.append(
                    Finding(
                        file=file,
                        line=line_no,
                        finding="Hard-coded high-entropy secret",
                        severity=sev,
                        evidence=f"High-entropy literal ({ent:.2f}, len={len(literal)}) assigned to '{var_name}' in production code.",
                        recommendation="Move the secret to environment variables or a secret manager and rotate if exposed.",
                        source="deterministic:ast+entropy",
                        confidence=conf,
                        tier=2,
                        is_test_path=False,
                        entropy=ent,
                        rule_id="SEC-T2-GENERIC",
                    )
                )

    # De-duplicate same file/line/finding and apply justified inline suppressions.
    unique: dict[tuple[str, int, str], Finding] = {}
    for f in findings:
        if _has_justified_ignore(lines, f.line, f.finding):
            notes.append(f"Suppressed '{f.finding}' at {norm_path}:{f.line} (sentinel:ignore)")
            continue
        unique[(f.file, f.line, f.finding)] = f
    return list(unique.values())


def scan_file(
    file: str,
    source: str | None = None,
    *,
    rel_path: str | None = None,
    baseline_entries: set[tuple[str, str]] | None = None,
    notes_out: list[str] | None = None,
) -> tuple[list[Finding], str | None]:
    path = Path(file)
    if source is None:
        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            return [], f"Could not read {file}: {exc}"
    if path.suffix == ".py":
        if "\x00" in source:
            return [], f"Python parse failure in {file}: source contains NUL bytes"
        try:
            tree = ast.parse(source, filename=file)
        except (SyntaxError, ValueError) as exc:
            return [], f"Python parse failure in {file}: {exc}"
        return (
            _scan_python_ast(
                file,
                source,
                tree,
                rel_path=rel_path,
                baseline_entries=baseline_entries,
                notes_out=notes_out,
            ),
            None,
        )
    return [], None
