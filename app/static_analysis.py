from __future__ import annotations

import ast
import re
from pathlib import Path

from .models import Finding, Severity

SECRET_PATTERNS = [
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    (
        "Database URI with credentials",
        re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/'\"]+:[^@\s/'\"]{6,}@[^\s'\"]+"),
    ),
    ("Generic API key", re.compile(r"(?i)\b(api[_-]?key)\s*[:=]\s*['\"][A-Za-z0-9_\-]{20,}['\"]")),
    ("Generic secret assignment", re.compile(r"(?i)\b(password|passwd|secret|token)\s*=\s*['\"][^'\"]{12,}['\"]")),
]

_PLACEHOLDER_SUBSTRINGS = (
    "your_api_key_here",
    "changeme",
    "example_secret",
    "test_secret",
    "mock_",
    "dummy_",
    "sample_",
    "<api_key>",
    "<secret>",
    "<password>",
    "<token>",
    "test_key_",
    "replace_me",
    "placeholder",
    "${",
    "{{",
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
    "secret": ("hard-coded secret",),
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


def _is_placeholder_secret(value_text: str) -> bool:
    lowered = value_text.lower()
    if any(p in lowered for p in _PLACEHOLDER_SUBSTRINGS):
        return True
    # Extract quoted literal if present to check for masked/repeated values like "************"
    quote_match = re.search(r"['\"]([^'\"]+)['\"]", value_text)
    if quote_match:
        inner = quote_match.group(1).strip()
        if _REPEATED_CHAR_RE.match(inner):
            return True
        if inner.lower().startswith(("your_", "your-")) and inner.lower().endswith(("_here", "-here")):
            return True
    return False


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


def scan_python(file: str, source: str) -> list[Finding]:
    if "\x00" in source:
        return []
    try:
        tree = ast.parse(source, filename=file)
    except (SyntaxError, ValueError):
        return []  # analysis failure is non-fatal; caller records it
    return _scan_python_ast(file, source, tree)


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


def _scan_python_ast(file: str, source: str, tree: ast.AST) -> list[Finding]:
    analyzer = _StaticAnalyzer(file)
    analyzer.visit(tree)
    findings = analyzer.findings
    lines = source.splitlines()

    # Hard-coded secrets & Trojan Source / Unicode Tag characters:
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
                )
            )
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        for label, pattern in SECRET_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            value_text = line[match.start() : match.end()]
            if _is_placeholder_secret(value_text):
                continue
            findings.append(
                Finding(
                    file=file,
                    line=line_no,
                    finding="Hard-coded secret",
                    severity=Severity.HIGH,
                    evidence=f"{label} appears as a concrete credential-like string in source code.",
                    recommendation="Move the secret to a secure environment/secret manager and rotate it if it was exposed.",
                    source="deterministic:regex",
                )
            )
            break

    # De-duplicate same file/line/finding and apply justified inline suppressions.
    unique: dict[tuple[str, int, str], Finding] = {}
    for f in findings:
        if _has_justified_ignore(lines, f.line, f.finding):
            continue
        unique[(f.file, f.line, f.finding)] = f
    return list(unique.values())


def scan_file(file: str, source: str | None = None) -> tuple[list[Finding], str | None]:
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
        return _scan_python_ast(file, source, tree), None
    return [], None
