from __future__ import annotations

from app.llm import MockLLM
from app.models import Decision, Severity
from app.reviewer import ReviewEngine
from app.static_analysis import scan_python


def base_llm():
    return {"risk": "LOW", "summary": "Clean.", "needs_context": False, "context_questions": [], "findings": []}


def test_if_else_branch_clobbering_prevented():
    code = '''
def query_user(cursor, cond, uid):
    if cond:
        q = f"SELECT * FROM users WHERE id = {uid}"
    else:
        q = "SELECT * FROM users WHERE active = 1"
    cursor.execute(q)
'''
    findings = scan_python("branch.py", code)
    assert any(f.finding == "SQL Injection" and f.severity == Severity.HIGH for f in findings)


def test_try_except_branch_taint_preserved():
    code = '''
def query_try(cursor, uid):
    try:
        q = "SELECT * FROM users WHERE id = " + uid
    except ValueError:
        q = "SELECT 1"
    cursor.execute(q)
'''
    findings = scan_python("try_branch.py", code)
    assert any(f.finding == "SQL Injection" for f in findings)


def test_indirect_shell_variable_in_subprocess():
    code = '''
import subprocess
def run_cmd(arg):
    use_shell = True
    subprocess.run("echo " + arg, shell=use_shell)
'''
    findings = scan_python("indirect_shell.py", code)
    assert any(f.finding == "Command Injection" and f.severity == Severity.HIGH for f in findings)


def test_nul_byte_and_syntax_error_fail_closed_to_review_required(tmp_path):
    nul_file = tmp_path / "nul_trap.py"
    nul_file.write_bytes(b"# \x00 comment\neval(user_input)\n")
    eng = ReviewEngine(MockLLM([base_llm()]), db_path=str(tmp_path / "nul.db"))
    res_nul = eng.review_files([str(nul_file)])
    assert res_nul.decision == Decision.REVIEW_REQUIRED

    bad_syn = tmp_path / "broken.py"
    bad_syn.write_text("def broken(:\n", encoding="utf-8")
    res_syn = ReviewEngine(MockLLM([base_llm()]), db_path=str(tmp_path / "syn.db")).review_files([str(bad_syn)])
    assert res_syn.decision == Decision.REVIEW_REQUIRED


def test_deterministic_accuracy_benchmark_precision_recall_fpr():
    tp_cases = [
        'cursor.execute(f"SELECT * FROM u WHERE id = {uid}")',
        'q = "SELECT * FROM u WHERE id = " + uid\ncursor.execute(q)',
        'cursor.execute("SELECT * FROM u WHERE id = %s" % uid)',
        'cursor.execute("SELECT * FROM u WHERE id = {}".format(uid))',
        'eval(user_input)',
        'exec(user_code)',
        'import os\nos.system("ls " + arg)',
        'import subprocess\nsubprocess.run(f"echo {arg}", shell=True)',
        'import pickle\npickle.loads(raw)',
        'import yaml\nyaml.load(raw)',
        'import tempfile\ntempfile.mktemp()',
        'KEY = "AKIA1234567890ABCDEF"',
        'TOK = "ghp_1234567890abcdef1234567890abcdef1234"',
        'SLACK = "xoxb-' + '123456789012-1234567890123-abcdefABCDEF1234567890"',
    ]
    tn_cases = [
        'cursor.execute("SELECT * FROM u WHERE id = ?", (uid,))',
        'ph = ",".join("?" for _ in ids)\ncursor.execute(f"SELECT * FROM u WHERE id IN ({ph})", ids)',
        'q = "SELECT id " + "FROM u"\ncursor.execute(q)',
        'model.eval()',
        'worker.execute("job_123")',
        'import os\napi_key = os.environ.get("API_KEY")',
        'SECRET = "your_api_key_here_placeholder"',
        'import yaml\nyaml.safe_load(raw)',
        'import subprocess\nsubprocess.run(["echo", arg], shell=False)',
        'import tempfile\ntempfile.mktemp()  # sentinel: ignore safe unit test fixture',
    ]

    tp = sum(1 for c in tp_cases if scan_python("tp.py", c))
    fp = sum(1 for c in tn_cases if scan_python("tn.py", c))
    fn = len(tp_cases) - tp
    tn = len(tn_cases) - fp

    precision = tp / (tp + fp)
    recall = tp / (tp + fn)
    fpr = fp / (fp + tn)

    assert precision == 1.0
    assert recall == 1.0
    assert fpr == 0.0


def test_walrus_loop_kwargs_and_import_aliases():
    code = '''
from os import system as run_sys
import pickle as pkl
import subprocess

def test_walrus(cursor, uid):
    if (q := f"SELECT * FROM users WHERE id = {uid}"):
        cursor.execute(q)

def test_loop(cursor, items):
    q = "SELECT 1"
    for item in items:
        cursor.execute(q)
        q += f" OR id = {item}"

def test_kwargs(arg):
    opts = {"shell": True}
    subprocess.run("echo " + arg, **opts)

def test_aliases(arg, data):
    run_sys("ls " + arg)
    return pkl.loads(data)
'''
    findings = scan_python("edge_ast.py", code)
    names = [f.finding for f in findings]
    assert names.count("SQL Injection") == 2
    assert names.count("Command Injection") == 2
    assert "Unsafe deserialization" in names


def test_tls_ml_tarslip_template_and_trojan_source_rules():
    vuln_code = '''
import requests, ssl, torch, tarfile, jinja2, flask

requests.get("https://example.com", verify=False)
ssl._create_unverified_context()
torch.load("model.pt")
tarfile.open("a.tar").extractall("/tmp/out")
jinja2.Environment(autoescape=False)
def view(user_tpl):
    return flask.render_template_string(user_tpl)
# Trojan \u202e hidden
'''
    findings = scan_python("new_rules.py", vuln_code)
    titles = {f.finding for f in findings}
    assert "Disabled TLS Verification" in titles
    assert "Unsafe deserialization" in titles
    assert "Tar Slip / Unsafe Archive Extraction" in titles
    assert "Disabled Template Autoescape" in titles
    assert "Server-Side Template Injection" in titles
    assert "Hidden Unicode / Trojan Source" in titles

    safe_code = '''
import requests, torch, tarfile, jinja2, flask
requests.get("https://example.com", verify=True)
torch.load("model.pt", weights_only=True)
tarfile.open("a.tar").extractall("/tmp/out", filter="data")
jinja2.Environment(autoescape=True)
flask.render_template_string("<h1>Hello</h1>")
'''
    assert scan_python("safe_new.py", safe_code) == []


def test_sarif_security_severity_and_fail_on_review_required(tmp_path):
    from app.cli import _should_fail
    from app.reporting import to_sarif

    bad_syn = tmp_path / "broken.py"
    bad_syn.write_text("def broken(:\n", encoding="utf-8")
    res = ReviewEngine(MockLLM([base_llm()]), db_path=str(tmp_path / "fail.db")).review_files([str(bad_syn)])
    assert res.decision == Decision.REVIEW_REQUIRED
    assert _should_fail(res, "review_required") is True
    assert _should_fail(res, "rejected") is False

    vuln = tmp_path / "v.py"
    vuln.write_text("eval(x)\n", encoding="utf-8")
    res2 = ReviewEngine(MockLLM([base_llm()]), db_path=str(tmp_path / "sarif.db")).review_files([str(vuln)])
    sarif = to_sarif(res2)
    r0 = sarif["runs"][0]["results"][0]
    assert r0["properties"]["security-severity"] == "9.0"
    assert "primaryLocationLineHash" in r0["partialFingerprints"]


def test_rule_scoped_inline_suppression():
    code = '''
import tempfile
p = tempfile.mktemp(eval(user_input))  # sentinel: ignore[MKTEMP] legacy temp path fixture
'''
    findings = scan_python("scoped_sup.py", code)
    assert len(findings) == 1
    assert "eval" in findings[0].finding

