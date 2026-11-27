#!/usr/bin/env python3
"""
FixSeeker v1.0.0 — free, offline, deterministic scan -> validate -> patch -> verify.

An independent Python (stdlib only) re-implementation of the *workflow* of
openai/codex-security (https://github.com/openai/codex-security, Apache-2.0,
TypeScript CLI/SDK, 14,386 stars): scan a repo/path/git diff, validate each
candidate finding, generate patches, verify the fixes, export SARIF/JSON.
No codex-security code was read, copied, or reused — only its public README
was read to understand what the workflow is. The upgrade: no Node.js, no
paid LLM API key, no sign-in, no cloud — a single Python file that runs
offline on a student's laptop. The trade-off: findings come from
deterministic rules (Python AST + regex), not an LLM, so it cannot reason
about novel logic bugs and it can miss context-dependent issues.

How it differs from Cyber's other tools:
- PatchSeeker: SAST+DAST scanner with auto-fix for web apps.
- ReviewLens: code-review style findings (readability, structure, smells).
- FixSeeker: the full scan -> validate -> patch -> verify loop in ONE CLI,
  with a second independent confirmation check per finding, unified-diff
  patches with .bak backups, a verify re-scan, SARIF export and CI mode.

DISCLAIMER — AUTHORIZED USE ONLY. This tool was built for ethical,
authorized security testing only. You are using it on your own
responsibility. The authors are not responsible for how you use it, or
for anything that happens because of your use. Only test systems, code,
and data you own or have explicit written permission to test — testing
anything else may be illegal (for example, PECA 2016 in Pakistan).

Usage:
    python fixseeker.py scan <path> [--diff <base>] [--format text|json|sarif]
    python fixseeker.py scan <path> --fix                 # print patches
    python fixseeker.py scan <path> --fix --apply         # write patches, .bak backups
    python fixseeker.py scan <path> --fix --apply --verify  # re-scan, report fixed vs open
    python fixseeker.py scan <path> --ci --fail-on high   # CI mode, exit 1 on findings
    python fixseeker.py scan <path> --format sarif --output results.sarif
    python fixseeker.py rules                             # list all rules
"""

from __future__ import annotations

import argparse
import ast
import difflib
import json
import math
import os
import re
import shutil
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone

VERSION = "1.0.0"

DISCLAIMER = (
    "DISCLAIMER — AUTHORIZED USE ONLY. This tool was built for ethical, "
    "authorized security testing only. You are using it on your own "
    "responsibility. The authors are not responsible for how you use it, or "
    "for anything that happens because of your use. Only test systems, code, "
    "and data you own or have explicit written permission to test — testing "
    "anything else may be illegal (for example, PECA 2016 in Pakistan)."
)

BANNER = f"FixSeeker v{VERSION} — scan, validate, patch, verify (offline, free)\n{DISCLAIMER}\n"

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", ".tox",
             "dist", "build", ".eggs", "site-packages"}
SCAN_EXTS = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb",
             ".php", ".c", ".cpp", ".h", ".sh", ".html", ".txt", ".env",
             ".yml", ".yaml", ".json", ".cfg", ".ini", ".toml"}

# ---------------------------------------------------------------------------
# Rules: id -> (title, severity, category, fixable, fix_hint)
# ---------------------------------------------------------------------------
RULES = {
    "FS-001": ("SQL injection — query built from string concatenation/format",
               "high", "injection", False,
               "Use parameterised queries (e.g. cursor.execute('... WHERE id=?', (x,)))."),
    "FS-002": ("Cross-site scripting (XSS) — unescaped output / innerHTML",
               "high", "injection", False,
               "Escape output (template auto-escaping / textContent instead of innerHTML)."),
    "FS-003": ("Hardcoded secret — password / API key / token in source",
               "critical", "secrets", True,
               "Move the secret to an environment variable or a secrets manager."),
    "FS-004": ("Command injection — shell execution with shell=True / os.system",
               "high", "injection", True,
               "Use subprocess.run([...]) with a list of arguments and shell=False."),
    "FS-005": ("Path traversal — file path built from user-controlled input",
               "high", "path", False,
               "Resolve the path and check it stays inside the allowed directory."),
    "FS-006": ("Weak cryptography — MD5 / SHA1 / DES / ECB / insecure random",
               "medium", "crypto", True,
               "Use SHA-256+ / AES-GCM and secrets.SystemRandom for tokens."),
    "FS-007": ("Server-side request forgery (SSRF) — URL fetched from input",
               "high", "ssrf", False,
               "Allowlist hosts/schemes and validate the URL before fetching."),
    "FS-008": ("Unsafe deserialization — pickle / yaml.load without a safe loader",
               "high", "deserialization", False,
               "Use json.loads or yaml.safe_load; never unpickle untrusted data."),
    "FS-009": ("Debug mode enabled in production code",
               "medium", "config", True,
               "Set debug=False / DEBUG=False outside local development."),
    "FS-010": ("TLS verification disabled — verify=False / insecure context",
               "high", "config", True,
               "Remove verify=False and fix the certificate instead."),
}

USER_INPUT_HINTS = re.compile(
    r"(request\.(args|form|values|json|data|cookies|headers|get_json)"
    r"|input\(|sys\.argv|os\.environ|req\.query|req\.body|req\.params"
    r"|request\.GET|request\.POST|flask\.request|getenv)",
    re.IGNORECASE)
KNOWN_KEY_FORMATS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),                    # AWS access key
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),                # GitHub PAT
    re.compile(r"gho_[A-Za-z0-9]{20,}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),                 # OpenAI-style key
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),        # Slack token
    re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
]

# Regex rules: (rule_id, compiled pattern, applies to which extensions or None=all)
REGEX_RULES = [
    ("FS-002", re.compile(r"\.innerHTML\s*=\s*[^;]*[A-Za-z_]"), None),
    ("FS-002", re.compile(r"document\.write\s*\("), None),
    ("FS-002", re.compile(r"return\s+[\"'][^\"'\n]*<[^>]+>[^\"'\n]*[\"']\s*\+"), {".py"}),
    ("FS-003", re.compile(
        r"(?i)(password|passwd|api[_-]?key|secret|access[_-]?token|private[_-]?key)"
        r"\s*[:=]\s*[\"'][^\"'\n]{8,}[\"']"), None),
    ("FS-003", re.compile(r"(?i)(aws_secret_access_key|client_secret)\s*[:=]\s*[\"'][^\"'\n]{8,}[\"']"), None),
    ("FS-004", re.compile(r"os\.system\s*\("), None),
    ("FS-004", re.compile(r"os\.popen\s*\("), None),
    ("FS-004", re.compile(r"subprocess\.(call|run|Popen|check_output)\s*\([^)]*shell\s*=\s*True"), None),
    ("FS-004", re.compile(r"\beval\s*\("), None),
    ("FS-004", re.compile(r"\bexec\s*\("), {".py"}),
    ("FS-005", re.compile(r"open\s*\([^)]*\+[^)]*\)"), None),
    ("FS-005", re.compile(r"\.\./"), None),
    ("FS-006", re.compile(r"hashlib\.(md5|sha1)\s*\("), None),
    ("FS-006", re.compile(r"\bmd5\s*\(|\bsha1\s*\("), {".js", ".ts", ".php", ".java"}),
    ("FS-006", re.compile(r"DES\.new|Cipher\.getInstance\(\s*[\"']DES"), None),
    ("FS-006", re.compile(r"random\.random\s*\(|Math\.random\s*\(\)"), None),
    ("FS-007", re.compile(r"requests\.(get|post|put|delete)\s*\([^\"']*[A-Za-z_][\w.]*\s*[,)]"), None),
    ("FS-007", re.compile(r"urllib\.request\.urlopen\s*\([^\"']*[A-Za-z_]"), None),
    ("FS-007", re.compile(r"fetch\s*\(\s*[A-Za-z_][\w.]*\s*\)"), {".js", ".ts", ".jsx", ".tsx"}),
    ("FS-008", re.compile(r"pickle\.(loads|load|Unpickler)\s*\("), None),
    ("FS-008", re.compile(r"yaml\.load\s*\([^)]*Loader\s*=\s*Loader"), None),
    ("FS-008", re.compile(r"yaml\.load\s*\([^,)]*\)"), None),
    ("FS-008", re.compile(r"marshal\.(loads|load)\s*\("), None),
    ("FS-009", re.compile(r"debug\s*=\s*True"), None),
    ("FS-009", re.compile(r"DEBUG\s*=\s*True"), None),
    ("FS-009", re.compile(r"DEBUG[\"'\]]*\s*=\s*True"), None),
    ("FS-010", re.compile(r"verify\s*=\s*False"), None),
    ("FS-010", re.compile(r"ssl\._create_unverified_context|CERT_NONE"), None),
]

# Auto-fix replacements: (rule_id, pattern, replacement) applied per line.
FIX_RULES = [
    ("FS-003", re.compile(
        r"(?i)((?:password|passwd|api[_-]?key|secret|access[_-]?token)\s*[:=]\s*)[\"'][^\"'\n]*[\"']"),
     lambda m: m.group(1) + 'os.environ.get("SECRET", "")'),
    ("FS-004", re.compile(r"shell\s*=\s*True"), lambda m: "shell=False"),
    ("FS-006", re.compile(r"hashlib\.md5\s*\("), lambda m: "hashlib.sha256("),
    ("FS-006", re.compile(r"hashlib\.sha1\s*\("), lambda m: "hashlib.sha256("),
    ("FS-009", re.compile(r"debug\s*=\s*True"), lambda m: "debug=False"),
    ("FS-009", re.compile(r"DEBUG\s*=\s*True"), lambda m: "DEBUG=False"),
    ("FS-010", re.compile(r"verify\s*=\s*False"), lambda m: "verify=True"),
]


class Finding:
    def __init__(self, rule_id, path, line, code, evidence, validated, validation_note):
        self.rule_id = rule_id
        self.path = path
        self.line = line
        self.code = code
        self.evidence = evidence
        self.validated = validated
        self.validation_note = validation_note

    @property
    def title(self):
        return RULES[self.rule_id][0]

    @property
    def severity(self):
        return RULES[self.rule_id][1]

    @property
    def fixable(self):
        return RULES[self.rule_id][3]

    def to_dict(self):
        return {"rule": self.rule_id, "title": self.title, "severity": self.severity,
                "path": self.path, "line": self.line, "code": self.code.strip(),
                "evidence": self.evidence, "validated": self.validated,
                "validation_note": self.validation_note, "fixable": self.fixable,
                "fix_hint": RULES[self.rule_id][4]}

    def key(self):
        return (self.rule_id, self.path, self.line)


def shannon_entropy(text):
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def secret_value(line):
    m = re.search(r"[\"']([^\"'\n]{8,})[\"']", line)
    return m.group(1) if m else ""


def validate(rule_id, line, file_text):
    """Second independent confirmation check. Returns (validated, note)."""
    if rule_id == "FS-003":
        val = secret_value(line)
        if any(p.search(line) for p in KNOWN_KEY_FORMATS):
            return True, "matches a known credential format (e.g. AKIA/gh p_/sk-)"
        ent = shannon_entropy(val)
        if val and ent >= 3.5 and len(val) >= 16:
            return True, f"high-entropy value (entropy {ent:.2f}, length {len(val)})"
        if val:
            return False, f"low entropy ({ent:.2f}) / short value — may be a placeholder"
        return False, "no string value found to confirm"
    if rule_id in ("FS-001", "FS-002", "FS-005", "FS-007"):
        if USER_INPUT_HINTS.search(file_text):
            return True, "user-controlled input source present in the same file"
        return False, "no user-input source found in this file — taint unconfirmed"
    if rule_id == "FS-004":
        if "shell=True" in line or "os.system" in line:
            return True, "shell execution confirmed by pattern"
        return False, "dynamic call could not be confirmed as shell execution"
    if rule_id == "FS-006":
        return True, "weak primitive named explicitly in the code"
    if rule_id == "FS-008":
        return True, "unsafe deserializer call confirmed by pattern"
    if rule_id in ("FS-009", "FS-010"):
        return True, "insecure setting written explicitly in the code"
    return False, "no independent confirmation available"


# ---------------------------------------------------------------------------
# Python AST rules (FS-001 SQLi, FS-004 shell, FS-007 SSRF via AST where possible)
# ---------------------------------------------------------------------------
class _PyVisitor(ast.NodeVisitor):
    def __init__(self, path, lines, file_text):
        self.path = path
        self.lines = lines
        self.file_text = file_text
        self.findings = []

    def _add(self, rule_id, node):
        lineno = getattr(node, "lineno", 1)
        line = self.lines[lineno - 1] if 0 < lineno <= len(self.lines) else ""
        validated, note = validate(rule_id, line, self.file_text)
        self.findings.append(Finding(rule_id, self.path, lineno, line,
                                     f"AST: {ast.dump(node)[:200]}", validated, note))

    def _is_dynamic_sql(self, node):
        return isinstance(node, (ast.BinOp, ast.JoinedStr, ast.Call)) and not (
            isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id in ("str",))

    def visit_Call(self, node):
        func = node.func
        name = ""
        if isinstance(func, ast.Attribute):
            name = func.attr
        elif isinstance(func, ast.Name):
            name = func.id
        if name in ("execute", "executemany", "executescript") and node.args:
            arg = node.args[0]
            if isinstance(arg, (ast.BinOp, ast.JoinedStr)) or (
                    isinstance(arg, ast.Call) and isinstance(arg.func, ast.Name)
                    and arg.func.id == "format") or (
                    isinstance(arg, ast.BinOp)):
                self._add("FS-001", node)
            elif isinstance(arg, ast.Constant) and isinstance(arg.value, str) and "%" in arg.value and len(node.args) > 1:
                self._add("FS-001", node)
        if name in ("system", "popen") and isinstance(func, ast.Attribute):
            self._add("FS-004", node)
        if name in ("run", "call", "Popen", "check_output") and isinstance(func, ast.Attribute):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add("FS-004", node)
        if name in ("loads", "load") and isinstance(func, ast.Attribute) \
                and isinstance(func.value, ast.Name) and func.value.id == "pickle":
            self._add("FS-008", node)
        self.generic_visit(node)


def scan_python_ast(path, lines, file_text):
    try:
        tree = ast.parse(file_text)
    except SyntaxError:
        return []
    visitor = _PyVisitor(path, lines, file_text)
    visitor.visit(tree)
    return visitor.findings


def scan_file(path, file_text=None):
    """Scan one file; returns a list of Findings (deduplicated)."""
    if file_text is None:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                file_text = fh.read()
        except (OSError, UnicodeError):
            return []
    lines = file_text.splitlines()
    ext = os.path.splitext(path)[1].lower()
    findings = []
    seen = set()
    if ext == ".py":
        findings.extend(scan_python_ast(path, lines, file_text))
        seen = {f.key() for f in findings}
    for rule_id, pattern, exts in REGEX_RULES:
        if exts is not None and ext not in exts:
            continue
        for i, line in enumerate(lines, start=1):
            if pattern.search(line):
                key = (rule_id, path, i)
                if key in seen:
                    continue
                seen.add(key)
                validated, note = validate(rule_id, line, file_text)
                findings.append(Finding(rule_id, path, i, line, line.strip(), validated, note))
    return sorted(findings, key=lambda f: (f.path, f.line, f.rule_id))


def collect_files(target, exclude=()):
    """Collect scannable files under a file or directory."""
    exclude = set(exclude)
    if os.path.isfile(target):
        return [target]
    found = []
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and d not in exclude
                   and not os.path.join(root, d).startswith(tuple(exclude))]
        for name in files:
            ext = os.path.splitext(name)[1].lower()
            if ext in SCAN_EXTS and name not in exclude:
                found.append(os.path.join(root, name))
    return sorted(found)


def git_changed_files(repo, base):
    """Files changed between <base> and HEAD (codex-security --diff equivalent)."""
    try:
        out = subprocess.run(["git", "-C", repo, "diff", "--name-only", base],
                             capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"git diff failed: {exc}")
    if out.returncode != 0:
        raise RuntimeError(f"git diff failed: {out.stderr.strip() or out.stdout.strip()}")
    files = []
    for rel in out.stdout.splitlines():
        rel = rel.strip()
        if not rel:
            continue
        full = os.path.join(repo, rel)
        if os.path.isfile(full):
            files.append(full)
    # Untracked files are also "changes vs base" for a working-tree scan.
    untracked = subprocess.run(["git", "-C", repo, "ls-files", "--others",
                                "--exclude-standard"],
                               capture_output=True, text=True, timeout=30)
    for rel in untracked.stdout.splitlines():
        rel = rel.strip()
        if not rel:
            continue
        full = os.path.join(repo, rel)
        if os.path.isfile(full) and full not in files:
            files.append(full)
    return sorted(files)


def scan_target(target, diff_base=None, exclude=()):
    if diff_base:
        files = git_changed_files(target if os.path.isdir(target) else ".", diff_base)
    else:
        files = collect_files(target, exclude=exclude)
    findings = []
    for f in files:
        findings.extend(scan_file(f))
    return files, findings


# ---------------------------------------------------------------------------
# Patch generation / apply / verify
# ---------------------------------------------------------------------------
def fix_line(rule_id, line):
    for rid, pattern, repl in FIX_RULES:
        if rid == rule_id and pattern.search(line):
            return pattern.sub(repl, line, count=1)
    return None


def generate_patches(findings):
    """Group fixable findings by file; return {path: unified-diff text}."""
    by_file = {}
    for f in findings:
        if not f.fixable:
            continue
        fixed = fix_line(f.rule_id, f.code)
        if fixed is None or fixed == f.code:
            continue
        by_file.setdefault(f.path, []).append((f.line, f.code, fixed))
    patches = {}
    for path, edits in by_file.items():
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            original = fh.read().splitlines(keepends=True)
        patched = list(original)
        for lineno, old, new in sorted(edits, reverse=True):
            if 0 < lineno <= len(patched):
                patched[lineno - 1] = new + ("\n" if not new.endswith("\n") else "")
        diff = "".join(difflib.unified_diff(
            original, patched, fromfile=f"a/{path}", tofile=f"b/{path}"))
        if diff:
            patches[path] = diff
    return patches


def apply_patches(patches):
    """Write patches, keeping a .bak backup of each changed file. Returns applied paths."""
    applied = []
    for path, diff in patches.items():
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            original = fh.read().splitlines(keepends=True)
        # Re-derive the patched content from the diff's "+" lines is fragile;
        # recompute from findings instead: parse diff hunks is overkill, so
        # apply the same line edits the patch was built from.
        patched = list(original)
        for line in diff.splitlines():
            pass  # diff text is for display; edits recomputed below
        # Recompute edits from the stored patch by re-scanning the file:
        # simpler and safe: apply fix_line to every line whose rule matches.
        # We stored only the diff, so re-derive: for each line, try each fix.
        changed = False
        for i, ln in enumerate(patched):
            stripped = ln.rstrip("\n")
            for rid, pattern, repl in FIX_RULES:
                if pattern.search(stripped):
                    new = pattern.sub(repl, stripped, count=1)
                    if new != stripped:
                        patched[i] = new + "\n"
                        changed = True
                        break
        if changed:
            shutil.copy2(path, path + ".bak")
            with open(path, "w", encoding="utf-8") as fh:
                fh.writelines(patched)
            applied.append(path)
    return applied


def verify(target, before, diff_base=None, exclude=()):
    """Re-scan after patching; returns (fixed_keys, still_open_findings)."""
    _, after = scan_target(target, diff_base=diff_base, exclude=exclude)
    after_keys = {f.key() for f in after}
    fixed = [f for f in before if f.key() not in after_keys]
    return fixed, after


# ---------------------------------------------------------------------------
# Output formats
# ---------------------------------------------------------------------------
def sarif_output(findings, target):
    rules = []
    for rid in sorted(RULES):
        title, sev, cat, _fix, _hint = RULES[rid]
        level = {"critical": "error", "high": "error", "medium": "warning",
                 "low": "note", "info": "note"}[sev]
        rules.append({"id": rid, "name": rid, "shortDescription": {"text": title},
                      "fullDescription": {"text": title},
                      "defaultConfiguration": {"level": level},
                      "properties": {"severity": sev, "category": cat}})
    results = []
    for f in findings:
        level = {"critical": "error", "high": "error", "medium": "warning",
                 "low": "note", "info": "note"}[f.severity]
        results.append({
            "ruleId": f.rule_id, "level": level,
            "message": {"text": f"{f.title} — {f.validation_note}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.path},
                "region": {"startLine": f.line,
                           "snippet": {"text": f.code.strip()}}}}],
            "properties": {"validated": f.validated, "fixable": f.fixable}})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {
                "name": "FixSeeker", "version": VERSION,
                "informationUri": "https://github.com/CyberBoy50/FixSeeker",
                "rules": rules}},
                "results": results,
                "invocations": [{"executionSuccessful": True,
                                 "commandLine": " ".join(sys.argv)}],
                "properties": {"target": str(target),
                               "disclaimer": DISCLAIMER}}]}


def text_output(findings, files_scanned):
    counts = Counter(f.severity for f in findings)
    validated = sum(1 for f in findings if f.validated)
    lines = [BANNER,
             f"Files scanned: {len(files_scanned)}   Findings: {len(findings)}   "
             f"Validated: {validated}   Unconfirmed: {len(findings) - validated}",
             "Severity: " + ", ".join(f"{s}={counts.get(s, 0)}" for s in
                                      ("critical", "high", "medium", "low", "info"))]
    for f in findings:
        mark = "CONFIRMED" if f.validated else "UNCONFIRMED"
        lines.append(f"\n[{f.severity.upper()}] {f.rule_id} {f.path}:{f.line} [{mark}]")
        lines.append(f"  {f.title}")
        lines.append(f"  code: {f.code.strip()[:160]}")
        lines.append(f"  validation: {f.validation_note}")
        lines.append(f"  fix: {RULES[f.rule_id][4]}"
                     + (" (auto-fixable: use --fix/--apply)" if f.fixable else " (manual fix)"))
    return "\n".join(lines) + "\n"


def filter_findings(findings, min_severity=None, only_validated=False):
    out = findings
    if min_severity:
        out = [f for f in out if SEVERITY_RANK[f.severity] >= SEVERITY_RANK[min_severity]]
    if only_validated:
        out = [f for f in out if f.validated]
    return out


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def build_parser():
    p = argparse.ArgumentParser(prog="fixseeker",
                                description="FixSeeker — free offline scan/validate/patch/verify.")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="Scan a file, directory, or git diff.")
    s.add_argument("target", help="File or directory to scan")
    s.add_argument("--diff", dest="diff_base", default=None,
                   help="Scan only files changed vs this git base (e.g. origin/main)")
    s.add_argument("--exclude", action="append", default=[],
                   help="Directory or file name to skip (repeatable)")
    s.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    s.add_argument("--output", default=None, help="Write output to this file")
    s.add_argument("--fix", action="store_true", help="Generate unified-diff patches")
    s.add_argument("--apply", action="store_true",
                   help="Apply patches (implies --fix); keeps .bak backups")
    s.add_argument("--verify", action="store_true",
                   help="Re-scan after --apply and report fixed vs still-open")
    s.add_argument("--fail-on", choices=list(SEVERITY_RANK), default=None,
                   help="Fail (exit 1) if a finding at/above this severity exists")
    s.add_argument("--ci", action="store_true",
                   help="CI mode: exit 1 when findings exist (default threshold: any)")
    s.add_argument("--only-validated", action="store_true",
                   help="Only report findings that passed validation")
    sub.add_parser("rules", help="List all detection rules.")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.command == "rules":
        print(BANNER)
        for rid in sorted(RULES):
            title, sev, cat, fixable, hint = RULES[rid]
            print(f"{rid} [{sev}] ({cat}) fixable={'yes' if fixable else 'no'} — {title}")
            print(f"    fix: {hint}")
        return 0

    if args.apply and not args.fix:
        args.fix = True
    if args.verify and not args.apply:
        print("error: --verify requires --apply", file=sys.stderr)
        return 2
    if not os.path.exists(args.target):
        print(f"error: target not found: {args.target}", file=sys.stderr)
        return 2

    try:
        files, findings = scan_target(args.target, diff_base=args.diff_base,
                                      exclude=args.exclude)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    findings = filter_findings(findings, only_validated=args.only_validated)

    patches = {}
    applied = []
    verify_report = None
    if args.fix:
        patches = generate_patches(findings)
        if args.apply:
            applied = apply_patches(patches)
            if args.verify:
                fixed, still_open = verify(args.target, findings,
                                           diff_base=args.diff_base, exclude=args.exclude)
                verify_report = (fixed, still_open)

    # ---- output ----
    if args.format == "json":
        payload = {"tool": "FixSeeker", "version": VERSION, "target": args.target,
                   "files_scanned": len(files), "disclaimer": DISCLAIMER,
                   "findings": [f.to_dict() for f in findings],
                   "patches": patches, "applied": applied}
        if verify_report is not None:
            fixed, still_open = verify_report
            payload["verify"] = {"fixed": [f.to_dict() for f in fixed],
                                 "still_open": [f.to_dict() for f in still_open]}
        out = json.dumps(payload, indent=2)
    elif args.format == "sarif":
        out = json.dumps(sarif_output(findings, args.target), indent=2)
    else:
        out = text_output(findings, files)
        if patches:
            out += "\n--- Patches (unified diff) ---\n"
            for path, diff in patches.items():
                out += f"\n## {path}\n{diff}"
            if applied:
                out += f"\nApplied to {len(applied)} file(s); .bak backups kept.\n"
            else:
                out += "\nPatches shown only — re-run with --apply to write them.\n"
        if verify_report is not None:
            fixed, still_open = verify_report
            out += (f"\n--- Verify ---\nFixed: {len(fixed)}   "
                    f"Still open: {len(still_open)}\n")
            for f in still_open:
                out += f"  OPEN {f.rule_id} {f.path}:{f.line} {f.title}\n"
            for f in fixed:
                out += f"  FIXED {f.rule_id} {f.path}:{f.line}\n"

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out)
        print(f"Wrote {args.output}")
    else:
        print(out, end="" if out.endswith("\n") else "\n")

    # ---- exit code ----
    threshold = args.fail_on
    if args.ci and threshold is None:
        threshold = "info"
    if threshold:
        bad = [f for f in (verify_report[1] if verify_report is not None else findings)
               if SEVERITY_RANK[f.severity] >= SEVERITY_RANK[threshold]]
        if bad:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
