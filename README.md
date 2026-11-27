# FixSeeker

**Free, offline, deterministic scan → validate → patch → verify for your code. No paid API key, no sign-in, no cloud.**

FixSeeker is the upgrade of [openai/codex-security](https://github.com/openai/codex-security) (Apache-2.0, TypeScript CLI/SDK, 14,386 stars) — OpenAI's Codex Security tool, which scans repos/paths/git diffs, validates findings, generates patches, verifies fixes, and exports SARIF/JSON/CSV, with CI via a GitHub Action. The catch: it needs a **paid LLM API key** (`OPENAI_API_KEY` / `CODEX_API_KEY`) to do anything, plus Node.js 22+ and a sign-in. FixSeeker does the same loop — scan, validate, patch, verify — as a single Python file (stdlib only) that runs **offline, free, with no key and no account**.

No codex-security code was read, copied, or reused. Only its public README was read to understand the workflow. This is an independent re-implementation of that workflow in Python.

## How it improves on the original

| | codex-security | FixSeeker |
|---|---|---|
| Cost | Paid LLM API key required | Free, $0 |
| Runtime | Node.js 22+ / TypeScript, sign-in | Python 3.10+, stdlib only, no install |
| Network | Needs API/cloud access | Fully offline |
| Detection | LLM reasoning | Deterministic rules: Python AST + regex |
| Validation | LLM validation | Second independent confirmation check per finding |
| Patching | LLM-generated patches | Unified-diff patches for safe rules, `.bak` backups |
| Verify | Re-checks fixes | Re-scan reports fixed vs still-open |
| Export | SARIF / JSON / CSV | SARIF / JSON / text |
| CI | GitHub Action | `--ci` / `--fail-on` exit codes (works in any CI) |

Trade-off, stated plainly: rule-based detection cannot reason about novel logic bugs the way an LLM can, and it can miss context-dependent issues. What it never does is hallucinate, charge per scan, or need the network.

## How it differs from Cyber's other tools

- **PatchSeeker** — SAST+DAST scanner with auto-fix for web apps.
- **ReviewLens** — code-review findings (readability, structure, smells).
- **FixSeeker** — the full **scan → validate → patch → verify loop in one CLI**, with per-finding validation, unified-diff patches with `.bak` backups, a verify re-scan, SARIF export, and CI mode.

## Rules (10)

| Rule | Finding | Severity | Auto-fix |
|---|---|---|---|
| FS-001 | SQL injection (string-built query) | High | No — manual (use parameterised queries) |
| FS-002 | XSS — innerHTML / unescaped output | High | No — manual |
| FS-003 | Hardcoded secret (password/API key/token) | Critical | Yes — `os.environ.get(...)` |
| FS-004 | Command injection (`os.system`, `shell=True`) | High | Yes — `shell=False` |
| FS-005 | Path traversal (user-built file path) | High | No — manual |
| FS-006 | Weak crypto (MD5/SHA1/DES/insecure random) | Medium | Yes — SHA-256 |
| FS-007 | SSRF (URL fetched from input) | High | No — manual |
| FS-008 | Unsafe deserialization (`pickle`/`yaml.load`) | High | No — manual |
| FS-009 | Debug mode enabled | Medium | Yes — `debug=False` |
| FS-010 | TLS verification disabled (`verify=False`) | High | Yes — `verify=True` |

`python fixseeker.py rules` lists them all.

## Validation

Every finding gets a second independent confirmation check, so unconfirmed findings are marked `UNCONFIRMED` instead of being silently trusted:

- **Secrets (FS-003):** confirmed if the value matches a known credential format (AWS `AKIA…`, GitHub `ghp_…`, `sk-…`, Slack `xox…`, private-key header) or has high Shannon entropy (≥ 3.5) and length ≥ 16; otherwise unconfirmed (likely a placeholder).
- **SQLi / XSS / path traversal / SSRF (FS-001/002/005/007):** confirmed if a user-input source (`request.args`, `input()`, `sys.argv`, …) exists in the same file; otherwise unconfirmed — taint not proven.
- **Command injection / weak crypto / deserialization / debug / TLS (FS-004/006/008/009/010):** confirmed by the explicit pattern itself.

Use `--only-validated` to report only confirmed findings.

## Usage

```bash
# Scan a file or directory
python fixseeker.py scan path/to/project

# Scan only files changed vs a git base (like codex-security --diff)
python fixseeker.py scan . --diff origin/main

# Show unified-diff patches for fixable rules
python fixseeker.py scan app.py --fix

# Apply patches (keeps a .bak backup of each changed file), then verify
python fixseeker.py scan app.py --fix --apply --verify

# CI mode: exit 1 when a finding at/above the threshold exists
python fixseeker.py scan . --ci --fail-on high

# Export SARIF (GitHub code scanning) or JSON
python fixseeker.py scan . --format sarif --output results.sarif
python fixseeker.py scan . --format json --output results.json
```

Exit codes: `0` clean (or below threshold), `1` findings at/above threshold (CI fail), `2` usage error (missing target, `--verify` without `--apply`, git diff failure).

## Example (against the included lab app)

```bash
$ python fixseeker.py scan lab_app.py
Files scanned: 1   Findings: 12   Validated: 12   Unconfirmed: 0
Severity: critical=2, high=8, medium=2, low=0, info=0
[CRITICAL] FS-003 lab_app.py:14 [CONFIRMED]  Hardcoded secret ...
[HIGH] FS-001 lab_app.py:24 [CONFIRMED]  SQL injection ...

$ python fixseeker.py scan lab_app.py --fix --apply --verify
--- Verify ---
Fixed: 5   Still open: 5
  FIXED FS-003 ...  FIXED FS-006 ...  FIXED FS-009 ...  FIXED FS-010 ...
  OPEN FS-001 ... (manual fix: parameterised queries)
```

## Files

| File | Contents |
|---|---|
| `fixseeker.py` | The whole CLI: rules, AST+regex scan, validation, patches, verify, SARIF/JSON/text output, CI exit codes (~600 lines, stdlib only) |
| `lab_app.py` | Deliberately vulnerable lab app (Flask) to scan — 127.0.0.1/local use only |
| `test_fixseeker.py` | 33-test stdlib `unittest` suite |
| `README.md` | This file |
| `LICENSE` | Apache License 2.0 (same license as the original) |

## Tests

```bash
python -m unittest test_fixseeker
# Ran 33 tests — OK (33 passed, 0 failed)
```

## Remaining limits (honest)

- Rule-based, not intelligent: no LLM reasoning, no novel logic-bug detection, no data-flow analysis beyond a same-file user-input hint.
- Python AST rules only cover Python; other languages rely on regex (more false positives/negatives).
- Only 5 of 10 rules have safe auto-fixes; SQLi/XSS/path traversal/SSRF/deserialization need manual fixes (the tool tells you how).
- Validation is heuristic: entropy/format checks and same-file taint hints — a confirmed finding can still be a false positive, and an unconfirmed one can still be real. Always review.
- No CSV export (original has it), no threat-model / `SECURITY.md` generation, no issue-tracker integration, no scan history/dedup database, no web dashboard.
- Git diff mode scans whole changed files (not only changed lines) and includes untracked files.
- `lab_app.py` is intentionally vulnerable — scan it locally only, never deploy it.

## Disclaimer

DISCLAIMER — AUTHORIZED USE ONLY. This tool was built for ethical, authorized security testing only. You are using it on your own responsibility. The authors are not responsible for how you use it, or for anything that happens because of your use. Only test systems, code, and data you own or have explicit written permission to test — testing anything else may be illegal (for example, PECA 2016 in Pakistan).

## License

Apache License 2.0 — same as the original [openai/codex-security](https://github.com/openai/codex-security). See `LICENSE`. Built by Rio for Cyber (Jahanzaib Yousaf), 2026. Proposed GitHub repo: **CyberBoy50/FixSeeker** (not published yet — local files only).
