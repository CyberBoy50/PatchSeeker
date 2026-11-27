# PatchSeeker

**Free, offline, deterministic security scanner + auto-fix for Python web apps.**

PatchSeeker finds vulnerabilities in your code (SAST) and proves them live
against a running app (DAST), then generates unified-diff patch suggestions
— and applies them only when you explicitly say so.

> DISCLAIMER — AUTHORIZED USE ONLY. This tool was built for ethical, authorized security testing only. You are using it on your own responsibility. The authors are not responsible for how you use it, or for anything that happens because of your use. Only test systems, code, and data you own or have explicit written permission to test — testing anything else may be illegal (for example, PECA 2016 in Pakistan).

## What it does

| Command | What it does |
|---|---|
| `sast <path>` | Static checks on a codebase — 15 rules with CWE + severity + fix |
| `dast <url>` | Live probes against a target you own — SSTI, reflected XSS, SSRF, security headers, JWT `alg: none` |
| `fix <path> [--apply]` | Shows unified-diff patch suggestions; applies them only with `--apply` (writes `.bak` backups) |
| `--ci` | Exit code 2 when any High-severity finding exists (0 otherwise) |
| `--format json\|text` | Machine-readable JSON or human-readable text reports |

### SAST rules (15)

| Rule | Check | CWE | Severity |
|---|---|---|---|
| PS-S001 | Server-Side Template Injection (SSTI) | CWE-94 | High |
| PS-S002 | SQL injection (string-formatted query) | CWE-89 | High |
| PS-S003 | OS command injection (`os.system`, `shell=True`) | CWE-78 | High |
| PS-S004 | SSRF (user-controlled URL fetch) | CWE-918 | High |
| PS-S005 | Insecure deserialization (`pickle`, `yaml.load`) | CWE-502 | High |
| PS-S006 | Weak crypto (MD5 / SHA1 / DES) | CWE-327 | Medium |
| PS-S007 | JWT signature verification disabled / `alg: none` | CWE-347 | High |
| PS-S008 | IDOR — object fetched by user id with no ownership check | CWE-639 | Medium |
| PS-S009 | Hardcoded secret / credential | CWE-798 | High |
| PS-S010 | Debug mode enabled | CWE-489 | Medium |
| PS-S011 | Reflected XSS — unescaped user input | CWE-79 | Medium |
| PS-S012 | Path traversal — user input used as a file path | CWE-22 | Medium |
| PS-S013 | TLS certificate verification disabled | CWE-295 | Medium |
| PS-S014 | Code injection — `eval()` / `exec()` | CWE-94 | High |
| PS-S015 | Django `mark_safe()` on user input | CWE-79 | Medium |

Rules PS-S011 / PS-S012 / PS-S008 / PS-S015 use a small taint analysis:
variables assigned from `request.args` / `request.form` / `request.values`
are tracked, and only their unsafe uses are flagged.

### DAST probes (5)

| Probe | Check | How it is confirmed |
|---|---|---|
| PS-D001 | Missing security headers | Response lacks X-Content-Type-Options / X-Frame-Options / CSP / HSTS |
| PS-D002 | SSTI | `{{7*7}}` in `/vuln?name=` returns `49` |
| PS-D003 | Reflected XSS | `<script>alert(1)</script>` echoed back unescaped |
| PS-D004 | SSRF | `/fetch?url=` fetches the internal `/internal-secret` resource |
| PS-D005 | JWT `alg: none` | Supplied token's header decodes to `alg: none` |

Every confirmed DAST finding includes a working `curl` PoC snippet.
The SSRF probe is **loopback-only by design**: PatchSeeker refuses to
probe any target that is not `127.0.0.1` / `localhost` / `::1`.

## How it improves on Strix

PatchSeeker is an original upgrade of the *idea* behind
[Strix by usestrix](https://github.com/usestrix/strix) (Apache-2.0,
77,928 stars) — autonomous AI pentesting agents that find **and fix**
vulnerabilities with real exploit validation (SAST + DAST, OWASP Top 10,
auto-fix patches, CI/CD integration). PatchSeeker is **not a copy** of
Strix: all code here was written from scratch. It improves on Strix in
the ways that matter for a student or small team:

1. **Free offline mode** — Strix needs Docker running plus a paid LLM
   API key to work at all, and its managed cloud (validated findings,
   one-click autofix) is the paid tier. PatchSeeker's core is a
   deterministic rule-based engine: no LLM key, no cloud, no Docker,
   no cost. (An optional local-model hook may be added later; it is
   never required.)
2. **No-Docker install** — pure Python 3.12, standard library only.
   `python patchseeker.py` just works.
3. **Deeper Python web framework checks** — Django / Flask / FastAPI
   patterns tuned to a Python web stack: SSTI, SSRF, IDOR-style
   patterns, JWT issues, insecure deserialization, weak crypto.
4. **Auto-fix with a safety gate** — patches are unified-diff
   suggestions by default; they are applied **only** with an explicit
   `--apply` flag, only on files you own, and a `.bak` backup is kept.
5. **PoC generation for confirmed findings** — working curl/Python
   PoCs for SSRF/SSTI/XSS against the lab target.
6. **CI mode built in** — `--ci` exits non-zero on High findings,
   plus a ready GitHub Actions workflow (`.github/workflows/patchseeker.yml`).

## Install

```bash
# No dependencies. Python 3.12+ only.
git clone <your-repo>/PatchSeeker
cd PatchSeeker
python3 patchseeker.py --version
```

## Usage

```bash
# 1. Start the vulnerable lab app (localhost only, port 5000)
python3 lab_app.py

# 2. Static scan of a codebase (text report)
python3 patchseeker.py sast fixtures/vulnerable

# 3. Static scan, JSON report (banner goes to stderr, stdout is pure JSON)
python3 patchseeker.py sast ./myapp --format json

# 4. Live scan of the lab app
python3 patchseeker.py dast http://127.0.0.1:5000

# 5. Live scan with a JWT token check
python3 patchseeker.py dast http://127.0.0.1:5000 --jwt <token>

# 6. Show patch suggestions (dry run — nothing is changed)
python3 patchseeker.py fix fixtures/vulnerable

# 7. Apply the auto-fixable patches (backups saved as .bak)
python3 patchseeker.py fix fixtures/vulnerable --apply

# 8. Apply patches from a saved JSON report
python3 patchseeker.py sast ./myapp --format json > findings.json
python3 patchseeker.py fix ./myapp --from findings.json --apply

# 9. CI mode — exit 2 on High findings, 0 otherwise
python3 patchseeker.py sast ./myapp --ci
python3 patchseeker.py dast http://127.0.0.1:5000 --ci
```

Example output (SAST on the vulnerable fixture — 16 findings, 9 High):

```
[High] PS-S001 — Server-Side Template Injection (SSTI) (CWE-94)
  Location : fixtures/vulnerable/app.py:33
  Evidence : return render_template_string(f"Hello {name}!")
  Confirmed: no (static — review it)
  Fix      : Never build a template from user input. Pass user data as a
             variable instead: render_template_string('Hello {{ name }}!', name=name).
  Patch suggestion:
    --- a/fixtures/vulnerable/app.py
    +++ b/fixtures/vulnerable/app.py
    @@ -33,1 +33,1 @@
    -    return render_template_string(f"Hello {name}!")
    +    return render_template_string("Hello {{ name }}!", name=name)
```

## Lab app

`lab_app.py` is a standard-library-only HTTP server (no Flask needed)
with intentionally vulnerable endpoints, so DAST can be proven:

| Endpoint | Behaviour |
|---|---|
| `/vuln?name=` | SSTI — `{{7*7}}` evaluates to `49` |
| `/search?q=` | Reflected XSS — input echoed back raw |
| `/fetch?url=` | SSRF-like — the server fetches the given URL |
| `/internal-secret` | Fake internal resource (the SSRF target) |
| `/safe?name=` | Clean — input escaped, never evaluated as a template |

The SSTI endpoint uses a small built-in template evaluator
(`render_template` in `lab_app.py`) that genuinely evaluates `{{ ... }}`
expressions with Python's `ast` module (arithmetic and literals only;
attribute access and calls are rejected). On a real Jinja2/Flask app the
same `{{7*7}}` probe works identically.

## Tests

```bash
python3 -m unittest test_patchseeker -v
```

**37 tests, all passing.** They cover: every SAST rule firing on the
vulnerable fixture and none on the clean fixture, patch generation +
apply (+ backup, + idempotency), DAST probes against the real lab app
(SSTI/XSS/SSRF confirmed, safe endpoint not flagged, JWT none/HS256),
the SSRF loopback allowlist, CI exit codes, and JSON/text report formats.

## Remaining limits (honest)

PatchSeeker is **not** zero-limits, and does not claim to be:

- **No AI reasoning.** There is no paid LLM, so there is no agent that
  chains findings, understands business logic, or reduces false
  positives the way Strix's agents do. Rules are deterministic
  patterns + light taint tracking; they can miss novel/variant bugs
  and can false-positive on unusual-but-safe code.
- **SAST findings are unconfirmed.** Static findings are marked
  `confirmed: false` — review them before acting. Only DAST probes
  confirm a vulnerability live.
- **DAST coverage is bounded.** Five probe types against known
  endpoints (`/vuln`, `/search`, `/fetch`, `/`). It does not crawl,
  does not authenticate, does not test APIs from OpenAPI/Postman specs,
  and does not do stored XSS, blind SQLi, or authenticated testing.
- **SSRF probe is loopback-only.** By design it refuses non-localhost
  targets, so it can only prove SSRF against your own lab.
- **Auto-fix covers 7 of 15 rules.** SSTI, SQLi, deserialization,
  weak crypto, hardcoded secrets, debug mode, and TLS verify can be
  auto-patched. SSRF, IDOR, command injection, XSS, path traversal,
  JWT, `eval`/`exec`, and `mark_safe` give a fix *suggestion* only —
  they need a human to judge the right fix.
- **Python only.** SAST scans `.py` files; other languages are not covered.
- **No web viewer / dashboard.** Reports are terminal text or JSON;
  there is no Strix-style local web UI (yet).
- **Lab template engine is a mini evaluator**, not real Jinja2 — the
  lab proves the *probe*, not a production template engine.

## License

Apache License 2.0 — see [LICENSE](LICENSE). Same license as the
original Strix project.

## Credit

Inspired by [Strix](https://github.com/usestrix/strix) by
[usestrix](https://github.com/usestrix) — the open-source AI
penetration-testing tool (Apache-2.0). PatchSeeker is an original,
independent implementation: no Strix code was copied. If you need
AI-driven multi-agent pentesting with a managed cloud, use Strix;
if you need a free, offline, no-Docker scanner for Python web apps,
use PatchSeeker.
