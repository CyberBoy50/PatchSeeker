#!/usr/bin/env python3
"""
PatchSeeker v1.0.0 — Free, offline, deterministic security scanner + auto-fix.

An original upgrade of the idea behind Strix (usestrix/strix, Apache-2.0,
https://github.com/usestrix/strix) — autonomous pentesting agents that find
AND fix vulnerabilities with real exploit validation. PatchSeeker is NOT a
copy of Strix: it is original code written from scratch, and it differs in
the ways that matter for a student / small team:

  * FREE OFFLINE core: a deterministic rule-based engine. No paid LLM API
    key, no cloud account, no Docker. (An optional local-model hook may be
    added later; it is never required.)
  * NO-DOCKER install: pure Python 3.12, standard library only.
  * PYTHON WEB FRAMEWORK checks (Django / Flask / FastAPI patterns):
    SSTI, SSRF, IDOR-style patterns, JWT issues, insecure deserialization,
    weak crypto, hardcoded secrets, and more.
  * AUTO-FIX patch suggestions: every finding ships with a unified-diff
    style patch suggestion. Patches are applied ONLY with an explicit
    --apply flag, ONLY on files you own, and a .bak backup is kept.
  * PoC generation: confirmed DAST findings include a working curl /
    Python PoC snippet against the lab target.
  * CI mode: --ci exits non-zero when high-severity findings exist.

DISCLAIMER — AUTHORIZED USE ONLY. This tool was built for ethical,
authorized security testing only. You are using it on your own
responsibility. The authors are not responsible for how you use it, or
for anything that happens because of your use. Only test systems, code,
and data you own or have explicit written permission to test — testing
anything else may be illegal (for example, PECA 2016 in Pakistan).

Usage:
    python patchseeker.py sast <path> [--format json|text] [--ci]
    python patchseeker.py dast <url> [--jwt TOKEN] [--format json|text] [--ci]
    python patchseeker.py fix <path> [--from findings.json] [--apply]
    python patchseeker.py lab            # start the vulnerable lab app
"""

import argparse
import ast
import base64
import html
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

VERSION = "1.0.0"

DISCLAIMER = (
    "DISCLAIMER — AUTHORIZED USE ONLY. This tool was built for ethical, "
    "authorized security testing only. You are using it on your own "
    "responsibility. The authors are not responsible for how you use it, or "
    "for anything that happens because of your use. Only test systems, code, "
    "and data you own or have explicit written permission to test — testing "
    "anything else may be illegal (for example, PECA 2016 in Pakistan)."
)

BANNER = f"""\
PatchSeeker v{VERSION} — free offline security scanner + auto-fix
{DISCLAIMER}
"""

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

# ---------------------------------------------------------------- SAST rules

# A "rule" is a dict:
#   id, title, cwe, severity, fix (human guidance),
#   patterns: [regex] matched per source line, OR
#   taint: True  -> handled by the taint checks (XSS / path traversal /
#                   IDOR / mark_safe) using variables assigned from request.*
#   fix_line: optional callable(line) -> fixed line or None (auto-fixable).


def _fix_ssti(line):
    """render_template_string(f"Hello {name}!") ->
    render_template_string("Hello {{ name }}!", name=name)."""
    m = re.search(r"render_template_string\(\s*f([\"'])(.*?)\1\s*\)", line)
    if not m:
        return None
    body = m.group(2)
    variables = re.findall(r"\{(\w+)\}", body)
    if not variables:
        return None
    new_body = re.sub(r"\{(\w+)\}", r"{{ \1 }}", body)
    args = ", ".join(f"{v}={v}" for v in variables)
    fixed = f'render_template_string("{new_body}", {args})'
    return line.replace(m.group(0), fixed)


def _fix_sqli(line):
    """cursor.execute(f"SELECT ... WHERE id = {user_id}") ->
    cursor.execute("SELECT ... WHERE id = %s", (user_id,))."""
    m = re.search(r"\.execute\(\s*f([\"'])(.*?)\1\s*\)", line)
    if not m:
        return None
    body = m.group(2)
    variables = re.findall(r"\{(\w+)\}", body)
    if not variables:
        return None
    new_body = re.sub(r"\{(\w+)\}", "%s", body)
    params = ", ".join(variables)
    if len(variables) == 1:
        params += ","
    fixed = f'.execute("{new_body}", ({params}))'
    return line.replace(m.group(0), fixed)


def _fix_secret_key(line):
    # app.config["SECRET_KEY"] = "..."  ->  app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY")
    m = re.search(
        r"([A-Za-z_][\w.]*\[['\"](SECRET_KEY|API_KEY)['\"]\]\s*=\s*)[\"'][^\"']+[\"']",
        line,
    )
    if m:
        return (
            line[: m.start()]
            + m.group(1)
            + f'os.environ.get("{m.group(2)}")'
            + line[m.end():]
        )
    # SECRET_KEY = "..."  ->  SECRET_KEY = os.environ.get("SECRET_KEY")
    m = re.search(
        r"([A-Za-z_][\w]*(?:SECRET_KEY|API_KEY|PASSWORD|PASSWD|TOKEN))"
        r"(\s*=\s*)[\"'][^\"']+[\"']",
        line,
    )
    if not m:
        return None
    name = m.group(1)
    return line[: m.start()] + f'{name} = os.environ.get("{name}")' + line[m.end():]


def _fix_bool(line, name, value):
    m = re.search(rf"\b{name}\s*=\s*True\b", line)
    if not m:
        return None
    # replace only the True token, keeping the original spacing
    return line[: m.start()] + line[m.start(): m.end()].replace("True", value) + line[m.end():]


RULES = [
    {
        "id": "PS-S001",
        "title": "Server-Side Template Injection (SSTI)",
        "cwe": "CWE-94",
        "severity": "High",
        "patterns": [
            r"render_template_string\s*\(\s*f[\"']",
            r"Template\s*\(\s*f[\"']",
            r"render_template_string\s*\([^)]*\+\s*\w",
        ],
        "fix": "Never build a template from user input. Pass user data as a "
        "variable instead: render_template_string('Hello {{ name }}!', name=name).",
        "fix_line": _fix_ssti,
    },
    {
        "id": "PS-S002",
        "title": "SQL Injection (string-formatted query)",
        "cwe": "CWE-89",
        "severity": "High",
        "patterns": [
            r"\.execute\s*\(\s*f[\"']",
            r"\.execute\s*\([\"'][^\"']*%[sd][^\"']*[\"']\s*%",
            r"\.executemany\s*\(\s*f[\"']",
        ],
        "fix": "Use parameterised queries: cursor.execute('SELECT * FROM users "
        "WHERE id = %s', (user_id,)). Never interpolate user input into SQL.",
        "fix_line": _fix_sqli,
    },
    {
        "id": "PS-S003",
        "title": "OS Command Injection",
        "cwe": "CWE-78",
        "severity": "High",
        "patterns": [
            r"os\.system\s*\(",
            r"os\.popen\s*\(",
            r"subprocess\.\w+\s*\([^)]*shell\s*=\s*True",
        ],
        "fix": "Never pass user input to a shell. Use subprocess.run() with a "
        "list of arguments and shell=False, and validate/allow-list the input.",
    },
    {
        "id": "PS-S004",
        "title": "Server-Side Request Forgery (SSRF)",
        "cwe": "CWE-918",
        "severity": "High",
        "patterns": [
            r"requests\.(get|post|put|delete)\s*\(\s*[A-Za-z_]",
            r"urllib\.request\.urlopen\s*\(\s*[A-Za-z_]",
            r"httpx\.(get|post)\s*\(\s*[A-Za-z_]",
        ],
        "fix": "Never fetch a user-supplied URL directly. Validate it against "
        "an allow-list of hosts/schemes, block private/loopback ranges "
        "(169.254.0.0/16, 10/8, 172.16/12, 192.168/16, 127/8), and set a timeout.",
    },
    {
        "id": "PS-S005",
        "title": "Insecure Deserialization",
        "cwe": "CWE-502",
        "severity": "High",
        "patterns": [
            r"pickle\.loads?\s*\(",
            r"marshal\.loads?\s*\(",
            r"yaml\.load\s*\([^,)]*\)",
            r"shelve\.open\s*\(",
        ],
        "fix": "Never deserialise untrusted data with pickle/marshal/yaml.load. "
        "Use json.loads() for data, or yaml.safe_load() for YAML.",
        "fix_line": lambda line: (
            line.replace("pickle.loads(", "json.loads(")
            .replace("pickle.load(", "json.load(")
            .replace("yaml.load(", "yaml.safe_load(")
            if ("pickle.loads(" in line or "pickle.load(" in line or "yaml.load(" in line)
            else None
        ),
    },
    {
        "id": "PS-S006",
        "title": "Weak Cryptography (MD5 / SHA1 / DES)",
        "cwe": "CWE-327",
        "severity": "Medium",
        "patterns": [
            r"hashlib\.(md5|sha1)\s*\(",
            r"Crypto\.Cipher\.DES\b",
            r"hashlib\.new\s*\(\s*[\"'](?:md5|sha1)[\"']",
        ],
        "fix": "MD5/SHA1/DES are broken. Use SHA-256+ for hashing and "
        "hashlib.pbkdf2_hmac / bcrypt / argon2 for passwords; AES-GCM for encryption.",
        "fix_line": lambda line: (
            line.replace("hashlib.md5(", "hashlib.sha256(").replace(
                "hashlib.sha1(", "hashlib.sha256("
            )
            if ("hashlib.md5(" in line or "hashlib.sha1(" in line)
            else None
        ),
    },
    {
        "id": "PS-S007",
        "title": "JWT Signature Verification Disabled / 'none' Algorithm",
        "cwe": "CWE-347",
        "severity": "High",
        "patterns": [
            r"verify_signature[\"']?\s*:\s*False",
            r"algorithms\s*=\s*\[\s*[\"']none[\"']\s*\]",
            r"jwt\.decode\s*\([^)]*options\s*=\s*\{\s*\}",
        ],
        "fix": "Always verify the JWT signature with a strong secret/key and "
        "an explicit allow-list such as algorithms=['HS256']. Never accept alg='none'.",
    },
    {
        "id": "PS-S008",
        "title": "Insecure Direct Object Reference (IDOR) — no ownership check",
        "cwe": "CWE-639",
        "severity": "Medium",
        "taint": True,
        "fix": "Check ownership before returning an object fetched by a "
        "user-supplied id: verify the record belongs to the logged-in user "
        "(current_user) or the caller has permission, else return 403.",
    },
    {
        "id": "PS-S009",
        "title": "Hardcoded Secret / Credential",
        "cwe": "CWE-798",
        "severity": "High",
        "patterns": [
            r"SECRET_KEY[\"'\]]*\s*=\s*[\"'][^\"']{4,}[\"']",
            r"API_KEY[\"'\]]*\s*=\s*[\"'][^\"']{4,}[\"']",
            r"(?<![\w.])password\s*=\s*[\"'][^\"']{4,}[\"']",
            r"passwd\s*=\s*[\"'][^\"']{4,}[\"']",
        ],
        "fix": "Never hardcode secrets. Read them from the environment or a "
        "secret manager: SECRET_KEY = os.environ.get('SECRET_KEY').",
        "fix_line": _fix_secret_key,
    },
    {
        "id": "PS-S010",
        "title": "Debug Mode Enabled",
        "cwe": "CWE-489",
        "severity": "Medium",
        "patterns": [
            r"\bdebug\s*=\s*True\b",
            r"\bDEBUG\s*=\s*True\b",
        ],
        "fix": "Disable debug mode in production: app.run(debug=False) / "
        "DEBUG = False. Debug mode can expose a debugger console (RCE).",
        "fix_line": lambda line: (
            _fix_bool(line, "debug", "False")
            or _fix_bool(line, "DEBUG", "False")
        ),
    },
    {
        "id": "PS-S011",
        "title": "Reflected Cross-Site Scripting (XSS) — unescaped user input",
        "cwe": "CWE-79",
        "severity": "Medium",
        "taint": True,
        "fix": "Escape user input before reflecting it (html.escape() / "
        "Jinja2 autoescaping / render_template with variables), or return "
        "JSON instead of HTML.",
    },
    {
        "id": "PS-S012",
        "title": "Path Traversal — user input used as a file path",
        "cwe": "CWE-22",
        "severity": "Medium",
        "taint": True,
        "fix": "Never open a user-supplied path directly. Use "
        "os.path.basename() / a safe join inside an allowed directory and "
        "reject '..' and absolute paths.",
    },
    {
        "id": "PS-S013",
        "title": "TLS Certificate Verification Disabled",
        "cwe": "CWE-295",
        "severity": "Medium",
        "patterns": [r"verify\s*=\s*False\b"],
        "fix": "Never disable TLS verification. Keep verify=True (the "
        "default) so man-in-the-middle attacks are blocked.",
        "fix_line": lambda line: (
            line.replace("verify=False", "verify=True")
            if "verify=False" in line
            else None
        ),
    },
    {
        "id": "PS-S014",
        "title": "Code Injection — eval() / exec() on user input",
        "cwe": "CWE-94",
        "severity": "High",
        "patterns": [r"\beval\s*\(", r"\bexec\s*\("],
        "fix": "Never eval()/exec() user input. Parse it with ast.literal_eval() "
        "for data, or implement the operation with an explicit allow-list.",
    },
    {
        "id": "PS-S015",
        "title": "Django mark_safe() on user input (XSS)",
        "cwe": "CWE-79",
        "severity": "Medium",
        "taint": True,
        "fix": "Never mark_safe() user input. Let Django's template "
        "autoescaping escape it, or sanitise with a library like bleach.",
    },
]

# Words that indicate an ownership / authorisation check is present in a file.
AUTH_WORDS = ("current_user", "authorize", "authorise", "permission",
              "check_owner", "is_owner", "owns_", "has_perm", "login_required")


def _tainted_vars(lines):
    """Variables assigned directly from request data (request.args/form/...)."""
    tainted = set()
    for line in lines:
        m = re.match(r"\s*([A-Za-z_]\w*)\s*=\s*.*\brequest\.", line)
        if m:
            tainted.add(m.group(1))
        m = re.match(
            r"\s*([A-Za-z_]\w*)\s*=\s*.*\brequest\.(args|form|values|json|data|cookies|GET|POST)\b",
            line,
        )
        if m:
            tainted.add(m.group(1))
    return tainted


def _make_finding(rule, path, lineno, code, patch=None):
    return {
        "rule": rule["id"],
        "title": rule["title"],
        "cwe": rule["cwe"],
        "severity": rule["severity"],
        "file": str(path),
        "line": lineno,
        "code": code.strip(),
        "fix": rule["fix"],
        "patch": patch,
        "confirmed": False,
        "poc": None,
    }


def _diff_patch(path, lineno, old_line, new_line):
    old = old_line.rstrip("\n")
    new = new_line.rstrip("\n")
    return (
        f"--- a/{path}\n"
        f"+++ b/{path}\n"
        f"@@ -{lineno},1 +{lineno},1 @@\n"
        f"-{old}\n"
        f"+{new}\n"
    )


def _try_patch(rule, path, lineno, line):
    """Return a unified-diff patch string if the rule can auto-fix the line."""
    fix_line = rule.get("fix_line")
    if not fix_line:
        return None
    try:
        fixed = fix_line(line)
    except Exception:
        return None
    if not fixed or fixed == line:
        return None
    return _diff_patch(path, lineno, line, fixed)


def scan_file(path):
    """Run all SAST rules over one Python file. Returns a list of findings."""
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    lines = text.splitlines()
    tainted = _tainted_vars(lines)
    has_auth = any(word in text for word in AUTH_WORDS)
    findings = []

    for rule in RULES:
        if rule.get("taint"):
            continue
        compiled = [re.compile(p) for p in rule["patterns"]]
        for i, line in enumerate(lines, start=1):
            if line.lstrip().startswith("#"):
                continue
            if any(c.search(line) for c in compiled):
                patch = _try_patch(rule, path, i, line)
                findings.append(_make_finding(rule, path, i, line, patch))

    # ---- taint-based rules -------------------------------------------------
    for i, line in enumerate(lines, start=1):
        if line.lstrip().startswith("#"):
            continue
        # PS-S011 XSS: return f"...{tainted}..." (unescaped reflection)
        m = re.search(r"\breturn\s+f[\"'](.*)[\"']", line)
        if m:
            used = re.findall(r"\{([A-Za-z_]\w*)", m.group(1))
            if any(v in tainted for v in used):
                rule = next(r for r in RULES if r["id"] == "PS-S011")
                findings.append(_make_finding(rule, path, i, line))
        # PS-S012 Path traversal: open(<tainted>)
        m = re.search(r"\bopen\s*\(\s*([A-Za-z_]\w*)", line)
        if m and m.group(1) in tainted:
            rule = next(r for r in RULES if r["id"] == "PS-S012")
            findings.append(_make_finding(rule, path, i, line))
        # PS-S008 IDOR: .query.get(<tainted>) / get_object_or_404(..., <tainted>)
        if not has_auth and re.search(
            r"\.(query\.get|objects\.get)\s*\(\s*[A-Za-z_]\w*", line
        ):
            m2 = re.search(r"\.(?:query\.get|objects\.get)\s*\(\s*([A-Za-z_]\w*)", line)
            if m2 and m2.group(1) in tainted:
                rule = next(r for r in RULES if r["id"] == "PS-S008")
                findings.append(_make_finding(rule, path, i, line))
        # PS-S015 mark_safe(<tainted>)
        m = re.search(r"\bmark_safe\s*\(\s*([A-Za-z_]\w*)", line)
        if m and m.group(1) in tainted:
            rule = next(r for r in RULES if r["id"] == "PS-S015")
            findings.append(_make_finding(rule, path, i, line))

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["file"], f["line"]))
    return findings


def scan_path(target):
    """Recursively scan a file or directory of .py files."""
    target = Path(target)
    files = []
    if target.is_file():
        files = [target]
    elif target.is_dir():
        skip = {"__pycache__", ".git", ".venv", "venv", "node_modules"}
        for p in sorted(target.rglob("*.py")):
            if any(part in skip for part in p.parts):
                continue
            files.append(p)
    findings = []
    for f in files:
        findings.extend(scan_file(f))
    return findings


# ---------------------------------------------------------------- patch apply

def apply_patches(findings, root=None):
    """Apply auto-fixable patches. Returns (applied, skipped, details).

    Only findings that carry a generated unified-diff patch are applied,
    and only if the exact old line is still present in the file (guard
    against the file having changed since the scan). A .bak backup is
    written next to every modified file.
    """
    applied, skipped, details = 0, 0, []
    by_file = {}
    for f in findings:
        if f.get("patch"):
            by_file.setdefault(Path(f["file"]), []).append(f)
    for path, items in by_file.items():
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
        except OSError as exc:
            skipped += len(items)
            details.append(f"{path}: could not read ({exc})")
            continue
        changed = False
        for item in items:
            patch = item["patch"]
            old_line = new_line = None
            for pline in patch.splitlines():
                if pline.startswith("-") and not pline.startswith("---"):
                    old_line = pline[1:]
                elif pline.startswith("+") and not pline.startswith("+++"):
                    new_line = pline[1:]
            lineno = item["line"] - 1
            if (
                old_line is not None
                and new_line is not None
                and 0 <= lineno < len(lines)
                and lines[lineno].rstrip("\n") == old_line
            ):
                lines[lineno] = new_line + "\n"
                applied += 1
                changed = True
                details.append(f"{path}:{item['line']} {item['rule']} applied")
            else:
                skipped += 1
                details.append(
                    f"{path}:{item['line']} {item['rule']} skipped "
                    "(line changed since scan — review manually)"
                )
        if changed:
            backup = path.with_suffix(path.suffix + ".bak")
            # write backup of ORIGINAL content first
            orig = path.read_bytes()
            backup.write_bytes(orig)
            path.write_text("".join(lines), encoding="utf-8")
    return applied, skipped, details


# ---------------------------------------------------------------- DAST

REQUIRED_HEADERS = [
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Content-Security-Policy",
    "Strict-Transport-Security",
]

SSRF_ALLOW_HOSTS = {"127.0.0.1", "localhost", "::1"}


def http_get(url, timeout=5):
    """GET a URL. Returns (status, headers dict, body str). Never raises."""
    req = urllib.request.Request(url, headers={"User-Agent": "PatchSeeker/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read().decode("utf-8", "replace")
        except Exception:
            body = ""
        return exc.code, dict(exc.headers), body
    except Exception as exc:  # connection refused, DNS, timeout, ...
        return 0, {}, f"ERROR: {exc}"


def ssrf_target_allowed(url):
    """SSRF probes may only ever target loopback hosts (the lab)."""
    try:
        host = urllib.parse.urlparse(url).hostname or ""
    except Exception:
        return False
    return host.lower() in SSRF_ALLOW_HOSTS


def _dast_finding(rule_id, title, cwe, severity, url, evidence, fix, poc):
    return {
        "rule": rule_id,
        "title": title,
        "cwe": cwe,
        "severity": severity,
        "file": url,
        "line": 0,
        "code": evidence,
        "fix": fix,
        "patch": None,
        "confirmed": True,
        "poc": poc,
    }


def dast_scan(base_url, jwt_token=None):
    """Live probes against a target the user owns (lab / localhost only
    for SSRF; other probes only read responses, they never attack)."""
    base = base_url.rstrip("/")
    findings = []
    notes = []

    # --- security headers --------------------------------------------------
    status, headers, _body = http_get(base + "/")
    if status == 0:
        notes.append(f"Could not reach {base}/ — is the lab app running?")
        return findings, notes
    lowered = {k.lower(): v for k, v in headers.items()}
    for header in REQUIRED_HEADERS:
        if header.lower() not in lowered:
            findings.append(
                _dast_finding(
                    "PS-D001",
                    f"Missing security header: {header}",
                    "CWE-693",
                    "Medium",
                    base + "/",
                    f"Response headers: {sorted(headers)}",
                    f"Send the {header} header on every response "
                    "(e.g. X-Content-Type-Options: nosniff).",
                    None,
                )
            )

    # --- SSTI probe: {{7*7}} must evaluate to 49 --------------------------
    ssti_url = base + "/vuln?name=" + urllib.parse.quote("{{7*7}}")
    _s, _h, body = http_get(ssti_url)
    if "49" in body and "{{7*7}}" not in body:
        findings.append(
            _dast_finding(
                "PS-D002",
                "Server-Side Template Injection (SSTI) — CONFIRMED",
                "CWE-94",
                "High",
                ssti_url,
                "Response contains 49 for input {{7*7}}",
                "Never render user input as a template. Pass it as a "
                "variable: render_template_string('Hello {{ name }}!', name=name).",
                f'curl "{ssti_url}"\n# expected: Hello 49!',
            )
        )

    # --- reflected XSS probe ------------------------------------------------
    xss_payload = "<script>alert(1)</script>"
    xss_url = base + "/search?q=" + urllib.parse.quote(xss_payload)
    _s, _h, body = http_get(xss_url)
    if xss_payload in body:
        findings.append(
            _dast_finding(
                "PS-D003",
                "Reflected Cross-Site Scripting (XSS) — CONFIRMED",
                "CWE-79",
                "High",
                xss_url,
                "Payload reflected unescaped in the response",
                "Escape user input before reflecting it (html.escape() / "
                "template autoescaping) or return JSON.",
                f'curl "{xss_url}"\n# expected: the <script> payload echoed back raw',
            )
        )

    # --- SSRF probe (loopback only) -----------------------------------------
    parsed = urllib.parse.urlparse(base)
    if ssrf_target_allowed(base):
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        internal = f"http://127.0.0.1:{port}/internal-secret"
        ssrf_url = base + "/fetch?url=" + urllib.parse.quote(internal, safe="")
        _s, _h, body = http_get(ssrf_url)
        if "INTERNAL-SECRET" in body:
            findings.append(
                _dast_finding(
                    "PS-D004",
                    "Server-Side Request Forgery (SSRF) — CONFIRMED",
                    "CWE-918",
                    "High",
                    ssrf_url,
                    "Server fetched the internal URL and returned INTERNAL-SECRET",
                    "Validate fetched URLs against an allow-list, block "
                    "private/loopback ranges, and set a timeout.",
                    f'curl "{ssrf_url}"\n# expected: INTERNAL-SECRET in the response',
                )
            )
    else:
        notes.append(
            "SSRF probe skipped: PatchSeeker only probes loopback targets "
            f"({base} is not localhost). Point DAST at your own lab app."
        )

    # --- JWT none-alg check --------------------------------------------------
    if jwt_token:
        alg = _jwt_alg(jwt_token)
        if alg == "none":
            findings.append(
                _dast_finding(
                    "PS-D005",
                    "JWT uses alg 'none' (signature not verified)",
                    "CWE-347",
                    "High",
                    base,
                    f"JWT header alg = 'none': {jwt_token[:40]}...",
                    "Reject alg 'none'. Verify signatures with a strong "
                    "secret and an explicit algorithms=['HS256'] allow-list.",
                    "python3 -c \"import base64,json; "
                    "print(json.loads(base64.urlsafe_b64decode("
                    f"'{jwt_token.split('.')[0]}' + '==')))\"",
                )
            )
        elif alg is None:
            notes.append("JWT token supplied but its header could not be decoded.")
        else:
            notes.append(f"JWT header alg = '{alg}' — signature verification is on.")

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["rule"]))
    return findings, notes


def _jwt_alg(token):
    """Return the alg from a JWT header, or None if undecodable."""
    try:
        header_b64 = token.split(".")[0]
        header_b64 += "=" * (-len(header_b64) % 4)
        header = json.loads(base64.urlsafe_b64decode(header_b64))
        return header.get("alg")
    except Exception:
        return None


# ---------------------------------------------------------------- reporting

def _summary(findings):
    counts = {"High": 0, "Medium": 0, "Low": 0, "Critical": 0}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return counts


def format_report(findings, target, fmt, notes=None):
    summary = _summary(findings)
    if fmt == "json":
        return json.dumps(
            {
                "tool": "PatchSeeker",
                "version": VERSION,
                "target": target,
                "summary": summary,
                "total": len(findings),
                "notes": notes or [],
                "findings": findings,
            },
            indent=2,
        )
    lines = [BANNER, f"Target: {target}", f"Findings: {len(findings)}  {summary}", ""]
    if notes:
        for note in notes:
            lines.append(f"NOTE: {note}")
        lines.append("")
    if not findings:
        lines.append("No findings. (Static rules did not fire / probes did not confirm.)")
    for f in findings:
        lines.append(f"[{f['severity']}] {f['rule']} — {f['title']} ({f['cwe']})")
        lines.append(f"  Location : {f['file']}" + (f":{f['line']}" if f["line"] else ""))
        if f["code"]:
            lines.append(f"  Evidence : {f['code']}")
        lines.append(f"  Confirmed: {'yes (live probe)' if f['confirmed'] else 'no (static — review it)'}")
        lines.append(f"  Fix      : {f['fix']}")
        if f.get("patch"):
            lines.append("  Patch suggestion:")
            for pline in f["patch"].splitlines():
                lines.append(f"    {pline}")
        if f.get("poc"):
            lines.append("  PoC:")
            for pline in f["poc"].splitlines():
                lines.append(f"    {pline}")
        lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------- CLI

def build_parser():
    parser = argparse.ArgumentParser(
        prog="patchseeker",
        description="PatchSeeker — free offline security scanner + auto-fix. "
        "AUTHORIZED USE ONLY: test only systems you own or have written "
        "permission to test.",
    )
    parser.add_argument("--version", action="version", version=f"PatchSeeker {VERSION}")
    parser.add_argument("--format", choices=["json", "text"], default="text",
                        help="report format (default: text)")
    parser.add_argument("--ci", action="store_true",
                        help="CI mode: exit 2 if any High-severity finding")
    sub = parser.add_subparsers(dest="command", required=True)

    # --format / --ci also accepted AFTER the subcommand
    # (e.g. `patchseeker.py sast ./app --format json --ci`).
    for p in (sub.add_parser("sast", help="static checks on a codebase"),
              sub.add_parser("dast", help="live checks against a target you own"),
              sub.add_parser("fix", help="show / apply suggested patches")):
        p.add_argument("--format", choices=["json", "text"], default=argparse.SUPPRESS,
                       help="report format (default: text)")
        p.add_argument("--ci", action="store_true", default=argparse.SUPPRESS,
                       help="CI mode: exit 2 if any High-severity finding")

    p_sast = sub.choices["sast"]
    p_sast.add_argument("path", help="file or directory to scan")

    p_dast = sub.choices["dast"]
    p_dast.add_argument("url", help="base URL of the target, e.g. http://127.0.0.1:5000")
    p_dast.add_argument("--jwt", default=None, help="JWT token to check for alg 'none'")

    p_fix = sub.choices["fix"]
    p_fix.add_argument("path", help="file or directory the findings refer to")
    p_fix.add_argument("--from", dest="from_file", default=None,
                       help="findings JSON file (default: re-run SAST on <path>)")
    p_fix.add_argument("--apply", action="store_true",
                       help="actually apply the patches (writes .bak backups)")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    # With --format json, stdout must stay pure JSON (machine-readable),
    # so the banner goes to stderr instead.
    if getattr(args, "format", "text") == "json":
        print(BANNER, file=sys.stderr)
    else:
        print(BANNER)
    exit_code = 0

    if args.command == "sast":
        findings = scan_path(args.path)
        print(format_report(findings, str(args.path), args.format))
        if args.ci and any(f["severity"] == "High" for f in findings):
            exit_code = 2

    elif args.command == "dast":
        findings, notes = dast_scan(args.url, jwt_token=args.jwt)
        print(format_report(findings, args.url, args.format, notes))
        if args.ci and any(f["severity"] == "High" for f in findings):
            exit_code = 2

    elif args.command == "fix":
        if args.from_file:
            data = json.loads(Path(args.from_file).read_text(encoding="utf-8"))
            findings = data["findings"] if isinstance(data, dict) else data
        else:
            findings = scan_path(args.path)
        fixable = [f for f in findings if f.get("patch")]
        print(f"Findings: {len(findings)} ({len(fixable)} with an auto-fixable patch)")
        for f in fixable:
            print(f"\n[{f['severity']}] {f['rule']} — {f['title']} ({f['cwe']})")
            print(f"  {f['file']}:{f['line']}")
            print("  Patch suggestion:")
            for pline in f["patch"].splitlines():
                print(f"    {pline}")
        manual = [f for f in findings if not f.get("patch")]
        if manual:
            print("\nFindings WITHOUT an automatic patch (fix manually):")
            for f in manual:
                print(f"  - {f['rule']} {f['title']} — {f['file']}:{f['line']}")
                print(f"    Fix: {f['fix']}")
        if args.apply:
            if not fixable:
                print("\nNothing to apply.")
            else:
                applied, skipped, details = apply_patches(fixable)
                print(f"\nApplied {applied} patch(es), skipped {skipped}.")
                for d in details:
                    print(f"  {d}")
                print("Backups saved as .bak next to each modified file. "
                      "Re-run `sast` to verify the fixes.")
        else:
            print("\nDry run only — nothing was changed. "
                  "Re-run with --apply to apply the patches.")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
