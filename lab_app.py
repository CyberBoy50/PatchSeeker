#!/usr/bin/env python3
"""
PatchSeeker lab app — ONLY for testing on your own machine.
DO NOT run this on a public server, and NEVER point PatchSeeker at a
real website you do not own.

A tiny standard-library-only HTTP server on http://127.0.0.1:5000 with
four endpoints, in the style of SSTIProbe's lab_app.py:

    /               -> index, links to every endpoint
    /vuln?name=     -> VULNERABLE, SSTI: user input is rendered as a
                       template. {{7*7}} evaluates to 49.
    /search?q=      -> VULNERABLE, reflected XSS: input echoed raw.
    /fetch?url=     -> VULNERABLE, SSRF-like: server fetches the URL.
    /internal-secret-> a fake "internal" resource, only reachable from
                       the server itself (the SSRF target).
    /safe?name=     -> SAFE: input is HTML-escaped and never evaluated
                       as a template.

How does /vuln evaluate {{7*7}} without Jinja2/Flask?
The lab ships a small built-in template evaluator (render_template)
that finds {{ ... }} blocks and evaluates the expression inside with
Python's `ast` module — only arithmetic / string literals are allowed,
attribute access and function calls are rejected. It is a real
evaluation (7*7 genuinely computes 49), not a string match. On a real
Jinja2/Flask app the same {{7*7}} probe works identically.

The server deliberately sends NO security headers, so PatchSeeker's
header check (PS-D001) has something to find.

Run:
    python lab_app.py            # http://127.0.0.1:5000
    python lab_app.py 8080       # another port
    python patchseeker.py lab    # same thing, via the CLI
"""

import ast
import html
import re
import sys
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

INTERNAL_SECRET = "INTERNAL-SECRET-42"
DEFAULT_PORT = 5000

# ---------------------------------------------------------------- mini template
# engine: evaluates {{ expr }} with ast; arithmetic + literals only.


def _eval(node):
    if isinstance(node, ast.Expression):
        return _eval(node.body)
    if isinstance(node, ast.Constant):
        if isinstance(node.value, (int, float, str, bool)):
            return node.value
        raise ValueError("unsupported literal")
    if isinstance(node, ast.BinOp):
        left, right = _eval(node.left), _eval(node.right)
        if isinstance(node.op, ast.Add):
            return left + right
        if isinstance(node.op, ast.Sub):
            return left - right
        if isinstance(node.op, ast.Mult):
            return left * right
        if isinstance(node.op, ast.Div):
            return left / right
        if isinstance(node.op, ast.Mod):
            return left % right
        if isinstance(node.op, ast.FloorDiv):
            return left // right
        if isinstance(node.op, ast.Pow):
            return left ** right
        raise ValueError("unsupported operator")
    if isinstance(node, ast.UnaryOp):
        value = _eval(node.operand)
        if isinstance(node.op, ast.USub):
            return -value
        if isinstance(node.op, ast.UAdd):
            return +value
        if isinstance(node.op, ast.Not):
            return not value
        raise ValueError("unsupported unary operator")
    if isinstance(node, ast.JoinedStr):
        return "".join(str(_eval(v)) for v in node.values)
    if isinstance(node, ast.FormattedValue):
        return _eval(node.value)
    raise ValueError(f"unsupported expression: {type(node).__name__}")


def render_template(text):
    """Evaluate {{ expr }} blocks in `text` (vulnerable-by-design lab)."""
    def repl(match):
        expr = match.group(1).strip()
        try:
            tree = ast.parse(expr, mode="eval")
            return str(_eval(tree))
        except Exception:
            return match.group(0)  # not evaluable -> leave it literal

    return re.sub(r"\{\{(.*?)\}\}", repl, text)


# ---------------------------------------------------------------- HTTP server


class LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep test output quiet
        pass

    def _send(self, body, status=200, content_type="text/html; charset=utf-8"):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        path = parsed.path

        if path == "/":
            return self._send(
                "<h1>PatchSeeker Lab (local only)</h1>"
                "<p>Try these in your browser:</p><ul>"
                "<li><a href='/vuln?name=Cyber'>/vuln?name=Cyber</a> — vulnerable, SSTI {{ }}</li>"
                "<li><a href='/search?q=Cyber'>/search?q=Cyber</a> — vulnerable, reflected XSS</li>"
                "<li><a href='/fetch?url=http://127.0.0.1:5000/internal-secret'>/fetch?url=...</a> — vulnerable, SSRF-like</li>"
                "<li><a href='/safe?name=Cyber'>/safe?name=Cyber</a> — safe</li>"
                "</ul>"
                "<p>Vulnerable test: replace Cyber with {{7*7}} — "
                "if you see 49, the template evaluated it.</p>"
            )
        if path == "/vuln":
            # VULNERABLE ON PURPOSE (lab only): input is rendered AS a
            # template, so {{7*7}} evaluates to 49.
            name = query.get("name", ["Guest"])[0]
            return self._send(f"Hello {render_template(name)}!")
        if path == "/search":
            # VULNERABLE ON PURPOSE (lab only): input echoed back raw.
            q = query.get("q", [""])[0]
            return self._send(f"<h1>Results for {q}</h1>")
        if path == "/fetch":
            # VULNERABLE ON PURPOSE (lab only): server fetches any URL.
            url = query.get("url", [""])[0]
            try:
                with urllib.request.urlopen(url, timeout=3) as resp:
                    return self._send(resp.read().decode("utf-8", "replace"))
            except Exception as exc:
                return self._send(f"fetch failed: {exc}", status=502)
        if path == "/internal-secret":
            return self._send(INTERNAL_SECRET, content_type="text/plain")
        if path == "/safe":
            # SAFE: input is escaped and never evaluated as a template.
            name = query.get("name", ["Guest"])[0]
            return self._send(f"Hello {html.escape(name)}!")
        return self._send("<h1>404 Not Found</h1>", status=404)


def create_server(port=DEFAULT_PORT):
    return ThreadingHTTPServer(("127.0.0.1", port), LabHandler)


def main(argv=None):
    port = int(argv[1]) if argv and len(argv) > 1 else DEFAULT_PORT
    server = create_server(port)
    print(f"PatchSeeker lab running on http://127.0.0.1:{port} (Ctrl+C to stop)")
    print("Endpoints: /vuln (SSTI)  /search (XSS)  /fetch (SSRF)  /safe (clean)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nLab stopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
