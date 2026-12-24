"""``rulecheck web``: a small local web page that shows the diff between two configs.

Paste (or open) the current and proposed configs, optionally requirements, and press "Show diff". The page shows
the same traffic diff as ``rulecheck diff --html`` (built from the same JSON) and, below it, which lines of the
config text changed. Standard library only. The server listens on 127.0.0.1 by default and keeps nothing: each
request's files go to a temporary folder that is removed when the answer is sent. ``--verify`` is not offered
here (the lab needs root); run it from the command line.
"""

from __future__ import annotations

import argparse
import difflib
import json
import secrets
import socket
import sys
import tempfile
import threading
import webbrowser
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MAX_BODY = 8 * 1024 * 1024  # bytes; firewall configs are far smaller


def input_formats() -> list[str]:
    from .cli import _add_input_format
    p = argparse.ArgumentParser()
    _add_input_format(p)
    return list(next(a.choices for a in p._actions if a.dest == "input_format"))


def _safe_name(name: str, default: str) -> str:
    """A file name for the temporary copy: keeps the extension (format detection uses .json), drops any path."""
    base = Path(str(name or "")).name.replace("\\", "_")
    base = "".join(c for c in base if c.isalnum() or c in "._-")[:80].lstrip(".")
    return base or default


def text_diff_html(cur: str, new: str) -> str:
    """Changed config lines as a unified diff table (3 lines of context)."""
    lines = list(difflib.unified_diff(cur.splitlines(), new.splitlines(), "current", "proposed", lineterm="", n=3))
    if not lines:
        return '<p class="muted">The two files have the same text.</p>'
    rows = []
    for ln in lines[2:]:
        cls = "hunk" if ln.startswith("@@") else "add" if ln.startswith("+") else "del" if ln.startswith("-") else ""
        rows.append(f'<tr class="{cls}"><td><code>{escape(ln)}</code></td></tr>')
    return '<table class="tdiff">' + "".join(rows) + "</table>"


def run_check(payload: dict) -> dict:
    from .check import run_check as _rc
    return _rc(payload)


def run_diff(payload: dict) -> dict:
    """{"current": {"name", "text"}, "proposed": {...}, "requirements": {...} | None, "input_format", "acl",
    "interfaces": {...} | None} -> {"html": full report page, "text_diff": html, "groups": n, "error": str | None}"""
    from .analyze import diff
    from .cli import _diff_json
    from .config import load_requirements
    from .html import render_diff
    from .importers import load_any, load_interfaces

    fmt = {"netsim": "rulecheck"}.get(payload.get("input_format") or "auto", payload.get("input_format") or "auto")
    if fmt not in input_formats():
        raise ValueError(f"unknown input format {fmt!r}")
    acl = (payload.get("acl") or "").strip() or None
    sides = {}
    for key in ("current", "proposed"):
        f = payload.get(key) or {}
        if not isinstance(f.get("text"), str) or not f["text"].strip():
            raise ValueError(f"the {key} config is empty")
        sides[key] = f
    with tempfile.TemporaryDirectory(prefix="rulecheck-web-") as d:
        paths = {}
        for key, f in sides.items():
            sub = Path(d) / key
            sub.mkdir()
            p = sub / _safe_name(f.get("name"), f"{key}.txt")
            p.write_text(f["text"], encoding="utf-8")
            paths[key] = p
        ifaces = None
        itext = (payload.get("interfaces") or {}).get("text")
        if itext and itext.strip():
            ip = Path(d) / "interfaces.json"
            ip.write_text(itext, encoding="utf-8")
            ifaces = load_interfaces(str(ip))
        reqs = None
        rtext = (payload.get("requirements") or {}).get("text")
        if rtext and rtext.strip():
            rp = Path(d) / "requirements.json"
            rp.write_text(rtext, encoding="utf-8")
            reqs = load_requirements(str(rp))
        cur = load_any(str(paths["current"]), fmt, ifaces, acl)
        new = load_any(str(paths["proposed"]), fmt, ifaces, acl)
        groups, err = diff(cur, new)
        data = _diff_json(groups, err, reqs)
        names = (sides["current"].get("name") or "current", sides["proposed"].get("name") or "proposed")
        html = render_diff(data, *names)
    return {"html": html, "text_diff": text_diff_html(sides["current"]["text"], sides["proposed"]["text"]),
            "groups": len(data["groups"]), "error": err or cur.error or new.error}


def page() -> str:
    opts = "".join(f'<option value="{escape(f)}">{"Detect automatically" if f == "auto" else escape(f)}</option>'
                   for f in input_formats())
    from .webpage import APP_NAME, PAGE
    return PAGE.replace("__FORMATS__", opts).replace("__APP__", escape(APP_NAME))


class Handler(BaseHTTPRequestHandler):
    server_version = "rulecheck-web"
    timeout = 30  # seconds of silence from the browser before its connection is dropped

    def log_message(self, fmt, *args):  # quiet: one line per request on stderr is noise for a local tool
        pass

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                         "img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, data: dict) -> None:
        self._send(code, json.dumps(data).encode(), "application/json")

    def _allowed_hosts(self) -> set[str]:
        host, port = self.server.server_address[:2]
        names = {"127.0.0.1", "localhost", "[::1]"}
        if host not in ("", "0.0.0.0", "::"):
            names.add(f"[{host}]" if ":" in host else host)
        return {f"{n}:{port}" for n in names}

    def _guard(self) -> bool:
        """DNS-rebinding and cross-site guard: the Host header must name this server, and an Origin header (sent
        by browsers on cross-site and POST requests) must be this server's own page. False after answering 403."""
        allowed = self._allowed_hosts()
        if (self.headers.get("Host") or "").lower() not in allowed:
            self._json(403, {"error": "unexpected Host header (use the address RuleCheck printed)"})
            return False
        origin = self.headers.get("Origin")
        if origin is not None and origin.lower() not in {f"http://{h}" for h in allowed}:
            self._json(403, {"error": "cross-origin request refused"})
            return False
        return True

    def do_GET(self):  # noqa: N802 - http.server API
        if not self._guard():
            return
        path, _, query = self.path.partition("?")
        if path in ("/", "/index.html"):
            self._send(200, page().encode(), "text/html; charset=utf-8")
        elif path == "/api/whoami":
            self._json(200, {"app": "rulecheck", "token": getattr(self.server, "token", "")})
        elif path == "/api/examples":
            self._json(200, {"examples": examples()})
        elif path == "/api/demo":
            from urllib.parse import parse_qs
            name = (parse_qs(query).get("name") or [""])[0]
            try:
                self._json(200, demo_payload(name))
            except ValueError as e:
                self._json(404, {"error": str(e)})
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802 - http.server API
        if not self._guard():
            return
        routes = {"/api/diff": run_diff, "/api/check": run_check}
        if self.path not in routes:
            return self._json(404, {"error": "not found"})
        if "application/json" not in (self.headers.get("Content-Type") or ""):
            return self._json(415, {"error": "send JSON"})  # also stops plain cross-site form posts
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if not 0 < n <= MAX_BODY:
            return self._json(413, {"error": f"request must be 1 byte to {MAX_BODY // (1024 * 1024)} MB"})
        try:
            payload = json.loads(self.rfile.read(n))
            if not isinstance(payload, dict):
                raise ValueError("send a JSON object")
            return self._json(200, routes[self.path](payload))
        except Exception as e:  # noqa: BLE001 - every failure becomes a message on the page
            return self._json(400, {"error": f"{type(e).__name__}: {e}" if not isinstance(e, ValueError) else str(e)})


def _fixtures_dir() -> Path:
    """fixtures/ next to the package in a source checkout; the installed copy (package rulecheck.examples,
    mapped from fixtures/ in pyproject.toml) after a pip install."""
    here = Path(__file__).resolve().parent.parent / "fixtures"
    if here.is_dir():
        return here
    import importlib.util
    spec = importlib.util.find_spec("rulecheck.examples")
    locs = list(spec.submodule_search_locations or []) if spec else []
    return Path(locs[0]) if locs else here


FIXTURES = _fixtures_dir()

# Built-in examples the page offers with one click: (id, folder in fixtures/, use its requirements, title, kind).
EXAMPLES = [
    ("safe", "office-safe", True, "Open a new app port for one workstation", "RuleCheck JSON"),
    ("review", "office-safe", False, "The same change, with no requirements given", "RuleCheck JSON"),
    ("office", "office", True, "Lock down the accounting server (goes wrong)", "RuleCheck JSON"),
    ("datacenter", "datacenter", True, "Data center servers", "iptables"),
    ("firewalld", "firewalld", True, "Linux server firewall", "nftables / firewalld"),
    ("firewalld-dnat", "firewalld-dnat", True, "Port forwarding to an inside server", "nftables NAT"),
    ("docker", "docker", True, "A server that runs Docker containers", "iptables / Docker"),
    ("docker-nft", "docker-nft", True, "The same Docker server, newer nftables mode", "nftables / Docker"),
    ("ufw", "ufw", True, "Ubuntu server", "ufw"),
    ("cisco", "cisco", True, "Branch router access list", "Cisco IOS"),
    ("asa", "asa", True, "Edge firewall", "Cisco ASA"),
    ("juniper", "juniper", True, "Campus firewall", "Juniper Junos"),
    ("panos", "panos", True, "Next-generation firewall", "Palo Alto PAN-OS"),
    ("nat", "nat", True, "Address translation", "RuleCheck JSON with NAT"),
    ("dualstack", "dualstack", True, "IPv4 and IPv6 together", "RuleCheck JSON"),
]


def examples() -> list[dict]:
    """The examples whose files are present (a pip install has no fixtures/ folder: then none)."""
    return [{"id": i, "title": t, "kind": k, "has_requirements": r} for i, d, r, t, k in EXAMPLES
            if (FIXTURES / d).is_dir()]


def demo_payload(name: str) -> dict:
    """A built-in example as a /api/check payload, by its id in EXAMPLES (never a path)."""
    hit = [e for e in EXAMPLES if e[0] == name]
    if not hit or not (FIXTURES / hit[0][1]).is_dir():
        raise ValueError(f"no example called {name!r}")
    _, folder, use_reqs, title, kind = hit[0]
    d = FIXTURES / folder
    files = {p.name: p for p in d.iterdir() if p.is_file()}
    new = sorted(n for n in files if n.startswith("proposed."))[0]
    ext = new.split(".", 1)[1]
    cur = f"current.{ext}" if f"current.{ext}" in files else sorted(n for n in files if n.startswith("current."))[0]
    out = {"id": name, "title": title, "kind": kind,
           "current": {"name": cur, "text": files[cur].read_text(encoding="utf-8")},
           "proposed": {"name": new, "text": files[new].read_text(encoding="utf-8")}}
    for key, fn in (("requirements", "requirements.json"), ("interfaces", "interfaces.json")):
        if fn in files and (key != "requirements" or use_reqs):
            out[key] = {"name": fn, "text": files[fn].read_text(encoding="utf-8")}
    return out


class _Server(ThreadingHTTPServer):
    """Never share a port. http.server turns on SO_REUSEADDR, and on Windows that lets a second program bind a
    port another program is already listening on; the browser then reaches the other program (seen with polc
    on 8766). So on Windows reuse is off and the socket asks for SO_EXCLUSIVEADDRUSE. Elsewhere SO_REUSEADDR
    stays on: there it never shares a listening port, it only lets a restart reuse a port in TIME_WAIT."""
    allow_reuse_address = sys.platform != "win32"

    def server_bind(self):
        if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def _answers_as_us(httpd: ThreadingHTTPServer, host: str) -> bool:
    """True when a request to the bound address really reaches this server (checked with a one-time token)."""
    import urllib.request
    port = httpd.server_address[1]
    probe = "127.0.0.1" if host in ("", "0.0.0.0", "127.0.0.1", "localhost") else host
    url = f"http://{'[' + probe + ']' if ':' in probe else probe}:{port}/api/whoami"
    t = threading.Thread(target=httpd.handle_request, daemon=True)
    httpd.timeout = 3
    t.start()
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(url, timeout=3) as r:
            ok = json.loads(r.read()).get("token") == httpd.token
    except Exception:  # noqa: BLE001 - anything but our own answer means the port is not really ours
        ok = False
    if not ok:  # unblock our waiting handle_request if the request went elsewhere
        try:
            socket.create_connection(httpd.server_address[:2], timeout=1).close()
        except OSError:
            pass
    t.join(4)
    return ok


def _bind(host: str, port: int, verify: bool = True) -> ThreadingHTTPServer:
    """Bind to ``port``; when it is busy, or another program answers there, take the next one (up to 50)."""
    for p in ([port] if port == 0 else range(port, port + 50)):
        try:
            httpd = _Server((host, p), Handler)
        except OSError:
            continue
        httpd.token = secrets.token_hex(16)
        if not verify or _answers_as_us(httpd, host):
            httpd.timeout = None
            return httpd
        httpd.server_close()
        print(f"rulecheck web: another program answers on port {p}; trying the next port", flush=True)
    raise OSError(f"no free port from {port} to {port + 49}")


def serve(host: str = "127.0.0.1", port: int = 8765, open_browser: bool = True, demo: str | None = None) -> int:
    httpd = _bind(host, port)
    httpd.demo = demo
    url = f"http://{'127.0.0.1' if host in ('', '0.0.0.0') else host}:{httpd.server_address[1]}/"
    print(f"rulecheck web: {url}  (Ctrl+C to stop)", flush=True)
    if host not in ("127.0.0.1", "localhost", "::1"):
        print("warning: listening beyond this computer; anyone who can reach it can submit configs", flush=True)
    if open_browser:
        threading.Timer(0.5, webbrowser.open, (url + (f"?demo={demo}" if demo else ""),)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0
