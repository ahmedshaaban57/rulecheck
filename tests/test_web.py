"""rulecheck web: the diff API (same JSON as rulecheck diff), the config text diff, and the local HTTP server."""

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from rulecheck.web import Handler, _safe_name, input_formats, page, run_diff, text_diff_html

ROOT = Path(__file__).resolve().parent.parent
OFFICE = ROOT / "fixtures" / "office"


def _payload(**kw):
    d = {"current": {"name": "current.json", "text": (OFFICE / "current.json").read_text()},
         "proposed": {"name": "proposed.json", "text": (OFFICE / "proposed.json").read_text()},
         "requirements": {"text": (OFFICE / "requirements.json").read_text()}, "input_format": "auto", "acl": ""}
    d.update(kw)
    return d


def test_run_diff_matches_cli_diff_json(capsys):
    from rulecheck.cli import main
    main(["diff", "--current", str(OFFICE / "current.json"), "--proposed", str(OFFICE / "proposed.json"),
          "--requirements", str(OFFICE / "requirements.json"), "--json"])
    cli = json.loads(capsys.readouterr().out)
    out = run_diff(_payload())
    assert out["error"] is None and out["groups"] == len(cli["groups"]) > 0
    for g in cli["groups"]:
        assert g["current"] in out["html"] and g["proposed"] in out["html"]
    assert 'class="del"' in out["text_diff"] and 'class="add"' in out["text_diff"]


def test_other_formats_and_names():
    cisco = ROOT / "fixtures" / "cisco"
    out = run_diff({"current": {"name": "current.cfg", "text": (cisco / "current.cfg").read_text()},
                    "proposed": {"name": "../../etc/proposed.cfg", "text": (cisco / "proposed.cfg").read_text()},
                    "input_format": "cisco-ios"})
    assert out["error"] is None and out["groups"] >= 1
    assert _safe_name("../../etc/passwd", "x") == "passwd"
    assert _safe_name("C:\\Users\\me\\cur.json", "x").endswith("cur.json")
    assert _safe_name("", "current.txt") == "current.txt" and _safe_name("..", "d") == "d"


def test_errors_are_messages():
    with pytest.raises(ValueError, match="current config is empty"):
        run_diff(_payload(current={"name": "a", "text": "  "}))
    with pytest.raises(ValueError, match="unknown input format"):
        run_diff(_payload(input_format="bogus"))
    out = run_diff(_payload(current={"name": "bad.json", "text": "{not json"}))
    assert out["error"]  # an unusable file is reported, as on the command line


def test_text_diff_escapes_and_reports_same():
    assert "same text" in text_diff_html("a\n", "a\n")
    h = text_diff_html("<b>x</b>\n", "<b>y</b>\n")
    assert "<b>" not in h and "&lt;b&gt;" in h


def test_page_lists_every_input_format():
    html = page()
    assert all(f'value="{f}"' in html for f in input_formats())
    assert "auto" in input_formats() and "cisco-ios" in input_formats()


@pytest.fixture
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def _post(url, body: bytes, ctype="application/json"):
    req = urllib.request.Request(url, body, {"Content-Type": ctype})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def test_server_end_to_end(server):
    with urllib.request.urlopen(server + "/", timeout=10) as r:
        assert r.status == 200 and b"Check a firewall change before you make it" in r.read()
        assert "default-src 'self'" in r.headers["Content-Security-Policy"]
    code, d = _post(server + "/api/diff", json.dumps(_payload()).encode())
    assert code == 200 and d["groups"] >= 1 and d["html"].lower().startswith("<!doctype html>")
    code, d = _post(server + "/api/diff", b"current=x", "application/x-www-form-urlencoded")
    assert code == 415
    code, d = _post(server + "/api/diff", b"[1]")
    assert code == 400 and "JSON object" in d["error"]
    code, d = _post(server + "/api/diff", json.dumps(_payload(input_format="x")).encode())
    assert code == 400 and "input format" in d["error"]
    code, d = _post(server + "/nope", b"{}")
    assert code == 404


# --- port clash (seen on a Windows laptop: START_RULECHECK.bat opened another tool, polc, on 8766) ---------------------------

def test_bind_verifies_it_answers_itself():
    from rulecheck.web import _bind
    httpd = _bind("127.0.0.1", 0)
    try:
        assert httpd.token and httpd.server_address[1] > 0
    finally:
        httpd.server_close()


def test_busy_port_moves_to_next_and_reuse_is_off():
    from rulecheck.web import _Server, _bind
    import sys
    assert _Server.allow_reuse_address is (sys.platform != "win32")
    first = _bind("127.0.0.1", 0)
    port = first.server_address[1]
    try:
        second = _bind("127.0.0.1", port, verify=False)
        try:
            assert second.server_address[1] != port
        finally:
            second.server_close()
    finally:
        first.server_close()


def test_probe_rejects_a_port_where_another_program_answers():
    import threading as th
    from rulecheck.web import _Server, _answers_as_us
    other = ThreadingHTTPServer(("127.0.0.1", 0), Handler)  # stands in for polc: answers, but not with our token
    other.token = "someone-else"
    th.Thread(target=other.serve_forever, daemon=True).start()
    try:
        ours = _Server(("127.0.0.1", 0), Handler, bind_and_activate=False)
        ours.server_address = other.server_address
        ours.token = "ours"
        ours.handle_request = lambda: None
        assert _answers_as_us(ours, "127.0.0.1") is False
    finally:
        other.shutdown()
        other.server_close()


def test_bind_skips_a_port_whose_probe_fails(monkeypatch):
    import rulecheck.web as w
    probe = w._Server(("127.0.0.1", 0), Handler)
    start = probe.server_address[1]
    probe.server_close()
    calls = []

    def fake(httpd, host):
        calls.append(httpd.server_address[1])
        return len(calls) > 1  # the first port "answers as someone else"
    monkeypatch.setattr(w, "_answers_as_us", fake)
    httpd = w._bind("127.0.0.1", start)
    try:
        assert calls[0] == start and httpd.server_address[1] > start
    finally:
        httpd.server_close()
