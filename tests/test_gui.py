"""RuleCheck GUI: the /api/check data (verdict card, changes, requirements, shadowed, unsupported) and the page."""

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from rulecheck.check import run_check
from rulecheck.web import Handler

ROOT = Path(__file__).resolve().parent.parent
OFFICE = ROOT / "fixtures" / "office"


def _side(name, text):
    return {"name": name, "text": text}


def _office(**kw):
    d = {"current": _side("current.json", (OFFICE / "current.json").read_text()),
         "proposed": _side("proposed.json", (OFFICE / "proposed.json").read_text()),
         "requirements": {"text": (OFFICE / "requirements.json").read_text()}, "input_format": "auto"}
    d.update(kw)
    return d


def test_office_is_unsafe_with_real_counts():
    r = run_check(_office())
    v = r["verdict"]
    assert v["level"] == "unsafe" and v["card"]["level"] == "unsafe"
    assert v["counts"]["requirements_violated"] == 1
    assert v["card"]["title"] == "1 required connection will break"
    assert len(r["changes"]) == v["counts"]["traffic_changes"] == 2
    assert {c["status"] for c in r["changes"]} == {"violation", "not-covered"}
    assert [q["status"] for q in r["requirements"]].count("broken") == 1
    ch = r["changes"][0]
    assert ch["before"]["decision"] == "allow" and ch["after"]["decision"] == "deny"
    assert ch["after"]["rule"]["name"] == "deny-any-accounting" and ch["after"]["rule"]["position"] == 1
    assert ch["example"]["service"] == "HTTPS (TCP 443)"
    assert r["detected_formats"]["current"]["format"] == "rulecheck"
    assert any(x["op"] == "add" for x in r["text_diff"])


def test_identical_files_are_safe():
    t = (OFFICE / "current.json").read_text()
    r = run_check({"current": _side("a.json", t), "proposed": _side("b.json", t)})
    assert r["verdict"]["card"]["level"] == "safe" and r["verdict"]["card"]["title"].startswith("Safe: nothing")
    assert r["changes"] == [] and r["verdict"]["counts"]["traffic_changes"] == 0


def test_change_without_requirements_is_review_not_green():
    r = run_check(_office(requirements=None))
    assert r["verdict"]["card"]["level"] == "review"
    assert "no requirement covers" in r["verdict"]["card"]["title"]


def test_unsupported_line_gives_review():
    cur = "*filter\n:FORWARD DROP [0:0]\n-A FORWARD -p tcp --dport 443 -j ACCEPT\nCOMMIT\n"
    new = "*filter\n:FORWARD DROP [0:0]\n-A FORWARD -m recent --rcheck -p tcp --dport 443 -j ACCEPT\nCOMMIT\n"
    r = run_check({"current": _side("cur.rules", cur), "proposed": _side("new.rules", new)})
    assert r["detected_formats"]["proposed"]["format"] == "iptables-save"
    assert r["verdict"]["card"]["level"] == "review", r["verdict"]
    assert r["unsupported"] and r["unsupported"][0]["line"] == 3
    assert "new.rules" in r["unsupported"][0]["file"] and "rulecheck-web" not in json.dumps(r)


def test_format_detection_and_chosen_format():
    cisco = ROOT / "fixtures" / "cisco"
    p = {"current": _side("current.cfg", (cisco / "current.cfg").read_text()),
         "proposed": _side("proposed.cfg", (cisco / "proposed.cfg").read_text())}
    r = run_check(p)
    assert r["detected_formats"]["current"] == {"format": "cisco-ios", "label": "Cisco IOS", "chosen": False}
    rules = [c[side]["rule"] for c in r["changes"] for side in ("before", "after") if not c[side]["rule"]["default"]]
    assert rules and all(x["line"] and x["text"].split()[0].isalnum() for x in rules)
    assert any("permit" in x["text"] for x in rules)
    r = run_check({**p, "input_format": "cisco-ios"})
    assert r["detected_formats"]["proposed"]["chosen"] is True


def test_shadowed_rule_is_listed():
    cur = {"format": "rulecheck-v1", "name": "c", "zones": {"a": ["10.0.0.0/24"], "b": ["10.1.0.0/24"]},
           "default_action": "deny",
           "rules": [{"id": "r1", "action": "allow", "src": "a", "dst": "b", "protocol": "tcp", "ports": [443]}]}
    new = json.loads(json.dumps(cur))
    new["rules"] = [{"id": "r0", "action": "deny", "src": "a", "dst": "b", "protocol": "tcp", "ports": "any"}] + cur["rules"]
    r = run_check({"current": _side("c.json", json.dumps(cur)), "proposed": _side("n.json", json.dumps(new))})
    assert any(s["rule"] == "r1" for s in r["shadowed"]), r["shadowed"]


def test_unreadable_file_is_never_safe():
    r = run_check({"current": _side("c.json", "{nope"), "proposed": _side("n.json", (OFFICE / "current.json").read_text())})
    assert r["error"] and r["verdict"]["card"]["level"] != "safe"


@pytest.fixture
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def _post(url, body: bytes, headers=None):
    h = {"Content-Type": "application/json", **(headers or {})}
    try:
        with urllib.request.urlopen(urllib.request.Request(url, body, h), timeout=60) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def test_api_check_over_http(server):
    code, d = _post(server + "/api/check", json.dumps(_office()).encode())
    assert code == 200 and d["verdict"]["card"]["level"] == "unsafe"
    code, d = _post(server + "/api/check", json.dumps(_office(input_format="zzz")).encode())
    assert code == 400 and "input format" in d["error"]


def _req(url, headers, data=None):
    req = urllib.request.Request(url, data, headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def test_host_and_origin_guard(server):
    port = server.rsplit(":", 1)[1]
    body = json.dumps(_office()).encode()
    js = {"Content-Type": "application/json"}
    assert _req(server + "/", {}) == 200
    assert _req(server + "/", {"Host": f"localhost:{port}"}) == 200
    assert _req(server + "/", {"Host": f"evil.example:{port}"}) == 403  # DNS rebinding
    assert _req(server + "/", {"Host": "127.0.0.1:1"}) == 403
    assert _req(server + "/api/check", {**js, "Host": f"evil.example:{port}"}, body) == 403
    assert _req(server + "/api/check", {**js, "Origin": "http://evil.example"}, body) == 403
    assert _req(server + "/api/check", {**js, "Origin": "null"}, body) == 403
    assert _req(server + "/api/check", {**js, "Origin": f"http://localhost:{port}"}, body) == 200
    assert _req(server + "/api/check", {**js, "Origin": server}, body) == 200
    assert _req(server + "/api/demo?name=../office", {}) == 404  # examples by id only, never a path


def test_config_text_is_escaped_not_html():
    """The page never uses innerHTML for config text, and the JSON keeps it as plain strings."""
    from rulecheck.web import page
    from rulecheck.webpage import PAGE
    assert "innerHTML" not in PAGE and "<script>alert" not in page()
    evil = '{"format":"rulecheck-v1","name":"<script>alert(1)</script>","zones":{"a":["10.0.0.0/24"]},' \
           '"default_action":"deny","rules":[{"id":"<img src=x onerror=alert(1)>","action":"allow","src":"a",' \
           '"dst":"any","protocol":"tcp","ports":[80]}]}'
    r = run_check({"current": _side("<b>.json", evil), "proposed": _side("p.json", (OFFICE / "current.json").read_text())})
    assert "<img src=x" in json.dumps(r)  # carried as data; the page renders it with textContent


def test_examples_by_id_and_every_one_checks():
    from rulecheck.web import demo_payload, examples, run_check
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{httpd.server_address[1]}"
        with urllib.request.urlopen(url + "/api/examples", timeout=10) as r:
            ids = [e["id"] for e in json.load(r)["examples"]]
        assert {"safe", "review", "office"} <= set(ids)
        with urllib.request.urlopen(url + "/api/demo?name=office", timeout=10) as r:
            assert json.load(r)["current"]["name"] == "current.json"
        assert _req(url + "/api/demo?name=other", {}) == 404
    finally:
        httpd.shutdown()
        httpd.server_close()
    with pytest.raises(ValueError):
        demo_payload("../office")
    levels = {}
    for e in examples():
        p = demo_payload(e["id"])
        levels[e["id"]] = run_check(p)["verdict"]["card"]["level"]
    assert levels["safe"] == "safe" and levels["review"] == "review" and levels["office"] == "unsafe"


def test_examples_are_packaged_for_pip():
    """pip install ships fixtures/ as rulecheck.examples, so the page's examples work outside a checkout."""
    tomllib = pytest.importorskip("tomllib")  # Python 3.11+
    cfg = tomllib.loads((Path(__file__).resolve().parent.parent / "pyproject.toml").read_text())["tool"]["setuptools"]
    assert "rulecheck.examples" in cfg["packages"] and cfg["package-dir"]["rulecheck.examples"] == "fixtures"
    assert cfg["package-data"]["rulecheck.examples"] == ["*/*"]


def test_report_download_escapes_everything():
    """The downloadable report is built in the page; config-derived values go through esc() before joining."""
    from rulecheck.webpage import PAGE
    assert "function esc(" in PAGE and "function reportHtml(" in PAGE and 'id="dl"' in PAGE
    body = PAGE[PAGE.index("function reportHtml("):PAGE.index('$("dl").addEventListener')]
    for snippet in ("esc(c.sentence)", "esc(c.cause)", "esc(r.flow)", "esc(f.plain)", "esc(x.text)", "esc(card.title)",
                    "esc(u.text)", "esc(names.cur)", "esc(ruleText(s.rule))"):
        assert snippet in body, snippet


def test_text_pasted_over_an_example_is_read_by_what_it_is():
    """The page keeps the example's file name (current.json); iptables text under that name is still iptables."""
    dc = ROOT / "fixtures" / "datacenter"
    r = run_check({"current": _side("current.json", (dc / "current.rules").read_text()),
                   "proposed": _side("proposed.json", (dc / "proposed.rules").read_text())})
    assert r["error"] is None and r["detected_formats"]["current"]["format"] == "iptables-save"
