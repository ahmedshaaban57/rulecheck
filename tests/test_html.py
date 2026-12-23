"""--html reports: written, self-contained, escaped, and consistent with --json."""

import json
from pathlib import Path

from rulecheck.cli import main

FIX = Path(__file__).resolve().parent.parent / "fixtures"


def _office(*extra):
    o = FIX / "office"
    return ["compare", "--current", str(o / "current.json"), "--proposed", str(o / "proposed.json"),
            "--requirements", str(o / "requirements.json"), *extra]


def test_compare_html(tmp_path, capsys):
    out = tmp_path / "r.html"
    assert main(_office("--html", str(out), "--json")) == 0
    data = json.loads(capsys.readouterr().out)
    html = out.read_text(encoding="utf-8")
    assert html.startswith("<!DOCTYPE html>") and "<script" not in html and "http" not in html.split("<style>")[0]
    for r in data["results"]:
        assert r["id"] in html
    assert "VIOLATED" in html and "NOW DENIED" in html and "not covered by any requirement" in html


def test_diff_and_analyze_html(tmp_path):
    c = FIX / "cisco"
    d = tmp_path / "d.html"
    assert main(["diff", "--current", str(c / "current.cfg"), "--proposed", str(c / "proposed.cfg"), "--html", str(d)]) == 0
    assert "Changed traffic" in d.read_text(encoding="utf-8")
    a = tmp_path / "a.html"
    assert main(["analyze", "--config", str(FIX / "office" / "proposed.json"), "--html", str(a)]) == 0
    text = a.read_text(encoding="utf-8")
    assert "SHADOWED" in text and "allow-staff-accounting-https" in text


def test_html_escapes_input(tmp_path):
    cfg = {"format": "rulecheck-v1", "default_action": "deny", "rules": [
        {"id": "<script>x</script>", "action": "allow", "protocol": "tcp", "src": "any", "dst": "any", "ports": [80]},
        {"id": "b", "action": "deny", "protocol": "tcp", "src": "any", "dst": "any", "ports": [80]}]}
    p = tmp_path / "c.json"
    p.write_text(json.dumps(cfg))
    out = tmp_path / "a.html"
    assert main(["analyze", "--config", str(p), "--html", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    assert "<script>x" not in text and "&lt;script&gt;x" in text
