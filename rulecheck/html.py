"""Self-contained HTML reports (``--html FILE``) for compare, diff and analyze.

Built from the same dictionaries as ``--json``, so the two never disagree. One file, no scripts, no
network: it can be attached to a change ticket or opened by double-clicking.
"""

from __future__ import annotations

import datetime as dt
from html import escape

from . import __version__

_CSS = """
:root{--bg:#fff;--fg:#1d1f23;--muted:#5d636e;--line:#e2e4e9;--card:#f7f8fa;
--bad:#b42318;--bad-bg:#fde8e6;--good:#067647;--good-bg:#e3f6ec;--warn:#9a5b00;--warn-bg:#fff2d6;
--info:#175cd3;--info-bg:#e5eefc}
@media (prefers-color-scheme:dark){:root{--bg:#15171b;--fg:#e8e9ec;--muted:#a0a6b1;--line:#30343b;--card:#1d2026;
--bad:#ff8a80;--bad-bg:#3a1d1b;--good:#6fdca4;--good-bg:#173226;--warn:#f5c26b;--warn-bg:#352a14;
--info:#8ab4ff;--info-bg:#1a2742}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1100px;margin:0 auto;padding:28px 20px 60px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 10px}
.meta{color:var(--muted);font-size:13px}
.tiles{display:flex;flex-wrap:wrap;gap:12px;margin:20px 0}
.tile{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 16px;min-width:140px}
.tile b{display:block;font-size:24px}.tile span{color:var(--muted);font-size:13px}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;vertical-align:top;padding:8px 10px;border-bottom:1px solid var(--line)}
th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.03em}
code{font:12.5px ui-monospace,SFMono-Regular,Consolas,monospace}
.b{display:inline-block;border-radius:999px;padding:1px 9px;font-size:12px;font-weight:600;white-space:nowrap}
.bad{color:var(--bad);background:var(--bad-bg)}.good{color:var(--good);background:var(--good-bg)}
.warn{color:var(--warn);background:var(--warn-bg)}.info{color:var(--info);background:var(--info-bg)}
.muted{color:var(--muted)}.small{font-size:13px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:4px 16px;margin:16px 0}
.err{border:1px solid var(--bad);background:var(--bad-bg);color:var(--bad);border-radius:8px;padding:10px 14px;margin:12px 0}
footer{margin-top:40px;color:var(--muted);font-size:12px}
"""


def _e(x) -> str:
    return escape("" if x is None else str(x))


def _badge(text, kind) -> str:
    return f'<span class="b {kind}">{_e(text)}</span>'


def _change_kind(change: str) -> str:
    c = (change or "").upper()
    if "DENIED" in c or "VIOLATED" in c:
        return "bad"
    if "ALLOWED" in c:
        return "warn"
    if "UNKNOWN" in c:
        return "warn"
    return "good"


def _decision(d: dict | None) -> str:
    if not d:
        return ""
    dec = d.get("decision")
    kind = {"allow": "good", "deny": "bad"}.get(dec, "warn")
    rule = d.get("rule")
    where = (f'<code>#{_e(rule["position"])} {_e(rule["id"])}</code>' if rule
             else '<span class="muted">default</span>' if d.get("default_applied") else "")
    return f"{_badge(dec, kind)} {where}"


def _lab(checks: list[dict]) -> str:
    if not checks:
        return '<span class="muted">-</span>'
    out = []
    for k in checks:
        v = k.get("verdict", "")
        kind = {"agrees": "good", "AGREES": "good", "disagrees": "bad", "DISAGREES": "bad"}.get(v, "warn")
        label = " ".join(str(x) for x in (k.get("side"), k.get("engine")) if x)
        out.append(f'<div class="small">{_badge(v, kind)} <span class="muted">{_e(label)}</span></div>')
    return "".join(out)


def _page(title: str, subtitle: str, body: str) -> str:
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>{_e(title)}</title>'
            f'<style>{_CSS}</style></head><body><main><h1>{_e(title)}</h1>'
            f'<div class="meta">{subtitle}</div>{body}'
            f'<footer>RuleCheck {_e(__version__)} · generated {_e(now)}. Same content as <code>--json</code>.</footer>'
            f'</main></body></html>\n')


def _tiles(items) -> str:
    return '<div class="tiles">' + "".join(
        f'<div class="tile"><b>{_e(n)}</b><span>{_e(label)}</span></div>' for label, n in items) + "</div>"


def _desc(d) -> str:
    if isinstance(d, (list, tuple)):
        return "<br>".join(_e(x) for x in d)
    return _e(d)


def _impact_table(diff: dict) -> str:
    groups = diff.get("groups", [])
    if diff.get("error"):
        return f'<div class="err">{_e(diff["error"])}</div>'
    if not groups:
        return '<p class="muted">No traffic changes its decision.</p>'
    rows = []
    for i, g in enumerate(groups, 1):
        cov = g.get("covered_by")
        cov_html = ('<span class="muted">n/a</span>' if cov is None
                    else _badge("not covered by any requirement", "warn") if not cov
                    else ", ".join(f"<code>{_e(c)}</code>" for c in cov))
        ex = g.get("example") or {}
        ex_html = _e(f'{ex.get("src")} → {ex.get("dst")} {ex.get("protocol")}/{ex.get("port")}')
        rows.append(f'<tr><td>{i}</td><td>{_badge(g.get("kind"), _change_kind(g.get("kind", "")))}</td>'
                    f'<td><code>{_e(g.get("current"))}</code> → <code>{_e(g.get("proposed"))}</code></td>'
                    f'<td class="small">{_desc(g.get("description"))}<div class="muted">e.g. {ex_html}</div></td>'
                    f'<td>{cov_html}</td><td>{_lab(g.get("lab"))}</td></tr>')
    return ('<table><tr><th>#</th><th>Change</th><th>Rule current → proposed</th><th>Traffic</th>'
            '<th>Requirements</th><th>Lab</th></tr>' + "".join(rows) + "</table>")


def _verdict_html(v: dict | None) -> str:
    if not v:
        return ""
    kind = {"safe": "good", "review": "warn", "unsafe": "bad"}.get(v.get("level"), "warn")
    items = "".join(f"<li>{_e(e['text'])}{' Cause: ' + _e(e['cause']) if e.get('cause') else ''}</li>"
                    for e in v.get("explanations", []) if e.get("kind") != "expected")
    return (f'<div class="card"><h2>{_badge(str(v.get("level", "")).upper(), kind)} {_e(v.get("headline"))}</h2>'
            f'{"<ul>" + items + "</ul>" if items else ""}</div>')


def render_compare(data: dict) -> str:
    res = data.get("results", [])
    changed = [r for r in res if not str(r.get("change", "")).startswith("unchanged")]
    violated = [r for r in res if r.get("expectation") == "VIOLATED"]
    groups = data.get("impact", {}).get("groups", [])
    body = _verdict_html(data.get("verdict")) + _tiles([("requirements", len(res)), ("changed", len(changed)), ("expectation violated", len(violated)),
                   ("changed traffic regions", len(groups))])
    for side in ("current", "proposed"):
        if data.get(side, {}).get("error"):
            body += f'<div class="err">{side}: {_e(data[side]["error"])}</div>'
    rows = []
    for r in res:
        exp = r.get("expectation")
        exp_html = (_badge(exp, {"VIOLATED": "bad", "met": "good"}.get(exp, "warn")) if exp else '<span class="muted">-</span>')
        rows.append(f'<tr><td><code>{_e(r["id"])}</code><div class="small muted">{_e(r.get("description"))}</div></td>'
                    f'<td>{_badge(r.get("change"), _change_kind(r.get("change", "")))}</td>'
                    f'<td>{_decision(r.get("current"))}</td><td>{_decision(r.get("proposed"))}</td>'
                    f'<td>{exp_html}</td><td>{_lab(r.get("lab"))}</td></tr>'
                    f'<tr><td></td><td colspan="5" class="small">{_e(r.get("explanation"))}</td></tr>')
    body += ('<h2>Requirements</h2><table><tr><th>Requirement</th><th>Change</th><th>Current</th>'
             '<th>Proposed</th><th>Expect</th><th>Lab</th></tr>' + "".join(rows) + "</table>")
    body += "<h2>Everything else that changes</h2>" + _impact_table(data.get("impact", {}))
    sub = f'<code>{_e(data["current"]["path"])}</code> → <code>{_e(data["proposed"]["path"])}</code>'
    return _page("Firewall change review", sub, body)


def render_diff(data: dict, cur_path: str, new_path: str) -> str:
    body = _verdict_html(data.get("verdict")) + _tiles([("changed traffic regions", len(data.get("groups", [])))])
    body += "<h2>Changed traffic</h2>" + _impact_table(data)
    return _page("Firewall change: every affected region",
                 f"<code>{_e(cur_path)}</code> → <code>{_e(new_path)}</code>", body)


def render_analyze(data: dict) -> str:
    rules = data.get("rules", [])
    bad = [r for r in rules if r.get("status") not in ("OK", "ok")]
    body = _tiles([("rules", len(rules)), ("with findings", len(bad)), ("NAT findings", len(data.get("nat", [])))])
    if data.get("error"):
        body += f'<div class="err">{_e(data["error"])}</div>'
    rows = []
    for r in rules:
        st = r.get("status", "")
        kind = "good" if st in ("OK", "ok") else "bad" if st in ("SHADOWED", "EMPTY") else "warn"
        taken = ", ".join(f"<code>{_e(t)}</code>" for t in (r.get("taken_by") or []))
        rows.append(f'<tr><td>{_e(r.get("position"))}</td><td><code>{_e(r.get("id"))}</code></td>'
                    f'<td>{_badge(st, kind)}</td><td>{taken}</td><td class="small">{_e(r.get("detail"))}</td></tr>')
    body += ('<h2>Rules</h2><table><tr><th>#</th><th>Rule</th><th>Status</th><th>Taken by</th><th>Detail</th></tr>'
             + "".join(rows) + "</table>")
    if data.get("nat"):
        body += "<h2>NAT</h2><table><tr><th>Rule</th><th>DNAT</th><th>Detail</th></tr>" + "".join(
            f'<tr><td><code>{_e(n["id"])}</code></td><td>{_e(", ".join(map(str, n.get("dnat") or [])))}</td>'
            f'<td class="small">{_e(n.get("detail"))}</td></tr>' for n in data["nat"]) + "</table>"
    return _page("Firewall rule analysis", f'<code>{_e(data.get("config"))}</code>', body)
