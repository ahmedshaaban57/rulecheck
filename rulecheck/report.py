"""Text and JSON rendering of a comparison."""

from __future__ import annotations

import json
import textwrap
from collections import Counter

from .config import Config, Requirement, flow_port_label
from .engine import Comparison, Decision


def _zones(cfg: Config, ip) -> str:
    z = cfg.zones_containing(ip)
    return ",".join(z) if z else "no zone"


def _traffic(req: Requirement, cur: Config, new: Config) -> str:
    if req.unsupported:
        r = req.raw
        return (f"{r.get('src')} -> {r.get('dst')} "
                f"{r.get('protocol', 'tcp')}/{r.get('port')}  (as written)")

    def label(ip):
        if hasattr(ip, "prefixlen"):
            return str(ip)   # a whole network can lie in several zones
        a, b = _zones(cur, ip), _zones(new, ip)
        return f"{ip} ({a})" if a == b else f"{ip} (current: {a}; proposed: {b})"

    return f"{label(req.src)} -> {label(req.dst)} {req.protocol}/{flow_port_label(req.protocol, req.port)}"


def _decision(d: Decision) -> str:
    text = f"{d.outcome.upper():<7} by {d.rule_label}" if d.outcome != "unknown" else "UNKNOWN"
    if d.dnat is not None and d.translated is not None:
        t = d.translated
        text += f"  [DNAT {d.dnat.id}: filter saw dst {t.dst} {t.protocol}/{flow_port_label(t.protocol, t.port)}]"
    elif d.dnat is not None:
        text += f"  [no NAT: exempted by {d.dnat.id}]"
    if d.snat is not None:
        text += f"  [SNAT {d.snat.id}: source becomes {d.snat.target()}]"
    elif d.snat_unknown:
        text += f"  [SNAT unknown: {d.snat_unknown}]"
    return text


def _wrap(prefix: str, text: str, width: int = 100) -> str:
    pad = " " * len(prefix)
    return textwrap.fill(text, width=width, initial_indent=prefix, subsequent_indent=pad)


WARN = "WARNING"


def render_text(cur: Config, new: Config, results: list[Comparison]) -> str:
    lines = [
        "Network change simulation (model: rulecheck-v1 - IPv4+IPv6, TCP/UDP dst port, ICMP/ICMPv6 type and code, DNAT/SNAT netfilter order, ordered first-match, default deny)",
        f"  current : {cur.path} ({'UNUSABLE: ' + cur.error if cur.error else f'{len(cur.rules)} rules'})",
        f"  proposed: {new.path} ({'UNUSABLE: ' + new.error if new.error else f'{len(new.rules)} rules'})",
    ]
    for side, c in (("current", cur), ("proposed", new)):
        lines += [f"  {side} note: {n}" for n in c.notes if n.startswith(WARN)]
    lines.append("")
    for c in results:
        title = f"[{c.change}] {c.req.id}"
        if c.req.description:
            title += f" - {c.req.description}"
        lines.append(title)
        lines.append(f"  traffic : {_traffic(c.req, cur, new)}")
        if c.flow:
            lines.append(f"  example : {_traffic(c.flow, cur, new)}  (one flow of these networks; the lines below are about it)")
        lines.append(f"  current : {_decision(c.current)}")
        lines.append(f"  proposed: {_decision(c.proposed)}")
        if c.change != "unchanged":
            lines.append(_wrap("  why     : ", c.explanation))
        else:
            lines.append(_wrap("  match   : ", c.proposed.reason or c.current.reason))
        if c.expectation:
            lines.append(f"  expected: {c.req.expect} -> {c.expectation}")
        if c.lab and all(k.verdict == "not tested" for k in c.lab) and len({k.detail for k in c.lab}) == 1:
            lines.append(_wrap("  lab     : ", f"not tested in any engine ({c.lab[0].detail})"))
        else:
            for chk in c.lab:
                obs = chk.observed.upper() + (f" by {chk.observed_rule}" if chk.observed_rule else "")
                tail = "" if chk.verdict == "agrees" else f" ({chk.detail})"
                lines.append(_wrap(f"  lab {chk.side[:4]}/{chk.engine}: ", f"{obs} -> {chk.verdict}{tail}"))
        lines.append("")

    counts = Counter(c.change for c in results)
    exp = Counter(c.expectation for c in results if c.expectation)
    order = ["NOW DENIED", "NOW ALLOWED", "UNKNOWN", "unchanged (NAT changed)", "unchanged (different rule)",
             "unchanged"]
    lines.append("Summary: " + ", ".join(f"{counts[k]} {k}" for k in order))
    if exp:
        lines.append("Expectations (proposed): " + ", ".join(
            f"{exp[k]} {k}" for k in ("met", "VIOLATED", "unknown")))
    labs = [chk for c in results for chk in c.lab]
    if labs:
        lc = Counter(chk.verdict for chk in labs)
        lines.append("Reference lab (Linux netfilter in isolated namespaces): " + ", ".join(
            f"{lc[k]} {k}" for k in ("agrees", "DISAGREES", "not tested")))
    lines.append("These results follow from the documented model only; see README "
                 "'What the model can and cannot tell you'.")
    return "\n".join(lines)


def _decision_json(d: Decision) -> dict:
    return {
        "decision": d.outcome,
        "rule": None if (d.via_default or d.rule is None) else {"id": d.rule.id, "position": d.rule.position},
        "default_applied": d.via_default,
        "reason": d.reason,
        "dnat": None if d.dnat is None else {"rule": d.dnat.id, "to": d.dnat.target(),
                                             "filter_saw": None if d.translated is None else {
                                                 "dst": str(d.translated.dst), "port": d.translated.port}},
        "snat": None if d.snat is None else {"rule": d.snat.id, "to": d.snat.target()},
        "snat_unknown": d.snat_unknown,
    }


def render_json(cur: Config, new: Config, results: list[Comparison]) -> str:
    return json.dumps({
        "model": "rulecheck-v1",
        "current": {"path": cur.path, "error": cur.error},
        "proposed": {"path": new.path, "error": new.error},
        "results": [{
            "id": c.req.id,
            "description": c.req.description,
            "example": None if c.flow is None else {"src": str(c.flow.src), "dst": str(c.flow.dst)},
            "change": c.change,
            "current": _decision_json(c.current),
            "proposed": _decision_json(c.proposed),
            "explanation": c.explanation,
            "expect": c.req.expect,
            "expectation": c.expectation,
            "lab": [{"side": k.side, "engine": k.engine, "observed": k.observed,
                     "observed_rule": k.observed_rule, "verdict": k.verdict, "detail": k.detail}
                    for k in c.lab],
        } for c in results],
    }, indent=2)


# ----------------------------------------------------------------- whole-space analysis


def _flow_in(group, req) -> bool:
    from .verdict import _covers
    return any(_covers(b, req) for b in group.boxes)


def render_diff(groups, error, reqs=None, checks=None) -> str:
    """Text for the space-wide diff. ``checks`` maps group index -> list of LabCheck."""
    if error:
        return "Rule-set impact: unknown (the configs could not be compared; the reason is in the verdict above)"
    if not groups:
        return "Rule-set impact: no traffic in the modelled space changes decision."
    lines = [f"Rule-set impact: {len(groups)} group(s) of traffic change decision "
             "(exhaustive over every IPv4 and IPv6 flow: tcp/udp ports, icmp and icmpv6 types and codes; traffic that reaches an unsupported rule in "
             "both configs is not listed)"]
    for i, g in enumerate(groups):
        cov = ""
        if reqs is not None:
            hit = [r.id for r in reqs if _flow_in(g, r)]
            cov = f"  [covered by requirement: {', '.join(hit)}]" if hit else "  [NOT covered by any requirement]"
        lines.append(f"  [{g.kind}] was {g.current}, now {g.proposed}{cov}")
        for d in g.describe():
            lines.append(f"      {d}")
        s, d, proto, p = g.example()
        lines.append(f"      example: {s} -> {d} {proto}/{p}")
        for chk in (checks or {}).get(i, []):
            obs = chk.observed.upper() + (f" by {chk.observed_rule}" if chk.observed_rule else "")
            tail = "" if chk.verdict == "agrees" else f" ({chk.detail})"
            lines.append(f"      lab {chk.side[:4]}/{chk.engine}: {obs} -> {chk.verdict}{tail}")
    return "\n".join(lines)


def render_lint(cfg, part, findings) -> str:
    lines = [f"Rule analysis: {cfg.path}"]
    if part.error:
        lines.append(f"  unknown: {part.error}")
        return "\n".join(lines)
    for f in findings:
        r = f.rule
        mark = {"ok": "ok", "SHADOWED": "SHADOWED", "redundant": "redundant",
                "partially overridden": "overlap", "not analysed": "unknown", "EMPTY": "EMPTY"}[f.status]
        line = f"  #{r.position:<3} {r.id:<32} {mark}"
        if f.taken_by:
            line += f"  (by {', '.join(f.taken_by)})"
        lines.append(line)
        if f.status in ("SHADOWED", "redundant", "not analysed", "EMPTY", "partially overridden") or (
                f.status == "ok" and f.detail):
            lines.append(f"       {f.detail}")
    names = {"ok": "ok", "SHADOWED": "SHADOWED", "redundant": "redundant",
             "partially overridden": "overlap", "not analysed": "unknown", "EMPTY": "EMPTY"}
    counts = {}
    for f in findings:
        counts[names[f.status]] = counts.get(names[f.status], 0) + 1
    lines.append("  summary: " + ", ".join(f"{v} {k}" for k, v in counts.items()))
    return "\n".join(lines)
