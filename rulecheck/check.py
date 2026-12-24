"""The data behind the GUI: one "check this change" call that returns everything the page shows.

``run_check(payload)`` loads the two configs (format detected automatically unless given), compares them, builds
the verdict (verdict.py) and returns plain data. Every number comes from the verdict counts or from the lists
themselves; the page adds none of its own. Configs are untrusted text: nothing here builds HTML.
"""

from __future__ import annotations

import difflib
import tempfile
from pathlib import Path

FORMAT_LABELS = {
    "rulecheck": "RuleCheck JSON", "iptables-save": "iptables (iptables-save)", "ip6tables-save": "ip6tables (ip6tables-save)",
    "nft": "nftables", "aerleon": "Aerleon policy", "cisco-ios": "Cisco IOS", "cisco-asa": "Cisco ASA",
    "junos": "Juniper Junos", "panos": "Palo Alto PAN-OS",
}


def text_diff_lines(cur: str, new: str) -> list[dict]:
    """Changed config lines (unified diff, 3 lines of context) as [{"op": add|del|hunk|ctx, "text": ...}]."""
    out = []
    for ln in list(difflib.unified_diff(cur.splitlines(), new.splitlines(), "current", "proposed", lineterm="",
                                        n=3))[2:]:
        op = "hunk" if ln.startswith("@@") else "add" if ln.startswith("+") else "del" if ln.startswith("-") else "ctx"
        out.append({"op": op, "text": ln})
    return out


def _rule_info(cfg, label: str | None) -> dict | None:
    """Where one decision comes from: the rule (number, name, config line text and number) or the default deny."""
    from .analyze import DEFAULT, UNKNOWN
    if not label or label == UNKNOWN:
        return None
    if label == DEFAULT:
        return {"default": True, "name": "default deny", "position": None, "line": None, "text": None}
    rid = label.split(" (after DNAT")[0]
    r = cfg.rule_by_id(rid)
    if r is None:
        return {"default": False, "name": label, "position": None, "line": None, "text": None}
    text = r.source
    if r.line and cfg.source_format not in ("rulecheck", "aerleon", "panos", "junos"):
        try:
            lines = Path(cfg.path).read_text(encoding="utf-8", errors="replace").splitlines()
            if r.line <= len(lines):
                text = lines[r.line - 1].strip()
        except OSError:
            pass
    return {"default": False, "name": r.id, "position": r.position, "line": r.line,
            "text": text or r.summary()}


def _split_cause(sentence: str) -> tuple[str, str]:
    head, _, cause = sentence.partition(" Cause: ")
    return head.strip(), cause.strip()


def _scrub(obj, repl: dict[str, str]):
    """Replace temp-folder paths by the file names the user gave."""
    if isinstance(obj, str):
        for a, b in repl.items():
            obj = obj.replace(a, b)
        return obj
    if isinstance(obj, list):
        return [_scrub(x, repl) for x in obj]
    if isinstance(obj, dict):
        return {k: _scrub(v, repl) for k, v in obj.items()}
    return obj


def card(level: str, counts: dict, headline: str, error: str | None) -> dict:
    """The big verdict card: title and one detail line, derived from the verdict counts only.

    Green is only ever shown for level 'safe' with every unknown-ish count at zero (checked again here)."""
    n = lambda c, one, many=None: f"{c} {one if c == 1 else (many or one + 's')}"  # noqa: E731
    unknown = (counts["replies_blocked"] + counts["undetermined"] + counts["requirements_unknown"] + counts["unsupported_rules_reached"]
               + counts["unexplained_changes"] + counts["state_changes"] + counts["outside_changes"])
    if level == "safe" and (unknown or error):
        level = "review"
    if level == "unsafe":
        k = counts["requirements_violated"]
        title = f"{n(k, 'required connection')} will break" if k != 1 else "1 required connection will break"
        extra = []
        if counts["unexplained_changes"]:
            extra.append(n(counts["unexplained_changes"], "other change") + " no requirement expects")
        if counts["undetermined"]:
            extra.append(n(counts["undetermined"], "change") + " RuleCheck cannot judge")
        if counts["requirements_unknown"]:
            extra.append(n(counts["requirements_unknown"], "requirement") + " RuleCheck cannot check")
        if counts["unsupported_rules_reached"]:
            extra.append(n(counts["unsupported_rules_reached"], "rule") + " RuleCheck cannot model")
        if counts["replies_blocked"]:
            extra.append("the new file does not let replies through")
        if counts["outside_changes"]:
            extra.append(n(counts["outside_changes"], "changed line") + " RuleCheck does not check")
        detail = ("Also: " + "; ".join(extra) + ".") if extra else ""
        return {"level": "unsafe", "label": "UNSAFE", "title": title, "detail": detail}
    if level == "review":
        parts = []
        if counts["unexplained_changes"]:
            parts.append(n(counts["unexplained_changes"], "change") + " no requirement covers")
        if counts["undetermined"]:
            parts.append(n(counts["undetermined"], "change") + " RuleCheck cannot judge")
        if counts["requirements_unknown"]:
            parts.append(n(counts["requirements_unknown"], "requirement") + " could not be checked")
        if counts["unsupported_rules_reached"]:
            parts.append(n(counts["unsupported_rules_reached"], "rule") + " RuleCheck cannot read that traffic reaches")
        if counts["state_changes"]:
            parts.append("replies are treated differently")
        if counts["replies_blocked"]:
            parts.append("the new file does not let replies through")
        if counts["outside_changes"]:
            parts.append(n(counts["outside_changes"], "changed line") + " RuleCheck does not check")
        if error and not parts:
            parts.append("the files could not be compared")
        return {"level": "review", "label": "NEEDS A LOOK", "title": "Needs a look: " + ", ".join(parts),
                "detail": "RuleCheck will not call this safe while something is unknown or unexpected."}
    if counts["traffic_changes"]:
        k = counts["traffic_changes"]
        title = "Safe: the 1 change is one you expect" if k == 1 else f"Safe: all {k} changes are ones you expect"
        return {"level": "safe", "label": "SAFE", "title": title,
                "detail": "Every change is one your requirements ask for, and nothing else changes."}
    return {"level": "safe", "label": "SAFE", "title": "Safe: nothing that matters changes",
            "detail": "No decision about any traffic is different between the two configs."}


def _axis_port(proto: str, port) -> int:
    """space.example() gives ICMP as the type or "TYPE/CODE"; service_label wants type * 256 + code."""
    if proto in ("icmp", "icmpv6"):
        t, _, c = str(port).partition("/")
        return int(t) * 256 + (int(c) if c else 0)
    return int(port)


def run_check(payload: dict) -> dict:
    """payload = {"current": {"name","text"}, "proposed": {...}, "requirements": {"text"}|None, "interfaces":
    {"text"}|None, "input_format": "auto"|..., "acl": str}. Raises ValueError for unusable input."""
    from .analyze import DEFAULT, UNKNOWN, diff, lint
    from .config import load_requirements
    from .engine import compare
    from .importers import detect_format, load_any, load_interfaces
    from .unsupported import unsupported_lines
    from .verdict import (plain_english, plain_english_finding, service_label, verdict_for_compare)
    from .verdict import _expected
    from .web import _safe_name, input_formats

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
        paths, repl = {}, {}
        for key, f in sides.items():
            sub = Path(d) / key
            sub.mkdir()
            p = sub / _safe_name(f.get("name"), f"{key}.txt")
            p.write_text(f["text"], encoding="utf-8")
            paths[key] = p
            repl[str(p)] = f"{key} config ({p.name})"
        ifaces = None
        itext = (payload.get("interfaces") or {}).get("text")
        if itext and itext.strip():
            ip = Path(d) / "interfaces.json"
            ip.write_text(itext, encoding="utf-8")
            ifaces = load_interfaces(str(ip))
        reqs = []
        rtext = (payload.get("requirements") or {}).get("text")
        if rtext and rtext.strip():
            rp = Path(d) / "requirements.json"
            rp.write_text(rtext, encoding="utf-8")
            reqs = load_requirements(str(rp))
        cur = load_any(str(paths["current"]), fmt, ifaces, acl)
        new = load_any(str(paths["proposed"]), fmt, ifaces, acl)
        detected = {}
        for key, cfg in (("current", cur), ("proposed", new)):
            f = fmt if fmt != "auto" else detect_format(sides[key]["text"], str(paths[key]))
            detected[key] = {"format": f, "label": FORMAT_LABELS.get(f, "unknown format"), "chosen": fmt != "auto"}
        groups, err = diff(cur, new)
        results = compare(cur, new, reqs) if reqs and not (cur.error or new.error) else []
        verdict = verdict_for_compare(cur, new, results, groups, err, reqs)
        error = err or cur.error or new.error

        by_req = {}
        for e in verdict.explanations:
            for rid in e.requirements:
                if e.kind in ("violation", "unknown"):
                    by_req[rid] = e
        violated_ids = {c.req.id for c in results if c.expectation == "VIOLATED"}
        changes = []
        for g in groups:
            sent, cause = _split_cause(plain_english(g, cur, new, reqs))
            ok, ids = _expected(g, reqs)
            if g.kind == "UNKNOWN":
                status = "unknown"
            elif ok:
                status = "expected"
            elif set(ids) & violated_ids:
                status = "violation"
            else:
                status = "not-covered"
            s, dd, proto, port = g.example()
            before, after = ({"NOW DENIED": ("allow", "deny"), "NOW ALLOWED": ("deny", "allow")}
                             .get(g.kind, ("unknown", "unknown")))
            changes.append({
                "kind": g.kind, "status": status, "sentence": sent, "cause": cause,
                "before": {"decision": before, "rule": _rule_info(cur, g.current)},
                "after": {"decision": after, "rule": _rule_info(new, g.proposed)},
                "example": {"src": s, "dst": dd, "protocol": proto, "port": port,
                            "service": service_label(proto, _axis_port(proto, port))},
                "requirements": ids,
                "regions": len(g.boxes)})
        requirements = []
        for c in results:
            e = by_req.get(c.req.id)
            requirements.append({
                "id": c.req.id, "description": c.req.description, "expect": c.req.expect,
                "flow": ("a flow RuleCheck cannot model (" + str(c.req.unsupported) + ")") if c.req.unsupported else
                        f"{c.req.src} to {c.req.dst} on {service_label(c.req.protocol, c.req.port)}",
                "status": {"met": "met", "VIOLATED": "broken"}.get(c.expectation or "", "unknown"),
                "why": (e.text + (f" Cause: {e.cause}" if e.cause else "")) if e else
                       "Still " + ("allowed" if c.req.expect == "allow" else "blocked") + " after the change."
                       if c.expectation == "met" else (c.proposed.reason or c.current.reason or "")})
        shadowed = []
        if not new.error:
            _, findings = lint(new)
            shadowed = [{"rule": f.rule.id, "position": f.rule.position, "status": f.status,
                         "plain": plain_english_finding(f)} for f in findings if f.status != "ok"]
        unsup = [u.to_dict() for side, cfg in (("current", cur), ("proposed", new))
                 for u in unsupported_lines(cfg, side)]
        counts = verdict.counts
        out = {
            "verdict": {**verdict.to_dict(), "card": card(verdict.level, counts, verdict.headline, error)},
            "detected_formats": detected, "changes": changes, "requirements": requirements,
            "shadowed": shadowed, "unsupported": unsup,
            "text_diff": text_diff_lines(sides["current"]["text"], sides["proposed"]["text"]),
            "error": error,
        }
        return _scrub(out, repl)
