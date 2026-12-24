"""One verdict for a change: SAFE / REVIEW / UNSAFE, with plain-English explanations.

Pure functions over the objects ``compare`` and ``diff`` already produce; nothing here reads files or prints
(the CLI, the HTML report and a future GUI all call the same functions).

Rules (never say SAFE when something is unknown):

* **UNSAFE** - at least one requirement is violated by the proposed config.
* **REVIEW** - no requirement is violated, but at least one of: traffic changes that no requirement explicitly
  expects (including a region only partly covered by a single-flow requirement); a requirement or region RuleCheck
  cannot decide; a rule RuleCheck cannot model that traffic actually reaches; the configs could not be compared.
  Also REVIEW: packets of open connections (replies) are treated differently, the proposed Linux
  ruleset allows connections whose replies it drops, or a line changed that RuleCheck does
  not evaluate, such as the INPUT chain or where an access list is applied (scope.py).
* **SAFE** - no decision changes anywhere in the modelled space, or every change is one a requirement expects
  (and each changed region is fully pinned down by requirement flows), and nothing is unknown. When a ruleset
  filters only one IP family (iptables-save), the headline says so: the other family was not given to rulecheck.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ipaddress import ip_network

from .config import Config, Requirement, Rule, icmp_label
from .engine import Comparison, Decision
from .scope import APPLIED, FIREWALL_IN, no_way_back, outside_changes, state_changes

SAFE, REVIEW, UNSAFE = "safe", "review", "unsafe"

WELL_KNOWN_PORTS = {
    20: "FTP data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    69: "TFTP", 80: "HTTP", 88: "Kerberos", 110: "POP3", 123: "NTP", 137: "NetBIOS", 138: "NetBIOS",
    139: "NetBIOS", 143: "IMAP", 161: "SNMP", 162: "SNMP traps", 179: "BGP", 389: "LDAP", 443: "HTTPS",
    445: "SMB file sharing", 465: "SMTPS", 514: "syslog", 587: "mail submission", 636: "LDAPS",
    993: "IMAPS", 995: "POP3S", 1433: "SQL Server", 1521: "Oracle DB", 3306: "MySQL", 3389: "RDP",
    5060: "SIP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP (alternate)", 8443: "HTTPS (alternate)",
    9100: "Prometheus node exporter", 27017: "MongoDB",
}

_ICMP_NAMES = {"8": "ping (ICMP echo request)", "8/0": "ping (ICMP echo request)", "0": "ping reply (ICMP echo reply)",
               "0/0": "ping reply (ICMP echo reply)", "3": "ICMP destination unreachable",
               "3/4": "ICMP fragmentation needed (path MTU discovery)", "11": "ICMP time exceeded"}
_ICMP6_NAMES = {"128": "ping (ICMPv6 echo request)", "128/0": "ping (ICMPv6 echo request)",
                "129": "ping reply (ICMPv6 echo reply)", "129/0": "ping reply (ICMPv6 echo reply)",
                "2": "ICMPv6 packet too big (path MTU discovery)", "1": "ICMPv6 destination unreachable",
                "135": "IPv6 neighbor solicitation", "136": "IPv6 neighbor advertisement"}


@dataclass
class Explanation:
    """One finding, written for a non-expert. ``kind``: violation | unknown | not-covered | expected |
    return-traffic | no-replies | outside | unsupported | scope."""

    kind: str
    text: str
    cause: str | None = None
    requirements: list[str] = field(default_factory=list)  # requirement ids involved

    def to_dict(self) -> dict:
        return {"kind": self.kind, "text": self.text, "cause": self.cause, "requirements": list(self.requirements)}

    def render(self) -> str:
        return self.text + (f" Cause: {self.cause}" if self.cause else "")


@dataclass
class Verdict:
    level: str  # "safe" | "review" | "unsafe"
    headline: str
    counts: dict[str, int]
    explanations: list[Explanation] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"level": self.level, "headline": self.headline, "counts": dict(self.counts),
                "explanations": [e.to_dict() for e in self.explanations]}

    def render_text(self, limit: int = 12) -> str:
        lines = [f"VERDICT: {self.level.upper()}", f"  {self.headline}"]
        shown = [e for e in self.explanations if e.kind != "expected"]
        for e in shown[:limit]:
            lines.append(f"  - {e.render()}")
        if len(shown) > limit:
            lines.append(f"  ... and {len(shown) - limit} more (see --json for all)")
        return "\n".join(lines)


# ----------------------------------------------------------------- wording helpers


def _n(count: int, one: str, many: str | None = None) -> str:
    return f"{count} {one if count == 1 else (many or one + 's')}"


def service_label(proto: str, port: int) -> str:
    """One flow's service: 'HTTPS (TCP 443)', 'TCP 8000', 'ping (ICMP echo request)'."""
    if proto in ("icmp", "icmpv6"):
        t, c = divmod(port, 256)
        key = str(t) if c == 0 else f"{t}/{c}"
        table = _ICMP6_NAMES if proto == "icmpv6" else _ICMP_NAMES
        return table.get(key, f"{proto.upper().replace('V6', 'v6')} type {key}")
    name = WELL_KNOWN_PORTS.get(port)
    p = proto.upper()
    return f"{name} ({p} {port})" if name else f"{p} port {port}"


def _span(proto: str, a: int, b: int) -> str:
    if (a, b) == (1, 65535):
        return f"any {proto.upper()} port"
    if a == b:
        return service_label(proto, a)
    return f"{proto.upper()} ports {a}-{b}"


def services_text(lo: int, hi: int) -> str:
    """Encoded protocol/port interval (see space.py) -> plain English."""
    from .space import ICMP_SPAN, PORT_MAX, PROTO_OFFSET
    if (lo, hi) == (1, PORT_MAX):
        return "any kind of traffic"
    parts = []
    if lo <= 65535:
        parts.append(_span("tcp", lo, min(hi, 65535)))
    if hi > 65535 and lo <= 2 * 65535:
        parts.append(_span("udp", max(lo, 65536) - 65535, min(hi, 2 * 65535) - 65535))
    for name in ("icmp", "icmpv6"):
        off = PROTO_OFFSET[name]
        a, b = max(lo, off) - off, min(hi, off + ICMP_SPAN - 1) - off
        if a <= b:
            label = icmp_label(a, b)
            table = _ICMP6_NAMES if name == "icmpv6" else _ICMP_NAMES
            parts.append("any " + name.upper().replace("V6", "v6") if (a, b) == (0, ICMP_SPAN - 1)
                         else table.get(label, f"{name.upper().replace('V6', 'v6')} type {label}"))
    return ", ".join(parts) if parts else "no traffic"


def _where(addr: str, cfgs: tuple[Config, ...]) -> str:
    """'10.10.0.0/24' -> 'the "staff" network (10.10.0.0/24)'; /32 -> 'host 10.30.0.10'."""
    if addr == "any":
        return "any address"
    if addr == "any4":
        return "any IPv4 address"
    if addr == "any6":
        return "any IPv6 address"
    out = []
    for item in addr.split(","):
        for cfg in cfgs:
            hit = next((z for z, nets in cfg.zones.items() if len(nets) == 1 and str(nets[0]) == item), None)
            if hit:
                out.append(f'the "{hit}" network ({item})')
                break
        else:
            if item.endswith("/128" if ":" in item else "/32"):
                out.append(f"host {item.rsplit('/', 1)[0]}")
            elif "-" in item:
                out.append(f"addresses {item}")
            else:
                out.append(f"network {item}")
    return " and ".join(out)


def _rule_text(cfg: Config, label: str) -> str | None:
    r = cfg.rule_by_id(label.split(" (after DNAT")[0]) if label else None
    return f"#{r.position} {r.id}" if r else None


def _rule_is_new(cur: Config, new: Config, rid: str) -> bool:
    a, b = cur.rule_by_id(rid), new.rule_by_id(rid)
    return b is not None and (a is None or not a.same_definition(b))


def _cause(group, cur: Config, new: Config) -> str:
    from .analyze import DEFAULT, UNKNOWN
    p, c = group.proposed, group.current
    pr, cr = _rule_text(new, p), _rule_text(cur, c)
    if group.kind == "UNKNOWN":
        return ("it reaches a rule RuleCheck cannot model, or an IP version one of the files does not cover, "
                "so RuleCheck cannot say what happens")
    if group.kind == "NOW DENIED":
        if p == DEFAULT:
            return (f"in the proposed config no rule allows it any more (the old allow rule {cr or c} was removed "
                    "or narrowed), so it falls to the default deny")
        if pr and _rule_is_new(cur, new, p.split(" (after DNAT")[0]):
            tail = f" before the old allow rule {cr or c}" if c != DEFAULT else ""
            return f"new rule {pr} in the proposed config blocks it{tail}"
        return f"rule {pr or p} in the proposed config now blocks it (it was allowed by {cr or c})"
    # NOW ALLOWED
    if c == DEFAULT:
        return (f"new rule {pr or p} in the proposed config allows it; before, nothing allowed it "
                "(default deny)")
    if pr and _rule_is_new(cur, new, p.split(" (after DNAT")[0]):
        return f"new rule {pr} in the proposed config allows it; before, rule {cr or c} blocked it"
    return f"rule {pr or p} in the proposed config now allows it; before, {cr or c} blocked it"


def plain_english(group, cur: Config, new: Config, reqs: list[Requirement] | None = None) -> str:
    """One sentence (plus cause) for one changed region of traffic (an analyze.DiffGroup)."""
    from .space import describe_ip_interval
    cfgs = (new, cur)
    pieces = []
    boxes = group.boxes
    for b in boxes[:3]:
        pieces.append((_where(describe_ip_interval(*b[0]), cfgs), _where(describe_ip_interval(*b[1]), cfgs),
                       services_text(*b[2])))
    more = len(boxes) - len(pieces)
    verb = {"NOW DENIED": "will no longer be allowed", "NOW ALLOWED": "will newly be allowed",
            "UNKNOWN": "cannot be judged by RuleCheck"}[group.kind]
    if group.kind == "NOW DENIED":
        sent = "; ".join(f"{s[0].upper() + s[1:]} will no longer reach {d} on {svc}" for s, d, svc in pieces)
    elif group.kind == "NOW ALLOWED":
        sent = "; ".join(f"{s[0].upper() + s[1:]} will newly be able to reach {d} on {svc}" for s, d, svc in pieces)
    else:
        sent = "; ".join(f"traffic from {s} to {d} on {svc} {verb}" for s, d, svc in pieces)
        sent = sent[0].upper() + sent[1:]
    if more > 0:
        sent += f"; and {_n(more, 'more region')} of the same kind"
    return f"{sent}. Cause: {_cause(group, cur, new)}."


def plain_english_finding(f) -> str:
    """One sentence for an analyze.RuleFinding (shadowed, redundant, overlapping, empty, not analysed)."""
    r = f.rule
    name = f"Rule #{r.position} {r.id}"
    by = ", ".join(f.taken_by)
    if f.status == "SHADOWED":
        return (f"{name} never takes effect: every packet it describes is already decided by an earlier rule "
                f"({by}) and some of those do the opposite, so this rule does not do what its author probably "
                "intended.")
    if f.status == "redundant":
        return (f"{name} never takes effect, but the earlier rule(s) {by} give the same answer, so it can be "
                "removed without changing anything.")
    if f.status == "partially overridden":
        return (f"{name} only applies to part of the traffic it describes; the rest is decided earlier by {by} "
                "with the opposite answer.")
    if f.status == "EMPTY":
        return f"{name} matches no traffic at all ({f.detail.removeprefix('matches no traffic: ')})."
    if f.status == "not analysed":
        return (f"{name} uses something RuleCheck cannot model, so what happens to traffic that reaches it is "
                f"unknown ({f.detail}).")
    return f"{name} is fine."


# ----------------------------------------------------------------- the verdict


def _covers(box, req: Requirement) -> bool:
    """Some flow of the box is one the requirement names."""
    from .region import requirement_box
    from .space import intersect
    return not req.unsupported and intersect(box, requirement_box(req)) is not None


def _expected(group, reqs: list[Requirement]) -> tuple[bool, list[str]]:
    """(every flow of the region is a requirement flow expecting the new outcome, ids of requirements in it).

    A requirement names one flow, or every flow between two networks. A region is only 'expected' when the
    requirements together name all of it and every requirement inside it expects the new outcome.
    """
    from .region import requirement_box
    from .space import subtract_all
    want = "allow" if group.kind == "NOW ALLOWED" else "deny"
    hit = [r for r in reqs if any(_covers(b, r) for b in group.boxes)]
    ids = [r.id for r in hit]
    if not hit or any(r.expect != want for r in hit):
        return False, ids
    return not subtract_all(list(group.boxes), [requirement_box(r) for r in hit]), ids


def _decision_text(d: Decision) -> str:
    if d.outcome == "unknown":
        return "unknown (" + d.reason + ")"
    if d.via_default:
        return "denied by the default deny (no rule matches)"
    return f"{'allowed' if d.outcome == 'allow' else 'denied'} by rule {d.rule_label}"


def _req_flow(c: Comparison, cur: Config, new: Config) -> str:
    r = c.req
    cfgs = (new, cur)
    src, dst = (_where(str(ip_network(a)), cfgs) for a in (r.src, r.dst))   # one address becomes a /32 or /128
    if src.startswith("host ") and (z := new.zones_containing(r.src)):
        src += f' (in "{z[0]}")'
    return f"{src} to {dst} on {service_label(r.protocol, r.port)}"


def _for_example(c: Comparison) -> str:
    """For a requirement about whole networks: the flow the finding was seen on."""
    return f" for example from {c.flow.src} to {c.flow.dst}" if c.flow else ""


def _req_cause(c: Comparison, cur: Config, new: Config, groups) -> str:
    g = next((g for g in groups if g.kind != "UNKNOWN" and any(_covers(b, c.example) for b in g.boxes)), None)
    if g is not None:
        return _cause(g, cur, new) + "."
    return (f"in the proposed config it is {_decision_text(c.proposed)}; in the current config it was "
            f"{_decision_text(c.current)}.")


def _inside(boxes, groups) -> bool:
    return all(any(all(o[0] <= i[0] and i[1] <= o[1] for i, o in zip(b, g)) for g in groups) for b in boxes)


def _state_explanations(cur: Config, new: Config, groups) -> list[Explanation]:
    """Regions where packets of open connections change, one finding per direction of change. What the ordinary
    comparison already reports for new connections is not repeated."""
    from .space import describe_ip_interval
    found: dict[str, dict[str, list]] = {}
    unclear = []
    for ct, g in state_changes(cur, new):
        if g is None or g.kind == "UNKNOWN":
            unclear.append(ct)
            continue
        if not _inside(g.boxes, [b for x in groups if x.kind == g.kind for b in x.boxes]):
            found.setdefault(g.kind, {}).setdefault(ct, []).append(g)
    out = []
    for kind, by_state in found.items():
        b = next(iter(by_state.values()))[0].boxes[0]
        s, d = (_where(describe_ip_interval(*x), (new, cur)) for x in b[:2])
        n = max(sum(len(g.boxes) for g in gs) for gs in by_state.values())
        flow = f"for example from {s} to {d} on {services_text(*b[2])}" + (f", and {n - 1} more" if n > 1 else "")
        states = ", ".join(by_state)
        if kind == "NOW DENIED" and "established" in by_state:
            text = (f"Replies will be blocked: packets of connections that are already open are no longer allowed "
                    f"({flow}). Connections can look allowed and still not work.")
        else:
            text = (f"Packets that belong to or follow an open connection (state {states}) are "
                    f"{'no longer' if kind == 'NOW DENIED' else 'newly'} allowed ({flow}).")
        out.append(Explanation("return-traffic", text, "a rule that matches on connection state was added, removed, "
                               "changed or moved"))
    if unclear and not out:
        out.append(Explanation("return-traffic", "The rules for packets of open connections (the replies) changed, and "
                               "RuleCheck cannot tell what that does.", None))
    return out


def _outside_explanation(o) -> Explanation:
    def names(items, verb):
        shown = [(f"line {x.line} " if x.line else "") + f"\"{x.text[:160]}\"" for x in items[:3]]
        return f"{verb} " + ", ".join(shown) + (f" and {len(items) - 3} more" if len(items) > 3 else "")
    parts = [names(x, v) for x, v in ((o.removed, "removed"), (o.added, "added")) if x]
    hint = {FIREWALL_IN: " It can open the firewall itself to others, or lock you out of it.",
            APPLIED: " A list that is not applied filters nothing."}.get(o.section, "")
    return Explanation("outside", f"RuleCheck does not check {o.section}, and that changed: {'; '.join(parts)}. "
                       f"A person should look at it.{hint}")


def verdict_for_compare(cur: Config, new: Config, results: list[Comparison], groups, err: str | None = None,
                        reqs: list[Requirement] | None = None) -> Verdict:
    """The verdict for a ``compare`` run. ``results`` = engine.compare(...), ``groups, err`` = analyze.diff(...),
    ``reqs`` = the requirements that produced ``results`` (needed to say which changes they expect)."""
    reqs = reqs if reqs is not None else [c.req for c in results]
    ex: list[Explanation] = []
    violated = [c for c in results if c.expectation == "VIOLATED"]
    req_unknown = [c for c in results if c.expectation == "unknown" or (c.change == "UNKNOWN" and not c.expectation)]
    for c in violated:
        want = "allowed" if c.req.expect == "allow" else "blocked"
        now = "blocks" if c.proposed.outcome == "deny" else "allows"
        desc = f" ({c.req.description})" if c.req.description else ""
        if c.reply_note:
            ex.append(Explanation(
                "violation", f"Requirement \"{c.req.id}\"{desc} is broken: {_req_flow(c, cur, new)} may still start, "
                f"but{_for_example(c) + ',' if c.flow else ''} {c.reply_note}, so the connection does not work.", None, [c.req.id]))
            continue
        ex.append(Explanation(
            "violation",
            f"Requirement \"{c.req.id}\"{desc} is broken: {_req_flow(c, cur, new)} must be {want}, but the "
            f"proposed config {now} " + (f"some of it,{_for_example(c)}." if c.flow else "it."), _req_cause(c, cur, new, groups), [c.req.id]))
    broken_file = cur.error or new.error
    for c in [] if broken_file else req_unknown:   # one reason for all of them, given once below
        ex.append(Explanation(
            "unknown", f"Requirement \"{c.req.id}\" could not be checked: RuleCheck cannot tell what happens to "
            f"this traffic{',' + _for_example(c) if c.flow else ''}.", c.reply_note or c.proposed.reason or c.current.reason, [c.req.id]))
    if err:
        none = f" None of the {_n(len(results), 'requirement')} could be checked." if broken_file and results else ""
        ex.append(Explanation("unknown", "The two configs could not be compared." + none, err))
    expected_n = 0
    denied = allowed = undetermined = not_covered = 0
    for g in groups:
        if g.kind == "NOW DENIED":
            denied += 1
        elif g.kind == "NOW ALLOWED":
            allowed += 1
        else:
            undetermined += 1
        if g.kind == "UNKNOWN":
            ex.append(Explanation("unknown", plain_english(g, cur, new, reqs), None))
            continue
        ok, ids = _expected(g, reqs)
        if ok:
            expected_n += 1
            ex.append(Explanation("expected", plain_english(g, cur, new, reqs), None, ids))
        elif set(ids) & {c.req.id for c in violated}:
            continue  # the broken requirement above already explains this region
        else:
            not_covered += 1
            note = (" No requirement expects this change." if not ids else
                    f" Requirement(s) {', '.join(ids)} touch it, but they do not cover all of it or expect "
                    "something else.")
            ex.append(Explanation("not-covered", plain_english(g, cur, new, reqs) + note, None, ids))
    replies = _state_explanations(cur, new, groups)
    ex += replies
    one_way = None if replies or any(c.reply_note for c in violated) else no_way_back(new)
    if one_way:
        flow, why = one_way
        same = " The current file has the same problem." if no_way_back(cur) else ""
        ex.append(Explanation(
            "no-replies", f"The proposed file lets connections start but not work: {why} (for example {flow.src} to "
            f"{flow.dst} on {service_label(flow.protocol, flow.port)}). A Linux firewall needs a rule that accepts "
            "established connections, such as \"-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\"." + same, None))
    outside = outside_changes(cur, new)
    ex += [_outside_explanation(o) for o in outside]
    outside_n = sum(o.count for o in outside)
    from .unsupported import unsupported_lines
    unsup_all = [u for side, cfg in (("current", cur), ("proposed", new)) for u in unsupported_lines(cfg, side)]
    unsup = 0
    for u in unsup_all:
        if not u.reachable:
            continue
        unsup += 1
        what = "cannot be fully modelled" if u.kind == "partly" else "cannot be modelled"
        ex.append(Explanation(
            "unsupported", f"A line in the {u.side} config {what}: {u.where()}"
            + (f" (rule {u.rule})" if u.rule else "") + f" - {u.reason}. Traffic that reaches it cannot be judged.",
            None))
    scope = sorted({f for c in (cur, new) for f in c.families})
    partial = [c for c in (cur, new) if len(c.families) < 2 and not c.error]
    counts = {
        "requirements": len(results), "requirements_violated": len(violated),
        "requirements_unknown": len(req_unknown),
        "requirements_met": sum(1 for c in results if c.expectation == "met"),
        "traffic_changes": len(groups), "now_denied": denied, "now_allowed": allowed,
        "undetermined": undetermined, "expected_changes": expected_n, "unexplained_changes": not_covered,
        "unsupported_rules_reached": unsup, "unsupported_lines": len(unsup_all),
        "state_changes": len(replies), "outside_changes": outside_n,
        "replies_blocked": 1 if one_way else 0,
    }
    reasons = []
    if not_covered:
        reasons.append(f"{_n(not_covered, 'traffic change')} no requirement expects")
    if undetermined:
        reasons.append(f"{_n(undetermined, 'traffic change')} RuleCheck cannot judge")
    if req_unknown:
        reasons.append(f"{_n(len(req_unknown), 'requirement')} could not be checked")
    if unsup:
        reasons.append(f"{_n(unsup, 'rule')} RuleCheck cannot model {'is' if unsup == 1 else 'are'} reached by traffic")
    if replies:
        reasons.append("packets of connections that are already open are treated differently")
    if one_way:
        reasons.append("the proposed file has no rule that lets replies through")
    if outside_n:
        reasons.append(f"{_n(outside_n, 'changed line')} RuleCheck does not check")
    if err:
        reasons.append("the configs could not be compared")
    if violated:
        broke = len(violated)
        head = f"Unsafe: {_n(broke, 'requirement')} {'is' if broke == 1 else 'are'} broken by the proposed config"
        if reasons:
            head += f"; also {', '.join(reasons)}"
        level = UNSAFE
    elif reasons:
        level, head = REVIEW, "Review needed: " + ", ".join(reasons)
    else:
        level = SAFE
        if groups:
            which = "expected" if len(groups) == 1 else "all of them expected"
            head = (f"Safe: {_n(len(groups), 'traffic change')}, {which} by your requirements, "
                    "and nothing else changes")
        else:
            head = "Safe: no requirement breaks and no other traffic changes"
        if partial and len(scope) < 2:
            only = ", ".join(scope) or "one IP version"
            head += f" ({only} only: the other IP version is not covered by these files)"
        elif partial:
            head += " (one file covers only one IP version)"
    if level != UNSAFE and not reqs and groups and level == REVIEW:
        head += " (no requirements were given)"
    return Verdict(level, head, counts, ex)


def verdict_for_diff(cur: Config, new: Config, groups, err: str | None = None,
                     reqs: list[Requirement] | None = None) -> Verdict:
    """The verdict for a ``diff`` run. Without requirements any traffic change needs review; with them the
    requirements are evaluated exactly as ``compare`` does."""
    from .engine import compare
    results = compare(cur, new, reqs) if reqs else []
    return verdict_for_compare(cur, new, results, groups, err, reqs or [])
