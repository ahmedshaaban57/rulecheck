"""First-match evaluation and current-vs-proposed comparison."""

from __future__ import annotations

from dataclasses import dataclass, field, replace

from .config import Config, NatRule, Requirement, Rule, flow_port_label, label_list
from .region import is_network

ALLOW, DENY, UNKNOWN = "allow", "deny", "unknown"


@dataclass
class Decision:
    outcome: str  # allow | deny | unknown
    rule: Rule | None  # first matching rule; None for default deny or unknown
    via_default: bool = False
    reason: str = ""  # one-line explanation of why this rule matched / why unknown
    skipped: list[str] = field(default_factory=list)  # earlier rules and why they missed
    dnat: NatRule | None = None  # destination NAT applied before the filter (netfilter PREROUTING)
    translated: Requirement | None = None  # the packet as the filter saw it, when DNAT changed it
    snat: NatRule | None = None  # source NAT applied after the filter (POSTROUTING), allowed traffic only
    snat_unknown: str | None = None  # the SNAT lookup reached a rule outside the model

    def nat_summary(self) -> str:
        """'' when no NAT applies; otherwise e.g. 'DNAT vip -> 10.30.0.10:8443; SNAT out -> 198.51.100.1'."""
        parts = []
        if self.dnat is not None:
            parts.append(f"DNAT {self.dnat.id} -> {self.dnat.target()}")
        if self.snat is not None:
            parts.append(f"SNAT {self.snat.id} -> {self.snat.target()}")
        if self.snat_unknown:
            parts.append(f"SNAT unknown ({self.snat_unknown})")
        return "; ".join(parts)

    @property
    def rule_label(self) -> str:
        if self.via_default:
            return "default deny (no rule matched)"
        if self.rule is None:
            return "-"
        return f"#{self.rule.position} {self.rule.id}"


def _excluded(side, ip, spec) -> str:
    if spec.kind == "family":
        return f"the rule is {spec.label} (traffic is IPv{ip.version})"
    if spec.kind != "iface":
        return f"{side} {ip} excluded by {spec.label}"
    # labels: "not in-interface eth9" (positive match) or "in-interface eth9" (negated match)
    way = "arrive on" if side == "src" else "leave via"
    names = spec.label.split("interface ", 1)[1]
    if spec.label.startswith("not "):
        return f"{side} {ip} does not {way} {names} (routing in the interfaces map)"
    return f"{side} {ip} would {way} {names}, which the rule excludes"


def _match(rule: Rule, req: Requirement) -> tuple[bool, str]:
    """Return (matched, explanation) for a supported rule."""
    src_hit = next(((s, n) for s in rule.src if (n := s.find(req.src))), None)
    if not src_hit:
        return False, f"src {req.src} not in {label_list(rule.src)}"
    ex = next(((s, n) for s in rule.src_except if (n := s.find(req.src))), None)
    if ex:
        return False, _excluded("src", req.src, ex[0])
    dst_hit = next(((d, n) for d in rule.dst if (n := d.find(req.dst))), None)
    if not dst_hit:
        return False, f"dst {req.dst} not in {label_list(rule.dst)}"
    ex = next(((d, n) for d in rule.dst_except if (n := d.find(req.dst))), None)
    if ex:
        return False, _excluded("dst", req.dst, ex[0])
    if rule.protocol not in ("any", req.protocol):
        return False, f"protocol {req.protocol} is not {rule.protocol}"
    if rule.ports is not None and not any(req.port in p for p in rule.ports):
        what = "icmp type/code" if req.protocol in ("icmp", "icmpv6") else "port"
        return False, f"{what} {flow_port_label(req.protocol, req.port)} not in {','.join(str(p) for p in rule.ports)}"

    def where(spec, net):
        return "any" if spec.kind == "any" else (
            f"zone {spec.label} ({net})" if spec.kind == "zone" else str(net))

    ports = "any" if rule.ports is None else next(str(p) for p in rule.ports if req.port in p)
    return True, (f"src {req.src} in {where(*src_hit)}, dst {req.dst} in {where(*dst_hit)}, "
                  f"{req.protocol}/{flow_port_label(req.protocol, req.port)} in {ports}")


def _first_nat(rules: list[NatRule], req: Requirement) -> tuple[NatRule | None, str | None]:
    """First matching NAT rule, or (None, reason) when the lookup reaches a rule outside the model."""
    for n in rules:
        if n.unsupported and n.match.bounded and not _match(n.match, req)[0]:
            continue   # outside everything the rule can match
        if n.unsupported:
            return None, f"{n.kind.upper()} rule {n.id} is outside the model ({n.unsupported})"
        if _match(n.match, req)[0]:
            return n, None
    return None, None


def evaluate(config: Config, req: Requirement) -> Decision:
    """Netfilter order: destination NAT (first match) rewrites the packet, the filter decides on the
    rewritten packet, then source NAT (first match) applies to allowed traffic."""
    if config.error:
        return Decision(UNKNOWN, None, reason=f"configuration not usable: {config.error}")
    if req.unsupported:
        return Decision(UNKNOWN, None, reason=f"requirement outside model: {req.unsupported}")
    if is_network(req):   # its addresses can be treated differently: compare() checks them all
        return Decision(UNKNOWN, None, reason="this names a whole network, which has no single answer here")
    fam = f"ipv{req.src.version}"
    if fam not in config.families:
        return Decision(UNKNOWN, None, reason=(
            f"this ruleset only filters {', '.join(config.families)} ({config.source_format}); "
            f"{fam} traffic is decided by another ruleset (for example "
            f"{'ip6tables' if fam == 'ipv6' else 'iptables'})"))
    dn, why = _first_nat(config.dnat, req)
    if why:
        return Decision(UNKNOWN, None, reason=f"traffic reaches {why}; cannot tell where it is sent")
    seen = req
    if dn is not None and not dn.no_nat:
        seen = replace(req, dst=dn.to, port=dn.to_port if dn.to_port else req.port)
    if any(req.src in n for n in config.local if n.version == req.src.version):
        return Decision(UNKNOWN, None, reason=(
            f"{req.src} is an address of the firewall itself, so the OUTPUT chain decides, which RuleCheck does not check"))
    if any(seen.dst in n for n in config.local if n.version == seen.dst.version):
        return Decision(UNKNOWN, None, dnat=dn, translated=seen if seen is not req else None, reason=(
            f"{seen.dst} is an address of the firewall itself, so the INPUT chain decides, which RuleCheck does not check"))
    d = _filter(config, seen, translated=dn is not None and not dn.no_nat)
    d.dnat = dn
    d.translated = seen if seen is not req else None
    if d.outcome == ALLOW:
        d.snat, d.snat_unknown = _first_nat(config.snat, seen)
        if d.snat is not None and d.snat.no_nat:
            d.snat = None
    return d


def _filter(config: Config, req: Requirement, translated: bool = False) -> Decision:
    """``translated``: a DNAT rule rewrote this connection (``ct status dnat`` rules match only then)."""
    skipped: list[str] = []
    for rule in config.rules:
        if rule.unsupported and rule.bounded:
            hit, why = _match(rule, req)
            if not hit:
                skipped.append(f"#{rule.position} {rule.id}: {why}")
                continue
            return Decision(
                UNKNOWN, rule, skipped=skipped,
                reason=(f"traffic is inside rule #{rule.position} {rule.id} ({why}), but the rule also depends on "
                        f"something outside the model ({rule.unsupported}); cannot tell whether it matches"),
            )
        if rule.unsupported:
            return Decision(
                UNKNOWN, rule, skipped=skipped,
                reason=(f"traffic reaches rule #{rule.position} {rule.id}, which is outside the "
                        f"model ({rule.unsupported}); cannot tell whether it matches"),
            )
        if rule.dnat_only and not translated:
            skipped.append(f"#{rule.position} {rule.id}: matches only DNATed connections; no DNAT rule rewrote this one")
            continue
        hit, why = _match(rule, req)
        if hit:
            return Decision(rule.action, rule, reason=why, skipped=skipped)
        skipped.append(f"#{rule.position} {rule.id}: {why}")
    return Decision(DENY, None, via_default=True, skipped=skipped,
                    reason=f"none of the {len(config.rules)} rules match")


# --------------------------------------------------------------------------


@dataclass
class Comparison:
    req: Requirement
    current: Decision
    proposed: Decision
    change: str  # see classify()
    explanation: str
    expectation: str | None  # "met" | "VIOLATED" | "unknown" | None
    lab: list = field(default_factory=list)  # list[LabCheck], filled by verify()
    reply_note: str | None = None  # why an allowed connection still fails: its replies are blocked (scope.py)
    flow: Requirement | None = None  # the one flow these decisions are about, when ``req`` names a whole network

    @property
    def example(self) -> Requirement:
        return self.flow or self.req


def classify(cur: Decision, new: Decision) -> str:
    if UNKNOWN in (cur.outcome, new.outcome):
        return "UNKNOWN"
    if cur.outcome != new.outcome:
        return "NOW DENIED" if new.outcome == DENY else "NOW ALLOWED"
    same_rule = (cur.via_default and new.via_default) or (
        cur.rule is not None and new.rule is not None and cur.rule.id == new.rule.id)
    if not same_rule:
        return "unchanged (different rule)"
    return "unchanged" if cur.nat_summary() == new.nat_summary() else "unchanged (NAT changed)"


def explain(cur_cfg: Config, new_cfg: Config, cur: Decision, new: Decision, change: str) -> str:
    text = _explain_filter(cur_cfg, new_cfg, cur, new, change)
    if change != "UNKNOWN" and cur.nat_summary() != new.nat_summary():
        def side(d):
            return d.nat_summary() or "no NAT"
        nat = f"NAT changed: current {side(cur)}; proposed {side(new)}."
        if (cur.dnat and cur.translated) or (new.dnat and new.translated):
            nat += " The filter sees the destination after DNAT."
        text = nat if change == "unchanged (NAT changed)" else f"{nat} {text}"
    return text


def _explain_filter(cur_cfg: Config, new_cfg: Config, cur: Decision, new: Decision, change: str) -> str:
    if change == "UNKNOWN":
        if cur.outcome == UNKNOWN and new.outcome == UNKNOWN and cur.reason == new.reason:
            return f"both configs: {cur.reason}"
        parts = []
        if cur.outcome == UNKNOWN:
            parts.append(f"current: {cur.reason}")
        if new.outcome == UNKNOWN:
            parts.append(f"proposed: {new.reason}")
        return "; ".join(parts)
    if change == "unchanged":
        return "Same decision from the same rule in both configurations."

    # Decision or deciding rule changed: say what in the proposed rule set causes it.
    if new.via_default:
        if cur.rule is not None and new_cfg.rule_by_id(cur.rule.id) is None:
            return (f"Rule {cur.rule.id} was removed in the proposed config and no other rule "
                    f"matches, so the default deny applies.")
        if cur.rule is not None:
            return (f"Rule {cur.rule.id} was changed in the proposed config and no longer "
                    f"matches ({_miss_reason(new, cur.rule.id)}); default deny applies.")
        return "No rule matches in the proposed config; default deny applies."

    nr = new.rule
    assert nr is not None
    lead = f"Proposed rule #{nr.position} {nr.id} ({nr.action}) matches first: {new.reason}."
    if cur.via_default:
        old = cur_cfg.rule_by_id(nr.id)
        if old is None:
            return f"{lead} It is a new rule; previously no rule matched (default deny)."
        return f"{lead} It was changed; previously no rule matched (default deny)."

    cr = cur.rule
    assert cr is not None
    still = new_cfg.rule_by_id(cr.id)
    if nr.id == cr.id and nr.action != cr.action:
        return f"Rule {nr.id} still matches first ({new.reason}), but its action changed from {cr.action} to {nr.action}."
    if still is None:
        tail = f"The previously matching rule {cr.id} was removed."
    elif still.same_definition(cr) and still.position > nr.position:
        tail = (f"The previously matching rule {cr.id} is unchanged but now sits at "
                f"#{still.position}, after #{nr.position} {nr.id}, so it is shadowed for this traffic.")
    elif not still.same_definition(cr):
        tail = (f"The previously matching rule {cr.id} was modified and no longer matches "
                f"({_miss_reason(new, cr.id)}).")
    else:
        tail = f"Previously rule {cr.id} matched."
    if cur_cfg.rule_by_id(nr.id) is None:
        tail = f"{nr.id} is a new rule. " + tail
    return f"{lead} {tail}"


def _miss_reason(decision: Decision, rule_id: str) -> str:
    for s in decision.skipped:
        if s.split(":", 1)[0].endswith(f" {rule_id}"):
            return s.split(": ", 1)[1]
    return "it is not reached"


def compare(cur_cfg: Config, new_cfg: Config, reqs: list[Requirement]) -> list[Comparison]:
    return [_compare_network(cur_cfg, new_cfg, r) if not r.unsupported and is_network(r)
            else _compare_flow(cur_cfg, new_cfg, r) for r in reqs]


def _compare_network(cur_cfg: Config, new_cfg: Config, req: Requirement) -> Comparison:
    """A requirement about whole networks holds when it holds for every address in them. The result carries the one
    flow that says most: a broken one, else one RuleCheck cannot judge, else one whose decision changes."""
    from .region import examples
    from .space import TooComplex
    try:
        flows = examples(cur_cfg, new_cfg, req)
    except TooComplex as e:
        unknown = Decision(UNKNOWN, None, reason=f"this network is too much to check at once ({e}); use a smaller one")
        return Comparison(req, unknown, unknown, "UNKNOWN", unknown.reason, "unknown" if req.expect else None)

    def weight(c: Comparison) -> int:
        order = ["VIOLATED", "unknown"].index(c.expectation) if c.expectation in ("VIOLATED", "unknown") else 2
        return 10 * order + (["UNKNOWN", "NOW DENIED", "NOW ALLOWED"].index(c.change)
                             if c.change in ("UNKNOWN", "NOW DENIED", "NOW ALLOWED") else 3 if c.change != "unchanged" else 4)
    best = None
    for f in flows:
        c = _compare_flow(cur_cfg, new_cfg, f)
        if best is None or weight(c) < weight(best):
            best = c
        if c.expectation == "VIOLATED":
            break
    return replace(best, req=req, flow=best.req)


def _compare_flow(cur_cfg: Config, new_cfg: Config, req: Requirement) -> Comparison:
    from .scope import dropped_outside, replies_blocked
    cur, new = evaluate(cur_cfg, req), evaluate(new_cfg, req)
    change = classify(cur, new)
    if req.expect is None:
        exp = None
    elif new.outcome == UNKNOWN:
        exp = "unknown"
    else:
        exp = "met" if new.outcome == req.expect else "VIOLATED"
    text, note = explain(cur_cfg, new_cfg, cur, new, change), None
    if req.expect == ALLOW and exp == "met" and (cur_cfg.state_views or new_cfg.state_views):
        note = replies_blocked(new_cfg, req, new)
        if note:   # the connection may start, but it cannot work
            exp = "VIOLATED"
            text += f" But {note}, so the connection does not work."
    if exp in ("met", "VIOLATED") and new.outcome == ALLOW and (early := dropped_outside(new_cfg, req, new)):
        outcome, why = early   # decided before or beside the filter, so the filter's "allow" is not the last word
        if outcome == UNKNOWN:
            exp = "unknown"
        else:
            exp = "met" if req.expect == DENY else "VIOLATED"
        note = note or (why if exp != "met" else None)
        text += f" But {why}."
    return Comparison(req, cur, new, change, text, exp, reply_note=note)


# --------------------------------------------------------------------------
# reference-lab agreement


@dataclass
class LabCheck:
    side: str  # current | proposed
    engine: str
    observed: str  # allow | deny | not-tested
    observed_rule: str | None
    verdict: str  # agrees | DISAGREES | not tested
    detail: str


def lab_verdict(pred: Decision, observed: str, observed_rule: str | None, detail: str,
                seen_src: str | None = None, expected_src: str | None = None) -> tuple[str, str]:
    from .lab import DEFAULT_RULE
    if observed == "not-tested":
        return "not tested", detail
    if observed == "allow" and seen_src and expected_src and seen_src != expected_src:
        return "DISAGREES", (f"destination saw source {seen_src}, model predicted {expected_src} "
                             f"({pred.nat_summary() or 'no SNAT'})")
    if pred.outcome == UNKNOWN:
        return "not tested", f"model says unknown; lab observed {observed} ({detail})"
    want_rule = DEFAULT_RULE if pred.via_default else (pred.rule.id if pred.rule else None)
    if observed != pred.outcome:
        return "DISAGREES", f"model predicted {pred.outcome}, lab observed {observed} ({detail})"
    if observed_rule != want_rule:
        return "DISAGREES", (f"same decision, but model predicted rule {want_rule} and lab counters "
                             f"show {observed_rule or 'no single rule'}")
    return "agrees", detail


def verify(cur_cfg: Config, new_cfg: Config, results: list[Comparison], engines=("nft",),
           connect_timeout: float = 1.0) -> dict[str, str]:
    """Replay every requirement in the namespace lab for both configs. Returns compiled rulesets."""
    from .lab import run_lab
    reqs = [c.example for c in results]   # one flow stands for a whole network
    rulesets = {}
    for side, cfg in (("current", cur_cfg), ("proposed", new_cfg)):
        for eng in engines:
            text, labres = run_lab(cfg, reqs, eng, connect_timeout)
            rulesets[f"{side}/{eng}"] = text
            for c, lr in zip(results, labres):
                pred = c.current if side == "current" else c.proposed
                verdict, detail = lab_verdict(pred, lr.outcome, lr.matched_rule, lr.detail,
                                              lr.seen_src, lr.expected_src)
                if verdict == "agrees" and lr.seen_src and lr.seen_src != str(c.example.src):
                    detail += f"; destination saw source {lr.seen_src} (SNAT confirmed)"
                c.lab.append(LabCheck(side, eng, lr.outcome, lr.matched_rule, verdict, detail))
    return rulesets
