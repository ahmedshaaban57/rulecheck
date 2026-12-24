"""NAT in the whole-space analysis.

netfilter order for forwarded traffic: destination NAT (nat PREROUTING, first match) rewrites the
packet, the filter (FORWARD) decides on the rewritten packet, source NAT (POSTROUTING) happens after
the decision. Source NAT therefore never changes a decision; destination NAT does.

``effective_config`` turns a config with DNAT into an equivalent NAT-free rule list over the
*original* packets (what the client sends), so the exact analysis engine (diff, partition) can be
reused unchanged. For each DNAT rule D (in order) it emits a block:

* for each filter rule R: the original packets that D catches and that R matches after the rewrite
  (source in both, destination = D's match when D's new address is in R's destination, port = D's
  match when D's new port is in R's ports, or both ports intersected when D keeps the port);
* a catch-all deny over D's match ("default deny (after DNAT D)"), because traffic D caught never
  reaches a later block.

The blocks come before the plain filter rules, which then decide the traffic no DNAT rule caught.
A filter rule with ``ct_status: dnat`` (nft ``ct status dnat``, firewalld's first forward rule) takes part
only in the blocks of DNAT rules that translate (not in exempt blocks, not among the plain rules).
First match over this list gives exactly the netfilter decision; the randomized test in
tests/test_nat.py checks it against the per-flow evaluator.
"""

from __future__ import annotations

import dataclasses

from .config import AddressSpec, Config, NatRule, PortRange, Rule
from .space import addr_int, dst_intervals, interval_nets, src_intervals


def _spec(label: str, intervals) -> tuple[AddressSpec, ...]:
    nets = tuple(n for lo, hi in intervals for n in interval_nets(lo, hi))
    return (AddressSpec(label, "cidr", nets),) if nets else ()


def _ivs_and(a, b):
    out, i, j = [], 0, 0
    while i < len(a) and j < len(b):
        lo, hi = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if lo <= hi:
            out.append((lo, hi))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return out


def _ports_and(a, b):
    """Intersection of two port lists (None = any). Returns (ok, ports)."""
    if a is None:
        return True, b
    if b is None:
        return True, a
    out = [type(x)(max(x.low, y.low), min(x.high, y.high)) for x in a for y in b
           if max(x.low, y.low) <= min(x.high, y.high)]
    return bool(out), tuple(out)


def _in(addr_value: int, ivs) -> bool:
    return any(lo <= addr_value <= hi for lo, hi in ivs)


def label_after(rule_id: str, dnat_id: str) -> str:
    return f"{rule_id} (after DNAT {dnat_id})"


def effective_rules(cfg: Config) -> list[Rule]:
    if not cfg.dnat:
        return [r for r in cfg.rules if r.unsupported or not r.dnat_only]
    out: list[Rule] = []

    def add(**kw):
        out.append(Rule(position=len(out) + 1, raw={}, **kw))

    for d in cfg.dnat:
        m = d.match
        if d.unsupported:
            why = f"DNAT rule {d.id} is outside the model ({d.unsupported})"
            if m.bounded:   # it can only match inside its own fields: the rest is decided past it
                add(id=f"DNAT {d.id}", action="deny", unsupported=why, bounded=True, protocol=m.protocol, ports=m.ports,
                    src=_spec(d.id, src_intervals(m)), dst=_spec(d.id, dst_intervals(m)))
                continue
            add(id=f"DNAT {d.id}", unsupported=why)
            return out
        ms, md = src_intervals(m), dst_intervals(m)
        if not ms or not md:
            continue
        for r in cfg.rules:
            if r.unsupported and not r.bounded:   # unknown for whatever this DNAT rule caught, and only for that
                add(id=label_after(r.id, d.id), action="deny", unsupported=r.unsupported, bounded=True,
                    protocol=m.protocol, ports=m.ports, src=_spec(d.id, ms), dst=_spec(d.id, md))
                break
            if r.dnat_only and d.no_nat:
                continue
            if m.protocol == "any":
                proto = r.protocol
            elif r.protocol in ("any", m.protocol):
                proto = m.protocol
            else:
                continue
            if d.to_port:
                if r.ports is not None and not any(d.to_port in p for p in r.ports):
                    continue
                ports = m.ports
            else:
                ok, ports = _ports_and(m.ports, r.ports)
                if not ok:
                    continue
            rs, rd = src_intervals(r), dst_intervals(r)
            src = _ivs_and(ms, rs)
            if d.no_nat:
                dst = _ivs_and(md, rd)
            else:
                dst = md if _in(addr_int(d.to), rd) else []
            if not src or not dst:
                continue
            add(id=label_after(r.id, d.id), action=r.action, protocol=proto, ports=ports,
                unsupported=r.unsupported, bounded=r.bounded, src=_spec(f"{r.id}&{d.id}", src), dst=_spec(d.id, dst))
        add(id=label_after("default deny", d.id), action="deny", protocol=m.protocol, ports=m.ports,
            src=_spec(d.id, ms), dst=_spec(d.id, md))
    for r in cfg.rules:
        if r.dnat_only and not r.unsupported:
            continue  # no DNAT rule caught this traffic: never a translated connection
        out.append(dataclasses.replace(r, position=len(out) + 1))
    return out


def effective_config(cfg: Config) -> Config:
    """The config as a NAT-free first-match list over original packets (see module docstring)."""
    if cfg.error or not (cfg.dnat or any(r.dnat_only for r in cfg.rules)):
        return cfg
    return dataclasses.replace(cfg, rules=effective_rules(cfg), dnat=[])


def nat_findings(cfg: Config) -> list[tuple[Rule, list[str], str]]:
    """Filter rules written against a pre-DNAT destination. netfilter's FORWARD chain sees the
    translated address, so the part of a rule that names traffic an earlier DNAT rule rewrites is
    never matched with that destination. Returns (rule, DNAT rule ids, explanation); the explanation
    says "never matches" when DNAT rewrites everything the rule names."""
    from .space import FAMILY_RANGE, describe, family_boxes, intersect, rule_boxes, subtract_all
    out = []
    if cfg.error:
        return out
    taken: list = []  # DNAT match boxes, first match: earlier rules take precedence
    by: list[tuple[str, list]] = []
    for d in cfg.dnat:
        if d.unsupported:
            break
        boxes = subtract_all(rule_boxes(d.match), taken)
        taken += rule_boxes(d.match)
        if not d.no_nat:
            by.append((d, boxes))
    for r in cfg.rules:
        if r.unsupported or r.action is None or r.dnat_only:
            continue
        mine = [f for b in rule_boxes(r) for f in family_boxes(b, cfg.families)]
        hits, ids = [], []
        for d, boxes in by:
            h = [i for a in mine for b in boxes if (i := intersect(a, b))]
            # a rewrite to an address the rule also names (identity) leaves it matching
            h = [b for b in h if not (b[1][0] <= addr_int(d.to) <= b[1][1])]
            if h:
                hits += h
                ids.append(d.id)
        if not hits:
            continue
        rest = subtract_all(mine, hits)
        names_dst = dst_intervals(r) not in ([(0, FAMILY_RANGE["ipv6"][1])], [FAMILY_RANGE["ipv4"]], [FAMILY_RANGE["ipv6"]])
        if rest and not names_dst:
            continue  # a rule for "any" destination: DNAT taking part of it is expected, not a mistake
        if not rest:
            why = (f"never matches: every flow it names ({describe(hits[0])}{' ...' if len(hits) > 1 else ''}) is "
                   f"rewritten by DNAT {', '.join(ids)} before the filter, which sees the translated destination; "
                   "write the rule for the translated address and port")
        else:
            why = (f"part of what it names ({describe(hits[0])}) is rewritten by DNAT {', '.join(ids)} before the "
                   "filter, so the rule never sees that traffic with this destination")
        out.append((r, ids, why))
    return out
