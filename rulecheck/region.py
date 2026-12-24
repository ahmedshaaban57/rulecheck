"""Requirements whose source or destination is a whole network.

A network is checked exactly, not sampled. ``examples`` cuts it into boxes inside which every address is treated
alike: by the filter and destination NAT of both configs, by the rules replies meet, by the raw / mangle tables and
by the firewall's own addresses. One flow of each box then goes through the same single-flow code as any other
requirement (engine.compare), so one answer per box is an answer for every address.
"""

from __future__ import annotations

import ipaddress
from dataclasses import replace

from .config import Config, Requirement, Rule
from .space import (PROTO_OFFSET, Box, TooComplex, addr_int, bounds, example, intersect, net_interval, rule_boxes,
                    subtract, subtract_all)

MAX_PIECES = 5000
ANY = (0, 2 ** 130)   # a whole axis


def is_network(req: Requirement) -> bool:
    return any(isinstance(a, (ipaddress.IPv4Network, ipaddress.IPv6Network)) for a in (req.src, req.dst))


def _interval(a) -> tuple[int, int]:
    if isinstance(a, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return net_interval(a)
    n = addr_int(a)
    return n, n


def requirement_box(req: Requirement) -> Box:
    """The flows a (supported) requirement talks about; a single address is an interval of one."""
    p = PROTO_OFFSET[req.protocol] + req.port
    return _interval(req.src), _interval(req.dst), (p, p)


def _split(boxes: list[Box], rules: list[Rule]) -> list[Box]:
    """``boxes`` cut so that every piece has one first-matching rule (or none)."""
    out: list[Box] = []
    left = boxes
    for r in rules:
        if not left:
            break
        if r.unsupported and not r.bounded:
            break   # nothing after it is known: the rest is alike (unknown)
        around = bounds(left)
        for c in rule_boxes(r):
            if intersect(around, c) is None:
                continue
            hits = [h for b in left if (h := intersect(b, c))]
            if hits:
                out += hits
                left = subtract_all(left, [c])
                if len(out) + len(left) > MAX_PIECES:
                    raise TooComplex(f"the rules split it into more than {MAX_PIECES} parts")
    return out + left


def _flow(req: Requirement, box: Box) -> Requirement:
    s, d, _, _ = example(box)
    return replace(req, src=ipaddress.ip_address(s), dst=ipaddress.ip_address(d))


def _split_seen(box: Box, flow: Requirement, moved: bool, back: bool, rules: list[Rule]) -> list[Box]:
    """Cut ``box`` by rules that look at another form of its packets. ``flow`` is that form for one member of the
    box; ``moved``: destination NAT sent the whole box to one address; ``back``: the packets are the replies."""
    port = PROTO_OFFSET[flow.protocol] + flow.port
    client, server = box[0], box[1]
    if moved:
        one = addr_int(flow.src if back else flow.dst)
        server = (one, one)
    seen = (server, client, (port, port)) if back else (client, server, (port, port))
    out = []
    for a, b, _ in _split([seen], rules):
        c, s = (b, a) if back else (a, b)
        out.append((c, box[1] if moved else s, box[2]))
    return out


def _pieces(cur: Config, new: Config, req: Requirement) -> list[Box]:
    from .engine import ALLOW, evaluate
    from .nat import effective_rules
    from .scope import established_view, later_packets
    boxes = [requirement_box(req)]
    # The firewall's own address sits in the networks it serves (their gateway). What it sends is not forwarded, so it
    # is no part of "every address of this network" as a source.
    mine = [(net_interval(n), ANY, ANY) for cfg in (cur, new) for n in cfg.local]
    boxes = subtract_all(boxes, mine) or boxes
    for cfg in (cur, new):
        if not cfg.error:
            boxes = _split(boxes, effective_rules(cfg))
        for n in cfg.local:
            own = (ANY, net_interval(n), ANY)
            boxes = [x for b in boxes for x in (intersect(b, own), *subtract(b, own)) if x]
    if new.error:
        return boxes
    view = effective_rules(established_view(new))
    early = [(when, effective_rules(chain)) for _, when, chain in new.early]
    out: list[Box] = []
    for box in boxes:
        flow = _flow(req, box)
        d = evaluate(new, flow)
        if d.outcome != ALLOW:
            out.append(box)
            continue
        moved, parts = d.translated is not None and d.translated.dst != flow.dst, [box]
        for back, later in later_packets(d.translated or flow):
            parts = [x for p in parts for x in _split_seen(p, later, moved, back, view)]
        for when, rules in early:
            after = when == "after" and d.translated is not None
            parts = [x for p in parts
                     for x in _split_seen(p, d.translated if after else flow, moved and after, False, rules)]
        out += parts
        if len(out) > MAX_PIECES:
            raise TooComplex(f"the rules split it into more than {MAX_PIECES} parts")
    return out


def examples(cur: Config, new: Config, req: Requirement) -> list[Requirement]:
    """One single-flow requirement for each part of ``req`` that is treated alike. Raises TooComplex."""
    return [_flow(req, b) for b in _pieces(cur, new, req)]
