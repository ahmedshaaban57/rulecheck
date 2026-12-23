"""Exact set arithmetic over the modelled packet space.

The model's space is source IP x destination IP x (protocol, destination port).
Address axes hold IPv4 as 0..2^32-1 and IPv6 as 2^32 + (128-bit value). The third axis encodes
the protocol as an offset: tcp port p is p (1..65535), udp port p is 65535 + p, icmp type t code c
is 131071 + 256t + c, icmpv6 type t code c is 196607 + 256t + c. So a rule is still a union of 3-D boxes. Real flows keep
both addresses in one family (and icmp to IPv4, icmpv6 to IPv6): ``family_boxes`` cuts a box to them.
Every supported rule matches a finite union of axis-aligned boxes in that
space, so questions such as "is this rule reachable?" or "where do two
configs decide differently?" can be answered exactly, without sampling.

A box is ((s_lo, s_hi), (d_lo, d_hi), (p_lo, p_hi)) with inclusive bounds.
"""

from __future__ import annotations

import ipaddress
from itertools import product

from .config import Rule, icmp_label

V6_BASE = 2**32
IP_MAX = V6_BASE + 2**128 - 1
FAMILY_RANGE = {"ipv4": (0, V6_BASE - 1), "ipv6": (V6_BASE, IP_MAX)}
ICMP_SPAN = 65536  # icmp_value(type, code) = 256 * type + code
PROTO_OFFSET = {"tcp": 0, "udp": 65535, "icmp": 2 * 65535 + 1, "icmpv6": 2 * 65535 + 1 + ICMP_SPAN}
PORT_MAX = PROTO_OFFSET["icmpv6"] + ICMP_SPAN - 1
FAMILY_PORTS = {"ipv4": [(1, PROTO_OFFSET["icmp"] + ICMP_SPAN - 1)],
                "ipv6": [(1, 2 * 65535), (PROTO_OFFSET["icmpv6"], PORT_MAX)]}
UNIVERSE = ((0, IP_MAX), (0, IP_MAX), (1, PORT_MAX))
BOX_LIMIT = 200_000

Interval = tuple[int, int]
Box = tuple[Interval, Interval, Interval]


class TooComplex(Exception):
    """The box decomposition grew past BOX_LIMIT; the answer would be unknown."""


def merge(intervals: list[Interval]) -> list[Interval]:
    out: list[Interval] = []
    for lo, hi in sorted(intervals):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def subtract_intervals(keep: list[Interval], remove: list[Interval]) -> list[Interval]:
    out = []
    for lo, hi in keep:
        pieces = [(lo, hi)]
        for rlo, rhi in remove:
            nxt = []
            for a, b in pieces:
                if rhi < a or rlo > b:
                    nxt.append((a, b))
                    continue
                if a < rlo:
                    nxt.append((a, rlo - 1))
                if rhi < b:
                    nxt.append((rhi + 1, b))
            pieces = nxt
        out.extend(pieces)
    return merge(out)


def addr_int(a) -> int:
    return int(a) + (V6_BASE if a.version == 6 else 0)


def net_interval(n) -> Interval:
    return addr_int(n.network_address), addr_int(n.broadcast_address)


def _axis(specs) -> list[Interval]:
    return merge([net_interval(n) for s in specs for n in s.networks])


def _clip(ivs: list[Interval], lo: int, hi: int) -> list[Interval]:
    return [(max(a, lo), min(b, hi)) for a, b in ivs if b >= lo and a <= hi]


_V4_PORT_HI = None  # set below from FAMILY_PORTS
_V6_ICMP_LO = None


def family_boxes(box: Box, families=("ipv4", "ipv6")) -> list[Box]:
    """The parts of a box that are real flows: both addresses in one family, a protocol of that family."""
    (s, d, p) = box
    # fast path: a box inside one family on both addresses with only valid protocols for it
    v4hi = V6_BASE - 1
    if s[1] <= v4hi and d[1] <= v4hi:
        if "ipv4" in families and p[1] <= _V4_PORT_HI:
            return [box]
    elif s[0] > v4hi and d[0] > v4hi and "ipv6" in families and (p[1] <= 131070 or p[0] >= _V6_ICMP_LO):
        return [box]
    out = []
    for f in families:
        lo, hi = FAMILY_RANGE[f]
        fs, fd = _clip([s], lo, hi), _clip([d], lo, hi)
        if not fs or not fd:
            continue
        for plo, phi in FAMILY_PORTS[f]:
            for pp in _clip([p], plo, phi):
                out.append((fs[0], fd[0], pp))
    return out


_V4_PORT_HI = FAMILY_PORTS["ipv4"][-1][1]
_V6_ICMP_LO = FAMILY_PORTS["ipv6"][-1][0]


def src_intervals(rule: Rule) -> list[Interval]:
    return subtract_intervals(_axis(rule.src), _axis(rule.src_except))


def dst_intervals(rule: Rule) -> list[Interval]:
    return subtract_intervals(_axis(rule.dst), _axis(rule.dst_except))


def port_axis(rule: Rule) -> list[Interval]:
    if rule.protocol == "any":
        return [(1, PORT_MAX)]
    off = PROTO_OFFSET[rule.protocol]
    if rule.ports is None:
        return [(off, off + ICMP_SPAN - 1)] if rule.protocol in ("icmp", "icmpv6") else [(off + 1, off + 65535)]
    return merge([(off + p.low, off + p.high) for p in rule.ports])


def decode_port(v: int) -> tuple[str, int | str]:
    """Port-axis value -> (protocol, port) as flow_requirement takes it: ICMP as the type (code 0) or
    "TYPE/CODE"."""
    if v <= 65535:
        return "tcp", v
    if v <= 2 * 65535:
        return "udp", v - 65535
    proto = "icmp" if v < PROTO_OFFSET["icmpv6"] else "icmpv6"
    t, c = divmod(v - PROTO_OFFSET[proto], 256)
    return proto, t if c == 0 else f"{t}/{c}"


def rule_boxes(rule: Rule) -> list[Box]:
    src, dst = src_intervals(rule), dst_intervals(rule)
    return [tuple(b) for b in product(src, dst, port_axis(rule))]  # type: ignore[misc]


def intersect(a: Box, b: Box) -> Box | None:
    out = []
    for (alo, ahi), (blo, bhi) in zip(a, b):
        lo, hi = max(alo, blo), min(ahi, bhi)
        if lo > hi:
            return None
        out.append((lo, hi))
    return tuple(out)  # type: ignore[return-value]


def subtract(a: Box, cut: Box) -> list[Box]:
    """a minus cut, as disjoint boxes (at most 6)."""
    inter = intersect(a, cut)
    if inter is None:
        return [a]
    pieces: list[Box] = []
    rest = list(a)
    for dim in range(3):
        lo, hi = rest[dim]
        ilo, ihi = inter[dim]
        if lo < ilo:
            b = list(rest)
            b[dim] = (lo, ilo - 1)
            pieces.append(tuple(b))  # type: ignore[arg-type]
        if ihi < hi:
            b = list(rest)
            b[dim] = (ihi + 1, hi)
            pieces.append(tuple(b))  # type: ignore[arg-type]
        rest[dim] = (ilo, ihi)
    return pieces


def bounds(boxes: list[Box]) -> Box | None:
    if not boxes:
        return None
    return tuple((min(b[k][0] for b in boxes), max(b[k][1] for b in boxes)) for k in range(3))  # type: ignore


def subtract_all(boxes: list[Box], cuts: list[Box]) -> list[Box]:
    cur = boxes
    bb = bounds(cur)
    for c in cuts:
        if bb is None:
            break
        if intersect(bb, c) is None:
            continue  # this cut cannot touch anything that is left
        nxt: list[Box] = []
        for b in cur:
            nxt.extend(subtract(b, c))
        cur = nxt
        if len(cur) > BOX_LIMIT:
            raise TooComplex(f"more than {BOX_LIMIT} regions")
        bb = bounds(cur)
    return cur


def size(box: Box) -> int:
    n = 1
    for lo, hi in box:
        n *= hi - lo + 1
    return n


# ----------------------------------------------------------------- display helpers


def ip_obj(n: int):
    return ipaddress.IPv4Address(n) if n < V6_BASE else ipaddress.IPv6Address(n - V6_BASE)


def ip(n: int) -> str:
    return str(ip_obj(n))


def interval_nets(lo: int, hi: int) -> list:
    out = []
    for f in ("ipv4", "ipv6"):
        a, b = max(lo, FAMILY_RANGE[f][0]), min(hi, FAMILY_RANGE[f][1])
        if a <= b:
            out.extend(ipaddress.summarize_address_range(ip_obj(a), ip_obj(b)))
    return out


def interval_cidrs(lo: int, hi: int) -> list[str]:
    return [str(n) for n in interval_nets(lo, hi)]


def describe_ip_interval(lo: int, hi: int, max_items: int = 3) -> str:
    if (lo, hi) == (0, IP_MAX):
        return "any"
    if (lo, hi) == FAMILY_RANGE["ipv4"]:
        return "any4"
    if (lo, hi) == FAMILY_RANGE["ipv6"]:
        return "any6"
    cidrs = interval_cidrs(lo, hi)
    if len(cidrs) <= max_items:
        return ",".join(cidrs)
    return f"{ip(lo)}-{ip(hi)}"


def _ports(lo: int, hi: int) -> str:
    if (lo, hi) == (1, 65535):
        return "any"
    return str(lo) if lo == hi else f"{lo}-{hi}"


def describe_ports(lo: int, hi: int) -> str:
    """Encoded port interval -> "tcp/443", "udp/any", "tcp/1000-65535,udp/1-20", "tcp+udp/any"."""
    if (lo, hi) == (1, PORT_MAX):
        return "any protocol"
    if (lo, hi) == (1, PROTO_OFFSET["icmp"] + ICMP_SPAN - 1):
        return "tcp+udp+icmp/any"
    parts = []
    if lo <= 65535:
        parts.append("tcp/" + _ports(lo, min(hi, 65535)))
    if hi > 65535 and lo <= 2 * 65535:
        parts.append("udp/" + _ports(max(lo, 65536) - 65535, min(hi, 2 * 65535) - 65535))
    for name in ("icmp", "icmpv6"):
        off = PROTO_OFFSET[name]
        a, b = max(lo, off) - off, min(hi, off + ICMP_SPAN - 1) - off
        if a <= b:
            parts.append(f"{name}/" + ("any" if (a, b) == (0, ICMP_SPAN - 1) else icmp_label(a, b)))
    return ",".join(parts)


def describe(box: Box) -> str:
    (slo, shi), (dlo, dhi), (plo, phi) = box
    return f"{describe_ip_interval(slo, shi)} -> {describe_ip_interval(dlo, dhi)} {describe_ports(plo, phi)}"


_FULL_V6_PORTS = "tcp+udp/any,icmpv6/any"


def _family_of(lo: int, hi: int) -> str | None:
    for fam, (a, b) in FAMILY_RANGE.items():
        if a <= lo and hi <= b:
            return fam
    return None


def _except_label(ivs: list[Interval]) -> str | None:
    """"any4 except X" / "any6 except X" when the intervals are one family minus at most 3 CIDRs."""
    fam = _family_of(ivs[0][0], ivs[-1][1])
    if fam is None or len(ivs) < 2:
        return None
    lo, hi = FAMILY_RANGE[fam]
    gaps = subtract_intervals([(lo, hi)], ivs)
    cidrs = [c for a, b in gaps for c in interval_cidrs(a, b)]
    if not cidrs or len(cidrs) > 3:
        return None
    return f"{'any4' if fam == 'ipv4' else 'any6'} except {','.join(cidrs)}"


def describe_boxes(boxes: list[Box], limit: int = 3) -> list[str]:
    """describe() per box, with two readability merges that keep the meaning exact:
    boxes equal but for a source that is a whole family minus a few CIDRs become
    "any6 except 2001:db8:20::/64 -> ..."; and an IPv4 line plus an IPv6 line that differ only
    in family become one "any -> any ..." line."""
    head = boxes[: max(limit, 0) * 4 + 4]
    by_rest: dict = {}
    for b in head:
        by_rest.setdefault((b[1], b[2]), []).append(b[0])
    lines, done = [], set()
    for b in head:
        key = (b[1], b[2])
        if key in done:
            continue
        srcs = sorted(by_rest[key])
        label = _except_label(srcs) if len(srcs) > 1 else None
        if label:
            done.add(key)
            lines.append(f"{label} -> {describe_ip_interval(*b[1])} {describe_ports(*b[2])}")
        else:
            lines.append(describe(b))
    out, used = [], set()
    for i, a in enumerate(lines):
        if i in used:
            continue
        merged = a
        if "any4" in a and "except" not in a:
            for j in range(i + 1, len(lines)):
                b = lines[j]
                if j in used:
                    continue
                cand = a.replace("any4", "any6")
                if b == cand or (a.endswith(" tcp+udp+icmp/any") and b == cand[: -len("tcp+udp+icmp/any")] + _FULL_V6_PORTS):
                    merged = a.replace("any4", "any").replace("tcp+udp+icmp/any", "any protocol")
                    used.add(j)
                    break
        out.append(merged)
    return out[:limit]


# documentation ranges (RFC 5737), used when a region covers them, so examples look like real hosts
# and RFC 3849 for IPv6
_PREFERRED_SRC = [addr_int(ipaddress.ip_address(a)) for a in ("198.51.100.10", "192.0.2.10", "2001:db8::10")]
_PREFERRED_DST = [addr_int(ipaddress.ip_address(a)) for a in ("203.0.113.10", "192.0.2.20", "2001:db8::20")]


def example(box: Box) -> tuple[str, str, str, int]:
    """A concrete, forwardable flow inside the box (source != destination, no network address)."""
    def pick(lo, hi, preferred, avoid=None):
        for c in preferred:
            if lo <= c <= hi and c != avoid:
                return c
        for c in (lo + 1, lo + 2, lo, hi):
            if lo <= c <= hi and c != avoid:
                return c
        return lo

    (slo, shi), (dlo, dhi), (plo, phi) = box
    s = pick(slo, shi, _PREFERRED_SRC)
    d = pick(dlo, dhi, _PREFERRED_DST, avoid=s)
    proto, port = decode_port(plo)
    return ip(s), ip(d), proto, port


def axis_cidrs(rule: Rule, which: str, family: str = "ipv4") -> list[str] | None:
    """Exact CIDR list of one family for a rule's src or dst after exclusions.

    None = the whole family; [] = no address of that family."""
    ivs = src_intervals(rule) if which == "src" else dst_intervals(rule)
    lo, hi = FAMILY_RANGE[family]
    part = _clip(ivs, lo, hi)
    if part == [(lo, hi)]:
        return None
    return [c for a, b in part for c in interval_cidrs(a, b)]


def coalesce(boxes: list[Box]) -> list[Box]:
    """Merge boxes that are adjacent along one axis and equal on the other two (same union)."""
    cur = boxes
    for axis in (1, 0, 2, 1):
        others = [k for k in range(3) if k != axis]
        groups: dict = {}
        for b in cur:
            groups.setdefault((b[others[0]], b[others[1]]), []).append(b[axis])
        nxt = []
        for key, ivs in groups.items():
            for lo, hi in merge(ivs):
                box = [None, None, None]
                box[axis] = (lo, hi)
                box[others[0]], box[others[1]] = key
                nxt.append(tuple(box))
        cur = nxt
    return sorted(cur)
