"""Exact AND / NOT on the match part of an imported rule, and the walk that turns chains into one flat list.

A Linux ruleset is a small program: a chain can jump to another chain under a condition, and a rule can RETURN from
a chain under a condition. RuleCheck evaluates one flat first-match list, so the importers rewrite the program:

* a rule in a chain reached by a jump with condition M becomes "rule AND M";
* after ``M -j RETURN`` the rest of the chain sees "NOT M" only;
* a condition RuleCheck cannot read (a mark, a rate limit) makes everything that depends on it "maybe": those rules
  become partly modelled (bounded) rules, so traffic inside them is unknown and traffic outside is decided.

A match is a dict with the rule keys of config.py (src, dst, src_except, dst_except, protocol, ports, icmp_types,
family, the interface keys, ct_status). A key that is absent means "any". Both operations are exact: NOT gives several
matches that do not overlap and together cover exactly the rest.
"""

from __future__ import annotations

from dataclasses import dataclass

from .config import FAMILIES, _parse_icmp_types, parse_ip_network

MATCH_KEYS = ("src", "dst", "src_except", "dst_except", "protocol", "ports", "icmp_types", "family", "in_interface",
              "out_interface", "in_interface_except", "out_interface_except", "ct_status")
EVERY_ADDRESS = ["0.0.0.0/0", "::/0"]
NOTHING = {"src": EVERY_ADDRESS, "src_except": EVERY_ADDRESS}   # a match on an empty set: no packet
MAX_PIECES = 64      # disjoint conditions that lead to one point of a chain
MAX_RULES = 50_000   # rules one ruleset may expand to


class CannotNegate(ValueError):
    """The match has no exact complement in the model."""


def match_of(rule: dict) -> dict:
    """The match part of a rule dict, without the keys that say "any"."""
    m = {}
    for k in MATCH_KEYS:
        v = rule.get(k)
        if v is None or v == "any" and k != "icmp_types":
            continue
        if k in ("src", "dst", "src_except", "dst_except") or k.endswith("interface") or "interface_except" in k:
            v = list(v) if isinstance(v, (list, tuple)) else [v]
            if k in ("src", "dst") and "any" in v:
                continue
            if k in ("src_except", "dst_except") and "any" in v:
                v = EVERY_ADDRESS
        if k == "icmp_types" and v == "any":
            continue   # the protocol already says it
        m[k] = v
    return m


def rule_with(rule: dict, match: dict) -> dict:
    """``rule`` with its match part replaced by ``match``."""
    out = {k: v for k, v in rule.items() if k not in MATCH_KEYS and k != "ports"}
    out.update({"src": "any", "dst": "any", "protocol": "any"})
    out.update(match)
    if out["protocol"] in ("icmp", "icmpv6"):
        out.pop("ports", None)
        out.setdefault("icmp_types", "any")
    else:
        out.setdefault("ports", "any")
    return out


# ----------------------------------------------------------------- one axis at a time


def _ivs(cidrs) -> list[tuple[int, int]]:
    from .space import merge, net_interval
    return merge([net_interval(parse_ip_network(c)) for c in cidrs])


def _cidrs(ivs) -> list[str]:
    from .space import interval_cidrs
    return [c for lo, hi in ivs for c in interval_cidrs(lo, hi)]


def _and_ivs(a, b):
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


def _port_ivs(ports) -> list[tuple[int, int]]:
    from .space import merge
    out = []
    for p in ports:
        lo, _, hi = str(p).partition("-")
        out.append((int(lo), int(hi or lo)))
    return merge(out)


def _ports(ivs) -> list:
    return [lo if lo == hi else f"{lo}-{hi}" for lo, hi in ivs]


def _icmp_ivs(types, proto) -> list[tuple[int, int]]:
    from .space import merge
    return merge([(r.low, r.high) for r in _parse_icmp_types(types, proto) or ()])


def _icmp(ivs) -> list:
    from .importers import _icmp_items
    return _icmp_items(ivs)


def other_ports(ports) -> list:
    """Every tcp/udp port (1-65535) except ``ports``."""
    from .space import subtract_intervals
    return _ports(subtract_intervals([(1, 65535)], _port_ivs(ports)))


def _names_and(a: list[str], b: list[str]) -> list[str]:
    """Interface names matched by both lists ("eth+" = every name that starts with eth)."""
    out = []
    for x in a:
        for y in b:
            wx, wy = x.endswith("+"), y.endswith("+")
            if x == y:
                out.append(x)
            elif wx and y.removesuffix("+").startswith(x[:-1]):
                out.append(y)
            elif wy and x.removesuffix("+").startswith(y[:-1]):
                out.append(x)
    return list(dict.fromkeys(out))


def _name_in(name: str, names: list[str]) -> bool:
    return any(name == n or (n.endswith("+") and name.removesuffix("+").startswith(n[:-1])) for n in names)


def _families(m: dict) -> set[str]:
    out = set(FAMILIES)
    if "family" in m:
        out &= {m["family"]}
    if m.get("protocol") in ("icmp", "icmpv6"):
        out &= {"ipv4" if m["protocol"] == "icmp" else "ipv6"}
    for k in ("src", "dst"):
        if k in m:
            out &= {"ipv6" if ":" in c else "ipv4" for c in m[k]}
    return out


# ----------------------------------------------------------------- AND, NOT


def intersect(a: dict, b: dict) -> dict | None:
    """The packets both match, or None when there are none."""
    if not a:
        return b
    if not b:
        return a
    out = dict(a)
    for side in ("src", "dst"):
        if side in b:
            out[side] = _cidrs(_and_ivs(_ivs(a[side]), _ivs(b[side]))) if side in a and a[side] != b[side] else b[side]
            if not out[side]:
                return None
        ex = f"{side}_except"
        if ex in b:
            out[ex] = list(dict.fromkeys(a.get(ex, []) + b[ex]))
        if ex in out and (side in out or len(out[ex]) > 1):
            from .space import IP_MAX, subtract_intervals
            if not subtract_intervals(_ivs(out[side]) if side in out else [(0, IP_MAX)], _ivs(out[ex])):
                return None
    for d in ("in", "out"):
        pos, neg = f"{d}_interface", f"{d}_interface_except"
        if pos in b:
            out[pos] = _names_and(a[pos], b[pos]) if pos in a else b[pos]
        if neg in b:
            out[neg] = list(dict.fromkeys(a.get(neg, []) + b[neg]))
        if pos in out and neg in out:
            out[pos] = [n for n in out[pos] if not _name_in(n, out[neg])]
            if not any(n.endswith("+") for n in out[pos]):
                del out[neg]   # plain names: the exclusions have been taken out
        if pos in out and not out[pos]:
            return None
    if "family" in b:
        if a.get("family", b["family"]) != b["family"]:
            return None
        out["family"] = b["family"]
    if "protocol" in b:
        if a.get("protocol", b["protocol"]) != b["protocol"]:
            return None
        out["protocol"] = p = b["protocol"]
        if "ports" in b:
            out["ports"] = _ports(_and_ivs(_port_ivs(a["ports"]), _port_ivs(b["ports"]))) if "ports" in a else b["ports"]
            if not out["ports"]:
                return None
        if "icmp_types" in b:
            out["icmp_types"] = (_icmp(_and_ivs(_icmp_ivs(a["icmp_types"], p), _icmp_ivs(b["icmp_types"], p)))
                                 if "icmp_types" in a else b["icmp_types"])
            if not out["icmp_types"]:
                return None
    if "ct_status" in b:
        out["ct_status"] = b["ct_status"]
    return out if _families(out) else None


def complement(m: dict, families=FAMILIES) -> list[dict]:
    """Matches that do not overlap and cover every packet ``m`` does not match."""
    from .space import subtract_intervals
    if "ct_status" in m:
        raise CannotNegate("a condition on whether the connection was DNATed")
    steps: list[tuple[dict, list[dict]]] = []   # (one condition of m, what fails only that condition)
    if "family" in m:
        steps.append(({"family": m["family"]}, [{"family": f} for f in families if f != m["family"]]))
    for k in ("in_interface", "out_interface", "src", "dst"):
        ex = f"{k}_except"
        if k in m:
            steps.append(({k: m[k]}, [{ex: m[k]}]))
        if ex in m:
            steps.append(({ex: m[ex]}, [{k: m[ex]}]))
    if "protocol" in m:
        p = m["protocol"]
        other = [{"protocol": q} for q in ("tcp", "udp") + tuple(
            {"ipv4": "icmp", "ipv6": "icmpv6"}[f] for f in families) if q != p]
        if "ports" in m and (rest := other_ports(m["ports"])):
            other.append({"protocol": p, "ports": rest})
        if "icmp_types" in m and (rest := subtract_intervals([(0, 65535)], _icmp_ivs(m["icmp_types"], p))):
            other.append({"protocol": p, "icmp_types": _icmp(rest)})
        steps.append(({k: m[k] for k in ("protocol", "ports", "icmp_types") if k in m}, other))
    out, held = [], {}
    for cond, fails in steps:
        out += [x for f in fails if (x := intersect(held, f)) is not None]
        held = intersect(held, cond)
        if held is None:   # m matches nothing: what was collected so far is everything
            return out
    return out


# ----------------------------------------------------------------- walking chains


@dataclass
class Step:
    """What one line of a chain does. ``kind``: rule | jump | goto | return.

    ``rules``: for "rule", (rule dict, reason or None, source line) triples. For the others, the condition in the
    same form (only the match part of the dicts counts), as matches that do not overlap."""

    kind: str
    rules: list
    target: str = ""


def merge_reasons(*why: str | None) -> str:
    return "; ".join(dict.fromkeys(w for w in why if w))


class Walk:
    """Flatten a chain into first-match order.

    ``read(n, line, chain, stack)`` returns the Steps of one line. ``emit(rule, why, src)`` takes each flat rule.
    ``placeholder(match, src)`` makes the rule that stands for "unknown inside this match" (match {} = everywhere)."""

    def __init__(self, chains: dict, read, emit, placeholder, families=FAMILIES):
        self.chains, self.read, self.emit, self.placeholder = chains, read, emit, placeholder
        self.families = families
        self.count = 0

    def _put(self, rule, why, src):
        self.count += 1
        if self.count > MAX_RULES:
            from .importers import ImportProblem
            raise ImportProblem(f"the chains expand to more than {MAX_RULES} rules")
        self.emit(rule, why, src)

    def _rule(self, pieces, r, why, src) -> bool:
        from .importers import Bounded
        hit = False
        full = why is not None and not isinstance(why, Bounded)
        for m, maybe in pieces:
            if full:
                if m:
                    self._put(self.placeholder(r["id"], m), Bounded(merge_reasons(maybe, why)), src)
                else:
                    self._put(r, why, src)
            elif not m and not maybe:
                self._put(dict(r), why, src)
            else:
                x = intersect(m, match_of(r)) if m else match_of(r)
                if x is None:
                    continue
                self._put(rule_with(r, x), Bounded(merge_reasons(maybe, why)) if maybe or why else None, src)
            hit = True
        return hit

    def _under(self, pieces, conds) -> list:
        """The pieces of traffic that satisfy one of the conditions."""
        from .importers import Bounded
        out = []
        for m, maybe in pieces:
            for r, why, _ in conds:
                x = m if why is not None and not isinstance(why, Bounded) else intersect(m, match_of(r))
                if x is not None:
                    out.append((x, merge_reasons(maybe, why and f"a condition that is not modelled ({why})") or None))
        return self._cap(out)

    def _without(self, pieces, conds) -> list:
        """The pieces of traffic that satisfy none of the conditions; "maybe" where that is not known."""
        from .importers import Bounded
        for r, why, _ in conds:
            nxt = []
            for m, maybe in pieces:
                doubt = merge_reasons(maybe, why and f"an earlier RETURN whose condition is not modelled ({why})") or None
                if why is not None and not isinstance(why, Bounded):
                    nxt.append((m, doubt))
                    continue
                c = match_of(r)
                hit = intersect(m, c)
                if hit is None:
                    nxt.append((m, maybe))
                    continue
                try:
                    rest = [x for q in complement(c, self.families) if (x := intersect(m, q)) is not None]
                except CannotNegate as e:
                    nxt.append((m, merge_reasons(maybe, f"an earlier RETURN on {e}")))
                    continue
                nxt += [(x, maybe) for x in rest]
                if why:
                    nxt.append((hit, doubt))
            pieces = self._cap(nxt)
        return pieces

    @staticmethod
    def _cap(pieces) -> list:
        return pieces if len(pieces) <= MAX_PIECES else [({}, "too many nested conditions")]

    def run(self, name: str, pieces=None, stack=None) -> None:
        pieces = [({}, None)] if pieces is None else pieces
        stack = stack or [name]
        for n, line in self.chains[name]:
            for st in self.read(n, line, name, stack):
                if not pieces:
                    return
                if st.kind == "rule":
                    for r, why, src in st.rules:
                        self._rule(pieces, r, why, src)
                    continue
                if st.kind in ("jump", "goto"):
                    sub = self._under(pieces, st.rules)
                    src = st.rules[0][2] if st.rules else line
                    if st.target not in self.chains or st.target in stack:
                        why = (f"jump loop through {st.target}" if st.target in stack
                               else f"jump to unknown chain {st.target}")
                        for m, maybe in sub:
                            self._rule([(m, maybe)], self.placeholder(f"line-{n}", {}), why, src)
                    else:
                        self.run(st.target, sub, stack + [st.target])
                if st.kind in ("goto", "return"):
                    pieces = self._without(pieces, st.rules)
