"""Seeded rulesets that exercise control flow for the kernel suite: what Docker hosts and hand-written nft files use.

Chains that jump to each other under conditions, RETURN and goto under conditions, a chain policy of ACCEPT, nft
named sets, address ranges and verdict maps, and (with ``nat``) DNAT rules in a chain of their own that only traffic
to one of the firewall's addresses reaches. Same contract as gen_netfilter.py: one text goes to the kernel and to
RuleCheck; nothing here comes from rulecheck. Only the standard library.
"""

from __future__ import annotations

import ipaddress
import random
import re

import gen_netfilter as G

LOCAL = ["10.2.0.9", "198.51.100.7"]   # the firewall's own addresses in the flow-nat classes
NAMES = ["C1", "C2", "C3"]


class Interfaces(dict):
    local: list[str] = []


def for_the_firewall(dec, pk) -> bool:
    """The packet is delivered to the firewall itself (no FORWARD chain sees it), or claims to come from it (the
    kernel drops a packet from outside that carries one of its own addresses as the source)."""
    if isinstance(dec, Exception):
        return False
    if pk.src in LOCAL:
        return True
    return str(dec.translated.dst if dec.translated is not None else pk.dst) in LOCAL


def _cond(g: G.Gen, ifaces: bool) -> G.Rule:
    r = g.r
    x = g.rule()
    x.numeric_proto = False
    x.nfproto = None
    keep = r.random()
    if keep < 0.45:      # most conditions of real files look at one thing
        x.src = x.src or g.cidrs()
        x.dst, x.proto, x.ports, x.icmp, x.dst_neg = None, None, None, None, False
        x.src_neg = len(x.src) == 1 and r.random() < 0.3 and not x.src[0].endswith("/0")
    elif keep < 0.6:
        x.src, x.dst, x.src_neg, x.dst_neg = None, None, False, False
    if ifaces and r.random() < 0.6:
        if r.random() < 0.6:
            x.iif, x.iif_neg = [r.choice(["fs", "fd", "eth0"])], r.random() < 0.4
        else:
            x.oif, x.oif_neg = [r.choice(["fs", "fd", "eth0"])], r.random() < 0.4
    return x


def _body(g: G.Gen, below: list[str], ifaces: bool, n: int) -> list[tuple[str, G.Rule | None]]:
    """[(what, match)]: what is accept|drop|return|"jump X"|"goto X"."""
    r = g.r
    out = []
    for _ in range(n):
        k = r.random()
        if k < 0.5 or not below and k < 0.7:
            what = r.choice(["accept", "accept", "drop"])
        elif k < 0.72:
            what = "return"
        elif below:
            what = ("goto " if r.random() < 0.2 else "jump ") + r.choice(below)
        else:
            what = "accept"
        out.append((what, _cond(g, ifaces) if r.random() < (0.93 if what != "return" else 0.97) else None))
    return out


def _state(r: random.Random, fmt: str) -> str:
    if r.random() > 0.15:
        return ""
    return r.choice(["-m conntrack --ctstate NEW", "-m conntrack --ctstate NEW,RELATED", "-m conntrack --ctstate RELATED,ESTABLISHED"]
                    if fmt == "iptables" else ["ct state new", "ct state { new, related }", "ct state != established",
                                               "ct state established,related"])


def _ipt(chain: str, what: str, x, r: random.Random, icmp_ok=True) -> list[str]:
    verb, _, target = what.partition(" ")
    tail = f"-g {target}" if verb == "goto" else f"-j {target}" if verb == "jump" else f"-j {verb.upper()}"
    state = _state(r, "iptables")
    return [" ".join(w for w in (f"-A {chain}", " ".join(m), state, tail) if w)
            for m in (G._ipt_match(x, 4) if x else [[]])]


class _Sets:
    """Moves values of nft rule lines into named sets."""

    def __init__(self, r: random.Random):
        self.r, self.defs = r, []

    def _add(self, kind: str, body: str) -> str:
        name = f"s{len(self.defs)}"
        els = [e.strip() for e in body.strip("{} ").split(",") if e.strip()]
        if self.r.random() < 0.05:
            els = []
        flags = "    flags interval\n" if kind != "ifname" else ""
        lines = f"  set {name} {{\n    type {kind}\n{flags}"
        if els:
            lines += "    elements = { " + ",\n                 ".join(", ".join(els[i:i + 2]) for i in range(0, len(els), 2)) + " }\n"
        self.defs.append(lines + "  }")
        return f"@{name}"

    def line(self, text: str) -> str:
        def addr(m):
            return m[1] + self._add("ipv4_addr", m[2]) if self.r.random() < 0.5 and not _overlap(m[2]) else m[0]

        def port(m):
            return m[1] + self._add("inet_service", m[2]) if self.r.random() < 0.5 and not _overlap(m[2]) else m[0]

        text = re.sub(r"((?:ip [sd]addr) (?:!= )?)(\{[^}]*\}|[\d./-]+)", addr, text)
        text = re.sub(r"((?:tcp|udp) dport (?:!= )?)(\{[^}]*\}|[\d-]+)", port, text)
        return re.sub(r'((?:[io]ifname) (?:!= )?)("[^"]*")', lambda m: m[1] + self._add("ifname", m[2])
                      if self.r.random() < 0.3 else m[0], text)


def _overlap(body: str) -> bool:
    """nft refuses overlapping intervals in one set."""
    ivs = []
    for e in body.strip("{} ").split(","):
        e = e.strip()
        if "." in e:
            if "-" in e:
                a, b = e.split("-")
                ivs.append((int(ipaddress.ip_address(a)), int(ipaddress.ip_address(b))))
            else:
                n = ipaddress.ip_network(e, strict=False)
                ivs.append((int(n[0]), int(n[-1])))
        else:
            a, _, b = e.partition("-")
            ivs.append((int(a), int(b or a)))
    ivs.sort()
    return any(a[1] >= b[0] for a, b in zip(ivs, ivs[1:]))


def _nft(what: str, x, r: random.Random, rs: G.Ruleset, sets: _Sets) -> list[str]:
    out = []
    for m in (G._nft_match(x, 4, rs) if x else [""]):
        if re.search(r"\{", m) and any(_overlap(b) for b in re.findall(r"(?:[sd]addr|dport) (?:!= )?(\{[^}]*\})", m)):
            m = re.sub(r"\{ ([^,}]+),[^}]*\}", r"\1", m)   # one value instead: overlapping anonymous sets are refused
        if r.random() < 0.05:
            m += ' log prefix "x drop "'
        out.append(" ".join(w for w in (sets.line(m).strip(), _state(r, "nft"), r.choice(["", "counter"]), what) if w))
    return out


def _vmap(r: random.Random, below: list[str], sets: _Sets) -> str:
    def verdict():
        return r.choice(["accept", "drop", "return", "continue"] + [f"jump {b}" for b in below] * 2 + [f"goto {b}" for b in below])
    k = r.random()
    if k < 0.3:
        return "ct state vmap { established : accept, related : accept, invalid : drop }"
    if k < 0.65:
        ports = r.sample([22, 53, 80, 443, 8080, "1000-2000", "8000-8010"], 3)
        body, key, kind = [f"{p} : {verdict()}" for p in ports], f"{r.choice(['tcp', 'udp'])} dport", "inet_service"
    else:
        body = [f"{a} : {verdict()}" for a in r.sample(["10.1.0.0/17", "10.1.128.0/17", "10.2.0.0-10.2.1.9", "192.0.2.0/24"], 3)]
        key, kind = f"ip {r.choice(['s', 'd'])}addr", "ipv4_addr"
    if r.random() < 0.5:
        sets.defs.append(f"  map m{len(sets.defs)} {{\n    type {kind} : verdict\n    flags interval\n"
                         f"    elements = {{ {', '.join(body)} }}\n  }}")
        return f"{key} vmap @m{len(sets.defs) - 1}"
    return f"{key} vmap {{ {', '.join(body)} }}"


def gen_flow(seed: int, fmt: str, nat: bool = False) -> G.Ruleset:
    g = G.Gen(seed, 4)
    r = g.r
    rs = G.Ruleset(seed=seed, fmt=fmt, family=4, nat=nat, flavour="flow")
    rs.policy = "accept" if r.random() < 0.4 else "drop"
    rs.table = "ip" if fmt == "iptables" or r.random() < 0.5 else "inet"
    ifaces = r.random() < 0.4 and not nat
    m = Interfaces({"fs": list(G.IFACE_A), "fd": list(G.IFACE_B), "eth0": ["198.18.0.0/15"]} if ifaces else {})
    m.local = [f"{a}/32" for a in LOCAL] if nat else []
    bodies = {"FORWARD": _body(g, NAMES, ifaces, r.randint(3, 7))}
    for i, c in enumerate(NAMES):
        bodies[c] = _body(g, NAMES[i + 1:], ifaces, r.randint(1, 5))
    rs.rules = [x for x in (x for b in bodies.values() for _, x in b) if x]
    natr: list[tuple[str, str, G.NatRule]] = []   # (chain, verdict, match)
    if nat:
        for chain, count in (("DOCKER", r.randint(1, 4)), ("PREROUTING", r.randint(0, 2))):
            for _ in range(count):
                n = G._nat_rule(g, "dnat", fmt)
                n.dst = None if chain == "DOCKER" and r.random() < 0.8 else n.dst
                natr.append((chain, "return" if chain == "DOCKER" and r.random() < 0.25 else "dnat", n))
                rs.nat_rules.append(n)
        rs.nat_rules.append(G.NatRule("dnat", dst=[f"{a}/32" for a in LOCAL], proto=r.choice(["tcp", "udp"])))   # aims packets
    rs.needs_tracked_icmp = True
    if fmt == "iptables":
        lines = ["*filter", ":INPUT ACCEPT [0:0]", f":FORWARD {rs.policy.upper()} [0:0]", ":OUTPUT ACCEPT [0:0]"]
        lines += [f":{c} - [0:0]" for c in NAMES]
        lines += [ln for c, b in bodies.items() for what, x in b for ln in _ipt(c, what, x, r)] + ["COMMIT"]
        if nat:
            lines += ["*nat", ":PREROUTING ACCEPT [0:0]", ":POSTROUTING ACCEPT [0:0]", ":DOCKER - [0:0]",
                      "-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER"]
            for chain, what, n in natr:
                to = "-j RETURN" if what == "return" else "-j ACCEPT" if n.exempt else "-j DNAT --to-destination " + n.to + (
                    f":{n.to_port}" if n.to_port else "")
                lines += [f"-A {chain} " + " ".join(m_ + [to]) for m_ in G._ipt_match(_as_rule(n), 4)]
            lines.append("COMMIT")
        rs.text = "\n".join(lines) + "\n"
    else:
        sets = _Sets(r)
        chains = []
        for c in NAMES + ["FORWARD"]:
            chains.append(f"  chain {c} {{")
            if c == "FORWARD":
                chains.append(f"    type filter hook forward priority filter; policy {rs.policy};")
            body = [ln for what, x in bodies[c] for ln in _nft(what, x, r, rs, sets)]
            if r.random() < 0.5:
                body.insert(r.randrange(len(body) + 1), _vmap(r, NAMES[NAMES.index(c) + 1:] if c in NAMES else NAMES, sets))
            chains += ["    " + ln for ln in body] + ["  }"]
        if nat:
            nat_lines: dict[str, list[str]] = {"DOCKER": [], "PREROUTING": ["fib daddr type local jump DOCKER"]}
            for chain, what, n in natr:
                to = "return" if what == "return" else "accept" if n.exempt else (
                    f"dnat {'ip ' if rs.table == 'inet' else ''}to {n.to}" + (f":{n.to_port}" if n.to_port else ""))
                nat_lines[chain] += _nft(to, _as_rule(n), random.Random(1), rs, sets)
            for c, body in nat_lines.items():
                chains.append(f"  chain {c} {{")
                if c == "PREROUTING":
                    chains.append("    type nat hook prerouting priority dstnat; policy accept;")
                chains += ["    " + ln for ln in body] + ["  }"]
        rs.text = "\n".join([f"table {rs.table} filter {{"] + sets.defs + chains + ["}"]) + "\n"
    rs.interfaces = m if ifaces or nat else None
    return rs


def _as_rule(n: G.NatRule) -> G.Rule:
    return G.Rule(src=n.src, dst=n.dst, proto=n.proto, ports=n.ports, comment=n.comment,
                  icmp=[(n.icmp_type, None, None)] if n.icmp_type is not None else None)
