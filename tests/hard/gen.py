"""Seeded random generators for the hard tests (phase 3).

One abstract ruleset (list of ``Rule``) is rendered into each format by the small writers below. They are written
for the test only and share no code with RuleCheck's importers. ``abstract_eval`` is a tiny first-match evaluator of the
abstract ruleset, used only to triage a disagreement (it says which of RuleCheck / the oracle the generator's intent
agrees with).

Everything is deterministic from (format, seed, index).
"""

from __future__ import annotations

import ipaddress
import random
from dataclasses import dataclass, field

# --------------------------------------------------------------------------- abstract model


@dataclass(frozen=True)
class Rule:
    action: str                  # permit | deny
    src: ipaddress.IPv4Network | None   # None = any
    dst: ipaddress.IPv4Network | None
    proto: str                   # tcp | udp | icmp | any
    lo: int | None = None        # destination port range (tcp/udp)
    hi: int | None = None
    itype: int | None = None     # icmp type (None = any)
    icode: int | None = None     # icmp code (None = any), only with itype
    src_exc: ipaddress.IPv4Network | None = None  # source addresses removed from src (Junos `except`, Aerleon source-exclude)


@dataclass(frozen=True)
class Packet:
    src: str
    dst: str
    proto: str                   # tcp | udp | icmp
    port: int = 0                # tcp/udp destination port
    itype: int = 0
    icode: int = 0

    def v6(self) -> bool:
        return ":" in self.src

    def label(self) -> str:
        if self.proto == "icmp":
            return f"{self.src} -> {self.dst} icmp type {self.itype} code {self.icode}"
        return f"{self.src} -> {self.dst} {self.proto}/{self.port}"


@dataclass
class Profile:
    """What a target format can express (generation stays inside what the oracle models; F17, F22-F24, section 5)."""
    port_ranges: bool = True
    icmp_types: bool = True
    icmp_codes: bool = True
    any_proto: bool = True
    icmp_rules: bool = True
    exceptions: bool = False
    names_only: bool = False     # Aerleon: icmp types by name only
    split_pools: bool = False    # PAN-OS: sources in 10/8 (zone a), destinations in 172.16/12 (zone b)
    n_min: int = 5
    n_max: int = 40


PROFILES = {
    "cisco-ios": Profile(),
    "cisco-asa": Profile(icmp_codes=False),
    "junos": Profile(exceptions=True),
    "panos": Profile(icmp_rules=False, icmp_types=False, split_pools=True),
    "iptables": Profile(port_ranges=False, icmp_types=False, icmp_codes=False),
    "aerleon-cisco": Profile(names_only=True, exceptions=True),
    "aerleon-juniper": Profile(names_only=True, exceptions=True),
}

SRC_ANCHORS = ["10.1.0.0", "10.1.1.0", "10.1.2.128", "10.2.0.0", "10.1.0.64", "192.168.1.0", "172.16.5.0", "10.1.0.0"]
SRC_ANCHORS_SPLIT = ["10.1.0.0", "10.1.1.0", "10.1.2.128", "10.2.0.0", "10.1.0.64", "10.200.0.0", "10.1.0.0"]
DST_ANCHORS_SPLIT = ["172.16.0.0", "172.16.1.0", "172.17.2.128", "172.20.0.0", "172.16.0.64", "172.31.0.0", "172.16.0.0"]
OFFSETS = [0, 0, 1, 5, 63, 64, 127, 128, 255, 256, 257, 1000]
PLENS = [8, 12, 16, 16, 20, 24, 24, 24, 25, 26, 28, 30, 32, 32]
PORT_POOL = [22, 23, 25, 53, 80, 123, 161, 443, 1024, 3306, 8080, 8443]
ICMP_TYPES = [0, 3, 3, 4, 5, 8, 8, 9, 11, 12, 13, 14, 17, 30]


def _net(rng: random.Random, anchors: list[str]) -> ipaddress.IPv4Network:
    base = int(ipaddress.IPv4Address(rng.choice(anchors))) + rng.choice(OFFSETS)
    return ipaddress.IPv4Network((base, rng.choice(PLENS)), strict=False)


def gen_ruleset(rng: random.Random, prof: Profile) -> list[Rule]:
    n = rng.randint(prof.n_min, prof.n_max)
    rules = []
    for _ in range(n):
        sa = SRC_ANCHORS_SPLIT if prof.split_pools else SRC_ANCHORS
        da = DST_ANCHORS_SPLIT if prof.split_pools else SRC_ANCHORS
        src = None if rng.random() < 0.2 else _net(rng, sa)
        dst = None if rng.random() < 0.25 else _net(rng, da)
        p = rng.random()
        proto = "tcp" if p < 0.35 else "udp" if p < 0.58 else "icmp" if p < 0.73 else "any"
        if proto == "any" and not prof.any_proto:
            proto = "tcp"
        if proto == "icmp" and not prof.icmp_rules:
            proto = "any"
        lo = hi = it = ic = None
        if proto in ("tcp", "udp") and rng.random() < 0.6:
            r = rng.random()
            lo = rng.choice(PORT_POOL) if rng.random() < 0.7 else rng.randint(1, 65535)
            if prof.port_ranges and r < 0.45:
                hi = min(65535, lo + rng.choice([1, 2, 10, 100, 500, 5000]))
                if rng.random() < 0.1:
                    lo = 1
                elif rng.random() < 0.1:
                    hi = 65535
            else:
                hi = lo
        elif proto == "icmp" and prof.icmp_types and rng.random() < 0.65:
            it = rng.choice([t for t in ICMP_TYPES if not prof.names_only or t in (0, 3, 4, 5, 8, 9, 11, 12, 13, 14)])
            if prof.icmp_codes and rng.random() < 0.45:
                if prof.names_only:  # aclgen accepts codes only for these types, within these ranges
                    it = rng.choice([3, 5, 9, 11, 12])
                    ic = rng.choice({3: range(16), 5: range(4), 9: [0, 16], 11: [0, 1], 12: range(4)}[it])
                else:
                    ic = rng.randint(0, 4) if it in (3, 5, 11, 12) else rng.choice([0, 0, 1])
        exc = None
        if prof.exceptions and src is not None and src.prefixlen <= 28 and rng.random() < 0.15:
            exc = rng.choice(list(src.subnets(new_prefix=src.prefixlen + rng.randint(1, 3))))
        rules.append(Rule("permit" if rng.random() < 0.55 else "deny", src, dst, proto, lo, hi, it, ic, exc))
    return rules


def abstract_eval(rules: list[Rule], pk: Packet) -> str:
    """first match; returns 'permit' | 'deny' (implicit deny)"""
    s, d = ipaddress.ip_address(pk.src), ipaddress.ip_address(pk.dst)
    for r in rules:
        if r.src is not None and s not in r.src:
            continue
        if r.src_exc is not None and s in r.src_exc:
            continue
        if r.dst is not None and d not in r.dst:
            continue
        if r.proto != "any" and r.proto != pk.proto:
            continue
        if r.proto in ("tcp", "udp") and r.lo is not None and not (r.lo <= pk.port <= r.hi):
            continue
        if r.proto == "icmp" and r.itype is not None:
            if pk.itype != r.itype or (r.icode is not None and pk.icode != r.icode):
                continue
        return r.action
    return "deny"


# --------------------------------------------------------------------------- packets


def _edge_ip(rng: random.Random, net: ipaddress.IPv4Network | None, fallback: list[str]) -> str:
    if net is None:
        return str(ipaddress.IPv4Address(int(ipaddress.IPv4Address(rng.choice(fallback))) + rng.choice(OFFSETS)))
    lo, hi = int(net.network_address), int(net.broadcast_address)
    v = rng.choice([lo, hi, lo + 1, hi - 1, lo - 1, hi + 1, (lo + hi) // 2, lo])
    return str(ipaddress.IPv4Address(min(max(v, 1), 2 ** 32 - 2)))


def _clamp(ip: str, cidr: str) -> str:
    net = ipaddress.IPv4Network(cidr)
    v = int(ipaddress.IPv4Address(ip))
    if ipaddress.IPv4Address(v) in net:
        return ip
    return str(ipaddress.IPv4Address(int(net.network_address) + v % net.num_addresses))


def gen_packet(rng: random.Random, rules: list[Rule], prof: Profile, edge: bool = True) -> Packet:
    sa = SRC_ANCHORS_SPLIT if prof.split_pools else SRC_ANCHORS
    da = DST_ANCHORS_SPLIT if prof.split_pools else SRC_ANCHORS
    r = rng.choice(rules) if edge and rules else None
    src = _edge_ip(rng, r.src_exc if r and r.src_exc is not None and rng.random() < 0.5 else (r.src if r else None), sa)
    dst = _edge_ip(rng, r.dst if r else None, da)
    if prof.split_pools:  # keep inside the zone prefixes (10/8 behind ethernet1/1, 172.16/12 behind ethernet1/3)
        src, dst = _clamp(src, "10.0.0.0/8"), _clamp(dst, "172.16.0.0/12")
    proto = r.proto if r and r.proto != "any" else rng.choice(["tcp", "udp", "icmp"])
    if rng.random() < 0.08:
        proto = rng.choice(["tcp", "udp", "icmp"])
    if proto == "icmp":
        it = r.itype if r and r.itype is not None and rng.random() < 0.8 else rng.choice(ICMP_TYPES)
        if r and r.itype is not None and rng.random() < 0.15:
            it = max(0, min(255, it + rng.choice([-1, 1])))
        ic = r.icode if r and r.icode is not None and rng.random() < 0.7 else rng.choice([0, 0, 1, 2, 3, 4])
        if r and r.icode is not None and rng.random() < 0.2:
            ic = max(0, r.icode + rng.choice([-1, 1]))
        return Packet(src, dst, "icmp", itype=it, icode=ic)
    if r and r.lo is not None and r.proto in ("tcp", "udp"):
        port = rng.choice([r.lo, r.hi, r.lo - 1, r.hi + 1, r.lo + 1, r.hi - 1, (r.lo + r.hi) // 2])
    else:
        port = rng.choice(PORT_POOL + [rng.randint(1, 65535)])
    return Packet(src, dst, proto, port=min(max(port, 1), 65535))


def gen_packets(rng: random.Random, rules: list[Rule], prof: Profile, n: int) -> list[Packet]:
    out = [gen_packet(rng, rules, prof, edge=True) for _ in range(int(n * 0.75))]
    out += [gen_packet(rng, rules, prof, edge=False) for _ in range(n - len(out))]
    return out


def gen_v6_packets(rng: random.Random, n: int = 3) -> list[Packet]:
    out = []
    for _ in range(n):
        proto = rng.choice(["tcp", "udp", "icmp"])
        a = f"2001:db8::{rng.randint(1, 255):x}"
        b = f"2001:db8:1::{rng.randint(1, 255):x}"
        out.append(Packet(a, b, proto, port=rng.choice(PORT_POOL), itype=rng.choice([128, 129, 1, 2]), icode=0)
                   if proto != "icmp" else Packet(a, b, "icmp", itype=rng.choice([128, 129, 1, 2, 135]), icode=0))
    return out


# --------------------------------------------------------------------------- renderers: Cisco IOS / ASA


def _wild(n: ipaddress.IPv4Network) -> str:
    return str(n.hostmask)


def _ios_addr(n) -> str:
    if n is None:
        return "any"
    if n.prefixlen == 32:
        return f"host {n.network_address}"
    return f"{n.network_address} {n.hostmask}"


def _asa_addr(n) -> str:
    if n is None:
        return "any4"
    if n.prefixlen == 32:
        return f"host {n.network_address}"
    return f"{n.network_address} {n.netmask}"


def _port_clause(r: Rule) -> str:
    if r.lo is None:
        return ""
    if r.lo == r.hi:
        return f" eq {r.lo}"
    if r.hi == 65535:
        return f" gt {r.lo - 1}"
    if r.lo == 1:
        return f" lt {r.hi + 1}"
    return f" range {r.lo} {r.hi}"


def render_ios(rules: list[Rule], name: str) -> str:
    out = [f"ip access-list extended {name}"]
    for r in rules:
        proto = "ip" if r.proto == "any" else r.proto
        tail = _port_clause(r) if r.proto in ("tcp", "udp") else ""
        if r.proto == "icmp" and r.itype is not None:
            tail = f" {r.itype}" + (f" {r.icode}" if r.icode is not None else "")
        out.append(f" {r.action} {proto} {_ios_addr(r.src)} {_ios_addr(r.dst)}{tail}")
    return "\n".join(out) + "\n"


def render_asa(rules: list[Rule], name: str) -> str:
    out = []
    for r in rules:
        proto = "ip" if r.proto == "any" else r.proto
        tail = _port_clause(r) if r.proto in ("tcp", "udp") else ""
        if r.proto == "icmp" and r.itype is not None:
            tail = f" {r.itype}"
        out.append(f"access-list {name} extended {r.action} {proto} {_asa_addr(r.src)} {_asa_addr(r.dst)}{tail}")
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- renderers: Junos


def _junos_ports(r: Rule) -> str:
    return str(r.lo) if r.lo == r.hi else f"{r.lo}-{r.hi}"


def render_junos_filter(rules: list[Rule], name: str, rng: random.Random | None = None) -> str:
    out = [f"        filter {name} {{"]
    for i, r in enumerate(rules, 1):
        out.append(f"            term t{i} {{")
        body = []
        if r.src is not None:
            body.append(f"source-address {{ {r.src}; {str(r.src_exc) + ' except; ' if r.src_exc else ''}}}")
        if r.dst is not None:
            body.append(f"destination-address {{ {r.dst}; }}")
        if r.proto != "any":
            body.append(f"protocol {r.proto};")
        if r.proto in ("tcp", "udp") and r.lo is not None:
            body.append(f"destination-port {_junos_ports(r)};")
        if r.proto == "icmp" and r.itype is not None:
            body.append(f"icmp-type {r.itype};")
            if r.icode is not None:
                body.append(f"icmp-code {r.icode};")
        if body:
            out.append("                from {")
            out += [f"                    {b}" for b in body]
            out.append("                }")
        act = "accept" if r.action == "permit" else ("discard" if i % 2 else "reject")
        out.append(f"                then {act};")
        out.append("            }")
    out.append("        }")
    return "\n".join(out) + "\n"


def render_junos(filters: list[tuple[str, list[Rule]]], host: str = "j1") -> str:
    body = "".join(render_junos_filter(rs, n) for n, rs in filters)
    return f"system {{\n    host-name {host};\n}}\nfirewall {{\n    family inet {{\n{body}    }}\n}}\n"


# --------------------------------------------------------------------------- renderers: PAN-OS (set form)

PAN_IFACES = {"ethernet1/1": ["10.0.0.0/8"], "ethernet1/3": ["172.16.0.0/12"]}


def render_panos(rules: list[Rule], host: str) -> str:
    L = [f"set deviceconfig system hostname {host}",
         "set network interface ethernet ethernet1/1 layer3 ip 10.254.0.1/24",
         "set network interface ethernet ethernet1/3 layer3 ip 172.31.254.1/24",
         "set network virtual-router default interface [ ethernet1/1 ethernet1/3 ]",
         "set zone a network layer3 ethernet1/1",
         "set zone b network layer3 ethernet1/3"]
    svc: dict[tuple, str] = {}
    for r in rules:
        if r.proto in ("tcp", "udp"):
            lo, hi = (r.lo, r.hi) if r.lo is not None else (1, 65535)
            key = (r.proto, lo, hi)
            if key not in svc:
                svc[key] = f"S{len(svc) + 1}"
                port = str(lo) if lo == hi else f"{lo}-{hi}"
                L.append(f"set service {svc[key]} protocol {r.proto} port {port}")
    for i, r in enumerate(rules, 1):
        n = f"r{i}"
        L += [f"set rulebase security rules {n} from a", f"set rulebase security rules {n} to b",
              f"set rulebase security rules {n} source {r.src if r.src is not None else 'any'}",
              f"set rulebase security rules {n} destination {r.dst if r.dst is not None else 'any'}",
              f"set rulebase security rules {n} application any"]
        if r.proto == "any":
            L.append(f"set rulebase security rules {n} service any")
        else:  # icmp rules are not generated for PAN-OS (profile.icmp via App-ID is outside the model)
            lo, hi = (r.lo, r.hi) if r.lo is not None else (1, 65535)
            L.append(f"set rulebase security rules {n} service {svc[(r.proto, lo, hi)]}")
        L.append(f"set rulebase security rules {n} action {'allow' if r.action == 'permit' else ('deny' if i % 2 else 'drop')}")
    return "\n".join(L) + "\n"


# --------------------------------------------------------------------------- renderers: iptables


def render_iptables(rules: list[Rule]) -> str:
    L = ["*filter", ":INPUT ACCEPT [0:0]", ":FORWARD DROP [0:0]", ":OUTPUT ACCEPT [0:0]"]
    for r in rules:
        a = ["-A FORWARD"]
        if r.src is not None:
            a.append(f"-s {r.src}")
        if r.dst is not None:
            a.append(f"-d {r.dst}")
        if r.proto != "any":
            a.append(f"-p {r.proto}")
            if r.proto in ("tcp", "udp") and r.lo is not None:
                # `-m udp --dport` is the form iptables-save prints, but Batfish drops it (finding B1), so udp is
                # written as `-p udp --dport N`, which iptables-restore accepts and Batfish reads
                a.append(f"-m tcp --dport {r.lo}" if r.proto == "tcp" else f"--dport {r.lo}")
        a.append("-j ACCEPT" if r.action == "permit" else "-j DROP")
        L.append(" ".join(a))
    L.append("COMMIT")
    return "\n".join(L) + "\n"


def iptables_host_json(host: str) -> str:
    import json
    return json.dumps({"hostname": host, "iptablesFile": f"iptables/{host}.iptables",
                       "hostInterfaces": {"eth0": {"name": "eth0", "prefix": "10.254.254.1/24"}}})


# --------------------------------------------------------------------------- renderers: Aerleon YAML

CISCO_ICMP = {0: "echo-reply", 3: "unreachable", 4: "source-quench", 5: "redirect", 8: "echo-request",
              9: "router-advertisement", 10: "router-solicitation", 11: "time-exceeded", 12: "parameter-problem",
              13: "timestamp-request", 14: "timestamp-reply", 15: "information-request", 16: "information-reply",
              17: "mask-request", 18: "mask-reply"}


def _net_name(n: ipaddress.IPv4Network) -> str:
    return "N_" + str(n.network_address).replace(".", "_") + "_" + str(n.prefixlen)


def aerleon_defs(all_rules: list[list[Rule]]) -> str:
    nets, svcs = {}, {}
    for rules in all_rules:
        for r in rules:
            for n in (r.src, r.dst):
                if n is not None:
                    nets[_net_name(n)] = str(n)
            if r.src_exc is not None:
                nets[_net_name(r.src_exc)] = str(r.src_exc)
            if r.proto in ("tcp", "udp") and r.lo is not None:
                svcs[_svc_name(r)] = (r.proto, r.lo, r.hi)
    L = ["networks:"]
    for k, v in sorted(nets.items()):
        L += [f"  {k}:", "    values:", f"      - address: {v}"]
    L.append("services:")
    for k, (p, lo, hi) in sorted(svcs.items()):
        L += [f"  {k}:", f"    - port: {lo if lo == hi else f'{lo}-{hi}'}", f"      protocol: {p}"]
    return "\n".join(L) + "\n"


def _svc_name(r: Rule) -> str:
    return f"{r.proto.upper()}_{r.lo}_{r.hi}"


def render_aerleon(rules: list[Rule], name: str, targets: dict[str, str]) -> str:
    L = ["filters:", "  - header:", "      targets:"]
    L += [f"        {t}: {opt}" for t, opt in targets.items()]
    L.append("    terms:")
    for i, r in enumerate(rules, 1):
        L.append(f"      - name: t{i}")
        if r.src is not None:
            L.append(f"        source-address: {_net_name(r.src)}")
        if r.src_exc is not None:
            L.append(f"        source-exclude: {_net_name(r.src_exc)}")
        if r.dst is not None:
            L.append(f"        destination-address: {_net_name(r.dst)}")
        if r.proto != "any":
            L.append(f"        protocol: {r.proto}")
        if r.proto in ("tcp", "udp") and r.lo is not None:
            L.append(f"        destination-port: {_svc_name(r)}")
        if r.proto == "icmp" and r.itype is not None:
            L.append(f"        icmp-type: {CISCO_ICMP[r.itype]}")
            if r.icode is not None:
                L.append(f"        icmp-code: {r.icode}")
        L.append(f"        action: {'accept' if r.action == 'permit' else 'deny'}")
    return "\n".join(L) + "\n"
