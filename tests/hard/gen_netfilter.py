"""Seeded random iptables-save / nft ruleset and packet generator for the kernel-truth suite.

Own writers (nothing from rulecheck): one abstract ruleset is rendered to iptables-save (or ip6tables-save)
text or to nft text. The same text goes to the Linux kernel (iptables-restore / nft -f) and to RuleCheck's
importers, so any disagreement is a RuleCheck bug, a generator bug, a harness bug or kernel semantics RuleCheck
does not model.

Only the Python standard library.  ``gen_ruleset(seed, fmt, nat=False, family=4)`` is deterministic.
"""

from __future__ import annotations

import ipaddress
import random
import zlib
from dataclasses import dataclass, field

WORDS = ["web", "db", "dns", "ssh", "mail", "ntp", "mon", "bkp", "app", "cache", "ldap", "vpn", "log", "ci", "api"]

# address pools: a handful of prefixes so that rules overlap often
POOL4 = ["10.1.0.0/16", "10.1.128.0/17", "10.2.0.0/16", "10.2.64.0/18", "192.0.2.0/24", "198.51.100.0/24",
         "203.0.113.0/24", "172.16.0.0/20"]
POOL6 = ["2001:db8:1::/48", "2001:db8:2::/48", "2001:db8:1:5::/64", "fd12:3456::/32"]
LEN4 = [8, 12, 16, 20, 22, 24, 25, 26, 27, 28, 29, 30, 31, 32, 32, 32]
LEN6 = [32, 48, 56, 64, 64, 80, 96, 112, 120, 126, 127, 128, 128]
PORTS_COMMON = [20, 21, 22, 23, 25, 53, 80, 110, 123, 143, 161, 389, 443, 445, 993, 1024, 3306, 5432, 8000, 8080, 8443]
ICMP4_TYPES = [0, 3, 4, 5, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18]
ICMP4_ERR = (3, 4, 5, 11, 12)           # conntrack treats these as errors that need a matching connection
ICMP4_TRACKED = (8, 13, 15, 17)         # request types conntrack tracks (and NATs)
ICMP6_TYPES = [1, 2, 3, 4, 128, 129, 133, 134, 135, 136]
IFACE_A = ["10.1.0.0/16", "172.16.0.0/20", "192.0.2.0/24"]          # routed via fs (source side)
IFACE_B = ["10.2.0.0/16", "198.51.100.0/24", "203.0.113.0/24"]      # routed via fd (destination side)
NFT_CODE_NAMES = {0: "net-unreachable", 1: "host-unreachable", 2: "prot-unreachable", 3: "port-unreachable", 4: "frag-needed"}
IPT_ICMP_NAMES = {(3, 0): "network-unreachable", (3, 1): "host-unreachable", (3, 2): "protocol-unreachable",
                  (3, 3): "port-unreachable", (3, 4): "fragmentation-needed", (11, 0): "ttl-zero-during-transit",
                  (11, 1): "ttl-zero-during-reassembly", (8, 0): "echo-request", (0, 0): "echo-reply",
                  (13, 0): "timestamp-request", (14, 0): "timestamp-reply", (5, 0): "network-redirect"}
IPT_ICMP_TYPE_NAMES = {3: "destination-unreachable", 11: "time-exceeded", 12: "parameter-problem", 5: "redirect",
                       4: "source-quench", 9: "router-advertisement", 10: "router-solicitation"}
NFT_ICMP_NAMES = {0: "echo-reply", 3: "destination-unreachable", 4: "source-quench", 5: "redirect",
                  8: "echo-request", 11: "time-exceeded", 12: "parameter-problem", 13: "timestamp-request",
                  14: "timestamp-reply", 15: "info-request", 16: "info-reply", 17: "address-mask-request",
                  18: "address-mask-reply", 9: "router-advertisement", 10: "router-solicitation"}
NFT_ICMP6_NAMES = {1: "destination-unreachable", 2: "packet-too-big", 3: "time-exceeded", 4: "parameter-problem",
                   128: "echo-request", 129: "echo-reply", 133: "nd-router-solicit", 134: "nd-router-advert",
                   135: "nd-neighbor-solicit", 136: "nd-neighbor-advert"}

# rule features the generator may add that RuleCheck does not model (it must say "unknown", never guess)
UNMODELLED_IPT = [["-m", "mark", "--mark", "0x5"], ["-m", "tos", "--tos", "0x10"],
                  ["-m", "iprange", "--src-range", "10.1.0.5-10.1.0.200"], ["-m", "length", "--length", "40:60"]]
UNMODELLED_NFT = ["meta mark 0x5", "ip dscp cs4", "ip length 40-60", "tcp flags syn", "tcp sport 1-1023",
                  "meta length 70-120"]


@dataclass
class Packet:
    src: str
    dst: str
    proto: str                  # tcp | udp | icmp | icmpv6
    sport: int = 0
    dport: int = 0              # tcp/udp destination port
    itype: int = 0              # icmp
    icode: int = 0
    plen: int = 0               # extra payload bytes

    @property
    def v6(self) -> bool:
        return ":" in self.src

    def key(self) -> int:
        return self.itype * 256 + self.icode if self.proto.startswith("icmp") else self.dport

    def label(self) -> str:
        if self.proto.startswith("icmp"):
            return f"{self.src} -> {self.dst} {self.proto} type {self.itype} code {self.icode}"
        return f"{self.src}:{self.sport} -> {self.dst}:{self.dport} {self.proto}"

    def to_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class Rule:
    src: list[str] | None = None
    src_neg: bool = False
    dst: list[str] | None = None
    dst_neg: bool = False
    proto: str | None = None            # tcp | udp | icmp | None (any)
    ports: list[tuple[int, int]] | None = None
    icmp: list[tuple[int, int | None, int | None]] | None = None   # (type, code_lo, code_hi) None = all codes
    action: str = "accept"              # accept | drop | reject
    state: str | None = None            # new | established | invalid | dnat | newest
    unmodelled: int | None = None       # index into UNMODELLED_*
    jump: str | None = None
    ret: bool = False                   # return from a user chain
    cond_jump: bool = False             # jump with a condition (RuleCheck: unknown)
    comment: str = ""
    iif: list[str] | None = None        # interface names / patterns (flavour "iface")
    iif_neg: bool = False
    oif: list[str] | None = None
    oif_neg: bool = False
    nfproto: str | None = None          # nft inet tables: meta nfproto ipv4|ipv6
    numeric_proto: bool = False         # iptables -p 6 / 17 / 1
    log: bool = False                   # non-terminating LOG


@dataclass
class NatRule:
    kind: str                           # dnat | snat
    src: list[str] | None = None
    dst: list[str] | None = None
    proto: str | None = None
    ports: list[tuple[int, int]] | None = None
    icmp_type: int | None = None
    to: str | None = None               # None for masquerade / exempt
    to_port: int | None = None
    masq: bool = False
    exempt: bool = False
    comment: str = ""


@dataclass
class Ruleset:
    seed: int
    fmt: str                            # iptables | nft
    family: int                         # 4 | 6
    nat: bool
    text: str = ""
    rules: list[Rule] = field(default_factory=list)
    chains: dict[str, list[Rule]] = field(default_factory=dict)
    nat_rules: list[NatRule] = field(default_factory=list)
    policy: str = "drop"
    table: str = "inet"                 # nft table family
    needs_tracked_icmp: bool = False    # packets must use conntrack-tracked ICMP types
    interfaces: dict | None = None      # RuleCheck-interfaces map (flavour "iface")
    comma: bool = False                 # iptables: -s a,b lists in one rule
    flavour: str = ""

    def to_dict(self) -> dict:
        return {"seed": self.seed, "fmt": self.fmt, "family": self.family, "nat": self.nat, "flavour": self.flavour,
                "text": self.text}


# ----------------------------------------------------------------------------------------- generator


class Gen:
    def __init__(self, seed: int, family: int = 4):
        self.r = random.Random(seed)
        self.fam = family
        self.pool = [ipaddress.ip_network(p) for p in (POOL4 if family == 4 else POOL6)]

    # addresses -------------------------------------------------------------------------------
    def addr(self) -> ipaddress._BaseAddress:
        net = self.r.choice(self.pool)
        # keep to the first 4 /24 (or /120) so different rules keep hitting the same addresses
        span = min(net.num_addresses, 1024 if self.r.random() < 0.85 else net.num_addresses)
        return net[self.r.randrange(span)]

    def cidr(self) -> str:
        k = self.r.random()
        if k < 0.03:
            return "0.0.0.0/0" if self.fam == 4 else "::/0"
        a = self.addr()
        plen = self.r.choice(LEN4 if self.fam == 4 else LEN6)
        if k < 0.045 and plen < (32 if self.fam == 4 else 128):
            return f"{a}/{plen}"          # host bits set: iptables / nft mask it
        net = ipaddress.ip_network((a, plen), strict=False)
        return str(net) if net.prefixlen < net.max_prefixlen or self.r.random() < 0.5 else str(a)

    def cidrs(self, allow_set=True) -> list[str]:
        n = 1 if not allow_set or self.r.random() < 0.7 else self.r.randint(2, 3)
        return [self.cidr() for _ in range(n)]

    def port_ranges(self) -> list[tuple[int, int]]:
        out = []
        for _ in range(1 if self.r.random() < 0.6 else self.r.randint(2, 4)):
            if self.r.random() < 0.5:
                p = self.r.choice(PORTS_COMMON) if self.r.random() < 0.7 else self.r.randint(1, 65535)
                if self.r.random() < 0.02:
                    p = self.r.choice([0, 65535, 65535])
                out.append((p, p))
            else:
                lo = self.r.choice(PORTS_COMMON) if self.r.random() < 0.5 else self.r.randint(1, 65000)
                if self.r.random() < 0.015:
                    lo = 0
                out.append((lo, min(65535, lo + self.r.choice([1, 2, 10, 100, 1000]))))
        return out

    def icmp_spec(self, tracked_only=False):
        types = ICMP4_TRACKED if tracked_only else (ICMP4_TYPES if self.fam == 4 else ICMP6_TYPES)
        out = []
        for _ in range(1 if self.r.random() < 0.7 else self.r.randint(2, 3)):
            t = self.r.choice(types)
            k = self.r.random()
            if k < 0.5:
                out.append((t, None, None))
            elif k < 0.8:
                c = self.r.randint(0, 4)
                out.append((t, c, c))
            else:
                lo = self.r.randint(0, 3)
                out.append((t, lo, lo + self.r.randint(1, 3)))
        return out

    # rules -----------------------------------------------------------------------------------
    def rule(self, kinds=("plain",), nat=False) -> Rule:
        r = self.r
        x = Rule(comment=r.choice(WORDS) + str(r.randint(1, 99)))
        if r.random() < 0.6:
            x.src = self.cidrs()
            x.src_neg = len(x.src) == 1 and r.random() < 0.08 and not x.src[0].endswith("/0")
        if r.random() < 0.6:
            x.dst = self.cidrs()
            x.dst_neg = len(x.dst) == 1 and r.random() < 0.08 and not x.dst[0].endswith("/0")
        k = r.random()
        x.proto = "tcp" if k < 0.34 else "udp" if k < 0.58 else "icmp" if k < 0.80 else None
        if x.proto in ("tcp", "udp") and r.random() < 0.8:
            x.ports = self.port_ranges()
        if x.proto == "icmp" and r.random() < 0.8:
            x.icmp = self.icmp_spec()
        x.action = r.choices(["accept", "drop", "reject"], [60, 30, 10])[0]
        if r.random() < 0.15:
            x.numeric_proto = True
        if r.random() < 0.06:
            own = "ipv4" if self.fam == 4 else "ipv6"
            other = "ipv6" if self.fam == 4 else "ipv4"
            x.nfproto = own if (x.src or x.dst or x.proto) else r.choice([own, own, other])
        return x

    def user_chain_rules(self, name: str, n: int) -> list[Rule]:
        return [self.rule() for _ in range(n)]


def gen_ruleset(seed: int, fmt: str, nat: bool = False, family: int = 4, new_icmp: bool = False) -> Ruleset:
    """new_icmp: probe for the `ct state new` vs untrackable-ICMP gap (the ICMP types are NOT restricted)."""
    g = Gen(seed, family)
    r = g.r
    rs = Ruleset(seed=seed, fmt=fmt, family=family, nat=nat)
    rs.policy = "drop" if r.random() < 0.97 else "accept"
    rs.table = "ip" if family == 4 else "ip6"
    if fmt == "nft" and r.random() < 0.5:
        rs.table = "inet"
    n = r.choice([3, 5, 8, 10, 12, 15, 20, 25])
    rs.flavour = r.choice(["plain", "plain", "plain", "state", "chains", "mixed", "unmodelled", "iface", "iface", "comma", "log"])
    if family == 6 and rs.flavour in ("iface", "comma"):
        rs.flavour = "plain"      # RuleCheck's interface model is IPv4-only
    if nat:
        rs.flavour = r.choice(["plain", "state", "plain", "log"])
    if rs.flavour == "iface":
        rs.interfaces = {"fs": list(IFACE_A), "fd": list(IFACE_B), "eth0": ["198.18.0.0/15"], "lo": ["127.0.0.0/8"]}
    if rs.flavour == "comma" and fmt == "iptables":
        rs.comma = True
    rules: list[Rule] = []
    if rs.flavour in ("state", "mixed") or r.random() < 0.3:
        rules.append(Rule(state="established", action="accept", comment="return"))
    for _ in range(n):
        x = g.rule()
        k = r.random()
        if rs.flavour in ("state", "mixed") and k < 0.2:
            x.state = r.choice(["new", "new", "established"])
        if rs.flavour in ("state", "mixed") and 0.2 <= k < 0.25 and family == 4:
            x.state = "invalid"
            x.action = "drop"
            rs.needs_tracked_icmp = True
        if rs.flavour in ("state", "mixed") and 0.25 <= k < 0.3 and nat:
            x.state = "dnat"
        if rs.flavour in ("unmodelled", "mixed") and k > 0.9:
            x.unmodelled = r.randrange(len(UNMODELLED_IPT if fmt == "iptables" else UNMODELLED_NFT))
            if fmt == "nft" and UNMODELLED_NFT[x.unmodelled].startswith("tcp") and x.proto not in (None, "tcp"):
                x.unmodelled = 0
        if rs.flavour == "iface":
            names = ["fs", "fd", "fs", "fd", "fs", "fd", "eth0", "lo", "f+" if fmt == "iptables" else "f*"]
            if r.random() < 0.5:
                x.iif, x.iif_neg = [r.choice(names)], r.random() < 0.2
            if r.random() < 0.5:
                x.oif, x.oif_neg = [r.choice(names)], r.random() < 0.2
            if fmt == "nft" and r.random() < 0.2 and x.iif:
                x.iif = list(dict.fromkeys(x.iif + [r.choice(names)]))
        if rs.flavour == "log" and k > 0.8:
            x.log = True
            x.action = "accept"
        rules.append(x)
    if rs.flavour in ("chains", "mixed") and rs.interfaces is None and r.random() < 0.3:
        rs.interfaces = {"fs": list(IFACE_A), "fd": list(IFACE_B), "eth0": ["198.18.0.0/15"], "lo": ["127.0.0.0/8"]}
    if rs.flavour in ("chains", "mixed"):
        for ci in range(r.randint(1, 2)):
            name = f"UC{ci + 1}"
            body = g.user_chain_rules(name, r.randint(1, 5))
            if r.random() < 0.25:
                body.insert(r.randrange(len(body) + 1), Rule(ret=True, comment="back"))
            rs.chains[name] = body
            at = r.randrange(len(rules) + 1)
            rules.insert(at, Rule(jump=name))
            if fmt == "nft" and r.random() < 0.3 and rs.interfaces is not None:
                rules.insert(r.randrange(len(rules) + 1), Rule(jump=name, iif=["fs"], oif=[r.choice(["fd", "eth0"])] if r.random() < 0.5 else None))
            if r.random() < 0.15:  # a jump with a condition: RuleCheck says unknown
                c = g.rule()
                c.jump, c.cond_jump, c.action = name, True, "accept"
                c.proto, c.ports, c.icmp = None, None, None
                rules.insert(r.randrange(len(rules) + 1), c)
    if r.random() < 0.15:
        rules.append(Rule(action="drop", comment="catch-all"))
    if new_icmp:
        x = g.rule()
        x.proto, x.ports, x.icmp, x.state, x.action = None, None, None, "new", "accept"
        x.src = x.src if r.random() < 0.5 else None
        rules.insert(r.randrange(len(rules) + 1), x)
    rs.rules = rules
    allr = rules + [x for b in rs.chains.values() for x in b]
    rs.needs_tracked_icmp = (rs.needs_tracked_icmp or any(x.state in ("new", "invalid") for x in allr)) and not new_icmp
    if nat:
        for _ in range(r.randint(1, 5)):
            rs.nat_rules.append(_nat_rule(g, "dnat", fmt))
        for _ in range(r.randint(0, 3)):
            rs.nat_rules.append(_nat_rule(g, "snat", fmt))
        r.shuffle(rs.nat_rules)
        # let some DNAT targets through the filter, so the translated packet is seen on the far side
        for nr in rs.nat_rules:
            if nr.kind == "dnat" and nr.to and r.random() < 0.7:
                allow = Rule(dst=[nr.to + ("/32" if family == 4 else "/128")], proto=nr.proto if nr.proto != "icmp" else None,
                             ports=[(nr.to_port, nr.to_port)] if nr.to_port and r.random() < 0.8 else None,
                             action=r.choice(["accept", "accept", "drop"]), comment="tgt" + str(r.randint(1, 99)))
                rs.rules.insert(r.randrange(len(rs.rules) + 1), allow)
    rs.text = render_iptables(rs) if fmt == "iptables" else render_nft(rs)
    return rs


def _nat_rule(g: Gen, kind: str, fmt: str) -> NatRule:
    r = g.r
    n = NatRule(kind=kind, comment=r.choice(WORDS) + str(r.randint(1, 99)))
    x = g.rule()
    n.src = x.src if r.random() < 0.7 else None
    n.dst = x.dst if r.random() < 0.8 else None
    n.proto = r.choices(["tcp", "udp", "icmp", None], [45, 25, 15, 15])[0]
    if n.proto in ("tcp", "udp") and r.random() < 0.7:
        n.ports = g.port_ranges()
    if n.proto == "icmp" and r.random() < 0.5:
        n.icmp_type = r.choice(ICMP4_TRACKED if g.fam == 4 else (128,))
    if r.random() < 0.08:
        n.exempt = True
        return n
    if kind == "snat" and r.random() < 0.25:
        n.masq = True
        return n
    n.to = str(g.addr())
    if kind == "dnat" and n.proto in ("tcp", "udp") and r.random() < 0.6:
        n.to_port = r.choice(PORTS_COMMON)
    return n


# ----------------------------------------------------------------------------------------- iptables


def _ipt_name(t: int) -> str:
    return str(t)


def _h(*parts) -> int:
    """Stable (not PYTHONHASHSEED-dependent) small hash, so a seed always renders the same text."""
    return zlib.crc32(repr(parts).encode()) & 0xffff


def _ipt_icmp_args(t, lo, hi, fam, r):
    opt = "--icmp-type" if fam == 4 else "--icmpv6-type"
    mod = "icmp" if fam == 4 else "icmp6"
    out = []
    if lo is None:
        names = IPT_ICMP_TYPE_NAMES if fam == 4 else {}
        out.append(["-m", mod, opt, names[t] if (t in names and r.random() < 0.4) else str(t)])
    else:
        for c in range(lo, hi + 1):
            nm = IPT_ICMP_NAMES.get((t, c)) if fam == 4 else None
            out.append(["-m", mod, opt, nm if (nm and r.random() < 0.4) else f"{t}/{c}"])
    return out


def _ipt_match(x, fam: int, comma: bool = False) -> list[list[str]]:
    """One iptables match per combination of src/dst CIDR and ICMP spec (iptables has no sets)."""
    r = random.Random(_h(tuple(x.src or ()), tuple(x.dst or ()), x.proto, x.comment))
    srcs = x.src if x.src else [None]
    dsts = x.dst if x.dst else [None]
    if comma:   # -s a,b in one rule (iptables-restore accepts it)
        if not (x.src_neg or x.dst_neg):
            srcs = [",".join(x.src)] if x.src else srcs
            dsts = [",".join(x.dst)] if x.dst else dsts
    l4s: list[list[str]] = [[]]
    proto = x.proto
    ptab = {"icmp": "icmp" if fam == 4 else "ipv6-icmp"}
    pname = ptab.get(proto, proto)
    if x.numeric_proto and proto and fam == 4:
        pname = {"tcp": "6", "udp": "17", "icmp": "1"}[proto]
    pa = [] if proto is None else ["-p", pname]
    if proto in ("tcp", "udp") and x.ports:
        if len(x.ports) == 1:
            lo, hi = x.ports[0]
            l4s = [["-m", proto, "--dport", str(lo) if lo == hi else f"{lo}:{hi}"]]
        else:
            l4s = [["-m", "multiport", "--dports", ",".join(str(lo) if lo == hi else f"{lo}:{hi}" for lo, hi in x.ports)]]
    elif proto == "icmp" and x.icmp:
        l4s = []
        for t, lo, hi in x.icmp:
            l4s += _ipt_icmp_args(t, lo, hi, fam, r)
    ifc: list[str] = []
    if x.iif:
        ifc += (["!"] if x.iif_neg else []) + ["-i", x.iif[0]]
    if x.oif:
        ifc += (["!"] if x.oif_neg else []) + ["-o", x.oif[0]]
    out = []
    for s_ in srcs:
        for d in dsts:
            for l4 in l4s:
                a: list[str] = list(ifc)
                if s_:
                    a += (["!"] if x.src_neg else []) + ["-s", s_]
                if d:
                    a += (["!"] if x.dst_neg else []) + ["-d", d]
                out.append(a + pa + l4)
    return out


def _ipt_state(state: str, r: random.Random | None = None) -> list[str]:
    r = r or random.Random(0)
    if state == "established":
        return r.choice([["-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED"], ["-m", "state", "--state", "ESTABLISHED"],
                         ["-m", "conntrack", "--ctstate", "ESTABLISHED"]])
    if state == "new":
        return r.choice([["-m", "conntrack", "--ctstate", "NEW"], ["-m", "state", "--state", "NEW"],
                         ["-m", "conntrack", "--ctstate", "NEW,ESTABLISHED"], ["-m", "state", "--state", "NEW,RELATED"]])
    if state == "invalid":
        return ["-m", "conntrack", "--ctstate", "INVALID"]
    if state == "dnat":
        return ["-m", "conntrack", "--ctstate", "DNAT"]
    return []


def _ipt_lines(x: Rule, chain: str, fam: int, rs: Ruleset) -> list[str]:
    if x.log:
        return [" ".join([f"-A {chain}"] + m + ["-j", "LOG", "--log-prefix", '"RuleCheck "']) for m in _ipt_match(x, fam)]
    tgt = {"accept": ["-j", "ACCEPT"], "drop": ["-j", "DROP"],
           "reject": ["-j", "REJECT", "--reject-with", "icmp-port-unreachable" if fam == 4 else "icmp6-port-unreachable"]}
    if x.ret:
        return [f"-A {chain} -j RETURN"]
    if x.jump and not x.cond_jump and not (x.iif or x.oif):
        return [f"-A {chain} -j {x.jump}"]
    if x.jump:
        out = []
        for m in _ipt_match(x, fam):
            out.append(" ".join([f"-A {chain}"] + m + ["-j", x.jump]))
        return out
    extra = []
    if x.state:
        extra += _ipt_state(x.state, random.Random(_h(x.comment)))
    if x.unmodelled is not None:
        u = UNMODELLED_IPT[x.unmodelled]
        if fam == 6 and "iprange" in u:   # ip6tables only takes IPv6 ranges
            u = ["-m", "iprange", "--src-range", "fd12:3456::5-fd12:3456::200"]
        extra += u
    out = []
    for m in _ipt_match(x, fam, rs.comma):
        # order as iptables-save prints: -s -d -p modules ... comment target
        toks = [f"-A {chain}"] + m + extra + ["-m", "comment", "--comment", x.comment] + tgt[x.action]
        if x.action == "reject" and x.proto == "tcp" and fam == 4 and x.comment.endswith("7"):
            toks = toks[:-2] + ["--reject-with", "tcp-reset"]
        out.append(" ".join(toks))
    return out


def render_iptables(rs: Ruleset) -> str:
    fam = rs.family
    L = ["# Generated by gen_netfilter (iptables-save format)", "*filter", ":INPUT ACCEPT [0:0]",
         f":FORWARD {rs.policy.upper()} [0:0]", ":OUTPUT ACCEPT [0:0]"]
    for c in rs.chains:
        L.append(f":{c} - [0:0]")
    for x in rs.rules:
        L += _ipt_lines(x, "FORWARD", fam, rs)
    for c, body in rs.chains.items():
        for x in body:
            L += _ipt_lines(x, c, fam, rs)
    L.append("COMMIT")
    if rs.nat_rules:
        L += ["*nat", ":PREROUTING ACCEPT [0:0]", ":INPUT ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]",
              ":POSTROUTING ACCEPT [0:0]"]
        for n in rs.nat_rules:
            chain = "PREROUTING" if n.kind == "dnat" else "POSTROUTING"
            fake = Rule(src=n.src, dst=n.dst, proto=n.proto, ports=n.ports,
                        icmp=[(n.icmp_type, None, None)] if n.icmp_type is not None else None)
            for m in _ipt_match(fake, fam):
                if n.exempt:
                    tgt = ["-j", "ACCEPT"]
                elif n.masq:
                    tgt = ["-j", "MASQUERADE"]
                else:
                    to = n.to + (f":{n.to_port}" if n.to_port else "")
                    tgt = ["-j", "DNAT", "--to-destination", to] if n.kind == "dnat" else ["-j", "SNAT", "--to-source", to]
                L.append(" ".join([f"-A {chain}"] + m + ["-m", "comment", "--comment", n.comment] + tgt))
        L.append("COMMIT")
    return "\n".join(L) + "\n"


# ----------------------------------------------------------------------------------------- nft


def _nset(vals: list[str]) -> str:
    return vals[0] if len(vals) == 1 else "{ " + ", ".join(vals) + " }"


def _ranges(cidrs: list[str], r: random.Random) -> list[str]:
    """Some CIDRs written as first-last address ranges (nft interval sets)."""
    out = []
    for c in cidrs:
        if r.random() < 0.04 and "/" in c:
            net = ipaddress.ip_network(c, strict=False)
            if net.num_addresses > 1:
                out.append(f"{net[0]}-{net[-1]}")
                continue
        out.append(c)
    return out


def _nft_match(x, fam: int, rs: Ruleset) -> list[str]:
    """nft match fragments; ICMP type+code combinations may need several lines (one per fragment list)."""
    kw = "ip" if fam == 4 else "ip6"
    r = random.Random(_h(tuple(x.src or ()), tuple(x.dst or ()), x.proto, x.comment))
    parts = []
    if x.nfproto and rs.table == "inet":
        parts.append(f"meta nfproto {x.nfproto}")
    for key, names, neg in (("iifname", x.iif, x.iif_neg), ("oifname", x.oif, x.oif_neg)):
        if names:
            parts.append(f"{key} {'!= ' if neg else ''}" + (f'"{names[0]}"' if len(names) == 1 else "{ " + ", ".join(f'"{n}"' for n in names) + " }"))
    if x.src:
        parts.append(f"{kw} saddr {'!= ' if x.src_neg else ''}{_nset(_ranges(x.src, r))}")
    if x.dst:
        parts.append(f"{kw} daddr {'!= ' if x.dst_neg else ''}{_nset(_ranges(x.dst, r))}")
    if x.proto in ("tcp", "udp"):
        if x.ports:
            parts.append(f"{x.proto} dport {_nset([str(lo) if lo == hi else f'{lo}-{hi}' for lo, hi in x.ports])}")
        else:
            parts.append(f"ip protocol {x.proto}" if (fam == 4 and r.random() < 0.5) else f"meta l4proto {x.proto}")
    lines = [" ".join(parts)]
    if x.proto == "icmp":
        proto = "icmp" if fam == 4 else "icmpv6"
        names = NFT_ICMP_NAMES if fam == 4 else NFT_ICMP6_NAMES
        base = " ".join(parts)
        if not x.icmp:
            lines = [(base + f" meta l4proto {'icmp' if fam == 4 else 'ipv6-icmp'}").strip()]
        else:
            lines = []
            # group: entries without a code go in one set; entries with codes get their own line
            plain = [t for t, lo, hi in x.icmp if lo is None]
            if plain:
                tv = [names[t] if (t in names and r.random() < 0.5) else str(t) for t in plain]
                lines.append(f"{base} {proto} type {_nset(tv)}".strip())
            for t, lo, hi in x.icmp:
                if lo is not None:
                    tn = names[t] if (t in names and r.random() < 0.5) else str(t)
                    cv = str(lo) if lo == hi else f"{lo}-{hi}"
                    if lo == hi and t == 3 and fam == 4 and lo in NFT_CODE_NAMES and r.random() < 0.5:
                        cv = NFT_CODE_NAMES[lo]
                    cv = cv if lo == hi else "{ " + cv + " }"
                    lines.append(f"{base} {proto} type {tn} {proto} code {cv}".strip())
    return lines


def _nft_rule_lines(x: Rule, fam: int, rs: Ruleset) -> list[str]:
    verdict = {"accept": "accept", "drop": "drop", "reject": "reject"}[x.action]
    if x.action == "reject" and x.proto == "tcp" and x.comment.endswith("7"):
        verdict = "reject with tcp reset"
    if x.ret:
        return ["return"]
    if x.jump and not x.cond_jump and not (x.iif or x.oif):
        return [f"jump {x.jump}"]
    if x.jump:
        return [(m + f" jump {x.jump}").strip() for m in _nft_match(x, fam, rs)]
    rr = random.Random(_h(x.comment))
    st = {"established": rr.choice(["ct state { established, related }", "ct state established,related", "ct state established"]),
          "new": rr.choice(["ct state new", "ct state new", "ct state { new, established }", "ct state new,related",
                            "ct state != established"]),
          "invalid": "ct state invalid", "dnat": "ct status dnat", None: ""}[x.state]
    if x.state == "established" and not (x.src or x.dst or x.proto or x.iif or x.oif):
        return [f"{st} counter accept comment \"{x.comment}\""]
    out = []
    unm = UNMODELLED_NFT[x.unmodelled] if x.unmodelled is not None else ""
    if fam == 6 and unm.startswith("ip "):  # "ip dscp" / "ip length" are IPv4-only; nft refuses them in an ip6 rule
        unm = "ip6 " + unm[3:]
    for m in _nft_match(x, fam, rs):
        # nft needs the protocol match before tcp flags / sport
        if unm.startswith("tcp") and x.proto != "tcp":
            m = (m + " meta l4proto tcp").strip()
        if x.log:
            out.append(" ".join(t for t in (m, st, unm, 'log prefix "RuleCheck "', "counter") if t))
            continue
        out.append(" ".join(t for t in (m, st, unm, "counter", verdict, f'comment "{x.comment}"') if t))
    return out


def render_nft(rs: Ruleset) -> str:
    fam = rs.family
    t = rs.table
    L = []
    if rs.nat_rules and rs.seed % 3 == 0:
        # NAT chains in a separate table (RuleCheck reads every table of the file)
        pass
    sep_nat = bool(rs.nat_rules) and rs.seed % 3 == 0
    L.append(f"table {t} filter {{")
    for c, body in rs.chains.items():
        L.append(f"  chain {c} {{")
        for x in body:
            for ln in _nft_rule_lines(x, fam, rs):
                L.append("    " + ln)
        L.append("  }")
    L.append("  chain forward {")
    L.append(f"    type filter hook forward priority filter; policy {rs.policy};")
    for x in rs.rules:
        for ln in _nft_rule_lines(x, fam, rs):
            L.append("    " + ln)
    L.append("  }")
    if rs.nat_rules and not sep_nat:
        L += _nft_nat_chains(rs, "")
    L.append("}")
    if sep_nat:
        L.append(f"table {t} nat {{")
        L += _nft_nat_chains(rs, "n_")
        L.append("}")
    return "\n".join(L) + "\n"


def _nft_nat_chains(rs: Ruleset, prefix: str) -> list[str]:
    fam, t = rs.family, rs.table
    kw = "ip" if fam == 4 else "ip6"
    L = []
    for kind, hook, prio, name in (("dnat", "prerouting", "dstnat", "prerouting"), ("snat", "postrouting", "srcnat", "postrouting")):
        rules = [n for n in rs.nat_rules if n.kind == kind]
        if not rules:
            continue
        L.append(f"  chain {prefix}{name} {{")
        L.append(f"    type nat hook {hook} priority {prio}; policy accept;")
        for n in rules:
            fake = Rule(src=n.src, dst=n.dst, proto=n.proto, ports=n.ports,
                        icmp=[(n.icmp_type, None, None)] if n.icmp_type is not None else None, comment=n.comment)
            for m in _nft_match(fake, fam, rs):
                if n.exempt:
                    stmt = "accept"
                elif n.masq:
                    stmt = "masquerade"
                else:
                    af = f" {kw}" if t == "inet" else ""
                    to = n.to + (f":{n.to_port}" if n.to_port else "")
                    stmt = f"{n.kind}{af} to {to}"
                L.append("    " + " ".join(p for p in (m, "counter", stmt, f'comment "{n.comment}"') if p))
        L.append("  }")
    return L


# ----------------------------------------------------------------------------------------- packets


def _edges(g: Gen, cidr: str):
    net = ipaddress.ip_network(cidr, strict=False)
    lo, hi = int(net.network_address), int(net.broadcast_address)
    maxv = (1 << net.max_prefixlen) - 1
    cands = [lo, hi, max(0, lo - 1), min(maxv, hi + 1), lo + (hi - lo) // 2, g.r.randint(lo, hi)]
    return [ipaddress.ip_address(c) if net.version == 4 else ipaddress.IPv6Address(c) for c in cands]


def _pick_addr(g: Gen, cidrs: list[str] | None, fam: int):
    for _ in range(20):
        if cidrs and g.r.random() < 0.85:
            a = g.r.choice(_edges(g, g.r.choice(cidrs)))
        else:
            a = g.addr()
        if fam == 4:
            v = int(a)
            if (v >> 24) in (0, 127, 169, 224, 239, 240, 255) or (v >> 28) >= 14:
                continue
        else:
            if a.is_multicast or a.is_loopback or a.is_unspecified or a.is_link_local:
                continue
        return a
    return g.addr()


def gen_packets(rs: Ruleset, n: int, seed: int) -> list[Packet]:
    """n packets biased to the rule edges (CIDR first/last and one outside, port lo/hi and +/-1, ICMP type/code)."""
    g = Gen(seed * 7919 + 13, rs.family)
    r = g.r
    fam = rs.family
    all_rules = list(rs.rules) + [x for b in rs.chains.values() for x in b]
    nat_as_rules = [Rule(src=x.src, dst=x.dst, proto=x.proto, ports=x.ports,
                         icmp=[(x.icmp_type, None, None)] if x.icmp_type is not None else None) for x in rs.nat_rules]
    pool = [x for x in all_rules + nat_as_rules if x.src or x.dst or x.proto]
    out: list[Packet] = []
    for i in range(n):
        if rs.nat and nat_as_rules and r.random() < 0.6:
            x = r.choice(nat_as_rules)
        else:
            x = r.choice(pool) if pool and r.random() < 0.9 else Rule()
        src = _pick_addr(g, x.src, fam)
        dst = _pick_addr(g, x.dst, fam)
        if src == dst:
            dst = g.addr()
        proto = x.proto or r.choice(["tcp", "udp", "icmp"])
        if proto == "icmp" and fam == 6:
            proto = "icmpv6"
        if rs.interfaces and "fs" in rs.interfaces:
            a_nets = [ipaddress.ip_network(c) for c in IFACE_A]
            b_nets = [ipaddress.ip_network(c) for c in IFACE_B]
            if not any(src in n for n in a_nets):
                net = r.choice(a_nets)
                src = net[r.randrange(min(net.num_addresses, 600))]
            if not any(dst in n for n in b_nets):
                net = r.choice(b_nets)
                dst = net[r.randrange(min(net.num_addresses, 600))]
        pk = Packet(src=str(src), dst=str(dst), proto=proto, sport=0, plen=r.choice([0, 0, 0, 8, 100]))
        if proto in ("tcp", "udp"):
            if x.ports and r.random() < 0.9:
                lo, hi = r.choice(x.ports)
                pk.dport = max(1, min(65535, r.choice([lo, hi, lo - 1, hi + 1, (lo + hi) // 2, lo, hi])))
            else:
                pk.dport = r.choice(PORTS_COMMON + [r.randint(1, 65535)])
        else:
            types = ICMP4_TRACKED if (rs.needs_tracked_icmp or rs.nat) else (ICMP4_TYPES if fam == 4 else ICMP6_TYPES)
            if x.icmp and r.random() < 0.9:
                t, lo, hi = r.choice(x.icmp)
                if rs.needs_tracked_icmp or rs.nat:
                    t = t if t in types else r.choice(types)
                pk.itype = t
                if lo is None:
                    pk.icode = r.choice([0, 0, 1, 3, r.randint(0, 15)])
                else:
                    pk.icode = max(0, min(255, r.choice([lo, hi, lo - 1, hi + 1])))
            else:
                pk.itype = r.choice(types if r.random() < 0.8 else list(range(256)) if not (rs.needs_tracked_icmp or rs.nat) else types)
                pk.icode = r.choice([0, 0, 1, 2, 3, r.randint(0, 15)])
            if fam == 6 and pk.itype in (133, 134, 135, 136):
                pk.itype = 128
        out.append(pk)
    return out
