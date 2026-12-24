"""Cisco IOS / IOS-XE access lists as a RuleCheck config.

Reads extended and standard ACLs, named (``ip access-list extended NAME``) and numbered
(``access-list 101 ...``), and IPv6 ACLs (``ipv6 access-list NAME``). One IPv4 ACL and one IPv6
ACL are combined into one config: they filter disjoint address families, so the result is exact.

Semantics (Cisco IOS configuration guides; non-REA source, checked against Batfish in
tests/test_cisco.py):

* first match, then an implicit deny. IPv6 ACLs also end with implicit permits for neighbor
  discovery (ICMPv6 neighbor solicitation 135 and advertisement 136) before the implicit deny,
  unless the ACL contains an explicit ``deny ipv6 any any`` (which overrides them);
* addresses: ``any``, ``host A``, ``A WILDCARD`` (bits set in the wildcard are ignored; a
  non-contiguous wildcard is expanded exactly into prefixes), IPv6 ``P/len``;
* destination ports ``eq`` (one or more), ``range``, ``lt``, ``gt``, ``neq``, numbers or common
  names; a source-port match is outside the model;
* ``established`` matches only packets of an existing TCP connection, never the first one: like a
  return-traffic rule it cannot decide a new connection, so it is left out with a note;
* ``log`` / ``log-input`` do not change the decision.

Anything else (object groups, time ranges, dscp, fragments, other protocols) makes that line an
unknown rule in place. ``remark`` lines name the following entries.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from .config import ICMP_CODE_NAMES, ICMPV6_CODE_NAMES, Config

PORT_NAMES = {"bgp": 179, "chargen": 19, "cmd": 514, "daytime": 13, "discard": 9, "domain": 53, "echo": 7,
              "exec": 512, "finger": 79, "ftp": 21, "ftp-data": 20, "gopher": 70, "hostname": 101,
              "ident": 113, "irc": 194, "klogin": 543, "kshell": 544, "login": 513, "lpd": 515, "nntp": 119,
              "pop2": 109, "pop3": 110, "smtp": 25, "sunrpc": 111, "tacacs": 49, "talk": 517, "telnet": 23,
              "time": 37, "uucp": 540, "whois": 43, "www": 80, "http": 80, "https": 443, "ssh": 22,
              # udp names
              "biff": 512, "bootpc": 68, "bootps": 67, "dnsix": 195, "isakmp": 500, "mobile-ip": 434,
              "nameserver": 42, "netbios-dgm": 138, "netbios-ns": 137, "netbios-ss": 139, "ntp": 123,
              "rip": 520, "snmp": 161, "snmptrap": 162, "syslog": 514, "tftp": 69, "who": 513, "xdmcp": 177}
ICMP_NAMES = {"echo": 8, "echo-reply": 0, "unreachable": 3, "source-quench": 4, "redirect": 5,
              "router-advertisement": 9, "router-solicitation": 10, "time-exceeded": 11,
              "parameter-problem": 12, "timestamp-request": 13, "timestamp-reply": 14,
              "information-request": 15, "information-reply": 16, "mask-request": 17, "mask-reply": 18}
ICMPV6_NAMES = {"echo-request": 128, "echo-reply": 129, "unreachable": 1, "destination-unreachable": 1,
                "packet-too-big": 2, "time-exceeded": 3, "parameter-problem": 4, "nd-ns": 135, "nd-na": 136,
                "router-solicitation": 133, "router-advertisement": 134, "redirect": 137}
IGNORED = {"log", "log-input"}
PROTOS = {"ip": "any", "ipv6": "any", "tcp": "tcp", "udp": "udp", "icmp": "icmp", "6": "tcp", "17": "udp", "1": "icmp",
          "58": "icmpv6"}


class AclError(ValueError):
    pass


def looks_like_ios(text: str) -> bool:
    return bool(re.search(r"^[^\S\n]*(ip access-list (extended|standard) |ipv6 access-list |access-list \d+ )", text, re.M))


def parse_acls(text: str) -> dict[str, dict]:
    """{name: {"family": ipv4|ipv6, "kind": extended|standard, "lines": [(lineno, text)]}} in file order."""
    acls: dict[str, dict] = {}
    cur = None
    for n, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("!"):
            if line.startswith("!"):
                cur = None
            continue
        m = re.match(r"ip access-list (extended|standard) (\S+)$", line)
        m6 = re.match(r"ipv6 access-list (\S+)$", line)
        mn = re.match(r"access-list (\d+) (.*)$", line)
        if m:
            cur = acls.setdefault(m.group(2), {"family": "ipv4", "kind": m.group(1), "lines": []})
        elif m6:
            cur = acls.setdefault(m6.group(1), {"family": "ipv6", "kind": "extended", "lines": []})
        elif mn:
            num = int(mn.group(1))
            kind = "standard" if num < 100 or 1300 <= num <= 1999 else "extended"
            acls.setdefault(mn.group(1), {"family": "ipv4", "kind": kind, "lines": []})["lines"].append((n, mn.group(2)))
            cur = None
        elif raw[:1] in (" ", "\t") and cur is not None:
            cur["lines"].append((n, line))
        else:
            cur = None
    return acls


def applied(text: str) -> dict[str, list[str]]:
    """ACL names applied to interfaces: {"ipv4": [...], "ipv6": [...]} (ip access-group / ipv6 traffic-filter)."""
    out = {"ipv4": [], "ipv6": []}
    for m in re.finditer(r"^[^\S\n]*ip access-group (\S+) (in|out)", text, re.M):
        out["ipv4"].append(m.group(1))
    for m in re.finditer(r"^[^\S\n]*ipv6 traffic-filter (\S+) (in|out)", text, re.M):
        out["ipv6"].append(m.group(1))
    return out


def _wildcard_nets(addr: str, wild: str) -> list[str]:
    a = int(ipaddress.IPv4Address(addr))
    w = int(ipaddress.IPv4Address(wild))
    base = a & ~w & 0xFFFFFFFF
    # contiguous wildcard (0...01...1): one prefix
    if (w + 1) & w == 0:
        return [str(ipaddress.IPv4Network((base, 32 - w.bit_length())))]
    # non-contiguous: the trailing run of ones is the prefix length; every other wildcard bit doubles the set
    trailing = 0
    while w >> trailing & 1:
        trailing += 1
    high_bits = [i for i in range(trailing, 32) if w >> i & 1]
    if len(high_bits) > 8:
        raise AclError(f"non-contiguous wildcard {wild} expands to {2 ** len(high_bits)} prefixes (limit 256)")
    plen = 32 - trailing
    out = []
    for k in range(2 ** len(high_bits)):
        v = base
        for j, bit in enumerate(high_bits):
            if k >> j & 1:
                v |= 1 << bit
        out.append(str(ipaddress.IPv4Network((v, plen))))
    return sorted(out, key=lambda c: ipaddress.ip_network(c))


def _addr(toks: list[str], i: int, family: str) -> tuple[list[str] | str, int]:
    t = toks[i]
    if t == "any":
        return "any", i + 1
    if t == "host":
        return [toks[i + 1] + ("/128" if family == "ipv6" else "/32")], i + 2
    if t in ("object-group", "addrgroup", "any4", "any6"):
        raise AclError(f"address {t} is not modelled")
    if family == "ipv6":
        if "/" not in t:
            raise AclError(f"IPv6 address {t} needs a prefix length")
        n = ipaddress.IPv6Network(t, strict=False)
        return [str(n)], i + 1
    return _wildcard_nets(t, toks[i + 1]), i + 2


def _port(tok: str) -> int:
    if tok.isdigit():
        p = int(tok)
        if not 0 <= p <= 65535:
            raise AclError(f"port {tok} out of range")
        return p
    if tok in PORT_NAMES:
        return PORT_NAMES[tok]
    raise AclError(f"port name {tok} is not known")


_PORT_OPS = {"eq", "neq", "lt", "gt", "range"}


def _ports(toks: list[str], i: int) -> tuple[list | None, int]:
    if i >= len(toks) or toks[i] not in _PORT_OPS:
        return None, i
    op = toks[i]
    if op == "range":
        a, b = _port(toks[i + 1]), _port(toks[i + 2])
        return [f"{max(a, 1)}-{b}"], i + 3
    if op == "eq":  # IOS-XE allows several ports after eq
        j, out = i + 1, []
        while j < len(toks) and (toks[j].isdigit() or toks[j] in PORT_NAMES) and toks[j] not in IGNORED:
            out.append(_port(toks[j]))
            j += 1
        if not out:
            raise AclError("eq without a port")
        return [p for p in out if p >= 1] or ["__none__"], j
    p = _port(toks[i + 1])
    if op == "lt":
        return ([f"1-{p - 1}"] if p > 1 else ["__none__"]), i + 2
    if op == "gt":
        return ([f"{p + 1}-65535"] if p < 65535 else ["__none__"]), i + 2
    out = ([f"1-{p - 1}"] if p > 1 else []) + ([f"{p + 1}-65535"] if p < 65535 else [])
    return out, i + 2


def parse_ace(text: str, family: str, kind: str, rid: str, ct: str | None = None) -> tuple[dict | None, str | None]:
    """One access control entry -> (RuleCheck rule dict or None for 'established', note)."""
    toks = text.split()
    if toks and toks[0].isdigit():
        toks = toks[1:]  # sequence number
    if not toks or toks[0] not in ("permit", "deny"):
        raise AclError(f"entry {' '.join(toks[:2])!r} is not modelled")
    action = "allow" if toks[0] == "permit" else "deny"
    r = {"id": rid, "action": action, "family": family}
    if kind == "standard":
        if toks[1] in ("any", "host") or (len(toks) > 2 and re.fullmatch(r"[\d.]+", toks[2])):
            src, i = _addr(toks, 1, family)
        else:  # "permit 10.1.1.1": a single host
            src, i = [toks[1] + "/32"], 2
        rest = [t for t in toks[i:] if t not in IGNORED]
        if rest:
            raise AclError(f"options {' '.join(rest)} are not modelled")
        r.update(src=src, dst="any", protocol="any", ports="any")
        return r, None
    proto_tok = toks[1]
    if proto_tok not in PROTOS:
        raise AclError(f"protocol {proto_tok} is not modelled (only ip/ipv6, tcp, udp, icmp)")
    proto = PROTOS[proto_tok]
    if proto == "icmp" and family == "ipv6":
        proto = "icmpv6"
    i = 2
    src, i = _addr(toks, i, family)
    sp, i = _ports(toks, i)
    if sp is not None:
        raise AclError("source port matches are outside the model")
    dst, i = _addr(toks, i, family)
    dp, i = _ports(toks, i)
    rest = toks[i:]
    if dp is not None and proto not in ("tcp", "udp"):
        raise AclError(f"port match on protocol {proto_tok}")
    r.update(src=src, dst=dst, protocol=proto)
    if proto in ("icmp", "icmpv6"):
        names = ICMP_NAMES if proto == "icmp" else ICMPV6_NAMES
        codes = ICMP_CODE_NAMES if proto == "icmp" else ICMPV6_CODE_NAMES
        r["icmp_types"] = "any"
        if rest and (rest[0].isdigit() or rest[0] in names):
            t = int(rest[0]) if rest[0].isdigit() else names[rest[0]]
            rest = rest[1:]
            if rest and rest[0].isdigit():  # "icmp any any 3 4": type 3, code 4
                r["icmp_types"] = [f"{t}/{int(rest[0])}"]
                rest = rest[1:]
            else:
                r["icmp_types"] = [t]
        elif rest and rest[0] in codes:  # a message name that fixes type and code (port-unreachable)
            r["icmp_types"] = ["%d/%d" % codes[rest[0]]]
            rest = rest[1:]
    else:
        r["ports"] = "any" if dp is None else dp
    established = "established" in rest
    rest = [t for t in rest if t not in IGNORED and t != "established"]
    if rest:
        raise AclError(f"options {' '.join(rest)} are not modelled")
    if established:
        if proto != "tcp":
            raise AclError("established needs protocol tcp")
        if ct:   # read as a packet of an open connection sees it (scope.py)
            return r, None
        return None, "matches only packets of established TCP connections; it cannot decide a new connection"
    if r.get("ports") == ["__none__"]:
        return None, "port match selects no port (for example lt 1); the entry matches nothing"
    return r, None


def import_ios(text: str, path: str = "<ios>", acl: str | None = None, interfaces: dict | None = None,
               ct: str | None = None) -> Config:
    from .importers import ImportProblem, _at, _finish, _placeholder
    acls = parse_acls(text)
    if not acls:
        raise ImportProblem("no access lists found")
    chosen: dict[str, str] = {}
    if acl:
        for name in acl.split(","):
            if name not in acls:
                raise ImportProblem(f"access list {name} not found (have: {', '.join(acls)})")
            fam = acls[name]["family"]
            if fam in chosen:
                raise ImportProblem(f"two {fam} access lists chosen ({chosen[fam]}, {name})")
            chosen[fam] = name
    else:
        app = applied(text)
        for fam in ("ipv4", "ipv6"):
            names = [n for n in dict.fromkeys(app[fam]) if n in acls]
            cands = names or [n for n, a in acls.items() if a["family"] == fam]
            if len(cands) > 1:
                raise ImportProblem(f"several {fam} access lists ({', '.join(cands)}); pick with --acl NAME[,NAME6]")
            if cands:
                chosen[fam] = cands[0]
    notes, rules = [], []
    for fam in ("ipv4", "ipv6"):
        if fam not in chosen:
            continue
        name = chosen[fam]
        a = acls[name]
        notes.append(f"{fam}: access list {name} ({a['kind']})")
        label = None
        explicit_deny_all = False
        for n, line in a["lines"]:
            words = line.split(None, 1)
            body = (words[1] if len(words) > 1 else "") if words[0].isdigit() else line
            if body.startswith("remark"):
                label = body[len("remark"):].strip() or None
                continue
            rid = label or f"{name}-line-{n}"
            if fam == "ipv6" and re.fullmatch(r"deny ipv6 any any( log(-input)?)?", body):
                explicit_deny_all = True
            try:
                r, note = parse_ace(line, fam, a["kind"], rid, ct)
                if r is None:
                    notes.append(f"line {n}: {note}")
                    continue
                rules.append((r, None, _at(line, n)))
            except (AclError, ValueError, IndexError) as e:
                rules.append((_placeholder(rid), str(e) or "entry not understood", _at(line, n)))
        if fam == "ipv6" and not explicit_deny_all:
            # IOS: implicit permits for neighbor discovery before the implicit deny
            rules.append(({"id": f"{name}-implicit-permit-nd", "action": "allow", "src": "any", "dst": "any",
                           "protocol": "icmpv6", "icmp_types": [135, 136], "family": "ipv6"}, None,
                          "(implicit) permit icmp any any nd-ns / nd-na"))
    fams = [f for f in ("ipv4", "ipv6") if f in chosen]
    cfg = _finish(Path(path).stem, path, "cisco-ios", rules, "deny", notes, interfaces, families=fams)
    cfg.lists = tuple(chosen.values())
    return cfg
