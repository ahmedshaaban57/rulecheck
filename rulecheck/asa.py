"""Cisco ASA access lists as a RuleCheck config.

Reads ``show running-config`` text: extended access lists (``access-list NAME [line N] extended ...``), the
objects and object groups they use, and ``access-group`` to find the list applied to an interface.

Semantics (Cisco ASA Series Firewall CLI Configuration Guide, "Access Control Lists" and "Access Rules";
checked against Batfish's ASA model in tests/test_asa.py, docs/evidence/FINDINGS.md F24):

* first match, then an implicit deny. Since ASA 8.3 an access list names the real (untranslated) addresses;
  since 9.0 one list holds IPv4 and IPv6 entries ("unified" ACLs) and its implicit deny covers both;
* ``any`` is both families, ``any4`` / ``any6`` one family; ``host A``; ``A MASK`` (a subnet mask, not a
  wildcard); IPv6 ``P/len``;
* ``object network`` (host, subnet, range) and ``object-group network`` (network-object host / mask /
  prefix / object, group-object, nested);
* protocol ``ip`` (every protocol), ``tcp``, ``udp``, ``icmp``, ``icmp6`` or their numbers;
  ``object-group protocol``; a service in the protocol position (``object`` service object, ``object-group``
  service group): the entry becomes one rule per service, adjacent (exact under first match);
* destination ports ``eq``, ``neq``, ``lt``, ``gt``, ``range`` (numbers or ASA port names) or a typed
  ``object-group service NAME tcp|udp|tcp-udp`` of ``port-object``s; icmp/icmp6 type (and code) or an
  ``object-group icmp-type``;
* ``access-group NAME in|out interface IF``: the list is read; ``access-group NAME global``: the global list
  is evaluated after an interface list (its implicit deny comes last);
* ``inactive`` entries are skipped; ``log ...`` does not change the decision; a ``remark`` names the next
  entry (else NAME-line-N, ASA's line number, which counts remarks).

Partly modelled (Rule.bounded): an entry with a ``time-range`` matches only at those times, so traffic inside
its fields is unknown and traffic outside passes it. Outside the model (the entry becomes an unknown rule in
place): source ports, ``interface IF`` addresses, fqdn objects, user / security-group (TrustSec) matches,
other protocols' ports. Standard, webtype and ethertype lists are not interface access rules and are not read.
Traffic through an interface without an access list follows the security levels, which RuleCheck does not model:
pick the list that governs the traffic with ``--acl``.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from .config import ICMP_CODE_NAMES, ICMPV6_CODE_NAMES, Config

# ASA port names (CLI configuration guide, "Addresses, Protocols, and Ports" reference)
TCP_PORTS = {"aol": 5190, "bgp": 179, "chargen": 19, "cifs": 3020, "citrix-ica": 1494, "cmd": 514, "ctiqbe": 2748,
             "daytime": 13, "discard": 9, "domain": 53, "echo": 7, "exec": 512, "finger": 79, "ftp": 21,
             "ftp-data": 20, "gopher": 70, "h323": 1720, "hostname": 101, "http": 80, "https": 443, "ident": 113,
             "imap4": 143, "irc": 194, "kerberos": 750, "klogin": 543, "kshell": 544, "ldap": 389, "ldaps": 636,
             "login": 513, "lotusnotes": 1352, "lpd": 515, "netbios-ssn": 139, "nfs": 2049, "nntp": 119,
             "pcanywhere-data": 5631, "pim-auto-rp": 496, "pop2": 109, "pop3": 110, "pptp": 1723, "rsh": 514,
             "rtsp": 554, "sip": 5060, "smtp": 25, "sqlnet": 1521, "ssh": 22, "sunrpc": 111, "tacacs": 49,
             "talk": 517, "telnet": 23, "uucp": 540, "whois": 43, "www": 80}
UDP_PORTS = {"biff": 512, "bootpc": 68, "bootps": 67, "cifs": 3020, "discard": 9, "dnsix": 195, "domain": 53,
             "echo": 7, "http": 80, "isakmp": 500, "kerberos": 750, "mobile-ip": 434, "nameserver": 42,
             "netbios-dgm": 138, "netbios-ns": 137, "nfs": 2049, "ntp": 123, "pcanywhere-status": 5632,
             "pim-auto-rp": 496, "radius": 1645, "radius-acct": 1646, "rip": 520, "secureid-udp": 5510,
             "sip": 5060, "snmp": 161, "snmptrap": 162, "sunrpc": 111, "syslog": 514, "tacacs": 49, "talk": 517,
             "tftp": 69, "time": 37, "vxlan": 4789, "who": 513, "www": 80, "xdmcp": 177}
ICMP_TYPES = {"echo-reply": 0, "unreachable": 3, "source-quench": 4, "redirect": 5, "alternate-address": 6,
              "echo": 8, "router-advertisement": 9, "router-solicitation": 10, "time-exceeded": 11,
              "parameter-problem": 12, "timestamp-request": 13, "timestamp-reply": 14, "information-request": 15,
              "information-reply": 16, "mask-request": 17, "mask-reply": 18, "traceroute": 30,
              "conversion-error": 31, "mobile-redirect": 32}
ICMP6_TYPES = {"unreachable": 1, "packet-too-big": 2, "time-exceeded": 3, "parameter-problem": 4, "echo": 128,
               "echo-reply": 129, "membership-query": 130, "membership-report": 131, "membership-reduction": 132,
               "router-solicitation": 133, "router-advertisement": 134, "neighbor-solicitation": 135,
               "neighbor-advertisement": 136, "neighbor-redirect": 137, "router-renumbering": 138}
PROTO_NUMBERS = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6", "0": "any"}
PROTO_NAMES = {"ip": "any", "tcp": "tcp", "udp": "udp", "icmp": "icmp", "icmp6": "icmpv6", **PROTO_NUMBERS}
PORT_OPS = {"eq", "neq", "lt", "gt", "range"}
LOG_WORDS = {"log"}
ANY4, ANY6 = "0.0.0.0/0", "::/0"


class AsaError(ValueError):
    pass


def looks_like_asa(text: str) -> bool:
    return bool(re.search(r"^(ASA Version \S|access-list \S+ (line \d+ )?extended (permit|deny) |"
                          r"access-group \S+ ((in|out) interface \S+|global)\s*$)", text, re.M))


# ----------------------------------------------------------------- configuration -> objects and lists


def parse(text: str) -> dict:
    """{"objects": {name: (kind, [lines])}, "groups": {name: (kind, extra, [lines])},
    "acls": {name: [(lineno, acl line number, body)]}, "groups_applied": [(acl, how)]}"""
    objects: dict[str, tuple[str, list]] = {}
    groups: dict[str, tuple[str, str, list]] = {}
    acls: dict[str, list] = {}
    applied: list[tuple[str, str]] = []
    cur: list | None = None
    for n, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith(":") or line.startswith("!"):
            cur = None if line.startswith("!") else cur
            continue
        if raw[:1] in (" ", "\t"):
            if cur is not None:
                cur.append((n, line))
            continue
        cur = None
        toks = line.split()
        if toks[0] == "object" and len(toks) >= 3:
            objects[toks[2]] = (toks[1], [])
            cur = objects[toks[2]][1]
        elif toks[0] == "object-group" and len(toks) >= 3:
            groups[toks[2]] = (toks[1], toks[3] if len(toks) > 3 else "", [])
            cur = groups[toks[2]][2]
        elif toks[0] == "access-list" and len(toks) >= 3:
            name, rest = toks[1], toks[2:]
            num = None
            if rest[0] == "line" and len(rest) > 1 and rest[1].isdigit():
                num, rest = int(rest[1]), rest[2:]
            entries = acls.setdefault(name, [])
            entries.append((n, num or len(entries) + 1, rest))
        elif toks[0] == "access-group" and len(toks) >= 3:
            applied.append((toks[1], " ".join(toks[2:])))
    return {"objects": objects, "groups": groups, "acls": acls, "applied": applied}


def _mask_net(addr: str, mask: str) -> str:
    try:
        m = int(ipaddress.IPv4Address(mask))
    except ValueError:
        raise AsaError(f"{addr} {mask}: not an address and subnet mask") from None
    inv = ~m & 0xFFFFFFFF
    if inv & (inv + 1):  # the mask must be ones then zeros (ASA masks are not IOS wildcards)
        raise AsaError(f"{addr} {mask}: {mask} is not a subnet mask")
    try:
        return str(ipaddress.IPv4Network(f"{addr}/{mask}", strict=False))
    except ValueError as e:
        raise AsaError(f"{addr} {mask}: not an address and subnet mask ({e})") from None


def _v6(tok: str) -> str:
    try:
        return str(ipaddress.IPv6Network(tok, strict=False))
    except ValueError as e:
        raise AsaError(f"IPv6 prefix {tok}: {e}") from None


def _range(a: str, b: str) -> list[str]:
    lo, hi = ipaddress.ip_address(a), ipaddress.ip_address(b)
    if lo.version != hi.version or lo > hi:
        raise AsaError(f"range {a} {b} is not an address range")
    return [str(n) for n in ipaddress.summarize_address_range(lo, hi)]


class _Model:
    def __init__(self, parsed: dict):
        self.objects = parsed["objects"]
        self.groups = parsed["groups"]

    # ----- addresses
    def object_nets(self, name: str) -> list[str]:
        if name not in self.objects:
            raise AsaError(f"object {name} is not defined")
        kind, lines = self.objects[name]
        if kind != "network":
            raise AsaError(f"object {name} is a {kind} object, not a network object")
        out = []
        for _, ln in lines:
            t = ln.split()
            if t[0] == "host":
                out.append(t[1] + ("/128" if ":" in t[1] else "/32"))
            elif t[0] == "subnet":
                out.append(_v6(t[1]) if ":" in t[1] else _mask_net(t[1], t[2]))
            elif t[0] == "range":
                out += _range(t[1], t[2])
            elif t[0] in ("fqdn",):
                raise AsaError(f"object {name}: fqdn addresses are outside the model")
            elif t[0] in ("description", "nat"):
                continue
            else:
                raise AsaError(f"object {name}: {t[0]} is not modelled")
        if not out:
            raise AsaError(f"object {name} has no address")
        return out

    def group_nets(self, name: str, seen: frozenset = frozenset()) -> list[str]:
        if name in seen:
            raise AsaError(f"object-group {name} contains itself")
        if name not in self.groups:
            raise AsaError(f"object-group {name} is not defined")
        kind, _, lines = self.groups[name]
        if kind != "network":
            raise AsaError(f"object-group {name} is a {kind} group, not a network group")
        out = []
        for _, ln in lines:
            t = ln.split()
            if t[0] == "network-object":
                if t[1] == "host":
                    out.append(t[2] + ("/128" if ":" in t[2] else "/32"))
                elif t[1] == "object":
                    out += self.object_nets(t[2])
                elif "/" in t[1]:
                    out.append(_v6(t[1]))
                else:
                    out.append(_mask_net(t[1], t[2]))
            elif t[0] == "group-object":
                out += self.group_nets(t[1], seen | {name})
            elif t[0] == "description":
                continue
            else:
                raise AsaError(f"object-group {name}: {t[0]} is not modelled")
        if not out:
            raise AsaError(f"object-group {name} is empty")
        return out

    def is_group(self, name: str, kind: str) -> bool:
        return name in self.groups and self.groups[name][0] == kind

    def address(self, toks: list[str], i: int) -> tuple[list[str] | str, int]:
        t = toks[i]
        if t == "any":
            return "any", i + 1
        if t == "any4":
            return [ANY4], i + 1
        if t == "any6":
            return [ANY6], i + 1
        if t == "host":
            return [toks[i + 1] + ("/128" if ":" in toks[i + 1] else "/32")], i + 2
        if t == "object":
            return self.object_nets(toks[i + 1]), i + 2
        if t == "object-group":
            return self.group_nets(toks[i + 1]), i + 2
        if t in ("interface", "object-group-user", "user", "user-group", "security-group", "object-group-security"):
            raise AsaError(f"address {t} is outside the model")
        if "/" in t:
            return [_v6(t)], i + 1
        if i + 1 < len(toks):
            return [_mask_net(t, toks[i + 1])], i + 2
        raise AsaError(f"address {t} is not understood")

    # ----- ports
    @staticmethod
    def port(tok: str, proto: str) -> int:
        if tok.isdigit():
            p = int(tok)
            if not 0 <= p <= 65535:
                raise AsaError(f"port {tok} out of range")
            return p
        names = TCP_PORTS if proto == "tcp" else UDP_PORTS if proto == "udp" else {**UDP_PORTS, **TCP_PORTS}
        if proto == "tcp-udp":  # a name in a tcp-udp group must mean the same port for both
            if tok in TCP_PORTS and tok in UDP_PORTS and TCP_PORTS[tok] == UDP_PORTS[tok]:
                return TCP_PORTS[tok]
            raise AsaError(f"port name {tok} is not a tcp-udp name")
        if tok in names:
            return names[tok]
        raise AsaError(f"port name {tok} is not known for {proto}")

    def port_op(self, toks: list[str], i: int, proto: str) -> tuple[list[str], int]:
        """eq/neq/lt/gt/range at toks[i] -> list of "lo-hi" ranges (possibly empty)."""
        op = toks[i]
        if op == "range":
            a, b = self.port(toks[i + 1], proto), self.port(toks[i + 2], proto)
            if a > b:
                raise AsaError(f"range {a} {b} is empty")
            return [f"{max(a, 1)}-{b}"] if b >= 1 else [], i + 3
        p = self.port(toks[i + 1], proto)
        if op == "eq":
            return ([p] if p >= 1 else []), i + 2
        if op == "lt":
            return ([f"1-{p - 1}"] if p > 1 else []), i + 2
        if op == "gt":
            return ([f"{p + 1}-65535"] if p < 65535 else []), i + 2
        if op == "neq":
            return ([f"1-{p - 1}"] if p > 1 else []) + ([f"{p + 1}-65535"] if p < 65535 else []), i + 2
        raise AsaError(f"port operator {op} is not known")

    def port_group(self, name: str, proto: str, seen: frozenset = frozenset()) -> list[str]:
        """A typed service group (object-group service NAME tcp|udp|tcp-udp) as port ranges."""
        if name in seen:
            raise AsaError(f"object-group {name} contains itself")
        kind, typ, lines = self.groups[name]
        if typ not in ("tcp", "udp", "tcp-udp"):
            raise AsaError(f"object-group {name} is not a port group (service type {typ or 'none'})")
        if typ != "tcp-udp" and typ != proto:
            raise AsaError(f"object-group {name} holds {typ} ports, the entry is {proto}")
        out = []
        for _, ln in lines:
            t = ln.split()
            if t[0] == "port-object":
                out += self.port_op(t, 1, typ if typ != "tcp-udp" else "tcp-udp")[0]
            elif t[0] == "group-object":
                out += self.port_group(t[1], proto, seen | {name})
            elif t[0] == "description":
                continue
            else:
                raise AsaError(f"object-group {name}: {t[0]} is not modelled")
        return out

    # ----- services: [(protocol, ports | icmp types | None)]
    def service_object(self, name: str) -> list[tuple[str, object]]:
        if name not in self.objects or self.objects[name][0] != "service":
            raise AsaError(f"service object {name} is not defined")
        out = []
        for _, ln in self.objects[name][1]:
            t = ln.split()
            if t[0] == "service":
                out += self._service_words(t[1:], f"object {name}")
            elif t[0] != "description":
                raise AsaError(f"object {name}: {t[0]} is not modelled")
        return out

    def _service_words(self, t: list[str], where: str) -> list[tuple[str, object]]:
        """service / service-object arguments: PROTO [source OP ..] [destination OP ..] or icmp TYPE [CODE]."""
        if t[0] in ("object",):
            return self.service_object(t[1])
        protos = ["tcp", "udp"] if t[0] == "tcp-udp" else [PROTO_NAMES.get(t[0], "")]
        if not protos[0]:
            raise AsaError(f"{where}: protocol {t[0]} is not modelled")
        if protos[0] in ("icmp", "icmpv6"):
            return [(protos[0], self.icmp(t, 1, protos[0])[0])]
        rest = t[1:]
        ports = None
        if rest and rest[0] == "source":
            raise AsaError(f"{where}: source-port matches are outside the model")
        if rest and rest[0] == "destination":
            rest = rest[1:]
        if rest and rest[0] in PORT_OPS:
            if protos[0] not in ("tcp", "udp"):
                raise AsaError(f"{where}: port match on protocol {t[0]}")
            ports, j = self.port_op(rest, 0, t[0])
            rest = rest[j:]
            if rest and rest[0] == "source":
                raise AsaError(f"{where}: source-port matches are outside the model")
        if rest:
            raise AsaError(f"{where}: {' '.join(rest)} is not modelled")
        return [(p, ports) for p in protos]

    def service_group(self, name: str, seen: frozenset = frozenset()) -> list[tuple[str, object]]:
        if name in seen:
            raise AsaError(f"object-group {name} contains itself")
        kind, typ, lines = self.groups[name]
        if typ:  # a typed group in the protocol position: its type is the protocol, the ports are in the group
            protos = ["tcp", "udp"] if typ == "tcp-udp" else [typ]
            return [(p, self.port_group(name, p)) for p in protos]
        out = []
        for _, ln in lines:
            t = ln.split()
            if t[0] == "service-object":
                out += self._service_words(t[1:], f"object-group {name}")
            elif t[0] == "group-object":
                out += self.service_group(t[1], seen | {name})
            elif t[0] != "description":
                raise AsaError(f"object-group {name}: {t[0]} is not modelled")
        return out

    def protocol_group(self, name: str, seen: frozenset = frozenset()) -> list[str]:
        if name in seen:
            raise AsaError(f"object-group {name} contains itself")
        out = []
        for _, ln in self.groups[name][2]:
            t = ln.split()
            if t[0] == "protocol-object":
                if t[1] not in PROTO_NAMES:
                    raise AsaError(f"object-group {name}: protocol {t[1]} is not modelled")
                out.append(PROTO_NAMES[t[1]])
            elif t[0] == "group-object":
                out += self.protocol_group(t[1], seen | {name})
            elif t[0] != "description":
                raise AsaError(f"object-group {name}: {t[0]} is not modelled")
        return out

    def icmp(self, toks: list[str], i: int, proto: str) -> tuple[object, int]:
        """Optional icmp type [code] or object-group icmp-type at toks[i] -> ("any" | [types], next index)."""
        names = ICMP_TYPES if proto == "icmp" else ICMP6_TYPES
        codes = ICMP_CODE_NAMES if proto == "icmp" else ICMPV6_CODE_NAMES
        if i < len(toks) and toks[i] == "object-group" and self.is_group(toks[i + 1], "icmp-type"):
            out = []
            for _, ln in self.groups[toks[i + 1]][2]:
                t = ln.split()
                if t[0] == "icmp-object":
                    out.append(int(t[1]) if t[1].isdigit() else names[t[1]] if t[1] in names else None)
                    if out[-1] is None:
                        raise AsaError(f"icmp type {t[1]} is not known")
                elif t[0] != "description":
                    raise AsaError(f"object-group {toks[i + 1]}: {t[0]} is not modelled")
            return out, i + 2
        if i < len(toks) and (toks[i].isdigit() or toks[i] in names):
            t = int(toks[i]) if toks[i].isdigit() else names[toks[i]]
            if i + 1 < len(toks) and toks[i + 1].isdigit():
                return [f"{t}/{int(toks[i + 1])}"], i + 2
            return [t], i + 1
        if i < len(toks) and toks[i] in codes:
            return ["%d/%d" % codes[toks[i]]], i + 1
        return "any", i


def _strip_options(rest: list[str]) -> tuple[list[str], str | None, bool]:
    """Remove log options, time-range and inactive -> (remaining, time-range name, inactive)."""
    out, tr, inactive, i = [], None, False, 0
    while i < len(rest):
        t = rest[i]
        if t == "log":
            i += 1
            if i < len(rest) and rest[i] in ("disable", "default"):
                i += 1
            elif i < len(rest) and (rest[i].isdigit() or rest[i] in (
                    "emergencies", "alerts", "critical", "errors", "warnings", "notifications", "informational",
                    "debugging")):
                i += 1
            if i + 1 < len(rest) and rest[i] == "interval":
                i += 2
        elif t == "time-range" and i + 1 < len(rest):
            tr, i = rest[i + 1], i + 2
        elif t == "inactive":
            inactive, i = True, i + 1
        else:
            out.append(t)
            i += 1
    return out, tr, inactive


def parse_entry(m: _Model, toks: list[str], rid: str) -> tuple[list[dict], str | None, str | None]:
    """One ``extended`` entry (the words after ``extended``) -> (rules, time-range, skip note).

    Several rules come back when the protocol position names a group of services."""
    toks, tr, inactive = _strip_options(toks)
    if inactive:
        return [], None, "inactive; skipped"
    if not toks or toks[0] not in ("permit", "deny"):
        raise AsaError(f"entry {' '.join(toks[:2])!r} is not modelled")
    action = "allow" if toks[0] == "permit" else "deny"
    # protocol position
    p = toks[1]
    services: list[tuple[str, object]] | None = None  # from a service object/group: (proto, ports|types)
    protos: list[str]
    if p == "object":
        services = m.service_object(toks[2])
        i = 3
    elif p == "object-group":
        g = toks[2]
        if m.is_group(g, "service"):
            services = m.service_group(g)
        elif m.is_group(g, "protocol"):
            protos = m.protocol_group(g)
        else:
            raise AsaError(f"object-group {g} is not a service or protocol group")
        i = 3
    elif p in PROTO_NAMES:
        protos = [PROTO_NAMES[p]]
        i = 2
    else:
        raise AsaError(f"protocol {p} is not modelled (only ip, tcp, udp, icmp, icmp6)")
    if services is not None:
        protos = [s[0] for s in services]
    src, i = m.address(toks, i)
    # source port: an operator, or a service (port) group, between the source and the destination
    if i < len(toks) and (toks[i] in PORT_OPS or (toks[i] == "object-group" and m.is_group(toks[i + 1], "service"))):
        raise AsaError("source-port matches are outside the model")
    dst, i = m.address(toks, i)
    rest = toks[i:]
    single = protos[0] if len(set(protos)) == 1 else None
    dports = None
    icmp_types: object = "any"
    if rest and services is None:
        if rest[0] in PORT_OPS:
            if single not in ("tcp", "udp"):
                raise AsaError(f"port match on protocol {p}")
            dports, j = m.port_op(rest, 0, single)
            rest = rest[j:]
        elif rest[0] == "object-group" and m.is_group(rest[1], "service"):
            if single not in ("tcp", "udp"):
                raise AsaError(f"port group on protocol {p}")
            dports, rest = m.port_group(rest[1], single), rest[2:]
        elif single in ("icmp", "icmpv6"):
            icmp_types, j = m.icmp(rest, 0, single)
            rest = rest[j:]
    if rest:
        raise AsaError(f"options {' '.join(rest)} are not modelled")
    if services is None:
        services = [(pr, dports if pr in ("tcp", "udp") else icmp_types if pr in ("icmp", "icmpv6") else None)
                    for pr in protos]
    rules = []
    for pr, arg in services:
        r = {"id": rid, "action": action, "src": src, "dst": dst, "protocol": pr}
        if pr in ("tcp", "udp"):
            if arg == []:
                continue  # the port match selects no port (eq 0, lt 1): matches nothing
            r["ports"] = "any" if arg is None else arg
        elif pr in ("icmp", "icmpv6"):
            r["icmp_types"] = arg if arg is not None else "any"
            if pr == "icmpv6" and src != "any" and all(":" not in s for s in src):
                continue  # icmp6 never comes from an IPv4 source
        else:
            r["ports"] = "any"
        rules.append(r)
    if not rules:
        return [], tr, "the entry matches no packet (empty port match); skipped"
    return rules, tr, None


def import_asa(text: str, path: str = "<asa>", acl: str | None = None, interfaces: dict | None = None) -> Config:
    from .importers import Bounded, ImportProblem, _at, _finish, _placeholder
    parsed = parse(text)
    acls = {k: v for k, v in parsed["acls"].items() if any(e[2][:1] == ["extended"] for e in v)}
    if not acls:
        raise ImportProblem("no extended access lists found")
    applied = [(a, how) for a, how in parsed["applied"] if a in acls]
    glob = [a for a, how in applied if how == "global"]
    if acl:
        names = acl.split(",")
        for name in names:
            if name not in acls:
                raise ImportProblem(f"access list {name} not found (have: {', '.join(acls)})")
        if len(names) > 1:
            raise ImportProblem("one ASA access list holds both families; name one with --acl NAME")
        chosen = names[0]
    else:
        iface = list(dict.fromkeys(a for a, how in applied if how != "global"))
        cands = iface or glob or list(acls)
        if len(cands) > 1:
            raise ImportProblem(f"several access lists ({', '.join(cands)}); pick one with --acl NAME")
        chosen = cands[0]
    order = [chosen] + [g for g in glob if g != chosen]
    notes = []
    for name in order:
        how = [h for a, h in applied if a == name]
        notes.append(f"access list {name}" + (f" (access-group {', '.join(how)})" if how else " (not applied)"))
    if len(order) > 1:
        notes.append(f"global access list {order[1]} is evaluated after {chosen}; its implicit deny comes last")
    notes.append("ASA access lists name real (pre-NAT) addresses; NAT is not read")
    m = _Model(parsed)
    rules = []
    for name in order:
        remark = None
        for n, num, words in acls[name]:
            if words[0] == "remark":
                remark = " ".join(words[1:]) or None
                continue
            if words[0] != "extended":
                notes.append(f"line {n}: {words[0]} entry in {name} is not an access rule; skipped")
                continue
            rid = remark or f"{name}-line-{num}"
            src_line = _at(f"access-list {name} line {num} " + " ".join(words), n)
            try:
                got, tr, note = parse_entry(m, words[1:], rid)
            except (AsaError, ValueError, IndexError, KeyError) as e:
                rules.append((_placeholder(rid), str(e) or "entry not understood", src_line))
                remark = None
                continue
            if note:
                notes.append(f"line {n} ({rid}): {note}")
            for r in got:
                why = Bounded(f"time-range {tr}: matches only at those times") if tr else None
                rules.append((r, why, src_line))
            remark = None
    cfg = _finish(Path(path).stem, path, "cisco-asa", rules, "deny", notes, interfaces, families=["ipv4", "ipv6"])
    cfg.lists = tuple(order)
    return cfg
