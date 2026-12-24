"""Juniper Junos firewall filters (``firewall family inet|inet6 filter NAME``) as a RuleCheck config.

Reads the hierarchical configuration (``show configuration``) and the ``set`` form (``show configuration |
display set``). One IPv4 (``family inet``, or the legacy ``firewall filter``) and one IPv6 (``family inet6``)
filter are combined into one config: they filter disjoint address families, so the result is exact.

Semantics (Junos OS routing policies, firewall filters and traffic policers user guide; checked against
Batfish's Junos model in tests/test_juniper.py):

* terms are evaluated in order, first match; a term with no ``from`` matches every packet; a filter ends in
  an implicit ``discard``;
* the conditions of a term are ANDed; the values of one condition are ORed;
* ``source-address`` / ``destination-address`` lists use longest-prefix match: a packet matches when the most
  specific listed prefix that contains it is not marked ``except``; ``*-prefix-list`` names a
  ``policy-options prefix-list`` the same way;
* ``address`` / ``prefix-list`` match either the source or the destination: such a term becomes two
  adjacent rules with the same action (exact under first match);
* ``protocol`` (inet) and ``next-header`` / ``payload-protocol`` (inet6) with several values become one rule
  per protocol, adjacent; ``destination-port`` (with ``destination-port-except``) as numbers, ranges or
  names; ``icmp-type`` and ``icmp-code``;
* ``tcp-established`` never matches a connection's first packet: the term is left out with a note (a
  return-traffic term); ``tcp-initial`` is the first packet and adds nothing for the model;
* ``then accept``; ``discard`` and ``reject`` (any reject message) are deny; ``count``, ``log``, ``syslog``,
  ``sample`` do not change the decision; a term whose ``then`` has no action accepts; ``next term`` without
  an action never decides and is skipped with a note;
* ``inactive:`` statements and ``deactivate`` lines are ignored, as the device ignores them.

Anything else (source ports, interface matches, fragment and length matches, DSCP, policers that may drop,
routing-instance and other actions, filter lists and chains) makes that term an unknown rule in place.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from .config import ICMP_CODE_NAMES, ICMPV6_CODE_NAMES, Config

PORT_NAMES = {"afs": 1483, "bgp": 179, "biff": 512, "bootpc": 68, "bootps": 67, "cmd": 514, "cvspserver": 2401,
              "dhcp": 67, "domain": 53, "eklogin": 2105, "ekshell": 2106, "exec": 512, "finger": 79, "ftp": 21,
              "ftp-data": 20, "http": 80, "https": 443, "ident": 113, "imap": 143, "kerberos-sec": 88,
              "klogin": 543, "kpasswd": 761, "krb-prop": 754, "krbupdate": 760, "kshell": 544, "ldap": 389,
              "ldp": 646, "login": 513, "mobileip-agent": 434, "mobilip-mn": 435, "msdp": 639, "netbios-dgm": 138,
              "netbios-ns": 137, "netbios-ssn": 139, "nfsd": 2049, "nntp": 119, "ntalk": 518, "ntp": 123,
              "pop3": 110, "pptp": 1723, "printer": 515, "radacct": 1813, "radius": 1812, "rip": 520,
              "rkinit": 2108, "smtp": 25, "snmp": 161, "snmptrap": 162, "snpp": 444, "socks": 1080, "ssh": 22,
              "sunrpc": 111, "syslog": 514, "tacacs": 49, "tacacs-ds": 65, "talk": 517, "telnet": 23, "tftp": 69,
              "timed": 525, "who": 513, "xdmcp": 177, "zephyr-clt": 2103, "zephyr-hm": 2104, "zephyr-srv": 2102}
ICMP_TYPES = {"echo-reply": 0, "unreachable": 3, "source-quench": 4, "redirect": 5, "echo-request": 8,
              "router-advertisement": 9, "router-solicit": 10, "time-exceeded": 11, "parameter-problem": 12,
              "timestamp": 13, "timestamp-reply": 14, "info-request": 15, "info-reply": 16, "mask-request": 17,
              "mask-reply": 18}
ICMPV6_TYPES = {"destination-unreachable": 1, "packet-too-big": 2, "time-exceeded": 3, "parameter-problem": 4,
                "echo-request": 128, "echo-reply": 129, "membership-query": 130, "membership-report": 131,
                "membership-termination": 132, "router-solicit": 133, "router-advertisement": 134,
                "neighbor-solicit": 135, "neighbor-advertisement": 136, "redirect": 137}
PROTOCOLS = {"tcp": "tcp", "6": "tcp", "udp": "udp", "17": "udp", "icmp": "icmp", "1": "icmp", "icmp6": "icmpv6",
             "icmpv6": "icmpv6", "58": "icmpv6"}
NON_DECIDING = {"count", "log", "syslog", "sample"}


class JunosError(ValueError):
    pass


def looks_like_junos(text: str) -> bool:
    return bool(re.search(r"^[^\S\n]*(set\s+)?firewall(\s*\{|\s+(family|filter)\s)", text, re.M))


# ----------------------------------------------------------------- configuration -> statement paths

_TOK = re.compile(r'"(?:[^"\\]|\\.)*"|[{};\[\]]|[^\s{};\[\]"]+')


_MAX_DEPTH = 64   # each open block keeps its full path, so memory grows with the square of the depth


def statements(text: str) -> list[tuple[tuple[str, ...], int, bool]]:
    """Every leaf statement as (path words, line number, inactive), in configuration order.

    Both forms: ``set a b c`` lines (``deactivate a b`` marks a subtree inactive) and the bracketed
    hierarchy (``inactive:`` marks a statement and its subtree inactive). ``[ x y ]`` lists become one
    statement per value. Each block is also listed once, its path ending in "{" (an empty term counts)."""
    lines = text.splitlines()
    if any(re.match(r"\s*set\s", ln) for ln in lines) and not re.search(r"^[^\S\n]*firewall\s*\{", text, re.M):
        out, dead = [], []
        for n, ln in enumerate(lines, start=1):
            toks = [t.strip('"') for t in _TOK.findall(ln.split("#", 1)[0] if not ln.lstrip().startswith("#") else "")]
            if toks[:1] == ["set"]:
                out.append((tuple(toks[1:]), n))
            elif toks[:1] == ["deactivate"]:
                dead.append(tuple(toks[1:]))
            elif toks[:1] == ["activate"]:
                dead = [d for d in dead if d != tuple(toks[1:])]
        # a deactivated statement also appears as an inactive block, so a deactivated term or filter counts
        # as inactive itself (not only its contents)
        return [(p, n, any(p[:len(d)] == d for d in dead)) for p, n in out] + [(d + ("{",), 0, True) for d in dead]
    clean = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    toks: list[tuple[str, int]] = []
    for n, ln in enumerate(clean.splitlines(), start=1):
        if ln.lstrip().startswith("#"):
            continue
        toks += [(t, n) for t in _TOK.findall(ln)]
    out: list[tuple[tuple[str, ...], int, bool]] = []
    stack: list[tuple[tuple[str, ...], bool]] = [((), False)]
    words: list[str] = []
    in_list = False
    first = 0
    for t, n in toks:
        if not words and not in_list:
            first = n
        if t == "[":
            in_list, listed = True, []
            continue
        if t == "]":
            if not in_list:
                raise JunosError(f'line {n}: "]" without a "[" before it')
            in_list = False
            words.append(listed)  # type: ignore[arg-type]
            continue
        if in_list:
            listed.append(t.strip('"'))
            continue
        if t in (";", "{"):
            inactive = stack[-1][1]
            plain = []
            for w in words:
                if isinstance(w, str) and w in ("inactive:", "protect:", "replace:", "delete:"):
                    inactive = inactive or w == "inactive:"
                    continue
                plain.append(w)
            base = stack[-1][0]
            if t == "{":
                if len(stack) > _MAX_DEPTH:
                    raise JunosError(f"line {n}: blocks are nested more than {_MAX_DEPTH} levels deep "
                                     "(real Junos configurations are far shallower)")
                stack.append((base + tuple(w if isinstance(w, str) else " ".join(w) for w in plain), inactive))
                stack[-1] = (stack[-1][0], inactive)
                out.append((stack[-1][0] + ("{",), first, inactive))  # the block itself, marked: an empty term counts
            else:
                lists = [w for w in plain if isinstance(w, list)]
                if lists:
                    head = [w for w in plain if isinstance(w, str)]
                    for v in lists[0]:
                        out.append((base + tuple(head) + (v,), first, inactive))
                else:
                    out.append((base + tuple(plain), first, inactive))
            words = []
            continue
        if t == "}":
            stack.pop()
            if not stack:
                raise JunosError(f"line {n}: unbalanced '}}'")
            words = []
            continue
        words.append(t.strip('"'))
    return out


# ----------------------------------------------------------------- filters


def _filters(stmts) -> dict[str, dict]:
    """{filter name: {"family": ipv4|ipv6, "terms": {term: {"from": [...], "then": [...], "line": n}},
    "line": n}} for active filters, terms in configuration order."""
    out: dict[str, dict] = {}
    for path, n, inactive in stmts:
        block = path[-1:] == ("{",)
        path = path[:-1] if block else path
        if path[:1] != ("firewall",):
            continue
        if path[1:2] == ("filter",):
            fam, rest = "inet", path[2:]
        elif path[1:2] == ("family",) and len(path) > 3 and path[3] == "filter":
            fam, rest = path[2], path[4:]
        else:
            continue
        if not rest:
            continue
        name = rest[0]
        if fam not in ("inet", "inet6"):
            continue
        f = out.setdefault(name, {"family": "ipv4" if fam == "inet" else "ipv6", "terms": {}, "line": n,
                                  "inactive": False, "other": []})
        if len(rest) == 1:
            f["inactive"] = f["inactive"] or inactive
            continue
        if rest[1] != "term":
            if not block:
                f["other"].append((rest[1:], n))
            continue
        if len(rest) < 3:
            continue
        term = f["terms"].setdefault(rest[2], {"from": [], "then": [], "line": n, "inactive": False})
        if len(rest) == 3:
            term["inactive"] = term["inactive"] or inactive
            continue
        if inactive:
            continue
        if rest[3] in ("from", "then"):
            if len(rest) > 4 and not block:
                term[rest[3]].append((rest[4:], n))
            elif len(rest) > 4 and rest[4] in ("accept", "discard", "reject"):  # never a block, kept for safety
                term[rest[3]].append((rest[4:], n))
        elif not block:
            term.setdefault("other", []).append((rest[3:], n))
    return {k: v for k, v in out.items() if not v["inactive"]}


def _prefix_lists(stmts) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for path, _, inactive in stmts:
        if path[:2] == ("policy-options", "prefix-list") and len(path) >= 3 and not inactive:
            out.setdefault(path[2], [])
            if len(path) == 4 and _is_addr(path[3]):
                out[path[2]].append(path[3])
    return out


def _is_addr(s: str) -> bool:
    try:
        ipaddress.ip_network(s, strict=False)
        return True
    except ValueError:
        return False


def applied(stmts) -> dict[str, list[str]]:
    """Filters applied on interfaces (``interfaces X unit N family inet filter input|output NAME``)."""
    out: dict[str, list[str]] = {"ipv4": [], "ipv6": []}
    for path, _, inactive in stmts:
        if path[:1] == ("interfaces",) and not inactive and "filter" in path:
            i = path.index("filter")
            if i >= 2 and path[i - 2] == "family" and len(path) > i + 2 and path[i + 1] in ("input", "output"):
                fam = {"inet": "ipv4", "inet6": "ipv6"}.get(path[i - 1])
                if fam:
                    out[fam].append(path[i + 2])
    return out


# ----------------------------------------------------------------- one term


def _lpm(entries: list[tuple[str, bool]], family: str) -> list[str]:
    """Longest-prefix match over (prefix, except) entries -> the CIDRs it matches (family only)."""
    nets = []
    for p, exc in entries:
        try:
            net = ipaddress.ip_network(p, strict=False)
        except ValueError as e:
            raise JunosError(f"address {p!r} is not a prefix") from e
        if f"ipv{net.version}" != family:
            continue
        nets.append((net, exc))
    have: list = []
    for net, exc in sorted(nets, key=lambda x: x[0].prefixlen):
        nxt = []
        for h in have:
            if h.overlaps(net):
                if net.subnet_of(h) and net != h:
                    nxt.extend(h.address_exclude(net))
                # else: h inside net, repainted below
            else:
                nxt.append(h)
        if not exc:
            nxt.append(net)
        have = list(ipaddress.collapse_addresses(nxt))
    return [str(n) for n in have]


def _ports(values: list[str]) -> list[tuple[int, int]]:
    out = []
    for v in values:
        if v in PORT_NAMES:
            out.append((PORT_NAMES[v], PORT_NAMES[v]))
        elif re.fullmatch(r"\d+", v):
            out.append((int(v), int(v)))
        elif re.fullmatch(r"\d+-\d+", v):
            lo, hi = map(int, v.split("-"))
            if lo > hi:
                raise JunosError(f"port range {v} is not low-high")
            out.append((lo, hi))
        else:
            raise JunosError(f"port {v!r} is not a number, range or known name")
    for lo, hi in out:
        if not 0 <= lo <= hi <= 65535:
            raise JunosError(f"port {lo}-{hi} is outside 0-65535")
    return out


def _port_set(inc: list[tuple[int, int]] | None, exc: list[tuple[int, int]]) -> list | None:
    """Ports minus excepted ports as RuleCheck "low-high" entries; None = any; [] = no port."""
    if inc is None and not exc:
        return None
    ranges = sorted(inc if inc is not None else [(0, 65535)])
    for lo_x, hi_x in exc:
        nxt = []
        for lo, hi in ranges:
            if hi < lo_x or lo > hi_x:
                nxt.append((lo, hi))
                continue
            if lo < lo_x:
                nxt.append((lo, lo_x - 1))
            if hi > hi_x:
                nxt.append((hi_x + 1, hi))
        ranges = nxt
    ranges = [(max(lo, 1), hi) for lo, hi in ranges if hi >= 1]  # port 0 is outside the model
    return [f"{lo}-{hi}" if lo != hi else lo for lo, hi in ranges]


def term_rules(name: str, term: dict, family: str, prefix_lists: dict, ct: str | None = None) -> tuple[list[dict], str | None]:
    """The RuleCheck rules for one term (several when it ORs protocols or addresses), or ([], note) when the
    term never decides a new connection. Raises JunosError for what is outside the model."""
    if term.get("other"):
        raise JunosError(f"term statement {' '.join(term['other'][0][0])!r} is not modelled")
    conds: dict[str, list[tuple[str, ...]]] = {}
    for words, _ in term["from"]:
        conds.setdefault(words[0], []).append(words[1:])
    known = {"source-address", "destination-address", "address", "source-prefix-list", "destination-prefix-list",
             "prefix-list", "protocol", "next-header", "payload-protocol", "destination-port",
             "destination-port-except", "icmp-type", "icmp-code", "tcp-established", "tcp-initial"}
    extra = sorted(set(conds) - known)
    if extra:
        raise JunosError(f"match condition {extra[0]} is not modelled")
    if "tcp-established" in conds and not ct:   # ct: read as a packet of an open connection sees it (scope.py)
        return [], f"term {name}: tcp-established matches only packets of an existing connection (a return-traffic term)"

    def addr_entries(cond: str, plist: str) -> list[tuple[str, bool]] | None:
        if cond not in conds and plist not in conds:
            return None
        if cond in conds and plist in conds:
            raise JunosError(f"{cond} together with {plist} is not modelled")
        if cond in conds:
            return [(v[0], len(v) > 1 and v[1] == "except") for v in conds[cond] if v]
        out = []
        for v in conds[plist]:
            if not v or v[0] not in prefix_lists:
                raise JunosError(f"prefix-list {v[0] if v else '?'} is not defined")
            out += [(p, len(v) > 1 and v[1] == "except") for p in prefix_lists[v[0]]]
        return out

    sides = {}
    for side, cond, plist in (("src", "source-address", "source-prefix-list"),
                              ("dst", "destination-address", "destination-prefix-list"),
                              ("either", "address", "prefix-list")):
        e = addr_entries(cond, plist)
        if e is not None:
            sides[side] = _lpm(e, family)
    if "either" in sides and ("src" in sides or "dst" in sides):
        raise JunosError("address/prefix-list together with source or destination addresses is not modelled")
    pkey = "protocol" if family == "ipv4" else ("next-header" if "next-header" in conds else "payload-protocol")
    if family == "ipv4" and ("next-header" in conds or "payload-protocol" in conds):
        raise JunosError("next-header in a family inet filter")
    if family == "ipv6" and "protocol" in conds:
        raise JunosError("protocol in a family inet6 filter (use next-header)")
    protos = []
    for v in conds.get(pkey, []):
        if not v or v[0] not in PROTOCOLS:
            raise JunosError(f"protocol {v[0] if v else '?'} is not modelled (only tcp, udp, icmp, icmp6)")
        p = PROTOCOLS[v[0]]
        if p == ("icmpv6" if family == "ipv4" else "icmp"):
            raise JunosError(f"protocol {v[0]} in an {family} filter is not modelled")
        if p not in protos:
            protos.append(p)
    dports = [w[0] for w in conds.get("destination-port", [])]
    dexc = [w[0] for w in conds.get("destination-port-except", [])]
    ports = _port_set(_ports(dports) if dports else None, _ports(dexc))
    if ports is not None and not protos:
        raise JunosError("destination-port without protocol tcp or udp")
    if ports is not None and set(protos) - {"tcp", "udp"}:
        raise JunosError("destination-port with a protocol other than tcp or udp")
    icmp_t = [w[0] for w in conds.get("icmp-type", [])]
    icmp_c = [w[0] for w in conds.get("icmp-code", [])]
    if (icmp_t or icmp_c) and protos != (["icmp"] if family == "ipv4" else ["icmpv6"]):
        raise JunosError("icmp-type/icmp-code without protocol icmp (icmp6) alone")
    icmp_types = None
    if icmp_t or icmp_c:
        names = ICMP_TYPES if family == "ipv4" else ICMPV6_TYPES
        codes = ICMP_CODE_NAMES if family == "ipv4" else ICMPV6_CODE_NAMES
        tys = []
        for v in icmp_t:
            if v in names:
                tys.append(names[v])
            elif v.isdigit():
                tys.append(int(v))
            else:
                raise JunosError(f"icmp-type {v} is not a known name or number")
        cds = []
        for v in icmp_c:
            if v in codes:
                cds.append(codes[v][1])
            elif v.isdigit():
                cds.append(int(v))
            else:
                raise JunosError(f"icmp-code {v} is not a known name or number")
        if cds:
            icmp_types = [f"{t}/{c}" for t in (tys or range(256)) for c in cds]
        else:
            icmp_types = tys
    # action
    action, notes = None, []
    for words, _ in term["then"]:
        w = words[0]
        if w == "accept":
            action = action or "allow"
        elif w in ("discard", "reject"):
            action = action or "deny"
        elif w in NON_DECIDING:
            continue
        elif w == "next" and words[1:2] == ("term",):
            notes.append("next term")
        else:
            raise JunosError(f"action {' '.join(words)!r} is not modelled")
    if action is None:
        if notes:
            return [], f"term {name}: then next term without an action never decides a packet (skipped)"
        action = "allow"  # Junos: a term whose then holds no action accepts
    base = {"id": name, "action": action, "src": "any", "dst": "any", "family": family}
    out = []
    for p in protos or ["any"]:
        r = dict(base, protocol=p)
        if p in ("icmp", "icmpv6"):
            r["icmp_types"] = icmp_types if icmp_types is not None else "any"
        else:
            r["ports"] = ports if ports is not None else "any"
        out.append(r)
    if "src" in sides:
        out = [dict(r, src=sides["src"]) for r in out]
    if "dst" in sides:
        out = [dict(r, dst=sides["dst"]) for r in out]
    if "either" in sides:
        out = [dict(r, src=sides["either"]) for r in out] + [dict(r, dst=sides["either"]) for r in out]
    if any(r[k] == [] for r in out for k in ("src", "dst")) or any(r.get("ports") == [] for r in out):
        return [], f"term {name}: its addresses or ports leave nothing to match (it matches no packet)"
    for i, r in enumerate(out):
        if i:
            r["id"] = f"{name}.{i + 1}"
    return out, None


# ----------------------------------------------------------------- import


def import_junos(text: str, path: str = "<junos>", acl: str | None = None, interfaces: dict | None = None,
                 ct: str | None = None) -> Config:
    from .importers import ImportProblem, _at, _finish, _placeholder
    try:
        stmts = statements(text)
    except JunosError as e:
        raise ImportProblem(str(e)) from e
    filters = _filters(stmts)
    if not filters:
        raise ImportProblem("no firewall filters (firewall family inet|inet6 filter NAME) found")
    chosen: dict[str, str] = {}
    if acl:
        for name in acl.split(","):
            if name not in filters:
                raise ImportProblem(f"filter {name} not found (have: {', '.join(filters)})")
            fam = filters[name]["family"]
            if fam in chosen:
                raise ImportProblem(f"two {fam} filters chosen ({chosen[fam]}, {name})")
            chosen[fam] = name
    else:
        app = applied(stmts)
        for fam in ("ipv4", "ipv6"):
            names = [n for n in dict.fromkeys(app[fam]) if n in filters and filters[n]["family"] == fam]
            cands = names or [n for n, f in filters.items() if f["family"] == fam]
            if len(cands) > 1:
                raise ImportProblem(f"several {fam} filters ({', '.join(cands)}); pick with --acl NAME[,NAME6]")
            if cands:
                chosen[fam] = cands[0]
    prefix_lists = _prefix_lists(stmts)
    notes, rules = [], []
    lines = text.splitlines()
    for fam in ("ipv4", "ipv6"):
        if fam not in chosen:
            continue
        name = chosen[fam]
        f = filters[name]
        notes.append(f"{fam}: filter {name} (family {'inet' if fam == 'ipv4' else 'inet6'})")
        for other, n in f["other"]:
            if other[0] not in ("interface-specific",):
                rules.append((_placeholder(f"{name}-{other[0]}"), f"filter statement {' '.join(other)!r} is not modelled",
                              _at(lines[n - 1].strip(), n)))
        for tname, term in f["terms"].items():
            src = _at(f"term {tname}: " + "; ".join(" ".join(w) for w, _ in term["from"] + [(("then",) + w, 0) for w, _ in term["then"]]),
                  term.get("line"))
            if term["inactive"]:
                notes.append(f"term {tname}: inactive (ignored, as on the device)")
                continue
            try:
                got, note = term_rules(tname, term, fam, prefix_lists, ct)
            except JunosError as e:
                rules.append((_placeholder(tname), str(e), src))
                continue
            if note:
                notes.append(note)
            rules += [(r, None, src) for r in got]
    fams = [f for f in ("ipv4", "ipv6") if f in chosen]
    cfg = _finish(Path(path).stem, path, "junos", rules, "deny", notes, interfaces, families=fams)
    cfg.lists = tuple(chosen.values())
    return cfg
