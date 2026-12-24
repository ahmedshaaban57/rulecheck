"""Read real firewall rulesets into the RuleCheck model, strictly.

Supported inputs (one filtering chain, first match):

* ``iptables-save`` output (or plain ``-P``/``-A`` lines) for the ``filter`` table's
  ``FORWARD`` chain.
* ``nft list ruleset`` output: the base chain hooked at ``forward`` (one per address family), with the named sets
  and verdict maps it uses.

Jumps, gotos and RETURNs, with or without conditions, are flattened exactly (matches.py). A chain policy of ACCEPT
becomes a last rule that allows everything.

Every line that is understood becomes a RuleCheck rule whose id is the rule's comment
(or ``line-N``). A line that is not understood is *kept in place* as an unsupported
rule, so evaluation that reaches it returns "unknown" instead of skipping it.
Lines that only accept return traffic (``ESTABLISHED,RELATED`` / ``ct state
established,related accept``) are recorded as the model's stateful-return
assumption and not turned into rules.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path

from .config import Config, ConfigError, _parse_icmp_types, format_of, parse_config_data, parse_ip_network
from .matches import NOTHING, Step, Walk, intersect, match_of, other_ports, rule_with

RETURN_TRAFFIC_NOTE = "return-traffic rule recognised (model assumes stateful return)"
INVALID_ICMP_NOTE = ("drops conntrack-INVALID packets: never a new tcp/udp connection or echo request, but an ICMP "
                     "error message (icmp types 3, 4, 5, 11, 12) that belongs to no connection is INVALID and dropped "
                     "here, whatever later icmp rules say (docs/evidence/FINDINGS.md F21); RuleCheck evaluates icmp error types "
                     "as if they passed conntrack")


class ImportProblem(Exception):
    pass


def detect_format(text: str, path: str = "") -> str:
    s = text.lstrip()
    if s.startswith("{"):
        return "rulecheck"
    from .asa import looks_like_asa
    if looks_like_asa(text):
        return "cisco-asa"
    from .cisco import looks_like_ios
    if looks_like_ios(text):
        return "cisco-ios"
    from .juniper import looks_like_junos
    if looks_like_junos(text):
        return "junos"
    from .panos import looks_like_panos
    if looks_like_panos(text):
        return "panos"
    if re.search(r"^filters:\s*$", s, re.M) and "terms:" in s:
        return "aerleon"
    if s.startswith("table ") or "\ntable " in s or re.search(r"^[^\S\n]*chain \S+ \{", s, re.M):
        return "nft"
    if s.startswith(("*filter", "-P ", "-A ", "#", "iptables -", "ip6tables -")) or "\n-A " in s or "\n*filter" in s:
        return "iptables-save"
    return "rulecheck" if path.endswith(".json") else "unknown"   # the name decides only when the text does not


CAN_READ = ("Linux (the output of iptables-save, ip6tables-save or \"nft list ruleset\"), Cisco IOS and ASA, "
            "Juniper Junos, Palo Alto PAN-OS, Aerleon policies, and RuleCheck's own JSON")


def _unknown_file(text: str) -> str:
    """Why a file of no known format was refused, in words that say what to do next."""
    if not text.strip():
        return "the file is empty."
    if re.search(r"^Chain \S+ \((policy|\d+ references)", text, re.M):
        return ("this is the output of \"iptables -L\", which leaves out details such as interfaces. Run "
                "\"sudo iptables-save\" on the server and use that output.")
    if re.search(r"^[^\S\n]*config firewall (policy|address)", text, re.M):
        return f"this looks like a FortiGate config, which RuleCheck cannot read yet. It reads {CAN_READ}."
    return (f"this does not look like a firewall config RuleCheck knows. It reads {CAN_READ}. If the file is one of "
            "these, choose its file format yourself instead of letting RuleCheck detect it.")


class Bounded(str):
    """An unsupported reason for a rule whose fields are known and bound what it can match (Rule.bounded)."""


class Src(str):
    """Original text of a rule's input line, with the 1-based line number in the file when known (``line``)."""

    line: int | None = None


def _at(text: str, line: int | None) -> Src:
    s = Src(text)
    s.line = line
    return s


def _placeholder(rid: str) -> dict:
    return {"id": rid, "action": "deny", "src": "any", "dst": "any", "protocol": "tcp", "ports": "any"}


def _finish(name: str, path: str, fmt: str, rules: list[tuple[dict, str | None, str]],
            policy: str | None, notes: list[str], interfaces: dict | None = None,
            families: list[str] | None = None, nat: dict | None = None) -> Config:
    """rules: (rule dict, unsupported reason or None, source line); nat: {"dnat": [...], "snat": [...]}
    of the same triples."""
    seen: dict[str, int] = {}
    for r, _, _ in rules:  # make ids unique, as RuleCheck requires
        base = r["id"]
        if base in seen:
            seen[base] += 1
            r["id"] = f"{base}#{seen[base]}"
        else:
            seen[base] = 1
    data = {"format": "rulecheck-v1", "name": name, "rules": [r for r, _, _ in rules]}
    if interfaces:
        data["interfaces"] = interfaces
    if families:
        data["families"] = families
    nat = {k: v for k, v in (nat or {}).items() if v}
    if nat:
        used: dict[str, int] = {}
        for k in ("dnat", "snat"):
            for r, _, _ in nat.get(k, []):
                base = r["id"]
                used[base] = used.get(base, 0) + 1
                if used[base] > 1:
                    r["id"] = f"{base}#{used[base]}"
        data["nat"] = {k: [r for r, _, _ in v] for k, v in nat.items()}
    if policy is None:
        raise ImportProblem("no forward chain policy found")
    if policy != "deny":
        raise ImportProblem(f"chain policy is {policy}; only DROP and ACCEPT are modelled")
    cfg = parse_config_data(data, path)
    for rule, (_, why, src) in zip(cfg.rules, rules):
        rule.source = src
        rule.line = getattr(src, "line", None)
        if why:
            rule.bounded = (isinstance(why, Bounded) and (rule.unsupported is None or rule.bounded)
                            and rule.action in ("allow", "deny"))
            rule.unsupported = str(why) if rule.unsupported is None or not isinstance(why, Bounded) else (
                f"{why}; {rule.unsupported}")
    for k, lst in (("dnat", cfg.dnat), ("snat", cfg.snat)):
        for n, (_, why, src) in zip(lst, nat.get(k, [])):
            n.match.source = src
            n.match.line = getattr(src, "line", None)
            if why:
                n.match.bounded = isinstance(why, Bounded) and (n.match.unsupported is None or n.match.bounded)
                n.match.unsupported = str(why)
    cfg.source_format = fmt
    cfg.notes = notes
    cfg.local = tuple(parse_ip_network(c) for c in _local_addresses(interfaces))
    return cfg


# ----------------------------------------------------------------- iptables-save


def _ports_from(spec: str) -> list:
    out = []
    for part in spec.split(","):
        if ":" in part:
            lo, hi = part.split(":", 1)
            out.append(f"{int(lo or 1)}-{int(hi or 65535)}")
        else:
            out.append(int(part))
    return out


_IPT_BUILTIN = {"filter": {"INPUT", "FORWARD", "OUTPUT"}, "nat": {"PREROUTING", "INPUT", "OUTPUT", "POSTROUTING"},
                "mangle": {"PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"}, "raw": {"PREROUTING", "OUTPUT"},
                "security": {"INPUT", "FORWARD", "OUTPUT"}}
_IPT_COMMANDS = {"-A", "-I", "-D", "-R", "-N", "-X", "-F", "-Z", "-E", "-P"}
_IPT_POLICY = {"ACCEPT", "DROP", "QUEUE", "RETURN"}
_IPT_STATES = {"INVALID", "NEW", "ESTABLISHED", "RELATED", "UNTRACKED", "SNAT", "DNAT"}
_OPT_SHAPE = re.compile(r"^-{1,2}[A-Za-z][A-Za-z0-9_-]*$")
_INT = re.compile(r"[0-9]+\Z")
_DOTTED = re.compile(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\Z")
_LIMIT_RATE = re.compile(r"[0-9]+(/(s|sec|second|m|min|minute|h|hour|d|day))?\Z")
_ONE_VALUE = {"--log-prefix", "--log-level", "--nflog-prefix", "--nflog-group", "--nflog-range", "--nflog-threshold",
              "--reject-with", "--limit-burst"}


class _NotModelled(ValueError):
    """Syntax the kernel's tool may well accept but RuleCheck does not read (a host name, an address list)."""


_ONCE = {"-s": "-s", "--source": "-s", "-d": "-d", "--destination": "-d", "-p": "-p", "--protocol": "-p",
         "-i": "-i", "--in-interface": "-i", "-o": "-o", "--out-interface": "-o", "-j": "-j", "--jump": "-j",
         "-g": "-j", "--goto": "-j"}


_SH_PIECE = re.compile(r"""[^\s"'\\]+|\\.|"(?:[^"\\]|\\.)*"|'[^']*'""", re.S)


def _shsplit(line: str) -> list[str]:
    """shlex.split for one line (POSIX quoting), linear in the line's length: shlex is quadratic in the length of
    one word, so a one-megabyte word took half a minute. Raises ValueError for an unclosed quote."""
    out: list[str] = []
    pos, n = 0, len(line)
    while True:
        while pos < n and line[pos].isspace():
            pos += 1
        if pos >= n:
            return out
        word = []
        while pos < n and not line[pos].isspace():
            m = _SH_PIECE.match(line, pos)
            if not m:
                raise ValueError("No closing quotation")
            piece = m.group(0)
            pos = m.end()
            if piece[0] == "'":
                word.append(piece[1:-1])
            elif piece[0] == '"':
                word.append(re.sub(r'\\(["\\])', r"\1", piece[1:-1]))
            elif piece[0] == "\\":
                word.append(piece[1])
            else:
                word.append(piece)
        out.append("".join(word))


def _clip(msg: str) -> str:
    """Shorten a very long quoted value in an error message."""
    return re.sub(r"(['\"])((?:(?!\1).){60,}?)\1", lambda m: m.group(1) + m.group(2)[:40] + "..." + m.group(1), msg)


def _ipt_address(v: str, family: str) -> None:
    """Raise ValueError unless v is a plain address or CIDR of the family (names are not modelled)."""
    addr, slash, mask = v.partition("/")
    if len(v) > 60:
        raise ValueError("address is too long")
    if family == "ipv4":
        m = _DOTTED.match(addr)
        if not m or any(int(g) > 255 or (len(g) > 1 and g[0] == "0") for g in m.groups()):
            if not re.fullmatch(r"[0-9.]*(/.*)?", v):
                raise _NotModelled(f"{v!r} is not an IPv4 address (host names are not modelled)")
            raise ValueError(f"{v!r} is not a valid IPv4 address")
        top = 32
    else:
        import ipaddress
        try:
            ipaddress.IPv6Address(addr)
        except ValueError:
            if re.search(r"[^0-9a-fA-F:.]", addr):
                raise _NotModelled(f"{v!r} is not an IPv6 address (host names are not modelled)") from None
            raise ValueError(f"{v!r} is not a valid IPv6 address") from None
        top = 128
    if slash:
        if not _INT.match(mask) or (len(mask) > 1 and mask[0] == "0") or int(mask) > top:
            raise ValueError(f"invalid mask {mask!r} in {v!r}")


def _ipt_port(v: str) -> tuple[int, int]:
    lo, colon, hi = v.partition(":")
    if (lo and not _INT.match(lo)) or (hi and not _INT.match(hi)) or not (lo or hi):
        raise ValueError(f"port {v!r} is not a number or number range")
    a, b = int(lo or 0), int(hi or 65535) if colon else int(lo)
    if a > 65535 or b > 65535:
        raise ValueError(f"port {v!r} is above 65535")
    if a > b:
        raise ValueError(f"port range {v!r} is backwards")
    return a, b


def check_ipt_rule(args: list[str], family: str = "ipv4") -> None:
    """Validate the parts of one rule's options (after -A CHAIN) that the kernel's tool is known to reject.

    Raises ValueError("reason") for syntax iptables-restore refuses; anything it cannot judge (unknown modules and
    their options) is accepted. The caller decides what a rejection means (an unsupported rule or a note)."""
    if len(args) > 250:
        raise ValueError("more than 255 arguments on one line")
    seen: dict[str, int] = {}
    mods: list[str] = []
    proto = None
    has_icmp_type = False
    i = 0
    wait = 0   # words that may follow an option of a module RuleCheck does not check (its values)
    while i < len(args):
        a = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else None
        wait, w = 0, wait
        if a == "!":
            wait = w
            if nxt == "!":
                raise ValueError("two '!' in a row")
            if nxt is None:
                raise ValueError("'!' at the end of the rule")
            i += 1
            continue
        if not a.startswith("-") or a == "-":
            if not w:
                raise ValueError(f"unexpected word {a!r} where an option was expected")
            wait = w - 1
            i += 1
            continue
        if not _OPT_SHAPE.match(a):
            raise ValueError(f"unknown option {a!r}")
        key = _ONCE.get(a)
        if key:
            seen[key] = seen.get(key, 0) + 1
            if seen[key] > 1:
                raise ValueError(f"{a} given twice (multiple {key} flags are not allowed)")
            if nxt is None or (nxt.startswith("-") and nxt != "-"):
                raise ValueError(f"option {a} requires an argument")
            if key in ("-s", "-d"):
                if "," in nxt and i and args[i - 1] == "!":
                    raise ValueError("'!' is not allowed with several addresses")
                for one in nxt.split(","):
                    _ipt_address(one, family)
            elif key in ("-i", "-o"):
                if len(nxt) > 15:
                    raise ValueError(f"interface name {nxt!r} is longer than 15 characters")
            elif key == "-p":
                proto = nxt
            i += 2
            continue
        if a in ("-m", "--match"):
            if nxt is None or nxt.startswith("-"):
                raise ValueError(f"option {a} requires an argument")
            mods.append(nxt)
            if nxt == "tcp" and proto not in (None, "tcp", "6"):
                raise ValueError("-m tcp requires -p tcp")
            if nxt == "udp" and proto not in (None, "udp", "17"):
                raise ValueError("-m udp requires -p udp")
            if nxt == "icmp" and proto not in (None, "icmp", "1"):
                raise ValueError("-m icmp requires -p icmp")
            i += 2
            continue
        if a in ("--dport", "--destination-port", "--sport", "--source-port"):
            if nxt is None:
                raise ValueError(f"option {a} requires an argument")
            _ipt_port(nxt)
            i += 2
            continue
        if a in ("--dports", "--destination-ports", "--sports", "--source-ports", "--ports"):
            if "multiport" not in mods:
                raise ValueError(f"{a} needs -m multiport")
            if nxt is None:
                raise ValueError(f"option {a} requires an argument")
            if len(nxt.split(",")) > 15:
                raise ValueError("multiport takes at most 15 ports")
            for part in nxt.split(","):
                _ipt_port(part)
            i += 2
            continue
        if a == "--comment":
            if "comment" not in mods:
                raise ValueError("--comment needs -m comment")
            if nxt is None:
                raise ValueError("option --comment requires an argument")
            if len(nxt) > 255:
                raise ValueError("comment is longer than 255 characters")
            i += 2
            continue
        if a in ("--icmp-type", "--icmpv6-type"):
            if nxt is None:
                raise ValueError(f"option {a} requires an argument")
            has_icmp_type = True
            m = re.fullmatch(r"([0-9]+)(?:/(.*))?", nxt)
            if m and (int(m.group(1)) > 255 or (m.group(2) is not None and (not _INT.match(m.group(2))
                                                                        or int(m.group(2)) > 255))):
                raise ValueError(f"icmp type/code {nxt!r} is not valid")
            i += 2
            continue
        if a == "--limit":
            if nxt is None or not _LIMIT_RATE.match(nxt):
                raise ValueError(f"bad rate {nxt!r} for --limit")
            i += 2
            continue
        if a in ("--state", "--ctstate"):
            if nxt is None:
                raise ValueError(f"option {a} requires an argument")
            bad = [x for x in nxt.upper().split(",") if x not in _IPT_STATES]
            if bad:
                raise ValueError(f"unknown connection state {bad[0]!r}")
        if a in _ONE_VALUE and nxt is not None:
            i += 2
            continue
        wait = 2   # an option of a module RuleCheck does not check: up to two plain words after it are its values
        i += 1
    if "icmp" in mods and not has_icmp_type:
        raise ValueError('-m icmp needs --icmp-type')


def _range_cidrs(lo: str, hi: str) -> list[str]:
    """An address range (both ends included) as CIDRs."""
    import ipaddress
    try:
        a, b = ipaddress.ip_address(lo), ipaddress.ip_address(hi)
        return [str(n) for n in ipaddress.summarize_address_range(a, b)]
    except (ValueError, TypeError):
        raise ValueError(f"address range {lo}-{hi} is not valid") from None


NEED_LOCAL = ("it depends on which addresses belong to the firewall itself; list them under \"local\" in the "
              "interfaces file")
# iptables options that narrow a rule by something outside the model: option -> (number of values, what it is).
# Every match of a rule must hold, so the rule can still only match inside its other fields.
_IPT_PARTIAL = {"--sport": (1, "source port"), "--source-port": (1, "source port"), "--sports": (1, "source port"),
                "--source-ports": (1, "source port"), "--limit": (1, "rate limit"), "--limit-burst": (1, "rate limit"),
                "--mark": (1, "packet mark"), "--match-set": (2, "ipset"), "--src-type": (1, "source address type"),
                "--dst-type": (1, "destination address type")}
_IPT_PARTIAL_MODULES = {"limit", "mark", "set", "addrtype"}


def parse_iptables_rule(args: list[str], lineno: int, family: str = "ipv4",
                        local: list[str] | None = None) -> tuple[dict, str | None, str]:
    """One -A rule. ``family`` "ipv6" parses ip6tables-save (host /128, -p ipv6-icmp, --icmpv6-type). ``local``: the
    firewall's own addresses, when the user listed them. The reason is Bounded when the rule can only match inside
    the fields that were read."""
    src_line = _at("-A " + " ".join(shlex.quote(a) for a in args), lineno)
    host = "/128" if family == "ipv6" else "/32"
    r = {"id": f"line-{lineno}", "action": None, "src": "any", "dst": "any", "protocol": "tcp", "ports": "any"}
    proto = None
    partial: list[str] = []   # what the rule also depends on and RuleCheck does not model
    extra: list[dict] = []    # further conditions on the same fields
    if "--comment" in args[:-1]:
        r["id"] = args[args.index("--comment") + 1]

    def nets(v: str):
        out = [x if "/" in x else x + host for x in v.split(",")]
        for x in out:
            parse_ip_network(x)
        return out[0] if len(out) == 1 else out

    i = 0
    try:
        check_ipt_rule(args, family)
        while i < len(args):
            a = args[i]
            nxt = args[i + 1] if i + 1 < len(args) else None
            neg = a == "!"
            if neg and nxt in ("--dport", "--destination-port", "--dports", "--destination-ports") and i + 2 < len(args):
                r["ports"] = other_ports(_ports_from(args[i + 2]))
                if not r["ports"]:
                    extra.append(NOTHING)
                    r["ports"] = "any"
                i += 3
                continue
            opt, val = (nxt, i + 2) if neg else (a, i + 1)
            if opt in _IPT_PARTIAL:
                count, what = _IPT_PARTIAL[opt]
                if val + count > len(args):
                    raise ValueError(f"option {opt} requires an argument")
                if opt == "--dst-type" and args[val] == "LOCAL":
                    if local:
                        extra.append({"dst_except" if neg else "dst": local})
                    else:
                        partial.append(NEED_LOCAL)
                else:
                    partial.append(f"{what} ({' '.join(args[i:val + count])}) is not modelled")
                i = val + count
            elif opt in ("--src-range", "--dst-range") and val < len(args):
                lo, _, hi = args[val].partition("-")
                extra.append({opt[2:5] + ("_except" if neg else ""): _range_cidrs(lo, hi or lo)})
                i = val + 1
            elif a in ("-s", "--source"):
                r["src"] = nets(nxt)
                i += 2
            elif a in ("-d", "--destination"):
                r["dst"] = nets(nxt)
                i += 2
            elif a == "!" and nxt in ("-s", "--source", "-d", "--destination") and i + 2 < len(args):
                r["src_except" if nxt in ("-s", "--source") else "dst_except"] = nets(args[i + 2])
                i += 3
            elif a in ("-p", "--protocol"):
                proto = nxt
                i += 2
            elif a in ("-i", "--in-interface", "-o", "--out-interface"):
                key = "in_interface" if a in ("-i", "--in-interface") else "out_interface"
                if key in r:
                    raise ValueError(f"two {a} matches")
                r[key] = nxt
                i += 2
            elif a == "!" and nxt in ("-i", "--in-interface", "-o", "--out-interface") and i + 2 < len(args):
                key = ("in_interface" if nxt in ("-i", "--in-interface") else "out_interface") + "_except"
                r[key] = args[i + 2]
                i += 3
            elif a == "-m" and (nxt in ("tcp", "udp", "icmp", "icmp6", "icmpv6", "comment", "multiport", "iprange")
                                or nxt in _IPT_PARTIAL_MODULES):
                i += 2
            elif a in ("--icmp-type", "--icmpv6-type"):
                if (a == "--icmpv6-type") != (family == "ipv6"):
                    raise ValueError(f"{a} in an {family} ruleset")
                r["icmp_types"] = "any" if nxt == "any" else [int(nxt) if nxt.isdigit() else nxt]  # "3/4": code
                i += 2
            elif a in ("--dport", "--destination-port", "--dports", "--destination-ports"):
                r["ports"] = _ports_from(nxt)
                i += 2
            elif a == "--comment":
                r["id"] = nxt
                i += 2
            elif a in ("-j", "--jump"):
                if nxt == "ACCEPT":
                    r["action"] = "allow"
                elif nxt in ("DROP", "REJECT"):
                    r["action"] = "deny"
                else:
                    raise ValueError(f"target {nxt} is not modelled")
                i += 2
                if nxt == "REJECT":
                    while i < len(args) and args[i].startswith("--reject"):
                        i += 2
            elif a == "!":
                raise ValueError("negated match")
            else:
                raise ValueError(f"option {a}{' ' + nxt if nxt and not nxt.startswith('-') else ''} is not modelled")
        if r["action"] is None:
            raise ValueError("no ACCEPT/DROP/REJECT target")
        icmp_name = {"ipv4": ("icmp", "1"), "ipv6": ("ipv6-icmp", "icmpv6", "icmp6", "58")}[family]
        if proto in icmp_name:
            if r["ports"] != "any":
                raise ValueError("ports on an icmp rule")
            r["protocol"] = "icmp" if family == "ipv4" else "icmpv6"
            del r["ports"]
            r.setdefault("icmp_types", "any")
            _parse_icmp_types(r["icmp_types"], r["protocol"])
        elif family == "ipv6" and proto in ("icmp", "1"):
            raise ValueError("-p icmp in ip6tables matches ICMPv4 carried in IPv6, which is not modelled; "
                             "use -p ipv6-icmp")
        elif "icmp_types" in r:
            raise ValueError("--icmp-type without -p icmp")
        elif proto in ("tcp", "6", "udp", "17"):
            r["protocol"] = {"6": "tcp", "17": "udp"}.get(proto, proto)
        elif proto in (None, "all", "0") and r["ports"] == "any":
            r["protocol"] = "any"  # every protocol; exact for the modelled tcp and udp flows
        else:
            raise ValueError(f"protocol {proto} is not modelled (only tcp, udp, icmp, ipv6-icmp)")
        return _with_extra(r, extra), Bounded("; ".join(dict.fromkeys(partial))) if partial else None, src_line
    except (ValueError, TypeError, AttributeError) as e:
        return _placeholder(r["id"]), _clip(str(e)), src_line


def _with_extra(r: dict, extra: list[dict]) -> dict:
    """The rule with further conditions on its fields added (exact; NOTHING when they contradict each other)."""
    if not extra:
        return r
    m: dict | None = match_of(r)
    for x in extra:
        m = NOTHING if x is NOTHING else intersect(m, x)
        if m is None or m is NOTHING:
            m = dict(NOTHING)
            break
    return rule_with(r, m)


def _take_state(body: list[str]) -> tuple[list[str], set[str] | None]:
    """Take a connection-state match out of a rule's options: (the other options, the states in lower case or None)."""
    for i in range(len(body) - 3):
        if (body[i:i + 3] in (["-m", "state", "--state"], ["-m", "conntrack", "--ctstate"], ["-m", "conntrack", "--state"])
                and (i == 0 or body[i - 1] != "--comment")):
            return body[:i] + body[i + 4:], {x.lower() for x in body[i + 3].split(",")}
    return body, None


def _by_state(parsed: tuple, states: set[str] | None, ct: str | None, families: tuple[str, ...]) -> list[tuple]:
    """A parsed rule or jump condition as the packets RuleCheck asks about see it, [] when it never matches them.

    ``ct`` None: the first packet of a new connection. NEW in the set is always true for it (ICMP: _split_ct_new).
    DNAT without NEW is true exactly when a DNAT rule translated the connection (firewalld's iptables backend writes
    --ctstate RELATED,ESTABLISHED,DNAT). Any other set never matches. ``ct`` "established", ...: packets in that
    state (scope.py)."""
    r, why, src = parsed
    if states is None:
        return [parsed]
    if ct:
        if ct in states:
            return [parsed]
        if "dnat" in states:
            doubt = "whether an open connection was DNATed is not modelled"
            return [(r, Bounded(doubt) if why is None or isinstance(why, Bounded) else why, src)]
        return []
    if "new" in states:
        return _split_ct_new(parsed, states, families)
    if "dnat" in states:
        return [({**r, "ct_status": "dnat"}, why, src)]
    return []


# ICMP messages that conntrack can track as the first packet of a NEW connection (Linux nf_conntrack_proto_icmp /
# _icmpv6 "valid_new"): echo, timestamp, info and address-mask requests; ICMPv6 echo request and node info query.
# Any other ICMP message (errors, replies, router messages, unknown types) is never in state NEW: it is RELATED or
# ESTABLISHED when it belongs to a connection and INVALID otherwise.
_ICMP_NEW_TYPES = {"icmp": (8, 13, 15, 17), "icmpv6": (128, 139)}
_CT_NOT_NEW = {"established", "related", "invalid", "untracked"}


def _icmp_items(ranges: list[tuple[int, int]]) -> list:
    """(lo, hi) ranges on the type*256+code axis -> icmp_types entries (whole types merged into "a-b")."""
    out, run = [], None
    for lo, hi in sorted(ranges):
        for t in range(lo >> 8, (hi >> 8) + 1):
            clo = lo & 255 if t == lo >> 8 else 0
            chi = hi & 255 if t == hi >> 8 else 255
            if clo == 0 and chi == 255:
                run = [run[0], t] if run and run[1] == t - 1 else (out.append(run) if run else None) or [t, t]
            else:
                if run:
                    out.append(run)
                    run = None
                out.append(f"{t}/{clo}-{chi}")
    if run:
        out.append(run)
    return [x if isinstance(x, str) else (x[0] if x[0] == x[1] else f"{x[0]}-{x[1]}") for x in out]


def _rule_families(r: dict, default: tuple[str, ...]) -> tuple[str, ...]:
    if r.get("family"):
        return (r["family"],)
    text = " ".join(str(r.get(k)) for k in ("src", "dst"))
    v6, v4 = ":" in text, bool(re.search(r"\d+\.\d+\.\d+\.\d+", text))
    return ("ipv6",) if v6 and not v4 else ("ipv4",) if v4 and not v6 else default


def _split_ct_new(parsed: tuple, states: set[str], families: tuple[str, ...]) -> list[tuple]:
    """A rule with a connection-state match that includes NEW, as rules RuleCheck can evaluate exactly.

    For tcp and udp (and ICMP requests) the first packet of a connection is NEW, so the state match is always true.
    Other ICMP messages are never NEW: when the state set has no ESTABLISHED/RELATED/INVALID/UNTRACKED they can
    never match (the kernel suite found RuleCheck treating them as matching: hard tests B10); otherwise whether they
    match depends on conntrack state RuleCheck does not track, so that part becomes a partly modelled (bounded) rule.
    """
    r, why, src = parsed
    proto = r.get("protocol")
    if why is not None or proto not in ("any", "icmp", "icmpv6"):
        return [parsed]
    states = {x.lower() for x in states}
    unknown_rest = bool(states & _CT_NOT_NEW)
    parts: list[tuple[str, dict, object]] = []
    if proto == "any":
        for p in ("tcp", "udp"):
            parts.append((p, {**r, "protocol": p, "ports": "any"}, None))
        icmps, types = [p for p, f in (("icmp", "ipv4"), ("icmpv6", "ipv6")) if f in _rule_families(r, families)], "any"
    else:
        icmps, types = [proto], r.get("icmp_types", "any")
    for p in icmps:
        base = {k: v for k, v in r.items() if k != "ports"}
        base["protocol"] = p
        have = [(x.low, x.high) for x in (_parse_icmp_types(types, p) or ())] or [(0, 65535)]
        new = [(t * 256, t * 256 + 255) for t in _ICMP_NEW_TYPES[p]]
        inside, rest = [], []
        for lo, hi in have:
            cuts = [(max(lo, a), min(hi, b)) for a, b in new if max(lo, a) <= min(hi, b)]
            inside += cuts
            cur = lo
            for a, b in sorted(cuts):
                if cur < a:
                    rest.append((cur, a - 1))
                cur = b + 1
            if cur <= hi:
                rest.append((cur, hi))
        if inside:
            parts.append((f"{p} new", {**base, "icmp_types": _icmp_items(inside)}, None))
        if rest and unknown_rest:
            parts.append((f"{p} other", {**base, "icmp_types": _icmp_items(rest)},
                          Bounded(f"{p} messages other than requests are never a NEW connection; whether this "
                                  f"{','.join(sorted(states))} rule matches them depends on connection state")))
    if len(parts) == 1:
        return [({**parts[0][1], "id": r["id"]}, parts[0][2], src)]
    return [({**d, "id": f"{r['id']} [{tag}]"}, w, src) for tag, d, w in parts]


def _ipt_prepass(text: str, path: str, family: str) -> dict[int, str]:
    """Check an iptables-restore file's structure (exit 2 with file:line on a fault the kernel's tool refuses) and
    return {line number: reason} for -A rules whose options it refuses (the caller marks the ones it reads
    unsupported and notes the rest). Plain "-P/-A" command lists (no *table lines) are checked lightly."""
    lines = text.splitlines()
    restore = any(l.strip().startswith("*") for l in lines)

    def fail(n: int, msg: str):
        raise ImportProblem(f"{path}:{n}: {_clip(msg)}")

    if restore and "\r\n" in text:
        n = next(i for i, l in enumerate(text.split("\n"), 1) if l.endswith("\r"))
        fail(n, "line ends with a carriage return (Windows line endings); iptables-restore refuses such files, "
                "convert the file to Unix line endings")
    bad: dict[int, str] = {}
    table = table_line = None
    declared: set[str] = set()
    for n, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            parts = _shsplit(line)
        except ValueError:
            fail(n, "unbalanced quote")
        if not parts:
            continue
        if line.startswith("*"):
            if not re.fullmatch(r"\*[A-Za-z0-9_]+", line):
                fail(n, f"{line!r} is not a table line (expected *filter, *nat, ...)")
            if table is not None:
                fail(n, f"table '{table}' (line {table_line}) has no COMMIT before this *{line[1:]} line")
            if line[1:] not in _IPT_BUILTIN:
                fail(n, f"unknown table '{line[1:]}' (iptables has filter, nat, mangle, raw, security)")
            table, table_line = line[1:], n
            declared = set(_IPT_BUILTIN[table])
            continue
        if line == "COMMIT":
            if restore and table is None:
                fail(n, "COMMIT without a matching *table line")
            table = None
            continue
        if line.startswith(":"):
            if restore and table is None:
                fail(n, "chain line before any *table line")
            if len(parts) < 2 or len(parts) > 3 or (len(parts) == 3 and not re.fullmatch(r"\[\d+:\d+\]", parts[2])):
                fail(n, f"chain line {line!r} must look like ':NAME POLICY [packets:bytes]'")
            name, pol = parts[0][1:], parts[1]
            if not name or len(name) > 28 or name[0] in "-!":
                fail(n, f"chain name {name!r} is empty, longer than 28 characters or starts with '-' or '!'")
            if table is not None and name in _IPT_BUILTIN[table]:
                if pol not in _IPT_POLICY:
                    fail(n, f"policy {pol!r} for built-in chain {name} must be ACCEPT or DROP")
            elif table is not None and pol != "-":
                fail(n, f"policy {pol!r} for user-defined chain {name}: expected '-'")
            declared.add(name)
            continue
        if restore and table is None:
            fail(n, "rule line before any *table line")
        if parts[0] in ("iptables", "ip6tables"):
            continue  # a shell command line in a mixed script; read as before
        if parts[0] not in _IPT_COMMANDS:
            fail(n, f"{parts[0]!r} is not an iptables command (expected :CHAIN, -A, -N, -P, ... or COMMIT)")
        if len(parts) > 255:
            fail(n, "more than 255 arguments on one line (iptables-restore cannot parse it)")
        if parts[0] in ("-A", "-I", "-N", "-X", "-F", "-Z", "-D", "-R", "-P", "-E"):
            if len(parts) < 2 and parts[0] != "-F" and parts[0] != "-X" and parts[0] != "-Z":
                fail(n, f"option {parts[0]} requires an argument (a chain name)")
            if len(parts) > 1 and len(parts[1]) > 28:
                fail(n, f"chain name {parts[1][:30]!r}... is longer than 28 characters")
        if parts[0] == "-N" and len(parts) > 1:
            declared.add(parts[1])
        elif parts[0] in ("-A", "-I") and len(parts) > 1:
            if restore and parts[1] not in declared:
                fail(n, f"chain {parts[1]!r} does not exist in table {table} (no ':{parts[1]} -' line or -N before it)")
            body = parts[2:]
            if parts[0] == "-I" and body and body[0].isdigit():
                body = body[1:]
            try:
                check_ipt_rule(body, family)
            except ValueError as e:
                bad[n] = (("?" if isinstance(e, _NotModelled) else "") + _clip(str(e)))
    if table is not None:
        fail(len(lines), f"table '{table}' (line {table_line}) has no COMMIT")
    return bad


def import_iptables(text: str, path: str = "<iptables>", interfaces: dict | None = None,
                    family: str | None = None, ct: str | None = None) -> Config:
    """iptables-save (IPv4) or ip6tables-save (IPv6) output. Each covers one address family,
    so the other family is reported as unknown (decided by the other tool's ruleset)."""
    if family is None:
        family = "ipv6" if _looks_ip6tables(text) else "ipv4"
    bad_lines = _ipt_prepass(text, path, family)
    table = "filter"
    policy = policy_line = None
    other_tables: dict[str, tuple[dict, dict]] = {}
    chains: dict[str, list[tuple[int, list[str]]]] = {"FORWARD": []}
    nat_chains: dict[str, list[tuple[int, list[str]]]] = {"PREROUTING": [], "POSTROUTING": []}
    notes: list[str] = []
    for n, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#") or line == "COMMIT":
            continue
        if line.startswith("*"):
            table = line[1:]
            continue
        parts = _shsplit(line)
        if parts[0] in ("iptables", "ip6tables"):
            parts = parts[1:]
            if parts[:2] == ["-t", "nat"]:
                parts, cur_table = parts[2:], "nat"
            elif parts[:1] == ["-t"]:
                continue
            else:
                cur_table = "filter"
        else:
            cur_table = table
        if cur_table == "nat":
            if line.startswith(":") and line.split()[1:2] == ["-"]:
                nat_chains.setdefault(line[1:].split()[0], [])
            elif parts[:1] == ["-N"]:
                nat_chains.setdefault(parts[1], [])
            elif parts[:1] == ["-A"]:
                nat_chains.setdefault(parts[1], []).append((n, parts[2:]))
            continue
        if cur_table != "filter":
            other = other_tables.setdefault(cur_table, ({}, {}))
            if line.startswith(":"):
                cname, pol = line[1:].split()[:2]
                other[0].setdefault(cname, [])
                other[1][cname] = (pol, _at(line, n))
            elif parts[:1] == ["-A"]:
                other[0].setdefault(parts[1], []).append((n, parts[2:]))
            continue
        if line.startswith(":"):
            name, pol = line[1:].split()[:2]
            if name == "FORWARD":
                policy = {"DROP": "deny", "ACCEPT": "accept"}.get(pol, pol)
                policy_line = _at(line, n)
            elif pol == "-":
                chains.setdefault(name, [])
            continue
        if parts[:2] == ["-P", "FORWARD"]:
            policy = {"DROP": "deny", "ACCEPT": "accept"}.get(parts[2], parts[2])
            policy_line = _at(line, n)
        elif parts[:1] == ["-N"]:
            chains.setdefault(parts[1], [])
        elif parts[:1] == ["-A"]:
            chains.setdefault(parts[1], []).append((n, parts[2:]))
    for name in chains:
        if name not in ("FORWARD", "INPUT", "OUTPUT") and not _reachable(chains, name):
            notes.append(f"chain {name} is not reachable from FORWARD; ignored")
    local = _local_addresses(interfaces, family)
    rules: list[tuple[dict, str | None, str]] = []
    _expand_ipt(chains, "FORWARD", rules, notes, family, ct, local)
    seen_lines = {getattr(src, "line", None) for _, _, src in rules}
    seen_lines |= {n for ch in nat_chains.values() for n, _ in ch}
    for n, why in sorted(bad_lines.items()):
        if n in seen_lines:
            continue
        if why.startswith("?"):
            notes.append(f"line {n}: {why[1:]} (RuleCheck does not read this line)")
        else:   # a line RuleCheck does not read, but the kernel's tool refuses it: the file cannot be loaded
            raise ImportProblem(f"{path}:{n}: {why}; iptables-restore refuses this line, so it refuses the whole file")
    if policy == "accept":
        rules.append(_policy_rule("FORWARD policy ACCEPT", policy_line))
        policy = "deny"
    fmt = "ip6tables-save" if family == "ipv6" else "iptables-save"
    other = "ip6tables" if family == "ipv4" else "iptables"
    notes.append(f"{fmt} filters {family} only; {'ipv6' if family == 'ipv4' else 'ipv4'} traffic is "
                 f"reported unknown (it is decided by the {other} ruleset)")
    nat = {"dnat": _expand_ipt_nat(nat_chains, "PREROUTING", "dnat", family, local, notes),
           "snat": _expand_ipt_nat(nat_chains, "POSTROUTING", "snat", family, local, notes)}
    interfaces = _with_docker_bridges(interfaces, "DOCKER" in chains or "DOCKER" in nat_chains, nat["snat"], notes)
    cfg = _finish(Path(path).stem, path, fmt, rules, policy, notes, interfaces, families=[family], nat=nat)
    for tname, chain, when in (("raw", "PREROUTING", "before"), ("mangle", "PREROUTING", "before"),
                               ("mangle", "FORWARD", "after")):
        tchains, pols = other_tables.get(tname, ({}, {}))
        pol, src = pols.get(chain, ("ACCEPT", ""))
        early: list[tuple] = []
        if tchains.get(chain):
            _expand_ipt(tchains, chain, early, [], family, None, local, NON_TERMINATING + _PACKET_CHANGES)
            early = _early_chain(early)
        if early or pol == "DROP":
            early += [] if pol == "DROP" else [_policy_rule(f"{chain} policy ACCEPT", src)]
            cfg.early.append((f"the {tname} table ({chain})", when,
                              _finish(tname, path, fmt, early, "deny", [], interfaces, families=[family])))
    return cfg


def _policy_rule(rid: str, src: str) -> tuple[dict, None, str]:
    """A chain policy of ACCEPT: whatever no rule decided is allowed."""
    return ({"id": rid, "action": "allow", "src": "any", "dst": "any", "protocol": "any", "ports": "any"}, None, src)


class InterfaceMap(dict):
    """The "interfaces" of a rulecheck-interfaces-v1 file, with the firewall's own addresses (``local``, CIDRs)."""

    local: list[str] = []


def _local_addresses(interfaces: dict | None, family: str | None = None) -> list[str]:
    return [c for c in getattr(interfaces, "local", [])
            if family is None or (":" in c) == (family == "ipv6")]


_DOCKER_BRIDGE = re.compile(r"docker0|docker_gwbridge|br-[0-9a-f]{12}")


def _with_docker_bridges(interfaces: dict | None, docker: bool, snat: list[tuple], notes: list[str]) -> dict | None:
    """Add Docker's bridges to the routing map. Docker itself writes one rule per network, "traffic from SUBNET that
    does not leave through BRIDGE is masqueraded", which says which addresses are behind the bridge. Only names that
    Docker generates count, and a name or subnet the user's own map has is left alone."""
    if not docker:
        return interfaces
    found: dict[str, list[str]] = {}
    for r, why, _ in snat:
        names = r.get("out_interface_except")
        names = [names] if isinstance(names, str) else names or []
        src = [r["src"]] if isinstance(r.get("src"), str) else r.get("src") or []
        if (why is None and r.get("to") == "masquerade" and len(names) == 1 and len(src) == 1 and "/" in src[0]
                and _DOCKER_BRIDGE.fullmatch(names[0]) and "src_except" not in r and "dst" not in match_of(r)):
            found.setdefault(names[0], []).append(src[0])
    have = {c for v in (interfaces or {}).values() for c in (v if isinstance(v, list) else [])}
    owners = [c for v in found.values() for c in v]
    new = {k: list(dict.fromkeys(v)) for k, v in found.items()
           if k not in (interfaces or {}) and not have & set(v) and all(owners.count(c) == v.count(c) for c in v)}
    if not new:
        return interfaces
    notes.append("which addresses are behind Docker's bridges was taken from Docker's own MASQUERADE rules: "
                 + "; ".join(f"{k} = {', '.join(v)}" for k, v in new.items()))
    out = InterfaceMap({**(interfaces or {}), **new})
    out.local = getattr(interfaces, "local", [])
    return out


def _nat_port(p: str) -> int:
    if not _INT.match(p) or int(p) > 65535:
        raise ValueError(f"port {p!r} is not a number from 0 to 65535")
    return int(p)


def _nat_target(value: str, family: str, with_port: bool) -> tuple[str, int | None]:
    """'10.0.0.1', '10.0.0.1:8443', '[2001:db8::1]:443' -> (address, port or None)."""
    if "-" in value:
        raise ValueError(f"address or port range {value} is not modelled (one address and port)")
    port = None
    if value.startswith("["):
        addr, _, rest = value[1:].partition("]")
        if rest.startswith(":"):
            port = _nat_port(rest[1:])
    elif family == "ipv4" and ":" in value:
        addr, p = value.split(":", 1)
        port = _nat_port(p)
    else:
        addr = value
    _ipt_address(addr, family)
    if port is not None and not with_port:
        raise ValueError("source port translation is not modelled")
    return addr, port


def nat_raw(r: dict, kind: str, target: str, to: str | None = None, to_port: int | None = None) -> dict:
    """A RuleCheck nat rule from a parsed match (rule dict) and the NAT verdict."""
    raw = {k: v for k, v in r.items() if k != "action"}
    if target == "exempt":
        raw["no_nat"] = True
    elif target == "masquerade":
        raw["to"] = "masquerade"
    else:
        raw["to"] = to
        if to_port is not None:
            raw["to_port"] = to_port
    return raw


def _ipt_nat(args: list[str], lineno: int, family: str, kind: str, chain: str | None = None,
             local: list[str] | None = None) -> tuple[dict, str | None, str]:
    chain = chain or ("PREROUTING" if kind == "dnat" else "POSTROUTING")
    src_line = _at(f"-A {chain} " + " ".join(shlex.quote(a) for a in args), lineno)
    rid = args[args.index("--comment") + 1] if "--comment" in args[:-1] else f"nat-line-{lineno}"
    rid = rid.removeprefix("nat:")  # RuleCheck's own export tags NAT rules "nat:<id>"
    placeholder = {"id": rid, "to": "0.0.0.0" if family == "ipv4" else "::"}
    try:
        check_ipt_rule(args, family)
        j = _ipt_target(args)
        if j is None:
            raise ValueError("no -j target")
        target = args[j + 1]
        rest = args[j + 2:]
        r, why, _ = parse_iptables_rule(args[:j] + ["-j", "ACCEPT"], lineno, family, local)
        if why and not isinstance(why, Bounded):
            raise ValueError(why)
        r["id"] = rid
        to, to_port, how = None, None, "to"
        try:
            if kind == "dnat" and target == "DNAT":
                if rest[:1] != ["--to-destination"] or len(rest) != 2:
                    raise ValueError(f"DNAT options {' '.join(rest)} are not modelled")
                to, to_port = _nat_target(rest[1], family, True)
            elif kind == "snat" and target == "SNAT":
                if rest[:1] != ["--to-source"] or len(rest) != 2:
                    raise ValueError(f"SNAT options {' '.join(rest)} are not modelled")
                to, _ = _nat_target(rest[1], family, False)
            elif kind == "snat" and target == "MASQUERADE":
                if rest:
                    raise ValueError(f"MASQUERADE options {' '.join(rest)} are not modelled")
                how = "masquerade"
            elif target in ("ACCEPT", "RETURN") and not rest:
                how = "exempt"
            else:
                raise ValueError(f"nat target {target} is not modelled (DNAT, SNAT, MASQUERADE, ACCEPT, RETURN)")
        except ValueError as e:   # what it matches is known, what it does is not
            return nat_raw(r, kind, "exempt"), Bounded("; ".join(x for x in (str(e), why) if x)), src_line
        return nat_raw(r, kind, how, to, to_port), why, src_line
    except (ValueError, IndexError) as e:
        return placeholder, str(e), src_line


def _nat_placeholder(rid: str, match: dict) -> dict:
    return rule_with({"id": rid, "no_nat": True}, match) if match else {"id": rid, "to": "0.0.0.0"}


def _expand_ipt_nat(chains, base: str, kind: str, family: str, local, notes: list[str]) -> list[tuple]:
    """The rules of a nat base chain in evaluation order, user chains (Docker's DOCKER chain) inlined."""
    out: list[tuple] = []

    def read(n, body, chain, stack):
        src = _at(f"-A {chain} " + " ".join(shlex.quote(a) for a in body), n)
        try:
            check_ipt_rule(body, family)
        except ValueError as e:
            return [Step("rule", [(_nat_placeholder(f"nat-line-{n}", {}), _clip(str(e)), src)])]
        j = _ipt_target(body)
        target = body[j + 1] if j is not None else None
        if target in NON_TERMINATING:
            notes.append(f"line {n}: {target} rule skipped (it never decides a packet)")
            return []
        rest, states = _take_state(body)   # only the first packet of a connection sees the nat table: it is NEW
        inner = target in chains or (target == "RETURN" and len(stack) > 1)
        if inner:
            j = _ipt_target(rest)
            r = parse_iptables_rule(rest[:j] + ["-j", "ACCEPT"] + rest[j + 2:], n, family, local)
        else:
            r = _ipt_nat(rest, n, family, kind, chain, local)
        if states is not None and "new" not in states:
            if "dnat" not in states:
                return []
            if r[1] is None or isinstance(r[1], Bounded):
                r = (r[0], Bounded("whether the connection was DNATed is not modelled in a nat rule"), src)
        if not inner:
            return [Step("rule", [r])]
        return [Step("return" if target == "RETURN" else "goto" if body[_ipt_target(body)] in ("-g", "--goto") else "jump",
                     [r], target)]

    Walk(chains, read, lambda r, why, src: out.append((r, why, src)), _nat_placeholder, (family,)).run(base)
    return out


def _looks_ip6tables(text: str) -> bool:
    if re.search(r"^#.*ip6tables-save", text, re.M) or re.search(r"^ip6tables\s", text, re.M):
        return True
    return bool(re.search(r"\s(?:-s|-d|--source|--destination)\s+[0-9a-fA-F]*:[0-9a-fA-F:.]*(?:/\d+)?\s", text)
                or re.search(r"(?:ipv6-icmp|--icmpv6-type)", text))


def _ipt_target(body: list[str]) -> int | None:
    """Index of the -j/-g option of a rule (not one that is the value of --comment or --log-prefix)."""
    for i, a in enumerate(body[:-1]):
        if a in ("-j", "--jump", "-g", "--goto") and (i == 0 or body[i - 1] not in ("--comment", "--log-prefix")):
            return i
    return None


def _reachable(chains, target, start="FORWARD", seen=None):
    seen = seen or set()
    if start in seen:
        return False
    seen.add(start)
    for _, body in chains.get(start, []):
        i = _ipt_target(body)
        if i is not None:
            j = body[i + 1]
            if j == target or (j in chains and _reachable(chains, target, j, seen)):
                return True
    return False


NON_TERMINATING = ("LOG", "NFLOG")
# targets of the raw and mangle tables that change or mark a packet, or skip conntrack, but never drop it
_PACKET_CHANGES = ("MARK", "CONNMARK", "TCPMSS", "CT", "NOTRACK", "TRACE", "TOS", "DSCP", "TTL", "HL", "CHECKSUM",
                   "CLASSIFY", "SET")


def _without_proto_modules(body: list[str]) -> str:
    """Rule text without the redundant "-m tcp"/"-m udp"/"-m icmp" that iptables-save adds."""
    out, i = [], 0
    while i < len(body):
        if body[i] == "-m" and i + 1 < len(body) and body[i + 1] in ("tcp", "udp", "icmp", "icmp6"):
            i += 2
            continue
        out.append(shlex.quote(body[i]))
        i += 1
    return " ".join(out)


def _filter_placeholder(rid: str, match: dict) -> dict:
    return rule_with({"id": rid, "action": "deny"}, match) if match else _placeholder(rid)


def _expand_ipt(chains, name, rules, notes, family="ipv4", ct=None, local=None, skip=NON_TERMINATING):
    """Append chain `name`'s rules in evaluation order, with jumps, gotos and RETURNs flattened (matches.Walk).
    ``ct``: read the rules as packets in that connection state see them (scope.py); None = a new connection.
    """

    def read(n, body, chain, stack):
        text = _at("-A " + " ".join(body), n)
        try:
            check_ipt_rule(body, family)
        except ValueError as e:
            return [Step("rule", [(_placeholder(f"line-{n}"), _clip(str(e)), text)])]
        body, states = _take_state(body)
        j = _ipt_target(body)
        target = body[j + 1] if j is not None else None
        if states is not None and not ct and not states & {"new", "dnat"}:
            if states == {"invalid"}:
                notes.append(f"line {n}: " + (INVALID_ICMP_NOTE if target in ("DROP", "REJECT") else
                                              "rule matches only conntrack-INVALID packets; it cannot decide a new connection"))
            elif target == "ACCEPT":
                notes.append(f"line {n}: {RETURN_TRAFFIC_NOTE}")
            else:
                notes.append(f"line {n}: rule matches only established/related packets; "
                             "it cannot decide a new connection")
            return []
        if target in skip:
            # LOG/NFLOG never accept or drop: evaluation always continues with the next rule, so the
            # rule's matches (even unmodelled ones such as -m limit) cannot change any decision.
            notes.append(f"line {n}: {target} rule skipped (it never decides a packet)")
            return []
        if target in chains or target == "RETURN":
            cond = parse_iptables_rule(body[:j] + ["-j", "ACCEPT"] + body[j + 2:], n, family, local)
            cond = (cond[0], cond[1], text)
            kind = "return" if target == "RETURN" else "goto" if body[j] in ("-g", "--goto") else "jump"
            parts = _by_state(cond, states, ct, (family,))
            return [Step(kind, parts, target)] if parts else []
        r = parse_iptables_rule(body, n, family, local)
        parts = _by_state(r, states, ct, (family,))
        if not parts:
            if not ct:
                notes.append(f"line {n}: rule can never match (it matches only ICMP messages that are never a NEW "
                             "connection, and its state set is NEW)")
            return []
        if len(parts) == 1:
            d = parts[0][0]
            if states and not ct and "new" not in states:
                if d["id"] == f"line-{n}":
                    d["id"] = f"{chain}: ctstate DNAT {target}"
            elif chain != name and d["id"] == f"line-{n}":
                # Rule inlined from a user chain (ufw, firewalld's iptables backend, hand-written chains):
                # name it by chain and content, so the same rule keeps its name when others are inserted.
                d["id"] = f"{chain}: " + _without_proto_modules(body)
        return [Step("rule", parts)]

    Walk(chains, read, lambda r, why, src: rules.append((r, why, src)), _filter_placeholder, (family,)).run(name)


# ----------------------------------------------------------------- nftables

_TOKEN = re.compile(r'"[^"]*"|\{[^}]*\}|\S+')


def _nft_set(tok: str) -> list[str]:
    tok = tok.strip()
    if tok.startswith("{"):
        return [x.strip() for x in tok.strip("{}").split(",") if x.strip()]
    return [tok]


@dataclass
class NftSet:
    """A named set (or verdict map) of a table. ``why``: the reason its elements cannot be relied on, or None."""

    elements: list[str] = field(default_factory=list)   # "10.0.0.1", "80-90", '"eth0"'; for a map "KEY : VERDICT"
    why: str | None = None
    is_map: bool = False


@dataclass
class NftTable:
    family: str
    name: str
    chains: dict[str, list[tuple[int, str]]] = field(default_factory=dict)
    base: dict[str, dict] = field(default_factory=dict)   # base chain name -> hook, type, policy, line
    sets: dict[str, NftSet] = field(default_factory=dict)


_NFT_SET_FLAGS = {"constant", "interval"}   # the others (dynamic, timeout) let the elements change at run time


def _nft_sets(text: str, path: str) -> dict[tuple[str, str], dict[str, NftSet]]:
    """The named sets and maps of every table, {(family, table): {name: NftSet}}."""
    toks = [t for t in _nft_lex(text, path)]
    out: dict[tuple[str, str], dict[str, NftSet]] = {}
    table, depth, i, touched = None, 0, 0, False
    while i < len(toks):
        k, t, _ = toks[i]
        if k == "p" and t in "{}":
            depth += 1 if t == "{" else -1
        elif k == "w" and depth == 0 and t == "table":
            table = (toks[i + 1][1], toks[i + 2][1])
        elif k == "w" and depth == 0 and t in ("add", "create", "delete", "destroy", "flush", "insert", "replace", "reset"):
            touched |= any(x[1] in ("element", "set", "map", "table") for x in toks[i + 1:i + 2])
        elif k == "w" and depth == 1 and t in ("set", "map") and table and (i == 0 or toks[i - 1][0] in ("nl", "p")):
            j = i + 2
            while j < len(toks) and toks[j][0] == "nl":
                j += 1
            if j < len(toks) and toks[j][:2] == ("p", "{"):
                end, d = j + 1, 1
                while end < len(toks) and d:
                    d += {"{": 1, "}": -1}.get(toks[end][1], 0) if toks[end][0] == "p" else 0
                    end += 1
                sets = out.setdefault(table, {})
                name = toks[i + 1][1]
                new = _nft_set_body([x[1] for x in toks[j + 1:end - 1] if x[0] != "nl"],
                                    [x for x in toks[j + 1:end - 1]], t == "map")
                if name in sets:
                    new.why = new.why or "it is defined twice"
                sets[name] = new
                i = end
                continue
        i += 1
    for key, sets in out.items():
        for name, st in sets.items():
            if touched:
                st.why = st.why or "the file changes tables or sets with separate commands"
            elif re.search(rf"\b(?:add|update|delete)\s+@{re.escape(name)}(?![\w-])", text):
                st.why = st.why or "a rule changes it at run time"
    return out


def _nft_set_body(words: list[str], toks: list[tuple], is_map: bool) -> NftSet:
    st = NftSet(is_map=is_map)
    flags: list[str] = []
    statements: list[list[tuple]] = [[]]
    depth = 0
    for x in toks:   # split at line ends and ';' outside braces
        if x[0] == "p" and x[1] in "{}":
            depth += 1 if x[1] == "{" else -1
        if depth == 0 and (x[0] == "nl" or x[:2] == ("p", ";")):
            statements.append([])
        elif x[0] != "nl":
            statements[-1].append(x)
    for stmt in statements:
        w = [x[1] for x in stmt]
        if not w:
            continue
        if w[0] == "flags":
            flags = [f for x in w[1:] for f in x.split(",") if f]
        elif w[0] == "timeout":
            st.why = "its elements expire (timeout)"
        elif w[:3] == ["elements", "=", "{"] and w[-1] == "}":
            cur: list[str] = []
            for y in w[3:-1] + [","]:
                if y != ",":
                    cur.append(y)
                    continue
                if cur:
                    st.elements.append(" ".join(cur))
                cur = []
        elif w[0] == "elements":
            st.why = "its elements could not be read"
        elif w[0] not in ("type", "typeof", "size", "policy", "comment", "gc-interval", "auto-merge", "counter"):
            st.why = f"{w[0]!r} in a set is not modelled"
    other = [f for f in flags if f not in _NFT_SET_FLAGS]
    if other:
        st.why = f"its elements can change at run time (flags {','.join(other)})"
    if any(re.search(r"\b(timeout|expires)\b", re.sub(r'"[^"]*"', "", e)) for e in st.elements):
        st.why = st.why or "its elements expire (timeout)"
    # per-element comments and counters never decide anything
    st.elements = [re.sub(r"(?<!\s)\s+counter( packets \d+ bytes \d+)?(?=\s|$)", "", re.sub(r'(?<!\s)\s+comment "[^"]*"', "", e)).strip()
                   for e in st.elements]
    return st


def _nft_value(tok: str, table: NftTable | None) -> list[str]:
    """The values a match compares with: one value, { a, b } or a named set. Raises _SetUnknown for a named set whose
    elements are not known."""
    if not tok.startswith("@"):
        return _nft_set(tok)
    st = table.sets.get(tok[1:]) if table else None
    why = "it is not defined in this table" if st is None else "it is a map" if st.is_map else st.why
    if why:
        raise _SetUnknown(f"the named set {tok} cannot be used: {why}")
    return st.elements


class _SetUnknown(ValueError):
    pass


def _nft_nets(vals: list[str], host: str) -> list[str]:
    out = []
    for v in vals:
        if v.startswith("$"):
            raise ValueError(f"the variable {v} is not modelled; use the output of 'nft list ruleset', which has its value")
        if "-" in v:
            out += _range_cidrs(*v.split("-", 1))
        else:
            out.append(v if "/" in v else v + host)
            parse_ip_network(out[-1])
    return out


def _nft_icmp_codes(values: list[str], proto: str) -> list[str]:
    """nft icmp/icmpv6 code values (numbers, ranges, or names such as port-unreachable) as "LOW[-HIGH]"."""
    from .config import ICMP_CODE_NAMES, ICMPV6_CODE_NAMES
    names = ICMPV6_CODE_NAMES if proto == "icmpv6" else ICMP_CODE_NAMES
    out = []
    for v in values:
        if v in names:
            out.append(str(names[v][1]))
        elif re.fullmatch(r"\d+(-\d+)?", v):
            out.append(v)
        else:
            raise ValueError(f"icmp code {v!r} is not modelled")
    return out


def _icmp_type_numbers(types, proto: str) -> list[int]:
    from .config import ICMP_TYPES, ICMPV6_TYPES
    if types == "any":
        return list(range(256))
    names = ICMPV6_TYPES if proto == "icmpv6" else ICMP_TYPES
    out = []
    for v in types:
        if isinstance(v, int) or (isinstance(v, str) and v.isdigit()):
            out.append(int(v))
        elif v in names:
            out.append(names[v])
        elif isinstance(v, str) and re.fullmatch(r"\d+-\d+", v):
            lo, hi = map(int, v.split("-"))
            out += range(lo, hi + 1)
        else:
            raise ValueError(f"icmp type {v!r} is not modelled")
    return out


def parse_nft_rule(text: str, lineno: int, table: NftTable | None = None,
                   local: list[str] | None = None) -> tuple[dict, str | None, str]:
    """One nft rule. ``table`` holds the named sets; ``local`` the firewall's own addresses, when the user listed
    them. The reason is Bounded when the rule can only match inside the fields that were read."""
    r = {"id": f"line-{lineno}", "action": None, "src": "any", "dst": "any", "protocol": "tcp", "ports": "any"}
    toks = _TOKEN.findall(re.sub(r"#.*$", "", text))
    if "comment" in toks[:-1]:
        r["id"] = toks[toks.index("comment") + 1].strip('"')
    i = 0
    l4 = None
    fams: set[str] = set()  # address families the rule's matches imply (ip ... = ipv4, ip6 ... = ipv6)
    seen_keys: set[str] = set()
    icmp_codes = None
    partial: list[str] = []   # what the rule also depends on and RuleCheck does not model
    extra: list[dict] = []    # further conditions on the same fields

    def values(tok: str, neg: bool) -> list[str] | None:
        """None: the match does not restrict the rule here (unknown set, or "not in an empty set")."""
        if tok == ".":
            raise ValueError("a match on several fields at once (concatenation) is not modelled")
        try:
            vals = _nft_value(tok, table)
        except _SetUnknown as e:
            partial.append(str(e))
            return None
        if not vals and not neg:
            extra.append(NOTHING)
        return vals or None

    try:
        check_nft_rule(text)
        while i < len(toks):
            t = toks[i]
            if t == "meta" and toks[i + 1] == "nfproto" and toks[i + 2] in ("ipv4", "ipv6"):
                fams.add(toks[i + 2])
                i += 3
            elif t == "ct" and toks[i + 1] == "status":
                if toks[i + 2] != "dnat":
                    raise ValueError(f"ct status {toks[i + 2]} is not modelled (only dnat)")
                r["ct_status"] = "dnat"  # only connections a DNAT rule translated (firewalld's forward-port)
                i += 3
            elif t in ("meta", "ip") and toks[i + 1] in ("l4proto", "protocol") and \
                    toks[i + 2] in ("tcp", "6", "udp", "17", "icmp", "1", "icmpv6", "ipv6-icmp", "58"):
                p = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6", "ipv6-icmp": "icmpv6"}.get(
                    toks[i + 2], toks[i + 2])
                if t == "ip":
                    fams.add("ipv4")
                if l4 not in (None, p):
                    raise ValueError(f"protocol {l4} and {p} in one rule")
                l4 = p
                i += 3
            elif t in ("ip", "ip6") and toks[i + 1] in ("saddr", "daddr"):
                fams.add("ipv4" if t == "ip" else "ipv6")
                key = "src" if toks[i + 1] == "saddr" else "dst"
                neg = toks[i + 2] == "!="
                if neg:
                    key += "_except"
                    i += 1
                if key in seen_keys:
                    raise ValueError(f"two {key} matches in one rule")
                seen_keys.add(key)
                vals = values(toks[i + 2], neg)
                if vals:
                    r[key] = _nft_nets(vals, "/32" if t == "ip" else "/128")
                i += 3
            elif t in ("icmp", "icmpv6") and toks[i + 1] == "type":
                if l4 not in (None, t):
                    raise ValueError(f"protocol {l4} and {t} in one rule")
                l4 = t
                if toks[i + 2] == "!=":
                    raise ValueError("negated icmp type match")
                vals = values(toks[i + 2], False)
                if vals:
                    r["icmp_types"] = [int(v) if v.isdigit() else v for v in vals]
                    _parse_icmp_types(r["icmp_types"], t)
                i += 3
            elif t in ("icmp", "icmpv6") and toks[i + 1] == "code":
                if l4 not in (None, t):
                    raise ValueError(f"protocol {l4} and {t} in one rule")
                l4 = t
                if toks[i + 2] == "!=":
                    raise ValueError("negated icmp code match")
                vals = values(toks[i + 2], False)
                if vals:
                    icmp_codes = _nft_icmp_codes(vals, t)
                i += 3
            elif t in ("tcp", "udp", "th") and toks[i + 1] in ("dport", "sport"):
                if t == "th":
                    if l4 not in ("tcp", "udp"):
                        raise ValueError("th needs a tcp or udp protocol match before it")
                elif l4 not in (None, t):
                    raise ValueError(f"protocol {l4} and {t} in one rule")
                else:
                    l4 = t
                neg = toks[i + 2] == "!="
                i += neg
                if toks[i + 2] == ".":
                    raise ValueError("a match on several fields at once (concatenation) is not modelled")
                if toks[i + 1 - neg] == "sport":
                    partial.append(f"source port ({t} sport {'!= ' * neg}{toks[i + 2]}) is not modelled")
                    i += 3
                    continue
                vals = values(toks[i + 2], neg)
                if vals:
                    if any(not re.fullmatch(r"\d+(-\d+)?", v) for v in vals):
                        raise ValueError(f"port {toks[i + 2]!r} is not a number or range")
                    ports = [v if "-" in v else int(v) for v in vals]
                    if "ports" in seen_keys:
                        raise ValueError("two port matches in one rule")
                    seen_keys.add("ports")
                    r["ports"] = other_ports(ports) if neg else ports
                    if not r["ports"]:
                        r["ports"] = "any"
                        extra.append(NOTHING)
                i += 3
            elif t in ("iifname", "oifname", "iif", "oif") or (
                    t == "meta" and i + 1 < len(toks) and toks[i + 1] in ("iifname", "oifname", "iif", "oif")):
                if t == "meta":
                    i += 1
                    t = toks[i]
                key = "in_interface" if t.startswith("i") else "out_interface"
                neg = toks[i + 1] == "!="
                if neg:
                    key += "_except"
                    i += 1
                names = [v.strip('"') for v in values(toks[i + 1], neg) or []]
                if any("*" in n[:-1] for n in names):
                    raise ValueError("interface wildcard not at the end")
                if key in seen_keys:
                    raise ValueError(f"two {t} matches in one rule")
                seen_keys.add(key)
                if names:
                    r[key] = [n[:-1] + "+" if n.endswith("*") else n for n in names]
                i += 2
            elif t == "fib" and toks[i + 1:i + 3] == ["daddr", "type"]:
                neg = toks[i + 3] == "!="
                i += neg
                if toks[i + 3] == "local" and local:
                    extra.append({"dst_except" if neg else "dst": local})
                elif toks[i + 3] == "local":
                    partial.append(NEED_LOCAL)
                else:
                    partial.append(f"destination address type {toks[i + 3]} is not modelled")
                i += 4
            elif t == "limit" and toks[i + 1] == "rate":
                i += 2 + (toks[i + 2] == "over")
                if "/" not in toks[i]:
                    i += 1   # "10 mbytes/second"
                i += 1
                if i < len(toks) and toks[i] == "burst":
                    i += 3
                partial.append("rate limit is not modelled")
            elif t in ("meta", "ct") and toks[i + 1] == "mark" and re.fullmatch(r"!=|0x[0-9a-f]+|\d+", toks[i + 2]):
                i += 3 + (toks[i + 2] == "!=")
                partial.append("packet mark is not modelled")
            elif t == "counter":
                i += 1
                while i < len(toks) and toks[i] in ("packets", "bytes"):
                    i += 2
            elif t == "comment":
                r["id"] = toks[i + 1].strip('"')
                i += 2
            elif t in ("accept", "drop", "reject"):
                r["action"] = "allow" if t == "accept" else "deny"
                i += 1
                if t == "reject" and i < len(toks) and toks[i] == "with":
                    i += 3
            else:
                raise ValueError(f"expression {' '.join(toks[i:i + 3])!r} is not modelled")
        if r["action"] is None:
            raise ValueError("no accept/drop/reject verdict")
        r["protocol"] = l4 or "any"  # no protocol match: every protocol (ports are then "any")
        if icmp_codes is not None:  # type x code: one "TYPE/CODES" entry per type
            r["icmp_types"] = [f"{ty}/{c}" for ty in _icmp_type_numbers(r.get("icmp_types", "any"), l4)
                               for c in icmp_codes]
        if l4 in ("icmp", "icmpv6"):
            del r["ports"]
            r.setdefault("icmp_types", "any")
        if len(fams) > 1:
            raise ValueError("matches both ipv4 and ipv6 headers; the rule can never match")
        if fams:
            r["family"] = fams.pop()
        return (_with_extra(r, extra), Bounded("; ".join(dict.fromkeys(partial))) if partial else None,
                _at(text.strip(), lineno))
    except (ValueError, IndexError) as e:
        return _placeholder(r["id"]), str(e), _at(text.strip(), lineno)


def _ends_in_deny_all(rules) -> bool:
    if not rules:
        return False
    d, problem, _ = rules[-1]
    return (problem is None and d.get("action") == "deny" and d.get("src") == "any" and d.get("dst") == "any"
            and d.get("protocol") == "any" and not any(k in d for k in _IFACE_KEYS) and "family" not in d
            and not d.get("src_except") and not d.get("dst_except"))


_NFT_LEX = re.compile(r"""[ \t]*(?:(?P<str>"(?:[^"\\\n]|\\.)*"|'[^'\n]*')|(?P<com>\#.*)|(?P<p>[{};,])|(?P<w>[A-Za-z0-9_\-./:!=<>@$*&|^~%+()\[\]\\]+)|(?P<bad>[^ \t]))""")
_NFT_TOP = {"table", "flush", "add", "create", "delete", "destroy", "define", "redefine", "undefine", "include",
            "insert", "replace", "rename", "list", "reset", "monitor", "export", "import", "describe"}
_NFT_FAMILIES = {"ip", "ip6", "inet", "arp", "bridge", "netdev"}
_NFT_TABLE_OBJECTS = {"chain", "set", "map", "counter", "quota", "limit", "ct", "flowtable", "synproxy", "secmark",
                      "object", "define"}
_NFT_HOOKS = {"prerouting", "input", "forward", "output", "postrouting", "ingress", "egress"}
_NFT_CT_STATES = {"new", "established", "related", "invalid", "untracked"}


def _nft_lex(text: str, path: str) -> list[tuple[str, str, int]]:
    """Tokens as (kind, text, line); kind is 'w' word, 's' string, 'p' one of { } ; , and 'nl' end of line.
    Raises ImportProblem for a character nft cannot read or an unterminated string."""
    out = []
    for n, line in enumerate(text.split("\n"), start=1):
        pos = 0
        while pos < len(line):
            m = _NFT_LEX.match(line, pos)
            if not m:
                break  # only trailing white space left
            pos = m.end()
            if m.group("com"):
                break
            if m.group("bad"):
                c = m.group("bad")
                if c == "\r":
                    raise ImportProblem(f"{path}:{n}: line ends with a carriage return (Windows line endings); "
                                        "nft refuses such files, convert the file to Unix line endings")
                if c in "\"'":
                    raise ImportProblem(f"{path}:{n}: unterminated string (a {c} without its closing {c})")
                raise ImportProblem(f"{path}:{n}: unexpected character {c!r}")
            kind = "s" if m.group("str") else "p" if m.group("p") else "w"
            out.append((kind, m.group(0).strip(), n))
        out.append(("nl", "", n))
    return out


def _nft_prepass(text: str, path: str) -> dict[int, str]:
    """Check nft syntax's skeleton: characters, braces, table/chain nesting, chain headers, double policy.
    A fault nft refuses is ImportProblem("file:line: ..."). Returns {line: reason} for rule lines whose
    values nft refuses (the caller decides what that means for lines RuleCheck reads and for lines it does not)."""
    toks = _nft_lex(text, path)

    def fail(n, msg):
        raise ImportProblem(f"{path}:{n}: {_clip(msg)}")

    stack: list[tuple[str, int]] = []   # (kind, opened at line): table, chain, obj (set/map/...), brace (inside a statement)
    bad: dict[int, str] = {}
    i = 0
    policies = 0

    def statement(i: int) -> int:
        """Consume one statement from i (to a newline or ';' outside braces); returns the index after it."""
        start = i
        depth0 = len(stack)
        while i < len(toks):
            k, t, n = toks[i]
            if k == "p" and t == "{":
                stack.append(("brace", n))
            elif k == "p" and t == "}":
                if len(stack) == depth0:
                    break  # the closing brace of the enclosing block, not ours
                stack.pop()
            elif (k == "nl" or (k == "p" and t == ";")) and len(stack) == depth0:
                break
            i += 1
        return i

    while i < len(toks):
        k, t, n = toks[i]
        if k == "nl" or (k == "p" and t == ";"):
            i += 1
            continue
        ctx = stack[-1][0] if stack else "top"
        if k == "p" and t == "}":
            if not stack or ctx == "brace":
                fail(n, "unexpected '}' (no matching '{')")
            stack.pop()
            i += 1
            continue
        if k == "p":
            fail(n, f"unexpected {t!r}")
        if ctx == "top":
            if t not in _NFT_TOP:
                fail(n, f"unexpected {t!r} (expected 'table', 'flush ruleset', 'add ...' or similar)")
            if t == "table":
                words = [x for x in toks[i + 1:i + 4]]
                if len(words) < 3 or words[0][0] != "w" or words[1][0] not in ("w", "s"):
                    fail(n, "'table' must be followed by a family and a name: table inet NAME {")
                if words[0][1] not in _NFT_FAMILIES:
                    fail(n, f"unknown table family {words[0][1]!r} (expected ip, ip6, inet, arp, bridge or netdev)")
                j = i + 3
                while j < len(toks) and toks[j][0] == "nl":
                    j += 1
                if j >= len(toks) or toks[j][1] != "{" or toks[j][0] != "p":
                    fail(n, "expected '{' after the table name")
                stack.append(("table", n))
                i = j + 1
                continue
            i = statement(i)
            continue
        if ctx == "table":
            if t not in _NFT_TABLE_OBJECTS:
                if t in ("table",):
                    fail(n, "'table' inside a table (is a '}' missing above?)")
                fail(n, f"unexpected {t!r} inside a table (expected chain, set, map, ...)")
            j = i + 1
            while j < len(toks) and toks[j][1] not in ("{",) and toks[j][0] != "nl" and not (toks[j][0] == "p" and toks[j][1] in (";", "}")):
                j += 1
            if t in ("chain", "set", "map", "flowtable", "counter", "quota", "limit", "synproxy", "secmark", "ct", "object"):
                if j < len(toks) and toks[j][0] == "p" and toks[j][1] == "{":
                    if t == "chain" and j - i != 2:
                        fail(n, "a chain line is 'chain NAME {'")
                    stack.append(("chain" if t == "chain" else "obj", n))
                    policies = 0
                    i = j + 1
                    continue
                if t == "chain":
                    fail(n, "expected '{' after the chain name")
            i = statement(i)
            continue
        if ctx == "obj":
            i = statement(i)
            continue
        if ctx == "chain":
            if t in ("table", "chain", "set", "map"):
                fail(n, f"'{t}' inside a chain (is a '}}' missing above?)")
            j = statement(i)
            stmt = [x for x in toks[i:j] if x[0] != "nl"]
            words = [x[1] for x in stmt]
            if words[:1] == ["type"] or "policy" in words:
                _nft_chain_header(words, n, fail)
                policies += words.count("policy")
                if policies > 1:
                    fail(n, "chain policy set twice")
            else:
                try:
                    check_nft_rule(stmt)
                except ValueError as e:
                    bad[n] = str(e)
            i = j
            continue
        i = statement(i)  # brace context handled inside statement()
    if stack:
        kind, n = stack[-1]
        fail(max((t[2] for t in toks if t[0] != "nl"), default=1), f"unexpected end of file: the '{{' on line {n} is never closed")
    return bad


def _nft_chain_header(words: list[str], n: int, fail) -> None:
    if words[:1] == ["type"]:
        if len(words) < 6 or words[2] != "hook" or words[1] not in ("filter", "nat", "route"):
            fail(n, "chain type line must be 'type filter|nat|route hook HOOK priority PRIORITY;'")
        if words[3] not in _NFT_HOOKS:
            fail(n, f"unknown chain hook {words[3]!r}")
        k = 4
        if words[k] == "device":
            k += 2
        if k >= len(words) or words[k] != "priority" or k + 1 >= len(words):
            fail(n, "chain type line needs 'priority PRIORITY'")
        expr = words[k + 1:]
        if "policy" in expr:
            rest = expr[expr.index("policy") + 1:]
            expr = expr[:expr.index("policy")]
        else:
            rest = []
        pr = "".join(expr)
        if not (re.fullmatch(r"-?[0-9]+", pr) or re.fullmatch(r"(raw|mangle|dstnat|filter|security|srcnat|out)([+-][0-9]+)?", pr)):
            fail(n, f"unknown chain priority {' '.join(expr)!r}")
    else:
        rest = words[words.index("policy") + 1:]
    if rest and rest[0] not in ("accept", "drop"):
        fail(n, f"chain policy must be accept or drop, not {rest[0]!r}")


def _nft_values(toks: list[str], j: int) -> list[str]:
    """The words of the value that follows toks[j]: one word, a comma list, or a { set }."""
    out = []
    k = j + 1
    if k < len(toks) and toks[k] == "{":
        k += 1
        while k < len(toks) and toks[k] != "}":
            if toks[k] != ",":
                out.append(toks[k])
            k += 1
        return out
    while k < len(toks):
        if toks[k] in (",", "{", "}", ";"):
            break
        out.append(toks[k])
        if k + 1 < len(toks) and toks[k + 1] == ",":
            k += 2
            continue
        break
    return out


# The words an nft rule can begin with (matches, then statements). A line that begins with anything else is a mistake,
# not a rule without a verdict.
_NFT_STARTS = re.compile(
    r"(?:ip6?|tcp|udp|udplite|th|sctp|dccp|esp|ah|comp|icmp|icmpv6|igmp|gre|gretap|vxlan|geneve|ether|vlan|arp|hbh|"
    r"rt0?|rt2|srh|frag|dst|mh|exthdr|meta|ct|fib|socket|osf|ipsec|numgen|jhash|symhash|iif|oif|iifname|oifname|"
    r"iiftype|oiftype|iifgroup|oifgroup|ibrname|obrname|ibriport|obriport|mark|priority|length|protocol|nfproto|"
    r"l4proto|pkttype|skuid|skgid|cgroup|cpu|nftrace|rtclassid|random|day|hour|time|secpath|"
    r"accept|drop|reject|return|continue|break|jump|goto|queue|counter|log|limit|quota|last|comment|set|add|update|"
    r"delete|destroy|map|meter|flow|notrack|dup|fwd|tproxy|synproxy|snat|dnat|masquerade|redirect|xt)$")


def check_nft_rule(stmt) -> None:
    """Raise ValueError for a rule statement (lexer tokens or text) whose values nft is known to refuse.
    Anything it cannot judge is accepted."""
    toks = ([t for _, t, _ in stmt] if stmt and isinstance(stmt[0], tuple) else
            re.findall(r'"[^"\n]*"|[{},;]|[^\s{},;"]+', re.sub(r"#.*$", "", stmt)))
    if toks and toks[0][0] not in "@$\"" and not _NFT_STARTS.match(toks[0]):
        raise ValueError(f"{toks[0]!r} does not start an nft rule")
    for j, t in enumerate(toks):
        if t == "{" and toks[j + 1:j + 2] == ["}"]:
            raise ValueError("an empty { } matches nothing and nft refuses it")
        m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)\.(\d+)(?:/(\S*))?", t)
        if m:
            if any(int(g) > 255 for g in m.groups()[:4]):
                raise ValueError(f"{t!r} is not a valid IPv4 address")
            mask = m.group(5)
            if mask is not None and (not re.fullmatch(r"[0-9]+", mask) or int(mask) > 32 or (len(mask) > 1 and mask[0] == "0")):
                raise ValueError(f"invalid prefix length in {t!r}")
        elif span := re.fullmatch(r"(\d+\.\d+\.\d+\.\d+)-(\d+\.\d+\.\d+\.\d+)", t):
            a, b = ([int(x) for x in span[k].split(".")] for k in (1, 2))
            if max(a + b) > 255 or a > b:
                raise ValueError(f"address range {t} is not valid or runs backwards")
        elif t in ("dport", "sport"):
            if j and toks[j - 1] in ("icmp", "icmpv6"):
                raise ValueError(f"{toks[j - 1]} has no {t}")
            for v in _nft_values(toks, j):
                span = re.fullmatch(r"([0-9]+)-([0-9]+)", v)
                if span and int(span[1]) > int(span[2]):
                    raise ValueError(f"port range {v} runs backwards")
                if v.startswith("-"):
                    raise ValueError(f"{v!r} is not a port")
                for num in re.findall(r"[0-9]+", v):
                    if int(num) > 65535:
                        raise ValueError(f"port {num} is above 65535")
        elif t == "comment" and j + 1 < len(toks) and len(toks[j + 1].strip('"')) > 128:
            raise ValueError("comment is longer than 128 characters")
        elif t in ("iifname", "oifname") and j + 1 < len(toks) and len(toks[j + 1].strip('"')) > 15:
            raise ValueError("interface name is longer than 15 characters")
        elif t == "state" and j > 0 and toks[j - 1] == "ct":
            if toks[j + 1:j + 2] in (["!="], ["=="]):
                j += 1
            if toks[j + 1:j + 2] == ["vmap"] or toks[j + 1:j + 2] and toks[j + 1][0] in "@$&(":
                continue
            bad = [x for y in _nft_values(toks, j) for x in y.split(",") if x and x not in _NFT_CT_STATES]
            if bad:
                raise ValueError(f"unknown conntrack state {bad[0]!r}")


def _nft_tables(text: str, path: str) -> list[NftTable]:
    """The chains and named sets of every table, in file order."""
    sets = _nft_sets(text, path)
    tables: dict[tuple[str, str], NftTable] = {}
    table = cur = None
    for n, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        tm = re.match(r"table (\S+) (\S+) \{", line)
        if tm:
            key = (tm.group(1), tm.group(2))
            table = tables.setdefault(key, NftTable(*key, sets=sets.get(key, {})))
            continue
        m = re.match(r"chain (\S+) \{", line)
        if m:
            if table is None:
                raise ImportProblem(f"{path}:{n}: chain {m.group(1)} is not inside a table")
            cur = m.group(1)
            table.chains.setdefault(cur, [])
            continue
        if cur is None:
            continue
        if line == "}":
            cur = None
            continue
        hm = re.match(r"type (filter|nat|route) hook (\w+) priority [^;]+;(?:\s*policy (\w+);)?", line)
        if hm:
            rest = re.sub(r"#.*$", "", line[hm.end():]).strip(" ;")
            if rest:   # a mistyped policy must not turn into "accept"
                raise ImportProblem(f"{path}:{n}: cannot read {_clip(rest)!r} in the chain type line")
            if cur in table.base:
                raise ImportProblem(f"{path}:{n}: chain {cur} has two type lines")
            table.base[cur] = {"type": hm.group(1), "hook": hm.group(2), "policy": hm.group(3) or "accept",
                               "line": _at(line, n), "name": cur, "table": table}
        elif line and not line.startswith("#"):
            table.chains[cur].append((n, line))
    return list(tables.values())


_NFT_TABLE_FAMILIES = {"ip": ("ipv4",), "ip6": ("ipv6",), "inet": ("ipv4", "ipv6")}


def _nft_hooked(tables: list[NftTable], kind: str, hook: str) -> list[dict]:
    return [b for t in tables for b in t.base.values() if (b["type"], b["hook"]) == (kind, hook)]


def _one_per_family(bases: list[dict]) -> bool:
    fams = [f for b in bases for f in _NFT_TABLE_FAMILIES.get(b["table"].family, ())]
    return len(fams) == len(set(fams))


def import_nft(text: str, path: str = "<nft>", interfaces: dict | None = None, ct: str | None = None) -> Config:
    bad_lines = _nft_prepass(text, path)
    tables = _nft_tables(text, path)
    fwd = _nft_hooked(tables, "filter", "forward")
    for b in fwd:
        if b["table"].family not in _NFT_TABLE_FAMILIES:
            raise ImportProblem(f"table family {b['table'].family} is not modelled (only ip, ip6, inet)")
    if not fwd or not _one_per_family(fwd):
        raise ImportProblem(f"expected exactly one base chain hooked at forward, found {len(fwd)}"
                            + (" for the same IP version" if len(fwd) > 1 else ""))
    fams = [f for f in ("ipv4", "ipv6") if any(f in _NFT_TABLE_FAMILIES[b["table"].family] for b in fwd)]
    rules, notes = [], []
    for b in fwd:
        t = b["table"]
        only = {"family": _NFT_TABLE_FAMILIES[t.family][0]} if len(fwd) > 1 else {}
        mine: list[tuple] = []
        _expand_nft(t, b["name"], mine, notes, ct, _local_addresses(interfaces), only)
        if b["policy"] == "accept":
            if not only and _ends_in_deny_all(mine):
                # firewalld style: policy accept, but the chain ends with an unconditional reject/drop, so the
                # policy is never reached; the model's default deny is exactly that last rule
                notes.append("chain policy accept is never reached: the last rule rejects/drops everything")
            else:
                r, _, src = _policy_rule(f"{b['name']} policy accept", b["line"])
                mine.append(({**r, **only}, None, src))
        rules += mine
    if len(fams) == 1:
        notes.append(f"table family {fwd[0]['table'].family} filters {fams[0]} only; other traffic is reported unknown")
    nat = {}
    for kind, hook in (("dnat", "prerouting"), ("snat", "postrouting")):
        hooked = _nft_hooked(tables, "nat", hook)
        if not _one_per_family(hooked):
            raise ImportProblem(f"{len(hooked)} nat chains hooked at {hook}; ordering them by priority is not modelled")
        nat[kind] = []
        for b in hooked:
            fam = _NFT_TABLE_FAMILIES.get(b["table"].family, ())
            only = {"family": fam[0]} if len(fam) == 1 and len(fams) > 1 else {}
            nat[kind] += _nft_nat_chain(b, kind, only, _local_addresses(interfaces), notes)
    read = {getattr(src, "line", None) for _, _, src in rules}
    read |= {getattr(src, "line", None) for k in nat for _, _, src in nat[k]}
    for n, why in sorted(bad_lines.items()):
        if n not in read:   # a line RuleCheck does not read, but nft refuses it: the file cannot be loaded
            raise ImportProblem(f"{path}:{n}: {why}; nft refuses this line, so it refuses the whole file")
    docker = any("DOCKER" in t.chains or t.name == "docker-bridges" for t in tables)
    interfaces = _with_docker_bridges(interfaces, docker, nat["snat"], notes)
    cfg = _finish(Path(path).stem, path, "nft", rules, "deny", notes, interfaces, families=fams, nat=nat)
    for b in _nft_hooked(tables, "filter", "prerouting"):
        t = b["table"]
        early: list[tuple] = []
        if t.family in _NFT_TABLE_FAMILIES:
            _expand_nft(t, b["name"], early, [], None, _local_addresses(interfaces))
            early = _early_chain(early)
            if early or b["policy"] == "drop":
                early += [] if b["policy"] == "drop" else [_policy_rule(f"{b['name']} policy accept", b["line"])]
                cfg.early.append((f"chain {b['name']} (prerouting hook)", _nft_before_dnat(b["line"]),
                                  _finish(b["name"], path, "nft", early, "deny", [], interfaces,
                                          families=list(_NFT_TABLE_FAMILIES[t.family]))))
    return cfg


def _early_chain(rows: list[tuple]) -> list[tuple]:
    """Leave out reverse-path checks ("drop what arrives on an interface that does not route its source", which
    firewalld writes): the model already assumes such packets do not arrive (docs/REFERENCE.md, Interfaces)."""
    rpf = re.compile(r"(meta nfproto ipv[46] )?fib saddr( \. (mark|iif))+ oif missing drop|-A \S+ -m rpfilter .*--invert -j DROP")
    return [r for r in rows if not rpf.fullmatch(re.sub(r"\bcounter( packets \d+ bytes \d+)? ", "", r[2]).strip())]


def _nft_before_dnat(line: str) -> str:
    """Whether a prerouting chain runs before destination NAT (priority -100)."""
    m = re.search(r"priority (?:([a-z]+)\s*([+-]\s*\d+)?|(-?\s*\d+))\s*;", line)
    if not m:
        return "before"
    base = {"raw": -300, "mangle": -150, "dstnat": -100}.get(m[1], 0) if m[1] else 0
    return "before" if base + int((m[2] or m[3] or "0").replace(" ", "")) < -100 else "after"


_NFT_NAT_RE = re.compile(r"\b(dnat|snat)(?: (ip6?))? to (\S+)|\bmasquerade\b|\b(accept|return)\b")


def _nft_nat(line: str, lineno: int, kind: str, table: NftTable, local=None) -> tuple[dict, str | None, str]:
    """One rule of an nft nat chain: match + dnat/snat to ADDR[:PORT], masquerade, or accept/return."""
    rid = (m.group(1) if (m := re.search(r'comment "([^"]*)"', line)) else f"nat-line-{lineno}").removeprefix("nat:")
    placeholder = {"id": rid, "to": "0.0.0.0"}
    try:
        check_nft_rule(line)
        if re.search(r"\b(jump|goto)\b", line):
            raise ValueError("jumps in nat chains are not modelled")
        hits = list(_NFT_NAT_RE.finditer(line))
        if len(hits) != 1:
            raise ValueError("expected exactly one nat statement (dnat/snat to, masquerade, accept, return)")
        h = hits[0]
        how, to, to_port = "exempt", None, None
        if h.group(1):
            if h.group(1) != kind:
                raise ValueError(f"{h.group(1)} in a {'prerouting' if kind == 'dnat' else 'postrouting'} chain is not modelled")
            fam = {"ip": "ipv4", "ip6": "ipv6"}.get(h.group(2) or "", "ipv6" if h.group(3).startswith("[") else "ipv4")
            to, to_port = _nat_target(h.group(3), fam, kind == "dnat")
            how = "to"
        elif "masquerade" in h.group(0):
            if kind != "snat":
                raise ValueError("masquerade outside postrouting")
            how = "masquerade"
        rest = (line[:h.start()] + line[h.end():]).strip()
        if re.search(r"\b(to|persistent|random|fully-random)\b", rest) or ("masquerade" in h.group(0) and re.search(r"\bto\b", rest)):
            raise ValueError(f"nat options in {rest!r} are not modelled")
        r, why, _ = parse_nft_rule(rest + " accept", lineno, table, local)
        if why and not isinstance(why, Bounded):
            raise ValueError(why)
        r["id"] = rid
        if how == "exempt" and table.family in ("ip", "ip6") and "family" not in r:
            r["family"] = "ipv4" if table.family == "ip" else "ipv6"
        return nat_raw(r, kind, how, to, to_port), why, _at(line.strip(), lineno)
    except (ValueError, IndexError) as e:
        return placeholder, str(e), _at(line.strip(), lineno)


_CT_RE = re.compile(r"\bct state (?:(!=|==) )?(\{[^}]*\}|[^\s{@$&(!=]\S*)\s*")
_IFACE_KEYS = ("in_interface", "out_interface", "in_interface_except", "out_interface_except")
_NFT_LOG = re.compile(r'\blog\b(?:\s+(?:prefix\s+"[^"]*"|level\s+\w+|group\s+\d+|snaplen\s+\d+|queue-threshold\s+\d+|'
                      r'flags\s+(?:all|skuid|ether|ip options|tcp (?:sequence|options)(?:,options)?)))*')
# words that make a rule without a verdict do something all the same (or give it a verdict RuleCheck must see)
_NFT_DOES = re.compile(r"\b(set|queue|tproxy|redirect|flow|notrack|dup|fwd|update|add|delete|dnat|snat|masquerade|synproxy|"
                       r"vmap|map|accept|drop|reject|jump|goto|return|continue|reset)\b")
_NFT_ENDS = re.compile(r"\b(accept|drop|reject|jump|goto|return|continue|vmap|queue)\b")
# statements that mark a packet, keep a set or skip conntrack; alone in a rule they decide nothing
_NFT_CHANGES = re.compile(r"\b(meta (mark|priority|nftrace|pkttype)|ct (mark|label|helper)|tcp option maxseg size) set\b|"
                          r"\bnotrack\b|\b(add|update|delete) @\S+|\bflow add @\S+")
_NFT_VERDICT = re.compile(r'(?:^|(?<=\s))(jump|goto|return|continue)\b(?:\s+(\S+))?')
# protocols that are never tcp, udp or icmp: a rule for them cannot match traffic RuleCheck evaluates
_OTHER_PROTOCOLS = {"esp", "ah", "gre", "sctp", "dccp", "udplite", "comp", "igmp", "ospf", "vrrp", "ipip"}


def _split_elements(body: str) -> list[str]:
    """The comma-separated elements of a { } list, commas in quotes kept."""
    return [x.strip() for x in re.findall(r'(?:"[^"]*"|[^,"])+', body) if x.strip()]


def _nft_expand(line: str, table: NftTable) -> list[str]:
    """A verdict map (``ct state vmap { established : accept, invalid : drop }``) as one line per element, and a
    protocol list as one line per protocol. The keys never overlap, so the lines in a row mean the same."""
    if m := re.search(r'^(?P<pre>[^"]*(?:"[^"]*"[^"]*)*?)\bvmap (?:\{(?P<body>[^}]*)\}|@(?P<name>\S+))(?P<post>.*)$', line):
        if m["name"]:
            st = table.sets.get(m["name"])
            if st is None or not st.is_map or st.why:
                return [line]
            elements = st.elements
        else:
            elements = _split_elements(m["body"])
        pairs = [re.fullmatch(r"(.+?)\s+:\s+(accept|drop|return|continue|(?:jump|goto) \S+)", e) for e in elements]
        if not all(pairs) or any(p[1] == "*" for p in pairs) or " . " in m["pre"]:
            return [line]
        return [x for p in pairs for x in _nft_expand(f"{m['pre']}{p[1]} {p[2]}{m['post']}", table)]
    if m := re.search(r"\b(meta l4proto|ip protocol) \{([^}]*)\}", line):
        protos = [p for p in _split_elements(m[2]) if p not in _OTHER_PROTOCOLS]
        return [line[:m.start()] + f"{m[1]} {p}" + line[m.end():] for p in protos]
    return [line]


def _nft_states(line: str) -> tuple[str, set[str] | None]:
    """Take ``ct state ...`` out of a line: (the rest, the states it matches or None)."""
    m = _CT_RE.search(re.sub(r'"[^"]*"', lambda q: "_" * len(q[0]), line))
    if not m:
        return line, None
    states = {x.strip() for x in m.group(2).strip("{}").split(",") if x.strip()}
    if not states <= _NFT_CT_STATES:
        return line, None   # left in place: the rule parser reports it
    if m.group(1) == "!=":
        states = _NFT_CT_STATES - states
    return (line[:m.start()] + line[m.end():]).strip(), states


def _nft_name(line: str, chain: str) -> str:
    return f"{chain}: {re.sub(r'counter( packets [0-9]+ bytes [0-9]+)? ', '', line)}"[:90]


def _nft_reader(table: NftTable, notes: list[str], local, ct, families, base: str, terminal):
    """The ``read`` function of matches.Walk for one nft table. ``terminal(n, line, original, chain, stack, states)``
    reads a line that ends in a verdict of its own (not a jump, goto or return)."""

    def read(n, original, chain, stack):
        try:
            check_nft_rule(original)
        except ValueError as e:
            return [Step("rule", [(_placeholder(f"line-{n}"), _clip(str(e)), _at(original, n))])]
        steps = []
        for line in _nft_expand(re.sub(r"(?<!\s)\s*#(?=[^\"]*$).*$", "", original), table):
            line = _NFT_LOG.sub("", line) if "log" in re.sub(r'"[^"]*"', "", line).split() else line
            bare = re.sub(r"\bcounter(?: packets \d+ bytes \d+)?(?=\s|$)", "", re.sub(r'\bcomment "[^"]*"', "", line))
            quiet = re.sub(r'"[^"]*"', '""', bare)
            quiet = quiet if _NFT_ENDS.search(quiet) else _NFT_CHANGES.sub("", quiet)
            if not _NFT_DOES.search(quiet):
                # a match (or a counter, a log, a mark) and nothing else. Anything unreadable here may be a mistyped
                # verdict, so it is not skipped
                match = bare.strip()
                why = parse_nft_rule((match + " accept").strip(), n, table, local)[1] if not _NFT_CHANGES.search(bare) else None
                if why and not isinstance(why, Bounded):
                    steps.append(Step("rule", [(_placeholder(f"line-{n}"), why, _at(original, n))]))
                    continue
                notes.append(f"line {n}: rule skipped (it has no verdict, so it never decides a packet)")
                continue
            v = _NFT_VERDICT.search(quiet)
            if not v:
                steps += terminal(n, line, original, chain, stack)
                continue
            if v[1] == "continue" and quiet[v.end():].strip() == "":
                continue
            cond, states = _nft_states(bare[:_NFT_VERDICT.search(re.sub(r'"[^"]*"', lambda q: '"' * len(q[0]), bare)).start()].strip())
            parsed = parse_nft_rule((cond + " accept").strip(), n, table, local)
            if v[1] in ("jump", "goto") and quiet[v.end():].strip() or v[1] == "return" and v[2]:
                parsed = (parsed[0], f"expression {quiet[v.start():].strip()!r} is not modelled", parsed[2])
            if ct and parsed[0].get("ct_status"):
                parsed = (parsed[0], "whether an open connection was DNATed is not modelled", parsed[2])
            parts = _by_state((parsed[0], parsed[1], _at(original, n)), states, ct, families)
            if parts:
                steps.append(Step(v[1], parts, v[2] or ""))
        return steps

    return read


def _nft_nat_chain(base: dict, kind: str, only: dict, local, notes: list[str]) -> list:
    """The rules of a nat base chain in evaluation order, jumps flattened (firewalld's per-zone chains, Docker's)."""
    out: list[tuple] = []
    table = base["table"]

    def terminal(n, line, original, chain, stack):
        line, states = _nft_states(line)
        if states is not None and "new" not in states:
            return []   # only the first packet of a connection sees a nat chain
        r, why, _ = _nft_nat(line, n, kind, table, local)
        if (why is None or isinstance(why, Bounded)) and r["id"] == f"nat-line-{n}" and len(stack) > 1:
            r["id"] = _nft_name(original, chain)
        return [Step("rule", [(r, why, _at(original.strip(), n))])]

    read_line = _nft_reader(table, notes, local, None, _NFT_TABLE_FAMILIES[table.family], base["name"], terminal)

    def read(n, line, chain, stack):
        steps = []
        for st in read_line(n, line, chain, stack):
            if st.kind == "return" and len(stack) == 1:   # leaves the nat chain: not translated
                st = Step("rule", [(nat_raw({**r, "id": f"nat-line-{n}"}, kind, "exempt") if why is None or isinstance(why, Bounded)
                                    else _nat_placeholder(f"nat-line-{n}", {}), why, src) for r, why, src in st.rules])
            elif st.kind == "rule":
                st.rules = [(_nat_placeholder(f"nat-line-{n}", {}), why, src) if "action" in r else (r, why, src)
                            for r, why, src in st.rules]
            steps.append(st)
        return steps

    Walk(table.chains, read, lambda r, why, src: out.append((r, why, src)), _nat_placeholder,
         _NFT_TABLE_FAMILIES[table.family]).run(base["name"], [(only, None)])
    return out


def _expand_nft(table: NftTable, name: str, rules: list, notes: list[str], ct=None, local=None, only=None):
    """Append chain `name`'s rules in evaluation order, jumps, gotos and returns flattened (matches.Walk): a rule
    reached through ``iifname "a" jump X`` gets the interface match added."""
    families = _NFT_TABLE_FAMILIES[table.family]

    def terminal(n, line, original, chain, stack):
        line, states = _nft_states(line)
        if states is not None and not ct and "new" not in states:
            verdict = next((w for w in reversed(re.sub(r'comment "[^"]*"', "", line).split()) if w in ("accept", "drop", "reject")), "")
            if verdict == "accept" and re.fullmatch(r"(counter( packets \d+ bytes \d+)? )?accept", line):
                notes.append(f"line {n}: {RETURN_TRAFFIC_NOTE}")
            elif "invalid" in states and verdict in ("drop", "reject"):
                notes.append(f"line {n}: {INVALID_ICMP_NOTE}")
            else:
                notes.append(f"line {n}: rule matches only {','.join(sorted(states))} packets; "
                             "it cannot decide a new connection")
            return []
        r = parse_nft_rule(line, n, table, local)
        r = (r[0], r[1], _at(line, n))
        if ct and r[0].get("ct_status"):
            r = (_placeholder(r[0]["id"]), "whether an open connection was DNATed is not modelled", r[2])
        parts = _by_state(r, states, ct, families)
        if not parts:
            if not ct:
                notes.append(f"line {n}: rule can never match (it matches only ICMP messages that are never a NEW "
                             "connection, and its state set is new)")
            return []
        if len(parts) == 1 and parts[0][0]["id"] == f"line-{n}":
            d = parts[0][0]
            if d.get("ct_status"):
                d["id"] = f"{chain}: ct status dnat {'accept' if d['action'] == 'allow' else 'drop'}"
            elif len(stack) > 1 and len(table.chains[chain]) == 1:
                d["id"] = chain  # a chain holding one rule (Aerleon: chain = term) keeps the chain's name
            elif len(stack) > 1:
                # rule inlined from a regular chain: name it by chain and content (stable when others move)
                d["id"] = _nft_name(line, chain)
        return [Step("rule", parts)]

    read = _nft_reader(table, notes, local, ct, families, name, terminal)
    Walk(table.chains, read, lambda r, why, src: rules.append((r, why, src)), _filter_placeholder, families).run(
        name, [(only or {}, None)])


def _yaml_kind(v) -> str:
    return {dict: "a mapping", list: "a list", str: "text"}.get(type(v), "a plain value")


def _read_yaml(path) -> str:
    from .config import NotTextError, read_text_file
    try:
        return read_text_file(path)
    except NotTextError as e:
        raise ImportProblem(str(e)) from None


def _load_yaml(path, what: str):
    """Read and parse a YAML file; every failure becomes ImportProblem("<file>[:line:col]: <plain reason>")."""
    import yaml
    try:
        text = _read_yaml(path)
    except OSError as e:
        raise ImportProblem(f"cannot read {path}: {e.strerror}") from e
    try:
        return yaml.safe_load(text)
    except RecursionError:
        raise ImportProblem(f"{path} ({what}): YAML is nested too deeply") from None
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        reason = (getattr(e, "problem", None) or getattr(e, "reason", None) or "invalid YAML")
        if mark is not None:
            raise ImportProblem(f"{path}:{mark.line + 1}:{mark.column + 1} ({what}): not valid YAML: {reason}") from None
        if hasattr(e, "position") and isinstance(getattr(e, "position"), int):
            ln = text.count("\n", 0, e.position) + 1
            raise ImportProblem(f"{path}:{ln} ({what}): not valid YAML: {reason} (character {e.character!r} is not allowed)") from None
        raise ImportProblem(f"{path} ({what}): not valid YAML: {reason}") from None


def load_interfaces(path: str) -> dict:
    """Read a rulecheck-interfaces-v1 file: {"format": ..., "interfaces": {name: [CIDR, ...]}, "local": [address, ...]}.
    ``local`` (optional) lists the firewall's own addresses, for rules that ask "is this address mine?"."""
    import json
    from .config import NotTextError, parse_interfaces, read_text_file
    try:
        data = json.loads(read_text_file(path))
    except NotTextError as e:
        raise ConfigError(str(e)) from None
    except (OSError, ValueError) as e:
        raise ConfigError(f"interfaces file {path}: {e}") from e
    if not isinstance(data, dict) or format_of(data) != "rulecheck-interfaces-v1" or \
            set(data) - {"format", "interfaces", "local", "comment"}:
        raise ConfigError(f'interfaces file {path}: expected {{"format": "rulecheck-interfaces-v1", "interfaces": {{...}}}}')
    raw = data.get("interfaces", {})
    parse_interfaces(raw)  # validate now, so a broken map is reported once
    local = data.get("local", [])
    if not isinstance(local, list) or not all(isinstance(a, str) for a in local):
        raise ConfigError(f'interfaces file {path}: "local" must be a list of the firewall\'s own addresses')
    out = InterfaceMap(raw)
    try:
        out.local = [str(parse_ip_network(a if "/" in a else a + ("/128" if ":" in a else "/32"))) for a in local]
    except ValueError as e:
        raise ConfigError(f'interfaces file {path}: "local": {e}') from None
    return out


def load_any(path: str, fmt: str = "auto", interfaces: dict | None = None, acl: str | None = None) -> Config:
    """``_load_any`` plus what the verdict needs to know about the parts RuleCheck does not model (scope.py)."""
    from .scope import attach
    cfg = _load_any(path, fmt, interfaces, acl)
    if not cfg.error and cfg.source_format != "rulecheck":
        attach(cfg, interfaces, acl)
    return cfg


def _load_any(path: str, fmt: str = "auto", interfaces: dict | None = None, acl: str | None = None,
              ct: str | None = None) -> Config:
    """Load a config in any supported format. File-level problems give Config.error.

    ``interfaces`` (from load_interfaces) supplies the routing map for interface matches; a
    rulecheck-v1 file's own "interfaces" key takes precedence.
    """
    from .config import NotTextError, load_config, parse_config_data, read_text_file
    if fmt == "netsim":   # the format's name before the rename to RuleCheck
        fmt = "rulecheck"
    try:
        text = read_text_file(path)
    except NotTextError as e:
        return Config(name=Path(path).stem, path=str(path), zones={}, zone_errors={}, rules=[], error=str(e))
    except OSError as e:
        return Config(name=Path(path).stem, path=str(path), zones={}, zone_errors={}, rules=[],
                      error=f"cannot read {path}: {e.strerror}")
    if fmt == "auto":
        fmt = detect_format(text, str(path))
    try:
        if fmt == "rulecheck":
            if not interfaces:
                return load_config(path)
            import json
            try:
                data = json.loads(text)
            except ValueError:
                return load_config(path)  # reports the JSON error the usual way
            if isinstance(data, dict) and "interfaces" not in data:
                data["interfaces"] = interfaces
            return parse_config_data(data, str(path))
        if fmt == "iptables-save":
            return import_iptables(text, str(path), interfaces, ct=ct)
        if fmt == "ip6tables-save":
            return import_iptables(text, str(path), interfaces, family="ipv6", ct=ct)
        if fmt == "nft":
            return import_nft(text, str(path), interfaces, ct=ct)
        if fmt == "aerleon":
            return import_aerleon(str(path), interfaces=interfaces, ct=ct)
        if fmt == "cisco-ios":
            from .cisco import import_ios
            return import_ios(text, str(path), acl, interfaces, ct=ct)
        if fmt == "cisco-asa":
            from .asa import import_asa
            return import_asa(text, str(path), acl, interfaces)
        if fmt == "junos":
            from .juniper import import_junos
            return import_junos(text, str(path), acl, interfaces, ct=ct)
        if fmt == "panos":
            from .panos import import_panos
            return import_panos(text, str(path), acl, interfaces)
        return Config(name=Path(path).stem, path=str(path), zones={}, zone_errors={}, rules=[],
                      error=_unknown_file(text))
    except (ImportProblem, ConfigError) as e:
        return Config(name=Path(path).stem, path=str(path), zones={}, zone_errors={}, rules=[],
                      error=f"{fmt} import: {e}")


# ----------------------------------------------------------------- Aerleon policy (intent)


def import_aerleon(policy_path: str, definitions_dir: str | None = None, filter_index: int = 0,
                   interfaces: dict | None = None,
                   ct: str | None = None) -> Config:
    """Read an Aerleon YAML policy (the *intent*) into the RuleCheck model.

    Supported term keys: name, source-address, source-exclude, destination-address,
    destination-exclude, destination-port, protocol (tcp, udp, icmp; "tcp udp" becomes one rule per protocol), icmp-type, action (accept/deny/reject),
    comment, counter, logging. A term with ``option: tcp-established`` / ``established``
    and no addresses or ports is recorded as the return-traffic assumption. Any other
    key makes that term unsupported (evaluation reaching it is unknown).
    The address family comes from the targets, as Aerleon renders it: nftables
    ``inet`` / ``inet6`` / ``mixed``, iptables ``inet`` (default) / ``inet6``; other
    targets default to inet (IPv4). Addresses of a family the filter does not render are
    dropped; if that leaves a side empty, the term matches nothing, exactly as rendered.
    Protocols tcp, udp, icmp, icmpv6.
    """
    try:
        import yaml
    except ImportError as e:  # pragma: no cover
        raise ImportProblem("PyYAML is needed to read Aerleon policies (pip install pyyaml)") from e
    pol_path = Path(policy_path)
    defs = Path(definitions_dir) if definitions_dir else pol_path.parent.parent / "def"
    if not defs.is_dir():
        defs = pol_path.parent.parent.parent / "def"
    if not defs.is_dir():
        raise ImportProblem(f"definitions directory not found (tried {defs}); pass it explicitly")
    networks, services = {}, {}
    for f in sorted(defs.glob("*.y*ml")):
        doc = _load_yaml(f, "definitions")
        if doc is None:
            continue
        if not isinstance(doc, dict):
            raise ImportProblem(f"{f}: definitions file must be a mapping with 'networks' and/or 'services', "
                                f"not {_yaml_kind(doc)}")
        for key, dest in (("networks", networks), ("services", services)):
            sec = doc.get(key)
            if sec is None:
                continue
            if not isinstance(sec, dict):
                raise ImportProblem(f"{f}: '{key}' must be a mapping of names, not {_yaml_kind(sec)}")
            dest.update(sec)

    def resolve_net(name, depth=0):
        if depth > 20:
            raise ValueError(f"network {name} nests too deeply")
        if name not in networks:
            raise ValueError(f"network {name} is not defined")
        net = networks[name]
        vals = net.get("values") if isinstance(net, dict) else None
        if vals is None:
            vals = []
        if not isinstance(vals, list):
            raise ValueError(f"network {name} is malformed: 'values' must be a list")
        out = []
        for v in vals:
            if not isinstance(v, dict):
                raise ValueError(f"network {name} is malformed: each value must be a mapping with address or name")
            if "address" in v:
                if not isinstance(v["address"], str):
                    raise ValueError(f"network {name} has an address that is not text: {v['address']!r}")
                out.append(v["address"])
            elif "name" in v:
                out.extend(resolve_net(str(v["name"]), depth + 1))
        return out

    def addrs(field):
        names = str(field).split()
        cidrs = [c for n in names for c in resolve_net(n)]
        keep = [c if "/" in c else c + ("/128" if ":" in c else "/32") for c in cidrs
                if ("ipv6" if ":" in c else "ipv4") in families]
        return keep, len(cidrs) - len(keep)

    def ports(field, proto):
        out = []
        for n in str(field).split():
            if n not in services:
                raise ValueError(f"service {n} is not defined")
            if not isinstance(services[n], list):
                raise ValueError(f"service {n} is malformed: expected a list of protocol/port entries")
            for e in services[n]:
                if not isinstance(e, dict) or "port" not in e:
                    raise ValueError(f"service {n} is malformed: each entry needs protocol and port")
                if e.get("protocol") != proto:
                    continue
                p = e["port"]
                out.append(p if isinstance(p, int) else str(p))
        if not out:
            raise ValueError(f"service {field} has no {proto} ports")
        return out

    doc = _load_yaml(pol_path, "policy")
    if doc is None:
        doc = {}
    if not isinstance(doc, dict):
        raise ImportProblem(f"{pol_path}: policy must be a mapping with a 'filters' list, not {_yaml_kind(doc)}")
    filters = doc.get("filters") or []
    if not isinstance(filters, list):
        raise ImportProblem(f"{pol_path}: 'filters' must be a list, not {_yaml_kind(filters)}")
    if not filters:
        raise ImportProblem("policy has no filters")
    if filter_index >= len(filters):
        raise ImportProblem(f"policy has {len(filters)} filter(s); index {filter_index} does not exist")
    flt = filters[filter_index]
    if not isinstance(flt, dict):
        raise ImportProblem(f"{pol_path}: filter #{filter_index} must be a mapping with 'header' and 'terms', "
                            f"not {_yaml_kind(flt)}")
    notes: list[str] = []
    if len(filters) > 1:
        notes.append(f"policy has {len(filters)} filters; using filter #{filter_index}")
    header = flt.get("header") or {}
    targets = header.get("targets") or {} if isinstance(header, dict) else None
    if not isinstance(targets, dict):
        raise ImportProblem(f"{pol_path}: filter header must be a mapping whose 'targets' is a mapping")
    terms = flt.get("terms") or []
    if not isinstance(terms, list) or not all(isinstance(t, dict) for t in terms):
        raise ImportProblem(f"{pol_path}: 'terms' must be a list of mappings (one per term)")
    ipt = str(targets.get("iptables", ""))
    fam_by_target = {}
    for tgt, opts in targets.items():
        words = str(opts or "").split()
        if "mixed" in words:
            fam_by_target[tgt] = ("ipv4", "ipv6")
        elif "inet6" in words:
            fam_by_target[tgt] = ("ipv6",)
        else:
            fam_by_target[tgt] = ("ipv4",)
    families = sorted({f for fs in fam_by_target.values() for f in fs}) or ["ipv4"]
    if len(set(fam_by_target.values())) > 1:
        notes.append("targets render different address families ("
                     + ", ".join(f"{t}: {'+'.join(f)}" for t, f in fam_by_target.items())
                     + "); modelling the union, so a flow may be decided by only some targets")
    if "ACCEPT" in ipt.split():
        raise ImportProblem("iptables target default is ACCEPT; only a default deny is modelled")
    notes.append("default deny assumed (Aerleon filters end in an implicit deny on the supported targets)")
    allowed = {"name", "source-address", "source-exclude", "destination-address", "destination-exclude",
               "destination-port", "protocol", "action", "comment", "counter", "logging", "icmp-type", "icmp-code"}
    rules = []
    return_protos: set[str] = set()
    other_family_only: list[str] = []  # terms with a side naming only addresses of a family not rendered
    for n, t in enumerate(terms, start=1):
        name = str(t.get("name", f"term-{n}"))
        src_line = f"term {name}: " + ", ".join(f"{k}={v}" for k, v in t.items() if k != "name")
        opt = str(t.get("option", "")).split()
        if opt and set(opt) <= {"tcp-established", "established"} and not any(
                k in t for k in ("source-address", "destination-address", "destination-port")):
            notes.append(f"term {name}: {RETURN_TRAFFIC_NOTE}")
            return_protos.update(str(t.get("protocol", "")).split() or ["tcp", "udp"])
            if not ct:
                continue
            t = {k: v for k, v in t.items() if k != "option"}
        r = {"id": name, "action": None, "src": "any", "dst": "any", "protocol": "tcp", "ports": "any"}
        try:
            extra = set(t) - allowed
            if extra:
                raise ValueError(f"term keys {', '.join(sorted(extra))} are not modelled")
            act = t.get("action")
            if act == "accept":
                r["action"] = "allow"
            elif act in ("deny", "reject"):
                r["action"] = "deny"
            else:
                raise ValueError(f"action {act!r} is not modelled")
            proto = str(t.get("protocol", "")).split()
            if not set(proto) <= {"tcp", "udp", "icmp", "icmpv6"}:
                raise ValueError(f"protocol {' '.join(proto)} is not modelled (only tcp, udp, icmp, icmpv6)")
            if "icmp-type" in t and proto not in (["icmp"], ["icmpv6"]):
                raise ValueError("icmp-type needs protocol icmp or icmpv6 alone")
            if "icmp-code" in t and len(str(t.get("icmp-type", "")).split()) != 1:
                raise ValueError("icmp-code needs exactly one icmp-type (as aclgen requires)")
            if "icmp-code" in t and "nftables" in targets:
                notes.append(f"term {name}: aclgen 1.18.0 refuses icmp-code for the nftables target "
                             "(observed); modelled as the iptables target renders it (--icmp-type TYPE/CODE)")
            if {"icmp", "icmpv6"} & set(proto) and "destination-port" in t:
                raise ValueError("destination-port with protocol icmp")
            if not proto and "destination-port" in t:
                raise ValueError("ports without protocol")
            r["protocol"] = "any" if not proto else proto[0]
            for key, side in (("source-address", "src"), ("destination-address", "dst")):
                if key in t:
                    kept, dropped = addrs(t[key])
                    if dropped:
                        notes.append(f"term {name}: {dropped} {key} value(s) of a family this filter does not "
                                     f"render ({'+'.join(families)}) dropped")
                    if kept:
                        r[side] = kept
                    else:  # only the other family named: matches nothing here
                        r[side], r[f"{side}_except"] = ["0.0.0.0/0", "::/0"], ["0.0.0.0/0", "::/0"]
                        other_family_only.append(name)
            for key, side in (("source-exclude", "src_except"), ("destination-exclude", "dst_except")):
                if key in t:
                    kept, _ = addrs(t[key])
                    if kept:
                        r[side] = sorted(set(r.get(side, []) + kept)) if isinstance(r.get(side), list) else kept
            # A term for "tcp udp" becomes one rule per protocol, adjacent and in the written
            # order, which decides every flow exactly as the single term does.
            per = [dict(r, protocol=p, id=name if k == 0 else f"{name}.{p}") for k, p in enumerate(proto)] or [r]
            for x in per:
                if x["protocol"] in ("icmp", "icmpv6"):
                    del x["ports"]
                    x["icmp_types"] = str(t["icmp-type"]).split() if "icmp-type" in t else "any"
                    if "icmp-code" in t:
                        x["icmp_types"] = [f"{x['icmp_types'][0]}/{c}" for c in str(t["icmp-code"]).split()]
                elif "destination-port" in t:
                    x["ports"] = ports(t["destination-port"], x["protocol"])
            rules.extend((x, None, src_line) for x in per)
        except ValueError as e:
            rules.append((_placeholder(name), str(e), src_line))
    # Aerleon's iptables output adds no return-traffic rule (docs/evidence/FINDINGS.md F7), and a tcp-established
    # return term does not let UDP replies back (F12): warn when allowed traffic would lose replies.
    if "nftables" in targets:
        one = [r["id"] for r, err, _ in rules if not err and r.get("protocol") == "icmp"
               and isinstance(r.get("icmp_types"), list) and len(r["icmp_types"]) == 1]
        if one:
            notes.append(f"WARNING: term(s) {', '.join(one[:3])} have a single icmp-type; Aerleon 1.18.0's "
                         "nftables generator crashes on that (TypeError; docs/evidence/FINDINGS.md F14)")
    nft_words = str(targets.get("nftables", "")).split()
    if other_family_only and "nftables" in targets and "mixed" not in nft_words:
        notes.append(f"WARNING: term(s) {', '.join(other_family_only[:3])} name only addresses of the other "
                     "address family; Aerleon 1.18.0's nftables generator then drops the address match "
                     "and the term matches every address (docs/evidence/FINDINGS.md F15). The iptables generator "
                     "skips such a term.")
    if "iptables" in targets:
        for proto in ("tcp", "udp", "icmp"):
            allowed_p = [r["id"] for r, err, _ in rules if not err and r.get("action") == "allow"
                         and r.get("protocol") in (proto, "any")]
            if allowed_p and proto not in return_protos:
                notes.append(f"WARNING: no {proto} return-traffic term; Aerleon's iptables output will drop "
                             f"replies to {proto} flows allowed by {', '.join(allowed_p[:3])}"
                             f"{' ...' if len(allowed_p) > 3 else ''} (docs/evidence/FINDINGS.md F7, F12, F14)")
    return _finish(pol_path.stem, str(pol_path), "aerleon", rules, "deny", notes, interfaces, families=families)
