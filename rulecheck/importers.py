"""Read real firewall rulesets into the RuleCheck model, strictly.

Supported inputs (one filtering chain, IPv4, TCP, first match, default deny):

* ``iptables-save`` output (or plain ``-P``/``-A`` lines) for the ``filter`` table's
  ``FORWARD`` chain.
* ``nft list ruleset`` output: the single base chain hooked at ``forward``.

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
from pathlib import Path

from .config import Config, ConfigError, _parse_icmp_types, format_of, parse_config_data

RETURN_TRAFFIC_NOTE = "return-traffic rule recognised (model assumes stateful return)"
INVALID_ICMP_NOTE = ("drops conntrack-INVALID packets: never a new tcp/udp connection or echo request, but an ICMP "
                     "error message (icmp types 3, 4, 5, 11, 12) that belongs to no connection is INVALID and dropped "
                     "here, whatever later icmp rules say (docs/evidence/FINDINGS.md F21); RuleCheck evaluates icmp error types "
                     "as if they passed conntrack")


class ImportProblem(Exception):
    pass


def detect_format(text: str, path: str = "") -> str:
    s = text.lstrip()
    if path.endswith(".json") or s.startswith("{"):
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
    if s.startswith("table ") or "\ntable " in s or re.search(r"^\s*chain \S+ \{", s, re.M):
        return "nft"
    if s.startswith(("*filter", "-P ", "-A ", "#", "iptables -", "ip6tables -")) or "\n-A " in s or "\n*filter" in s:
        return "iptables-save"
    return "unknown"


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
        raise ImportProblem(f"chain policy is {policy}; only a default deny (DROP) is modelled")
    cfg = parse_config_data(data, path)
    for rule, (_, why, src) in zip(cfg.rules, rules):
        rule.source = src
        rule.line = getattr(src, "line", None)
        if why:
            rule.bounded = isinstance(why, Bounded) and rule.unsupported is None and rule.action in ("allow", "deny")
            rule.unsupported = str(why) if rule.unsupported is None or not isinstance(why, Bounded) else (
                f"{why}; {rule.unsupported}")
    for k, lst in (("dnat", cfg.dnat), ("snat", cfg.snat)):
        for n, (_, why, src) in zip(lst, nat.get(k, [])):
            n.match.source = src
            n.match.line = getattr(src, "line", None)
            if why:
                n.match.unsupported = why
    cfg.source_format = fmt
    cfg.notes = notes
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
    """Raise ValueError unless v is a plain address or CIDR of the family (names and lists are not modelled)."""
    addr, slash, mask = v.partition("/")
    if len(v) > 60:
        raise ValueError("address is too long")
    if family == "ipv4":
        m = _DOTTED.match(addr)
        if not m or any(int(g) > 255 or (len(g) > 1 and g[0] == "0") for g in m.groups()):
            if not re.fullmatch(r"[0-9.]*(/.*)?", v):
                raise _NotModelled(f"{v!r} is not an IPv4 address (host names and lists are not modelled)")
            raise ValueError(f"{v!r} is not a valid IPv4 address")
        top = 32
    else:
        import ipaddress
        try:
            ipaddress.IPv6Address(addr)
        except ValueError:
            if re.search(r"[^0-9a-fA-F:.]", addr):
                raise _NotModelled(f"{v!r} is not an IPv6 address (host names and lists are not modelled)") from None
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
                _ipt_address(nxt, family)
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


def parse_iptables_rule(args: list[str], lineno: int, family: str = "ipv4") -> tuple[dict, str | None, str]:
    """One -A rule. ``family`` "ipv6" parses ip6tables-save (host /128, -p ipv6-icmp, --icmpv6-type)."""
    src_line = _at("-A " + " ".join(shlex.quote(a) for a in args), lineno)
    host = "/128" if family == "ipv6" else "/32"
    r = {"id": f"line-{lineno}", "action": None, "src": "any", "dst": "any", "protocol": "tcp", "ports": "any"}
    proto = None
    if "--comment" in args[:-1]:
        r["id"] = args[args.index("--comment") + 1]
    i = 0
    try:
        check_ipt_rule(args, family)
        while i < len(args):
            a = args[i]
            nxt = args[i + 1] if i + 1 < len(args) else None
            if a in ("-s", "--source"):
                r["src"] = nxt if "/" in nxt else nxt + host
                i += 2
            elif a in ("-d", "--destination"):
                r["dst"] = nxt if "/" in nxt else nxt + host
                i += 2
            elif a == "!" and nxt in ("-s", "--source", "-d", "--destination") and i + 2 < len(args):
                v = args[i + 2]
                r["src_except" if nxt in ("-s", "--source") else "dst_except"] = v if "/" in v else v + host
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
            elif a == "-m" and nxt in ("tcp", "udp", "icmp", "icmp6", "icmpv6", "comment", "multiport"):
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
                    raise ValueError(f"target {nxt} (jumps to other chains are not modelled)")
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
        return r, None, src_line
    except (ValueError, TypeError, AttributeError) as e:
        return _placeholder(r["id"]), _clip(str(e)), src_line


_STATE_RE = re.compile(r"-m (?:state --state|conntrack --(?:ct)?state) (\S+)")


def _state_filter(body: list[str]) -> tuple[list[str], str | None]:
    """Strip a connection-state match. Returns (body, kind) with kind None (no match),
    'new' (set includes NEW: always true for a connection's first packet, so exact to drop),
    'invalid' (INVALID alone: no new connection; stray ICMP errors are INVALID, F21),
    'dnat' (DNAT without NEW: on a connection's first packet in FORWARD, true exactly when a DNAT rule
    translated it; firewalld's iptables backend writes --ctstate RELATED,ESTABLISHED,DNAT),
    or 'return' (no NEW: never matches a first packet; a return-traffic rule)."""
    joined = " ".join(body)
    m = _STATE_RE.search(joined)
    if not m:
        return body, None
    states = set(m.group(1).upper().split(","))
    rest = _shsplit(joined[:m.start()] + joined[m.end():])
    return rest, ("new" if "NEW" in states else "dnat" if "DNAT" in states else
                  "invalid" if states == {"INVALID"} else "return")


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
    policy = None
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
            if parts[:1] == ["-A"]:
                nat_chains.setdefault(parts[1], []).append((n, parts[2:]))
            continue
        if cur_table != "filter":
            continue
        if line.startswith(":"):
            name, pol = line[1:].split()[:2]
            if name == "FORWARD":
                policy = {"DROP": "deny", "ACCEPT": "accept"}.get(pol, pol)
            elif pol == "-":
                chains.setdefault(name, [])
            continue
        if parts[:2] == ["-P", "FORWARD"]:
            policy = {"DROP": "deny", "ACCEPT": "accept"}.get(parts[2], parts[2])
        elif parts[:1] == ["-N"]:
            chains.setdefault(parts[1], [])
        elif parts[:1] == ["-A"]:
            chains.setdefault(parts[1], []).append((n, parts[2:]))
    for name in chains:
        if name not in ("FORWARD", "INPUT", "OUTPUT") and not _reachable(chains, name):
            notes.append(f"chain {name} is not reachable from FORWARD; ignored")
    rules: list[tuple[dict, str | None, str]] = []
    _expand_ipt(chains, "FORWARD", rules, notes, stack=[], family=family, ct=ct)
    seen_lines = {getattr(src, "line", None) for _, _, src in rules}
    seen_lines |= {getattr(src, "line", None) for ch in nat_chains.values() for n, _ in ch for src in [_at("", n)]}
    for n, why in sorted(bad_lines.items()):
        if n in seen_lines:
            continue
        if why.startswith("?"):
            notes.append(f"line {n}: {why[1:]} (RuleCheck does not read this line)")
        else:   # a line RuleCheck does not read, but the kernel's tool refuses it: the file cannot be loaded
            raise ImportProblem(f"{path}:{n}: {why}; iptables-restore refuses this line, so it refuses the whole file")
    fmt = "ip6tables-save" if family == "ipv6" else "iptables-save"
    other = "ip6tables" if family == "ipv4" else "iptables"
    notes.append(f"{fmt} filters {family} only; {'ipv6' if family == 'ipv4' else 'ipv4'} traffic is "
                 f"reported unknown (it is decided by the {other} ruleset)")
    nat = {"dnat": [_ipt_nat(a, n, family, "dnat") for n, a in nat_chains["PREROUTING"]],
           "snat": [_ipt_nat(a, n, family, "snat") for n, a in nat_chains["POSTROUTING"]]}
    for name in nat_chains:
        if name not in ("PREROUTING", "POSTROUTING") and nat_chains[name]:
            notes.append(f"nat chain {name} is not modelled (only PREROUTING DNAT and POSTROUTING SNAT); "
                         "a jump to it makes that NAT rule unknown")
    return _finish(Path(path).stem, path, fmt, rules, policy, notes, interfaces, families=[family], nat=nat)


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


def _ipt_nat(args: list[str], lineno: int, family: str, kind: str) -> tuple[dict, str | None, str]:
    src_line = _at("-A " + ("PREROUTING " if kind == "dnat" else "POSTROUTING ") + " ".join(shlex.quote(a) for a in args),
                   lineno)
    rid = args[args.index("--comment") + 1] if "--comment" in args[:-1] else f"nat-line-{lineno}"
    rid = rid.removeprefix("nat:")  # RuleCheck's own export tags NAT rules "nat:<id>"
    placeholder = {"id": rid, "to": "0.0.0.0" if family == "ipv4" else "::"}
    try:
        check_ipt_rule(args, family)
        if "-j" not in args[:-1]:
            raise ValueError("no -j target")
        j = args.index("-j")
        target = args[j + 1]
        rest = args[j + 2:]
        to, to_port = None, None
        if kind == "dnat" and target == "DNAT":
            if rest[:1] != ["--to-destination"] or len(rest) != 2:
                raise ValueError(f"DNAT options {' '.join(rest)} are not modelled")
            to, to_port = _nat_target(rest[1], family, True)
            how = "to"
        elif kind == "snat" and target == "SNAT":
            if rest[:1] != ["--to-source"] or len(rest) != 2:
                raise ValueError(f"SNAT options {' '.join(rest)} are not modelled")
            to, _ = _nat_target(rest[1], family, False)
            how = "to"
        elif kind == "snat" and target == "MASQUERADE":
            if rest:
                raise ValueError(f"MASQUERADE options {' '.join(rest)} are not modelled")
            how = "masquerade"
        elif target in ("ACCEPT", "RETURN") and not rest:
            how = "exempt"
        else:
            raise ValueError(f"nat target {target} is not modelled (DNAT, SNAT, MASQUERADE, ACCEPT, RETURN)")
        r, why, _ = parse_iptables_rule(args[:j] + ["-j", "ACCEPT"], lineno, family)
        if why:
            raise ValueError(why)
        r["id"] = rid
        return nat_raw(r, kind, how, to, to_port), None, src_line
    except (ValueError, IndexError) as e:
        return placeholder, str(e), src_line


def _looks_ip6tables(text: str) -> bool:
    if re.search(r"^#.*ip6tables-save", text, re.M) or re.search(r"^ip6tables\s", text, re.M):
        return True
    return bool(re.search(r"\s(?:-s|-d|--source|--destination)\s+[0-9a-fA-F]*:[0-9a-fA-F:.]*(?:/\d+)?\s", text)
                or re.search(r"(?:ipv6-icmp|--icmpv6-type)", text))


def _reachable(chains, target, start="FORWARD", seen=None):
    seen = seen or set()
    if start in seen:
        return False
    seen.add(start)
    for _, body in chains.get(start, []):
        if "-j" in body[:-1]:
            j = body[body.index("-j") + 1] if "-j" in body[:-1] else None
            if j == target or (j in chains and _reachable(chains, target, j, seen)):
                return True
    return False


NON_TERMINATING = ("LOG", "NFLOG")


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


def _expand_ipt(chains, name, rules, notes, stack, family="ipv4", ct=None):
    """Append chain `name`'s rules, inlining unconditional jumps to user chains.

    Inlining is exact for first-match evaluation: a user chain's rules are checked in
    order and, if none decides, evaluation continues after the jump.
    ``ct``: read the rules as packets in that connection state see them (scope.py); None = a new connection.
    """
    for n, body in chains[name]:
        try:
            check_ipt_rule(body, family)
        except ValueError as e:
            rules.append((_placeholder(f"line-{n}"), _clip(str(e)), _at("-A " + " ".join(body), n)))
            continue
        m_state = _STATE_RE.search(" ".join(body))
        body, state = _state_filter(body)
        if ct and m_state:
            states = set(m_state.group(1).lower().split(","))
            if ct in states:
                state = None  # always true for these packets
            elif "dnat" in states:
                rules.append((_placeholder(f"line-{n}"), "whether an open connection was DNATed is not modelled",
                              _at("-A " + " ".join(body), n)))
                continue
            else:
                continue  # never true for these packets
        target = body[body.index("-j") + 1] if "-j" in body[:-1] else None
        if state == "invalid":
            notes.append(f"line {n}: " + (INVALID_ICMP_NOTE if target in ("DROP", "REJECT") else
                                          "rule matches only conntrack-INVALID packets; it cannot decide a new connection"))
            continue
        if state == "return":
            if target == "ACCEPT":
                notes.append(f"line {n}: {RETURN_TRAFFIC_NOTE}")
            else:
                notes.append(f"line {n}: rule matches only established/related packets; "
                             "it cannot decide a new connection")
            continue
        if target in chains:
            others = [a for a in body if a not in ("-j", target)]
            if others:
                rules.append((_placeholder(f"line-{n}"), "conditional jump to a user chain is not modelled",
                              _at("-A " + " ".join(body), n)))
            elif target in stack:
                rules.append((_placeholder(f"line-{n}"), f"jump loop through {target}", _at("-A " + " ".join(body), n)))
            else:
                _expand_ipt(chains, target, rules, notes, stack + [target], family, ct)
            continue
        if target == "RETURN":
            rules.append((_placeholder(f"line-{n}"), "RETURN is not modelled", _at("-A " + " ".join(body), n)))
            continue
        if target in NON_TERMINATING:
            # LOG/NFLOG never accept or drop: evaluation always continues with the next rule, so the
            # rule's matches (even unmodelled ones such as -m limit) cannot change any decision.
            notes.append(f"line {n}: {target} rule skipped (it never decides a packet)")
            continue
        r = parse_iptables_rule(body, n, family)
        if state == "new" and m_state:
            parts = _split_ct_new(r, set(m_state.group(1).split(",")), (family,))
            if not parts:
                notes.append(f"line {n}: rule can never match (it matches only ICMP messages that are never a NEW "
                             "connection, and its state set is NEW)")
                continue
            if parts != [r]:
                rules.extend(parts)
                continue
        if state == "dnat":
            r[0]["ct_status"] = "dnat"
            if r[0]["id"] == f"line-{n}":
                r[0]["id"] = f"{name}: ctstate DNAT {target}"
        elif name != "FORWARD" and r[0]["id"] == f"line-{n}":
            # Rule inlined from a user chain (ufw, firewalld's iptables backend, hand-written chains):
            # name it by chain and content, so the same rule keeps its name when others are inserted.
            r[0]["id"] = f"{name}: " + _without_proto_modules(body)
        rules.append(r)


# ----------------------------------------------------------------- nftables

_TOKEN = re.compile(r'"[^"]*"|\{[^}]*\}|\S+')


def _nft_set(tok: str) -> list[str]:
    tok = tok.strip()
    if tok.startswith("{"):
        return [x.strip() for x in tok.strip("{}").split(",") if x.strip()]
    return [tok]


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


def parse_nft_rule(text: str, lineno: int) -> tuple[dict, str | None, str]:
    r = {"id": f"line-{lineno}", "action": None, "src": "any", "dst": "any", "protocol": "tcp", "ports": "any"}
    toks = _TOKEN.findall(re.sub(r"#.*$", "", text))
    if "comment" in toks[:-1]:
        r["id"] = toks[toks.index("comment") + 1].strip('"')
    i = 0
    l4 = None
    fams: set[str] = set()  # address families the rule's matches imply (ip ... = ipv4, ip6 ... = ipv6)
    seen_keys: set[str] = set()
    icmp_codes = None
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
                if toks[i + 2] == "!=":
                    key += "_except"
                    i += 1
                host = "/32" if t == "ip" else "/128"
                vals = [v if "/" in v else v + host for v in _nft_set(toks[i + 2])]
                if key in seen_keys:
                    raise ValueError(f"two {key} matches in one rule")
                seen_keys.add(key)
                r[key] = vals
                i += 3
            elif t in ("icmp", "icmpv6") and toks[i + 1] == "type":
                if l4 not in (None, t):
                    raise ValueError(f"protocol {l4} and {t} in one rule")
                l4 = t
                if toks[i + 2] == "!=":
                    raise ValueError("negated icmp type match")
                r["icmp_types"] = [int(v) if v.isdigit() else v for v in _nft_set(toks[i + 2])]
                i += 3
            elif t in ("icmp", "icmpv6") and toks[i + 1] == "code":
                if l4 not in (None, t):
                    raise ValueError(f"protocol {l4} and {t} in one rule")
                l4 = t
                if toks[i + 2] == "!=":
                    raise ValueError("negated icmp code match")
                icmp_codes = _nft_icmp_codes(_nft_set(toks[i + 2]), t)
                i += 3
            elif t in ("tcp", "udp") and toks[i + 1] == "dport":
                if l4 not in (None, t):
                    raise ValueError(f"protocol {l4} and {t} in one rule")
                l4 = t
                if toks[i + 2] == "!=":
                    raise ValueError("negated port match")
                ports = []
                for v in _nft_set(toks[i + 2]):
                    ports.append(v if "-" in v else int(v))
                r["ports"] = ports
                i += 3
            elif t in ("iifname", "oifname", "iif", "oif") or (
                    t == "meta" and i + 1 < len(toks) and toks[i + 1] in ("iifname", "oifname", "iif", "oif")):
                if t == "meta":
                    i += 1
                    t = toks[i]
                key = "in_interface" if t.startswith("i") else "out_interface"
                if toks[i + 1] == "!=":
                    key += "_except"
                    i += 1
                names = [v.strip('"') for v in _nft_set(toks[i + 1])]
                if any("*" in n[:-1] for n in names):
                    raise ValueError("interface wildcard not at the end")
                r[key] = [n[:-1] + "+" if n.endswith("*") else n for n in names]
                i += 2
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
        return r, None, _at(text.strip(), lineno)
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


def check_nft_rule(stmt) -> None:
    """Raise ValueError for a rule statement (lexer tokens or text) whose values nft is known to refuse.
    Anything it cannot judge is accepted."""
    toks = ([t for _, t, _ in stmt] if stmt and isinstance(stmt[0], tuple) else
            re.findall(r'"[^"\n]*"|[{},;]|[^\s{},;"]+', re.sub(r"#.*$", "", stmt)))
    for j, t in enumerate(toks):
        m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)\.(\d+)(?:/(\S*))?", t)
        if m:
            if any(int(g) > 255 for g in m.groups()[:4]):
                raise ValueError(f"{t!r} is not a valid IPv4 address")
            mask = m.group(5)
            if mask is not None and (not re.fullmatch(r"[0-9]+", mask) or int(mask) > 32 or (len(mask) > 1 and mask[0] == "0")):
                raise ValueError(f"invalid prefix length in {t!r}")
        elif t in ("dport", "sport"):
            for v in _nft_values(toks, j):
                for num in re.findall(r"[0-9]+", v):
                    if int(num) > 65535:
                        raise ValueError(f"port {num} is above 65535")
        elif t == "comment" and j + 1 < len(toks) and len(toks[j + 1].strip('"')) > 128:
            raise ValueError("comment is longer than 128 characters")
        elif t in ("iifname", "oifname") and j + 1 < len(toks) and len(toks[j + 1].strip('"')) > 15:
            raise ValueError("interface name is longer than 15 characters")
        elif t == "state" and j > 0 and toks[j - 1] == "ct":
            bad = [x for x in _nft_values(toks, j) if x not in _NFT_CT_STATES]
            if bad:
                raise ValueError(f"unknown conntrack state {bad[0]!r}")


def import_nft(text: str, path: str = "<nft>", interfaces: dict | None = None, ct: str | None = None) -> Config:
    bad_lines = _nft_prepass(text, path)
    chains: dict[str, dict] = {}
    cur = None
    table_family = "ip"
    for n, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        tm = re.match(r"table (\S+) \S+ \{", line)
        if tm:
            table_family = tm.group(1)
            continue
        m = re.match(r"chain (\S+) \{", line)
        if m:
            cur = {"name": m.group(1), "body": [], "hook": None, "policy": None, "family": table_family}
            continue
        if cur is None:
            continue
        if line == "}":
            if cur["name"] in chains:
                raise ImportProblem(f"chain name {cur['name']} appears in more than one table")
            chains[cur["name"]] = cur
            cur = None
            continue
        hm = re.match(r"type filter hook (\w+) priority [^;]+;(?:\s*policy (\w+);)?", line)
        if hm:
            cur["hook"] = hm.group(1)
            cur["policy"] = hm.group(2) or "accept"
            continue
        nm = re.match(r"type nat hook (\w+) priority [^;]+;(?:\s*policy (\w+);)?", line)
        if nm:
            cur["hook"] = "nat-" + nm.group(1)
            cur["policy"] = nm.group(2) or "accept"
            continue
        if line and not line.startswith("#"):
            cur["body"].append((n, line))
    fwd = [c for c in chains.values() if c["hook"] == "forward"]
    if len(fwd) != 1:
        raise ImportProblem(f"expected exactly one base chain hooked at forward, found {len(fwd)}")
    rules, notes = [], []
    _expand_nft(chains, fwd[0]["name"], rules, notes, [fwd[0]["name"]], ct)
    policy = {"drop": "deny"}.get(fwd[0]["policy"], fwd[0]["policy"])
    if policy == "accept" and _ends_in_deny_all(rules):
        # firewalld style: policy accept, but the chain ends with an unconditional reject/drop, so the
        # policy is never reached; the model's default deny is exactly that last rule
        notes.append("chain policy accept is never reached: the last rule rejects/drops everything")
        policy = "deny"
    fams = {"ip": ["ipv4"], "ip6": ["ipv6"], "inet": ["ipv4", "ipv6"]}.get(fwd[0]["family"])
    if fams is None:
        raise ImportProblem(f"table family {fwd[0]['family']} is not modelled (only ip, ip6, inet)")
    if len(fams) == 1:
        notes.append(f"table family {fwd[0]['family']} filters {fams[0]} only; other traffic is reported unknown")
    nat = {}
    for kind, hook in (("dnat", "nat-prerouting"), ("snat", "nat-postrouting")):
        hooked = [c for c in chains.values() if c["hook"] == hook]
        if len(hooked) > 1:
            raise ImportProblem(f"{len(hooked)} nat chains hooked at {hook[4:]}; ordering them by priority is not modelled")
        nat[kind] = _nft_nat_chain(chains, hooked[0], kind) if hooked else []
    read = {getattr(src, "line", None) for _, _, src in rules}
    read |= {getattr(src, "line", None) for k in nat for _, _, src in nat[k]}
    for n, why in sorted(bad_lines.items()):
        if n not in read:   # a line RuleCheck does not read, but nft refuses it: the file cannot be loaded
            raise ImportProblem(f"{path}:{n}: {why}; nft refuses this line, so it refuses the whole file")
    return _finish(Path(path).stem, path, "nft", rules, policy, notes, interfaces, families=fams, nat=nat)


_NFT_NAT_RE = re.compile(r"\b(dnat|snat)(?: (ip6?))? to (\S+)|\bmasquerade\b|\b(accept|return)\b")


def _nft_nat(line: str, lineno: int, kind: str, table_family: str) -> tuple[dict, str | None, str]:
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
        r, why, _ = parse_nft_rule(rest + " accept", lineno)
        if why:
            raise ValueError(why)
        r["id"] = rid
        if how == "exempt" and table_family in ("ip", "ip6") and "family" not in r:
            r["family"] = "ipv4" if table_family == "ip" else "ipv6"
        return nat_raw(r, kind, how, to, to_port), None, _at(line.strip(), lineno)
    except (ValueError, IndexError) as e:
        return placeholder, str(e), _at(line.strip(), lineno)


_CT_RE = re.compile(r"\bct state (\{[^}]*\}|\S+)\s*")


_IFACE_KEYS = ("in_interface", "out_interface", "in_interface_except", "out_interface_except")


def _iface_condition(cond: str) -> dict | None:
    """The interface matches of a conditional jump (``iifname "a" oifname "b" jump X``), or None when the
    condition holds anything else (addresses, ports, states: not folded into the jumped-to rules)."""
    r, problem, _ = parse_nft_rule(cond + " accept", 0)
    if problem is not None:
        return None
    got = {k: r[k] for k in _IFACE_KEYS if k in r}
    plain = {"id": "line-0", "action": "allow", "src": "any", "dst": "any", "protocol": "any"}
    if not got or any(r.get(k) != v for k, v in plain.items() if k != "id") or set(r) - set(plain) - set(got) - {"ports"}:
        return None
    return got


def _merge_iface(rule: dict, extra: dict):
    """Add interface conditions (of the jumps that led to a rule, or the negation of conditional returns
    before it) to the rule. Per direction (in/out): the named sets intersect, the excluded sets add up,
    and excluded names are taken out of a named set. Returns True (merged), None (the rule can never
    match) or False (not expressible: wildcard names combined with another condition)."""
    for d in ("in", "out"):
        pos_k, neg_k = f"{d}_interface", f"{d}_interface_except"
        pos_a, neg_a = rule.get(pos_k), rule.get(neg_k)
        pos_b, neg_b = extra.get(pos_k), extra.get(neg_k)
        if pos_b is None and neg_b is None:
            continue
        if pos_a is None and neg_a is None:
            pos, neg = pos_b, neg_b
        else:
            names = [n for x in (pos_a, neg_a, pos_b, neg_b) if x for n in x]
            if any(n.endswith("+") for n in names):
                return False
            pos = pos_a if pos_b is None else (pos_b if pos_a is None else [n for n in pos_a if n in pos_b])
            neg = list(dict.fromkeys((neg_a or []) + (neg_b or []))) or None
        if pos is not None and neg is not None and not any(n.endswith("+") for n in pos + neg):
            pos, neg = [n for n in pos if n not in neg], None
        if pos is not None and not pos:
            return None
        for k, v in ((pos_k, pos), (neg_k, neg)):
            if v is None:
                rule.pop(k, None)
            else:
                rule[k] = v
    return True


def _negate_iface(cond: dict) -> dict | None:
    """The packets a conditional ``return`` lets through to the next rule: the negation of a one-direction
    interface condition (two directions would be an OR: not expressible)."""
    if len(cond) != 1:
        return None
    (k, v), = cond.items()
    return {k.removesuffix("_except") if k.endswith("_except") else k + "_except": v}


def _flatten_nft(chains, name, emit, problem, stack, extra=None):
    """Walk chain ``name`` in evaluation order, inlining jumps (unconditional, or conditioned on interfaces
    only) and conditional ``return``s on interfaces. ``emit(n, line, conds)`` gets every other line with the
    interface conditions that must hold for evaluation to reach it (exact: when nothing in a jumped-to
    chain decides, evaluation continues after the jump; after ``iifname X return`` the rest of the chain
    sees only packets not from X). ``problem(n, line, why)`` gets what is not modelled."""
    conds = dict(extra or {})
    for n, line in chains[name]["body"]:
        try:
            check_nft_rule(line)
        except ValueError as e:
            problem(n, line, _clip(str(e)))
            continue
        line_ = re.sub(r"\bcounter(?: packets \d+ bytes \d+)? ", "", line + " ").strip()
        bare = re.sub(r'comment "[^"]*"', "", line_).strip()  # a comment may hold any word
        if bare == "return":
            return
        jm = re.fullmatch(r"jump (\S+)", bare)
        cj = None if jm else re.fullmatch(r"(?P<cond>.+?)\s+jump (?P<target>\S+)", bare)
        cr = None if jm or cj else re.fullmatch(r"(?P<cond>.+?)\s+return", bare)
        if cr:
            cond = _iface_condition(cr.group("cond"))
            neg = _negate_iface(cond) if cond else None
            merged = dict(conds)
            if neg is None or not _merge_iface(merged, neg):
                # not expressible; harmless when nothing after it in this chain has an effect
                why = "conditional return is not modelled (only on one interface direction)"
                hit = []

                def blocked(*_a, n=n, line=line, why=why):
                    if not hit:
                        hit.append(True)
                        problem(n, line, why)

                rest = {**chains[name], "body": chains[name]["body"][chains[name]["body"].index((n, line)) + 1:]}
                _flatten_nft({**chains, name: rest}, name, blocked, blocked, stack, conds)
                return
            conds = merged
            continue
        if jm or cj:
            target = (jm or cj).group(1 if jm else "target")
            sub_ = dict(conds)
            if cj:
                cond = _iface_condition(cj.group("cond"))
                if cond is None:
                    problem(n, line, "conditional jump/goto is not modelled (only interface conditions)")
                    continue
                ok = _merge_iface(sub_, cond)
                if ok is None:
                    continue  # the jump's condition contradicts the conditions that lead here
                if ok is False:
                    problem(n, line, "nested jumps with wildcard interface conditions are not modelled")
                    continue
            if target not in chains:
                problem(n, line, f"jump to unknown chain {target}")
            elif target in stack:
                problem(n, line, f"jump loop through {target}")
            else:
                _flatten_nft(chains, target, emit, problem, stack + [target], sub_)
            continue
        if re.search(r"\b(jump|goto|return)\b", bare):
            problem(n, line, "conditional jump/goto/return is not modelled")
            continue
        emit(n, line, conds, name, stack)


def _nft_nat_chain(chains, base: dict, kind: str) -> list:
    """The rules of a nat base chain in evaluation order, jumps flattened (firewalld's per-zone chains)."""
    out = []

    def emit(n, line, conds, chain, stack):
        r, why, src = _nft_nat(line, n, kind, base["family"])
        if why is None and conds:
            ok = _merge_iface(r, conds)
            if ok is None:
                return  # can never match
            if ok is False:
                r, why = {"id": r["id"], "to": "0.0.0.0"}, "interface match inside a jump with its own interface condition"
        if why is None and r["id"] == f"nat-line-{n}" and len(stack) > 1:
            r["id"] = f"{chain}: {re.sub(r'counter( packets [0-9]+ bytes [0-9]+)? ', '', line)}"[:90]
        out.append((r, why, src))

    def problem(n, line, why):
        out.append(({"id": f"nat-line-{n}", "to": "0.0.0.0"}, why, _at(line.strip(), n)))

    _flatten_nft(chains, base["name"], emit, problem, [base["name"]])
    return out


def _expand_nft(chains, name, rules, notes, stack, ct=None):
    """Append chain `name`'s rules in evaluation order, jumps and interface-conditioned returns flattened
    (see _flatten_nft): a rule reached through ``iifname "a" jump X`` gets the interface match added."""

    def emit(n, line, conds, chain, stk):
        m = _CT_RE.search(line)
        if m:
            states = {x.strip() for x in m.group(1).strip("{}").split(",")}
            rest = (line[:m.start()] + line[m.end():]).strip()
            if ct and ct not in states:
                return  # never true for packets in the state asked about (see _expand_ipt)
            if not ct and "new" not in states:
                verdict = rest.split()[-1] if rest else ""
                if verdict == "accept" and re.fullmatch(r"(counter( packets \d+ bytes \d+)? )?accept", rest):
                    notes.append(f"line {n}: {RETURN_TRAFFIC_NOTE}")
                elif "invalid" in states and verdict in ("drop", "reject"):
                    notes.append(f"line {n}: {INVALID_ICMP_NOTE}")
                else:
                    notes.append(f"line {n}: rule matches only {','.join(sorted(states))} packets; "
                                 "it cannot decide a new connection")
                return
            line = rest  # set includes 'new': always true for a connection's first packet (ICMP: see below)
        r = parse_nft_rule(line, n)
        if ct and r[0].get("ct_status"):
            r = (_placeholder(r[0]["id"]), "whether an open connection was DNATed is not modelled", r[2])
        if m and not ct and r[1] is None:
            parts = _split_ct_new(r, states, ("ipv4", "ipv6"))
            if not parts:
                notes.append(f"line {n}: rule can never match (it matches only ICMP messages that are never a NEW "
                             "connection, and its state set is new)")
                return
            if parts != [r]:
                rules.extend(parts)
                return
        if r[0].get("ct_status") and r[0]["id"] == f"line-{n}":
            r[0]["id"] = f"{chain}: ct status dnat {'accept' if r[0]['action'] == 'allow' else 'drop'}"
        elif len(stk) > 1 and r[0]["id"] == f"line-{n}" and len(chains[chain]["body"]) == 1:
            r[0]["id"] = chain  # a chain holding one rule (Aerleon: chain = term) keeps the chain's name
        elif len(stk) > 1 and r[0]["id"] == f"line-{n}":
            # rule inlined from a regular chain: name it by chain and content (stable when others move)
            r[0]["id"] = f"{chain}: {re.sub(r'counter( packets [0-9]+ bytes [0-9]+)? ', '', line)}"[:90]
        if conds and r[1] is None:
            merged = _merge_iface(r[0], conds)
            if merged is None:
                notes.append(f"line {n}: rule can never match (its interface differs from the jump's condition)")
                return
            if merged is False:
                r = (_placeholder(r[0]["id"]), "interface match inside a jump with its own interface condition", r[2])
        rules.append(r)

    def problem(n, line, why):
        rules.append((_placeholder(f"line-{n}"), why, _at(line, n)))

    _flatten_nft(chains, name, emit, problem, stack)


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
    """Read a rulecheck-interfaces-v1 file: {"format": ..., "interfaces": {name: [CIDR, ...]}}."""
    import json
    from .config import NotTextError, parse_interfaces, read_text_file
    try:
        data = json.loads(read_text_file(path))
    except NotTextError as e:
        raise ConfigError(str(e)) from None
    except (OSError, ValueError) as e:
        raise ConfigError(f"interfaces file {path}: {e}") from e
    if not isinstance(data, dict) or format_of(data) != "rulecheck-interfaces-v1" or \
            set(data) - {"format", "interfaces", "comment"}:
        raise ConfigError(f'interfaces file {path}: expected {{"format": "rulecheck-interfaces-v1", "interfaces": {{...}}}}')
    raw = data.get("interfaces")
    parse_interfaces(raw)  # validate now, so a broken map is reported once
    return raw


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
        raise ImportProblem("could not tell the format; pass --input-format rulecheck|iptables-save|ip6tables-save|nft|aerleon|cisco-ios|cisco-asa|junos|panos")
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
