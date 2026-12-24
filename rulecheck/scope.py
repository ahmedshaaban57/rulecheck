"""What a config contains besides the rules RuleCheck evaluates, so that SAFE is never said about a change in it.

The model decides new connections through the firewall. A change can still break or open something else, and before
this module the verdict was SAFE for it. Two checks close that gap:

* ``state_changes`` - packets of connections that are already open (the replies). Rules that match on connection
  state never decide a new connection, so the importers leave them out. Here the same ruleset is read again as an
  ESTABLISHED, RELATED or INVALID packet sees it (a rule whose state set has that state always matches, any other
  state rule never does) and the two configs are compared with the ordinary engine.
* ``outside_changes`` - every other input line that can matter and that RuleCheck does not evaluate: the INPUT and
  OUTPUT chains, the raw and mangle tables, other nft hooks and sets, where a Cisco or Junos access list is applied,
  NAT on vendors where it is not read, routes, other access lists. RuleCheck does not say what such a change does; it
  names the lines and the verdict cannot be SAFE. Lines known not to matter (comments, counters, host names, logging,
  time servers) are left out; an unknown line counts.
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, replace

from .config import Config, Requirement, Rule, read_text_file

FIREWALL_IN = "traffic to the firewall itself (INPUT)"
FIREWALL_OUT = "traffic from the firewall itself (OUTPUT)"
APPLIED = "where access lists are applied"
OTHER = "other settings of the device"


@dataclass(frozen=True)
class Outside:
    section: str  # what the line is about, in plain English
    text: str  # normalised: what is compared
    line: int | None = None


@dataclass
class OutsideChange:
    section: str
    removed: list[Outside]
    added: list[Outside]

    @property
    def count(self) -> int:
        return max(len(self.removed), len(self.added))


# ----------------------------------------------------------------- iptables


_LOG_ONLY = {"LOG", "NFLOG"}


def _ipt_rule_text(args: list[str]) -> str:
    out, i = [], 0
    while i < len(args):
        if args[i:i + 2] == ["-m", "comment"]:
            i += 2
        elif args[i] == "--comment":
            i += 2
        elif args[i] == "-c" and i + 2 < len(args) and args[i + 1].isdigit() and args[i + 2].isdigit():
            i += 3
        elif args[i] in ("--ctstate", "--state") and i + 1 < len(args):
            out += [args[i], ",".join(sorted(args[i + 1].upper().split(",")))]
            i += 2
        else:
            out.append(args[i])
            i += 1
    return " ".join(out)


def _iptables(text: str) -> list[Outside]:
    from .importers import _shsplit
    tables: dict[str, dict] = {}
    table = "filter"
    for n, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#") or line == "COMMIT":
            continue
        if line.startswith("*"):
            table = line[1:].strip()
            continue
        words = _shsplit(re.sub(r"^\[\d+:\d+\]\s*", "", line))
        cur = table
        if words[:1] and words[0] in ("iptables", "ip6tables"):
            words = words[1:]
            if words[:1] == ["-t"]:
                cur, words = words[1], words[2:]
        t = tables.setdefault(cur, {"policy": {}, "rules": {}})
        if line.startswith(":"):
            name, pol = line[1:].split()[:2]
            if pol != "-":
                t["policy"][name] = (pol, n)
        elif words[:1] == ["-P"] and len(words) >= 3:
            t["policy"][words[1]] = (words[2], n)
        elif words[:1] == ["-A"] and len(words) >= 2:
            t["rules"].setdefault(words[1], []).append((n, words[2:]))
    out: list[Outside] = []
    for tname, t in tables.items():
        read = {"filter": {"FORWARD"}, "nat": {"PREROUTING", "POSTROUTING"}}.get(tname, set())
        for base in ("PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"):
            if base in read:
                continue
            section = {"filter INPUT": FIREWALL_IN, "filter OUTPUT": FIREWALL_OUT}.get(
                f"{tname} {base}", f"the {tname} table, {base} chain")
            pol, n = t["policy"].get(base, ("ACCEPT", None))
            if pol != "ACCEPT":
                out.append(Outside(section, f"-P {base} {pol}", n))
            todo, seen = [base], {base}
            while todo:   # the base chain and every chain it leads to
                chain = todo.pop(0)
                for n, body in t["rules"].get(chain, []):
                    target = next((body[i + 1] for i, w in enumerate(body[:-1]) if w in ("-j", "-g")), None)
                    if target in _LOG_ONLY:
                        continue
                    out.append(Outside(section, f"-A {chain} {_ipt_rule_text(body)}", n))
                    if target in t["rules"] and target not in seen:
                        seen.add(target)
                        todo.append(target)
    return out


# ----------------------------------------------------------------- nftables


def _nft_text(line: str) -> str:
    line = re.sub(r'\s*comment "[^"]*"', "", line)
    line = re.sub(r"#.*$", "", line)
    line = re.sub(r"\bcounter( packets \d+ bytes \d+)?\s*", "", line)
    line = re.sub(r"\bct state (?:\{([^}]*)\}|(\S+))",
                  lambda m: "ct state " + ",".join(sorted(x.strip() for x in (m[1] or m[2]).split(","))), line)
    return " ".join(line.split())


def _nft(text: str) -> list[Outside]:
    chains: dict[str, dict] = {}
    out: list[Outside] = []
    table, chain, block = "?", None, None
    for n, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if m := re.match(r"table (\S+ \S+|\S+) \{", line):
            table, chain, block = m[1], None, None
        elif m := re.match(r"chain (\S+) \{", line):
            chain = chains.setdefault(m[1], {"table": table, "hook": None, "body": []})
        elif chain is not None:
            if line == "}":
                chain = None
            elif m := re.match(r"type (\w+) hook (\w+)", line):
                chain["type"], chain["hook"] = m[1], m[2]
                chain["header"] = (n, _nft_text(line))
            elif t := _nft_text(line):
                chain["body"].append((n, t))
        elif m := re.match(r"(set|map|flowtable|ct \w+|counter|quota|limit|synproxy|secmark) (\S+) \{", line):
            block = f"{m[1]} {m[2]}"
            if not line.endswith("}"):
                continue
            if m[1] != "counter":
                out.append(Outside(f"table {table}, {block}", _nft_text(line), n))
            block = None
        elif line == "}":
            block = None
        elif (t := _nft_text(line)) and not t.startswith("flush ruleset"):
            if block is None or not block.startswith("counter "):
                out.append(Outside(f"table {table}" + (f", {block}" if block else ""), t, n))
    for c in chains.values():
        hook = c["hook"]
        if not hook or (c["type"], hook) in (("filter", "forward"), ("nat", "prerouting"), ("nat", "postrouting")):
            continue
        section = {"input": FIREWALL_IN, "output": FIREWALL_OUT}.get(hook, f"the {hook} hook ({c['type']} chain)")
        n, head = c["header"]
        if c["body"] or "policy drop" in head:
            out.append(Outside(section, head, n))
        todo, seen = [c], set()
        while todo:
            x = todo.pop(0)
            for n, t in x["body"]:
                out.append(Outside(section, t, n))
                for name in re.findall(r"\b(?:jump|goto) ([^\s,}]+)", t):
                    if name in chains and name not in seen:
                        seen.add(name)
                        todo.append(chains[name])
    return out


# ----------------------------------------------------------------- Cisco

# Settings that never decide whether traffic passes. Anything not listed counts.
_CISCO_IRRELEVANT = re.compile(
    r"(hostname|description|remark|version|banner|logging|ntp|clock|boot|end|exit|service timestamps|"
    r"snmp-server (location|contact)|building configuration|current configuration|cryptochecksum|asa version|"
    r"last configuration|: )\b", re.I)
_CISCO_APPLIED = re.compile(r"(ip access-group|ipv6 traffic-filter|access-group|access-class|ipv6 access-class) ")


def _cisco(text: str, lists: tuple[str, ...], asa: bool) -> list[Outside]:
    out = []
    parent = ""
    for n, raw in enumerate(text.splitlines(), start=1):
        line = " ".join(raw.split())
        if not line or line[0] in "!:":
            continue
        child = raw[:1] in (" ", "\t")
        if not child:
            parent = line
        if _CISCO_IRRELEVANT.match(line):
            continue
        name = None
        if m := re.match(r"(?:ip access-list (?:extended|standard)|ipv6 access-list|access-list) (\S+)", parent):
            name = m[1]
        if name in lists:
            continue   # evaluated
        if asa and re.match(r"object(-group)? ", parent) and not (child and line.startswith("nat ")):
            continue   # resolved where a rule uses it
        section = (f"access list {name}, which was not checked" if name else
                   APPLIED if _CISCO_APPLIED.match(line) else "NAT" if re.match(r"(ip )?nat ", line) else OTHER)
        out.append(Outside(section, f"{parent}: {line}" if child else line, n))
    return out


# ----------------------------------------------------------------- Junos, PAN-OS, Aerleon


def _junos(text: str, lists: tuple[str, ...]) -> list[Outside]:
    from .juniper import statements
    out = []
    for path, n, inactive in statements(text):
        if inactive or path[-1:] == ("{",) or "description" in path or path[:1] == ("version",):
            continue
        if path[:2] in (("system", "host-name"), ("system", "syslog"), ("system", "ntp"), ("policy-options", "prefix-list")):
            continue
        if path[:1] == ("firewall",) and "filter" in path[:4]:
            name = path[path.index("filter") + 1:][:1]
            if name and name[0] in lists:
                continue
            section = f"filter {name[0] if name else ''}, which was not checked"
        else:
            section = APPLIED if path[:1] == ("interfaces",) and "filter" in path else OTHER
        out.append(Outside(section, " ".join(path), n))
    return out


_PANOS_RULE_FIELDS = {"from", "to", "source", "destination", "service", "application", "source-user", "category",
                      "source-hip", "destination-hip", "hip-profiles", "schedule", "action", "negate-source",
                      "negate-destination", "rule-type", "disabled"}
_PANOS_IRRELEVANT = {"description", "tag", "color", "comments", "log-start", "log-end", "log-setting", "uuid",
                     "group-tag", "hostname"}


_MAX_DEPTH = 64   # PAN-OS set paths are about 10 words; deeper is garbage or an attack


def _panos(text: str, lists: tuple[str, ...]) -> list[Outside]:
    import xml.etree.ElementTree as ET
    from .panos import _set_tree, _xml_node
    if text.lstrip().startswith("<"):
        root = ET.fromstring(text)
        tree = _xml_node(root if root.tag == "config" else root.find(".//config"))
    else:
        tree = _set_tree(text)
    out = []

    def leaf(path: tuple, value: str) -> None:
        if _PANOS_IRRELEVANT & set(path):
            return
        p = path
        other_vsys = "vsys" in p[:-1] and p[p.index("vsys") + 1] not in lists
        if not other_vsys:
            if "rulebase" in p:
                q = p[p.index("rulebase") + 1:]
                if q[:2] == ("security", "rules") and (len(q) < 4 or q[3] in _PANOS_RULE_FIELDS):
                    return
                if q[:2] == ("default-security-rules", "rules") and (len(q) < 4 or q[3] == "action"):
                    return
            elif {"address", "address-group", "service", "service-group"} & set(p[:-1]):
                return   # resolved where a rule uses it
            elif "zone" in p and (len(p) <= p.index("zone") + 2 or p[p.index("zone") + 2:][:1] == ("network",)
                                  and set(p[p.index("zone") + 3:]) <= {"layer3", "layer2", "virtual-wire", "tap"}):
                return
        section = "NAT rules" if "nat" in p and "rules" in p else (
            f"virtual system {p[p.index('vsys') + 1]}, which was not checked" if other_vsys else OTHER)
        out.append(Outside(section, " ".join(p) + (f" = {value}" if value else "")))

    # Iterative, not recursive, and capped: a "set" line can nest thousands of words deep.
    stack = [(tree, ())]
    while stack:
        node, path = stack.pop()
        if isinstance(node, dict) and len(path) >= _MAX_DEPTH:   # no real config nests this deep
            leaf(path, "(nested deeper than this, not shown)")
        elif isinstance(node, dict):
            if path[-1:] == ("rules",) and path[-2:-1] != ("security",):   # the order of other rulebases matters too
                leaf(path + ("order",), ", ".join(node))
            if not node:
                leaf(path, "")
            stack.extend((v, path + (k,)) for k, v in reversed(node.items()))
        else:
            leaf(path, ", ".join(node) if isinstance(node, list) else str(node))
    return sorted(out, key=lambda o: o.text)   # maps have no order of their own


def _aerleon(path: str) -> list[Outside]:
    import json
    from .importers import _load_yaml
    out = []
    for i, f in enumerate(_load_yaml(path, "policy").get("filters") or []):
        data = {k: v for k, v in f.items() if i or k != "terms"} if isinstance(f, dict) else f
        out.append(Outside(f"filter #{i}, which was not checked" if i else "the filter header",
                           json.dumps(data, sort_keys=True, default=str)))
    return out


# ----------------------------------------------------------------- attaching both to a config


_MENTIONS_STATE = {"iptables-save": r"--(ct)?state\s", "ip6tables-save": r"--(ct)?state\s", "nft": r"\bct state\b",
                   "cisco-ios": r"\bestablished\b", "junos": r"\btcp-established\b",
                   "aerleon": r"\b(tcp-)?established\b"}
_NETFILTER = ("iptables-save", "ip6tables-save", "nft")


def attach(cfg: Config, interfaces: dict | None, acl: str | None) -> None:
    """Fill ``cfg.outside`` and ``cfg.state_views`` from the file ``cfg`` was imported from."""
    from .importers import _load_any
    text = read_text_file(cfg.path)
    fmt = cfg.source_format
    if fmt in ("iptables-save", "ip6tables-save"):
        cfg.outside = _iptables(text)
    elif fmt == "nft":
        cfg.outside = _nft(text)
    elif fmt in ("cisco-ios", "cisco-asa"):
        cfg.outside = _cisco(text, cfg.lists, fmt == "cisco-asa")
    elif fmt == "junos":
        cfg.outside = _junos(text, cfg.lists)
    elif fmt == "panos":
        cfg.outside = _panos(text, cfg.lists)
    elif fmt == "aerleon":
        cfg.outside = _aerleon(cfg.path)
    if fmt in _MENTIONS_STATE and re.search(_MENTIONS_STATE[fmt], text):
        states = ["established"]
        if fmt in _NETFILTER:
            states += ["related", "invalid"] + (["untracked"] if re.search(r"untracked", text, re.I) else [])
        for ct in states:
            view = _load_any(cfg.path, fmt, interfaces, acl, ct=ct)
            view.dnat, view.snat = [], []   # NAT is chosen by a connection's first packet only
            cfg.state_views[ct] = view


def _view(cfg: Config, ct: str) -> Config:
    """How packets in state ``ct`` see the rules; a ruleset that never looks at the state treats all alike."""
    return cfg.state_views.get(ct) or replace(cfg, dnat=[], snat=[])


# ----------------------------------------------------------------- comparing


def outside_changes(cur: Config, new: Config) -> list[OutsideChange]:
    if cur.error or new.error:
        return []
    if cur.source_format != new.source_format:
        # nothing to line up: say so once when either file has such lines
        a, b = cur.outside, new.outside
        return [OutsideChange("parts that cannot be compared because the two files have different formats", a, b)] if a or b else []
    out = []
    sections = list(dict.fromkeys(o.section for o in cur.outside + new.outside))
    for s in sections:
        a, b = [o for o in cur.outside if o.section == s], [o for o in new.outside if o.section == s]
        removed, added = [], []
        sm = difflib.SequenceMatcher(None, [o.text for o in a], [o.text for o in b], autojunk=False)
        for op, i1, i2, j1, j2 in sm.get_opcodes():
            if op != "equal":
                removed += a[i1:i2]
                added += b[j1:j2]
        if removed or added:
            out.append(OutsideChange(s, removed, added))
    return out


def _decides_all(r: Rule) -> bool:
    return (not r.unsupported and not r.dnat_only and r.family is None and not r.interfaces and r.ports is None
            and r.protocol == "any" and not r.src_except and not r.dst_except
            and all(s.kind == "any" for s in r.src + r.dst))


def _prune(cfg: Config) -> Config:
    """Drop the rules after one that decides everything (usually "established,related accept" at the top), which
    makes this check free for most rulesets."""
    for i, r in enumerate(cfg.rules):
        if _decides_all(r):
            return replace(cfg, rules=cfg.rules[:i + 1])
    return cfg


def _signature(cfg: Config) -> list:
    return [({k: v for k, v in r.raw.items() if k not in ("id", "comment")}, r.unsupported) for r in cfg.rules]


def state_changes(cur: Config, new: Config) -> list[tuple[str, object]]:
    """[(state, DiffGroup or None)] for every region where packets of an open connection are treated differently.
    None: the rules differ behind something RuleCheck cannot model, so the effect is not known."""
    from .analyze import diff, reachable_unsupported
    if cur.error or new.error:
        return []
    out: list[tuple[str, object]] = []
    for ct in dict.fromkeys([*cur.state_views, *new.state_views]):
        a, b = _view(cur, ct), _view(new, ct)
        if a.error or b.error:
            out.append((ct, None))
            continue
        a, b = _prune(a), _prune(b)
        if _signature(a) == _signature(b) and a.families == b.families and a.interfaces == b.interfaces:
            continue
        groups, _ = diff(a, b)
        both = [f for f in a.families if f in b.families]   # a family only one file covers is reported elsewhere
        groups = [g for g in groups if g.kind != "UNKNOWN" or len(both) == len(a.families) == len(b.families)]
        out += [(ct, g) for g in groups]
        if not groups and (reachable_unsupported(a) or reachable_unsupported(b)):
            out.append((ct, None))
    return out


def replies_blocked(cfg: Config, req: Requirement, proposed) -> str | None:
    """For a Linux ruleset that lets ``req`` start: the reason its later packets or its replies are dropped, or
    None. ``proposed`` is the Decision for the first packet (it knows where DNAT sent it)."""
    from .engine import DENY, evaluate
    if cfg.source_format not in _NETFILTER or req.unsupported:
        return None
    seen = proposed.translated or req
    view = _view(cfg, "established")
    if req.protocol in ("tcp", "udp"):
        back = replace(seen, src=seen.dst, dst=seen.src, port=50000)   # any client port: above 1023, not well known
    elif req.protocol in ("icmp", "icmpv6") and req.port in (8 * 256, 128 * 256):
        back = replace(seen, src=seen.dst, dst=seen.src, port=0 if req.protocol == "icmp" else 129 * 256)
    else:
        return None
    for what, flow in (("the replies", back), ("the packets after the first one", seen)):
        d = evaluate(view, flow)
        if d.outcome == DENY:
            by = "no rule allows them" if d.via_default else f"rule {d.rule_label} blocks them"
            return f"{what} are dropped: {by}"
    return None
