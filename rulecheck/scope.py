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
    line = re.sub(r'(?<!\s)\s*comment "[^"]*"', "", line)
    line = re.sub(r"#.*$", "", line)
    line = re.sub(r"\bcounter( packets \d+ bytes \d+)?\s*", "", line)
    line = re.sub(r"\bct state (?:\{([^}]*)\}|(\S+))",
                  lambda m: "ct state " + ",".join(sorted(x.strip() for x in (m[1] or m[2]).split(","))), line)
    return " ".join(line.split())


def _nft(text: str, path: str) -> list[Outside]:
    from .importers import _nft_tables
    tables = _nft_tables(text, path)
    out: list[Outside] = []
    unread: set[tuple] = set()   # (family, table, set name) used by a chain RuleCheck does not evaluate
    read: set[tuple] = set()     # ... and by one it does
    for t in tables:
        for b in t.base.values():
            hook, kind = b["hook"], b["type"]
            evaluated = (kind, hook) in (("filter", "forward"), ("nat", "prerouting"), ("nat", "postrouting"))
            section = {"input": FIREWALL_IN, "output": FIREWALL_OUT}.get(hook, f"the {hook} hook ({kind} chain)")
            body = t.chains[b["name"]]
            if not evaluated and (body or b["policy"] == "drop"):
                out.append(Outside(section, _nft_text(b["line"]), b["line"].line))
            todo, seen = [b["name"]], {b["name"]}
            while todo:
                for n, line in t.chains[todo.pop(0)]:
                    text_ = _nft_text(line)
                    if not text_:
                        continue
                    if not evaluated:
                        out.append(Outside(section, text_, n))
                    names = re.findall(r"\b(?:jump|goto) ([^\s,}]+)", text_)
                    for ref in re.findall(r"@([\w.-]+)", text_):
                        (read if evaluated else unread).add((t.family, t.name, ref))
                        if ref in t.sets:
                            names += re.findall(r"\b(?:jump|goto) (\S+)", "\n".join(t.sets[ref].elements))
                    for name in names:
                        if name in t.chains and name not in seen:
                            seen.add(name)
                            todo.append(name)
    known = {(t.family, t.name, k) for t in tables for k, st in t.sets.items() if not st.why}
    table, chain, block, elements = None, False, None, False
    for n, raw in enumerate(text.splitlines(), start=1):   # everything that is not a chain
        line = raw.strip()
        if m := re.match(r"table (\S+) (\S+) \{", line):
            table, chain, block = (m[1], m[2]), False, None
        elif re.match(r"chain (\S+) \{", line):
            chain = True
        elif chain:
            chain = line != "}"
        elif elements:   # a list of elements over several lines; the closing brace may end it
            if block:
                out.append(Outside(block, _nft_text(line), n))
            elements = "}" not in line
        elif m := re.match(r"(set|map|flowtable|ct \w+|counter|quota|limit|synproxy|secmark) (\S+) \{", line):
            # a set that only evaluated chains use is part of their rules: a change in it is reported there
            key = (*(table or ("?", "?")), m[2])
            skip = m[1] == "counter" or (m[1] in ("set", "map") and key in read & known and key not in unread)
            block = "" if skip else f"table {' '.join(table or ('?',))}, {m[1]} {m[2]}"
            if block and line.endswith("}"):
                out.append(Outside(block, _nft_text(line), n))
            if line.endswith("}"):
                block = None
        elif line == "}":
            block = None
        elif (t_ := _nft_text(line)) and not t_.startswith("flush ruleset"):
            if block is None or block:
                out.append(Outside(block or f"table {' '.join(table or ('?',))}", t_, n))
            elements = t_.startswith("elements = {") and "}" not in t_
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
        cfg.outside = _nft(text, cfg.path)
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


def dropped_outside(cfg: Config, req: Requirement, proposed) -> tuple[str, str] | None:
    """The raw and mangle tables (nft: prerouting chains) can drop a packet the filter allows. Docker writes such
    rules in the raw table. (DENY or UNKNOWN, why), or None when they let ``req`` through."""
    from .engine import ALLOW, DENY, UNKNOWN, _filter
    for name, when, chain in cfg.early:
        seen = proposed.translated or req if when == "after" else req
        if f"ipv{seen.src.version}" not in chain.families:
            continue
        d = _filter(chain, seen)
        if d.outcome == DENY:
            return DENY, f"{name} drops it: " + (d.reason if d.via_default else f"rule {d.rule_label}")
        if d.outcome != ALLOW:
            return d.outcome, f"{name} may drop it: {d.reason}"
    return None


def established_view(cfg: Config) -> Config:
    return _view(cfg, "established")


def later_packets(seen: Requirement) -> list[tuple[bool, Requirement]]:
    """What follows the first packet ``seen`` (as the filter saw it): [(is it a reply, the packet as a flow)]."""
    if seen.protocol in ("tcp", "udp"):
        port = 50000   # any client port: above 1023, not well known
    elif seen.protocol in ("icmp", "icmpv6") and seen.port in (8 * 256, 128 * 256):
        port = 0 if seen.protocol == "icmp" else 129 * 256
    else:
        return []
    return [(True, replace(seen, src=seen.dst, dst=seen.src, port=port)), (False, seen)]


def _is_reply_rule(r: Rule, box, rules: list[Rule]) -> bool:
    """A file without state can answer with a rule in the other direction that takes any client port. That rule lets
    connections start too, but nobody means them, so they are no reason for a warning."""
    from .space import intersect, rule_boxes
    if r.ports is not None and not any(50000 in p for p in r.ports):
        return False
    back = (box[1], box[0], (1, 2 * 65535))
    return any(o is not r and o.action == "allow" and not o.unsupported and any(intersect(back, b) for b in rule_boxes(o))
               for o in rules)


def no_way_back(cfg: Config, limit: int = 50) -> tuple[Requirement, str] | None:
    """For a Linux ruleset: a TCP or UDP connection some rule allows although its replies are dropped, and why.
    Usually the file has no "established,related accept" rule. The first ``limit`` allow rules are tried."""
    from .config import flow_requirement
    from .engine import ALLOW, evaluate
    from .nat import effective_rules
    from .space import example, rule_boxes
    if cfg.error or cfg.source_format not in _NETFILTER:
        return None
    seen = next(iter(established_view(cfg).rules), None)
    if seen is not None and seen.action == ALLOW and _decides_all(seen):
        return None   # the usual first line: every packet of an open connection passes
    tried, rules = 0, effective_rules(cfg)
    for r in rules:
        if r.unsupported and not r.bounded:
            return None
        if r.unsupported or r.action != ALLOW or r.protocol not in ("any", "tcp", "udp"):
            continue
        box = next(iter(rule_boxes(r)), None)
        if box is None:
            continue
        flow = flow_requirement(r.id, *example(box))
        d = evaluate(cfg, flow)
        if d.outcome == ALLOW and (why := replies_blocked(cfg, flow, d)) and not _is_reply_rule(r, box, rules):
            return flow, why
        tried += 1
        if tried >= limit:
            break
    return None


def replies_blocked(cfg: Config, req: Requirement, proposed) -> str | None:
    """For a Linux ruleset that lets ``req`` start: the reason its later packets or its replies are dropped, or
    None. ``proposed`` is the Decision for the first packet (it knows where DNAT sent it)."""
    from .engine import DENY, evaluate
    if cfg.source_format not in _NETFILTER or req.unsupported:
        return None
    view = established_view(cfg)
    for back, flow in later_packets(proposed.translated or req):
        d = evaluate(view, flow)
        if d.outcome == DENY:
            what = "the replies" if back else "the packets after the first one"
            by = "no rule allows them" if d.via_default else f"rule {d.rule_label} blocks them"
            return f"{what} are dropped: {by}"
    return None
