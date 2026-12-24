"""Palo Alto Networks PAN-OS security rules as a RuleCheck config.

Reads the XML configuration (``show config running`` / an exported ``running-config.xml``) and the ``set``
form (``set cli config-output-format set``). One virtual system (vsys1 unless ``--acl VSYS`` names another).

Semantics (PAN-OS administrator's guide, security policy; checked against Aerleon's paloalto output and
Batfish's PAN-OS model in tests/test_panos.py, docs/evidence/FINDINGS.md F23):

* security rules are evaluated in order, first match, then the predefined rules: ``intrazone-default``
  (allow traffic that stays in one zone) and ``interzone-default`` (deny traffic between zones); either can
  be overridden under ``default-security-rules``;
* zones: the source zone is the zone of the interface the packet arrives on, the destination zone the zone
  of the interface it leaves by. RuleCheck needs the routing map (``--interfaces``) for that, keyed by the
  zone's interfaces (``ethernet1/1``) or, when the configuration assigns none, by the zone's name;
* ``rule-type`` universal (default), intrazone (source zone = destination zone) and interzone (they differ);
* source/destination: ``any``, addresses and ranges written in the rule, ``address`` objects (ip-netmask,
  ip-range) and static ``address-group``s, nested; ``negate-source`` / ``negate-destination``;
* service: ``any``, ``service`` objects with tcp/udp destination ports, ``service-group``s, and the
  predefined ``service-http`` (tcp 80, 8080) and ``service-https`` (tcp 443); a rule naming tcp and udp
  ports becomes one rule per protocol, adjacent (exact under first match);
* action allow; deny, drop and the reset actions are deny; ``disabled yes`` rules are skipped.

Partly modelled (Rule.bounded): a rule that also names applications (App-ID decides on the payload),
``application-default``, users, URL categories, HIP profiles or a schedule can only match inside its zones,
addresses and services: traffic outside them passes it, traffic inside is unknown. Outside the model (the
rule becomes an unknown rule in place): fqdn, wildcard and dynamic addresses, other service protocols, source
ports. NAT rules are not read: PAN-OS matches security rules against the original (pre-NAT) addresses and the
post-NAT destination zone, which the import notes.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from .config import Config

PREDEFINED_SERVICES = {"service-http": [("tcp", "80"), ("tcp", "8080")], "service-https": [("tcp", "443")]}
DENY_ACTIONS = {"deny", "drop", "reset-client", "reset-server", "reset-both"}


class PanosError(ValueError):
    pass


def looks_like_panos(text: str) -> bool:
    s = text.lstrip()
    if s.startswith("<") and "<rulebase>" in text and "<security>" in text:
        return True
    return bool(re.search(r"^[^\S\n]*set\s+(vsys\s+\S+\s+)?rulebase\s+security\s+rules\s", text, re.M))


# ----------------------------------------------------------------- configuration -> tree


def _xml_node(e):
    kids = list(e)
    if not kids:
        return (e.text or "").strip()
    if all(k.tag == "member" for k in kids):
        return [(k.text or "").strip() for k in kids]
    out: dict = {}
    for k in kids:
        if k.tag == "entry" and "name" in k.attrib:
            out[k.attrib["name"]] = _xml_node(k)
        else:
            out[k.tag] = _xml_node(k)
    return out


_MEMBER_KEYS = {"from", "to", "source", "destination", "service", "application", "source-user", "category",
                "static", "members", "layer3", "layer2", "virtual-wire", "tap", "source-hip", "destination-hip",
                "hip-profiles"}
_SET_TOK = re.compile(r'"[^"]*"|\[|\]|[^\s\[\]"]+')


def _set_tree(text: str) -> dict:
    tree: dict = {}
    for n, line in enumerate(text.splitlines(), start=1):
        toks = _SET_TOK.findall(line)
        if toks[:1] != ["set"]:
            continue
        words: list = []
        i = 1
        while i < len(toks):
            if toks[i] == "[":
                j = toks.index("]", i) if "]" in toks[i:] else len(toks)
                words.append([t.strip('"') for t in toks[i + 1:j]])
                i = j + 1
            else:
                words.append(toks[i].strip('"'))
                i += 1
        if len(words) < 2:
            continue
        node = tree
        for w in words[:-2]:
            if isinstance(w, list):
                raise PanosError(f"line {n}: a list in the middle of a statement")
            nxt = node.setdefault(w, {})
            if not isinstance(nxt, dict):
                nxt = node[w] = {}
            node = nxt
        key, val = words[-2], words[-1]
        if isinstance(key, list):
            raise PanosError(f"line {n}: a list in the middle of a statement")
        if key in _MEMBER_KEYS and key in node and not isinstance(node[key], dict):
            # member lists grow line by line: "set zone z network layer3 ethernet1/1", then ".../2"
            old = node[key] if isinstance(node[key], list) else [node[key]]
            node[key] = old + [v for v in (val if isinstance(val, list) else [val]) if v not in old]
        elif key in node and isinstance(node[key], dict) and isinstance(val, str):
            node[key][val] = node[key].get(val, {})
        else:
            node[key] = val
    return tree


def parse_tree(text: str) -> tuple[dict, dict, str]:
    """(vsys tree, shared tree, form) from either form; vsys tree maps vsys name -> its subtree."""
    s = text.lstrip()
    if s.startswith("<"):
        import xml.etree.ElementTree as ET
        try:
            root = ET.fromstring(text)
        except ET.ParseError as e:
            raise PanosError(f"XML: {e}") from e
        cfg = root if root.tag == "config" else root.find(".//config")
        if cfg is None:
            raise PanosError("no <config> element")
        tree = _xml_node(cfg)
        dev = (tree.get("devices") or {}) if isinstance(tree, dict) else {}
        vsys: dict = {}
        for d in dev.values() if isinstance(dev, dict) else []:
            if isinstance(d, dict) and isinstance(d.get("vsys"), dict):
                vsys.update(d["vsys"])
        shared = tree.get("shared") if isinstance(tree.get("shared"), dict) else {}
        return vsys, shared, "xml"
    tree = _set_tree(text)
    if isinstance(tree.get("vsys"), dict):
        return tree["vsys"], tree.get("shared") or {}, "set"
    return {"vsys1": tree}, tree.get("shared") or {}, "set"


# ----------------------------------------------------------------- objects


def _members(v) -> list[str]:
    if v is None:
        return []
    if isinstance(v, list):
        return [x for x in v if x]
    if isinstance(v, dict):
        return list(v.keys())
    return [v] if v else []


def _mapping(v) -> dict:
    return v if isinstance(v, dict) else {}


class _Objects:
    def __init__(self, vsys: dict, shared: dict):
        def section(key):   # an object section that is not a mapping (<address>text</address>) defines nothing
            return {**_mapping(shared.get(key)), **_mapping(vsys.get(key))}

        self.addr = section("address")
        self.groups = section("address-group")
        self.svc = section("service")
        self.svc_groups = section("service-group")

    def addresses(self, name: str, depth: int = 0) -> list[str]:
        if depth > 20:
            raise PanosError(f"address group {name} nests too deeply")
        lit = _literal(name)
        if lit is not None and name not in self.addr and name not in self.groups:
            return lit
        if name in self.addr:
            a = self.addr[name]
            if not isinstance(a, dict):
                raise PanosError(f"address {name} has no value")
            if "ip-netmask" in a:
                return _literal(a["ip-netmask"]) or _bad(f"address {name}: {a['ip-netmask']!r} is not an address")
            if "ip-range" in a:
                return _literal(a["ip-range"]) or _bad(f"address {name}: {a['ip-range']!r} is not a range")
            kind = next(iter(a), "?")
            raise PanosError(f"address {name} is {kind} (only ip-netmask and ip-range are modelled)")
        if name in self.groups:
            g = self.groups[name]
            if isinstance(g, dict) and "static" in g:
                return [c for m in _members(g["static"]) for c in self.addresses(m, depth + 1)]
            raise PanosError(f"address group {name} is dynamic (membership is decided at run time)")
        raise PanosError(f"address {name} is not defined")

    def services(self, name: str, depth: int = 0) -> list[tuple[str, str]]:
        if depth > 20:
            raise PanosError(f"service group {name} nests too deeply")
        if name in self.svc:
            proto = (self.svc[name] or {}).get("protocol") if isinstance(self.svc[name], dict) else None
            if not isinstance(proto, dict) or len(proto) != 1:
                raise PanosError(f"service {name} has no single protocol")
            (p, body), = proto.items()
            if p not in ("tcp", "udp"):
                raise PanosError(f"service {name}: protocol {p} is not modelled (only tcp and udp)")
            if not isinstance(body, dict) or "port" not in body:
                raise PanosError(f"service {name} has no destination port")
            if body.get("source-port"):
                raise PanosError(f"service {name} matches source ports (outside the model)")
            return [(p, str(body["port"]))]
        if name in self.svc_groups:
            g = self.svc_groups[name]
            mem = g.get("members") if isinstance(g, dict) else g
            return [s for m in _members(mem) for s in self.services(m, depth + 1)]
        if name in PREDEFINED_SERVICES:
            return PREDEFINED_SERVICES[name]
        raise PanosError(f"service {name} is not defined")


def _bad(msg: str):
    raise PanosError(msg)


def _literal(v: str) -> list[str] | None:
    """An address written in place: "10.0.0.0/24", "10.0.0.5", "10.0.0.1-10.0.0.9"."""
    if not isinstance(v, str):
        return None   # an element with children or no text (<ip-netmask><x/></ip-netmask>)
    v = v.strip()
    try:
        return [str(ipaddress.ip_network(v, strict=False))]
    except ValueError:
        pass
    if "-" in v:
        a, _, b = v.partition("-")
        try:
            lo, hi = ipaddress.ip_address(a.strip()), ipaddress.ip_address(b.strip())
        except ValueError:
            return None
        if lo.version != hi.version or lo > hi:
            return None
        return [str(n) for n in ipaddress.summarize_address_range(lo, hi)]
    return None


def _port_entries(spec: str) -> list:
    out = []
    for part in spec.split(","):
        part = part.strip()
        if re.fullmatch(r"\d+", part):
            out.append(int(part))
        elif re.fullmatch(r"\d+-\d+", part):
            lo, hi = map(int, part.split("-"))
            out.append(f"{max(lo, 1)}-{hi}")
        else:
            raise PanosError(f"port {part!r} is not a number or range")
    return out


# ----------------------------------------------------------------- rules


def _zone_ifaces(zone: str, zones: dict, interfaces: dict | None) -> list[str]:
    """Interfaces (routing-map names) for a zone: its layer3 members, else the zone's own name."""
    z = zones.get(zone)
    members = []
    if isinstance(z, dict):
        net = z.get("network")
        if isinstance(net, dict):
            for kind in ("layer3", "layer2", "virtual-wire", "tap"):
                members += _members(net.get(kind))
    if members:
        return members
    if interfaces is not None and zone in interfaces:
        return [zone]
    if interfaces is None:
        return [zone]  # reported as needing the routing map by the config parser
    raise PanosError(f"zone {zone} has no interfaces in the configuration and is not in the --interfaces map")


def rule_dicts(name: str, r: dict, objs: _Objects, zones: dict, all_zones: list[str],
               interfaces: dict | None) -> tuple[list[dict], str | None]:
    """(RuleCheck rule dicts, reason) - reason set when a condition beyond addresses, zones and service decides
    too (application, user, URL category, HIP, schedule): the rules then bound what it can match."""
    if not isinstance(r, dict):
        raise PanosError("rule has no body")
    extra = []
    apps = [a for a in _members(r.get("application")) if a != "any"]
    if apps:
        extra.append(f"application {', '.join(apps[:4])}{' ...' if len(apps) > 4 else ''} (App-ID decides on the payload)")
    for key in ("source-user", "category", "source-hip", "destination-hip", "hip-profiles"):
        vals = [v for v in _members(r.get(key)) if v != "any"]
        if vals:
            extra.append(f"{key} {', '.join(vals[:3])}")
    if r.get("schedule"):
        extra.append(f"schedule {r['schedule']}")
    act = r.get("action", "allow")
    if act == "allow":
        action = "allow"
    elif isinstance(act, str) and act in DENY_ACTIONS:
        action = "deny"
    else:
        raise PanosError(f"action {act!r} is not modelled" if isinstance(act, str) else "action is not a plain word")

    def addrs(key):
        names = _members(r.get(key)) or ["any"]
        if "any" in names:
            return "any"
        return [c for n in names for c in objs.addresses(n)]

    src, dst = addrs("source"), addrs("destination")
    base = {"id": name, "action": action, "src": "any", "dst": "any"}
    if r.get("negate-source") == "yes":
        if src == "any":
            return [], None  # negated any matches nothing
        base["src_except"] = src
    else:
        base["src"] = src
    if r.get("negate-destination") == "yes":
        if dst == "any":
            return [], None
        base["dst_except"] = dst
    else:
        base["dst"] = dst
    svcs = _members(r.get("service")) or ["any"]
    if "application-default" in svcs:
        extra.append("service application-default (the ports depend on the application)")
    if "any" in svcs or "application-default" in svcs:
        l4 = [{"protocol": "any", "ports": "any"}]
    else:
        by_proto: dict[str, list] = {}
        for s in svcs:
            for proto, ports in objs.services(s):
                by_proto.setdefault(proto, []).extend(_port_entries(ports))
        l4 = [{"protocol": p, "ports": ports} for p, ports in by_proto.items()]
    rtype = r.get("rule-type", "universal")
    fz, tz = _members(r.get("from")) or ["any"], _members(r.get("to")) or ["any"]
    if rtype == "universal":
        pairs = [(fz, tz)]
    elif rtype in ("intrazone", "interzone"):
        fl = all_zones if "any" in fz else fz
        tl = fl if rtype == "intrazone" else (all_zones if "any" in tz else tz)
        pairs = [([a], [b]) for a in fl for b in tl if (a == b) == (rtype == "intrazone")]
    else:
        raise PanosError(f"rule-type {rtype} is not modelled")
    out = []
    for f, t in pairs:
        z = {}
        if "any" not in f:
            z["in_interface"] = [i for zz in f for i in _zone_ifaces(zz, zones, interfaces)]
        if "any" not in t:
            z["out_interface"] = [i for zz in t for i in _zone_ifaces(zz, zones, interfaces)]
        for x in l4:
            out.append({**base, **x, **z})
    for i, d in enumerate(out):
        if i:
            d["id"] = f"{name}.{i + 1}"
    return out, ("; ".join(extra) if extra else None)


def import_panos(text: str, path: str = "<panos>", acl: str | None = None, interfaces: dict | None = None) -> Config:
    from .importers import Bounded, ImportProblem, _finish, _placeholder
    try:
        vsys_all, shared, form = parse_tree(text)
    except PanosError as e:
        raise ImportProblem(str(e)) from e
    name = acl or ("vsys1" if "vsys1" in vsys_all else (next(iter(vsys_all)) if len(vsys_all) == 1 else None))
    if name is None or name not in vsys_all:
        raise ImportProblem(f"pick the virtual system with --acl VSYS (have: {', '.join(vsys_all) or 'none'})")
    vsys = vsys_all[name] if isinstance(vsys_all[name], dict) else {}
    rb = vsys.get("rulebase") if isinstance(vsys.get("rulebase"), dict) else {}
    sec = rb.get("security") if isinstance(rb.get("security"), dict) else {}
    rules_tree = sec.get("rules") if isinstance(sec.get("rules"), dict) else {}
    zones_present = isinstance(vsys.get("zone"), dict) and vsys["zone"]
    if not rb and not zones_present:
        raise ImportProblem(f"{name}: no security rulebase and no zones found")
    objs = _Objects(vsys, shared if isinstance(shared, dict) else {})
    zones = vsys.get("zone") if isinstance(vsys.get("zone"), dict) else {}
    referenced = []
    for r in rules_tree.values():
        if isinstance(r, dict):
            referenced += [z for k in ("from", "to") for z in _members(r.get(k)) if z != "any"]
    all_zones = list(dict.fromkeys(list(zones) + referenced))
    notes = [f"PAN-OS {form} configuration, virtual system {name}: {len(rules_tree)} security rule(s), "
             f"zones {', '.join(all_zones) or 'none'}"]
    if (rb.get("nat") or {}).get("rules"):
        notes.append("NAT rules present and not read: PAN-OS matches security rules against the original (pre-NAT) "
                     "addresses but the post-NAT destination zone; RuleCheck uses the zone the original destination is "
                     "routed to")
    rules = []
    for rname, r in rules_tree.items():
        src = f"security rule {rname}"
        if isinstance(r, dict) and r.get("disabled") == "yes":
            notes.append(f"rule {rname}: disabled (skipped, as on the device)")
            continue
        try:
            got, extra = rule_dicts(rname, r, objs, zones, all_zones, interfaces)
        except PanosError as e:
            rules.append((_placeholder(rname), str(e), src))
            continue
        if not got:
            notes.append(f"rule {rname}: negates any, matches nothing")
        rules += [(d, Bounded(extra) if extra else None, src) for d in got]
    # predefined rules after the rulebase
    defaults = (rb.get("default-security-rules") or {}).get("rules") or {}

    def default_action(rule: str, std: str) -> str:
        d = defaults.get(rule) if isinstance(defaults, dict) else None
        act = (d.get("action") if isinstance(d, dict) else None) or std
        return "allow" if act == "allow" else "deny"

    intra = default_action("intrazone-default", "allow")
    inter = default_action("interzone-default", "deny")
    for z in all_zones:
        try:
            ifs = _zone_ifaces(z, zones, interfaces)
            rules.append(({"id": f"intrazone-default ({z})", "action": intra, "src": "any", "dst": "any",
                           "protocol": "any", "ports": "any", "in_interface": ifs, "out_interface": ifs}, None,
                          f"predefined rule intrazone-default: {intra}"))
        except PanosError as e:
            rules.append((_placeholder(f"intrazone-default ({z})"), str(e), "predefined rule intrazone-default"))
    notes.append("predefined intrazone-default allows traffic that stays in one zone" if intra == "allow" else
                 "intrazone-default is overridden to deny: traffic that stays in one zone needs a rule")
    if inter == "allow":
        rules.append(({"id": "interzone-default", "action": "allow", "src": "any", "dst": "any", "protocol": "any",
                       "ports": "any"}, None, "predefined rule interzone-default: allow (overridden)"))
        notes.append("interzone-default is overridden to allow")
    else:
        notes.append("predefined interzone-default denies the rest")
    cfg = _finish(Path(path).stem, path, "panos", rules, "deny", notes, interfaces, families=["ipv4", "ipv6"])
    cfg.lists = (name,)
    return cfg
