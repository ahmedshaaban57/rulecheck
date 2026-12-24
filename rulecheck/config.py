"""Parsing for the rulecheck-v1 configuration format and requirement files.

The parser is deliberately strict. Anything outside the documented model is
not guessed at: it is recorded as an "unsupported" reason so the evaluator
can return "unknown" instead of a decision it cannot back up.

Two levels of failure exist:

* ``ConfigError`` - the file as a whole cannot be interpreted (bad JSON,
  wrong format tag, missing rule list, duplicate rule ids, a default action
  other than deny). Every requirement evaluated against it is "unknown".
* ``Rule.unsupported`` - one rule uses something outside the model (non-TCP
  protocol, IPv6, unknown key, host bits set in a CIDR, undefined zone...).
  Evaluation is still trustworthy for traffic that is decided by an earlier
  rule; traffic that *reaches* the unsupported rule is "unknown".
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CONFIG_FORMAT = "rulecheck-v1"
REQUIREMENTS_FORMAT = "rulecheck-requirements-v1"
# Files written before the rename to RuleCheck (2026-12-22) say "netsim-..."; they are still read.
LEGACY_FORMATS = {"netsim-v1": CONFIG_FORMAT, "netsim-requirements-v1": REQUIREMENTS_FORMAT,
                  "netsim-interfaces-v1": "rulecheck-interfaces-v1"}


def format_of(data) -> object:
    """The "format" value of a loaded JSON object, with the pre-rename names mapped to the new ones."""
    f = data.get("format") if isinstance(data, dict) else None
    return LEGACY_FORMATS.get(f, f)

PROTOCOLS = ("tcp", "udp", "icmp", "icmpv6")  # modelled protocols (ICMP by type and code)
FAMILIES = ("ipv4", "ipv6")
ICMPV6_TYPES = {"destination-unreachable": 1, "packet-too-big": 2, "time-exceeded": 3, "parameter-problem": 4,
                "echo-request": 128, "echo-reply": 129, "nd-router-solicit": 133, "nd-router-advert": 134,
                "nd-neighbor-solicit": 135, "nd-neighbor-advert": 136, "nd-redirect": 137}
RULE_PROTOCOLS = PROTOCOLS + ("any",)  # "any" = every protocol; ports must then be "any"
ICMP_TYPES = {"echo-reply": 0, "destination-unreachable": 3, "unreachable": 3, "source-quench": 4, "redirect": 5,
              "echo-request": 8, "router-advertisement": 9, "router-solicitation": 10, "time-exceeded": 11,
              "parameter-problem": 12, "timestamp-request": 13, "timestamp-reply": 14, "info-request": 15,
              "info-reply": 16, "address-mask-request": 17, "address-mask-reply": 18}
RULE_KEYS = {"id", "action", "src", "dst", "src_except", "dst_except", "protocol", "ports", "icmp_types", "comment", "family",
             "in_interface", "out_interface", "in_interface_except", "out_interface_except", "ct_status"}
REQUIRED_RULE_KEYS = {"id", "action", "src", "dst", "protocol"}  # plus ports, or icmp_types for icmp
CONFIG_KEYS = {"format", "name", "zones", "rules", "default_action", "comment", "interfaces", "families", "nat"}
NAT_KEYS = {"id", "src", "dst", "src_except", "dst_except", "protocol", "ports", "icmp_types", "comment", "family",
            "in_interface", "out_interface", "in_interface_except", "out_interface_except", "to", "to_port", "no_nat"}
IFACE_KEYS = ("in_interface", "out_interface", "in_interface_except", "out_interface_except")
REQUIREMENT_KEYS = {"id", "description", "src", "dst", "protocol", "port", "icmp_type", "icmp_code", "expect"}
# ICMP messages named by type and code (iptables --icmp-type names, nft icmp code names, Cisco IOS names)
ICMP_CODE_NAMES = {
    "network-unreachable": (3, 0), "net-unreachable": (3, 0), "host-unreachable": (3, 1),
    "protocol-unreachable": (3, 2), "prot-unreachable": (3, 2), "port-unreachable": (3, 3),
    "fragmentation-needed": (3, 4), "frag-needed": (3, 4), "packet-too-big": (3, 4),
    "source-route-failed": (3, 5), "network-unknown": (3, 6), "net-unknown": (3, 6), "host-unknown": (3, 7),
    "host-isolated": (3, 8), "network-prohibited": (3, 9), "net-prohibited": (3, 9),
    "host-prohibited": (3, 10), "TOS-network-unreachable": (3, 11), "net-tos-unreachable": (3, 11),
    "TOS-host-unreachable": (3, 12), "host-tos-unreachable": (3, 12), "communication-prohibited": (3, 13),
    "admin-prohibited": (3, 13), "administratively-prohibited": (3, 13), "host-precedence-violation": (3, 14),
    "host-precedence-unreachable": (3, 14), "precedence-cutoff": (3, 15), "precedence-unreachable": (3, 15),
    "network-redirect": (5, 0), "net-redirect": (5, 0), "host-redirect": (5, 1), "TOS-network-redirect": (5, 2),
    "net-tos-redirect": (5, 2), "TOS-host-redirect": (5, 3), "host-tos-redirect": (5, 3),
    "ttl-zero-during-transit": (11, 0), "ttl-exceeded": (11, 0), "ttl-zero-during-reassembly": (11, 1),
    "reassembly-timeout": (11, 1), "ip-header-bad": (12, 0), "required-option-missing": (12, 1),
    "option-missing": (12, 1), "general-parameter-problem": (12, 0), "dod-net-prohibited": (3, 9),
    "dod-host-prohibited": (3, 10),
}
ICMPV6_CODE_NAMES = {
    "no-route": (1, 0), "communication-prohibited": (1, 1), "admin-prohibited": (1, 1), "beyond-scope": (1, 2),
    "address-unreachable": (1, 3), "addr-unreachable": (1, 3), "port-unreachable": (1, 4),
    "failed-policy": (1, 5), "policy-fail": (1, 5), "reject-route": (1, 6),
    "ttl-zero-during-transit": (3, 0), "hop-limit": (3, 0), "ttl-zero-during-reassembly": (3, 1),
    "reassembly-timeout": (3, 1), "bad-header": (4, 0), "unknown-header-type": (4, 1), "unknown-option": (4, 2),
    "header": (4, 0), "next-header": (4, 1), "parameter-option": (4, 2),
}


def icmp_value(icmp_type: int, code: int = 0) -> int:
    """ICMP flows and rules sit on the port axis as type * 256 + code (0..65535)."""
    return icmp_type * 256 + code


def icmp_label(lo: int, hi: int) -> str:
    """Encoded ICMP interval -> "8" (every code of type 8), "3-5", "3/4", "3/0-5"; pieces joined by ","."""
    out = []
    while lo <= hi:
        t, c = divmod(lo, 256)
        if c == 0 and hi >= lo + 255:
            last = min(hi // 256 - (1 if hi % 256 != 255 else 0), 255)
            out.append(str(t) if last == t else f"{t}-{last}")
            lo = (last + 1) * 256
            continue
        end = min(hi, t * 256 + 255)
        out.append(f"{t}/{c}" if end == lo else f"{t}/{c}-{end - t * 256}")
        lo = end + 1
    return ",".join(out)


def flow_port_label(proto: str, value: int) -> str:
    """One flow's port: "443"; ICMP "8" (type 8, code 0) or "3/4" (type 3, code 4)."""
    if proto in ("icmp", "icmpv6"):
        t, c = divmod(value, 256)
        return str(t) if c == 0 else f"{t}/{c}"
    return str(value)


class ConfigError(Exception):
    """The configuration file cannot be interpreted at all."""


class RequirementsError(Exception):
    """The requirements file cannot be interpreted at all."""


@dataclass(frozen=True)
class AddressSpec:
    """One element of a rule's src/dst list, resolved to IPv4 networks."""

    label: str  # what the user wrote: "any", a zone name, or a CIDR
    kind: str  # "any" | "zone" | "cidr"
    networks: tuple[ipaddress.IPv4Network, ...]

    def find(self, ip: ipaddress.IPv4Address) -> ipaddress.IPv4Network | None:
        for net in self.networks:
            if ip in net:
                return net
        return None


def label_list(items, limit: int = 8) -> str:
    """"a,b,c", shortened for the long lists that named sets bring."""
    names = [s.label for s in items]
    return ",".join(names[:limit]) + (f",... ({len(names) - limit} more)" if len(names) > limit else "")


@dataclass(frozen=True)
class PortRange:
    low: int
    high: int

    def __contains__(self, port: int) -> bool:
        return self.low <= port <= self.high

    def __str__(self) -> str:
        return str(self.low) if self.low == self.high else f"{self.low}-{self.high}"


@dataclass(frozen=True)
class IcmpRange(PortRange):
    """ICMP types and codes, encoded as type * 256 + code (see icmp_value)."""

    def __str__(self) -> str:
        return icmp_label(self.low, self.high)


@dataclass
class Rule:
    position: int  # 1-based order in the file
    id: str
    raw: dict[str, Any]
    action: str | None = None
    src: tuple[AddressSpec, ...] = ()
    dst: tuple[AddressSpec, ...] = ()
    src_except: tuple[AddressSpec, ...] = ()  # addresses removed from src
    dst_except: tuple[AddressSpec, ...] = ()
    ports: tuple[PortRange, ...] | None = None  # None means any port
    protocol: str = "tcp"  # tcp | udp | any (every protocol, ports any)
    interfaces: tuple[str, ...] = ()  # interface matches as written; compiled into src/dst_except
    family: str | None = None  # ipv4 / ipv6 when the rule is limited to one family
    dnat_only: bool = False  # "ct_status": "dnat": matches only connections a DNAT rule translated
    unsupported: str | None = None
    # bounded: the rule is unsupported, but it can only match inside its own fields (src, dst, protocol,
    # ports, interfaces); some condition beyond them is outside the model (a PAN-OS application). Traffic
    # outside those fields passes it; traffic inside is unknown.
    bounded: bool = False
    source: str | None = None  # original line when imported from iptables/nft
    line: int | None = None  # 1-based line number of that text in the input file, when the importer knows it

    def summary(self) -> str:
        if self.unsupported and not self.bounded:
            return f"{self.id} (unsupported: {self.unsupported})"
        src, dst = label_list(self.src), label_list(self.dst)
        plain_s = [s for s in self.src_except if s.kind not in ("iface", "family")]
        plain_d = [d for d in self.dst_except if d.kind not in ("iface", "family")]
        if plain_s:
            src += " except " + label_list(plain_s)
        if plain_d:
            dst += " except " + label_list(plain_d)
        tags = list(self.interfaces) + ([f"{self.family} only"] if self.family else []) + (
            ["DNATed only"] if self.dnat_only else [])
        if tags:
            dst += " [" + " ".join(tags) + "]"
        ports = "any" if self.ports is None else ",".join(str(p) for p in self.ports)
        if self.bounded:
            return f"{self.id}: {self.action}? {src} -> {dst} {self.protocol}/{ports} (only partly modelled: {self.unsupported})"
        return f"{self.id}: {self.action} {src} -> {dst} {self.protocol}/{ports}"

    def same_definition(self, other: "Rule") -> bool:
        strip = lambda r: {k: v for k, v in r.items() if k != "comment"}  # noqa: E731
        return strip(self.raw) == strip(other.raw)


@dataclass
class NatRule:
    """One destination NAT (before the filter) or source NAT (after it) rule, netfilter style.

    ``match`` is a Rule (action "dnat"/"snat") holding what the NAT rule matches. ``to`` is the new
    address (None with ``no_nat``: the packet is exempted from later NAT rules of that list, untranslated),
    ``to_port`` the new destination port (DNAT only, optional), ``masquerade`` SNAT to the address
    of the outgoing interface."""

    kind: str  # dnat | snat
    match: Rule
    to: Any = None  # ipaddress address or None
    to_port: int | None = None
    masquerade: bool = False
    no_nat: bool = False

    @property
    def id(self) -> str:
        return self.match.id

    @property
    def unsupported(self) -> str | None:
        return self.match.unsupported

    def target(self) -> str:
        if self.unsupported and self.match.bounded:
            return "?"
        if self.no_nat:
            return "no translation (exempt)"
        if self.masquerade:
            return "masquerade (address of the outgoing interface)"
        if self.to is None:
            return "?"
        a = f"[{self.to}]" if self.to.version == 6 and self.to_port else str(self.to)
        return a + (f":{self.to_port}" if self.to_port else "")


@dataclass
class Config:
    name: str
    path: str
    zones: dict[str, tuple[ipaddress.IPv4Network, ...]]
    zone_errors: dict[str, str]
    rules: list[Rule]
    error: str | None = None  # set when the whole file is unusable
    source_format: str = "rulecheck"
    notes: list[str] = field(default_factory=list)
    interfaces: dict[str, tuple[ipaddress.IPv4Network, ...]] = field(default_factory=dict)
    families: tuple[str, ...] = FAMILIES  # address families this ruleset filters (iptables-save: ipv4 only)
    dnat: list[NatRule] = field(default_factory=list)  # before the filter (netfilter PREROUTING)
    snat: list[NatRule] = field(default_factory=list)  # after the filter (netfilter POSTROUTING)
    lists: tuple[str, ...] = ()  # names of the access lists / filters / vsys that were read, for formats that hold several
    outside: list = field(default_factory=list)  # scope.Outside: input lines that can matter but are not modelled
    state_views: dict = field(default_factory=dict)  # scope.py: the same rules as packets of a connection state see them
    # chains outside the filter that can also drop forwarded traffic (raw, mangle, nft prerouting): (name, "before" or
    # "after" destination NAT, their rules as a Config). ``compare`` checks a requirement against them (scope.py).
    early: list = field(default_factory=list)
    local: tuple = ()  # the firewall's own addresses (networks), when the interfaces file lists them

    def rule_by_id(self, rule_id: str) -> Rule | None:
        for r in self.rules:
            if r.id == rule_id:
                return r
        return None

    def zones_containing(self, ip: ipaddress.IPv4Address) -> list[str]:
        return [z for z, nets in self.zones.items() if any(ip in n for n in nets)]


@dataclass
class Requirement:
    id: str
    description: str
    raw: dict[str, Any]
    src: Any = None  # one address, or a network when the requirement is about all of its addresses (region.py)
    dst: Any = None
    port: int | None = None
    protocol: str = "tcp"
    expect: str | None = None
    unsupported: str | None = None
    notes: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------
# helpers


class NotTextError(ValueError):
    """The file's bytes are not UTF-8 (or BOM-marked UTF-16) text."""


def _looks_like(data: bytes) -> str:
    for magic, what in ((b"%PDF", "a PDF"), (b"PK\x03\x04", "a Word, Excel or zip file"), (b"\x1f\x8b", "a .gz archive"),
                        (b"\xd0\xcf\x11\xe0", "an old Word or Excel file"), (b"\x89PNG", "a picture"),
                        (b"\xff\xd8\xff", "a picture")):
        if data.startswith(magic):
            return f" (it looks like {what})"
    return ""


def read_text_file(path: str | Path) -> str:
    """Read a text file. UTF-8 (with or without BOM) and BOM-marked UTF-16 are accepted; anything else
    raises NotTextError with a one-line message. OSError propagates."""
    data = Path(path).read_bytes()
    # Windows line endings (CRLF) are read as plain line breaks: a config saved or pasted on Windows means the
    # same rules. (iptables-restore and nft themselves refuse CRLF files; RuleCheck reads them on purpose.)
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return data.decode("utf-16").replace("\r\n", "\n")
        except UnicodeDecodeError:
            pass
    try:
        return data.decode("utf-8-sig").replace("\r\n", "\n")
    except UnicodeDecodeError as e:
        raise NotTextError(f"{path} is not a text file{_looks_like(data)}. RuleCheck reads the config as plain text: "
                           "copy the config text into a .txt file, or save it as UTF-8 text "
                           f"(byte 0x{data[e.start]:02x} at offset {e.start} is not UTF-8).") from None


def _load_json(path: str | Path, err: type[Exception]) -> Any:
    try:
        text = read_text_file(path)
    except NotTextError as e:
        raise err(str(e)) from None
    except OSError as e:
        raise err(f"cannot read {path}: {e.strerror}") from e
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        raise err(f"{path} is not valid JSON: {e}") from e
    except RecursionError:
        raise err(f"{path}: JSON is nested too deeply") from None


def parse_ip_network(text: Any) -> ipaddress.IPv4Network:
    """Parse a CIDR. Raises ValueError with a human reason on anything odd."""
    if not isinstance(text, str):
        raise ValueError(f"expected a CIDR string, got {text!r}")
    if "/" not in text:
        raise ValueError(f"{text!r} has no prefix length; write it as a CIDR such as {text}/32")
    try:
        net = ipaddress.ip_network(text, strict=True)
    except ValueError as e:
        if "has host bits set" in str(e):
            raise ValueError(
                f"{text!r} has host bits set; devices disagree on how to treat this, "
                "so write the network address explicitly"
            ) from e
        raise ValueError(f"{text!r} is not a valid CIDR") from e
    return net  # type: ignore[return-value]


def parse_ip_address(text: Any) -> ipaddress.IPv4Address:
    if not isinstance(text, str):
        raise ValueError(f"expected an IP address string, got {text!r}")
    if "/" in text:
        raise ValueError(f"{text!r} is a range; a requirement needs one specific IP address")
    try:
        ip = ipaddress.ip_address(text)
    except ValueError as e:
        raise ValueError(f"{text!r} is not an IP address (hostnames are not resolved)") from e
    return ip  # type: ignore[return-value]


def parse_requirement_address(text: Any):
    """One address ("10.10.0.25") or a whole network ("10.10.0.0/24"). A /32 or /128 is one address."""
    if not isinstance(text, str) or "/" not in text:
        return parse_ip_address(text)
    net = parse_ip_network(text)
    return net.network_address if net.prefixlen == net.max_prefixlen else net


def _valid_port(p: Any) -> int:
    if isinstance(p, bool) or not isinstance(p, int) or not 1 <= p <= 65535:
        raise ValueError(f"port {p!r} is not an integer between 1 and 65535")
    return p


def _icmp_type(t: Any, proto: str = "icmp") -> int:
    names = ICMPV6_TYPES if proto == "icmpv6" else ICMP_TYPES
    if isinstance(t, str) and t in names:
        return names[t]
    if isinstance(t, str) and t.isdigit():
        t = int(t)
    if isinstance(t, bool) or not isinstance(t, int) or not 0 <= t <= 255:
        raise ValueError(f"icmp type {t!r} is not 0-255 or a known name (echo-request, ...)")
    return t


def _icmp_code(c: Any) -> int:
    if isinstance(c, str) and c.isdigit():
        c = int(c)
    if isinstance(c, bool) or not isinstance(c, int) or not 0 <= c <= 255:
        raise ValueError(f"icmp code {c!r} is not 0-255")
    return c


def parse_icmp_item(item: Any, proto: str = "icmp") -> IcmpRange:
    """One entry of icmp_types: a type (number or name: every code), "low-high" types, "TYPE/CODE",
    "TYPE/LOW-HIGH" codes, or a message name that fixes type and code (port-unreachable = 3/3)."""
    codes = ICMPV6_CODE_NAMES if proto == "icmpv6" else ICMP_CODE_NAMES
    types = ICMPV6_TYPES if proto == "icmpv6" else ICMP_TYPES
    if isinstance(item, str) and item not in types and item in codes:
        t, c = codes[item]
        return IcmpRange(icmp_value(t, c), icmp_value(t, c))
    if isinstance(item, str) and "/" in item:
        t_s, _, c_s = item.partition("/")
        t = _icmp_type(t_s, proto)
        lo_s, sep, hi_s = c_s.partition("-")
        lo, hi = _icmp_code(lo_s), _icmp_code(hi_s) if sep else _icmp_code(lo_s)
        if lo > hi:
            raise ValueError(f"icmp code range {item!r} is not low-high")
        return IcmpRange(icmp_value(t, lo), icmp_value(t, hi))
    if isinstance(item, str) and "-" in item and item not in types:
        lo_s, _, hi_s = item.partition("-")
        if not (lo_s.isdigit() and hi_s.isdigit()) or int(lo_s) > int(hi_s):
            raise ValueError(f"icmp type range {item!r} is not low-high")
        return IcmpRange(icmp_value(_icmp_type(int(lo_s))), icmp_value(_icmp_type(int(hi_s)), 255))
    t = _icmp_type(item, proto)
    return IcmpRange(icmp_value(t), icmp_value(t, 255))


def _parse_icmp_types(value: Any, proto: str = "icmp") -> tuple[PortRange, ...] | None:
    """ICMP types and codes, stored as IcmpRange on the port axis (type * 256 + code)."""
    if value == "any":
        return None
    if not isinstance(value, list) or not value:
        raise ValueError('icmp_types must be "any" or a non-empty list of types (numbers or names, "3/4" for a code)')
    return tuple(parse_icmp_item(item, proto) for item in value)


def _parse_ports(value: Any) -> tuple[PortRange, ...] | None:
    if value == "any":
        return None
    if not isinstance(value, list) or not value:
        raise ValueError('ports must be "any" or a non-empty list of ports / "low-high" ranges')
    out = []
    for item in value:
        if isinstance(item, str) and "-" in item:
            lo_s, _, hi_s = item.partition("-")
            if not (lo_s.isdigit() and hi_s.isdigit()):
                raise ValueError(f"port range {item!r} is not of the form low-high")
            lo, hi = _valid_port(int(lo_s)), _valid_port(int(hi_s))
            if lo > hi:
                raise ValueError(f"port range {item!r} has low > high")
            out.append(PortRange(lo, hi))
        else:
            p = _valid_port(item)
            out.append(PortRange(p, p))
    return tuple(out)


# --------------------------------------------------------------------------
# config


def parse_config_data(data: Any, path: str = "<memory>") -> Config:
    if not isinstance(data, dict):
        raise ConfigError("top level must be a JSON object")
    if format_of(data) != CONFIG_FORMAT:
        raise ConfigError(f'"format" must be "{CONFIG_FORMAT}" (got {data.get("format")!r})')
    extra = set(data) - CONFIG_KEYS
    if extra:
        raise ConfigError(f"unsupported top-level keys: {', '.join(sorted(extra))}")
    default = data.get("default_action", "deny")
    if default != "deny":
        raise ConfigError(f'only "default_action": "deny" is modelled (got {default!r})')

    zones: dict[str, tuple[ipaddress.IPv4Network, ...]] = {}
    zone_errors: dict[str, str] = {}
    raw_zones = data.get("zones", {})
    if not isinstance(raw_zones, dict):
        raise ConfigError('"zones" must be an object mapping zone name to a list of CIDRs')
    for zname, cidrs in raw_zones.items():
        if zname == "any":
            raise ConfigError('"any" is reserved and cannot be a zone name')
        if not isinstance(cidrs, list) or not cidrs:
            zone_errors[zname] = "zone must be a non-empty list of CIDRs"
            continue
        try:
            zones[zname] = tuple(parse_ip_network(c) for c in cidrs)
        except ValueError as e:
            zone_errors[zname] = str(e)

    interfaces = parse_interfaces(data.get("interfaces", {}))
    families = data.get("families", list(FAMILIES))
    if not isinstance(families, list) or not families or not set(families) <= set(FAMILIES):
        raise ConfigError('"families" must be a non-empty list of "ipv4" and/or "ipv6"')

    raw_rules = data.get("rules")
    if not isinstance(raw_rules, list):
        raise ConfigError('"rules" must be a list')
    rules: list[Rule] = []
    seen: set[str] = set()
    for pos, raw in enumerate(raw_rules, start=1):
        if not isinstance(raw, dict):
            raise ConfigError(f"rule #{pos} is not an object")
        rid = raw.get("id")
        if not isinstance(rid, str) or not rid:
            raise ConfigError(f"rule #{pos} has no string id")
        if rid in seen:
            raise ConfigError(f"duplicate rule id {rid!r}")
        seen.add(rid)
        rules.append(_parse_rule(pos, rid, raw, zones, zone_errors, interfaces))

    dnat, snat = _parse_nat(data.get("nat", {}), zones, zone_errors, interfaces)
    return Config(
        name=str(data.get("name", Path(path).stem)),
        path=str(path),
        zones=zones,
        zone_errors=zone_errors,
        rules=rules,
        interfaces=interfaces,
        families=tuple(f for f in FAMILIES if f in families),
        dnat=dnat,
        snat=snat,
    )


def _parse_nat(raw: Any, zones, zone_errors, interfaces) -> tuple[list[NatRule], list[NatRule]]:
    if not isinstance(raw, dict) or not set(raw) <= {"dnat", "snat"}:
        raise ConfigError('"nat" must be an object with optional "dnat" and "snat" lists')
    out: dict[str, list[NatRule]] = {"dnat": [], "snat": []}
    seen: set[str] = set()
    for kind in ("dnat", "snat"):
        items = raw.get(kind, [])
        if not isinstance(items, list):
            raise ConfigError(f'"nat.{kind}" must be a list')
        for pos, item in enumerate(items, start=1):
            if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"]:
                raise ConfigError(f"nat.{kind} rule #{pos} needs a string id")
            if item["id"] in seen:
                raise ConfigError(f"duplicate nat rule id {item['id']!r}")
            seen.add(item["id"])
            out[kind].append(parse_nat_rule(kind, pos, item, zones, zone_errors, interfaces))
    return out["dnat"], out["snat"]


def parse_nat_rule(kind: str, pos: int, raw: dict, zones=None, zone_errors=None, interfaces=None) -> NatRule:
    """A NAT rule: the match part uses the rule syntax (src, dst, protocol, ports...; src/dst default
    "any", protocol default "any"); "to" is the new address, "to_port" the new destination port (dnat),
    "to": "masquerade" for snat, or "no_nat": true to exempt matching traffic."""
    zones, zone_errors = zones or {}, zone_errors or {}
    m = {"src": "any", "dst": "any", "protocol": "any", **{k: v for k, v in raw.items()
                                                           if k not in ("to", "to_port", "no_nat")}}
    if m["protocol"] in ("icmp", "icmpv6"):
        m.setdefault("icmp_types", "any")
    else:
        m.setdefault("ports", "any")
    extra = set(raw) - NAT_KEYS
    m["action"] = kind
    rule = Rule(position=pos, id=raw["id"], raw=raw)
    if extra:
        rule.unsupported = f"unsupported keys {', '.join(sorted(extra))}"
        return NatRule(kind, rule)
    m_rule = _parse_rule(pos, raw["id"], {**m, "action": "allow"}, zones, zone_errors, interfaces)
    m_rule.action, m_rule.raw = kind, raw
    nat = NatRule(kind, m_rule)
    try:
        if raw.get("no_nat"):
            if "to" in raw or "to_port" in raw:
                raise ValueError('"no_nat" takes no "to" or "to_port"')
            nat.no_nat = True
            return nat
        to = raw.get("to")
        if kind == "snat" and to == "masquerade":
            nat.masquerade = True
        elif isinstance(to, str):
            nat.to = parse_ip_address(to)
            fam = f"ipv{nat.to.version}"
            if m_rule.family not in (None, fam):
                raise ValueError(f"translates to {to} but matches only {m_rule.family}")
            if m_rule.unsupported is None and m_rule.family is None:
                _apply_family(m_rule, {"family": fam})  # NAT never changes the address family
        else:
            raise ValueError(f'{kind} needs "to" (an address{", or masquerade" if kind == "snat" else ""}) '
                             'or "no_nat": true')
        if "to_port" in raw:
            if kind != "dnat":
                raise ValueError("to_port is only modelled for dnat (source ports are outside the model)")
            if m_rule.protocol not in ("tcp", "udp"):
                raise ValueError("to_port needs protocol tcp or udp")
            nat.to_port = _valid_port(raw["to_port"])
    except ValueError as e:
        m_rule.unsupported = m_rule.unsupported or str(e)
    return nat


def _parse_address_list(value: Any, zones, zone_errors) -> tuple[AddressSpec, ...]:
    items = value if isinstance(value, list) else [value]
    if not items:
        raise ValueError("address list is empty")
    out = []
    for item in items:
        if not isinstance(item, str):
            raise ValueError(f"address {item!r} must be a string")
        if item == "any":
            out.append(AddressSpec("any", "any", (ipaddress.IPv4Network("0.0.0.0/0"), ipaddress.IPv6Network("::/0"))))
        elif "/" in item or item.replace(".", "").isdigit() or ":" in item:
            out.append(AddressSpec(item, "cidr", (parse_ip_network(item),)))
        elif item in zones:
            out.append(AddressSpec(item, "zone", zones[item]))
        elif item in zone_errors:
            raise ValueError(f"zone {item!r} is unsupported: {zone_errors[item]}")
        else:
            raise ValueError(f"zone {item!r} is not defined")
    return tuple(out)


def _parse_rule(pos, rid, raw, zones, zone_errors, interfaces=None) -> Rule:
    rule = Rule(position=pos, id=rid, raw=raw)
    try:
        extra = set(raw) - RULE_KEYS
        if extra:
            raise ValueError(f"unsupported keys {', '.join(sorted(extra))}")
        missing = REQUIRED_RULE_KEYS - set(raw)
        if missing:
            raise ValueError(f"missing keys {', '.join(sorted(missing))}")
        if raw["action"] not in ("allow", "deny"):
            raise ValueError(f"action {raw['action']!r} is not allow or deny")
        if raw["protocol"] not in RULE_PROTOCOLS:
            raise ValueError(f"protocol {raw['protocol']!r} is not modelled (only tcp, udp, icmp, icmpv6, any)")
        if raw["protocol"] in ("icmp", "icmpv6"):
            if "ports" in raw or "icmp_types" not in raw:
                raise ValueError('an icmp rule takes "icmp_types" ("any" or a list of types), not "ports"')
        else:
            if "icmp_types" in raw:
                raise ValueError('"icmp_types" needs protocol icmp or icmpv6')
            if "ports" not in raw:
                raise ValueError("missing keys ports")
            if raw["protocol"] == "any" and raw["ports"] != "any":
                raise ValueError('ports need protocol tcp or udp (protocol "any" takes ports "any")')
        rule.protocol = raw["protocol"]
        rule.action = raw["action"]
        rule.src = _parse_address_list(raw["src"], zones, zone_errors)
        rule.dst = _parse_address_list(raw["dst"], zones, zone_errors)
        if "src_except" in raw:
            rule.src_except = _parse_address_list(raw["src_except"], zones, zone_errors)
        if "dst_except" in raw:
            rule.dst_except = _parse_address_list(raw["dst_except"], zones, zone_errors)
        rule.ports = (_parse_icmp_types(raw["icmp_types"], rule.protocol) if rule.protocol.startswith("icmp")
                      else _parse_ports(raw["ports"]))
        _apply_family(rule, raw)
        try:
            _apply_interfaces(rule, raw, interfaces or {})
        except ValueError as e:   # which addresses are behind the interface is not known; the other fields still hold
            rule.unsupported, rule.bounded = str(e), True
        if "ct_status" in raw:
            if raw["ct_status"] != "dnat":
                raise ValueError('ct_status: only "dnat" (connections a DNAT rule translated) is modelled')
            rule.dnat_only = True
    except ValueError as e:
        rule.unsupported = str(e)
    return rule


def config_from_data(data: Any, path: str = "<memory>") -> Config:
    """Like parse_config_data, but a file-level problem yields a Config with ``error`` set."""
    try:
        return parse_config_data(data, path)
    except ConfigError as e:
        return Config(name=Path(path).stem, path=str(path), zones={}, zone_errors={},
                      rules=[], error=str(e))


def load_config(path: str | Path) -> Config:
    """Load a config. A file-level problem yields a Config with ``error`` set."""
    try:
        return parse_config_data(_load_json(path, ConfigError), str(path))
    except ConfigError as e:
        return Config(name=Path(path).stem, path=str(path), zones={}, zone_errors={},
                      rules=[], error=str(e))


# --------------------------------------------------------------------------
# requirements


def parse_requirement(raw: Any, index: int) -> Requirement:
    if not isinstance(raw, dict):
        return Requirement(id=f"#{index}", description="", raw={},
                           unsupported="requirement is not an object")
    rid = raw.get("id") if isinstance(raw.get("id"), str) and raw.get("id") else f"#{index}"
    req = Requirement(id=rid, description=str(raw.get("description", "")), raw=raw)
    exp = raw.get("expect")
    if exp in ("allow", "deny"):
        req.expect = exp
    try:
        if exp not in (None, "allow", "deny"):
            raise ValueError(f'expect must be "allow" or "deny" (got {exp!r})')
        extra = set(raw) - REQUIREMENT_KEYS
        if extra:
            raise ValueError(f"unsupported keys {', '.join(sorted(extra))}")
        proto = raw.get("protocol", "tcp")
        if proto not in PROTOCOLS:
            raise ValueError(f"protocol {proto!r} is not modelled (only tcp, udp, icmp and icmpv6)")
        need = "icmp_type" if proto.startswith("icmp") else "port"
        wrong = ("port",) if proto.startswith("icmp") else ("icmp_type", "icmp_code")
        for k in ("src", "dst", need):
            if k not in raw:
                raise ValueError(f"missing {k!r}")
        for k in wrong:
            if k in raw:
                raise ValueError(f'"{k}" does not apply to protocol {proto}')
        req.protocol = proto
        req.src = parse_requirement_address(raw["src"])
        req.dst = parse_requirement_address(raw["dst"])
        if req.src.version != req.dst.version:
            raise ValueError(f"source {req.src} and destination {req.dst} are different IP versions")
        if proto == "icmp" and req.src.version == 6:
            raise ValueError('ICMP over IPv6 is protocol "icmpv6"')
        if proto == "icmpv6" and req.src.version == 4:
            raise ValueError('"icmpv6" needs IPv6 addresses (use "icmp" for IPv4)')
        if proto.startswith("icmp"):  # one ICMP message: type and code (default 0)
            req.port = icmp_value(_icmp_type(raw["icmp_type"], proto), _icmp_code(raw.get("icmp_code", 0)))
        else:
            req.port = _valid_port(raw["port"])
    except ValueError as e:
        req.unsupported = str(e)
    return req


def flow_requirement(rid: str, src: str, dst: str, proto: str, port, index: int = 1) -> Requirement:
    """A requirement for one concrete flow. For icmp, ``port`` is the type (code 0) or "TYPE/CODE"."""
    if not proto.startswith("icmp"):
        return parse_requirement({"id": rid, "src": src, "dst": dst, "protocol": proto, "port": port}, index)
    t, _, c = str(port).partition("/")
    raw = {"id": rid, "src": src, "dst": dst, "protocol": proto, "icmp_type": int(t) if t.isdigit() else t}
    if c:
        raw["icmp_code"] = int(c)
    return parse_requirement(raw, index)


def load_requirements(path: str | Path) -> list[Requirement]:
    data = _load_json(path, RequirementsError)
    if not isinstance(data, dict) or format_of(data) != REQUIREMENTS_FORMAT:
        raise RequirementsError(f'requirements file must be an object with "format": "{REQUIREMENTS_FORMAT}"')
    reqs = data.get("requirements")
    if not isinstance(reqs, list):
        raise RequirementsError('"requirements" must be a list')
    out = [parse_requirement(r, i) for i, r in enumerate(reqs, start=1)]
    ids = [r.id for r in out]
    dups = {i for i in ids if ids.count(i) > 1}
    if dups:
        raise RequirementsError(f"duplicate requirement ids: {', '.join(sorted(dups))}")
    return out


# --------------------------------------------------------------------------
# interfaces


def parse_interfaces(raw: Any) -> dict[str, tuple[ipaddress.IPv4Network, ...]]:
    """{"eth0": ["10.0.0.0/8"], "eth1": ["0.0.0.0/0"]}: which destinations are routed via which interface.

    A file-level problem (the map is the device's routing, so a broken map makes every
    interface rule meaningless) raises ConfigError.
    """
    if not isinstance(raw, dict):
        raise ConfigError('"interfaces" must map interface name to a list of routed CIDRs')
    out: dict[str, tuple[ipaddress.IPv4Network, ...]] = {}
    owner: dict[ipaddress.IPv4Network, str] = {}
    for name, cidrs in raw.items():
        if not isinstance(name, str) or not name or "+" in name or "*" in name:
            raise ConfigError(f"interface name {name!r} is not a plain name")
        if not isinstance(cidrs, list) or not cidrs:
            raise ConfigError(f"interface {name!r} needs a non-empty list of routed CIDRs")
        try:
            nets = tuple(parse_ip_network(c) for c in cidrs)
        except ValueError as e:
            raise ConfigError(f"interface {name!r}: {e}") from e
        for n in nets:
            if owner.get(n, name) != name:
                raise ConfigError(f"route {n} is listed for both {owner[n]!r} and {name!r} (ambiguous)")
            owner[n] = name
        out[name] = nets
    return out


def interface_intervals(names: list[str], interfaces) -> list[tuple[int, int]]:
    """Addresses whose longest-prefix route leaves via one of ``names`` ("eth+" = every eth*)."""
    from .space import merge, net_interval, subtract_intervals
    if not interfaces:
        raise ValueError(f'interface match {",".join(names)} needs an "interfaces" map (which addresses are '
                         'routed via which interface); pass --interfaces FILE')
    chosen: set[str] = set()
    for n in names:
        if n.endswith("+"):
            hit = {i for i in interfaces if i.startswith(n[:-1])}
        else:
            hit = {n} if n in interfaces else set()
        if not hit:
            raise ValueError(f"interface {n} is not in the interfaces map")
        chosen |= hit
    routes = [(net, i) for i, nets in interfaces.items() for net in nets]
    out = []
    for net, i in routes:
        if i not in chosen:
            continue
        iv = [net_interval(net)]
        longer = [net_interval(o) for o, j in routes
                  if o.version == net.version and o.prefixlen > net.prefixlen and o.subnet_of(net)]
        out.extend(subtract_intervals(iv, merge(longer)) if longer else iv)
    return merge(out)


def _cidr_spec(label: str, intervals) -> AddressSpec:
    from .space import interval_nets
    nets = tuple(n for lo, hi in intervals for n in interval_nets(lo, hi))
    return AddressSpec(label, "iface", nets)


def _apply_interfaces(rule: Rule, raw: dict, interfaces) -> None:
    """Turn interface matches into exact address constraints.

    Model assumption (stated in the README): a packet enters on the interface whose route covers its
    source (symmetric routing, as strict reverse-path filtering enforces) and leaves on the interface
    whose route covers its destination. ``-i eth9`` then means "source is routed via eth9", which is an
    exclusion of every other source; ``! -i eth9`` excludes the sources routed via eth9.
    """
    from .space import IP_MAX, subtract_intervals
    for key in IFACE_KEYS:
        if key not in raw:
            continue
        v = raw[key]
        names = v if isinstance(v, list) else [v]
        if not names or not all(isinstance(n, str) and n for n in names):
            raise ValueError(f"{key} must be an interface name or a non-empty list of names")
        region = interface_intervals(names, interfaces)
        side = "src_except" if key.startswith("in_") else "dst_except"
        word = "in" if key.startswith("in_") else "out"
        if key.endswith("_except"):
            spec = _cidr_spec(f"{word}-interface {','.join(names)}", region)
        else:
            spec = _cidr_spec(f"not {word}-interface {','.join(names)}",
                              subtract_intervals([(0, IP_MAX)], region))
        if spec.networks:
            setattr(rule, side, getattr(rule, side) + (spec,))
        rule.interfaces += (f"{key}={','.join(names)}",)


def _apply_family(rule: Rule, raw: dict) -> None:
    """"family": "ipv4" | "ipv6" limits a rule to one address family (like nft's meta nfproto)."""
    fam = raw.get("family")
    if fam is None:
        return
    if fam not in FAMILIES:
        raise ValueError(f'family must be "ipv4" or "ipv6" (got {fam!r})')
    other = ipaddress.IPv6Network("::/0") if fam == "ipv4" else ipaddress.IPv4Network("0.0.0.0/0")
    spec = AddressSpec(f"{fam} only", "family", (other,))
    rule.src_except += (spec,)
    rule.family = fam
