"""Export a rulecheck-v1 config to other formats for cross-checking with external tools.

* ``cisco-ios``: an extended named ACL (one ``remark`` line per RuleCheck rule id, then
  its permit/deny lines, ending in IOS's implicit deny). Used to feed Batfish.
* ``nft`` / ``iptables`` / ``ip6tables``: the same rulesets the reference lab loads
  (iptables carries the IPv4 part of a config, ip6tables the IPv6 part).

Only fully supported configs are exported; anything else raises ExportError,
because a partial export would silently change the policy.
"""

from __future__ import annotations

import ipaddress
from itertools import product

from .config import Config
from .lab import compile_iptables, compile_iptables_nat, compile_nft


class ExportError(Exception):
    pass


def _check(cfg: Config) -> None:
    if cfg.error:
        raise ExportError(f"configuration not usable: {cfg.error}")
    bad = [r for r in cfg.rules if r.unsupported] + [n.match for n in cfg.dnat + cfg.snat if n.unsupported]
    if bad:
        raise ExportError(f"rule {bad[0].id} is outside the model ({bad[0].unsupported}); refusing a partial export")


def _ios_addr(net) -> str:
    if net.prefixlen == 0:
        return "any"
    if net.prefixlen == net.max_prefixlen:
        return f"host {net.network_address}"
    if net.version == 6:
        return str(net)
    return f"{net.network_address} {net.hostmask}"


def _ios_acl(cfg: Config, family: str) -> list[str]:
    from .lab import rule_parts
    v6 = family == "ipv6"
    whole = ipaddress.ip_network("::/0" if v6 else "0.0.0.0/0")
    lines = []
    for r in cfg.rules:
        lines.append(f" remark {r.id}")
        parts = rule_parts(r, [family])
        if not parts:
            lines.append(f" remark (matches no {family} traffic)")
            continue
        _, sc, dc = parts[0]
        srcs = [whole] if sc is None else [ipaddress.ip_network(c) for c in sc]
        dsts = [whole] if dc is None else [ipaddress.ip_network(c) for c in dc]
        ports = [None] if r.ports is None else list(r.ports)
        verb = "permit" if r.action == "allow" else "deny"
        if r.protocol in ("icmp", "icmpv6"):
            # IOS takes one icmp type, or type and code, per line ("icmp" = ICMPv6 in an ipv6 ACL)
            from .lab import icmp_pieces
            if r.ports is None:
                msgs = [""]
            else:
                types, part = icmp_pieces(r.ports)
                msgs = [f" {t}" for a, b in types for t in range(a, b + 1)] + [
                    f" {t} {c}" for t, a, b in part for c in range(a, b + 1)]
            for s, d, m in product(srcs, dsts, msgs):
                lines.append(f" {verb} icmp {_ios_addr(s)} {_ios_addr(d)}{m}")
            continue
        for s, d, p in product(srcs, dsts, ports):
            if p is None:
                pp = ""
            elif p.low == p.high:
                pp = f" eq {p.low}"
            else:
                pp = f" range {p.low} {p.high}"
            proto = ("ipv6" if v6 else "ip") if r.protocol == "any" else r.protocol
            lines.append(f" {verb} {proto} {_ios_addr(s)} {_ios_addr(d)}{pp}")
    return lines


def to_cisco_ios(cfg: Config, acl: str = "RULECHECK", hostname: str = "rulecheck-edge") -> str:
    """IPv4 part as ``ip access-list extended ACL``, IPv6 part as ``ipv6 access-list ACL6``."""
    _check(cfg)
    if cfg.dnat or cfg.snat or any(r.dnat_only for r in cfg.rules):
        raise ExportError("NAT is not exported to Cisco IOS: IOS applies interface ACLs and NAT in a different "
                          "order than netfilter, so the same rules would mean something else")
    lines = [f"hostname {hostname}", "!"]
    if "ipv4" in cfg.families:
        lines += [f"ip access-list extended {acl}"] + _ios_acl(cfg, "ipv4")
        lines += [" remark implicit deny follows (RuleCheck default deny)", "!"]
    if "ipv6" in cfg.families:
        lines += [f"ipv6 access-list {acl}6"] + _ios_acl(cfg, "ipv6")
        # IOS IPv6 ACLs end with implicit permits for neighbor discovery; an explicit deny overrides them
        lines += [" remark RuleCheck default deny (explicit: overrides IOS's implicit nd-ns/nd-na permits)",
                  " deny ipv6 any any", "!"]
    lines += ["end", ""]
    return "\n".join(lines)


def export(cfg: Config, fmt: str) -> str:
    _check(cfg)
    if fmt == "cisco-ios":
        return to_cisco_ios(cfg)
    if fmt == "nft":
        return compile_nft(cfg)
    if fmt in ("iptables", "ip6tables"):
        fam = "ipv4" if fmt == "iptables" else "ipv6"
        if fam not in cfg.families:
            raise ExportError(f"this config does not filter {fam}; nothing to export as {fmt}")
        head = []
        if len(cfg.families) > 1:
            other = "ip6tables" if fmt == "iptables" else "iptables"
            head = [f"# {fam} part only; export --format {other} for the other address family"]
        cmds = compile_iptables_nat(cfg, fam) + compile_iptables(cfg, fam)
        return "\n".join(head + [f"{fmt} " + " ".join(c) for c in cmds]) + "\n"
    raise ExportError(f"unknown format {fmt!r}")
