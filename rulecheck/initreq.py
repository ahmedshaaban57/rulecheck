"""``rulecheck init-requirements``: a starter requirements file generated from a config.

One requirement per allow rule that decides some traffic (a sample flow that the rule really decides, so the file
passes against the config it was made from), plus one sample that must stay blocked by the default deny. Templates
add more checks. The requirements are a starting point: edit the descriptions, delete what you do not care about,
add what matters. Every generated requirement is checked against the config with the same evaluator ``compare``
uses; one that would not pass is dropped and reported in ``notes``.
"""

from __future__ import annotations

import re

from .config import Config, flow_requirement
from .engine import evaluate

TEMPLATES = {
    "basic": "one 'must keep working' requirement per allow rule, plus one sample the default deny must keep blocking",
    "hardened": "basic, plus: Telnet, SMB file sharing, RDP and TFTP from the sampled sources must stay blocked "
                "(only those the config blocks today)",
    "essentials": "basic, plus: ping and path-MTU discovery between the sampled hosts must keep working "
                  "(only those the config allows today)",
}
RISKY = (("tcp", 23, "Telnet"), ("tcp", 445, "SMB file sharing"), ("tcp", 3389, "RDP"), ("udp", 69, "TFTP"))
_PREFERRED_PORTS = [("tcp", 443), ("tcp", 22), ("tcp", 80), ("udp", 53), ("tcp", 53), ("tcp", 3389)]


class TemplateError(Exception):
    pass


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-")[:60] or "rule"


def _sample(box):
    """A concrete flow inside a box, preferring a well-known port when the box contains one."""
    from .space import PROTO_OFFSET, example
    (slo, shi), (dlo, dhi), (plo, phi) = box
    for proto, port in _PREFERRED_PORTS:
        enc = port + PROTO_OFFSET[proto]
        if plo <= enc <= phi:
            return example(((slo, shi), (dlo, dhi), (enc, enc)))
    return example(box)


def _describe(cfg: Config, src: str, dst: str, proto: str, port) -> str:
    from .verdict import _where, service_label
    cfgs = (cfg,)
    suffix = "/128" if ":" in src else "/32"
    if proto in ("icmp", "icmpv6"):
        t, _, c = str(port).partition("/")
        v = int(t) * 256 + (int(c) if c else 0)
        svc = service_label(proto, v)
    else:
        svc = service_label(proto, int(port))
    return f"{_where(src + suffix, cfgs)} to {_where(dst + ('/128' if ':' in dst else '/32'), cfgs)} on {svc}"


def build_requirements(cfg: Config, template: str = "basic") -> tuple[dict, list[str]]:
    """Returns (rulecheck-requirements-v1 dict, notes). Raises TemplateError for an unknown template."""
    if template not in TEMPLATES:
        raise TemplateError(f"unknown template {template!r} (have: {', '.join(TEMPLATES)})")
    from .analyze import partition
    notes: list[str] = []
    if cfg.error:
        raise TemplateError(f"configuration not usable: {cfg.error}")
    part = partition(cfg)
    if part.error:
        raise TemplateError(part.error)
    out: list[dict] = []
    used: set[str] = set()
    pairs: list[tuple[str, str]] = []  # sampled (src, dst) of each allow rule

    def add(rid: str, desc: str, flow, expect: str) -> bool:
        base, n = rid, 2
        while rid in used:
            rid, n = f"{base}-{n}", n + 1
        s, d, proto, port = flow
        req = flow_requirement(rid, s, d, proto, port)
        if req.unsupported:
            notes.append(f"{rid}: dropped ({req.unsupported})")
            return False
        got = evaluate(cfg, req)
        if got.outcome != expect:
            notes.append(f"{rid}: dropped, the config does not {expect} it ({got.outcome}: {got.reason or got.rule_label})")
            return False
        used.add(rid)
        raw = dict(req.raw)
        raw["description"] = desc
        raw["expect"] = expect
        out.append({k: raw[k] for k in ("id", "description", "src", "dst", "protocol", "port", "icmp_type",
                                        "icmp_code", "expect") if k in raw})
        return True

    by_label = {r.label: r for r in part.regions}
    for rule in cfg.rules:
        reg = by_label.get(rule.id)
        if rule.unsupported:
            notes.append(f"rule {rule.id}: skipped (not modelled: {rule.unsupported})")
            continue
        if rule.action != "allow":
            continue
        if reg is None or not reg.boxes:
            notes.append(f"rule {rule.id}: skipped (it decides no traffic; earlier rules take all of it)")
            continue
        flows = [_sample(b) for b in reg.boxes[:50]]
        flow = next((f for f in flows if not f[0].startswith(("0.", "::")) and not f[1].startswith(("0.", "::"))),
                    flows[0])
        if add(f"keep-{_slug(rule.id)}", f"Rule {rule.id} keeps allowing: " + _describe(cfg, *flow), flow, "allow"):
            pairs.append((flow[0], flow[1]))
    # one sample the default deny must keep blocking: a risky port between a sampled pair, else any default-deny flow
    blocked = None
    for s, d in pairs or [(None, None)]:
        for proto, port in (("tcp", 23), ("tcp", 31337), ("tcp", 8081), ("udp", 31337)):
            if s is None:
                break
            req = flow_requirement("probe", s, d, proto, port)
            if not req.unsupported and (dec := evaluate(cfg, req)).via_default:
                blocked = (s, d, proto, port)
                break
        if blocked:
            break
    if blocked is None:
        from .space import example
        dflt = next((r for r in part.regions if r.label == "default deny" and r.boxes), None)
        blocked = example(dflt.boxes[0]) if dflt else None
    if blocked is not None:
        add("default-deny-stays", "Traffic no rule allows stays blocked: " + _describe(cfg, *blocked), blocked, "deny")
    else:
        notes.append("no flow is left to the default deny; no must-stay-blocked sample written")
    if template == "hardened":
        for s, d in pairs[:4]:
            for proto, port, name in RISKY:
                add(f"blocked-{name.split()[0].lower()}-{s}-{d}".replace(":", "_"),
                    f"{name} stays blocked: " + _describe(cfg, s, d, proto, port), (s, d, proto, port), "deny")
    if template == "essentials":
        for s, d in pairs[:2]:
            kinds = ((("icmpv6", 128, "ping"), ("icmpv6", 2, "path-MTU discovery")) if ":" in s else
                     (("icmp", 8, "ping"), ("icmp", "3/4", "path-MTU discovery")))
            for proto, typ, name in kinds:
                add(f"keep-{name.split()[0]}-{s}-{d}".replace(":", "_"),
                    f"{name.capitalize()} keeps working: " + _describe(cfg, s, d, proto, typ), (s, d, proto, typ), "allow")
    comment = (f"Starter requirements generated by rulecheck init-requirements (template {template}) from "
               f"{cfg.path}. Each one passes against that config today. Edit the descriptions, delete what you do "
               "not need and add what matters; then run: rulecheck compare --current OLD --proposed NEW "
               "--requirements THIS_FILE")
    data = {"format": "rulecheck-requirements-v1", "comment": comment, "requirements": out}
    return data, notes
