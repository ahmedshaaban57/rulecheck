"""Command line entry point: ``python -m rulecheck <command> ...``."""

from __future__ import annotations

import argparse
import json
import sys

from .config import ConfigError, RequirementsError, flow_requirement, load_requirements, parse_requirement
from .importers import load_any, load_interfaces
from .engine import compare
from .report import render_diff, render_json, render_lint, render_text


def _engines(name: str) -> tuple[str, ...]:
    return ("nft", "iptables") if name == "both" else (name,)


def _add_verify(p: argparse.ArgumentParser, what: str) -> None:
    p.add_argument("--verify", action="store_true",
                   help=f"replay {what} through a real Linux firewall in isolated network namespaces "
                        "(needs root) and report whether it agrees with the model")
    p.add_argument("--engine", choices=["nft", "iptables", "both"], default="nft",
                   help="firewall engine for --verify (default nft)")


def _add_input_format(p: argparse.ArgumentParser) -> None:
    p.add_argument("--input-format", type=lambda v: "rulecheck" if v == "netsim" else v,  # old name still accepted
                   choices=["auto", "rulecheck", "iptables-save", "ip6tables-save", "nft", "aerleon", "cisco-ios", "cisco-asa", "junos", "panos"], default="auto",
                   help="format of the config files (default: detect). iptables-save / ip6tables-save: filter FORWARD chain (one address family each); "
                        "nft: the base chain hooked at forward; aerleon: a YAML policy, definitions in ../../def or ../def; "
                        "cisco-ios: extended/standard/IPv6 access lists; cisco-asa: ASA extended access lists with objects and "
                        "object groups (show running-config); junos: firewall family inet/inet6 filters "
                        "(hierarchical or display set); panos: PAN-OS security rules (XML config or set commands)")
    p.add_argument("--acl", metavar="NAME[,NAME6]",
                   help="cisco-ios / junos: which access list(s) or filter(s) to read, one IPv4 and/or one IPv6 "
                        "(default: the one applied to an interface, or the only one); cisco-asa: one access list (both "
                        "families; a global list is added after it); panos: which vsys (default vsys1)")
    _add_interfaces(p)


def _add_interfaces(p: argparse.ArgumentParser) -> None:
    p.add_argument("--interfaces", metavar="FILE",
                   help="rulecheck-interfaces-v1 JSON: which addresses are routed via which interface. Needed to "
                        "analyse interface matches (-i/-o, iifname/oifname); without it those rules stay unknown")


def _add_html(p: argparse.ArgumentParser) -> None:
    p.add_argument("--html", metavar="FILE",
                   help="also write a self-contained HTML report to FILE (open it in a browser, attach it to a ticket)")


def _write_html(args, text: str) -> None:
    if getattr(args, "html", None):
        with open(args.html, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"HTML report written to {args.html}", file=sys.stderr)


def _load(path, args):
    ifaces = load_interfaces(args.interfaces) if getattr(args, "interfaces", None) else None
    return load_any(path, getattr(args, "input_format", "auto"), ifaces, getattr(args, "acl", None))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="rulecheck",
        description="Explain how a proposed firewall change affects connectivity.",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("compare", help="evaluate requirements against both configs, plus whole-space impact")
    c.add_argument("--current", required=True, help="current config (rulecheck-v1 JSON)")
    c.add_argument("--proposed", required=True, help="proposed config (rulecheck-v1 JSON)")
    c.add_argument("--requirements", required=True, help="requirements (rulecheck-requirements-v1 JSON)")
    c.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    _add_html(c)
    _add_input_format(c)
    _add_verify(c, "every requirement")
    c.add_argument("--fail-on-change", action="store_true",
                   help="exit 1 if any requirement changes, is unknown, violates its expectation, "
                        "or disagrees with the lab")

    d = sub.add_parser("diff", help="list every region of traffic whose decision changes")
    d.add_argument("--current", required=True)
    d.add_argument("--proposed", required=True)
    d.add_argument("--requirements", help="optional: mark which changes your requirements cover")
    _add_input_format(d)
    _add_verify(d, "one example flow from each changed region")
    d.add_argument("--json", action="store_true")
    _add_html(d)

    a = sub.add_parser("analyze", help="find shadowed, redundant and overlapping rules in one config")
    a.add_argument("--config", required=True)
    a.add_argument("--json", action="store_true")
    _add_html(a)
    _add_input_format(a)
    a.add_argument("--fail-on-shadow", action="store_true", help="exit 1 if any rule is SHADOWED or unknown")

    e = sub.add_parser("export", help="write the config as a Cisco IOS ACL, nftables or iptables ruleset")
    e.add_argument("--config", required=True)
    e.add_argument("--format", required=True, choices=["cisco-ios", "nft", "iptables", "ip6tables"])
    _add_input_format(e)

    i = sub.add_parser("init-requirements",
                       help="write a starter requirements file from a config (one per allow rule, plus a must-stay-blocked sample)")
    i.add_argument("--config", help="the config to read (current, known-good rules)")
    i.add_argument("--template", default="basic", help="basic (default), hardened or essentials; see --list-templates")
    i.add_argument("--list-templates", action="store_true", help="list the built-in templates and exit")
    i.add_argument("--output", "-o", metavar="FILE", help="write the requirements to FILE instead of standard output")
    _add_input_format(i)

    k = sub.add_parser("check-compile",
                       help="check that a compiled ruleset (nft/iptables) implements its intent exactly")
    k.add_argument("--intent", required=True, help="intended policy (Aerleon YAML or RuleCheck JSON)")
    k.add_argument("--compiled", required=True, help="generated ruleset (nft or iptables-save/-A lines)")
    k.add_argument("--verify", action="store_true",
                   help="load the compiled file unmodified into the namespace lab and replay one example "
                        "flow per mismatch (needs root)")
    k.add_argument("--json", action="store_true")
    _add_interfaces(k)

    w = sub.add_parser("web", help="open a local web page that shows the diff between two configs")
    w.add_argument("--host", default="127.0.0.1", help="address to listen on (default 127.0.0.1: this computer only)")
    w.add_argument("--port", type=int, default=8765, help="port (default 8765; 0 picks a free one)")
    w.add_argument("--demo", metavar="NAME", help="preload and check a built-in example: safe, review, office, datacenter, firewalld, ufw, cisco, asa, juniper, panos, nat, dualstack")
    w.add_argument("--no-browser", action="store_true", help="do not open the page in a browser")

    args = p.parse_args(argv)
    if getattr(args, "verify", False) and sys.platform == "win32":
        from .wsl import WslUnavailable, delegate
        try:
            rc = delegate(list(sys.argv[1:] if argv is None else argv))
        except WslUnavailable as e:
            print(f"error: --verify unavailable: {e}", file=sys.stderr)
            return 2
        if rc is not None:
            return rc
    try:
        return {"compare": _compare, "diff": _diff, "analyze": _analyze, "export": _export,
                "check-compile": _check_compile, "web": _web,
                "init-requirements": _init_requirements}[args.cmd](args)
    except (RequirementsError, ConfigError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except _LabError as e:
        print(f"error: --verify unavailable: {e}", file=sys.stderr)
        return 2


class _LabError(Exception):
    pass


def _unsupported(cur, new):
    from .unsupported import unsupported_lines
    return unsupported_lines(cur, "current") + unsupported_lines(new, "proposed")


def _print_unsupported(items) -> None:
    from .unsupported import render_unsupported
    if items:
        print(render_unsupported(items))
        print()


def _compare(args) -> int:
    from .analyze import diff
    reqs = load_requirements(args.requirements)
    cur, new = _load(args.current, args), _load(args.proposed, args)
    results = compare(cur, new, reqs)
    if args.verify:
        from .engine import verify
        from .lab import LabUnavailable
        try:
            verify(cur, new, results, _engines(args.engine))
        except LabUnavailable as e:
            raise _LabError(str(e)) from e
    groups, err = diff(cur, new)
    from .verdict import verdict_for_compare
    verdict = verdict_for_compare(cur, new, results, groups, err, reqs)
    if args.json or args.html:
        data = json.loads(render_json(cur, new, results))
        data["verdict"] = verdict.to_dict()
        data["unsupported_lines"] = [u.to_dict() for u in _unsupported(cur, new)]
        data["impact"] = _diff_json(groups, err, reqs)
        from .html import render_compare
        _write_html(args, render_compare(data))
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        print(verdict.render_text())
        print()
        _print_unsupported(_unsupported(cur, new))
        print(render_text(cur, new, results))
        print()
        print(render_diff(groups, err, reqs))
    if args.fail_on_change and any(
        r.change not in ("unchanged", "unchanged (different rule)") or r.expectation == "VIOLATED"
        or any(k.verdict == "DISAGREES" for k in r.lab)
        for r in results
    ):
        return 1
    return 2 if (cur.error or new.error) else 0


def _diff_json(groups, err, reqs=None, checks=None):
    from .report import _flow_in
    return {"error": err, "groups": [{
        "kind": g.kind, "current": g.current, "proposed": g.proposed,
        "regions": [{"src": list(b[0]), "dst": list(b[1]), "ports": list(b[2])} for b in g.boxes],
        "description": g.describe(limit=50), "example": dict(zip(("src", "dst", "protocol", "port"), g.example())),
        "covered_by": None if reqs is None else [r.id for r in reqs if _flow_in(g, r)],
        "lab": [vars(k) for k in (checks or {}).get(i, [])],
    } for i, g in enumerate(groups)]}


def _diff(args) -> int:
    from .analyze import diff
    cur, new = _load(args.current, args), _load(args.proposed, args)
    reqs = load_requirements(args.requirements) if args.requirements else None
    groups, err = diff(cur, new)
    checks = {}
    if args.verify and groups:
        checks = verify_examples(cur, new, groups, _engines(args.engine))
    from .verdict import verdict_for_diff
    verdict = verdict_for_diff(cur, new, groups, err, reqs)
    if args.html:
        from .html import render_diff as html_diff
        data = _diff_json(groups, err, reqs, checks)
        data["verdict"] = verdict.to_dict()
        _write_html(args, html_diff(data, cur.path, new.path))
    if args.json:
        data = _diff_json(groups, err, reqs, checks)
        data["verdict"] = verdict.to_dict()
        data["unsupported_lines"] = [u.to_dict() for u in _unsupported(cur, new)]
        print(json.dumps(data, indent=2))
    else:
        print(verdict.render_text())
        print()
        _print_unsupported(_unsupported(cur, new))
        print(render_diff(groups, err, reqs, checks))
    return 2 if err else 0


def verify_examples(cur, new, groups, engines):
    """Lab-check one example flow per changed region. Returns {group index: [LabCheck]}."""
    from .engine import compare as cmp, verify
    from .lab import LabUnavailable
    reqs = []
    for i, g in enumerate(groups):
        s, d, proto, port = g.example()
        reqs.append(flow_requirement(f"region-{i + 1}", s, d, proto, port, i + 1))
    results = cmp(cur, new, reqs)
    try:
        verify(cur, new, results, engines)
    except LabUnavailable as e:
        raise _LabError(str(e)) from e
    return {i: r.lab for i, r in enumerate(results)}


def _analyze(args) -> int:
    from .analyze import lint
    cfg = _load(args.config, args)
    from .nat import nat_findings
    from .verdict import plain_english_finding
    part, findings = lint(cfg)
    natf = nat_findings(cfg)
    data = {"config": cfg.path, "error": part.error, "rules": [
        {"id": f.rule.id, "position": f.rule.position, "status": f.status,
         "taken_by": f.taken_by, "detail": f.detail, "plain": plain_english_finding(f)} for f in findings],
        "nat": [{"id": r.id, "dnat": ids, "detail": why} for r, ids, why in natf]}
    if args.html:
        from .html import render_analyze
        _write_html(args, render_analyze(data))
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        print(render_lint(cfg, part, findings))
        for r, ids, why in natf:
            print(f"  NAT: #{r.position} {r.id} {why}")
    if part.error:
        return 2  # the file could not be analysed at all
    if args.fail_on_shadow and (any(f.status in ("SHADOWED", "EMPTY", "not analysed") for f in findings)
                                or any(why.startswith("never") for _, _, why in natf)):
        return 1
    return 0


def _init_requirements(args) -> int:
    from .initreq import TEMPLATES, TemplateError, build_requirements
    if args.list_templates:
        for name, text in TEMPLATES.items():
            print(f"{name:<11} {text}")
        return 0
    if not args.config:
        print("error: --config is required (or use --list-templates)", file=sys.stderr)
        return 2
    try:
        data, notes = build_requirements(_load(args.config, args), args.template)
    except TemplateError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    text = json.dumps(data, indent=2) + "\n"
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"{len(data['requirements'])} requirements written to {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    for n in notes:
        print(f"note: {n}", file=sys.stderr)
    return 0


def _web(args) -> int:
    from .web import serve
    return serve(args.host, args.port, not args.no_browser, args.demo)


def _export(args) -> int:
    from .export import ExportError, export
    try:
        sys.stdout.write(export(_load(args.config, args), args.format))
    except ExportError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


def _check_compile(args) -> int:
    from .analyze import diff, lint
    intent, comp = _load(args.intent, args), _load(args.compiled, args)
    lines = [f"Compile check",
             f"  intent  : {intent.path} ({intent.source_format}, "
             f"{'UNUSABLE: ' + intent.error if intent.error else str(len(intent.rules)) + ' rules'})",
             f"  compiled: {comp.path} ({comp.source_format}, "
             f"{'UNUSABLE: ' + comp.error if comp.error else str(len(comp.rules)) + ' rules'})"]
    groups, err = diff(intent, comp)
    native = []
    iface_rules = [r.id for r in comp.rules if r.interfaces]
    if args.verify and groups and iface_rules:
        lines.append(f"  lab: not run; the compiled ruleset matches interfaces ({', '.join(iface_rules[:3])}), "
                     "which the namespace lab cannot reproduce on an unmodified file")
    elif args.verify and groups and comp.source_format in ("nft", "iptables-save", "ip6tables-save"):
        from .lab import Lab, LabUnavailable
        engine = "nft" if comp.source_format == "nft" else "iptables"
        try:
            with Lab(engine, connect_timeout=1.0) as lab:
                lab.load_raw(open(args.compiled).read())
                for i, g in enumerate(groups):
                    s, d, proto, port = g.example()
                    r = flow_requirement(f"region-{i + 1}", s, d, proto, port, i + 1)
                    native.append(lab.probe(r))
        except LabUnavailable as e:
            raise _LabError(str(e)) from e
    if err:
        lines.append(f"  RESULT: UNKNOWN ({err})")
        status = 2
    elif not groups:
        lines.append("  RESULT: PASS - the compiled ruleset decides every modelled flow exactly as the intent")
        status = 0
    else:
        unknown = all(g.kind == "UNKNOWN" for g in groups)
        lines.append(f"  RESULT: {'UNKNOWN' if unknown else 'FAIL'} - {len(groups)} region group(s) decided "
                     "differently")
        status = 2 if unknown else 1
        for i, g in enumerate(groups):
            lines.append(f"  [{g.kind} by the compiled ruleset] intent: {g.current}; compiled: {g.proposed}")
            for dsc in g.describe():
                lines.append(f"      {dsc}")
            s, d, proto, port = g.example()
            lines.append(f"      example: {s} -> {d} {proto}/{port}")
            if native:
                lr = native[i]
                if lr.outcome == "not-tested":
                    obs = f"not tested ({lr.detail})"
                elif lr.request_forwarded:
                    obs = "first packet FORWARDED"
                    if lr.outcome != "allow":
                        obs += " (connection did not complete: the compiled ruleset has no return-traffic rule)"
                else:
                    obs = "first packet DROPPED"
                agrees = (lr.request_forwarded == (g.kind == "NOW ALLOWED")) if lr.outcome != "not-tested" else None
                tail = "" if agrees is None else ("; confirms the mismatch" if agrees else "; DOES NOT confirm")
                lines.append(f"      lab (compiled file loaded unmodified): {obs}{tail}")
    for note in intent.notes or []:
        if note.startswith("WARNING"):
            lines.append(f"  intent {note}")
    _, findings = lint(intent)
    odd = [f for f in findings if f.status in ("EMPTY", "SHADOWED")]
    for f in odd:
        lines.append(f"  intent note: {f.rule.id} is {f.status}: {f.detail}")
    if args.json:
        print(json.dumps({"status": ["pass", "fail", "unknown"][status], "groups": _diff_json(groups, err)["groups"],
                          "native_lab": [vars(x) for x in native],
                          "intent_notes": [{"rule": f.rule.id, "status": f.status} for f in odd]}, indent=2))
    else:
        print("\n".join(lines))
    return status
