"""firewalld port forwarding (forward-port, DNAT): import and predictions against REA capture 34 of the
real kernel (study/scenarios/firewalld_dnat.sh, docs/evidence/FINDINGS.md F20)."""

import json
from pathlib import Path

from rulecheck.analyze import diff
from rulecheck.config import flow_requirement, load_requirements
from rulecheck.engine import compare, evaluate
from rulecheck.importers import load_any, load_interfaces

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "fixtures" / "firewalld-dnat"
STUDY = ROOT / "study" / "firewalld"
EVIDENCE = ROOT / "docs" / "evidence" / "rea" / "34-firewalld-dnat-capture.json"
IFACES = load_interfaces(str(FIX / "interfaces.json"))


def _load(path):
    return load_any(str(path), "auto", IFACES)


def _observed() -> dict[str, dict[str, str]]:
    """{scenario letter: {"dst:port": outcome}} from the terminal output REA captured."""
    d = json.loads(EVIDENCE.read_text())
    assert d["isError"] is False and d["meta"]["server"] == "rea"
    nr = d["structuredContent"]["normalized_result"]
    assert nr["exit"]["code"] == 0
    text = "".join(f["data"] for f in nr["frames"]).replace("\r", "")
    out, cur = {}, None
    for line in text.splitlines():
        if line.startswith("== scenario "):
            cur = line.split()[2].rstrip(":")
            out[cur] = {}
        elif line.startswith("probe ") and cur:
            flow, result = line.split(" = ", 1)
            out[cur][flow.split(" -> ")[1]] = result
    return out


def _outcome(observed: str) -> str:
    return "allow" if observed == "CONNECTED" else "deny"


def test_capture_shows_what_the_model_must_reproduce():
    o = _observed()
    assert o["A"] == {"10.10.0.1:8443": "CONNECTED", "10.30.0.10:443": "ERROR 113 (No route to host)",
                      "10.30.0.10:8443": "CONNECTED"}
    assert o["B"]["10.10.0.1:8443"] == "CONNECTED" and o["B"]["10.30.0.10:443"].startswith("TIMEOUT")
    assert o["C"]["10.10.0.1:8443"].startswith("ERROR 113") and o["D"]["10.10.0.1:8443"] == "CONNECTED"


def test_forward_port_imports_as_dnat_per_zone_interface():
    cfg = _load(STUDY / "dnat-a.nft")
    assert cfg.error is None and all(r.unsupported is None for r in cfg.rules)
    assert all(n.unsupported is None for n in cfg.dnat + cfg.snat)
    first = cfg.rules[0]
    assert first.dnat_only and first.action == "allow" and first.id == "filter_FORWARD: ct status dnat accept"
    # zone public on fs, and the default zone (public) for interfaces that belong to no zone
    assert [n.match.raw.get("in_interface") or n.match.raw.get("in_interface_except") for n in cfg.dnat] == [
        ["fs"], ["fd", "fs"]]
    assert all(str(n.to) == "10.30.0.10" and n.to_port == 443 for n in cfg.dnat)


def test_predictions_match_the_kernel_in_every_scenario():
    o = _observed()
    for letter in "ABD":
        cfg = _load(STUDY / f"dnat-{letter.lower()}.nft")
        for flow, seen in o[letter].items():
            dst, port = flow.split(":")
            d = evaluate(cfg, flow_requirement(flow, "10.10.0.25", dst, "tcp", int(port)))
            assert d.outcome == _outcome(seen), (letter, flow, d.reason)
    # C: the client is outside the rich rule's source, so nothing is translated; the kernel then delivers
    # the packet to the firewall itself (INPUT, rejected), which the forward-only model does not decide
    c = evaluate(_load(STUDY / "dnat-c.nft"), flow_requirement("c", "10.10.0.25", "10.10.0.1", "tcp", 8443))
    assert c.dnat is None


def test_forwarded_flow_passes_a_policy_drop_for_its_translated_destination():
    """B: ct status dnat accept is the forward chain's first rule, before every zone and policy chain."""
    cfg = _load(STUDY / "dnat-b.nft")
    via = evaluate(cfg, flow_requirement("v", "10.10.0.25", "10.10.0.1", "tcp", 8443))
    direct = evaluate(cfg, flow_requirement("d", "10.10.0.25", "10.30.0.10", "tcp", 443))
    assert via.rule.dnat_only and direct.rule.id == "filter_FWD_policy_pub2int_deny"


def test_compare_flags_transit_traffic_caught_by_the_forward_port():
    reqs = load_requirements(str(FIX / "requirements.json"))
    res = {r.req.id: r for r in compare(_load(FIX / "current.nft"), _load(FIX / "proposed.nft"), reqs)}
    t = res["client-transit-8443"]
    assert t.change == "NOW ALLOWED" and t.expectation == "VIOLATED" and t.proposed.dnat is not None
    assert res["client-direct-https"].proposed.outcome == "deny"
    assert res["upper-half-portforward"].current.outcome == res["upper-half-portforward"].proposed.outcome == "allow"
    groups, err = diff(_load(FIX / "current.nft"), _load(FIX / "proposed.nft"))
    assert err is None and groups and all(g.kind == "NOW ALLOWED" for g in groups)


from test_lab import needs_lab  # noqa: E402


@needs_lab
def test_lab_agrees_with_the_model_on_both_engines():
    """RuleCheck's own compile of the imported rules (ct status dnat / --ctstate DNAT, quoted interface names in
    rule ids) loaded into isolated namespaces."""
    from rulecheck.engine import verify
    cur, new = _load(FIX / "current.nft"), _load(FIX / "proposed.nft")
    results = compare(cur, new, load_requirements(str(FIX / "requirements.json")))
    verify(cur, new, results, engines=("nft", "iptables"), connect_timeout=0.7)
    checks = [k for c in results for k in c.lab]
    assert checks and all(k.verdict == "agrees" for k in checks), [(k.verdict, k.detail) for k in checks]
