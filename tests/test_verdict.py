import json
from pathlib import Path

from rulecheck.analyze import diff, lint
from rulecheck.cli import main
from rulecheck.config import config_from_data, load_config, load_requirements, parse_requirement
from rulecheck.engine import compare
from rulecheck.verdict import (plain_english, plain_english_finding, service_label, services_text, verdict_for_compare,
                            verdict_for_diff)

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "office"


def cfg(rules, zones=None, **extra):
    return config_from_data({"format": "rulecheck-v1", "zones": zones or {"a": ["10.1.0.0/24"], "b": ["10.2.0.0/24"]},
                             "rules": rules, **extra})


def rule(rid, action, src="a", dst="b", ports=(443,), proto="tcp", **extra):
    return {"id": rid, "action": action, "src": src, "dst": dst, "protocol": proto, "ports": ports if ports == "any" else list(ports), **extra}


def req(rid, src, dst, port, expect=None, proto="tcp"):
    d = {"id": rid, "src": src, "dst": dst, "protocol": proto, "port": port}
    if expect:
        d["expect"] = expect
    return parse_requirement(d, 1)


def run(cur, new, reqs):
    results = compare(cur, new, reqs)
    groups, err = diff(cur, new)
    return verdict_for_compare(cur, new, results, groups, err, reqs)


def test_safe_when_nothing_changes():
    c = cfg([rule("r", "allow")])
    v = run(c, cfg([rule("r", "allow")]), [req("x", "10.1.0.5", "10.2.0.5", 443, "allow")])
    assert v.level == "safe" and v.counts["traffic_changes"] == 0
    assert v.headline == "Safe: no requirement breaks and no other traffic changes"


def test_safe_without_requirements_when_no_changes():
    c = cfg([rule("r", "allow")])
    assert verdict_for_diff(c, cfg([rule("r2", "allow")]), *diff(c, cfg([rule("r2", "allow")]))).level == "safe"


def test_unsafe_when_requirement_violated_with_plain_cause():
    cur = cfg([rule("allow-https", "allow")])
    new = cfg([rule("block-all", "deny", ports=(443,)), rule("allow-https", "allow")])
    v = run(cur, new, [req("web", "10.1.0.5", "10.2.0.5", 443, "allow")])
    assert v.level == "unsafe" and v.counts["requirements_violated"] == 1
    text = v.explanations[0].render()
    assert "HTTPS (TCP 443)" in text
    assert "new rule #1 block-all in the proposed config blocks it before the old allow rule" in text


def test_unsafe_when_deny_requirement_now_allowed():
    cur = cfg([rule("r", "allow", ports=(80,))])
    new = cfg([rule("r", "allow", ports=(80, 22))])
    v = run(cur, new, [req("no-ssh", "10.1.0.5", "10.2.0.5", 22, "deny")])
    assert v.level == "unsafe"
    assert "SSH (TCP 22)" in v.explanations[0].text


def test_review_when_change_not_covered():
    cur = cfg([rule("r", "allow", ports=(443,))])
    new = cfg([rule("r", "allow", ports=(443, 80))])
    v = run(cur, new, [req("web", "10.1.0.5", "10.2.0.5", 443, "allow")])
    assert v.level == "review" and v.counts["unexplained_changes"] == 1
    assert "HTTP (TCP 80)" in v.explanations[0].text and "newly be able" in v.explanations[0].text


def test_review_when_no_requirements_and_changes():
    cur, new = cfg([rule("r", "allow")]), cfg([rule("r", "deny")])
    v = verdict_for_diff(cur, new, *diff(cur, new))
    assert v.level == "review" and "no requirements were given" in v.headline


def test_review_when_single_flow_requirement_only_partly_covers_region():
    # the requirement names one host; the change opens the whole /24: not "explicitly expected"
    cur = cfg([rule("r", "allow", ports=(443,))])
    new = cfg([rule("r", "allow", ports=(443,)), rule("n", "allow", ports=(8080,))])
    v = run(cur, new, [req("one", "10.1.0.5", "10.2.0.5", 8080, "allow")])
    assert v.level == "review"


def test_safe_when_every_change_is_one_exact_flow_the_requirement_expects():
    cur = cfg([rule("r", "allow", ports=(443,))], zones={})
    new = cfg([rule("r", "allow", ports=(443,)), rule("n", "allow", src="10.1.0.5/32", dst="10.2.0.5/32",
                                                        ports=(8080,))], zones={})
    v = run(cur, new, [req("one", "10.1.0.5", "10.2.0.5", 8080, "allow")])
    assert v.level == "safe" and v.counts["expected_changes"] == 1
    assert "1 traffic change, expected by your requirements" in v.headline


def test_review_when_requirement_unknown_never_safe():
    c = cfg([rule("r", "allow")])
    v = run(c, cfg([rule("r", "allow")]), [parse_requirement({"id": "e", "src": "10.1.0.5", "dst": "10.2.0.5",
                                                              "protocol": "esp", "expect": "allow"}, 1)])
    assert v.level == "review" and v.counts["requirements_unknown"] == 1


def test_review_when_reachable_unsupported_rule_same_in_both_configs():
    bad = {"id": "weird", "action": "allow", "src": "a", "dst": "b", "protocol": "tcp", "ports": [443], "bogus": 1}
    c1 = cfg([bad, rule("r", "allow", ports=(80,))])
    c2 = cfg([bad, rule("r", "allow", ports=(80,))])
    v = verdict_for_diff(c1, c2, *diff(c1, c2))
    assert v.level == "review" and v.counts["unsupported_rules_reached"] == 2


def test_shadowed_unsupported_rule_does_not_force_review():
    shadow = rule("all", "allow", src="any", dst="any", ports="any", proto="any")
    bad = {"id": "weird", "action": "allow", "src": "a", "dst": "b", "protocol": "tcp", "ports": [443], "bogus": 1}
    c = cfg([shadow, bad])
    assert verdict_for_diff(c, c, *diff(c, c)).level == "safe"


def test_unusable_config_is_review_not_safe():
    bad = config_from_data({"format": "nope"})
    good = cfg([rule("r", "allow")])
    v = verdict_for_diff(good, bad, *diff(good, bad))
    assert v.level == "review" and "could not be compared" in v.headline


def test_one_family_only_is_stated_in_safe_headline():
    c = cfg([rule("r", "allow")], families=["ipv4"])
    v = verdict_for_diff(c, c, *diff(c, c))
    assert v.level == "safe" and "ipv4 only" in v.headline


def test_service_labels():
    assert service_label("tcp", 443) == "HTTPS (TCP 443)"
    assert service_label("udp", 53) == "DNS (UDP 53)"
    assert service_label("tcp", 3389) == "RDP (TCP 3389)"
    assert service_label("tcp", 22) == "SSH (TCP 22)"
    assert service_label("tcp", 31337) == "TCP port 31337"
    assert services_text(8000, 8443) == "TCP ports 8000-8443"
    assert services_text(1, 65535) == "any TCP port"


def test_plain_english_group():
    cur = load_config(FIX / "current.json")
    new = load_config(FIX / "proposed.json")
    groups, _ = diff(cur, new)
    s = plain_english(groups[0], cur, new)
    assert s.startswith('The "staff" network (10.10.0.0/24) will no longer reach the "accounting" network')
    assert "HTTPS (TCP 443)" in s
    assert "new rule #1 deny-any-accounting in the proposed config blocks it before the old allow rule" in s


def test_plain_english_finding():
    c = cfg([rule("first", "deny", ports="any"), rule("second", "allow", ports=(443,))])
    _, findings = lint(c)
    sh = next(f for f in findings if f.rule.id == "second")
    s = plain_english_finding(sh)
    assert "Rule #2 second never takes effect" in s and "first" in s


def test_office_fixture_verdict_and_json(capsys):
    args = ["compare", "--current", str(FIX / "current.json"), "--proposed", str(FIX / "proposed.json"),
            "--requirements", str(FIX / "requirements.json")]
    assert main(args) == 0  # exit codes unchanged
    out = capsys.readouterr().out
    assert out.startswith("VERDICT: UNSAFE")
    assert "Network change simulation" in out
    assert main(args + ["--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["verdict"]["level"] == "unsafe"
    assert data["verdict"]["counts"]["requirements_violated"] == 1
    assert data["verdict"]["explanations"][0]["kind"] == "violation"


def test_diff_text_and_json(capsys):
    args = ["diff", "--current", str(FIX / "current.json"), "--proposed", str(FIX / "proposed.json")]
    assert main(args) == 0
    assert capsys.readouterr().out.startswith("VERDICT: REVIEW")
    assert main(args + ["--requirements", str(FIX / "requirements.json"), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["verdict"]["level"] == "unsafe"


def test_fail_on_change_still_exit_1(capsys):
    assert main(["compare", "--current", str(FIX / "current.json"), "--proposed", str(FIX / "proposed.json"),
                 "--requirements", str(FIX / "requirements.json"), "--fail-on-change"]) == 1
