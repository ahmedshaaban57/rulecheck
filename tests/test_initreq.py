import json
from pathlib import Path

import pytest

from rulecheck.cli import main
from rulecheck.config import load_requirements
from rulecheck.engine import compare
from rulecheck.importers import load_any
from rulecheck.initreq import TEMPLATES, TemplateError, build_requirements

FIX = Path(__file__).resolve().parent.parent / "fixtures"
CONFIGS = ["office/current.json", "dualstack/current.json", "nat/current.json", "cisco/current.cfg",
           "asa/current.cfg", "juniper/current.conf", "datacenter/current.rules"]


@pytest.mark.parametrize("rel", CONFIGS)
@pytest.mark.parametrize("template", sorted(TEMPLATES))
def test_generated_requirements_are_valid_and_pass_on_their_own_config(rel, template, tmp_path):
    cfg = load_any(str(FIX / rel))
    data, _ = build_requirements(cfg, template)
    assert data["format"] == "rulecheck-requirements-v1" and data["requirements"]
    p = tmp_path / "r.json"
    p.write_text(json.dumps(data))
    reqs = load_requirements(str(p))  # parses strictly: unknown keys would raise
    assert all(r.unsupported is None for r in reqs)
    assert {r.expect for r in reqs} <= {"allow", "deny"}
    results = compare(cfg, cfg, reqs)
    assert all(c.expectation == "met" for c in results), [c.req.id for c in results if c.expectation != "met"]


def test_one_requirement_per_allow_rule_and_one_default_deny_sample():
    cfg = load_any(str(FIX / "office/current.json"))
    data, notes = build_requirements(cfg)
    ids = [r["id"] for r in data["requirements"]]
    allows = [r for r in cfg.rules if r.action == "allow"]
    assert [i for i in ids if i.startswith("keep-")] == [f"keep-{r.id}" for r in allows]
    deny = [r for r in data["requirements"] if r["expect"] == "deny"]
    assert len(deny) == 1 and deny[0]["id"] == "default-deny-stays"
    assert "HTTPS (TCP 443)" in data["requirements"][0]["description"]
    assert notes == []


def test_hardened_adds_blocked_risky_ports():
    cfg = load_any(str(FIX / "office/current.json"))
    basic, _ = build_requirements(cfg, "basic")
    hard, _ = build_requirements(cfg, "hardened")
    assert len(hard["requirements"]) > len(basic["requirements"])
    assert any("RDP" in r["description"] for r in hard["requirements"])


def test_unsupported_and_shadowed_rules_are_skipped_with_notes():
    cfg = load_any(str(FIX / "datacenter/current.rules"))
    data, notes = build_requirements(cfg)
    assert not any(r["id"] == "keep-oob-ssh" for r in data["requirements"])
    assert any("oob-ssh" in n and "skipped" in n for n in notes)


def test_unknown_template_and_unusable_config():
    cfg = load_any(str(FIX / "office/current.json"))
    with pytest.raises(TemplateError):
        build_requirements(cfg, "nope")


def test_cli_list_templates_and_output_file(tmp_path, capsys):
    assert main(["init-requirements", "--list-templates"]) == 0
    out = capsys.readouterr().out
    assert all(name in out for name in TEMPLATES)
    dest = tmp_path / "req.json"
    assert main(["init-requirements", "--config", str(FIX / "cisco/current.cfg"), "-o", str(dest)]) == 0
    assert json.loads(dest.read_text())["format"] == "rulecheck-requirements-v1"
    # the file works as input to compare against the same config: nothing changes
    cur = str(FIX / "cisco/current.cfg")
    assert main(["compare", "--current", cur, "--proposed", cur, "--requirements", str(dest)]) == 0
    assert capsys.readouterr().out.count("VERDICT: SAFE") == 1


def test_cli_stdout_and_errors(capsys):
    assert main(["init-requirements", "--config", str(FIX / "office/current.json")]) == 0
    assert json.loads(capsys.readouterr().out)["requirements"]
    assert main(["init-requirements", "--config", str(FIX / "office/current.json"), "--template", "x"]) == 2
    assert main(["init-requirements"]) == 2
