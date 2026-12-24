"""Rulesets a real Docker 29 wrote, with what real connections did (docs/evidence/docker-2026-12-24.md), and named sets."""

from pathlib import Path

import pytest

from rulecheck.analyze import diff
from rulecheck.check import run_check
from rulecheck.config import flow_requirement, parse_requirement
from rulecheck.engine import compare, evaluate
from rulecheck.importers import load_any, load_interfaces
from rulecheck.scope import outside_changes
from rulecheck.web import demo_payload

FIX = Path(__file__).resolve().parent.parent / "fixtures"
OUT, HOST, WEB, DB, API = "203.0.113.1", "203.0.113.10", "172.17.0.2", "172.18.0.2", "172.18.0.3"
REAL = [  # (from, to, port, did the connection work)
    (OUT, HOST, 8080, True), (OUT, HOST, 5432, True), (OUT, WEB, 80, False), (OUT, WEB, 443, False),
    (OUT, DB, 5432, False), (OUT, API, 80, False), (WEB, OUT, 443, True), (API, OUT, 80, True), (WEB, DB, 5432, False),
    (WEB, API, 80, False), (API, WEB, 80, False), (WEB, HOST, 5432, True), (API, HOST, 8080, True)]


@pytest.mark.parametrize("path", ["docker/proposed.rules", "docker-nft/proposed.nft"])
def test_every_real_connection_is_predicted(path):
    cfg = load_any(str(FIX / path), "auto", load_interfaces(str(FIX / "docker/interfaces.json")))
    assert not cfg.error and not [r for r in cfg.rules if r.unsupported]
    reqs = [parse_requirement({"id": f"{i}", "src": s, "dst": d, "port": p, "expect": "allow"}, i)
            for i, (s, d, p, _) in enumerate(REAL)]
    got = [c.expectation for c in compare(cfg, cfg, reqs)]
    assert got == ["met" if ok else "VIOLATED" for *_, ok in REAL]


def test_without_the_hosts_own_addresses_published_ports_are_unknown():
    cfg = load_any(str(FIX / "docker/proposed.rules"))
    assert evaluate(cfg, flow_requirement("q", OUT, HOST, "tcp", 8080)).outcome == "unknown"


@pytest.mark.parametrize("name", ["docker", "docker-nft"])
def test_example_finds_the_published_database(name):
    out = run_check(demo_payload(name))
    status = {r["id"]: r["status"] for r in out["requirements"]}
    assert out["verdict"]["level"] == "unsafe"
    assert status == {"web-from-internet": "met", "containers-out": "met", "db-isolated": "met", "db-not-public": "broken"}


NFT = """table inet f {{
	set web {{
		type ipv4_addr
		flags interval
		{extra}
		elements = {{ {elements} }}
	}}

	chain input {{
		type filter hook input priority filter; policy drop;
		{inp}
	}}

	chain fwd {{
		type filter hook forward priority filter; policy drop;
		ct state established,related accept
		ip daddr @web tcp dport 443 accept
	}}
}}
"""


def nft(tmp_path, elements, extra="", inp="", name="a.nft"):
    p = tmp_path / name
    p.write_text(NFT.format(elements=elements, extra=extra, inp=inp))
    return load_any(str(p))


def ask(cfg, dst):
    return evaluate(cfg, flow_requirement("q", "10.0.0.1", dst, "tcp", 443)).outcome


def test_named_set(tmp_path):
    c = nft(tmp_path, "10.1.0.0/24,\n   10.2.0.5, 10.3.0.1-10.3.0.9")
    assert [ask(c, d) for d in ("10.1.0.77", "10.2.0.5", "10.2.0.6", "10.3.0.9", "10.3.0.10")] == \
        ["allow", "allow", "deny", "allow", "deny"]


def test_set_filled_at_run_time_stays_unknown(tmp_path):
    assert ask(nft(tmp_path, "10.1.0.0/24", extra="timeout 1h"), "10.9.9.9") == "unknown"


def test_changed_set_is_a_traffic_change(tmp_path):
    a, b = nft(tmp_path, "10.1.0.0/24"), nft(tmp_path, "10.1.0.0/24, 10.2.0.5", name="b.nft")
    (g,), err = diff(a, b)
    assert err is None and g.kind == "NOW ALLOWED" and "10.2.0.5" in " ".join(g.describe())
    assert not outside_changes(a, b)


def test_set_used_by_the_input_chain_is_still_flagged(tmp_path):
    a = nft(tmp_path, "10.1.0.0/24", inp="ip saddr @web accept")
    b = nft(tmp_path, "10.1.0.0/24, 10.2.0.5", inp="ip saddr @web accept", name="b.nft")
    assert outside_changes(a, b)


@pytest.mark.parametrize("line,says", [
    ("permit", "does not start an nft rule"), ("icmp type { }", "empty { }"), ("tcp dport { 9-3 }", "runs backwards"),
    ("icmp dport 21 accept", "has no dport"), ("tcp dport -1 accept", "not a port"),
    ("ip daddr 10.0.0.9-10.0.0.3 accept", "runs backwards"), ("tcp dport 80 acce<pt", "not modelled")])
def test_line_nft_refuses_is_never_skipped(tmp_path, line, says):
    p = tmp_path / "x.nft"
    p.write_text("table inet f {\n\tchain fwd {\n\t\ttype filter hook forward priority filter; policy drop;\n"
                 f"\t\t{line}\n\t\ttcp dport 443 accept\n\t}}\n}}\n")
    assert says in load_any(str(p)).rules[0].unsupported


def test_the_hosts_own_address_is_never_answered_by_the_forward_chain(tmp_path):
    """INPUT decides it, so "blocked by FORWARD" must not count as blocked."""
    (tmp_path / "i.json").write_text('{"format": "rulecheck-interfaces-v1", "local": ["203.0.113.10"]}')
    (tmp_path / "a.rules").write_text("*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\nCOMMIT\n")
    c = load_any(str(tmp_path / "a.rules"), "auto", load_interfaces(str(tmp_path / "i.json")))
    ask = lambda dst: compare(c, c, [parse_requirement({"id": "q", "src": OUT, "dst": dst, "port": 22, "expect": "deny"}, 1)])[0]  # noqa: E731
    assert ask(HOST).expectation == "unknown" and "INPUT chain decides" in ask(HOST).proposed.reason
    assert ask("203.0.113.11").expectation == "met"
    assert ask("203.0.113.0/24").expectation == "unknown"
