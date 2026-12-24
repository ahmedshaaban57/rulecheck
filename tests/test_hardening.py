"""Regression tests for bugs found by the hard fuzz suite (phase 4). Inline inputs only."""
import json
from pathlib import Path

import pytest

from rulecheck.cli import main

NS = {"format": "rulecheck-v1", "name": "t", "zones": {"a": ["10.0.0.0/24"], "b": ["10.0.1.0/24"]},
      "rules": [{"id": "r", "src": "a", "dst": "b", "proto": "tcp", "dport": 80, "action": "allow"}]}
REQ = {"format": "rulecheck-requirements-v1", "requirements": []}


def _w(tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data if isinstance(data, bytes) else data.encode())
    return str(p)


# ---- B1: non-UTF-8 input ----

def test_b1_non_utf8_config_is_exit2(tmp_path, capsys):
    cfg = _w(tmp_path, "c.txt", b"*filter\n\xbe\n")
    assert main(["analyze", "--config", cfg, "--input-format", "iptables-save"]) == 2
    err = capsys.readouterr()
    msg = err.out + err.err
    assert "is not a text file" in msg and "0xbe at offset 8" in msg and "Traceback" not in msg


def test_b1_non_utf8_every_format(tmp_path, capsys):
    cfg = _w(tmp_path, "c.txt", b"\xff\xff\xfe\x00\x80")
    for fmt in ["nft", "rulecheck", "aerleon", "cisco-ios", "cisco-asa", "junos", "panos", "auto"]:
        assert main(["analyze", "--config", cfg, "--input-format", fmt]) == 2, fmt
        assert "not a text file" in (lambda c: c.out + c.err)(capsys.readouterr()), fmt


def test_b1_bom_and_utf16_accepted(tmp_path):
    j = json.dumps(NS)
    for name, data in [("bom.json", b"\xef\xbb\xbf" + j.encode()), ("u16.json", j.encode("utf-16"))]:
        cfg = _w(tmp_path, name, data)
        assert main(["analyze", "--config", cfg]) == 0, name


def test_b1_requirements_and_interfaces_non_utf8(tmp_path, capsys):
    cfg = _w(tmp_path, "c.json", json.dumps(NS))
    req = _w(tmp_path, "r.json", b"\x80\x81")
    assert main(["compare", "--current", cfg, "--proposed", cfg, "--requirements", req]) == 2
    assert "not a text file" in capsys.readouterr().err
    ifc = _w(tmp_path, "i.json", b"\x80\x81")
    assert main(["analyze", "--config", cfg, "--interfaces", ifc]) == 2
    assert "not a text file" in capsys.readouterr().err


def test_b1_aerleon_definitions_non_utf8(tmp_path, capsys):
    (tmp_path / "def").mkdir()
    (tmp_path / "pol").mkdir()
    (tmp_path / "def" / "x.yaml").write_bytes(b"\xff\xff")
    pol = _w(tmp_path / "pol", "p.yaml", "filters: []\n")
    assert main(["analyze", "--config", pol, "--input-format", "aerleon"]) == 2
    assert "not a text file" in (lambda c: c.out + c.err)(capsys.readouterr())


# ---- B2: Aerleon YAML errors ----

DEFS = ("networks:\n  A:\n    values:\n      - address: 10.0.0.0/24\n  B:\n    values:\n      - address: 10.0.1.0/24\n"
        "services:\n  WEB:\n    - protocol: tcp\n      port: 80\n")
POL = ("filters:\n- header:\n    targets:\n      iptables: FORWARD DROP\n  terms:\n  - name: t1\n    source-address: A\n"
       "    destination-address: B\n    destination-port: WEB\n    protocol: tcp\n    action: accept\n")


def _aer(tmp_path, pol, defs=DEFS):
    (tmp_path / "def").mkdir(exist_ok=True)
    (tmp_path / "pol").mkdir(exist_ok=True)
    (tmp_path / "def" / "d.yaml").write_bytes(defs if isinstance(defs, bytes) else defs.encode())
    p = tmp_path / "pol" / "p.yaml"
    p.write_bytes(pol if isinstance(pol, bytes) else pol.encode())
    return str(p)


def _run_aer(capsys, pol):
    rc = main(["analyze", "--config", pol, "--input-format", "aerleon"])
    c = capsys.readouterr()
    assert "Traceback" not in c.out + c.err
    return rc, c.out + c.err


def test_b2_valid_still_works(tmp_path, capsys):
    rc, out = _run_aer(capsys, _aer(tmp_path, POL))
    assert rc == 0


def test_b2_yaml_syntax_error_has_line(tmp_path, capsys):
    rc, out = _run_aer(capsys, _aer(tmp_path, "filters:\n  - header: {targets\n  terms: [\n"))
    assert rc == 2 and "p.yaml:" in out and "not valid YAML" in out


def test_b2_yaml_in_definitions_error(tmp_path, capsys):
    rc, out = _run_aer(capsys, _aer(tmp_path, POL, "networks:\n  A: [\n"))
    assert rc == 2 and "d.yaml:" in out and "not valid YAML" in out


def test_b2_control_character(tmp_path, capsys):
    rc, out = _run_aer(capsys, _aer(tmp_path, b"filters: []\n\x07\n"))
    assert rc == 2 and "not valid YAML" in out and "p.yaml:2" in out


def test_b2_deep_nesting(tmp_path, capsys):
    rc, out = _run_aer(capsys, _aer(tmp_path, "filters: " + "[" * 5000 + "]" * 5000 + "\n"))
    assert rc == 2 and "nested too deeply" in out


def test_b2_wrong_structure(tmp_path, capsys):
    for pol, frag in [("- a\n- b\n", "policy must be a mapping"), ("just text\n", "policy must be a mapping"),
                      ("filters: 5\n", "'filters' must be a list"), ("filters:\n- x\n", "must be a mapping"),
                      ("filters:\n- header: x\n  terms: []\n", "header must be a mapping"),
                      ("filters:\n- header: {targets: {iptables: FORWARD}}\n  terms: [a]\n", "'terms' must be a list")]:
        rc, out = _run_aer(capsys, _aer(tmp_path, pol))
        assert rc == 2 and frag in out, (pol, out)


def test_b2_wrong_definitions_structure(tmp_path, capsys):
    for defs, frag in [("- a\n", "must be a mapping"), ("networks: [a]\n", "'networks' must be a mapping")]:
        rc, out = _run_aer(capsys, _aer(tmp_path, POL, defs))
        assert rc == 2 and frag in out, (defs, out)


def test_b2_malformed_network_makes_term_unsupported(tmp_path, capsys):
    for defs in ["networks:\n  A: 5\n  B: {values: [x]}\nservices: {WEB: [{protocol: tcp, port: 80}]}\n",
                 "networks:\n  A: {values: [{address: 1.5}]}\n  B: {values: [{address: 10.0.1.0/24}]}\n"
                 "services: {WEB: [{protocol: tcp, port: 80}]}\n",
                 DEFS.replace("  WEB:\n    - protocol: tcp\n      port: 80\n", "  WEB: 7\n")]:
        rc, out = _run_aer(capsys, _aer(tmp_path, POL, defs))
        assert rc == 0 and "1 unknown" in out, out


# ---- B3: iptables-save the kernel's tool refuses must not get a confident answer ----

IPT_OK = ("*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n"
          "-A FORWARD -s 10.0.0.0/24 -d 10.0.1.0/24 -p tcp -m tcp --dport 80 -m comment --comment web -j ACCEPT\n"
          "COMMIT\n")


def _ipt(tmp_path, capsys, text):
    capsys.readouterr()
    rc = main(["analyze", "--config", _w(tmp_path, "c.txt", text), "--input-format", "iptables-save"])
    o = capsys.readouterr()
    return rc, o.out + o.err


def test_b3_valid_file_is_clean(tmp_path, capsys):
    rc, out = _ipt(tmp_path, capsys, IPT_OK)
    assert rc == 0 and "unknown" not in out.lower().split("rules")[0]


def test_b3_structural_errors_exit2_with_line(tmp_path, capsys):
    cases = [(IPT_OK.replace("COMMIT\n", ""), ":5:", "no COMMIT"),
             ("-N x\n" + IPT_OK, ":1:", "before any *table"),
             (IPT_OK.replace("COMMIT\n", "COMMIT\nCOMMIT\n"), ":7:", "COMMIT without"),
             (IPT_OK.replace("*filter\n", "*filter\n*nat\n"), ":2:", "has no COMMIT before"),
             (IPT_OK.replace("*filter", "*bogus"), ":1:", "unknown table"),
             (IPT_OK.replace(":INPUT ACCEPT [0:0]", ":INPUT ACCEPT [0:x]"), ":2:", "must look like"),
             (IPT_OK.replace(":OUTPUT ACCEPT [0:0]", ":OUTPUT -"), ":4:", "must be ACCEPT or DROP"),
             (IPT_OK.replace(":OUTPUT ACCEPT [0:0]\n", ":OUTPUT ACCEPT [0:0]\nwhat is this\n"), ":5:", "not an iptables command"),
             (IPT_OK.replace("COMMIT\n", "-A\nCOMMIT\n"), ":6:", "requires an argument"),
             (IPT_OK.replace("-A FORWARD", "-A NOSUCH"), ":5:", "does not exist"),
             (IPT_OK.replace('web', '"web'), ":5:", "unbalanced quote")]
    for text, where, msg in cases:
        rc, out = _ipt(tmp_path, capsys, text)
        assert rc == 2 and where in out and msg in out and "Traceback" not in out, (text, out)


def _unknown(tmp_path, capsys, rule):
    rc, out = _ipt(tmp_path, capsys, IPT_OK.replace("COMMIT\n", rule + "\nCOMMIT\n"))
    return rc, out


def test_b3_bad_rule_options_make_the_rule_unsupported(tmp_path, capsys):
    bad = ["-A FORWARD -d 10.1.0.0/08 -j ACCEPT", "-A FORWARD -d 10.1.0.0/33 -j ACCEPT", "-A FORWARD -s 256.1.1.1 -j ACCEPT",
           "-A FORWARD -s 10.0.0.1 -s 10.0.0.2 -j ACCEPT", "-A FORWARD -d 10.1.0.0/ -j ACCEPT",
           "-A FORWARD -p udp -m tcp --dport 53 -j ACCEPT", "-A FORWARD -p tcp --dport 70000 -j ACCEPT",
           "-A FORWARD -p tcp --dport 90:80 -j ACCEPT", "-A FORWARD -p tcp --dport \u0663 -j ACCEPT",
           "-A FORWARD -p tcp --dports 80,81 -j ACCEPT", "-A FORWARD -p tcp -m comment --comment -j ACCEPT",
           "-A FORWARD -p tcp -m -j ACCEPT", "-A FORWARD -p icmp -m icmp -j ACCEPT",
           "-A FORWARD -p icmp -m icmp --icmp-type 12/NaN -j LOG", "-A FORWARD -p tcp ! ! -s 10.0.0.1 -j ACCEPT",
           "-A FORWARD -m conntrack --ctstate BOGUS -j ACCEPT", "-A FORWARD -m limit --limit fast -j LOG",
           "-A FORWARD -p tcp -j LOG --log-prefix a b c d", "-A FORWARD -[[[[ -j ACCEPT",
           "-A FORWARD -i " + "x" * 16 + " -j ACCEPT"]
    for rule in bad:
        rc, out = _unknown(tmp_path, capsys, rule)
        assert rc == 0 and "1 unknown" in out, (rule, out)


def test_b3_unread_chain_definite_error_is_exit2_unsure_is_note(tmp_path, capsys):
    rc, out = _unknown(tmp_path, capsys, "-A INPUT -s 10.0.0.1 -s 10.0.0.2 -j ACCEPT")
    assert rc == 2 and ":6:" in out and "refuses" in out
    rc, out = _unknown(tmp_path, capsys, "-A INPUT -s somehost.example -j ACCEPT")
    assert rc == 0


def test_b3_valid_variants_stay_clean(tmp_path, capsys):
    ok = ["-A FORWARD -p udp -m multiport --dports 53,123:130 -j ACCEPT", "-A FORWARD ! -s 10.9.0.0/16 -p tcp -j DROP",
          "-A FORWARD -m limit --limit 3/min --limit-burst 5 -j LOG --log-prefix \"x y \"",
          "-A FORWARD -p icmp -m icmp --icmp-type 3/4 -j ACCEPT",
          "-A FORWARD -m conntrack --ctstate NEW -j ACCEPT", "-A FORWARD -p tcp --dport 1024:65535 -j REJECT --reject-with tcp-reset"]
    for rule in ok:
        rc, out = _unknown(tmp_path, capsys, rule)
        assert rc == 0 and "unknown" not in out.lower().split("rules")[0], (rule, out)


def test_b3_nat_table_checks(tmp_path, capsys):
    base = IPT_OK.replace("COMMIT\n", "COMMIT\n*nat\n:PREROUTING ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n%s\nCOMMIT\n")
    from rulecheck.importers import load_any

    def nat_rules(rule):
        return load_any(_w(tmp_path, "n.txt", base % rule), "iptables-save").dnat

    assert nat_rules("-A PREROUTING -d 1.1.1.1 -p tcp --dport 80 -j DNAT --to-destination 10.0.0.9:80")[0].match.unsupported is None
    for rule in ["-A PREROUTING -d 1.1.1.1 -p tcp -j DNAT --to-destination 10.0.0.9:\u0663",
                 "-A PREROUTING -d 1.1.1.1 -p tcp -j DNAT --to-destination 10.0.0.9:99999",
                 "-A PREROUTING -d 1.1.1.1 -p tcp -j DNAT --to-destination 10.0.0.999:80"]:
        assert nat_rules(rule)[0].match.unsupported, rule
    rc, out = _ipt(tmp_path, capsys, base % "-A FORWARD -j ACCEPT")
    assert rc == 2 and "does not exist in table nat" in out


def test_b3_no_tracebacks_on_stray_lines(tmp_path, capsys):
    for text in [":\n", "*filter\n:\nCOMMIT\n", "-A\n", "-P\n", "*filter\n-A FORWARD -j\nCOMMIT\n", "-A FORWARD -j\n"]:
        rc, out = _ipt(tmp_path, capsys, text)
        assert rc in (0, 2) and "Traceback" not in out, (text, out)


# ---- B4: nft files `nft -c` refuses must not get a confident answer ----

NFT_OK = """table inet filter {
  chain forward {
    type filter hook forward priority filter; policy drop;
    ip saddr 10.0.0.0/24 ip daddr 10.0.1.0/24 tcp dport 80 counter accept comment "web"
  }
}
"""


def _nft(tmp_path, capsys, text):
    capsys.readouterr()
    rc = main(["analyze", "--config", _w(tmp_path, "c.nft", text), "--input-format", "nft"])
    o = capsys.readouterr()
    return rc, o.out + o.err


def test_b4_valid_file_is_clean(tmp_path, capsys):
    rc, out = _nft(tmp_path, capsys, NFT_OK)
    assert rc == 0 and "1 ok" in out


def test_b4_structural_errors_exit2_with_line(tmp_path, capsys):
    cases = [(NFT_OK + "}\n", ":7:", "unexpected '}'"),
             (NFT_OK.rstrip().rsplit("}", 1)[0], ":5:", "never closed"),
             ("}\n" + NFT_OK, ":1:", "unexpected '}'"),
             (NFT_OK.replace("  chain forward {", "  table inet x {"), ":2:", "inside a table"),
             (NFT_OK.replace("accept comment", "accept comment \u3000\u2028"), ":4:", "unexpected character"),
             (NFT_OK.replace('"web"', '"web'), ":4:", "unterminated string"),
             (NFT_OK.replace("policy drop;", "policy drop; policy accept;"), ":3:", "policy set twice"),
             (NFT_OK.replace("policy drop;", "policy maybe;"), ":3:", "must be accept or drop"),
             (NFT_OK.replace("hook forward", "hook sideways"), ":3:", "unknown chain hook"),
             (NFT_OK.replace("priority filter", "priority"), ":3:", "priority"),
             (NFT_OK.replace("table inet filter", "table nosuch filter"), ":1:", "unknown table family"),
             (NFT_OK.replace("table inet filter {", "table inet filter"), ":1:", "expected '{'"),
             ("%%%%\n" + NFT_OK, ":1:", "unexpected '%%%%'"),
             (NFT_OK.replace("    ip saddr", "    chain inner {\n    ip saddr"), ":4:", "inside a chain"),
             ("table inet filter {\n  chain forward {\n    type filter hook forward priority", ":3:", "chain type line")]
    for text, where, msg in cases:
        rc, out = _nft(tmp_path, capsys, text)
        assert rc == 2 and where in out and msg in out and "Traceback" not in out, (text, out)


def test_b4_bad_values_make_the_rule_unsupported(tmp_path, capsys):
    for bad in ["ip saddr 10.0.0.0/08", "ip saddr 10.0.0.0/33", "ip saddr 300.0.0.1", "tcp dport 70000",
                "tcp dport { 80, 99999 }", "ct state { established, bogus }", 'iifname "' + "x" * 16 + '"',
                'comment "' + "c" * 129 + '"']:
        text = NFT_OK.replace("ip saddr 10.0.0.0/24", bad + " ip saddr 10.0.0.0/24").replace('comment "web"', "")
        rc, out = _nft(tmp_path, capsys, text)
        assert rc == 0 and "1 unknown" in out, (bad, out)


def test_b4_unread_chain_definite_error_is_exit2(tmp_path, capsys):
    text = NFT_OK.rstrip()[:-1] + "  chain in {\n    type filter hook input priority filter;\n    ip saddr 10.0.0.0/08 accept\n  }\n}\n"
    rc, out = _nft(tmp_path, capsys, text)
    assert rc == 2 and ":8:" in out and "refuses" in out


def test_b4_valid_variants_stay_clean(tmp_path, capsys):
    for extra in ["tcp dport { 80, 443 } accept", "ct state established,related accept", "ct state { new, invalid } drop",
                  "ip saddr { 10.1.0.0/16, 10.2.0.0/16 } accept", "tcp dport 1024-65535 accept",
                  'iifname "eth0" accept']:
        text = NFT_OK.replace("ip saddr 10.0.0.0/24", "ip saddr 10.0.0.0/24 " + extra.split(" accept")[0] + " accept #").replace(" accept #", " accept\n    #", 1) if False else NFT_OK
        text = NFT_OK.replace('    ip saddr', "    " + extra + "\n    ip saddr")
        rc, out = _nft(tmp_path, capsys, text)
        assert rc == 0 and "Traceback" not in out, (extra, out)


def test_b4_comments_and_priority_expressions(tmp_path, capsys):
    text = "# header\nflush ruleset\ntable inet filter { # t\n chain forward {\n  type filter hook forward priority filter + 10; policy drop; # c\n  ip saddr 10.0.0.0/24 drop\n }\n}\n"
    rc, out = _nft(tmp_path, capsys, text)
    assert rc == 0, out


def test_windows_line_endings_read_like_unix(tmp_path, capsys):
    """A config saved on Windows (CRLF) means the same rules: RuleCheck reads it exactly like the LF file."""
    rc_lf, out_lf = _nft(tmp_path, capsys, NFT_OK)
    rc_crlf, out_crlf = _nft(tmp_path, capsys, NFT_OK.replace("\n", "\r\n"))
    assert rc_lf == rc_crlf == 0 and out_lf == out_crlf
    rc_lf, out_lf = _ipt(tmp_path, capsys, IPT_OK)
    rc_crlf, out_crlf = _ipt(tmp_path, capsys, IPT_OK.replace("\n", "\r\n"))
    assert rc_lf == rc_crlf == 0 and out_lf == out_crlf


# ---- B5: junos deeply nested braces ----

def test_b5_deep_nesting_is_exit2_and_fast(tmp_path, capsys):
    import time
    for body in ["a { " * 100000, "address 10.10.0.{ 1, " * 50000]:
        cfg = _w(tmp_path, "j.conf", "firewall {\n" + body + "\n")
        t0 = time.time()
        assert main(["analyze", "--config", cfg, "--input-format", "junos"]) == 2
        out = capsys.readouterr()
        assert "nested more than" in out.out + out.err and "Traceback" not in out.out + out.err
        assert time.time() - t0 < 5


def test_b5_moderate_nesting_still_parses(tmp_path, capsys):
    cfg = _w(tmp_path, "j.conf", "firewall {\n  family inet {\n    filter F {\n      term t {\n        from {\n"
                                 "          protocol tcp;\n        }\n        then accept;\n      }\n    }\n  }\n}\n")
    assert main(["analyze", "--config", cfg, "--input-format", "junos"]) == 0


# ---- B6: PAN-OS elements that are not plain text ----

PAN_HEAD = """set network interface ethernet ethernet1/1 layer3 ip 10.10.0.1/24
set network interface ethernet ethernet1/3 layer3 ip 10.30.0.1/24
set zone staff network layer3 ethernet1/1
set zone dmz network layer3 ethernet1/3
"""

PAN_XML = """<config><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">
<zone><entry name="staff"><network><layer3><member>ethernet1/1</member></layer3></network></entry>
<entry name="dmz"><network><layer3><member>ethernet1/3</member></layer3></network></entry></zone>
%s
<rulebase><security><rules><entry name="r1"><from><member>staff</member></from><to><member>dmz</member></to>
<source><member>A</member></source><destination><member>any</member></destination>
<application><member>any</member></application><service><member>any</member></service>
<action>%s</action></entry></rules></security></rulebase>
</entry></vsys></entry></devices></config>
"""


def _pan(tmp_path, capsys, body, action="allow"):
    capsys.readouterr()
    rc = main(["analyze", "--config", _w(tmp_path, "p.xml", PAN_XML % (body, action)), "--input-format", "panos",
               "--interfaces", str(Path(__file__).resolve().parent.parent / "fixtures" / "panos" / "interfaces.json")])
    o = capsys.readouterr()
    return rc, o.out + o.err


def test_b6_address_with_child_elements_is_unknown_not_a_traceback(tmp_path, capsys):
    for body in ['<address><entry name="A"><ip-netmask><x/></ip-netmask></entry></address>',
                 '<address><entry name="A"><ip-range><x>1</x><y>2</y></ip-range></entry></address>',
                 '<address>just text</address>', '<address-group>text</address-group>',
                 '<service>text</service>', '<service-group>text</service-group>']:
        rc, out = _pan(tmp_path, capsys, body)
        assert rc == 0 and "Traceback" not in out and "unknown" in out, (body, out)


def test_b6_action_with_child_elements(tmp_path, capsys):
    rc, out = _pan(tmp_path, capsys, '<address><entry name="A"><ip-netmask>10.10.0.0/24</ip-netmask></entry></address>',
                   "<x><y>1</y></x>")
    assert rc == 0 and "Traceback" not in out and "unknown" in out


def test_b6_good_address_still_ok(tmp_path, capsys):
    rc, out = _pan(tmp_path, capsys, '<address><entry name="A"><ip-netmask>10.10.0.0/24</ip-netmask></entry></address>')
    assert rc == 0 and "r1" in out and "3 ok" in out


def test_b6_deeply_nested_json_is_exit2(tmp_path, capsys):
    cfg = _w(tmp_path, "c.json", '{"a":' * 100000 + "1" + "}" * 100000)
    assert main(["analyze", "--config", cfg]) == 2
    out = capsys.readouterr()
    assert "nested too deeply" in out.out + out.err and "Traceback" not in out.out + out.err


# ---- B7: one huge word on a line (iptables-save) must not take minutes ----

def test_b7_shsplit_matches_shlex():
    import random
    import shlex

    from rulecheck.importers import _shsplit
    rnd = random.Random(7)
    alpha = list("ab -\"'\\$`\t")
    for _ in range(20000):
        t = "".join(rnd.choice(alpha) for _ in range(rnd.randint(0, 14)))
        try:
            want = shlex.split(t)
        except ValueError:
            want = None
        try:
            got = _shsplit(t)
        except ValueError:
            got = None
        assert got == want, t


def test_b7_megabyte_word_is_fast(tmp_path, capsys):
    import time
    word = "x" * 2_000_000
    for rule in ["-A FORWARD -m comment --comment " + word + " -j ACCEPT", "-A FORWARD -s " + word + " -j ACCEPT"]:
        cfg = _w(tmp_path, "c.txt", "*filter\n:FORWARD DROP [0:0]\n" + rule + "\nCOMMIT\n")
        t0 = time.time()
        assert main(["analyze", "--config", cfg, "--input-format", "iptables-save"]) == 0
        assert time.time() - t0 < 10
        assert "1 unknown" in capsys.readouterr().out


# ---- B10: a NEW state match never matches ICMP messages that are not requests (kernel suite) ----

def test_b10_ct_new_and_icmp_non_requests(tmp_path):
    from rulecheck.config import flow_requirement
    from rulecheck.engine import evaluate
    from rulecheck.importers import load_any

    def cfg(states):
        p = tmp_path / f"r{len(states)}.rules"
        p.write_text("*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n"
                     f"-A FORWARD -s 10.1.0.0/16 -m conntrack --ctstate {states} -j ACCEPT\nCOMMIT\n")
        return load_any(str(p), "iptables-save")

    def out(c, proto, port):
        return evaluate(c, flow_requirement("x", "10.1.2.3", "10.9.0.1", proto, port)).outcome
    new = cfg("NEW")
    assert out(new, "tcp", 22) == "allow" and out(new, "icmp", 8) == "allow"      # echo request: NEW
    assert out(new, "icmp", 11) == "deny" and out(new, "icmp", 0) == "deny"      # error / reply: never NEW
    both = cfg("NEW,ESTABLISHED")
    assert out(both, "icmp", 8) == "allow" and out(both, "icmp", 0) == "unknown"  # depends on connection state


def test_b10_icmp_error_rule_with_new_state_only_never_matches(tmp_path):
    from rulecheck.importers import load_any
    p = tmp_path / "e.rules"
    p.write_text("*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n"
                 "-A FORWARD -p icmp -m icmp --icmp-type 11 -m conntrack --ctstate NEW -j ACCEPT\nCOMMIT\n")
    cfg = load_any(str(p), "iptables-save")
    assert cfg.rules == [] and any("can never match" in x for x in cfg.notes)
    q = tmp_path / "e.nft"
    q.write_text("table inet f {\n chain forward {\n  type filter hook forward priority 0; policy drop;\n"
                 "  icmp type time-exceeded ct state new accept\n }\n}\n")
    cfg = load_any(str(q), "nft")
    assert cfg.rules == [] and any("can never match" in x for x in cfg.notes)


# ---- B11: a Cisco ACL line holding only a sequence number (fuzz re-run) ----

def test_b11_cisco_sequence_number_alone_is_unknown(tmp_path, capsys):
    from rulecheck.cli import main
    p = tmp_path / "c.cfg"
    p.write_text("ip access-list extended N\n 1\n permit tcp any any eq 22\n")
    rc = main(["analyze", "--config", str(p), "--input-format", "cisco-ios"])
    out = capsys.readouterr().out
    assert rc == 0 and "unknown" in out and "Traceback" not in out


def test_check_icmp_example_service_label():
    """B12: an ICMP traffic change crashed /api/check (TYPE/CODE string into divmod) and labelled type 8 as 0/8."""
    from rulecheck.check import _axis_port
    from rulecheck.verdict import service_label
    assert _axis_port("icmp", 8) == 8 * 256
    assert _axis_port("icmp", "3/4") == 3 * 256 + 4
    assert "echo" in service_label("icmp", _axis_port("icmp", 8)).lower()
    assert _axis_port("tcp", 443) == 443


def test_check_juniper_fixture_runs():
    from pathlib import Path
    from rulecheck.check import run_check
    d = Path(__file__).resolve().parent.parent / "fixtures" / "juniper"
    r = run_check({"current": {"name": "current.conf", "text": (d / "current.conf").read_text()},
                   "proposed": {"name": "proposed.conf", "text": (d / "proposed.conf").read_text()},
                   "requirements": {"text": (d / "requirements.json").read_text()}})
    assert r["verdict"]["card"]["level"] in ("safe", "review", "unsafe")


@pytest.mark.parametrize("text", [
    "*filter\n:FORWARD DROP [0:0]\n" + "\n" * 60000 + "COMMIT\n",
    "ip access-list extended A\n" + "\n" * 60000 + " permit ip any any\n",
    "table ip f {\n chain f {\n type filter hook forward priority 0; policy drop;\n ip saddr 1.1.1.1 counter"
    + " " * 60000 + "accept\n }\n}\n",
], ids=["iptables-blank-lines", "cisco-blank-lines", "nft-long-gap"])
def test_a_small_file_of_blanks_does_not_hang_the_check(text):
    """A 200 KB file of blank lines used to keep the page busy for minutes (quadratic patterns)."""
    import time
    from rulecheck.check import run_check
    t = time.process_time()
    run_check({"current": {"name": "a.txt", "text": text}, "proposed": {"name": "b.txt", "text": text + "\n"}})
    assert time.process_time() - t < 3


def test_junos_list_end_without_a_start_is_a_clear_error():
    from rulecheck.juniper import JunosError, statements
    with pytest.raises(JunosError, match="without a"):
        statements("firewall { filter f { term a { from { source-address 192.0.2.1/32 ]; } } } }")


def test_a_very_long_rule_id_makes_a_short_comment_quickly():
    from rulecheck.lab import comment_tag
    import time
    t = time.process_time()
    assert comment_tag("a" * 1_000_000) == "a" * 120
    assert comment_tag("a" * 119 + "\u0645" * 9) == "a" * 119   # never half a letter
    assert time.process_time() - t < 1
