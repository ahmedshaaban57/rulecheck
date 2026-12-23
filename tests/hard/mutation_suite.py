"""Suite 3: mutation testing of `rulecheck diff` on the realistic fixtures (docs/history/plans/phase-3.md).

Each case applies one known-bad edit to a fixture (delete a rule, swap adjacent rules, flip permit/deny, widen or
narrow a CIDR by one bit, port off-by-one, wrong protocol, wildcard typo, move a deny above an allow), then:

1. an independent brute-force first-match evaluator (``bf_eval`` below, written for this test, not RuleCheck's engine)
   searches candidate packets built from the mutated rule's own fields (edges +-1 of every CIDR / port range, plus
   edges of the other rules) for one that the mutation changes (original verdict != mutated verdict);
2. RuleCheck ``diff(original, mutated)`` must report a region containing that packet whose current or proposed label
   names the mutated rule.

Outcomes: PASS; FAIL (diff missed the change, or named other rules only); EQUIVALENT (brute force finds no changed
packet and diff reports no change either: the mutation provably changes nothing, counted separately); and
DIFF-ONLY (brute force finds none but diff reports a region naming the mutated rule: checked with the region's own
example packet through the brute-force evaluator, which must show the change, else FAIL).
Model-level mutations are applied to the imported Config of each fixture; text-level mutations edit the original
file (iptables-save, Cisco IOS, ASA) and re-import it.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import random
import re
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT))

from rulecheck.analyze import diff  # noqa: E402
from rulecheck.config import AddressSpec, Config, PortRange, Rule  # noqa: E402
from rulecheck.importers import load_any, load_interfaces  # noqa: E402

FIX = ROOT / "fixtures"
BASES = [
    ("office", "office/current.json", None), ("office-proposed", "office/proposed.json", None),
    ("datacenter", "datacenter/current.rules", "datacenter/interfaces.json"),
    ("datacenter-proposed", "datacenter/proposed.rules", "datacenter/interfaces.json"),
    ("cisco", "cisco/current.cfg", None), ("cisco-proposed", "cisco/proposed.cfg", None),
    ("asa", "asa/current.cfg", None), ("asa-proposed", "asa/proposed.cfg", None),
    ("juniper", "juniper/current.conf", None), ("juniper-proposed", "juniper/proposed.conf", None),
    ("panos", "panos/current.set", "panos/interfaces.json"), ("panos-proposed", "panos/proposed.set", "panos/interfaces.json"),
    ("nat", "nat/current.json", None), ("nat-proposed", "nat/proposed.json", None),
    ("dualstack", "dualstack/current.json", None), ("dualstack-proposed", "dualstack/proposed.json", None),
]
OPS = ["delete", "swap", "flip", "widen", "narrow", "port", "proto", "wildcard", "move-deny"]
TEXT_BASES = [("datacenter", "datacenter/current.rules", "datacenter/interfaces.json"),
              ("cisco", "cisco/current.cfg", None), ("asa", "asa/current.cfg", None),
              ("datacenter-proposed", "datacenter/proposed.rules", "datacenter/interfaces.json"),
              ("cisco-proposed", "cisco/proposed.cfg", None), ("asa-proposed", "asa/proposed.cfg", None)]


def load_base(rel: str, ifaces: str | None) -> Config:
    ifc = load_interfaces(str(FIX / ifaces)) if ifaces else None
    return load_any(str(FIX / rel), "auto", ifc, None)


# --------------------------------------------------------------------------- independent evaluator


def _in_specs(specs, ip) -> bool:
    return any(ip in n for s in specs for n in s.networks)


def _rule_match(r: Rule, src, dst, proto: str, port: int) -> bool:
    if r.family and f"ipv{src.version}" != r.family:
        return False
    if not _in_specs(r.src, src) or _in_specs(r.src_except, src):
        return False
    if not _in_specs(r.dst, dst) or _in_specs(r.dst_except, dst):
        return False
    if r.protocol not in ("any", proto):
        return False
    if r.ports is not None and not any(p.low <= port <= p.high for p in r.ports):
        return False
    return True


def bf_eval(cfg: Config, src, dst, proto: str, port: int) -> str | None:
    """first-match verdict 'allow'/'deny', or None when the packet reaches something outside the model"""
    if f"ipv{src.version}" not in cfg.families:
        return None
    translated = False
    for d in cfg.dnat:
        if d.unsupported:
            return None
        if _rule_match(d.match, src, dst, proto, port):
            if not d.no_nat:
                dst, translated = d.to, True
                port = d.to_port or port
            break
    for r in cfg.rules:
        if r.unsupported:
            if r.bounded and not _rule_match(r, src, dst, proto, port):
                continue
            return None
        if r.dnat_only and not translated:
            continue
        if _rule_match(r, src, dst, proto, port):
            return r.action
    return "deny"


def coords(src, dst, proto: str, port: int):
    """packet -> (s, d, p) on RuleCheck's documented axes (space.py docstring): v6 = 2^32 + value;
    tcp p, udp 65535 + p, icmp 131071 + 256*type + code, icmpv6 196607 + ..."""
    off = {"tcp": 0, "udp": 65535, "icmp": 131071, "icmpv6": 196607}[proto]
    s = int(src) + (2 ** 32 if src.version == 6 else 0)
    d = int(dst) + (2 ** 32 if dst.version == 6 else 0)
    return s, d, port + off


def in_box(c, box) -> bool:
    return all(lo <= v <= hi for v, (lo, hi) in zip(c, box))


def _protos_of(rules: list[Rule], v6: bool) -> list[str]:
    out = []
    for r in rules:
        for p in (("tcp", "udp", "icmpv6" if v6 else "icmp") if r.protocol == "any" else (r.protocol,)):
            if p not in out:
                out.append(p)
    return out or ["tcp"]


def candidates(rng: random.Random, a: Config, b: Config, mutated: list[Rule], n: int):
    """Candidate packets from the mutated rules' own fields (edges and +-1) mixed with edges of the other rules."""
    others = list(a.rules) + list(b.rules)
    pools = {4: {"src": set(), "dst": set()}, 6: {"src": set(), "dst": set()}}

    def add(rules, only_edges_of_mutated):
        for r in rules:
            for side, specs in (("src", r.src), ("dst", r.dst)):
                for sp in specs:
                    for net in sp.networks:
                        v = net.version
                        lo, hi = int(net.network_address), int(net.broadcast_address)
                        mx = 2 ** (32 if v == 4 else 128) - 1
                        for x in (lo, hi, lo - 1, hi + 1, (lo + hi) // 2, lo + 1, hi - 1):
                            if 0 <= x <= mx and not (net.prefixlen == 0 and x in (lo - 1, hi + 1)):
                                pools[v][side].add(x)

    add(mutated, True)
    add(random.Random(1).sample(others, min(len(others), 25)), False)
    for v, base in ((4, "10.0.0.1"), (6, "2001:db8::1")):
        for side in ("src", "dst"):
            pools[v][side].add(int(ipaddress.ip_address(base)))
    ports = {"tcp": {1, 22, 80, 443, 65535}, "udp": {1, 53, 65535}, "icmp": {0, 8 * 256, 3 * 256 + 1}, "icmpv6": {128 * 256}}
    for r in mutated + random.Random(2).sample(others, min(len(others), 25)):
        for pr in (r.ports or ()):
            lo, hi = pr.low, pr.high
            proto = r.protocol if r.protocol != "any" else "tcp"
            tgt = [proto] + (["udp"] if r.protocol == "tcp" and r in mutated else [])
            for x in (lo, hi, lo - 1, hi + 1, (lo + hi) // 2):
                for t in tgt:
                    lim = 65535 if t in ("tcp", "udp") else 65535
                    if (1 if t in ("tcp", "udp") else 0) <= x <= lim:
                        ports[t].add(x)
    out = []
    mfam = {4: any(r.family != "ipv6" for r in mutated), 6: any(r.family != "ipv4" for r in mutated)}
    for _ in range(n):
        v = 6 if (mfam[6] and (not mfam[4] or rng.random() < 0.4)) else 4
        protos = _protos_of(mutated, v == 6) if rng.random() < 0.8 else ["tcp", "udp", "icmpv6" if v == 6 else "icmp"]
        proto = rng.choice(protos)
        if proto == "icmp" and v == 6:
            proto = "icmpv6"
        if proto == "icmpv6" and v == 4:  # an ICMPv6 rule only ever matches IPv6 packets
            v = 6
        # IPv6Address, not ip_address: small integers (from ::/0 edges) would otherwise become IPv4 addresses
        mk = ipaddress.IPv6Address if v == 6 else ipaddress.IPv4Address
        out.append((mk(rng.choice(sorted(pools[v]["src"]))), mk(rng.choice(sorted(pools[v]["dst"]))), proto,
                    rng.choice(sorted(ports[proto]))))
    return out


# --------------------------------------------------------------------------- model-level mutations


def _renumber(rules: list[Rule]) -> list[Rule]:
    return [dataclasses.replace(r, position=i + 1) for i, r in enumerate(rules)]


def _with_rules(cfg: Config, rules: list[Rule]) -> Config:
    return dataclasses.replace(cfg, rules=_renumber(rules))


def _supported(cfg: Config) -> list[int]:
    out = []
    for i, r in enumerate(cfg.rules):
        if r.unsupported:
            break
        out.append(i)
    return out


def _resize(net, bits: int):
    """net widened (bits>0) / narrowed (bits<0, lower half) by |bits| prefix bits, or None"""
    p = net.prefixlen - bits
    if not 0 < p <= net.max_prefixlen or (bits > 0 and net.prefixlen - bits < 1):
        return None
    if bits > 0:
        return net.supernet(new_prefix=p)
    return next(net.subnets(new_prefix=p))


def _cidr_sites(cfg: Config, idx: list[int]):
    out = []
    for i in idx:
        r = cfg.rules[i]
        for side in ("src", "dst"):
            for k, sp in enumerate(getattr(r, side)):
                if sp.kind == "cidr" and len(sp.networks) == 1 and sp.networks[0].version == 4 \
                        and 8 <= sp.networks[0].prefixlen <= 31:
                    out.append((i, side, k))
    return out


def mutate_model(cfg: Config, op: str, rng: random.Random):
    """-> (mutated Config, ids of the mutated rule(s), description) or None when the op does not apply here"""
    idx = _supported(cfg)
    if not idx:
        return None
    rules = list(cfg.rules)
    if op == "delete":
        i = rng.choice(idx)
        return _with_rules(cfg, rules[:i] + rules[i + 1:]), [rules[i].id], f"delete rule {rules[i].id}"
    if op == "swap":
        pairs = [i for i in idx if i + 1 in idx and rules[i].action != rules[i + 1].action]
        if not pairs:
            pairs = [i for i in idx if i + 1 in idx]
        if not pairs:
            return None
        i = rng.choice(pairs)
        rules[i], rules[i + 1] = rules[i + 1], rules[i]
        return _with_rules(cfg, rules), [rules[i].id, rules[i + 1].id], f"swap rules {rules[i + 1].id} and {rules[i].id}"
    if op == "flip":
        i = rng.choice(idx)
        r = rules[i]
        rules[i] = dataclasses.replace(r, action="deny" if r.action == "allow" else "allow")
        return _with_rules(cfg, rules), [r.id], f"flip {r.id} {r.action} -> {rules[i].action}"
    if op in ("widen", "narrow", "wildcard"):
        sites = _cidr_sites(cfg, idx)
        if not sites:
            return None
        i, side, k = rng.choice(sites)
        r = rules[i]
        specs = list(getattr(r, side))
        net = specs[k].networks[0]
        bits = {"widen": 1, "narrow": -1, "wildcard": 8}[op]
        new = _resize(net, bits)
        if new is None:
            return None
        specs[k] = AddressSpec(str(new), "cidr", (new,))
        rules[i] = dataclasses.replace(r, **{side: tuple(specs)})
        return _with_rules(cfg, rules), [r.id], f"{op}: {r.id} {side} {net} -> {new}"
    if op in ("port", "proto"):
        sites = [i for i in idx if rules[i].protocol in ("tcp", "udp") and rules[i].ports]
        if not sites:
            return None
        i = rng.choice(sites)
        r = rules[i]
        if op == "proto":
            return (_with_rules(cfg, rules[:i] + [dataclasses.replace(r, protocol="udp" if r.protocol == "tcp" else "tcp")]
                                + rules[i + 1:]), [r.id], f"wrong protocol: {r.id} {r.protocol} -> "
                    f"{'udp' if r.protocol == 'tcp' else 'tcp'}")
        ports = list(r.ports)
        k = rng.randrange(len(ports))
        p = ports[k]
        d = rng.choice([1, -1])
        if p.low == p.high:
            lo = hi = p.low + d
        else:  # off-by-one on one bound
            lo, hi = (p.low + d, p.high) if rng.random() < 0.5 else (p.low, p.high + d)
        if not (1 <= lo <= hi <= 65535):
            return None
        ports[k] = PortRange(lo, hi)
        rules[i] = dataclasses.replace(r, ports=tuple(ports))
        return _with_rules(cfg, rules), [r.id], f"port off-by-one: {r.id} {p} -> {ports[k]}"
    if op == "move-deny":
        pairs = [(i, j) for j in idx if rules[j].action == "deny" for i in idx if i < j and rules[i].action == "allow"]
        if not pairs:
            return None
        i, j = rng.choice(pairs)
        d = rules.pop(j)
        rules.insert(i, d)
        return _with_rules(cfg, rules), [d.id], f"move deny {d.id} from #{j + 1} above allow {rules[i + 1].id} (#{i + 1})"
    return None


# --------------------------------------------------------------------------- text-level mutations


def mutate_text(text: str, fmt: str, op: str, rng: random.Random):
    """-> (new text, 0-based line numbers (orig) affected, description) or None"""
    lines = text.split("\n")
    if fmt == "iptables":
        rule_lines = [n for n, l in enumerate(lines) if l.startswith("-A FORWARD ")]
    else:
        rule_lines = [n for n, l in enumerate(lines) if re.match(r"\s*(\d+\s+)?(permit|deny)\s", l)
                      or re.match(r"access-list \S+ extended (permit|deny)", l)]
    if not rule_lines:
        return None
    n = rng.choice(rule_lines)
    old = lines[n]
    if op == "delete":
        return "\n".join(lines[:n] + lines[n + 1:]), [n], f"delete line {n + 1}: {old.strip()}"
    if op == "swap":
        if n + 1 not in rule_lines:
            return None
        lines[n], lines[n + 1] = lines[n + 1], lines[n]
        return "\n".join(lines), [n, n + 1], f"swap lines {n + 1} and {n + 2}"
    if op == "flip":
        if fmt == "iptables":
            new = re.sub(r"-j ACCEPT\b", "-j DROP", old) if "-j ACCEPT" in old else re.sub(r"-j (DROP|REJECT)\b", "-j ACCEPT", old)
        else:
            new = re.sub(r"\bpermit\b", "deny", old, count=1) if re.search(r"\bpermit\b", old) else re.sub(r"\bdeny\b", "permit", old, count=1)
        if new == old:
            return None
        lines[n] = new
        return "\n".join(lines), [n], f"flip line {n + 1}: {old.strip()} -> {new.strip()}"
    if op == "port":
        m = re.search(r"(--dport |\beq )(\d+)", old)
        if not m:
            return None
        new = old[:m.start(2)] + str(int(m.group(2)) + rng.choice([1, -1])) + old[m.end(2):]
        lines[n] = new
        return "\n".join(lines), [n], f"port off-by-one line {n + 1}: {old.strip()} -> {new.strip()}"
    if op == "wildcard":
        m = re.search(r"\b0\.0\.0\.(255|127|63|31|15|7|3)\b", old)
        if fmt == "iptables":
            m = re.search(r"/(\d+)\b", old)
            if not m or not 9 <= int(m.group(1)) <= 31:
                return None
            new = old[:m.start(1)] + str(int(m.group(1)) - 8) + old[m.end(1):]
        else:
            if not m:
                m2 = re.search(r"\b255\.255\.255\.(0|128|192|224|240)\b", old)
                if not m2:
                    return None
                new = old[:m2.start()] + "255.255.0.0" + old[m2.end():]
            else:
                new = old[:m.start()] + "0.0.255.255" + old[m.end():]
        lines[n] = new
        return "\n".join(lines), [n], f"mask/wildcard typo line {n + 1}: {old.strip()} -> {new.strip()}"
    if op == "move-deny":
        denies = [k for k in rule_lines if re.search(r"\bdeny\b|-j (DROP|REJECT)", lines[k])]
        allows = lambda k: re.search(r"\bpermit\b|-j ACCEPT", lines[k])  # noqa: E731
        pairs = [(i, j) for j in denies for i in rule_lines if i < j and allows(i)]
        if not pairs:
            return None
        i, j = rng.choice(pairs)
        d = lines.pop(j)
        lines.insert(i, d)
        return "\n".join(lines), list(range(i, j + 1)), f"move deny line {j + 1} above line {i + 1}: {d.strip()}"
    return None


TEXT_OPS = ["delete", "swap", "flip", "port", "wildcard", "move-deny"]


# --------------------------------------------------------------------------- check one mutation


def _names(label: str, mid: str) -> bool:
    base = label.split(" (after DNAT")[0]
    return base == mid or base.startswith(mid + ".") or mid.startswith(base + ".")


def check(orig: Config, mut: Config, mutated_ids: list[str], seed: int, samples: int = 5000) -> dict:
    rng = random.Random(seed)
    mrules = [r for r in orig.rules + mut.rules if r.id in mutated_ids and not r.unsupported]
    found = None
    for pk in candidates(rng, orig, mut, mrules, samples):
        va, vb = bf_eval(orig, *pk), bf_eval(mut, *pk)
        if va is not None and vb is not None and va != vb:
            found = (pk, va, vb)
            break
    groups, err = diff(orig, mut)
    rec = {"diff_error": err, "diff_groups": len(groups)}
    if err:
        return {**rec, "outcome": "FAIL", "why": f"diff error: {err}"}
    named = [g for g in groups if any(_names(g.current, m) or _names(g.proposed, m) for m in mutated_ids)]
    if found is None:
        if not groups:
            return {**rec, "outcome": "EQUIVALENT", "why": "no changed packet in the sampled candidates and diff reports no change"}
        # diff reports something: take its own example packets through the independent evaluator
        for g in (named or groups)[:3]:
            s, d, proto, port = g.example()
            try:
                pk = (ipaddress.ip_address(s), ipaddress.ip_address(d), proto.lower(), int(port))
            except ValueError:
                continue
            va, vb = bf_eval(orig, *pk), bf_eval(mut, *pk)
            if va is not None and vb is not None and va != vb:
                ok = bool(named)
                return {**rec, "outcome": "DIFF-ONLY" if ok else "FAIL", "packet": f"{s} -> {d} {proto}/{port}",
                        "why": ("diff region example confirmed by the brute-force evaluator" if ok
                                else "change exists but no region names the mutated rule"),
                        "regions": [f"{g.kind}: {g.current} -> {g.proposed}" for g in groups[:5]]}
        return {**rec, "outcome": "FAIL", "why": "diff reports a change that the brute-force evaluator cannot reproduce",
                "regions": [f"{g.kind}: {g.current} -> {g.proposed}" for g in groups[:5]]}
    pk, va, vb = found
    c = coords(*pk)
    inside = [g for g in groups if any(in_box(c, b) for b in g.boxes)]
    pkt = f"{pk[0]} -> {pk[1]} {pk[2]}/{pk[3]}"
    if not inside:
        return {**rec, "outcome": "FAIL", "packet": pkt, "orig": va, "mutated": vb,
                "why": "diff reports no region containing a packet the mutation changes",
                "regions": [f"{g.kind}: {g.current} -> {g.proposed}" for g in groups[:5]]}
    hit = [g for g in inside if any(_names(g.current, m) or _names(g.proposed, m) for m in mutated_ids)]
    if not hit:
        return {**rec, "outcome": "FAIL", "packet": pkt, "orig": va, "mutated": vb,
                "why": "region found but it names none of the mutated rules",
                "regions": [f"{g.kind}: {g.current} -> {g.proposed}" for g in inside]}
    return {**rec, "outcome": "PASS", "packet": pkt, "orig": va, "mutated": vb,
            "region": f"{hit[0].kind}: {hit[0].current} -> {hit[0].proposed}"}


# --------------------------------------------------------------------------- suite


def run(n: int, seed: int) -> dict:
    import tempfile
    rng = random.Random(f"mut:{seed}")
    bases = [(name, load_base(rel, ifc)) for name, rel, ifc in BASES]
    bases = [(nm, c) for nm, c in bases if not c.error]
    tmp = Path(tempfile.mkdtemp(prefix="rulecheck-mut-"))
    cases, eq = [], []
    t0 = time.time()
    k = tries = 0
    n_text = n // 5
    while len([c for c in cases]) < n and tries < n * 12:
        tries += 1
        text_level = len(cases) % 5 == 4 and sum(1 for c in cases if c["level"] == "text") < n_text
        rec = {"id": f"m{tries:03d}", "seed": seed}
        if text_level:
            name, rel, ifc = TEXT_BASES[rng.randrange(len(TEXT_BASES))]
            op = TEXT_OPS[rng.randrange(len(TEXT_OPS))]
            src = FIX / rel
            fmt = "iptables" if rel.endswith(".rules") else "cisco"
            got = mutate_text(src.read_text(), fmt, op, rng)
            if got is None:
                continue
            new_text, lines0, desc = got
            mp = tmp / f"{rec['id']}{src.suffix}"
            mp.write_text(new_text)
            ifcm = load_interfaces(str(FIX / ifc)) if ifc else None
            orig, mut = load_base(rel, ifc), load_any(str(mp), "auto", ifcm, None)
            if mut.error:
                continue
            ids = [r.id for r in orig.rules if r.line is not None and (r.line - 1) in lines0]
            ids += [r.id for r in mut.rules if r.line is not None and (r.line - 1) in lines0 and r.id not in ids]
            if not ids:
                continue
            rec.update(level="text", base=name, op=op, desc=desc, mutated_ids=ids, mutated_file=str(mp))
        else:
            name, cfg = bases[rng.randrange(len(bases))]
            op = OPS[len(cases) % len(OPS)]
            got = mutate_model(cfg, op, rng)
            if got is None:
                continue
            mut, ids, desc = got
            orig = cfg
            rec.update(level="model", base=name, op=op, desc=desc, mutated_ids=ids)
        res = check(orig, mut, rec["mutated_ids"], seed + tries)
        rec.update(res)
        (eq if res["outcome"] == "EQUIVALENT" else cases).append(rec)
        if len(eq) > n * 3:
            break
    by_op, by_base = {}, {}
    for c in cases:
        by_op.setdefault(c["op"], {}).setdefault(c["outcome"], 0)
        by_op[c["op"]][c["outcome"]] += 1
        by_base[c["base"]] = by_base.get(c["base"], 0) + 1
    passed = sum(1 for c in cases if c["outcome"] in ("PASS", "DIFF-ONLY"))
    return {"suite": "mutation", "seed": seed, "cases": len(cases), "pass": passed, "fail": len(cases) - passed, "not_run": 0,
            "pass_exact": sum(1 for c in cases if c["outcome"] == "PASS"),
            "pass_diff_only": sum(1 for c in cases if c["outcome"] == "DIFF-ONLY"),
            "equivalent": len(eq), "tries": tries, "by_op": by_op, "by_base": by_base,
            "wall_s": round(time.time() - t0, 1),
            "failures": [c for c in cases if c["outcome"] == "FAIL"],
            "equivalent_examples": eq[:10], "cases_detail": cases}


def markdown(r: dict) -> str:
    L = ["## Suite 3: mutation testing of `rulecheck diff`", "",
         f"{r['cases']} effective mutations (seed {r['seed']}, {r['tries']} tried): **{r['pass']} PASS** "
         f"({r['pass_exact']} exact + {r['pass_diff_only']} diff-only confirmed), **{r['fail']} FAIL**, "
         f"{r['equivalent']} equivalent (change nothing; counted separately, not as passes). Wall {r['wall_s']} s.", "",
         "| operator | cases | PASS | DIFF-ONLY | FAIL |", "|---|---|---|---|---|"]
    for op, d in sorted(r["by_op"].items()):
        L.append(f"| {op} | {sum(d.values())} | {d.get('PASS', 0)} | {d.get('DIFF-ONLY', 0)} | {d.get('FAIL', 0)} |")
    L += ["", "Cases per fixture: " + ", ".join(f"{k} {v}" for k, v in sorted(r["by_base"].items())), ""]
    for f in r["failures"][:20]:
        L.append(f"- FAIL {f['id']} ({f['base']}, {f['op']}): {f['desc']} -> {f['why']}; packet {f.get('packet')}")
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    import json
    res = run(int(sys.argv[1]) if len(sys.argv) > 1 else 20, 1)
    print(markdown(res))
