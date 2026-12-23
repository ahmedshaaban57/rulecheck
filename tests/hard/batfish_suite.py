"""Suite 1: differential test of RuleCheck against Batfish on random rulesets (docs/history/plans/phase-3.md).

For each format: N random rulesets, 100 per Batfish snapshot; every packet of the batch's packet pool is asked
once (testFilters over all filters of the snapshot) and compared with RuleCheck's own evaluation of the ruleset text.
IPv6 packets are generated and counted NOT RUN (Batfish testFilters is IPv4 only).
"""

from __future__ import annotations

import json
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent))

import gen  # noqa: E402
import oracle_batfish as ob  # noqa: E402

BATCH = 100
# (edge packets drawn from each ruleset, unbiased extras): per-device formats cost ~1 s per packet per 100 nodes
POOL = {"cisco-ios": (4, 20), "cisco-asa": (4, 20), "junos": (4, 20), "aerleon-cisco": (4, 20),
        "aerleon-juniper": (4, 20), "panos": (1, 10), "iptables": (1, 10)}
MAX_SAVED = 150  # disagreements saved in full per format (counts are always complete)


def _log(msg: str) -> None:
    print(f"[batfish {time.strftime('%H:%M:%S')}] {msg}", file=sys.stderr, flush=True)


def run_format(fmt: str, n: int, seed: int, work: Path, pool: tuple[int, int] | None = None) -> dict:
    from rulecheck.engine import evaluate
    per, rnd = pool or POOL[fmt]
    t0 = time.time()
    res = {"format": fmt, "rulesets": 0, "cases": 0, "pass": 0, "fail": 0, "rulecheck_unknown": 0, "not_run": 0,
           "not_run_ipv6": 0, "min_packets_per_ruleset": None, "batches": 0, "decided_by_rule": 0,
           "rulecheck_allow": 0, "rulecheck_deny": 0, "batfish_parse_warnings": [], "init_issues": [], "errors": [],
           "bf_query_s": 0.0, "bf_init_s": 0.0, "failures": [], "disagreement_count_by_kind": {},
           "triage": {"batfish_suspect": 0, "rulecheck_suspect": 0, "both_differ_from_intent": 0}, "versions": None}
    prof = gen.PROFILES[fmt]
    for first in range(0, n, BATCH):
        cnt = min(BATCH, n - first)
        b = ob.build_batch(fmt, seed, first, cnt, work / f"{fmt}-{first}")
        if b.extra.get("aclgen_rc", 0) != 0:
            res["errors"].append(f"aclgen failed in batch {first}: {b.extra['aclgen_stderr'][-300:]}")
        cfgs = ob.rulecheck_configs(b)
        pk = ob.pool_packets(b, seed, per, rnd)
        reqs = [ob.requirement(p, i) for i, p in enumerate(pk)]
        out = ob.query_batfish(b, pk, f"{fmt}-{seed}-{first}")
        res["bf_query_s"] += out["query_s"]
        res["bf_init_s"] += out["init_s"]
        res["versions"] = out["versions"]
        res["batches"] += 1
        res["batfish_parse_warnings"] += [w for w in out["warnings"]][:10]
        res["init_issues"] += out["init_issues"][:5]
        res["errors"] += out["errors"][:5]
        for i, (cfg, key, rs, text) in enumerate(zip(cfgs, b.keys, b.rulesets, b.texts)):
            res["rulesets"] += 1
            res["not_run_ipv6"] += 3  # three IPv6 packets generated per ruleset, never sent (see below)
            if cfg.error:
                res["errors"].append(f"{fmt} ruleset {first + i}: RuleCheck config error: {cfg.error[:200]}")
            used = 0
            for j, (p, req) in enumerate(zip(pk, reqs)):
                ans = out["answers"][j]
                if ans is None or key not in ans:
                    res["not_run"] += 1
                    continue
                used += 1
                d = evaluate(cfg, req)
                bv, bline = ans[key]
                res["cases"] += 1
                if d.outcome == "unknown":
                    res["rulecheck_unknown"] += 1
                    kind = "rulecheck-unknown"
                else:
                    res["rulecheck_allow" if d.outcome == "allow" else "rulecheck_deny"] += 1
                    if not d.via_default:
                        res["decided_by_rule"] += 1
                    if (d.outcome == "allow") == (bv == "PERMIT"):
                        res["pass"] += 1
                        continue
                    kind = "verdict"
                res["fail"] += 1
                ab = gen.abstract_eval(rs, p)
                nv = {"allow": "permit", "deny": "deny", "unknown": "unknown"}[d.outcome]
                bvv = "permit" if bv == "PERMIT" else "deny"
                tri = ("batfish_suspect" if ab == nv else "rulecheck_suspect" if ab == bvv else "both_differ_from_intent")
                res["triage"][tri] += 1
                res["disagreement_count_by_kind"][kind] = res["disagreement_count_by_kind"].get(kind, 0) + 1
                if len(res["failures"]) < MAX_SAVED:
                    res["failures"].append({
                        "format": fmt, "seed": seed, "ruleset_index": first + i, "kind": kind, "triage": tri,
                        "rng_key": f"{fmt}:{seed}:{first + i}", "packet": p.label(), "packet_fields": p.__dict__,
                        "rulecheck": {"verdict": d.outcome, "rule": d.rule_label, "reason": d.reason},
                        "batfish": {"verdict": bv, "line": bline, "filter": key},
                        "generator_intent": ab, "ruleset_text": text,
                        "compiled_text": b.compiled[i] if b.compiled else None})
            mp = res["min_packets_per_ruleset"]
            res["min_packets_per_ruleset"] = used if mp is None else min(mp, used)
        _log(f"{fmt}: {res['rulesets']}/{n} rulesets, {res['cases']} cases, {res['fail']} disagreements, "
             f"{time.time() - t0:.0f}s")
    res["wall_s"] = round(time.time() - t0, 1)
    res["batfish_parse_warnings"] = sorted(set(res["batfish_parse_warnings"]))[:15]
    res["init_issues"] = sorted(set(res["init_issues"]))[:15]
    res["pool_packets_edge_per_ruleset"], res["pool_packets_random_per_batch"] = per, rnd
    return res


def run(n: int, seed: int, formats: list[str] | None = None, work: Path | None = None, parallel: int = 1) -> dict:
    """Entry point used by run_hard.py and the pytest wrapper."""
    import tempfile
    formats = formats or ob.FORMATS
    if not ob.batfish_up():
        return {"suite": "batfish", "skipped": "Batfish not reachable on localhost:9996 or tools/batfish-venv missing",
                "cases": 0, "pass": 0, "fail": 0, "not_run": 0}
    work = work or Path(tempfile.mkdtemp(prefix="rulecheck-hard-bf-"))
    t0 = time.time()
    with ThreadPoolExecutor(max_workers=parallel) as ex:
        per = list(ex.map(lambda f: run_format(f, n, seed, work), formats))
    # IPv6 packets: Batfish testFilters takes IPv4 headers only, so they are listed as NOT RUN, per format
    v6 = {}
    for r in per:
        rng = random.Random(f"v6:{r['format']}:{seed}")
        v6[r["format"]] = {"packets": r["not_run_ipv6"], "example": gen.gen_v6_packets(rng, 1)[0].label(),
                           "reason": "NOT RUN: Batfish testFilters answers IPv4 headers only (COMPETITOR_STUDY section 5)"}
    tot = {k: sum(r[k] for r in per) for k in ("rulesets", "cases", "pass", "fail", "rulecheck_unknown", "not_run")}
    return {"suite": "batfish", "n": n, "seed": seed, "wall_s": round(time.time() - t0, 1), **tot,
            "not_run_ipv6": sum(r["not_run_ipv6"] for r in per), "ipv6": v6, "per_format": {r["format"]: r for r in per}}


if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 20
    out = run(n, 1)
    print(json.dumps({k: v for k, v in out.items() if k != "per_format"}, indent=1))


def markdown(r: dict) -> str:
    if r.get("skipped"):
        return f"## Suite 1: differential vs Batfish\n\nNOT RUN: {r['skipped']}\n"
    first = next(iter(r["per_format"].values()))
    L = ["## Suite 1: differential vs Batfish", "",
         f"Batfish {first['versions']['Batfish']}, seed {r['seed']}, {r['n']} random rulesets per format, "
         f"{BATCH} rulesets per snapshot, wall {r['wall_s']} s. A case is one (ruleset, IPv4 packet) pair: "
         "RuleCheck's verdict (importer + `engine.evaluate`) against Batfish `testFilters` on the same ruleset text "
         "(Aerleon: RuleCheck reads the YAML, Batfish reads the `aclgen` output).", "",
         "| format | rulesets | packets/ruleset (min) | cases | PASS | FAIL | RuleCheck unknown | NOT RUN (IPv4 no answer) "
         "| NOT RUN (IPv6) | decided by a rule (not default) | Batfish query s |",
         "|---|---|---|---|---|---|---|---|---|---|---|"]
    for f, x in r["per_format"].items():
        L.append(f"| {f} | {x['rulesets']} | {x['min_packets_per_ruleset']} | {x['cases']} | {x['pass']} | {x['fail']} | "
                 f"{x['rulecheck_unknown']} | {x['not_run']} | {x['not_run_ipv6']} | {x['decided_by_rule']} "
                 f"({100 * x['decided_by_rule'] // max(1, x['cases'])}%) | {x['bf_query_s']:.0f} |")
    L += ["", f"Total: {r['cases']} cases, {r['pass']} PASS, {r['fail']} FAIL, {r['rulecheck_unknown']} RuleCheck unknown, "
          f"{r['not_run']} NOT RUN (IPv4), {r['not_run_ipv6']} IPv6 packets NOT RUN (Batfish testFilters answers IPv4 headers only).", "",
          "Packets: each batch shares one packet pool (one `testFilters` call per packet over all 100 filters): "
          "edge-biased packets drawn from each ruleset's own rules (CIDR first/last address +-1, port bounds +-1, ICMP "
          "type/code +-1) plus unbiased ones; every ruleset is evaluated on the whole pool. PAN-OS and iptables need one "
          "Batfish node per ruleset (about 1 s per packet per 100 nodes), so their pool is smaller "
          f"({POOL['panos'][0]} edge packet per ruleset + {POOL['panos'][1]} random per batch) than the others "
          f"({POOL['cisco-ios'][0]} + {POOL['cisco-ios'][1]}).", ""]
    for f, x in r["per_format"].items():
        if x["batfish_parse_warnings"] or x["init_issues"]:
            L.append(f"* {f}: Batfish parse warnings / init issues: "
                     + "; ".join((x['batfish_parse_warnings'] + x['init_issues'])[:4])[:600])
        for e in x["errors"][:3]:
            L.append(f"* {f}: ERROR {e[:300]}")
    L.append("")
    for f, x in r["per_format"].items():
        if x["fail"]:
            L.append(f"### {f}: {x['fail']} disagreements (triage {x['triage']}); first saved in results/batfish.json")
            for fl in x["failures"][:3]:
                L.append(f"- seed `{fl['rng_key']}` packet {fl['packet']}: RuleCheck {fl['rulecheck']['verdict']} "
                         f"({fl['rulecheck']['rule']}), Batfish {fl['batfish']['verdict']} ({fl['batfish']['line']}), "
                         f"generator intent {fl['generator_intent']}")
    return "\n".join(L) + "\n"
