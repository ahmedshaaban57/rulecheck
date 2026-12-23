"""Negative control for suite 1: flip RuleCheck's answer for TCP packets to odd ports and check that the Batfish
comparison reports disagreements (it must, or the differential test proves nothing).
usage: python3 tests/hard/negative_control.py cisco-ios"""
import sys, tempfile
from pathlib import Path
sys.path[:0] = ["tests/hard", "."]
import rulecheck.engine as E
orig = E.evaluate
def bad(cfg, req):
    d = orig(cfg, req)
    # sabotage: pretend every TCP packet to an odd port is decided the other way
    if getattr(req, "protocol", None) == "tcp" and (getattr(req, "port", 0) or 0) % 2 == 1 and d.outcome in ("allow", "deny"):
        object.__setattr__(d, "outcome", "deny" if d.outcome == "allow" else "allow") if hasattr(d, "__dataclass_fields__") else None
    return d
E.evaluate = bad
import batfish_suite as b
r = b.run_format(sys.argv[1], 100, 7, Path(tempfile.mkdtemp()))
print(sys.argv[1], {k: r[k] for k in ("cases", "pass", "fail")})
