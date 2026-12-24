"""diff_cells against a plain first-match reading of the two rule lists, on random small spaces."""

import random

from rulecheck.space import IP_MAX
from rulecheck.sweep import DEFAULT, diff_cells

FULL = [(0, IP_MAX)]


def _ivs(rnd):
    if rnd.random() < 0.3:
        return FULL
    out, x = [], 0
    for _ in range(rnd.randint(1, 3)):
        a = x + rnd.randint(0, 5)
        b = a + rnd.choice([0, 1, 4])
        out.append((a, b))
        x = b + 2
    return out


def _rule(rnd):
    p = rnd.randint(1, 3)
    return _ivs(rnd), _ivs(rnd), [(p, p + rnd.randint(0, 2))]


def _first(rules, point):
    return next((i for i, r in enumerate(rules)
                 if all(any(a <= x <= b for a, b in ax) for x, ax in zip(point, r))), DEFAULT)


def test_diff_cells_matches_first_match_on_random_lists():
    rnd = random.Random(20261224)
    for _ in range(150):
        a = [_rule(rnd) for _ in range(rnd.randint(1, 9))]
        b = list(a)
        b.insert(rnd.randrange(len(b)), b.pop(rnd.randrange(len(b))))   # a move
        b.insert(rnd.randint(0, len(b)), _rule(rnd))                    # an addition
        act_a = {i: rnd.choice(("allow", "deny")) for i in range(-1, len(a))}
        same = {j: next(i for i, q in enumerate(a) if q is r) for j, r in enumerate(b) if any(q is r for q in a)}
        act_b = {j: act_a[same[j]] if j in same else rnd.choice(("allow", "deny")) for j in range(-1, len(b))}
        act_b[DEFAULT] = act_a[DEFAULT]   # one default for both, as in analyze.diff
        cells = list(diff_cells(a, b, lambda x, y: act_a[x] != act_b[y], same=same))
        for s in range(0, 24, 3):
            for d in range(24):
                for p in (1, 2, 3, 5, 6):
                    wa, wb = _first(a, (s, d, p)), _first(b, (s, d, p))
                    hit = [(x, y) for x, y, bx in cells if all(lo <= v <= hi for v, (lo, hi) in zip((s, d, p), bx))]
                    assert hit == ([(wa, wb)] if act_a[wa] != act_b[wb] else [])
