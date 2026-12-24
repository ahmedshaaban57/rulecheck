"""Fast exact first-match analysis by sweeping elementary intervals.

The reference engine (``analyze.partition_reference``) subtracts boxes rule by rule, which
grows quadratically with the number of rules. This engine instead:

1. splits the port axis into segments with no rule boundary inside and groups segments where
   the same rules are active;
2. inside each group, sweeps the source axis, keeping the set of active rules;
3. for each distinct active set sweeps the destination axis and takes the lowest-numbered
   active rule as the winner (first match), or the default.

Every cell is decided by the same first-match rule as the evaluator, so results are exact.

Rules are ``(src_ivs, dst_ivs, port_ivs)`` with merged, inclusive interval lists, in
evaluation order. ``None`` means the rule matches everything (used for an unsupported rule:
the caller reports what it wins as unknown).
"""

from __future__ import annotations

import heapq

from .space import IP_MAX, PORT_MAX, Interval

Axes = tuple[list[Interval], list[Interval], list[Interval]]

DEFAULT = -1
_CACHE_MAX = 512


def _events(rules_ivs, lo: int, hi: int):
    adds: dict[int, list[int]] = {}
    rems: dict[int, list[int]] = {}
    for idx, ivs in rules_ivs:
        for a, b in ivs:
            if b < lo or a > hi:
                continue
            adds.setdefault(max(a, lo), []).append(idx)
            rems.setdefault(min(b, hi) + 1, []).append(idx)
    points = sorted(set(adds) | set(rems) | {lo, hi + 1})
    return points, adds, rems


def segments(rules_ivs, lo: int, hi: int):
    """Yield (seg_lo, seg_hi, active rules) over [lo, hi]; equal neighbours merged."""
    points, adds, rems = _events(rules_ivs, lo, hi)
    active: set[int] = set()
    cur = None
    for i in range(len(points) - 1):
        p = points[i]
        active.difference_update(rems.get(p, ()))
        active.update(adds.get(p, ()))
        if cur is not None and cur[2] == active:
            cur = (cur[0], points[i + 1] - 1, cur[2])
            continue
        if cur is not None:
            yield cur
        cur = (p, points[i + 1] - 1, frozenset(active))
    if cur is not None:
        yield cur


def winner_segments(rules_ivs, lo: int, hi: int) -> list[tuple[int, int, int]]:
    """(seg_lo, seg_hi, first active rule or DEFAULT) over [lo, hi]; equal neighbours merged.

    Intervals of one rule are disjoint (merged), so a rule is active at most once at a time.
    """
    points, adds, rems = _events(rules_ivs, lo, hi)
    active: set[int] = set()
    heap: list[int] = []
    out: list[tuple[int, int, int]] = []
    for i in range(len(points) - 1):
        p = points[i]
        active.difference_update(rems.get(p, ()))
        for r in adds.get(p, ()):
            active.add(r)
            heapq.heappush(heap, r)
        while heap and heap[0] not in active:
            heapq.heappop(heap)
        w = heap[0] if heap else DEFAULT
        if out and out[-1][2] == w:
            out[-1] = (out[-1][0], points[i + 1] - 1, w)
        else:
            out.append((p, points[i + 1] - 1, w))
    return out


class Sweep:
    """Decides every cell of src x dst x port for one ordered rule list."""

    def __init__(self, rules: list[Axes | None], port_max: int = PORT_MAX):
        full = [(0, IP_MAX)]
        self.axes = [(full, full, [(1, port_max)]) if r is None else r for r in rules]
        self.port_max = port_max
        self._cache: dict[frozenset, list[tuple[int, int, int]]] = {}

    def dst_winners(self, active: frozenset) -> list[tuple[int, int, int]]:
        got = self._cache.get(active)
        if got is None:
            got = winner_segments([(i, self.axes[i][1]) for i in active], 0, IP_MAX)
            if len(self._cache) >= _CACHE_MAX:
                self._cache.clear()
            self._cache[active] = got
        return got

    def cells(self):
        """Yield (port_ivs, src_lo, src_hi, active): the space, once, as src x port cells."""
        groups: dict[frozenset, list[Interval]] = {}
        for lo, hi, act in segments([(i, a[2]) for i, a in enumerate(self.axes)], 1, self.port_max):
            groups.setdefault(act, []).append((lo, hi))
        for pact, pivs in groups.items():
            for slo, shi, sact in segments([(i, self.axes[i][0]) for i in pact], 0, IP_MAX):
                yield pivs, slo, shi, sact

    def boxes(self):
        """Yield (winner, box) covering the whole space exactly once."""
        for pivs, slo, shi, sact in self.cells():
            for dlo, dhi, w in self.dst_winners(sact):
                for plo, phi in pivs:
                    yield w, ((slo, shi), (dlo, dhi), (plo, phi))


def _lis_keep(seq: list[int]) -> set[int]:
    """Positions of one longest strictly increasing subsequence of seq."""
    import bisect
    tails: list[int] = []
    tails_pos: list[int] = []
    prev = [-1] * len(seq)
    for i, x in enumerate(seq):
        k = bisect.bisect_left(tails, x)
        if k == len(tails):
            tails.append(x)
            tails_pos.append(i)
        else:
            tails[k] = x
            tails_pos[k] = i
        prev[i] = tails_pos[k - 1] if k else -1
    keep = set()
    i = tails_pos[-1] if tails_pos else -1
    while i >= 0:
        keep.add(i)
        i = prev[i]
    return keep


def diff_cells(rules_a: list[Axes | None], rules_b: list[Axes | None], differs,
               port_max: int = PORT_MAX, same: dict[int, int] | None = None):
    """Yield (winner_a, winner_b, box) for cells where ``differs(winner_a, winner_b)``.

    Both lists are swept together so cell boundaries line up; winners index each list.
    ``same`` maps a rule of b to an identical rule (same match and action) of a. Within a
    src x port cell, rules that correspond one to one and keep their relative order give the
    same decision wherever only they are active, so the destination axis is swept only where
    some other ("changed") rule is active. This is exact, not a heuristic.
    """
    same = same or {}
    na = len(rules_a)
    both = Sweep(list(rules_a) + list(rules_b), port_max)
    sa, sb = Sweep(rules_a, port_max), Sweep(rules_b, port_max)
    cache: dict = {}
    windows: dict[tuple[bool, int, int], list[tuple[int, list[Interval], bool]]] = {}

    def deciders(side: bool, active: frozenset, lo: int, hi: int) -> list[tuple[int, list[Interval]]]:
        """The active rules of one list that can win somewhere in the window [lo, hi]: those whose destination
        touches it, in order, up to the first one that covers all of it (first match: nothing after it can win).
        The same few windows come back in almost every source cell, so the first part is looked up once."""
        got = windows.get((side, lo, hi))
        if got is None:
            got = [(i, ax[1], any(a <= lo and b >= hi for a, b in ax[1]))
                   for i, ax in enumerate((sb if side else sa).axes) if any(a <= hi and b >= lo for a, b in ax[1])]
            if len(windows) >= _CACHE_MAX:
                windows.clear()
            windows[(side, lo, hi)] = got
        out = []
        for i, ivs, covers in got:
            if i in active:
                out.append((i, ivs))
                if covers:
                    break
        return out

    for pivs, slo, shi, sact in both.cells():
        ka = frozenset(i for i in sact if i < na)
        kb = frozenset(i - na for i in sact if i >= na)
        key = (ka, kb)
        merged = cache.get(key)
        if merged is None:
            matched = [(same[j], j) for j in sorted(kb) if same.get(j) in ka]
            keep = _lis_keep([x for x, _ in matched])
            kept_a = {matched[i][0] for i in keep}
            kept_b = {matched[i][1] for i in keep}
            changed = [sa.axes[i][1] for i in ka - kept_a] + [sb.axes[j][1] for j in kb - kept_b]
            merged = []
            for lo, hi in _union(changed):
                pa = winner_segments(deciders(False, ka, lo, hi), lo, hi)
                pb = winner_segments(deciders(True, kb, lo, hi), lo, hi)
                merged.extend(_overlay(pa, pb, differs))
            if len(cache) >= _CACHE_MAX:
                cache.clear()
            cache[key] = merged
        for dlo, dhi, wa, wb in merged:
            for plo, phi in pivs:
                yield wa, wb, ((slo, shi), (dlo, dhi), (plo, phi))


def _union(lists: list[list[Interval]]) -> list[Interval]:
    out: list[Interval] = []
    for lo, hi in sorted(iv for ivs in lists for iv in ivs):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def _overlay(pa, pb, differs):
    out = []
    i = j = 0
    while i < len(pa) and j < len(pb):
        alo, ahi, wa = pa[i]
        blo, bhi, wb = pb[j]
        hi = min(ahi, bhi)
        if differs(wa, wb):
            lo = max(alo, blo)
            if out and out[-1][2] == wa and out[-1][3] == wb and out[-1][1] + 1 == lo:
                out[-1] = (out[-1][0], hi, wa, wb)
            else:
                out.append((lo, hi, wa, wb))
        if ahi == hi:
            i += 1
        if bhi == hi:
            j += 1
    return out
