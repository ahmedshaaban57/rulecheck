"""Rule-set analysis over the whole modelled space (not just listed requirements).

* ``partition``: which rule decides each part of the space (first match, then default deny).
* ``lint``: per rule, is it reachable at all; if not, which earlier rules take its traffic,
  and whether that silently changes the decision (shadowed) or not (redundant).
  Unlike Aerleon 1.18.0's shade check (see docs/evidence/FINDINGS.md F5) this detects rules
  covered by a *combination* of earlier rules.
* ``diff``: every region of traffic whose decision differs between two configs, with the
  rule responsible on each side and a concrete example flow.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .config import Config, Rule
from .space import UNIVERSE, Box, TooComplex, describe, example, intersect, rule_boxes, subtract_all

DEFAULT = "default deny"
UNKNOWN = "unknown"


@dataclass
class Region:
    label: str  # rule id, DEFAULT, or UNKNOWN
    action: str  # allow | deny | unknown
    position: int | None
    boxes: list[Box]


@dataclass
class Partition:
    regions: list[Region]
    error: str | None = None  # whole analysis unknown (config unusable or too complex)
    stopped_at: Rule | None = None  # first unsupported rule; everything after it is unknown


def _ffilter(boxes, families) -> list[Box]:
    """Keep only real flows of the given address families (see space.family_boxes)."""
    from .space import family_boxes
    return [p for b in boxes for p in family_boxes(b, families)]


def partition_reference(cfg: Config) -> Partition:
    """Original box-subtraction engine, kept as an independent oracle for tests."""
    if cfg.error:
        return Partition([], error=f"configuration not usable: {cfg.error}")
    regions: list[Region] = []
    # Subtract earlier rules' *original* boxes (few, large) rather than their fragmented
    # effective regions: the union is the same, and the work is far smaller.
    covered: list[Box] = []
    try:
        for r in cfg.rules:
            if r.unsupported and r.bounded:  # decides its own boxes as unknown, the rest passes
                mine = rule_boxes(r)
                regions.append(Region(r.id, UNKNOWN, r.position, subtract_all(mine, covered)))
                covered.extend(mine)
                continue
            if r.unsupported:
                rest = subtract_all([UNIVERSE], covered)
                regions.append(Region(UNKNOWN, UNKNOWN, None, rest))
                for reg in regions:
                    reg.boxes = _ffilter(reg.boxes, cfg.families)
                regions[-1].boxes += _uncovered(cfg)
                return Partition(regions, stopped_at=r)
            mine = rule_boxes(r)
            eff = subtract_all(mine, covered)
            regions.append(Region(r.id, r.action or "", r.position, eff))
            covered.extend(mine)
        regions.append(Region(DEFAULT, "deny", None, subtract_all([UNIVERSE], covered)))
    except TooComplex as e:
        return Partition([], error=f"rule set too complex to analyse exactly ({e})")
    for reg in regions:
        reg.boxes = _ffilter(reg.boxes, cfg.families)
    if _uncovered(cfg):
        regions.insert(-1, Region(UNKNOWN, UNKNOWN, None, _uncovered(cfg)))
    return Partition(regions)


# ----------------------------------------------------------------- lint


@dataclass
class RuleFinding:
    rule: Rule
    status: str  # ok | SHADOWED | redundant | partially overridden | EMPTY | not analysed
    taken_by: list[str] = field(default_factory=list)  # earlier rules that take this rule's traffic
    detail: str = ""


BOUNDED_NOTE = ("only partly modelled ({}): traffic inside its fields is unknown; traffic outside them is "
                "analysed past it")


def _hidden_by(ids) -> str:
    return ("earlier rules take all of its traffic, part of it by " + ", ".join(ids) +
            ", which is only partly modelled; whether this rule ever matches is unknown")


DNAT_ONLY_NOTE = ("matches only connections a DNAT rule translated (ct status dnat); left out of this per-rule "
                  "analysis, which looks at the filter alone: compare and diff apply it after DNAT")


def _without_dnat_only(lint_fn):
    """Run a lint engine on the rules that match by header alone; rules limited to DNATed connections
    are reported as such (whether they match depends on the NAT table, not on their own fields)."""
    import dataclasses
    import functools

    @functools.wraps(lint_fn)
    def run(cfg: Config):
        held = [r for r in cfg.rules if r.dnat_only and not r.unsupported]
        if not held or cfg.error:
            return lint_fn(cfg)
        part, findings = lint_fn(dataclasses.replace(cfg, rules=[r for r in cfg.rules if not any(r is h for h in held)]))
        findings = sorted(findings + [RuleFinding(r, "ok", detail=DNAT_ONLY_NOTE) for r in held],
                          key=lambda f: f.rule.position)
        return part, findings
    return run


@_without_dnat_only
def lint_reference(cfg: Config) -> tuple[Partition, list[RuleFinding]]:
    """Original engine, kept as an independent oracle for tests."""
    part = partition_reference(cfg)
    findings: list[RuleFinding] = []
    if part.error:
        return part, findings
    by_id = {reg.label: reg for reg in part.regions}
    for r in cfg.rules:
        if part.stopped_at is not None and r.position >= part.stopped_at.position:
            why = r.unsupported or f"follows unsupported rule {part.stopped_at.id}"
            findings.append(RuleFinding(r, "not analysed", detail=why))
            continue
        if r.bounded:
            findings.append(RuleFinding(r, "not analysed", detail=BOUNDED_NOTE.format(r.unsupported)))
            continue
        reg = by_id[r.id]
        full = rule_boxes(r)
        if not full:
            findings.append(RuleFinding(
                r, "EMPTY", [], "matches no traffic: its exclusions remove every address it names"))
            continue
        full = _ffilter(full, cfg.families)
        if not full:
            findings.append(RuleFinding(r, "EMPTY", [], "matches no traffic: its source, destination and protocol "
                                        "never belong to one IP version that this ruleset filters"))
            continue
        takers = []
        for other in part.regions:
            if other.position is None or other.position >= r.position:
                continue
            if any(intersect(a, b) for a in full for b in other.boxes):
                takers.append(other)
        unk = [t for t in takers if t.action == UNKNOWN]
        if not reg.boxes and unk:
            findings.append(RuleFinding(r, "not analysed", [t.label for t in takers], _hidden_by(t.label for t in unk)))
            continue
        takers = [t for t in takers if t.action != UNKNOWN]
        if reg.boxes:
            opposite = [t for t in takers if t.action != r.action]
            if opposite:
                from .space import describe
                lost = [i for a in full for t in opposite for b in t.boxes if (i := intersect(a, b))]
                shown = "; ".join(describe(b) for b in lost[:2]) + (f"; +{len(lost) - 2} more" if len(lost) > 2 else "")
                findings.append(RuleFinding(
                    r, "partially overridden", [t.label for t in opposite],
                    f"part of its traffic is decided earlier with the opposite action: {shown}"))
            else:
                findings.append(RuleFinding(r, "ok"))
            continue
        opposite = [t for t in takers if t.action != r.action]
        if opposite:
            findings.append(RuleFinding(
                r, "SHADOWED", [t.label for t in takers],
                f"never matches; its traffic is decided by earlier rules, some with the opposite "
                f"action ({', '.join(t.label for t in opposite)})"))
        else:
            findings.append(RuleFinding(
                r, "redundant", [t.label for t in takers],
                "never matches, but earlier rules give the same decision; safe to remove"))
    return part, findings


# ----------------------------------------------------------------- diff


@dataclass
class DiffGroup:
    kind: str  # NOW DENIED | NOW ALLOWED | UNKNOWN
    current: str
    proposed: str
    boxes: list[Box]

    def example(self) -> tuple[str, str, str, int]:
        return example(self.boxes[0])

    def describe(self, limit: int = 3) -> list[str]:
        from .space import describe_boxes
        if len(self.boxes) <= 200:
            out = describe_boxes(self.boxes, len(self.boxes))
            if len(out) > limit:
                out = out[:limit] + [f"... and {len(out) - limit} more region(s)"]
        else:
            out = describe_boxes(self.boxes, limit) + ["... and more regions"]
        return out


def diff_reference(cur: Config, new: Config) -> tuple[list[DiffGroup], str | None]:
    """Original engine, kept as an independent oracle for tests."""
    from .nat import effective_config
    cur, new = effective_config(cur), effective_config(new)
    pa, pb = partition_reference(cur), partition_reference(new)
    if pa.error or pb.error:
        return [], pa.error or pb.error
    from .space import bounds
    groups: dict[tuple[str, str], DiffGroup] = {}
    bb_b = [(rb, bounds(rb.boxes)) for rb in pb.regions if rb.boxes]
    for ra in pa.regions:
        if not ra.boxes:
            continue
        bba = bounds(ra.boxes)
        for rb, bbb in bb_b:
            if ra.action == rb.action:
                continue  # same decision, or unknown on both sides (not a detectable change)
            if intersect(bba, bbb) is None:
                continue
            sub_b = [b for b in rb.boxes if intersect(bba, b)]
            if not sub_b:
                continue
            bbsb = bounds(sub_b)
            boxes = [i for a in ra.boxes if intersect(a, bbsb) for b in sub_b if (i := intersect(a, b))]
            if not boxes:
                continue
            if UNKNOWN in (ra.action, rb.action):
                kind = UNKNOWN.upper()
            else:
                kind = "NOW DENIED" if rb.action == "deny" else "NOW ALLOWED"
            key = (ra.label, rb.label)
            g = groups.setdefault(key, DiffGroup(kind, ra.label, rb.label, []))
            g.boxes.extend(boxes)
    order = {"NOW DENIED": 0, "NOW ALLOWED": 1, "UNKNOWN": 2}
    return sorted(groups.values(), key=lambda g: (order[g.kind], g.current, g.proposed)), None


# ----------------------------------------------------------------- fast engine (default)

from .space import coalesce, dst_intervals, port_axis, src_intervals  # noqa: E402
from .sweep import DEFAULT as _DEF, Sweep, diff_cells  # noqa: E402


def _truncated(cfg: Config) -> list[Rule]:
    out = []
    for r in cfg.rules:
        out.append(r)
        if r.unsupported and not r.bounded:
            break
    return out


def _axes(r: Rule):
    if r.unsupported and not r.bounded:
        return None
    return (src_intervals(r), dst_intervals(r), port_axis(r))


def _label(rules: list[Rule], w: int) -> str:
    if w == _DEF:
        return DEFAULT
    return UNKNOWN if rules[w].unsupported and not rules[w].bounded else rules[w].id


def _action(rules: list[Rule], w: int) -> str:
    if w == _DEF:
        return "deny"
    return UNKNOWN if rules[w].unsupported else (rules[w].action or "")


def _clip(a: list, b: list) -> list:
    """Intersection of two merged interval lists."""
    out, i, j = [], 0, 0
    while i < len(a) and j < len(b):
        lo, hi = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if lo <= hi:
            out.append((lo, hi))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return out


def partition(cfg: Config) -> Partition:
    if cfg.error:
        return Partition([], error=f"configuration not usable: {cfg.error}")
    rules = _truncated(cfg)
    won: dict[int, list[Box]] = {}
    for w, box in Sweep([_axes(r) for r in rules]).boxes():
        won.setdefault(w, []).extend(_ffilter([box], cfg.families))
    uncovered = _uncovered(cfg)
    regions = []
    for i, r in enumerate(rules):
        boxes = coalesce(won.get(i, []))
        if r.bounded:
            regions.append(Region(r.id, UNKNOWN, r.position, boxes))
            continue
        if r.unsupported:
            regions.append(Region(UNKNOWN, UNKNOWN, None, coalesce(boxes + uncovered)))
            return Partition(regions, stopped_at=r)
        regions.append(Region(r.id, r.action or "", r.position, boxes))
    if uncovered:
        regions.append(Region(UNKNOWN, UNKNOWN, None, uncovered))
    regions.append(Region(DEFAULT, "deny", None, coalesce(won.get(_DEF, []))))
    return Partition(regions)


def _uncovered(cfg: Config) -> list[Box]:
    """All flows of the address families this ruleset does not filter (unknown to it)."""
    from .config import FAMILIES
    return _ffilter([UNIVERSE], [f for f in FAMILIES if f not in cfg.families])


def _rule_fate(rules: list[Rule], axes: list, bbs: list, i: int, families=("ipv4", "ipv6")):
    """Exact fate of rule i: (boxes it wins, {earlier winner: [boxes it takes]}).

    Sweeps only the earlier rules that overlap rule i, clipped to rule i.
    """
    mine, bb = axes[i], bbs[i]
    (s0, s1), (d0, d1), (p0, p1) = bb
    cand, clipped = [], []
    for j in range(i):
        o = bbs[j]
        if o is None:
            continue
        (os0, os1), (od0, od1), (op0, op1) = o
        if os0 > s1 or os1 < s0 or od0 > d1 or od1 < d0 or op0 > p1 or op1 < p0:
            continue
        c = (_clip(axes[j][0], mine[0]), _clip(axes[j][1], mine[1]), _clip(axes[j][2], mine[2]))
        if c[0] and c[1] and c[2]:
            cand.append(j)
            clipped.append(c)
            if c == mine:
                break  # rule j covers all of rule i: no later rule can decide any of it
    wins: list[Box] = []
    taken: dict[int, list[Box]] = {}
    me = len(cand)
    for w, box in Sweep(clipped + [mine]).boxes():
        parts = _ffilter([box], families)
        if not parts:
            continue
        if w == me:
            wins.extend(parts)
        elif w != _DEF:
            taken.setdefault(cand[w], []).extend(parts)
    return wins, taken


@_without_dnat_only
def lint(cfg: Config) -> tuple[Partition, list[RuleFinding]]:
    if cfg.error:
        return Partition([], error=f"configuration not usable: {cfg.error}"), []
    rules = _truncated(cfg)
    stopped = rules[-1] if rules and rules[-1].unsupported and not rules[-1].bounded else None
    axes = [_axes(r) for r in rules]
    bbs = [None if a is None or not all(a) else tuple((ivs[0][0], ivs[-1][1]) for ivs in a) for a in axes]
    regions: list[Region] = []
    findings: list[RuleFinding] = []
    for r in cfg.rules:
        if stopped is not None and r.position >= stopped.position:
            why = r.unsupported or f"follows unsupported rule {stopped.id}"
            findings.append(RuleFinding(r, "not analysed", detail=why))
            continue
        i = len(regions)
        if bbs[i] is None or not _ffilter(rule_boxes(r), cfg.families):
            regions.append(Region(r.id, r.action or "", r.position, []))
            why = ("its exclusions remove every address it names" if bbs[i] is None else
                   "its source, destination and protocol never belong to one IP version that this ruleset filters")
            findings.append(RuleFinding(r, "EMPTY", [], f"matches no traffic: {why}"))
            continue
        wins, taken = _rule_fate(rules, axes, bbs, i, cfg.families)
        if r.bounded:
            regions.append(Region(r.id, UNKNOWN, r.position, coalesce(wins)))
            findings.append(RuleFinding(r, "not analysed", detail=BOUNDED_NOTE.format(r.unsupported)))
            continue
        regions.append(Region(r.id, r.action or "", r.position, coalesce(wins)))
        unk = [w for w in sorted(taken) if rules[w].bounded]
        if not wins and unk:
            findings.append(RuleFinding(r, "not analysed", [rules[w].id for w in sorted(taken)],
                                        _hidden_by(rules[w].id for w in unk)))
            continue
        takers = [w for w in sorted(taken) if not rules[w].bounded]
        opposite = [w for w in takers if rules[w].action != r.action]
        if wins:
            if opposite:
                lostb = coalesce([b for w in opposite for b in taken[w]])
                shown = "; ".join(describe(b) for b in lostb[:2]) + (
                    f"; +{len(lostb) - 2} more" if len(lostb) > 2 else "")
                findings.append(RuleFinding(
                    r, "partially overridden", [rules[w].id for w in opposite],
                    f"part of its traffic is decided earlier with the opposite action: {shown}"))
            else:
                findings.append(RuleFinding(r, "ok"))
        elif opposite:
            findings.append(RuleFinding(
                r, "SHADOWED", [rules[w].id for w in takers],
                f"never matches; its traffic is decided by earlier rules, some with the opposite "
                f"action ({', '.join(rules[w].id for w in opposite)})"))
        else:
            findings.append(RuleFinding(
                r, "redundant", [rules[w].id for w in takers],
                "never matches, but earlier rules give the same decision; safe to remove"))
    return Partition(regions, stopped_at=stopped), findings


def diff(cur: Config, new: Config) -> tuple[list[DiffGroup], str | None]:
    bad = [(side, c.error) for side, c in (("current", cur), ("proposed", new)) if c.error]
    if len(bad) == 2 and bad[0][1] == bad[1][1]:
        return [], f"both configs are not usable: {bad[0][1]}"
    if bad:
        return [], " ".join(f"the {side} config is not usable: {why}" for side, why in bad)
    from .nat import effective_config
    cur, new = effective_config(cur), effective_config(new)
    ra, rb = _truncated(cur), _truncated(new)
    acts_a = {w: _action(ra, w) for w in range(-1, len(ra))}
    acts_b = {w: _action(rb, w) for w in range(-1, len(rb))}
    groups: dict[tuple[str, str], DiffGroup] = {}
    axa, axb = [_axes(r) for r in ra], [_axes(r) for r in rb]
    sig_a: dict = {}
    for i, (r, ax) in enumerate(zip(ra, axa)):
        if ax is not None and not r.bounded:
            sig_a.setdefault((repr(ax), r.action), i)
    same = {j: sig_a[k] for j, (r, ax) in enumerate(zip(rb, axb))
            if ax is not None and not r.bounded and (k := (repr(ax), r.action)) in sig_a}
    both = [f for f in cur.families if f in new.families]
    cells = diff_cells(axa, axb, lambda wa, wb: acts_a[wa] != acts_b[wb], same=same)
    for wa, wb, cell in cells:
        for box in _ffilter([cell], both):
            _add_group(groups, ra, rb, wa, wb, acts_a[wa], acts_b[wb], box)
    # families that only one side filters: everything there is unknown on the other side
    from .config import FAMILIES
    for f in FAMILIES:
        if (f in cur.families) == (f in new.families):
            continue
        known, rules_k, is_cur = (cur, ra, True) if f in cur.families else (new, rb, False)
        part = partition(known)
        for reg in part.regions:
            for box in _ffilter(reg.boxes, [f]):
                if is_cur:
                    groups.setdefault((reg.label, UNKNOWN), DiffGroup("UNKNOWN", reg.label, UNKNOWN, [])).boxes.append(box)
                else:
                    groups.setdefault((UNKNOWN, reg.label), DiffGroup("UNKNOWN", UNKNOWN, reg.label, [])).boxes.append(box)
    for g in groups.values():
        g.boxes = coalesce(g.boxes)
    order = {"NOW DENIED": 0, "NOW ALLOWED": 1, "UNKNOWN": 2}
    return sorted(groups.values(), key=lambda g: (order[g.kind], g.current, g.proposed)), None


def _add_group(groups, ra, rb, wa, wb, aa, ab, box):
    if UNKNOWN in (aa, ab):
        kind = UNKNOWN.upper()
    else:
        kind = "NOW DENIED" if ab == "deny" else "NOW ALLOWED"
    key = (_label(ra, wa), _label(rb, wb))
    groups.setdefault(key, DiffGroup(kind, key[0], key[1], [])).boxes.append(box)


def reachable_unsupported(cfg: Config) -> list[Rule]:
    """Rules the model cannot evaluate that some modelled traffic actually reaches.

    A "bounded" rule counts when some flow falls inside its fields; a fully unsupported rule counts when any flow
    of a family the ruleset filters gets that far (rules after it are never evaluated, see ``_truncated``). A rule
    that earlier rules fully shadow is not reachable and is not returned.
    """
    if cfg.error:
        return []
    rules = _truncated(cfg)
    wanted = {i for i, r in enumerate(rules) if r.unsupported}
    if not wanted:  # the common case: nothing to look for, so skip the whole-space sweep
        return []
    won: set[int] = set()
    for w, box in Sweep([_axes(r) for r in rules]).boxes():
        # only the unsupported winners matter; keep no boxes (memory stays flat on large rulesets)
        if w in wanted and w not in won and _ffilter([box], cfg.families):
            won.add(w)
            if won == wanted:
                break
    return [r for i, r in enumerate(rules) if i in won]
