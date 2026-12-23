"""The "unsupported lines" report: every input line RuleCheck could not model, with file, line and reason.

Three kinds:

* ``unknown``  - the line became a rule RuleCheck cannot evaluate; traffic that reaches it is unknown.
* ``partly``   - a "bounded" rule: it can only match inside fields RuleCheck knows, but some other condition
  (a PAN-OS application, a Cisco time-range) is outside the model; traffic inside those fields is unknown.
* ``ignored``  - a whole part of the input that was set aside (an unreachable chain, NAT rules not read).

``reachable`` says whether modelled traffic actually gets to the line (a line fully shadowed by earlier rules, or
following an unsupported rule, is listed but does not change the verdict). A reachable unknown forces the verdict
to REVIEW, never SAFE. Line numbers are 1-based positions in the file when the importer records them (iptables-save,
nft, cisco-ios, cisco-asa, junos); PAN-OS XML and Aerleon policies have none, so only the text and reason are given.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .config import Config

_IGNORED_NOTE = re.compile(r"not read|is not modelled|not modelled \(|; ignored|ignored$", re.I)


@dataclass
class UnsupportedLine:
    side: str  # "current" | "proposed" | "config"
    file: str
    line: int | None
    text: str | None
    reason: str
    kind: str  # unknown | partly | ignored
    rule: str | None = None  # rule id, when the line became a rule
    reachable: bool = False

    def to_dict(self) -> dict:
        return {"side": self.side, "file": self.file, "line": self.line, "text": self.text, "reason": self.reason,
                "kind": self.kind, "rule": self.rule, "reachable": self.reachable}

    def where(self) -> str:
        return f"{self.file}:{self.line}" if self.line else self.file


def _file_lines(path: str) -> list[str]:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read().splitlines()
    except OSError:
        return []


def unsupported_lines(cfg: Config, side: str = "config") -> list[UnsupportedLine]:
    """Every unsupported or ignored line of one imported config (rulecheck-v1 JSON rules have no lines: they are
    listed by rule id)."""
    if cfg.error:
        return []
    from .analyze import reachable_unsupported
    reach = {id(r) for r in reachable_unsupported(cfg)}
    # the first unsupported rule hides everything after it (rules are evaluated no further)
    first = next((r for r in cfg.rules if r.unsupported and not r.bounded), None)
    file_lines = _file_lines(cfg.path) if cfg.source_format not in ("rulecheck", "aerleon", "panos") else []
    out: list[UnsupportedLine] = []

    def text_of(r) -> str | None:
        if r.line and r.line <= len(file_lines) and cfg.source_format != "junos":
            return file_lines[r.line - 1].strip()
        return r.source

    for r in cfg.rules:
        if not r.unsupported:
            continue
        hidden = first is not None and r.position > first.position
        out.append(UnsupportedLine(
            side, cfg.path, r.line, text_of(r) if r.source or r.line else None, r.unsupported,
            "partly" if r.bounded else "unknown", r.id, id(r) in reach and not hidden))
    # NAT rules: whether traffic reaches them is not computed, so every unsupported one counts as reachable
    for kind, lst in (("DNAT", cfg.dnat), ("SNAT", cfg.snat)):
        for n in lst:
            if n.match.unsupported:
                out.append(UnsupportedLine(side, cfg.path, n.match.line, text_of(n.match),
                                           f"{kind} rule: {n.match.unsupported}", "unknown", n.id, True))
    for note in cfg.notes:
        if _IGNORED_NOTE.search(note) and not note.startswith("WARNING"):
            m = re.match(r"line (\d+)", note)
            out.append(UnsupportedLine(side, cfg.path, int(m.group(1)) if m else None, None, note, "ignored"))
    return out


def render_unsupported(items: list[UnsupportedLine], limit: int = 25) -> str:
    """Text block for the CLI; '' when there is nothing to report."""
    if not items:
        return ""
    kinds = {"unknown": "UNKNOWN", "partly": "PARTLY MODELLED", "ignored": "IGNORED"}
    n_reach = sum(1 for i in items if i.reachable)
    lines = [f"Unsupported lines: {len(items)} ({n_reach} reachable by traffic; any reachable one means the "
             "verdict cannot be SAFE)"]
    for i in items[:limit]:
        tag = kinds[i.kind] + ("" if i.reachable or i.kind == "ignored" else ", not reached")
        lines.append(f"  [{tag}] {i.side}: {i.where()}" + (f"  rule {i.rule}" if i.rule else ""))
        if i.text:
            lines.append(f"      text  : {i.text}")
        lines.append(f"      reason: {i.reason}")
    if len(items) > limit:
        lines.append(f"  ... and {len(items) - limit} more (see --json for all)")
    return "\n".join(lines)
