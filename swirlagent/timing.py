"""How long an incident took: from its first evidence to the action.

An incident keeps five moments in `Incident.times`, whole seconds on the firewall's clock (fwclock.py), because the
first (the evidence) and the last (the action) are the firewall's own stamps:

- `evidence_at`  the earliest evidence time of the signals that opened it; the poll's time when none has one
- `seen_at`      the poll round that made its first signal
- `triage_at`    its first triage got the model slot
- `verdict_at`   the first verdict was stored
- `acted_at`     the first action for it started, with `acted_by` ("rule" or "model") and `acted_kind`

Each is written once and never moved: `Incident.evidence_at` and `code_at` follow the newest evidence and answer another
question (is it newer than a person's decision?). A moment that did not come is absent. `times` is None for an incident
from a book of an agent that did not keep them, and stays None: a time made up afterwards would be measured from
nothing.

When an incident closes, one line goes to `incidents.jsonl` in the state directory (`record`), beside `runs.jsonl` and
rotated like it: the incident's id, its codes and score, the verdict, who acted and how, and under `seconds` how long
after the first evidence it was seen, triaged, judged and acted on (null: that did not happen, or cannot be told). No
address, MAC or name and no text of the model. An incident merged into the noise incident ends there and has its own
line. One below the triage score has none, as in the book, and neither has one without times."""
from __future__ import annotations

import json
import math
import statistics
import time
from collections.abc import Callable
from pathlib import Path

from . import loop, paths

MOMENTS = ("evidence_at", "seen_at", "triage_at", "verdict_at", "acted_at")
KINDS = ("isolate_device", "block_ip", "block_pair")
NOUN = {"isolate_device": "isolation", "block_ip": "block", "block_pair": "block of one path"}
BY = {"rule": "by the rule", "model": "by the model's verdict"}
PARTS = ("seen", "triage", "verdict", "action")         # MOMENTS after the evidence, as `seconds` names them
JITTER_S = 3            # the offset between the clocks is followed only from about this on (fwclock.py)
WINDOWS = ((86400, "last 24 hours"), (7 * 86400, "last 7 days"))     # what `swirlagent status` sums up
FUTURE_S = 300          # a stamp this far ahead of the firewall's clock is not believed (as incidents.Book.add)


def _num(v) -> bool:
    try:
        return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)
    except OverflowError:
        return False


def begin(evidence, seen_at: float) -> dict:
    """The times of an incident that opens now. `evidence`: the firewall's times of its first signals (None among them:
    not known). A stamp a little ahead of the poll is the two clocks' difference, so evidence is never later than the
    round that saw it."""
    ats = [a for a in evidence if _num(a) and 0 < a <= seen_at + FUTURE_S]
    seen = int(seen_at)
    return {"evidence_at": min(int(min(ats)), seen) if ats else seen, "seen_at": seen}


def merged(parts) -> dict | None:
    """The times of an incident that several others were merged into: seen first when the first of them was. What was
    judged or started before the merge was measured from their own evidence and stays with them."""
    have = [t for t in parts if t]
    if not have:
        return None
    return {key: min(t[key] for t in have) for key in ("evidence_at", "seen_at")}


def mark(inc, moment: str, at) -> None:
    """Write one moment, the first time only."""
    if inc.times is not None and moment not in inc.times and _num(at):
        inc.times[moment] = int(at)


def acted(inc, by: str, kind: str, at) -> None:
    """The incident's first action: `at` is its start on the firewall's clock, or None when the firewall's answer does
    not tell it (the action is noted without a time, and a later one is not taken for the first)."""
    if inc.times is None or "acted_by" in inc.times or kind not in KINDS:
        return
    inc.times.update({"acted_by": "model" if by == "model" else "rule", "acted_kind": kind})
    mark(inc, "acted_at", at)


def started_at(answer, minutes: int):
    """When the action of an act tool's answer started: the answer gives its end and its length, no start. None when it
    does not give them."""
    if not isinstance(answer, dict) or not _num(answer.get("expires_at")):
        return None
    length = answer.get("minutes", minutes)
    return answer["expires_at"] - length * 60 if _num(length) else None


def clean(raw) -> dict | None:
    """The stored times of one incident, or None (none kept, or damaged)."""
    if not isinstance(raw, dict) or not _num(raw.get("evidence_at")) or not _num(raw.get("seen_at")):
        return None
    out = {key: int(raw[key]) for key in MOMENTS if _num(raw.get(key))}
    out["evidence_at"] = min(out["evidence_at"], out["seen_at"])        # as `begin` has it
    if raw.get("acted_by") in ("rule", "model") and raw.get("acted_kind") in KINDS:
        out.update({"acted_by": raw["acted_by"], "acted_kind": raw["acted_kind"]})
    else:
        out.pop("acted_at", None)
    return out


def seconds(times: dict) -> dict:
    """How long after the first evidence each moment came. One a little before it is the clocks' difference, so 0; one
    further before it means that the firewall's clock was set back in between, and then nobody knows: None."""
    out: dict = {}
    for part, moment in zip(PARTS, MOMENTS[1:]):
        after = times[moment] - times["evidence_at"] if moment in times else None
        out[part] = None if after is None or after < -JITTER_S else max(0, after)
    return out


def span(s: int) -> str:
    """Seconds as the owner reads them: "41 s", "3 min 5 s", "2 h 10 min"."""
    if s < 120:
        return f"{s} s"
    if s < 7200:
        return f"{s // 60} min" + (f" {s % 60} s" if s % 60 else "")
    return f"{s // 3600} h" + (f" {s % 3600 // 60} min" if s % 3600 // 60 else "")


def sentence(inc) -> str | None:
    """The incident's times in one ready line for its report (English, under 200 characters: a line of the report's
    timeline is cut there), or None when it has none. The model repeats it and computes nothing."""
    t = inc.times
    if t is None:
        return None
    after = seconds(t)
    seen = f"Seen after {span(after['seen'])}"
    verdict = ("no verdict" if "verdict_at" not in t else "verdict at a time not known" if after["verdict"] is None else
               f"verdict after {span(after['verdict'])}")
    if "acted_by" in t:
        what = f"the {NOUN[t['acted_kind']]} {BY[t['acted_by']]}"
        took = "not known" if after["action"] is None else span(after["action"])
        return f"From the first evidence to {what}: {took}. {seen}, {verdict}."
    if inc.acted:                       # taken over from the incidents merged into this one
        return f"From the first evidence to the first action: not known. {seen}, {verdict}."
    if after["verdict"] is None:
        return f"{seen}, {verdict}. No action was started."
    return f"From the first evidence to the verdict: {span(after['verdict'])}. {seen}. No action was started."


def incidents_log() -> Path:
    return paths.state_dir() / "incidents.jsonl"


def record(inc, *, wall: Callable[[], float] = time.time) -> None:
    """The closed incident's line, once (`Incident.recorded`, kept in the book)."""
    if inc.recorded or inc.times is None:
        return
    inc.recorded = True
    loop.append_line(incidents_log(), {
        "at": int(wall()), "incident": inc.id, "codes": sorted(inc.codes), "score": inc.score,
        "verdict": (inc.verdict or {}).get("verdict"), "acted_by": inc.times.get("acted_by"),
        "action": inc.times.get("acted_kind"), "seconds": seconds(inc.times)}, "incident_line_not_written")


def _recorded() -> list[dict]:
    """The lines of incidents.jsonl and of its rotated file, those that read as one. Raises OSError when a file that is
    there cannot be read."""
    out = []
    path = incidents_log()
    for p in (path.with_name(path.name + ".1"), path):
        try:
            text = p.read_text(errors="replace")
        except FileNotFoundError:
            continue
        for line in text.splitlines():
            try:
                row = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if isinstance(row, dict) and _num(row.get("at")):
                out.append(row)
    return out


def summary(now: float) -> list[str]:
    """The lines of `swirlagent status` on the time to action: per window how many incidents ended with an action, and
    the median and the longest time to it, apart for the rule and the model. Raises OSError as `_recorded`."""
    rows = _recorded()
    if not rows:
        return ["no closed incident recorded yet"]
    out = []
    for window, name in WINDOWS:
        mine = [r for r in rows if -FUTURE_S <= now - r["at"] <= window]
        by = {who: [r for r in mine if r.get("acted_by") == who] for who in BY}
        out.append(f"{name}: {sum(map(len, by.values()))} of {len(mine)} incidents ended with an action")
        for who, acts in by.items():
            if not acts:
                continue
            took = [s["action"] for s in (r.get("seconds") for r in acts)
                    if isinstance(s, dict) and _num(s.get("action"))]
            unknown = len(acts) - len(took)
            out.append(f"  by the {who}: {len(acts)}"
                       + (f", median {span(int(statistics.median(took)))}, longest {span(int(max(took)))}"
                          if took else "")
                       + (f" ({unknown} with no time known)" if unknown else ""))
    return out
