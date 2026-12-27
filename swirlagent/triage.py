"""Triage: one incident, one question to the model, one answer in a fixed shape.

`packet()` is what the model is shown: the incident's signals and their facts, the current mode, the timed actions
running now and, when the firewall lists `leases` for this brain and the host is an inside address or MAC, that
host's lease row (its host name is device-chosen text: wrapped as untrusted). When the firewall lists `host_view` and
the host is an inside address, the packet also holds `evidence`: the firewall's answer about that address, read once,
now, because it is what a model reads first; or `evidence_missing`, why there is none. `run()` is loop.run with task
`triage` (6 steps and 90 s with evidence, else 12 and 180 s; the model slot ahead of a waiting digest); the answer's
shape is `loop.TRIAGE_SCHEMA`.
The proposed `actions` are parsed and stored with the verdict, never executed here. `Guard` allows at most 12
triage runs in any hour, however the incidents arrive: whoever can make incidents would otherwise decide how often
the model is asked, and a hosted model costs money per call. With the owner's lists (calibration.Owner), the incident says `host_is` "this host is a
declared tester" (or "this host is protected") and lists `protected_targets`, the protected hosts its severe IDS
alerts or its scan (`zeek.scan`) were aimed at: the agent's words and addresses, from brain_config and the rules'
facts, never from a device. `evidence_of` is the agent's own ruling on whose the evidence is (defense.evidence_of), when it has
one: the same line the digest and the incident report read."""
from __future__ import annotations

import time
from collections import deque

from . import calibration, log, loop, signals
from .channel import ToolRefused

RUNS_PER_HOUR = 12
WITHOUT_EVIDENCE = loop.Budget(12, 180)      # the model has to read what the packet does not hold
SLOT_WAIT_S = 180                   # another task's call in the model slot is waited for this long, with evidence or without:
#                                     a triage that gave up on the slot is tried again only minutes later
EVIDENCE_MINUTES = 15               # the window the incident's own signals live in
SECTIONS = ("device", "alerts", "connections", "dns", "actions")     # of `host_view`, each with the owner's grant
# What goes from the evidence when the packet is too long for the model, in this order: the list, and how many of its first
# entries stay. The alert rows are newest first (the counts per rule still tell of the older ones), the peers and the
# names begin with the biggest.
DROP = (("alerts", "rows", 0), ("connections", "outside", 10), ("dns", "names", 10))
# Why the packet has no evidence, in the agent's own words: a refusal's text is the firewall's and may change
MISSING = {
    "not_triggered": "the firewall's own data does not show this host as triggered, and the mode grants no read of it",
    "not_granted": "the mode does not grant this read",
    "unknown_tool": "the mode does not grant this read",
    "offline": "the brain is switched offline",
}
MISSING_CAP = "the firewall's limit of such reads a minute is reached"
MISSING_OUTSIDE = "the firewall does not count this address among its inside networks"
MISSING_EMPTY = "no part of it could be read"
MISSING_OTHER = "the firewall did not give it"


class Guard:
    """At most `per_hour` runs per rolling hour; `busy_notice` is true once per hour."""

    def __init__(self, per_hour: int = RUNS_PER_HOUR) -> None:
        self.per_hour = per_hour
        self._runs: deque[float] = deque()
        self._notified: float | None = None

    def _trim(self, now: float) -> None:
        while self._runs and now - self._runs[0] >= 3600:
            self._runs.popleft()

    def allow(self, now: float) -> bool:
        """True (and the run is counted) when a run may start now."""
        self._trim(now)
        if len(self._runs) >= self.per_hour:
            return False
        self._runs.append(now)
        return True

    def busy_notice(self, now: float) -> bool:
        """True the first time it is asked in an hour: the one notification that the brain is kept busy."""
        if self._notified is None or now - self._notified >= 3600:
            self._notified = now
            return True
        return False


def _listed(channel, tool: str) -> bool:
    return any(t.get("name") == tool for t in channel.tools())      # ChannelDown is no "not listed"


def raw_lease(channel, host: str) -> dict | None:
    """The host's lease row as the firewall gave it (not wrapped: for the agent's own comparisons only)."""
    if host == "box" or not _listed(channel, "leases"):
        return None
    try:
        out = channel.call("leases")
    except ToolRefused:
        return None
    return next((r for r in out.get("leases", []) if isinstance(r, dict)
                 and host.lower() in (str(r.get("ip", "")).lower(), str(r.get("mac", "")).lower())), None)


def same_client_line(same: dict) -> str:
    """The report's line for the fixed-rule note."""
    return (f"Note (a fixed rule, not a verdict): this lease's DHCP client id was seen on {same['other_macs']} other "
            f"MAC{'s' if same['other_macs'] != 1 else ''} in the last hour ({', '.join(same['macs'])}; incidents "
            f"{', '.join(same['incidents'])}). The id is chosen by the device: likely one device changing its MAC, "
            "not proof of it.")


def _lease_row(channel, host: str) -> dict | None:
    if host == "box" or not _listed(channel, "leases"):
        return None
    try:
        out = channel.call("leases")
    except ToolRefused:
        return None
    rows = [r for r in out.get("leases", []) if isinstance(r, dict)
            and host.lower() in (str(r.get("ip", "")).lower(), str(r.get("mac", "")).lower())]
    if not rows:
        return None
    return loop.wrap_untrusted({"leases": rows[:1], "untrusted": out.get("untrusted") or ["leases[].hostname"]})["leases"][0]


def lease_macs(channel) -> dict[str, str]:
    """Address -> MAC from `leases` when it is listed (a protected or tester MAC matched to an address)."""
    if not _listed(channel, "leases"):
        return {}
    try:
        out = channel.call("leases")
    except ToolRefused:
        return {}
    return {str(r.get("ip")): str(r.get("mac")).lower() for r in out.get("leases", [])
            if isinstance(r, dict) and r.get("ip") and r.get("mac")}


HOLD_NOTE = "the rule's own five-minute hold of this incident's device, made before you were asked: your verdict decides its end"


def _running_actions(channel, incident=None) -> list[dict] | None:
    """The timed actions running now. The incident's own hold (ruleshold.py), while its end is open, is marked `hold`."""
    if not _listed(channel, "actions"):
        return None
    try:
        out = channel.call("actions")
    except ToolRefused:
        return None
    holds = {a["id"] for a in getattr(incident, "acted", ()) if a.get("id") and not a["released"]
             and a.get("hold") in ("open", "unclear", "false_alarm")}
    return [{**{k: a.get(k) for k in ("kind", "target", "seconds_left")}, **({"hold": HOLD_NOTE} if a.get("id") in holds else {})}
            for a in out.get("live", []) if isinstance(a, dict)][:20]


def _missing(e: ToolRefused) -> str:
    text = str(e)
    if e.reason in MISSING:
        return MISSING[e.reason]
    if text.startswith("host_view: at most "):
        return MISSING_CAP
    return MISSING_OUTSIDE if text.startswith("address: ") else MISSING_OTHER


def _evidence(channel, host: str, figures: dict) -> dict:
    """What the packet says of the firewall's view of the host: {"evidence": …}, {"evidence_missing": why}, or nothing
    when it is not to be asked (`box`, `noise`, a MAC, an outside address, a firewall that does not list the tool).
    `figures` gets the time the answer took."""
    if not signals._inside(host) or not _listed(channel, "host_view"):
        return {}
    started = time.monotonic()
    try:
        out = channel.call("host_view", {"address": host, "minutes": EVIDENCE_MINUTES})
    except ToolRefused as e:
        why = _missing(e)
    else:
        if any(isinstance(out.get(name), dict) for name in SECTIONS):
            return {"evidence": loop.wrap_untrusted(out)}
        why = MISSING_EMPTY
    finally:
        figures["evidence_ms"] = round((time.monotonic() - started) * 1000)
    log.event("triage_evidence_missing", why=why)
    return {"evidence_missing": why}


def fit(body: dict, room: int) -> None:
    """Take entries out of the packet's evidence until its JSON fits `room` characters or DROP has nothing more to give.
    `dropped` in the evidence counts what went, by list."""
    evidence = body["evidence"]
    for section, name, keep in DROP:
        part = evidence.get(section)
        items = part.get(name) if isinstance(part, dict) else None
        if not isinstance(items, list):
            continue
        while len(items) > keep and len(loop.compact(body)) > room:
            items.pop()
            gone = evidence.setdefault("dropped", {})
            gone[f"{section}.{name}"] = gone.get(f"{section}.{name}", 0) + 1


def peers_of(body: dict) -> list[str]:
    """The outside addresses the packet's evidence shows as the host's peers. Zeek's list is of outside peers by the
    firewall's own reckoning; an alert's peer can be another inside host, which is no outside end of a path."""
    from .defense import norm_addr
    evidence = body.get("evidence") if isinstance(body.get("evidence"), dict) else {}

    def rows(section: str, name: str) -> list[dict]:
        part = evidence.get(section)
        items = part.get(name) if isinstance(part, dict) else None
        return [r for r in items if isinstance(r, dict)] if isinstance(items, list) else []
    found = [norm_addr(r.get("peer")) for r in rows("alerts", "rows") if not signals._inside(r.get("peer"))] \
        + [norm_addr(r.get("address")) for r in rows("connections", "outside")]
    return list(dict.fromkeys(a for a in found if a))


def packet(incident, channel, mode: str, owner: calibration.Owner | None = None, ceiling: int | None = None,
           same: dict | None = None, figures: dict | None = None) -> dict:
    """Everything the model starts with. Signal facts are the rules' own (no device text outside a wrapper).
    `ceiling`: the firewall's `max_action_minutes`, so the model asks for what it may have. `figures`: gets
    `evidence_ms` when the firewall was asked for the evidence."""
    owner = owner or calibration.NOBODY
    out = {"task": "triage", "mode": mode,
           "incident": {"id": incident.id, "host": incident.host, "score": incident.score,
                        "signals": [{"code": s.code, "weight": s.weight, "facts": s.facts} for s in incident.signals]}}
    if ceiling is not None:
        out["limits"] = {"max_action_minutes": ceiling}
    if same:
        # The agent's fact (MACs and incident ids it saw), never the device's client id text itself
        out["incident"]["same_dhcp_client_on_other_macs"] = {"count": same["other_macs"], "macs": same["macs"],
                                                             "incidents": same["incidents"]}
    lease = _lease_row(channel, incident.host)
    if lease is not None:
        out["lease"] = lease
    elif incident.host not in ("box", "noise"):
        # A static-address host has no lease, so the packet holds no MAC for it, and a model that names only the MACs it is
        # shown would propose nothing; the firewall's neighbour table ties it (when `neighbours` is granted, as in defense):
        # the same {"ip", "mac"} the rules use, one MAC only.
        from . import defense
        found = defense.neighbour_macs(channel, incident.host)
        if len(found) == 1:
            out["neighbour"] = {"ip": defense.norm_addr(incident.host), "mac": next(iter(found))}
    from .defense import evidence_of
    if (line := evidence_of(incident)) is not None:
        # Whose the evidence is, by the agent's own ruling (never a device's words): a look again at an incident whose
        # verdict was refused as another device's, or whose evidence is split between two
        out["incident"]["evidence_of"] = line
    spared = owner.spared(incident.host, lease) if incident.host != "box" else None
    if spared is not None:
        out["incident"]["host_is"] = calibration.note_of(spared)
    if owner.protected and incident.host != "box":
        hit = calibration.protected_targets(incident, owner, lease_macs(channel) if owner.protected.macs else None)
        if hit:
            out["incident"]["protected_targets"] = hit
    actions = _running_actions(channel, incident)
    if actions is not None:
        out["running_actions"] = actions
    # Last: a packet still too long for the model is cut at its end
    out.update(_evidence(channel, incident.host, {} if figures is None else figures))
    return out


def run(incident, channel, model, mode: str, owner: calibration.Owner | None = None,
        ceiling: int | None = None, same: dict | None = None, on_slot=None) -> loop.Outcome:
    figures: dict = {}
    body = packet(incident, channel, mode, owner, ceiling, same, figures)
    if "evidence" in body:
        fit(body, loop.packet_room(model, "triage"))
    if figures:
        figures["evidence_bytes"] = len(loop.compact(body["evidence"])) if "evidence" in body else 0
    out = loop.run("triage", body, channel=channel, model=model, on_slot=on_slot, slot_wait=SLOT_WAIT_S, figures=figures,
                   budget=None if "evidence" in body else WITHOUT_EVIDENCE)
    out.peers = peers_of(body)              # of what is left after `fit`: what the model was shown
    return out
