"""The rule's hold: a rule isolates first, for five minutes, and the model's verdict decides how that ends.

Where the fallback rule or the rule for attacks on protected hosts applies to an incident, and the firewall can lengthen
a running action (it lists `action_extend`), the rule does not wait for a verdict: it isolates the host for HOLD_MINUTES
before the model is asked (`Pipeline._hold_first`; the conditions and the exceptions are the rules' own). Then:

- `real`: lengthened to the rule's minutes, or to the minutes the model gave for that device when the gate allows them;
- `unclear`: lengthened to the rule's minutes when a protected host was the target; else it runs out, and one warn asks
  a person to look;
- `false_alarm`: it runs out, and one info says so. It is not released: a model can be talked into a false alarm by text
  a device chose. The rule holds the incident again only once its score has grown;
- no verdict when it is about to end: lengthened to the rule's minutes, as the rule acts without a verdict.

The hold is an entry of `Incident.acted` like any action, `by` "rule", with `hold`: one of STATES, and with `score`, the
score its verdict was given at. The lengthening is the same action: the entry's `minutes` become its whole length. The
firewall announces the start and every lengthening itself, so the agent sends no message of its own for those; it tells
what the firewall cannot know: a hold that runs out, and a lengthening that was refused."""
from __future__ import annotations

from . import backstop, calibration, defense, incidents

HOLD_MINUTES = defense.HOLD_MINUTES
TOOL = "action_extend"
# "open": no verdict yet; "refused": a lengthening was refused, so it ends by itself
STATES = incidents.HOLD_STATES


def possible(listed, ceiling: int | None) -> bool:
    """May a rule hold first? Only when the firewall lists the tool that lengthens an action, and its ceiling for an
    action's whole length leaves room for a lengthening at the hold's end."""
    return {"isolate_device", TOOL} <= set(listed) and (ceiling is None or ceiling >= 2 * HOLD_MINUTES)


def running(incident, now: float) -> dict | None:
    """The incident's hold that runs now, whatever its state."""
    return next((a for a in reversed(incident.acted) if a.get("hold") in STATES and not a["released"]
                 and now < a["at"] + a["minutes"] * 60), None)


def undecided(incident, now: float) -> dict | None:
    """The incident's running hold whose end a verdict can still decide (a later look may judge it again)."""
    a = running(incident, now)
    return a if a is not None and a["hold"] in ("open", "unclear", "false_alarm") else None


def reopen(incident, now: float) -> None:
    """The rule may hold an incident again whose hold ended as a false alarm once its score has grown since."""
    last = next((a for a in reversed(incident.acted) if a.get("hold") in STATES), None)
    if last is not None and last["hold"] == "false_alarm" and running(incident, now) is None \
            and incident.score > last.get("score", 0) and not last.get("expiry_rearmed"):
        last["expiry_rearmed"] = True
        incident.fallback = incident.protected_rule = False


def start(dfn, channel, incident, mode: str, now: float, owner: calibration.Owner, model: bool) -> str:
    """The rule that applies to the incident isolates its host for HOLD_MINUTES, before the model is asked: the fallback
    rule, else the rule for attacks on protected hosts, each with its own conditions, exceptions, raise of the mode and
    words for what it could not do. Returns the mode afterwards."""
    mode = dfn.fallback(channel, incident, mode, "act", now, owner,
                        hold=defense.hold_reason(defense.rule_name(incident), model))
    if not incident.fallback and not defense.tried_now(incident, now):
        mode, _ = backstop.without_verdict(dfn, channel, incident, mode, now, owner, "act", "", hold=True, model=model)
    return mode
