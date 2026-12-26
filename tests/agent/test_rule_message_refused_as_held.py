"""A rule's message the firewall refuses because an isolation holds the device: the incident says who holds it, as after a
verdict's message."""
from test_decision_table import NOW

from swirlagent import hold, incidents, notices
from swirlagent.signals import Signal

HELD = ("about.isolate: 192.0.2.9 has had its action: the firewall's action 7 holds it now (until 14:00) (12 min left)")


def test_a_rules_message_refused_as_held_leaves_the_line_that_says_who_holds_it():
    [inc] = incidents.Book().add([Signal("ids.severe", "192.0.2.9", 5, {"count": 2})], NOW)
    inc.protected_rule = True
    for left in ("(12 min left)", "(11 min left)"):               # once per hold, not once per refusal
        notices.LAST_REFUSAL[0] = HELD.replace("(12 min left)", left)
        hold.untell_if_held(inc, False)
    lines = [e["what"] for e in inc.log if e["what"].endswith(hold.HELD_TAIL)]
    assert lines == ["192.0.2.9 is already isolated (the firewall's action 7, 12 min left): nothing more to do while it runs."]
