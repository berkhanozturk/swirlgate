"""A block of an address is no isolation of the device on it."""
from pipeline_fakes import Scripted
from test_decision_and_clock_cases import owner_ms, rnd, severe
from test_decision_table import ISOLATE, NOW, SRC, Fw

from swirlagent import hold, incidents
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal


def test_still_running_can_leave_the_blocks_out():
    [inc] = incidents.Book().add([Signal("ids.severe", "192.0.2.9", 5, {"count": 2})], NOW)
    inc.did({"kind": "block_ip", "target": "192.0.2.9", "minutes": 30, "at": NOW, "released": False, "by": "model", "id": 3})
    assert hold.still_running(inc, NOW + 1) == {"192.0.2.9"}
    assert hold.still_running(inc, NOW + 1, blocks=False) == set()


def test_an_isolation_that_was_not_done_is_said_first_while_only_a_block_runs():
    """The device's MAC is not known, its address is blocked by the brain: the verdict wants it isolated, which nothing
    does. The message begins with what was not done, as it does without the block."""
    class NoTie(Fw):
        def call(self, tool, args=None):
            if tool == "leases":
                return {"leases": []}
            if tool == "neighbours":
                return {"neighbours": []}
            return super().call(tool, args)

    def titles(block):
        ch = NoTie("defense", "brain:test", NOW - 5000)
        by_address = {**ISOLATE, "actions": [{"kind": "isolate_device", "target": SRC, "minutes": 30, "reason": "x"}]}
        p = Pipeline(owner_ms(Scripted(by_address), protected=()), book=incidents.Book(), save=False)
        [inc] = p.book.add([severe(SRC, NOW - 5, targets=("192.0.2.77",), count=8)], NOW - 3)
        if block:
            inc.did({"kind": "block_ip", "target": SRC, "minutes": 30, "at": NOW - 2, "released": False, "by": "model", "id": 3})
        rnd(p, ch, NOW)
        return [a["title"] for t, a in ch.calls if t == "notify"]
    assert [t for t in titles(False) if f"NOT isolated {SRC}" in t]
    assert [t for t in titles(True) if f"NOT isolated {SRC}" in t], titles(True)
