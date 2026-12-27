"""Between two rounds the monitor waits for the firewall's word that something changed: when it asks, what brings a round
forward and how often, and what it does with a firewall that has no `wait` or refuses it."""
import threading
import time

import pytest
from swirlagent import channel, daemon, loop, modelcfg, monitor
from swirlagent.channel import ChannelDown, ToolRefused, Unauthorized
from agent_fakes import FAKE_TOKEN, firewall, heartbeat_answer  # noqa: F401  (a fixture)
from test_agent_daemon import Clock, FakeChannel, on, recorder


class Chan:
    """Answers `wait` from a script (the last answer repeats): a dict, or an exception to raise."""

    def __init__(self, *answers, listed=True):
        self.answers, self.listed = list(answers), listed
        self.asked, self.lists = [], 0

    def tools(self):
        self.lists += 1
        return [{"name": n} for n in (("alerts", "wait") if self.listed else ("alerts",))]

    def call(self, tool, args=None, read_timeout=None):
        assert tool == "wait"
        self.asked.append((args["seconds"], args["after"], read_timeout))
        out = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(out, Exception):
            raise out
        return out


def poll(clock):
    """A LongPoll on a fake clock; `slept` lists what it slept."""
    p = monitor.LongPoll(clock=clock, sleep=lambda s: p.slept.append(s))
    p.slept = []
    return p


YES, NO = {"changed": True, "counter": 5}, {"changed": False, "counter": 5}


# --- one question ----------------------------------------------------------------------------------------------------

def test_it_asks_for_the_time_left_at_most_25_seconds_with_the_last_counter_and_five_seconds_to_answer():
    p, ch = poll(Clock()), Chan(YES)
    assert [p(ch, left) for left in (29.9, 12.7, 1.0)] == [True] * 3
    assert ch.asked == [(25, 0, 30), (12, 5, 17), (1, 5, 6)]
    assert ch.lists == 1                                              # the list is read once, not before every question


def test_less_than_a_second_is_slept():
    p, ch = poll(Clock()), Chan(YES)
    assert p(ch, 0.9) is None and ch.asked == [] and ch.lists == 0


def test_no_change_in_the_whole_time_asks_again_and_an_early_no_first_takes_a_second():
    clock = Clock()
    p, ch = poll(clock), Chan(NO)
    ch.call = lambda *a, _call=ch.call, **k: (setattr(clock, "now", clock.now + took), _call(*a, **k))[1]
    took = 25
    assert p(ch, 30) is False and p.slept == []
    took = 0
    assert p(ch, 30) is False and p.slept == [1]                      # a console that stops, a brain switched offline


def test_a_firewall_without_the_tool_is_looked_at_once_a_minute_and_never_asked():
    clock = Clock()
    p, ch = poll(clock), Chan(YES, listed=False)
    for clock.now in (0.0, 30.0, 59.0):
        assert p(ch, 30) is None
    assert ch.asked == [] and ch.lists == 1
    clock.now, ch.listed = 60.0, True                                 # upgraded meanwhile
    assert p(ch, 30) is True


@pytest.mark.parametrize("bad", [ToolRefused("the brain is offline", "offline"), ToolRefused("no tool named 'wait'", "unknown_tool"),
                                 {}, {"changed": True}, {"changed": True, "counter": "5"}, {"changed": True, "counter": True}])
def test_a_refused_or_useless_answer_is_not_asked_again_for_a_minute(bad):
    clock = Clock()
    p, ch = poll(clock), Chan(bad, YES)
    for clock.now in (0.0, 30.0, 59.9):
        assert p(ch, 30) is None
    assert len(ch.asked) == 1
    clock.now = 60.0
    assert p(ch, 30) is True and ch.lists == 2


def test_channel_down_goes_up_and_pauses_it_too():
    clock = Clock()
    p, ch = poll(clock), Chan(ChannelDown("gone"), YES)
    with pytest.raises(ChannelDown):
        p(ch, 30)
    clock.now = 59.0
    assert p(ch, 30) is None
    clock.now = 60.0
    assert p(ch, 30) is True


def test_the_channel_gives_one_call_its_own_time_to_answer(firewall, monkeypatch):        # noqa: F811
    monkeypatch.setattr(channel, "READ_TIMEOUT", 0.2)
    firewall.delay = 0.6
    ch = channel.Channel(FAKE_TOKEN)
    assert ch.call("wait", {"seconds": 1, "after": 0}, read_timeout=5)
    with pytest.raises(ChannelDown, match="timed out"):
        ch.call("heartbeat")


def test_a_model_is_never_offered_it():
    assert all("wait" in deny for deny in loop.DENY.values())


# --- in the daemon ---------------------------------------------------------------------------------------------------

def rounds(tmp_path, wait, seconds=100, behaviour=None, run=None):
    """(when the rounds started, (when, seconds given) of each `wait`, when the heartbeats came) on a fake clock that moves
    half a second at a time and stops moving when an answer wakes the loop, as the daemon's own sleep does. `wait(n)` is
    the n-th answer: (how long it took, what it says)."""
    tmp_path.mkdir(exist_ok=True)
    clock, calls, asked, over = Clock(), [], [], threading.Event()

    def asks(ch, left):
        asked.append((clock.now, left))
        took, said = wait(len(asked))
        end = clock.now + took
        while clock.now < end and not over.is_set():
            time.sleep(0.0005)
        if isinstance(said, Exception):
            raise said
        return said

    def sleep(s):
        end = clock.now + s
        while clock.now < end:
            time.sleep(0.003)                                         # the threads move
            if not d._wake.empty():
                return d._wake.get()
            clock.now = min(end, clock.now + 0.5)
            if clock.now > seconds:
                return d.stop()
        time.sleep(0.003)
    job = daemon.Job("monitor", 30, run or recorder(calls, clock, "monitor"), after_beat=True, retry=15, background=True, wait=asks)
    ch = FakeChannel(clock, behaviour or (lambda t: on()))
    d = daemon.Daemon(ch, jobs=[job], state_path=tmp_path / "state.json", clock=clock, wall=lambda: 1_000_000 + clock.now,
                      wait=sleep, signals=False)
    d.run()
    over.set()
    return [t for _, t in calls], asked, ch.beats


def gaps(times):
    return [b - a for a, b in zip(times, times[1:])]


def test_a_change_starts_the_round_at_once(tmp_path):
    times, asked, _ = rounds(tmp_path, lambda n: (10, True) if n == 1 else (0, None), seconds=29)
    assert len(times) == 2 and 0 <= times[1] - (asked[0][0] + 10) <= 1


def test_early_rounds_are_five_seconds_apart_however_often_it_changes_and_the_log_says_it_once_a_minute(tmp_path, capsys):
    times, _, _ = rounds(tmp_path, lambda n: (0, True), seconds=59)
    assert len(times) >= 8 and min(gaps(times)[1:]) >= daemon.EARLY_EVERY == 5
    assert capsys.readouterr().err.count("early_run job=monitor") == 1


def test_without_an_answer_the_rounds_keep_their_interval(tmp_path):
    times, asked, _ = rounds(tmp_path, lambda n: (0, None))
    assert len(times) == 4 and all(30 <= g <= 32 for g in gaps(times))
    assert len(asked) == len(times)                                   # once after each round, then the sleep


def test_no_change_is_asked_again_until_the_round_is_due(tmp_path):
    times, asked, _ = rounds(tmp_path, lambda n: (25 if n % 2 else 4.5, False), seconds=59)
    assert len(times) == 2 and 30 <= gaps(times)[0] <= 32
    assert [round(left) for _, left in asked[:3]] == [30, 5, 30]      # 25 and 4.5 seconds, then the next round's


def test_a_wait_that_fails_is_a_round_that_could_not_reach_the_firewall(tmp_path, capsys):
    times, asked, _ = rounds(tmp_path, lambda n: (2, ChannelDown("gone")) if n == 1 else (0, None), seconds=40)
    assert 15 <= times[1] - (asked[0][0] + 2) <= 17 and "job_failed job=monitor" in capsys.readouterr().err


def test_a_refused_token_in_the_wait_holds_the_jobs_like_one_in_a_round(tmp_path, capsys):
    times, asked, _ = rounds(tmp_path, lambda n: (0, Unauthorized("no")),
                             behaviour=lambda t: Unauthorized("no") if t else on())
    assert len(times) == 1 and len(asked) == 1 and capsys.readouterr().err.count("refused kind=token") == 1


def test_after_a_failed_round_and_offline_nothing_is_asked(tmp_path):
    def fails(ch):
        raise ChannelDown("gone")
    assert rounds(tmp_path / "a", lambda n: (0, True), run=fails)[1] == []
    off = heartbeat_answer("offline", online_since=None, offline_at="2026-11-26T22:00:00Z")
    assert rounds(tmp_path / "b", lambda n: (0, True), behaviour=lambda t: off)[:2] == ([], [])


def test_the_heartbeat_keeps_its_time_while_a_wait_hangs_and_so_does_the_round(tmp_path):
    times, asked, beats = rounds(tmp_path, lambda n: (1000, None))
    assert len(asked) == 1 and len(times) == 4                        # the open question goes on; no second one beside it
    assert all(30 <= g <= 32 for g in gaps(times)) and all(g == 15 for g in gaps(beats))


def test_a_change_heard_during_a_round_brings_the_next_one_forward(tmp_path):
    clock_of = []

    def slow(ch):
        clock_of.append(ch.clock.now)
        end = ch.clock.now + (6 if len(clock_of) == 2 else 0)
        while ch.clock.now < end:
            time.sleep(0.0005)
    _, asked, _ = rounds(tmp_path, lambda n: (32, True) if n == 1 else (0, None), run=slow, seconds=60)
    assert 30 <= clock_of[1] <= 32 and clock_of[2] - clock_of[1] <= 8


# --- the whole watch, in real time -----------------------------------------------------------------------------------

class Firewall:
    """The firewall's side as the agent meets it: a counter, and a `wait` that looks at it twice a second."""

    def __init__(self):
        self.counter, self.waiting, self.rounds = 7, threading.Event(), []

    def tools(self):
        return [{"name": n} for n in ("heartbeat", "alerts", "events", "uplink", "doctor", "wait")]

    def call(self, tool, args=None, read_timeout=None):
        if tool == "heartbeat":
            return on() | {"mode": "management"}
        if tool == "events":
            return {"events": [], "last_id": 1}
        if tool == "alerts":
            self.rounds.append((time.monotonic(), self.counter))
        if tool != "wait":
            return {}
        end = time.monotonic() + args["seconds"]
        while self.counter == args["after"] and time.monotonic() < end:
            self.waiting.set()
            time.sleep(0.5)
        return {"changed": self.counter != args["after"], "counter": self.counter}


def test_the_round_that_sees_a_severe_alert_starts_within_two_seconds_at_a_30_second_interval(tmp_path):
    fw, model = Firewall(), modelcfg.ModelState()
    job = monitor.monitor_job(model, lambda: "management", hook=lambda ch, prev, cur: None)
    assert daemon.every(job) == 30
    d = daemon.Daemon(fw, jobs=[job], state_path=tmp_path / "state.json", signals=False)
    thread = threading.Thread(target=d.run, daemon=True)
    thread.start()
    try:
        assert fw.waiting.wait(10)                                    # the first round, and the one that learns the counter
        before = len(fw.rounds)
        time.sleep(daemon.EARLY_EVERY)                                # past the floor under early rounds
        assert len(fw.rounds) == before
        changed = time.monotonic()
        fw.counter += 1
        while len(fw.rounds) == before and time.monotonic() < changed + 10:
            time.sleep(0.01)
        at, counter = fw.rounds[before]
        assert at - changed < 2 and counter == fw.counter
    finally:
        d.stop()
        thread.join(5)
    assert not thread.is_alive()                                      # an open question does not hold the stop
