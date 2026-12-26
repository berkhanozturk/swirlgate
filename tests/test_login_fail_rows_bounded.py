"""A wrong password is an audit row, for a bounded number of them a minute: many sources together must not fill the
table. What is not listed is counted in one row."""
import pytest

from swirlagent import signals
from swirlgate import audit
from swirlgate.web import login_rows
from swirlgate.web.login_rows import FIRST_ONLY, MORE, ROWS, SOURCES, WINDOW, FailedSignins
from tests.test_login_limited_rows import attempt_from, rows
from tests.web_util import env  # noqa: F401


class Minute:
    """A FailedSignins on a clock of its own; its timer runs when the test says so."""

    def __init__(self):
        self.now, self.wrote, self.timers = 1000.0, [], []
        self.f = FailedSignins(self.wrote.append, clock=lambda: self.now, timer=self.timer)

    def timer(self, seconds, fn, args):
        self.timers.append((seconds, fn, args))
        return type("T", (), {"start": lambda s: None, "daemon": False})()


def more(count, sources):
    return login_rows.more_detail(count, sources, False)


def test_a_few_failures_all_have_their_row_and_nothing_is_counted():
    m = Minute()
    assert all(m.f.listed(f"192.0.2.{i}") for i in range(4) for _ in range(5))
    m.f.flush()
    assert m.wrote == [] and m.timers == []


def test_a_flood_is_bounded_and_the_count_is_kept():
    m = Minute()
    listed = sum(m.f.listed(f"198.51.100.{i % 100}") for i in range(500))
    assert listed == ROWS
    m.now += WINDOW
    assert m.f.listed("192.0.2.1")                       # the next minute starts anew
    assert m.wrote == [more(500 - ROWS, 100)]


def test_sources_that_fail_again_and_again_leave_room_for_one_that_fails_once():
    m = Minute()
    for i in range(400):
        m.f.listed(f"198.51.100.{i % 10}")
    assert all(m.f.listed(f"192.0.2.{i}") for i in range(FIRST_ONLY))
    assert not m.f.listed("192.0.2.200") and not m.f.listed("198.51.100.1")


def test_a_flood_that_stops_is_counted_by_the_timer_and_once():
    m = Minute()
    for i in range(ROWS + 1):
        m.f.listed(f"198.51.100.{i}")
    m.now += 5
    m.f.listed("203.0.113.1")
    [(seconds, fn, args)] = m.timers
    assert seconds == WINDOW
    m.now += WINDOW - 5
    fn(*args)
    assert m.wrote == [more(2, 2)]
    fn(*args)
    m.f.flush()
    assert len(m.wrote) == 1


def test_a_timer_of_a_minute_that_is_over_leaves_the_next_one_alone():
    m = Minute()
    for i in range(ROWS + 1):
        m.f.listed(f"198.51.100.{i}")
    m.now += WINDOW
    for i in range(ROWS + 3):
        m.f.listed(f"198.51.100.{i}")
    m.timers[0][1](*m.timers[0][2])
    assert m.wrote == [more(1, 1)]
    m.f.flush()
    assert m.wrote == [more(1, 1), more(3, 3)]


def test_the_sources_it_remembers_are_bounded_and_the_row_says_at_least():
    m = Minute()
    for i in range(ROWS + SOURCES + 7):
        m.f.listed(f"s{i}")
    m.f.flush()
    assert m.wrote == [f"{SOURCES + 7} more failed sign-ins from at least {SOURCES} sources in this minute were not listed"]


def test_a_row_that_cannot_be_stored_fails_no_sign_in(capsys):
    def broken(detail):
        raise OSError("disk full")
    f = FailedSignins(broken)
    for i in range(ROWS + 1):
        f.listed(f"s{i}")
    f.flush()
    assert "the count was not stored (OSError): 1 more" in capsys.readouterr().err


def test_the_console_lists_so_many_and_counts_the_rest(env, monkeypatch):      # noqa: F811
    client, csrf, stage, priv, running = env
    monkeypatch.setattr(login_rows, "ROWS", 6)
    monkeypatch.setattr(login_rows, "FIRST_ONLY", 3)
    codes = [attempt_from(client, f"192.0.2.{i}") for i in range(1, 4) for _ in range(3)]
    assert codes == [401] * 9
    client.app.state.failed_rows.flush()
    assert len(rows(running, "login.fail")) == 5          # three of the first, then the first one of each other source
    assert rows(running, MORE) == [(audit.NOT_SIGNED_IN, MORE, more(4, 2))]


@pytest.mark.parametrize("count, sources, capped", [(1, 1, False), (440, 100, False), (9000, SOURCES, True)])
def test_the_brain_reads_the_count_as_the_firewall_writes_it(count, sources, capped):
    m = signals._LOGIN_UNLISTED_RE.fullmatch(login_rows.more_detail(count, sources, capped))
    assert m is not None and int(m.group(1)) == count
