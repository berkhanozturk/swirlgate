"""The brain's long poll: when `wait` answers, who may have it, and that a console that stops does not wait for it."""
import json
import os
import socket
import threading
import time

import pytest

from swirlgate import alert_stamp, brain, brain_local, brain_wait, db
from tests.test_brain_peer import directory  # noqa: F401 (a fixture)
from tests.test_web_brain import audit_actions, brain_env, call, paired_token, rpc, sent  # noqa: F401 (fixtures among them)
from tests.web_util import env, viewer  # noqa: F401

SLACK = 1.0                       # a look is every half second; the rest is a slow machine's


@pytest.fixture(autouse=True)
def fresh():
    brain_wait.start()
    yield
    assert not brain_wait._waiting
    brain_wait.start()


class Later:
    """The call in a thread, as the console runs it beside other calls."""

    def __init__(self, fn):
        self.answer, self.took = None, None
        began = time.monotonic()

        def run():
            self.answer = fn()
            self.took = time.monotonic() - began
        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        for _ in range(200):
            if brain_wait._waiting:
                return
            time.sleep(0.01)
        raise AssertionError("the call does not wait")

    def result(self, within=SLACK):
        self.thread.join(within)
        assert not self.thread.is_alive(), "the call still waits"
        return self.answer


def structured(answer) -> dict:
    result = answer["result"]
    assert result["isError"] is False
    return result["structuredContent"]


@pytest.fixture
def box(brain_env):                                                   # noqa: F811
    """(ask, bump, conn, admin): ask(seconds, after) as the paired brain, bump(which stamp)."""
    admin, bc, conn, _ = brain_env
    token = paired_token(brain_env)
    root = admin.app.state.sys_root

    def ask(seconds=25, after=0, **more):
        return structured(call(bc, token, "wait", {"seconds": seconds, "after": after, **more}))
    ask.token = token
    return ask, lambda path: alert_stamp.bump(root / path.relative_to("/")), conn, admin


STAMPS = pytest.mark.parametrize("path", [alert_stamp.ALERTS, alert_stamp.SIGN_INS], ids=["alert", "sign-in"])


@STAMPS
def test_a_change_since_the_last_answer_is_told_at_once(box, path):
    ask, bump, _, _ = box
    bump(path)
    began = time.monotonic()
    assert ask(after=0) == {"changed": True, "counter": 1}
    assert time.monotonic() - began < 0.5


@STAMPS
def test_a_change_during_the_wait_ends_it(box, path):
    ask, bump, _, _ = box
    waiting = Later(lambda: ask(after=0))
    bump(path)
    assert waiting.result() == {"changed": True, "counter": 1}


def test_a_counter_that_went_back_is_a_change_too(box):
    ask, bump, _, _ = box
    assert ask(after=7) == {"changed": True, "counter": 0}


def test_without_a_change_it_answers_when_the_time_is_over(box):
    ask, bump, _, _ = box
    bump(alert_stamp.ALERTS)
    began = time.monotonic()
    assert ask(seconds=1, after=1) == {"changed": False, "counter": 1}
    assert 1 <= time.monotonic() - began < 1 + SLACK


def test_a_second_call_ends_the_first(box):
    ask, bump, _, _ = box
    first = Later(lambda: ask())
    kept = next(iter(brain_wait._waiting.values()))
    second = threading.Thread(target=lambda: results.append(ask()), daemon=True)
    results = []
    second.start()
    assert first.result() == {"changed": False, "counter": 0}
    assert list(brain_wait._waiting.values()) != [kept] and results == []
    bump(alert_stamp.ALERTS)
    second.join(SLACK)
    assert results == [{"changed": True, "counter": 1}]


def test_a_brain_switched_offline_during_the_wait_ends_it(box):
    ask, _, conn, _ = box
    waiting = Later(lambda: ask())
    brain.set_online(conn, None, False, actor="admin")
    assert waiting.result() == {"changed": False, "counter": 0}


def test_a_new_pairing_ends_the_wait_of_the_old_one(box):
    ask, _, conn, _ = box
    waiting = Later(lambda: ask())
    brain.pair(conn, actor="admin", name="test")
    assert waiting.result() == {"changed": False, "counter": 0}


def test_an_offline_brain_does_not_have_it(box):
    ask, _, conn, admin = box
    brain.set_online(conn, None, False, actor="admin")
    names = [t["name"] for t in rpc(admin, ask.token, "tools/list").json()["result"]["tools"]]
    assert names == ["heartbeat"]
    error = call(admin, ask.token, "wait", {"seconds": 25, "after": 0})["error"]
    assert error["data"]["reason"] == "offline"
    assert not [a for _, a in audit_actions(conn) if "refused" in a]


def test_it_writes_no_audit_row(box):
    ask, _, conn, admin = box
    before = audit_actions(conn)
    ask(seconds=1)
    admin.app.state.mcp_flush()                                       # nor a counted one
    assert audit_actions(conn) == before


@pytest.mark.parametrize("args", [
    {}, {"seconds": 5}, {"after": 0}, {"seconds": 0, "after": 0}, {"seconds": 26, "after": 0}, {"seconds": True, "after": 0},
    {"seconds": 1.5, "after": 0}, {"seconds": "5", "after": 0}, {"seconds": 5, "after": -1}, {"seconds": 5, "after": None}])
def test_other_arguments_are_refused(box, args):
    ask, _, _, admin = box
    assert call(admin, ask.token, "wait", args)["result"]["isError"] is True


def test_the_heartbeat_is_answered_while_a_call_waits(box):
    ask, bump, _, admin = box
    waiting = Later(lambda: ask())
    began = time.monotonic()
    assert structured(call(admin, ask.token, "heartbeat", {}))["mode"] == "management"
    assert time.monotonic() - began < 1
    bump(alert_stamp.SIGN_INS)
    assert waiting.result()["changed"] is True


def test_a_failed_and_a_refused_sign_in_change_the_stamp_and_a_good_one_does_not(box):
    from swirlgate.web.app import FAIL_LIMIT
    from tests.web_util import PASSWORD
    ask, _, _, admin = box
    root, seen = admin.app.state.sys_root, []
    admin.cookies.clear()
    name = db.connect(admin.app.state.state_dir).execute("SELECT username FROM users").fetchone()[0]
    assert admin.post("/login", data={"username": name, "password": PASSWORD}, follow_redirects=False).status_code == 303
    assert alert_stamp.counter(root) == 0
    admin.cookies.clear()
    for _ in range(FAIL_LIMIT + 1):
        code = admin.post("/login", data={"username": "nobody", "password": "wrong password"}, follow_redirects=False).status_code
        seen.append((code, alert_stamp.read(root / alert_stamp.SIGN_INS.relative_to("/"))[0]))
    assert seen == [(401, n) for n in range(1, FAIL_LIMIT + 1)] + [(429, FAIL_LIMIT + 1)]


def test_a_stamp_that_cannot_be_written_costs_the_sign_in_nothing(box, monkeypatch):
    _, _, conn, admin = box
    monkeypatch.setattr(alert_stamp, "bump", lambda path: (_ for _ in ()).throw(OSError(30, "Read-only file system")))
    admin.cookies.clear()
    assert admin.post("/login", data={"username": "nobody", "password": "wrong"}, follow_redirects=False).status_code == 401
    assert audit_actions(conn)[-1][1] == "login.fail"


def test_a_stopping_console_ends_the_wait_within_a_second(box, monkeypatch, directory):         # noqa: F811
    """The console's own server with the real application, asked over the agent's socket, then told to stop as SIGTERM
    tells it. uvicorn waits for the open request, so the server ends only once the call was answered."""
    import uvicorn

    from swirlgate.web import serve
    ask, _, _, admin = box
    monkeypatch.setattr(brain_local, "agent_uid", os.getuid)
    path = directory / "agent.sock"
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = serve.Server(uvicorn.Config(admin.app, host="127.0.0.1", port=port, log_level="warning", lifespan="off",
                                         http=serve.Protocol), agent_socket=str(path))
    running = threading.Thread(target=server.run, daemon=True)
    running.start()
    for _ in range(200):
        if len(getattr(server, "servers", [])) == 2:
            break
        time.sleep(0.05)
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": "wait", "arguments": {"seconds": 25, "after": 0}}}).encode()

    def post() -> bytes:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(30)
            s.connect(str(path))
            s.sendall(b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Bearer "
                      + ask.token.encode() + b"\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
            out = b""
            while piece := s.recv(4096):
                out += piece
            return out
    waiting = Later(post)
    server.should_exit = True
    said = waiting.result(1.0)
    assert b" 200 " in said.split(b"\r\n")[0]
    assert json.loads(said.split(b"\r\n\r\n", 1)[1])["result"]["structuredContent"] == {"changed": False, "counter": 0}
    running.join(3)
    assert not running.is_alive()
    began = time.monotonic()
    late = brain_wait.wait("late", 25, 0, lambda: 0, lambda: True)    # nor does a call that comes now wait
    assert late == {"changed": False, "counter": 0} and time.monotonic() - began < 0.5
