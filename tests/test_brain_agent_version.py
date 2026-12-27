"""The tools an older agent does not know (`block_pair`, `action_extend`, `wait`) are the brain's only with an agent whose
heartbeat said a version that knows them: an older agent would hand them to its model."""
import pytest

from swirlgate import brain, brain_act
from tests.test_web_brain import brain_env, rpc, sent, tool_names  # noqa: F401
from tests.web_util import env  # noqa: F401

NEWER = {"block_pair", "action_extend", "wait"}
KNOWN = {"block_ip", "isolate_device", "action_release"}
ARGS = {"block_pair": {"inside": "192.168.40.77", "outside": "203.0.113.7", "reason": "uploads"},
        "action_extend": {"id": 1, "minutes": 30, "reason": "still going"},
        "wait": {"seconds": 1, "after": 0}}


@pytest.mark.parametrize("version, knows", [
    ("0.0.67", True), ("0.0.67~pre1", True), ("0.0.67~~", True), ("0.0.67+bench1", True), ("0.0.67-1", True),
    ("0.0.68", True), ("0.0.100", True), ("0.1.0", True), ("0.1", True), ("1", True),
    ("0.0.66", False), ("0.0.66+bench9", False), ("0.0.9", False), ("0.0", False), ("", False), (None, False),
    ("0.0.0+dev", False), ("unknown", False), ("v0.0.67", False), ("0.0.67rc1", False), ("0.0.67 or newer", False),
    ("0..67", False), ("\u0660.\u0660.\u0666\u0667", False)])
def test_which_versions_know_the_newer_tools(version, knows):
    assert brain_act.agent_knows(version) is knows


def paired(brain_env, said):  # noqa: F811
    """A brain in defense whose agent has sent one heartbeat with this version (None: one without a version)."""
    admin, bc, conn, _ = brain_env
    token = brain.pair(conn, actor="admin", name="test")
    conn.execute("UPDATE brain SET mode = 'defense', mode_since = strftime('%s', 'now')")
    beat = {} if said is None else {"agent_version": said}
    assert rpc(bc, token, "tools/call", {"name": "heartbeat", "arguments": beat}).json()["result"]["isError"] is False
    return bc, conn, token


def call(bc, token, tool, args=None):
    return rpc(bc, token, "tools/call", {"name": tool, "arguments": args or {}}).json()


@pytest.mark.parametrize("said, words", [("0.0.66", "is 0.0.66"), (None, "did not say a version"),
                                         ("0.0.0+dev", "is 0.0.0+dev"), ("<b>x", "did not say a version")])
def test_an_agent_that_does_not_know_them_neither_sees_nor_calls_them(brain_env, said, words):  # noqa: F811
    bc, conn, token = paired(brain_env, said)
    assert tool_names(bc, token) & (NEWER | KNOWN) == KNOWN
    for tool in sorted(NEWER):
        err = call(bc, token, tool, ARGS[tool])["error"]
        assert err["message"] == (f"tool '{tool}' needs an agent of version 0.0.67 or newer, and this one {words}: "
                                  "upgrade swirlagent") and err["data"] == {"reason": "agent_version"}
        rows = conn.execute("SELECT actor, detail FROM audit WHERE action = 'brain.refused' AND detail LIKE ?",
                            (f"{tool}: agent %",)).fetchall()
        # Only a refused act tool is the owner's to read: a refused `wait` changes nothing and leaves no row.
        assert [tuple(r) for r in rows] == ([] if tool == "wait" else [("brain:test", f"{tool}: agent \u2014 {err['message']}")])
    assert conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 0
    assert call(bc, token, "brain_config")["result"]["structuredContent"]["limits"]["extend_actions"] is False


@pytest.mark.parametrize("said", ["0.0.67", "0.0.67~pre1", "0.0.68", "0.1.0"])
def test_an_agent_that_knows_them_has_them_and_is_told_so(brain_env, said):  # noqa: F811
    bc, _, token = paired(brain_env, said)
    assert NEWER <= tool_names(bc, token)
    assert call(bc, token, "action_extend", ARGS["action_extend"])["result"]["isError"] is True     # there is no action 1
    assert call(bc, token, "brain_config")["result"]["structuredContent"]["limits"]["extend_actions"] is True


def test_the_mode_answers_before_the_version_and_an_upgrade_counts_from_its_first_heartbeat(brain_env):  # noqa: F811
    bc, conn, token = paired(brain_env, "0.0.66")
    call(bc, token, "heartbeat", {"agent_version": "0.0.67"})
    assert NEWER <= tool_names(bc, token)
    call(bc, token, "heartbeat", {"agent_version": "0.0.66"})                       # and so does going back
    assert not NEWER & tool_names(bc, token)
    conn.execute("UPDATE brain SET mode = 'monitoring'")
    assert "which the monitoring mode does not grant" in call(bc, token, "block_pair", ARGS["block_pair"])["error"]["message"]
