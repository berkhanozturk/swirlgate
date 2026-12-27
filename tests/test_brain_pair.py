"""The brain's lighter action, `block_pair`: the tool (swirlgate/mcp.py) with the brain's own limits
(swirlgate/brain_act.py), its lengthening and release, and how the read tools show it."""
import json
from dataclasses import replace

import pytest

from swirlgate import actions, brain_act, mcp
from tests.test_brain_act import (T0, Clock, EnginePriv, brain_client, conn, ledger, make_cfg, make_ctx,  # noqa: F401
                                  refusals, run_tool, sent)

IN, OUT = "192.168.40.77", "203.0.113.7"
MAC = "02:00:00:aa:bb:cc"


@pytest.fixture(autouse=True)
def the_ruleset_has_the_sets(monkeypatch):
    monkeypatch.setattr(actions, "pair_sets", lambda rendered=None: True)


def rig(conn, root, extra="", leases="", mode="defense"):  # noqa: F811
    cfg, clock = make_cfg(extra), Clock()
    (root / "var/lib/swirlgate").mkdir(parents=True, exist_ok=True)
    (root / "var/lib/swirlgate/dnsmasq.leases").write_text(leases)
    engine = EnginePriv(conn, cfg, clock)
    return clock, engine, replace(make_ctx(conn, cfg, brain_client(cfg, mode), engine, clock), sys_root=root)


def pair(ctx, inside=IN, outside=OUT, **kw):
    return run_tool("block_pair", ctx, inside=inside, outside=outside, **({"reason": "uploads"} | kw))


def test_a_pair_starts_is_lengthened_and_released_by_the_brain(conn, tmp_path):  # noqa: F811
    _, engine, ctx = rig(conn, tmp_path)
    out = pair(ctx, minutes=5)
    assert (out["kind"], out["target"], out["minutes"], out["limit"]["used"]) == ("block_pair", f"{IN},{OUT}", 5, 1)
    assert "force" not in json.loads(engine.calls[0][2])
    assert ledger(conn) == [("block_pair", f"{IN},{OUT}", "brain:test", "uploads")]
    assert run_tool("action_extend", ctx, id=out["id"], minutes=30, reason="still going")["extended"] is True
    assert run_tool("action_release", ctx, id=out["id"], reason="over")["released"] is True
    assert [s.split()[0] for s in engine.nft.scripts] == ["add", "delete", "delete"]


def test_only_the_paired_brain_with_the_group_block_has_it(conn, tmp_path):  # noqa: F811
    from swirlgate.mcp_tokens import SCOPE_GROUPS
    tool = next(t for t in mcp.TOOLS if t.name == "block_pair")
    assert tool.group == "block" and tool.annotations == {"readOnlyHint": False, "destructiveHint": False}
    assert set(tool.required) <= set(tool.properties) and "force" not in tool.properties
    assert not any("block" in groups for groups in SCOPE_GROUPS.values())
    _, engine, ctx = rig(conn, tmp_path, mode="monitoring")
    with pytest.raises(mcp.ToolError, match="does not grant block"):
        pair(ctx)
    assert engine.calls == []


@pytest.mark.parametrize("args, match", [
    ({"minutes": 241}, "ceiling for the brain is 240"), ({"reason": ""}, "reason"), ({"inside": ""}, "inside: one value"),
    ({"outside": None}, "outside: one value"), ({"outside": f"{OUT},198.51.100.1"}, "outside: one value"),
    ({"inside": f"{IN},{OUT}"}, "inside: one value")])
def test_a_bad_argument_is_refused_before_the_engine(conn, tmp_path, args, match):  # noqa: F811
    _, engine, ctx = rig(conn, tmp_path)
    with pytest.raises(mcp.ToolError, match=match):
        pair(ctx, **args)
    assert engine.calls == [] and ledger(conn) == []


def test_a_protected_address_is_refused_as_either_end_and_not_repeated(conn, tmp_path):  # noqa: F811
    _, engine, ctx = rig(conn, tmp_path, '\n[actions]\nprotected = ["198.51.100.0/24", "192.168.40.64/27"]\n')
    for ends in ({"outside": "198.51.100.9"}, {}):
        with pytest.raises(mcp.ToolError, match="that target is protected") as e:
            pair(ctx, **ends)
        assert "/24" not in str(e.value) and "/27" not in str(e.value)
    upstream = next(str(n) for n in brain_act.always_protected(ctx.running()) if n.version == 4
                    and not any(n.overlaps(i) for i in actions.inside_nets(ctx.running(), engine.nft) if i.version == 4))
    n = len(engine.calls)
    with pytest.raises(mcp.ToolError, match="that target is protected"):
        pair(ctx, outside=upstream.partition("/")[0])
    assert len(engine.calls) == n and ledger(conn) == []            # what the box needs: refused without the engine


@pytest.mark.parametrize("tester", [IN, "192.168.40.64/27", MAC, OUT])
def test_a_tester_is_refused_as_an_end(conn, tmp_path, tester):  # noqa: F811
    _, engine, ctx = rig(conn, tmp_path, f'\n[actions]\ntesters = ["{tester}"]\n', leases=f"0 {MAC} {IN} scanner *\n")
    with pytest.raises(mcp.ToolError, match="declared tester"):
        pair(ctx)
    assert engine.calls == [] and refusals(conn)[0][1].startswith("block_pair: tester")


def test_the_wrong_way_round_and_covered_are_told_with_the_reason(conn, tmp_path):  # noqa: F811
    _, _, ctx = rig(conn, tmp_path)
    with pytest.raises(mcp.ToolError, match=f"wrong way round: {OUT}.*{IN}"):
        pair(ctx, inside=OUT, outside=IN)
    run_tool("block_ip", ctx, address=OUT, reason="x")
    with pytest.raises(mcp.ToolError, match="^action 1 already covers"):
        pair(ctx)
    assert [d.split(" — ")[0] for _, d in refusals(conn)] == ["block_pair: engine", "block_pair: covered"]


def test_a_pair_takes_a_place_of_the_hourly_limit_and_the_notice_names_the_path_and_the_device(conn, sent, tmp_path):  # noqa: F811
    cfg_limit = "actions_per_hour = 1\n"
    clock, engine, ctx = rig(conn, tmp_path, cfg_limit, leases=f"0 {MAC} {IN} laptop *\n")
    pair(ctx)
    for _ in range(2):
        with pytest.raises(mcp.ToolError, match="may start 1 actions an hour"):
            pair(ctx, outside="203.0.113.8")
    (_, severity, title, text, _), = sent.msgs
    assert severity == "urgent" and title.startswith(f"NOT blocked traffic between {IN} (MAC {MAC}) and 203.0.113.8: ")
    assert "a person should block it" in text and "laptop" not in title + text
    assert [r["detail"].split(" |")[0] for r in conn.execute(
        "SELECT detail FROM audit WHERE action = 'brain.notify.notdone'")] == [f"block {IN},203.0.113.8"]


def test_no_notice_for_a_path_that_a_person_has_closed_or_whose_device_is_held(conn, sent, tmp_path):  # noqa: F811
    clock, engine, ctx = rig(conn, tmp_path, "actions_per_hour = 1\n", leases=f"0 {MAC} {IN} laptop *\n")
    pair(ctx, outside="203.0.113.99")
    import time
    held = actions.add(conn, ctx.running(), "isolate_device", MAC, 30, actor="admin", reason="", run=engine.nft, now=time.time())
    with pytest.raises(mcp.ToolError, match="may start 1"):
        pair(ctx)
    assert sent.msgs == []
    actions.release(conn, held.id, actor="admin", run=engine.nft)
    actions.add(conn, ctx.running(), "block_ip", OUT, 30, actor="admin", reason="", run=engine.nft, now=time.time())
    with pytest.raises(mcp.ToolError, match="may start 1"):
        pair(ctx)
    assert sent.msgs == []


def test_the_actions_tool_and_host_view_give_the_ends_apart(conn, tmp_path):  # noqa: F811
    row = {"id": 1, "kind": "block_pair", "target": f"{IN},203.0.113.0/24", "seconds_left": 60, "created_at": T0,
           "expires_at": T0 + 600, "actor": "brain:test", "reason": "x"}
    other = row | {"id": 2, "kind": "block_ip", "target": "198.51.100.1"}
    _, engine, ctx = rig(conn, tmp_path)
    engine.answers["actions-status"] = (0, {"live": [row, other], "recent": []})
    live = run_tool("actions", ctx)["live"]
    assert (live[0]["inside"], live[0]["outside"]) == (IN, "203.0.113.0/24") and "inside" not in live[1]
    for address, ids in ((IN, [1]), ("192.168.40.78", [])):
        host = mcp._Host(ctx, ctx.running(), address)
        assert [a["id"] for a in mcp._host_actions(host)["live"]] == ids
