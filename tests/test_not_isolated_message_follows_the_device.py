"""One NOT-isolated message an hour per device, also when the message is keyed by the address and the address goes to
another device within that hour (a DHCP lease that moved, or a static address somebody else took): the second device's
attack is news, the first one's is not told twice."""
import pytest

from swirlgate import actions, mcp
from tests.test_brain_act import conn, run_tool, sent  # noqa: F401  (fixtures)
from tests.test_flushed_static_address import MAC, SRC, Box

MAC_B = "02:00:5e:00:77:02"


def on_address(b, mac, lease):
    b.table[SRC] = mac
    (b.ctx.sys_root / "var/lib/swirlgate/dnsmasq.leases").write_text(
        f"{int(b.clock.now) + 86400} {mac} {SRC} x *\n" if lease else "")


def tell(b):
    run_tool("notify", b.ctx, severity="urgent", title=f"NOT isolated {SRC}", text="x", about={"isolate": SRC})


@pytest.mark.parametrize("lease", [True, False], ids=["lease", "static"])
def test_the_device_that_got_the_address_is_told_once_too(conn, sent, tmp_path, monkeypatch, lease):  # noqa: F811
    b = Box(conn, tmp_path, monkeypatch, "management", None)
    for step, mac in enumerate((MAC, MAC_B)):
        b.clock.now += 300
        on_address(b, mac, lease)
        tell(b)
        assert len(sent.msgs) == step + 1 and mac in sent.msgs[-1][2] + sent.msgs[-1][3]
        b.clock.now += 60
        with pytest.raises(mcp.CapFull, match="has had such a message in the last hour"):
            tell(b)                                       # the same device again
    b.clock.now += 300
    on_address(b, MAC, lease)                             # the first device back on it: it had its message
    with pytest.raises(mcp.CapFull, match="has had such a message in the last hour"):
        tell(b)
    assert len(sent.msgs) == 2


def test_a_message_that_saw_no_device_on_the_address_still_counts(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    """Nobody can say whose it was, so it stays the address's message of the hour."""
    b = Box(conn, tmp_path, monkeypatch, "management", None)
    b.table.clear()
    tell(b)
    b.clock.now += 300
    on_address(b, MAC_B, True)
    with pytest.raises(mcp.CapFull, match="has had such a message in the last hour"):
        tell(b)


def test_the_address_of_the_isolated_device_is_not_told(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    b = Box(conn, tmp_path, monkeypatch, "management", None)
    on_address(b, MAC, True)
    tell(b)
    b.clock.now += 300
    on_address(b, MAC_B, True)
    actions.add(conn, b.cfg, actions.ISOLATE, MAC_B, 10, actor="admin", reason="by hand", run=b.engine.nft, now=b.clock.now)
    with pytest.raises(mcp.CapFull, match="holds it now"):
        tell(b)
