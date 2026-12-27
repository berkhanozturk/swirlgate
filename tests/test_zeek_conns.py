"""One origin's connections from Zeek's conn.log (swirlgate/addons/zeek_conns.py), from log files the tests write."""
import gzip
import json
import os
import time

import pytest

from swirlgate import priv, privsock, verbs
from swirlgate.addons import suricata_alerts, zeek_conns
from swirlgate.apply import Paths
from tests.conftest import EXAMPLE

NOW = 1_795_600_000.0
HOST = "192.168.40.21"
OUTSIDE = "198.51.100.7"


@pytest.fixture
def logs(tmp_path):
    """Zeek's directories as zeekctl leaves them: `logs/current` is a link to the logger's directory in the spool."""
    root = tmp_path / "opt/zeek"
    (root / "spool/logger-1").mkdir(parents=True)
    (root / "logs").mkdir()
    (root / "logs/current").symlink_to(root / "spool/logger-1")
    return root / "logs"


def inside():
    from swirlgate import config
    return suricata_alerts.inside_networks(config.loads(EXAMPLE.read_text())[0])


def conn(ago, resp=OUTSIDE, port=443, orig=HOST, dur=1.5, out=100, into=1000, state="SF", proto="tcp", **over):
    """One line as Zeek writes it, of a connection that ended `ago` seconds ago."""
    rec = {"ts": round(NOW - ago - dur, 6), "uid": "C1", "id.orig_h": orig, "id.orig_p": 40000, "id.resp_h": resp,
           "id.resp_p": port, "proto": proto, "duration": dur, "orig_bytes": out, "resp_bytes": into,
           "conn_state": state, "local_orig": True, "local_resp": False}
    return json.dumps(rec | over, separators=(",", ":")) + "\n"


def write(logs, *lines, name="conn.log"):
    (logs / "current" / name).write_text("".join(lines))


def stamp(ago):
    return time.localtime(NOW - ago)


def archive(logs, begun_ago, *lines, text=None):
    day = logs / time.strftime("%Y-%m-%d", stamp(begun_ago))
    day.mkdir(exist_ok=True)
    f = day / time.strftime("conn.%H:%M:%S-23:59:59.log.gz", stamp(begun_ago))
    f.write_bytes(gzip.compress("".join(lines).encode()) if text is None else text)
    return f


def beside(begun_ago):
    return time.strftime("conn.%Y-%m-%d-%H-%M-%S.log", stamp(begun_ago))


def read(logs, minutes=15, address=HOST, **over):
    return zeek_conns.origin(address, minutes, inside(), logs=logs, now=NOW, **over)


def test_a_regular_outside_peer_has_its_totals_and_its_rhythm(logs):
    lines = [conn(60 * i + (3 if i % 5 == 0 else 0), out=200, into=50) for i in range(12, 0, -1)]
    lines += [conn(30, "203.0.113.5", 80, out=10, into=90_000, dur=42.0),
              conn(20, "203.0.113.9", 123, proto="udp", state="S0", out=48, into=0),
              conn(10, orig="192.168.40.22")]
    write(logs, conn(4000), *lines)                                  # older than the window: the log reaches past it
    out = read(logs)
    assert out["available"] and out["complete"] is True and out["covered_s"] == 900 and out["skipped"] == 0
    assert out["connections"] == 14 and out["failed"] == 1
    assert out["bytes_out"] == 12 * 200 + 58 and out["bytes_in"] == 12 * 50 + 90_000
    assert [p["address"] for p in out["peers"]] == ["203.0.113.5", OUTSIDE, "203.0.113.9"] and out["peers_total"] == 3
    big, regular, _ = out["peers"]
    assert big == {"address": "203.0.113.5", "port": 80, "proto": "tcp", "connections": 1, "bytes_out": 10,
                   "bytes_in": 90_000, "first_at": int(NOW - 72), "last_at": int(NOW - 30), "longest_s": 42.0}
    assert regular["connections"] == 12 and regular["gap_seconds"] == 60.0 and regular["regular"] == 1.0


def test_gaps_are_told_from_six_connections_and_uneven_ones_are_not_regular(logs):
    starts = (800, 790, 500, 480, 200, 100)
    write(logs, *(conn(a) for a in starts), *(conn(a, "203.0.113.5") for a in sorted(starts[:5], reverse=True)))
    six, five = read(logs)["peers"]
    assert six["connections"] == 6 and six["gap_seconds"] == 100.0 and six["regular"] == 0.2
    assert five["connections"] == 5 and not {"gap_seconds", "regular"} & set(five)


def test_a_scan_inside_counts_in_the_totals_and_is_no_outside_peer(logs):
    sweep = [conn(100, f"192.168.50.{i}", 445, state="S0", dur=0.0, out=0, into=0) for i in range(1, 101)]
    # what never leaves the origin's own network is no outside peer either
    near = [conn(50, a, 5353, proto="udp") for a in ("224.0.0.251", "255.255.255.255", "ff02::fb", "fe80::1")]
    write(logs, *sweep, *near)
    out = read(logs)
    assert out["connections"] == 104 and out["failed"] == 100
    assert out["peers"] == [] and out["peers_total"] == 0


def test_only_the_peers_with_the_most_bytes_are_listed(logs):
    write(logs, *(conn(300 - i, f"198.51.100.{i}", out=i, into=0) for i in range(1, 31)))
    out = read(logs)
    assert len(out["peers"]) == zeek_conns.PEERS and out["peers_total"] == 30
    assert out["peers"][0]["address"] == "198.51.100.30" and out["bytes_out"] == sum(range(1, 31))


def test_an_ipv6_origin_is_found_however_it_is_written(logs):
    write(logs, conn(9, "2001:db8:ff::7", orig="2001:DB8:0::21"))
    assert read(logs, address="2001:db8::21")["peers"][0]["address"] == "2001:db8:ff::7"


def test_a_file_larger_than_the_cap_gives_its_newest_part_and_says_so(logs):
    write(logs, *(conn(800 - i, f"198.51.100.{i % 9 + 1}") for i in range(790)))
    line = len(conn(100))
    out = read(logs, budget=200 * line)
    assert out["complete"] is False and out["read_bytes"] <= 200 * line
    assert 150 < out["connections"] < 200 and out["skipped"] == 0      # the line that was cut is no bad line
    assert 150 < out["covered_s"] < 220
    assert out["peers"][0]["last_at"] == int(NOW - 11)


def test_the_time_cap_ends_the_read(logs):
    write(logs, *(conn(800 - i) for i in range(790)))
    clock = iter([0.0] + [0.001 * i for i in range(100)] + [zeek_conns.READ_SECONDS] * 2)
    out = read(logs, clock=lambda: next(clock))
    assert out["connections"] == 100 and out["complete"] is False and 50 < out["covered_s"] < 120


def test_many_old_lines_end_the_read_and_a_few_do_not(logs):
    old = [conn(5000 - i) for i in range(5000 - 2000)]
    quiet = [conn(3000, dur=60.0)] * (zeek_conns.OLD_LINES - 1)       # written late: idle until Zeek gave them up
    write(logs, *old, conn(800), *quiet, conn(700))
    out = read(logs)
    assert out["connections"] == 2 and out["complete"] is True and out["covered_s"] == 900
    size = (logs / "current/conn.log").stat().st_size
    big = [conn(9000)] * (2 * zeek_conns.CHUNK // len(conn(9000)))
    write(logs, *big, *old, conn(800))
    assert read(logs)["read_bytes"] < 2 * zeek_conns.CHUNK + size      # not the whole file


def test_a_window_that_starts_in_the_rotated_file_reads_that_one_and_no_older(logs):
    write(logs, conn(100))
    archive(logs, 3800, conn(3000), conn(700), conn(400))
    archive(logs, 7400, conn(500, "203.0.113.5"))
    out = read(logs)
    assert out["connections"] == 3 and out["complete"] is True and out["covered_s"] == 900
    assert [p["address"] for p in out["peers"]] == [OUTSIDE]
    assert read(logs, minutes=60)["complete"] is True


def test_a_rotated_file_that_begins_inside_the_window_covers_no_more_than_that(logs):
    write(logs, conn(100))
    archive(logs, 1200, conn(1000))
    out = read(logs, minutes=60)
    assert out["connections"] == 2 and out["complete"] is False and out["covered_s"] == 1200


def test_an_empty_or_missing_current_file_leaves_the_rotated_one(logs):
    archive(logs, 3700, conn(60))
    assert read(logs)["connections"] == 1                              # nothing was logged since the rotation
    write(logs)
    out = read(logs)
    assert out["connections"] == 1 and out["complete"] is True


def test_an_empty_current_file_with_nothing_before_it_covers_nothing(logs):
    write(logs)
    out = read(logs)
    assert out["available"] and out["complete"] is False and out["covered_s"] == 0 and out["connections"] == 0


def test_a_rotated_file_not_yet_archived_is_read_before_its_half_written_archive(logs):
    write(logs, conn(10))
    write(logs, conn(3000), conn(200), name=beside(3700))
    whole = archive(logs, 3700, conn(3000), conn(200))
    whole.write_bytes(whole.read_bytes()[:30])
    out = read(logs)
    assert out["connections"] == 2 and out["complete"] is True
    (logs / "current" / beside(3700)).unlink()
    out = read(logs)                                                   # only the damaged one is left
    assert out["connections"] == 1 and out["complete"] is False and out["covered_s"] == 10


def test_a_file_rotated_during_the_read_is_counted_once(logs, monkeypatch):
    write(logs, conn(3000), conn(200), conn(100))
    archive(logs, 7300, conn(3650))
    listed = zeek_conns._rotated_names

    def rotate_first(*args):
        # the worst moment: conn.log is open, the rotated files are not listed yet
        if (logs / "current/conn.log").exists():
            (logs / "current/conn.log").rename(logs / "current" / beside(3650))
        return listed(*args)
    monkeypatch.setattr(zeek_conns, "_rotated_names", rotate_first)
    out = read(logs)
    assert out["connections"] == 2 and out["complete"] is True


def test_a_large_archive_gives_its_newest_part(logs):
    write(logs, conn(5))
    lines = [conn(890 - i / 10) for i in range(8000)]
    archive(logs, 3700, *lines)
    out = read(logs, budget=300 * len(lines[0]))
    assert 250 < out["connections"] <= 301 and out["complete"] is False and out["skipped"] == 0
    assert out["peers"][0]["first_at"] > NOW - 200


def test_lines_that_do_not_parse_are_skipped_and_counted(logs):
    write(logs, conn(500), "not json\n", '{"ts":1795599900.0,"id.orig_h":"%s","id.resp_h":\n' % HOST,
          conn(90, "no address"), conn(80, dur=1e300), '{"ts":1795599950.0}\n', "[]\n",
          conn(70, out="x", into=None, port=-1, proto=["tcp"], state={}), conn(60)[:-20])     # the last: being written
    out = read(logs)
    assert out["skipped"] == 6 and out["connections"] == 2
    assert {(p["port"], p["proto"], p["bytes_out"]) for p in out["peers"]} == {(443, "tcp", 100), (None, "other", 0)}


def test_what_is_not_a_plain_file_is_not_read(logs, tmp_path):
    outside = tmp_path / "elsewhere.log"
    outside.write_text(conn(10))
    (logs / "current/conn.log").symlink_to(outside)
    os.mkfifo(logs / "current" / beside(3700))
    out = read(logs)
    assert out["connections"] == 0 and out["complete"] is False
    before = len(os.listdir("/proc/self/fd"))
    read(logs)
    assert len(os.listdir("/proc/self/fd")) == before


def test_without_zeeks_directory_there_is_no_answer(tmp_path):
    assert read(tmp_path / "none") == {"available": False}


def test_the_helper_verb(tmp_path, logs, capsys):
    assert "zeek-conns" in verbs.READ_ONLY_VERBS and "zeek-conns" in privsock.CONSOLE_VERBS
    paths = Paths(tmp_path)
    for bad in ([HOST, "0"], [HOST, "61"], ["192.168.40.0/24", "5"], ["any", "5"]):
        assert priv.main(["zeek-conns", *bad], paths) == 2
        assert "minutes: 1-60" in json.loads(capsys.readouterr().out)["error"]
    assert priv.main(["zeek-conns", HOST, "15"], paths) == 2             # no networks to tell inside from outside
    assert json.loads(capsys.readouterr().out) == {"error": "no applied configuration"}
    paths.running.parent.mkdir(parents=True, exist_ok=True)
    paths.running.write_text(EXAMPLE.read_text())
    ago = NOW - time.time()
    write(logs, conn(ago + 60), conn(ago + 50, "192.168.50.6"))
    assert priv.main(["zeek-conns", HOST, "15"], paths) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["connections"] == 2 and [p["address"] for p in out["peers"]] == [OUTSIDE]
