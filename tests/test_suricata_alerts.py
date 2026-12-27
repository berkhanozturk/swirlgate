import json

from swirlgate.addons import suricata_alerts


def ev(i, kind="alert"):
    e = {"timestamp": f"2026-11-19T10:00:{i:02d}", "event_type": kind, "in_iface": "lan2",
         "src_ip": "192.168.30.10", "src_port": 4000 + i, "dest_ip": "198.51.100.1", "dest_port": 80,
         "proto": "TCP", "payload": "SECRET", "http": {"hostname": "x"}}
    if kind == "alert":
        e["alert"] = {"signature": f"sig {i}", "signature_id": 9000000 + i, "severity": 2, "category": "c"}
    return json.dumps(e, separators=(",", ":"))


def test_only_alerts_newest_first_fixed_fields(tmp_path):
    f = tmp_path / "eve.json"
    f.write_text("\n".join([ev(1), ev(2, "dns"), ev(3), "not json {", ev(4, "stats")]) + "\n")
    out = suricata_alerts.recent(f)
    assert [a["signature_id"] for a in out] == [9000003, 9000001]
    assert set(out[0]) == {"timestamp", "in_iface", "src_ip", "src_port", "dest_ip", "dest_port", "proto",
                           "signature", "signature_id", "severity", "category", "action"}
    assert "SECRET" not in json.dumps(out)


def test_limit_and_missing_file(tmp_path):
    f = tmp_path / "eve.json"
    f.write_text("\n".join(ev(i) for i in range(50)) + "\n")
    assert [a["signature_id"] for a in suricata_alerts.recent(f, limit=3)] == [9000049, 9000048, 9000047]
    assert suricata_alerts.recent(tmp_path / "nope.json") == []


def test_tail_drops_the_cut_first_line(tmp_path, monkeypatch):
    monkeypatch.setattr(suricata_alerts, "TAIL_BYTES", 300)
    f = tmp_path / "eve.json"
    f.write_text("\n".join(ev(i) for i in range(20)) + "\n")
    out = suricata_alerts.recent(f)
    assert out and all(a["signature"].startswith("sig ") for a in out)


# --- the brain's window --------------------------------------------------------------------------
from datetime import datetime, timezone  # noqa: E402

NOW = 1_800_000_000.0


def stamp(ago):
    return datetime.fromtimestamp(NOW - ago, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f%z")


def al(ago, src="192.168.30.10", dst="198.51.100.1", sid=2001, sev=3, kind="alert"):
    e = {"timestamp": stamp(ago), "event_type": kind, "src_ip": src, "dest_ip": dst, "proto": "TCP",
         "payload": "SECRET"}
    if kind == "alert":
        e["alert"] = {"signature": "sig", "signature_id": sid, "severity": sev, "category": "c", "action": "allowed"}
    return json.dumps(e, separators=(",", ":"))


def eve_of(tmp_path, lines):
    f = tmp_path / "eve.json"
    f.write_text("\n".join(lines) + "\n")
    return f


def test_a_host_is_found_behind_two_hundred_newer_alerts_and_counted_as_rows(tmp_path):
    """48 Shellshock alerts from one host, then 300 low-severity ones from another, 25 minutes later: the
    newest-first list loses the first host, the window still finds all of its alerts."""
    lines = [al(1500 + i, src="192.168.30.102", dst=f"192.168.30.{150 + i % 12}", sid=2019232, sev=1)
             for i in range(48, 0, -1)]
    lines += [al(600 - i, src="192.168.30.66", sid=2100498) for i in range(300)]
    f = eve_of(tmp_path, lines)
    assert suricata_alerts.recent(f, limit=200)[-1]["src_ip"] == "192.168.30.66"     # the console's list: newest only
    out = suricata_alerts.window(60, "192.168.30.102", f, now=NOW)
    assert out["complete"] is True and out["rows_cut"] == 0
    assert sum(r["count"] for r in out["rows"]) == 48 and len(out["rows"]) == 12
    assert {r["signature_id"] for r in out["rows"]} == {2019232}
    every = suricata_alerts.window(60, None, f, now=NOW)
    assert sum(r["count"] for r in every["rows"]) == 348
    assert every["rows"][0]["severity"] == 1                                         # severity first
    assert "SECRET" not in json.dumps(every)


def test_the_window_stops_at_its_start_and_never_counts_older_alerts(tmp_path):
    f = eve_of(tmp_path, [al(7200), al(4000), al(30, kind="dns"), al(20)])
    out = suricata_alerts.window(60, None, f, now=NOW)
    assert sum(r["count"] for r in out["rows"]) == 1 and out["complete"] is True


def test_an_exhausted_read_budget_is_not_complete_and_says_how_far_back(tmp_path):
    f = eve_of(tmp_path, [al(3000 - i * 10) for i in range(300)])
    out = suricata_alerts.window(60, None, f, now=NOW, budget=4096)
    assert out["complete"] is False and 0 < out["covered_s"] < 3000
    assert out["read_bytes"] <= 4096


def test_an_older_file_than_the_one_read_makes_a_read_to_its_start_incomplete(tmp_path):
    f = eve_of(tmp_path, [al(100)])
    assert suricata_alerts.window(60, None, f, now=NOW)["complete"] is True      # a young box: nothing older
    (tmp_path / "eve.json.1").write_text("")
    # eve.json.1 is read on (here: empty, so nothing is older than eve.json's start)
    assert suricata_alerts.window(60, None, f, now=NOW)["complete"] is True
    (tmp_path / "eve.json.2.gz").write_bytes(b"")
    assert suricata_alerts.window(60, None, f, now=NOW)["complete"] is False


def test_past_the_parse_cap_only_severe_alerts_are_still_read(tmp_path, monkeypatch):
    monkeypatch.setattr(suricata_alerts, "PARSE_MAX", 50)
    lines = [al(1000, src="192.168.30.7", sid=2019232, sev=1)] + [al(900 - i, sid=3000 + i % 5) for i in range(200)]
    out = suricata_alerts.window(60, None, eve_of(tmp_path, lines), now=NOW)
    assert any(r["signature_id"] == 2019232 for r in out["rows"])
    assert out["complete"] is False and out["severe_only_past"] == 50


def test_the_row_cap_keeps_the_severe_rows_and_counts_what_it_cut(tmp_path, monkeypatch):
    monkeypatch.setattr(suricata_alerts, "ROWS_MAX", 5)
    lines = [al(500, src="192.168.30.9", sid=2019232, sev=1)] + [al(400 - i, dst=f"198.51.100.{i + 2}") for i in range(20)]
    out = suricata_alerts.window(60, None, eve_of(tmp_path, lines), now=NOW)
    assert len(out["rows"]) == 5 and out["rows"][0]["signature_id"] == 2019232
    assert out["rows_cut"] == 16 and out["alerts_cut"] == 16


def test_window_arguments_for_the_helper():
    assert suricata_alerts.window_args(["60", "any"]) == (60, None)
    assert suricata_alerts.window_args(["5", "2001:db8::0001"]) == (5, "2001:db8::1")
    for bad in (["0", "any"], ["1441", "any"], ["x", "any"], ["60", "a.b"], ["60"], ["60", "any", "x"]):
        assert suricata_alerts.window_args(bad) is None


# --- one host's alerts -----------------------------------------------------------------------------

HOST = "192.168.30.10"


def flow_alert(ago, src=HOST, dst="198.51.100.1", sid=2001, sev=3, sport=40000, dport=443, **over):
    e = json.loads(al(ago, src, dst, sid, sev)) | {"src_port": sport, "dest_port": dport} | over
    return json.dumps(e, separators=(",", ":"))


def test_a_hosts_rows_are_the_newest_first_with_the_other_end_and_the_flows_names(tmp_path):
    f = eve_of(tmp_path, [
        flow_alert(300, sid=2003, dport=80, app_proto="http", http={"hostname": "files.example", "url": "/x?SECRET"}),
        flow_alert(200, src="198.51.100.7", dst="192.168.30.11", sid=2004),                     # another host's
        flow_alert(100, src="198.51.100.9", dst=HOST, sid=2005, sev=1, sport=443, dport=41000,
                   app_proto="tls", tls={"sni": "c2.example", "subject": "CN=SECRET"}),
        flow_alert(50, sid=2003, dport=53, proto="UDP")])
    out = suricata_alerts.host_window(60, HOST, f, now=NOW)
    assert out["available"] and out["complete"] and out["covered_s"] == 3600 and out["rows_truncated"] is False
    assert out["count"] == 3 and out["severity"] == {"high": 1, "medium": 0, "low": 2} and out["sids"] == 2
    assert [(e["sid"], e["count"], e["severity"]) for e in out["by_sid"]] == [(2005, 1, 1), (2003, 2, 3)]
    assert out["rows"] == [
        {"at": NOW - 50, "sid": 2003, "severity": 3, "direction": "from", "peer": "198.51.100.1", "peer_port": 53,
         "proto": "UDP"},
        {"at": NOW - 100, "sid": 2005, "severity": 1, "direction": "to", "peer": "198.51.100.9", "peer_port": 443,
         "proto": "TCP", "app_proto": "tls", "tls_server_name": "c2.example"},
        {"at": NOW - 300, "sid": 2003, "severity": 3, "direction": "from", "peer": "198.51.100.1", "peer_port": 80,
         "proto": "TCP", "app_proto": "http", "http_host": "files.example"}]
    assert "SECRET" not in json.dumps(out)


def test_a_hosts_rows_are_capped_while_every_alert_is_counted(tmp_path, monkeypatch):
    monkeypatch.setattr(suricata_alerts, "ROWS_MAX", 5)
    lines = [flow_alert(900 - i, sid=3000 + i, dst=f"198.51.100.{i + 1}") for i in range(80)]
    lines[10], lines[70] = lines[70], lines[10]                       # Suricata's threads write a little out of order
    out = suricata_alerts.host_window(60, HOST, eve_of(tmp_path, lines), now=NOW)
    assert out["count"] == 80 and out["sids"] == 80 and len(out["by_sid"]) == suricata_alerts.HOST_SIDS
    assert [r["sid"] for r in out["rows"]] == list(range(3079, 3029, -1)) and out["rows_truncated"] is True


def test_a_hosts_window_takes_fields_of_any_shape(tmp_path):
    f = eve_of(tmp_path, [flow_alert(9, sport="x", dport=True, proto=6, app_proto=["a"], http="h", tls={"sni": 5}),
                          flow_alert(8, http={"hostname": "a\x1b[2J\n" + "b" * 400}, tls=None)])
    odd, long = reversed(suricata_alerts.host_window(60, HOST, f, now=NOW)["rows"])
    assert odd == {"at": NOW - 9, "sid": 2001, "severity": 3, "direction": "from", "peer": "198.51.100.1",
                   "peer_port": None, "proto": None}
    assert long["http_host"].startswith("a[2J b") and len(long["http_host"]) == suricata_alerts.NAME_MAX


def test_a_window_read_without_single_alerts_has_the_same_keys_as_before(tmp_path):
    out = suricata_alerts.window(60, HOST, eve_of(tmp_path, [flow_alert(9)]), now=NOW)
    assert not {"newest", "by_sid"} & set(out)
    assert suricata_alerts.host_window(60, HOST, tmp_path / "none.json", now=NOW) == {"available": False}


def test_the_helper_reads_one_hosts_alerts_and_takes_no_other_host_word(tmp_path, capsys):
    from swirlgate import priv, privsock, verbs
    from swirlgate.apply import Paths
    assert "suricata-host" in verbs.READ_ONLY_VERBS and "suricata-host" in privsock.CONSOLE_VERBS
    for bad in (["15", "any"], ["0", HOST], ["15", "192.168.30.0/24"]):
        assert priv.main(["suricata-host", *bad], Paths(tmp_path)) == 2
        assert "host: an address" in json.loads(capsys.readouterr().out)["error"]
