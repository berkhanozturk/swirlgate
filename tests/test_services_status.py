"""`swirlgate-priv services-status` — one systemctl show for a fixed list of units."""
import json
import subprocess
from pathlib import Path

from swirlgate import priv, services_status
from swirlgate.apply import Paths

SHOW = """Id=swirlgate-web.service
LoadState=loaded
ActiveState=active
SubState=running
UnitFileState=enabled
Result=success
NRestarts=0
ActiveEnterTimestampMonotonic=60000000

Id=swirlgate-suricata.service
LoadState=loaded
ActiveState=activating
SubState=auto-restart
UnitFileState=enabled
Result=exit-code
NRestarts=7
ActiveEnterTimestampMonotonic=0

Id=swirlgate-backup.service
LoadState=loaded
ActiveState=inactive
SubState=dead
UnitFileState=static
Result=success
NRestarts=0
ActiveEnterTimestampMonotonic=0

Id=swirlgate-render.service
LoadState=loaded
ActiveState=failed
SubState=failed
UnitFileState=static
Result=exit-code
NRestarts=0
ActiveEnterTimestampMonotonic=0

Id=swirlgate-zeek.service
LoadState=not-found
ActiveState=inactive
SubState=dead
UnitFileState=
Result=success
NRestarts=0
ActiveEnterTimestampMonotonic=0
"""


class Run:
    def __init__(self, text=SHOW, code=0):
        self.text, self.code, self.calls = text, code, []

    def __call__(self, argv, **kw):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, self.code, self.text, "")


def root(tmp_path: Path) -> Path:
    (tmp_path / "proc").mkdir()
    (tmp_path / "proc/uptime").write_text("100.50 400.0\n")
    return tmp_path


def test_a_running_a_restarting_and_a_failed_unit_are_listed_and_the_rest_left_out(tmp_path):
    out = services_status.status(Run(), root(tmp_path))
    units = {u["unit"]: u for u in out["units"]}
    assert set(units) == {"swirlgate-web.service", "swirlgate-suricata.service", "swirlgate-render.service"}
    assert units["swirlgate-web.service"]["state"] == "active" and units["swirlgate-web.service"]["since_s"] == 40
    assert units["swirlgate-suricata.service"]["state"] == "restarting" and units["swirlgate-suricata.service"]["restarts"] == 7
    assert units["swirlgate-render.service"]["state"] == "failed" and units["swirlgate-render.service"]["enabled"] is False


def test_systemctl_asked_once_with_the_fixed_list(tmp_path):
    run = Run()
    services_status.status(run, root(tmp_path))
    assert len(run.calls) == 1 and run.calls[0][:2] == ["systemctl", "show"]
    assert set(services_status.UNITS) <= set(run.calls[0])


def test_systemctl_failing_is_an_error_line_not_a_crash(tmp_path):
    assert services_status.status(Run("", 1), root(tmp_path)) == {"units": [], "error": "systemctl did not answer"}


def test_the_verb_prints_the_status(tmp_path, capsys):
    root(tmp_path)
    assert priv.main(["services-status"], Paths(tmp_path), Run()) == 0
    assert json.loads(capsys.readouterr().out)["units"][0]["unit"] == "swirlgate-web.service"


def session(name: str, active: str, sub: str) -> str:
    return (f"Id=swirlgate-pppoe@{name}.service\nLoadState=loaded\nActiveState={active}\nSubState={sub}\nUnitFileState=static\n"
            "Result=success\nNRestarts=0\nActiveEnterTimestampMonotonic=60000000\n")


def test_each_of_several_pppoe_uplinks_has_a_row_named_after_it(tmp_path):
    run_dir = root(tmp_path) / "run/swirlgate"
    run_dir.mkdir(parents=True)
    for name in ("pppoe-wan1.options", "pppoe-wan2.options", "pppoe-wan3.options", "pppoe-x y.options", "pppoe-wan1.options.tmp"):
        (run_dir / name).write_text("")
    run = Run("\n".join([session("wan1", "active", "running"), session("wan2", "failed", "failed"), session("wan3", "inactive", "dead")]))
    out = services_status.status(run, tmp_path)
    asked = [a for a in run.calls[0] if "pppoe" in a]
    assert asked == ["swirlgate-pppoe@wan1.service", "swirlgate-pppoe@wan2.service", "swirlgate-pppoe@wan3.service"]
    assert [(u["unit"], u["state"], u["enabled"]) for u in out["units"]] == [
        ("swirlgate-pppoe@wan1.service", "active", True), ("swirlgate-pppoe@wan2.service", "failed", True),
        ("swirlgate-pppoe@wan3.service", "inactive", True)]             # one that does not run is not left out


def test_one_pppoe_uplink_is_asked_for_as_before(tmp_path):
    (root(tmp_path) / "run/swirlgate").mkdir(parents=True)
    (tmp_path / "run/swirlgate/pppoe.options").write_text("")
    run = Run()
    services_status.status(run, tmp_path)
    assert run.calls[0][2:-2] == list(services_status.UNITS)
