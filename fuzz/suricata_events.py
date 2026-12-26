"""The readers of Suricata's eve.json (swirlgate/addons/suricata_alerts.py). Strangers' traffic shapes the lines, and the
process that writes them reads that traffic.

Input: the file.

Expected: a line may be anything; one that is no alert is skipped and nothing raises. The answer goes to the console as
JSON."""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

from swirlgate.addons import suricata_alerts

_dir = tempfile.TemporaryDirectory(prefix="swirlgate-fuzz-")
EVE = Path(_dir.name) / "eve.json"
INDEX = Path(_dir.name) / "index.json"
NOW = 1_700_000_000.0           # 2023-11-14T22:13:20Z: the seeds' alerts are a minute older


def fuzz_one(data: bytes) -> None:
    EVE.write_bytes(data)
    INDEX.unlink(missing_ok=True)
    json.dumps(suricata_alerts.recent(EVE))
    for index in (None, INDEX, INDEX):          # without the index, building it, and reading it back
        answer = suricata_alerts.window(60, eve=EVE, now=NOW, index=index)
        json.dumps(answer)
        assert answer["available"] and all(row["severity"] in (1, 2, 3) for row in answer["rows"])
    suricata_alerts.window(60, host="192.0.2.10", eve=EVE, now=NOW, index=None)


if __name__ == "__main__":
    from fuzz import engine
    engine.run("suricata_events")
