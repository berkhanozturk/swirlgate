"""The reader of dnsmasq's query log (swirlgate/dns_queries.py). Any device chooses the names in it.

Input: the log's lines.

Expected: counts for any text, never an exception. The client of a line is the address dnsmasq wrote at its end, whatever the
name before it says."""
from __future__ import annotations

import subprocess

from swirlgate import dns_queries


def fuzz_one(data: bytes) -> None:
    text = data.decode("utf-8", "replace")
    answer = dns_queries.status(lambda argv: subprocess.CompletedProcess(argv, 0, text, ""))
    lines = text.splitlines()
    assert answer["queries"] + answer["unread"] <= len(lines)
    assert sum(c["queries"] for c in answer["clients"]) == answer["queries"]
    ends = {line.rpartition(" from ")[2] for line in lines}
    for client in answer["clients"]:
        assert client["client"] in ends
        assert all(len(row["name"]) <= 3 * dns_queries.NAME_MAX for row in client["top"])     # lower() can lengthen a name
        assert dns_queries.parse(lines, client["client"])["queries"] == client["queries"]
    got = dns_queries.main_args(text.split(" "))
    assert got is None or 1 <= got[0] <= 1440


if __name__ == "__main__":
    from fuzz import engine
    engine.run("dns_query_log")
