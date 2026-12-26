"""Bench (priv suite): every read-only verb answers the same through the sandboxed helper as when root
runs it directly — same exit code, same top-level fields, and no error the sandbox caused (a
read-only filesystem, a refused write). Prints every verb that differs with both answers; exit 1 if any does.

Booleans are compared (running, synced, installed …); other values are not: counters, timestamps
and journal lines move between the two calls. `services-status` lists a unit that is not enabled only while it runs,
so a timer's job can be in one answer and not in the other: units are compared by name, and such a job may be missing.
"""
import json
import subprocess
import sys

from swirlgate import privsock, verbs

ARGS = {"dns-queries": ["5"], "journal": ["this", "warning", "swirlgate"]}
ANSWER_MAX = 20000                       # characters printed of an answer that differs
SANDBOX_ERRORS = ("Read-only file system", "Permission denied", "Operation not permitted")


def shape(stdout: str):
    try:
        doc = json.loads(stdout.strip().splitlines()[-1]) if stdout.strip() else None
    except (json.JSONDecodeError, IndexError):
        return "not json"
    return sorted(doc) if isinstance(doc, dict) else type(doc).__name__


def flags(stdout: str, path: str = "") -> dict:
    """Every boolean in the answer by its path (running, synced, installed, enabled …): these do not
    move between two calls a second apart, and a sandbox that breaks a reader usually flips one."""
    try:
        doc = json.loads(stdout.strip().splitlines()[-1]) if stdout.strip() else None
    except (json.JSONDecodeError, IndexError):
        return {}
    out = {}

    def walk(x, p):
        if isinstance(x, bool):
            out[p] = x
        elif isinstance(x, dict):
            for k, v in x.items():
                walk(v, f"{p}.{k}")
        elif isinstance(x, list):
            for i, v in enumerate(x):
                walk(v, f"{p}[{v['unit'] if isinstance(v, dict) and 'unit' in v else i}]")
    walk(doc, path)
    return out


def unit_rows(stdout: str) -> dict:
    """The units a `services-status` answer lists, without the timers' jobs that are running just now."""
    try:
        rows = json.loads(stdout.strip().splitlines()[-1])["units"]
        return {r["unit"]: r for r in rows if r["enabled"] or r["state"] not in ("activating", "deactivating")}
    except (ValueError, IndexError, KeyError, TypeError):
        return {}


def main() -> int:
    bad = 0
    for verb in sorted(verbs.READ_ONLY_VERBS):
        argv = [verb, *ARGS.get(verb, [])]
        code, out, err = privsock.request(argv, path=privsock.SOCKET_RO)
        try:
            d = subprocess.run(["/usr/sbin/swirlgate-priv", *argv], capture_output=True, text=True,
                               timeout=verbs.timeout_for(verb))
        except subprocess.TimeoutExpired:
            # the helper's own ceiling: through the socket that is exit 124
            d = subprocess.CompletedProcess(argv, 124, "", "timed out")
        problems = []
        if code != d.returncode:
            problems.append(f"exit {code} vs {d.returncode} direct")
        if shape(out) != shape(d.stdout):
            problems.append(f"fields {shape(out)} vs {shape(d.stdout)} direct")
        a, b = flags(out), flags(d.stdout)
        differ = sorted(k for k in a.keys() & b.keys() if a[k] != b[k])
        if differ:
            problems.append("booleans differ: " + ", ".join(f"{k}={a[k]} (direct {b[k]})" for k in differ[:5]))
        if verb == "services-status":
            one_sided = sorted(unit_rows(out).keys() ^ unit_rows(d.stdout).keys())
            if one_sided:
                problems.append("units in one answer only: " + ", ".join(one_sided))
        for e in SANDBOX_ERRORS:
            if e in out + err and e not in d.stdout + d.stderr:
                problems.append(f"'{e}' only in the sandbox: {(out + err).strip()[-200:]}")
        if problems:
            bad += 1
            print(f"{verb}: " + "; ".join(problems))
            for how, rc, text in (("sandboxed", code, out + err), ("direct", d.returncode, d.stdout + d.stderr)):
                print(f"  {how} (exit {rc}): {text.strip()[:ANSWER_MAX]}")
    print(f"{len(verbs.READ_ONLY_VERBS) - bad}/{len(verbs.READ_ONLY_VERBS)} read-only verbs match")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
