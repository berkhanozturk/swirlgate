"""A one-line `run:` in a workflow is a plain YAML scalar: a colon followed by a space inside it ends the scalar and the
whole file is refused, so the workflow never starts. Such a command is quoted, or written as a block."""
import re
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
PLAIN_RUN = re.compile(r"^\s*(?:-\s+)?run:\s+(?![\"'|>])(.*)$")


def test_no_one_line_run_holds_a_colon_and_a_space():
    bad = [f"{f.name}:{n}: {line.strip()}"
           for f in sorted(WORKFLOWS.glob("*.yml"))
           for n, line in enumerate(f.read_text().splitlines(), 1)
           if (m := PLAIN_RUN.match(line)) and re.search(r":(\s|$)", m.group(1))]
    assert not bad, "quote these commands, or YAML reads the colon as a key:\n" + "\n".join(bad)


def test_the_check_sees_the_fault_it_is_for():
    line = "      - run: python -m pip install --only-binary=:all: -r requirements.txt"
    m = PLAIN_RUN.match(line)
    assert m and re.search(r":(\s|$)", m.group(1))
    assert PLAIN_RUN.match('      - run: "python -m pip install --only-binary=:all: -r requirements.txt"') is None
