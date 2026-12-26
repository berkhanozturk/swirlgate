"""security-insights.yml parses, has the fields its specification requires, and is read again at least once a year.

The checks take what version 2.2.0 of the OpenSSF schema requires; the schema itself is a CUE file, which needs a program
of its own. The file keeps to a small part of YAML, so the reader here is enough and no YAML library is needed."""
import json
import re
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILE = ROOT / "security-insights.yml"
LINE = re.compile(r"( *)(- )?(?:([a-z-]+):(?: (.+))?|(\".*\"))")
GOOD_FOR_DAYS = 400                                # a year, and a month to get to it


def scalar(text):
    """A quoted text, true, false or {}: JSON and YAML read these the same way."""
    return json.loads(text)


def load(text):
    """Keys, lists and one-line values, two spaces a level; anything else in the file is an error."""
    lines = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        found = LINE.fullmatch(line)
        assert found, f"{FILE.name}:{number}: not in the form the comment at its top describes: {line}"
        indent, dash, key, value, item = found.groups()
        if dash:
            lines.append((len(indent), "-", None))
        if key:
            lines.append((len(indent) + len(dash or ""), key, value))
        else:
            lines.append((len(indent) + 2, None, item))
    value, rest = block(lines, 0)
    assert not rest, f"{FILE.name}: wrong indentation at {rest[0]}"
    return value


def block(lines, indent):
    """The value whose lines start at `indent`, and the lines after it."""
    assert lines and lines[0][0] == indent, f"{FILE.name}: expected a value indented by {indent} at {lines[:1]}"
    if lines[0][1] is None:
        return scalar(lines[0][2]), lines[1:]
    out = [] if lines[0][1] == "-" else {}
    while lines and lines[0][0] == indent and (lines[0][1] == "-") == isinstance(out, list):
        (_, key, value), lines = lines[0], lines[1:]
        if value is not None:
            value = scalar(value)
        else:
            value, lines = block(lines, indent + 2)
        if isinstance(out, list):
            out.append(value)
        else:
            assert key not in out, f"{FILE.name}: {key} twice"
            out[key] = value
    return out, lines


DATA = load(FILE.read_text())


def missing(where, required):
    return [f"{key} ({kind.__name__})" for key, kind in required.items() if not isinstance(where.get(key), kind)]


def test_the_header_names_the_schema_the_dates_and_the_files_own_address():
    head = DATA["header"]
    assert not missing(head, {"schema-version": str, "last-updated": str, "last-reviewed": str, "url": str})
    assert head["schema-version"] == "2.2.0"
    assert date.fromisoformat(head["last-updated"]) <= date.fromisoformat(head["last-reviewed"])
    assert head["url"].endswith(f"/swirlgate/swirlgate/main/{FILE.name}")


def test_the_project_part_has_what_the_specification_requires():
    project = DATA["project"]
    assert not missing(project, {"name": str, "administrators": list, "repositories": list, "vulnerability-reporting": dict})
    reporting = project["vulnerability-reporting"]
    assert not missing(reporting, {"reports-accepted": bool, "bug-bounty-available": bool})
    for person in [*project["administrators"], reporting["contact"]]:
        assert not missing(person, {"name": str, "primary": bool})
    for repository in project["repositories"]:
        assert not missing(repository, {"name": str, "url": str, "comment": str})


def test_the_repository_part_has_what_the_specification_requires():
    repository = DATA["repository"]
    assert not missing(repository, {"url": str, "status": str, "accepts-change-request": bool, "core-team": list,
                                    "accepts-automated-change-request": bool, "license": dict, "security": dict})
    assert not missing(repository["license"], {"url": str, "expression": str})
    assert not missing(repository["release"], {"automated-pipeline": bool, "distribution-points": list})
    assert not missing(repository["security"]["assessments"]["self"], {"comment": str})
    for person in repository["core-team"]:
        assert not missing(person, {"name": str, "primary": bool})
    for tool in repository["security"]["tools"]:
        assert not missing(tool, {"name": str, "type": str, "rulesets": list, "integration": dict, "results": dict})
        assert not missing(tool["integration"], {"adhoc": bool, "ci": bool, "release": bool})


def test_every_file_of_the_repository_it_names_exists():
    text = FILE.read_text()
    paths = re.findall(r"github\.com/swirlgate/swirlgate/blob/main/([^\s\"#]+)", text)
    paths = [p for p in paths if "{version}" not in p] + re.findall(r"\.github/[\w./-]+\.yml|\bfuzz/README\.md", text)
    assert len(paths) > 8 and [p for p in paths if not (ROOT / p).is_file()] == []


def test_the_address_and_the_policy_are_the_ones_of_the_security_page():
    reporting = DATA["project"]["vulnerability-reporting"]
    assert f"e-mail **{reporting['contact']['email']}**" in (ROOT / "SECURITY.md").read_text()
    assert reporting["policy"].endswith("/SECURITY.md")


def test_somebody_has_read_the_file_within_the_last_year():
    reviewed = date.fromisoformat(DATA["header"]["last-reviewed"])
    age = (date.today() - reviewed).days
    assert age <= GOOD_FOR_DAYS, (
        f"{FILE.name} was last read against the repository {age} days ago. Nothing is broken: check that every line of it is "
        "still true, correct what is not, and set `last-reviewed` in its header to today (`last-updated` too if you changed "
        "anything else).")
