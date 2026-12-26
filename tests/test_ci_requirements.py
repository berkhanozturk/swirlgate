"""The packages the pull-request check installs (.github/requirements-ci.txt) are the ones pyproject.toml pins, each with
its hashes. CONTRIBUTING.md has the command that makes the file."""
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text())
TEXT = (ROOT / ".github/requirements-ci.txt").read_text()
BLOCK = re.compile(r"^(?P<name>[A-Za-z0-9._-]+)==(?P<version>\S+) \\\n(?P<rest>(?:    .*\n?)+)", re.M)


def plain(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def locked() -> dict[str, tuple[str, str]]:
    return {plain(m["name"]): (m["version"], m["rest"]) for m in BLOCK.finditer(TEXT)}


def test_the_file_and_the_pins_in_pyproject_are_the_same():
    project = PROJECT["project"]
    pins = dict(p.split("==") for p in
                project["dependencies"] + project["optional-dependencies"]["web"] + project["optional-dependencies"]["dev"])
    asked = {name: version for name, (version, rest) in locked().items()       # not what another package brought along
             if re.search(r"swirlgate \(pyproject\.toml\)$", rest, re.M)}
    assert asked == {plain(name): version for name, version in pins.items()}, "make .github/requirements-ci.txt again"


def test_every_package_has_a_hash_and_nothing_else_is_in_the_file():
    named = [line for line in TEXT.splitlines() if line and not line.startswith((" ", "#"))]
    assert len(named) == len(locked()) > 0                   # no package index, no unpinned or unhashed line
    assert all("--hash=sha256:" in rest for _, rest in locked().values())
    assert {plain(re.split(r"[><=]", r)[0]) for r in PROJECT["build-system"]["requires"]} <= set(locked())


def test_the_workflow_installs_from_the_file_only():
    text = (ROOT / ".github/workflows/test.yml").read_text()
    installs = re.findall(r"pip install (.*)", text)
    assert installs == ["--require-hashes -r .github/requirements-ci.txt", "--no-deps --no-build-isolation -e ."]


def test_dependabot_leaves_the_packages_pinned_to_debian_alone():
    text = (ROOT / ".github/dependabot.yml").read_text()
    pip = text[text.index("package-ecosystem: pip"):]
    every = 'update-types: ["version-update:semver-major", "version-update:semver-minor", "version-update:semver-patch"]'
    ignored = re.findall(r"- dependency-name: (\S+)\n +" + re.escape(every) + "$", pip, re.M)
    project = PROJECT["project"]
    debian = {plain(p.split("==")[0]) for p in project["dependencies"] + project["optional-dependencies"]["web"]}
    # pydantic-core: pydantic accepts one version of it only, so it stands still with pydantic
    assert set(ignored) == debian | {"pydantic-core"} and len(ignored) == pip.count("dependency-name:")
