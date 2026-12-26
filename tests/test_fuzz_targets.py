"""The fuzz targets (fuzz/) import without the fuzzer and take their seeds, small changes of them and random bytes."""
import importlib
import random
import re
import tomllib

import pytest

from fuzz import engine

ROOT = engine.HERE.parent
ROUNDS = 300
TARGETS = engine.targets()


def changed(rng: random.Random, seeds: list[bytes]) -> bytes:
    """A seed with a few bytes flipped, cut out, doubled or taken from another seed; one time in four plain random bytes."""
    if rng.random() < 0.25:
        return rng.randbytes(rng.randrange(200))
    data = bytearray(rng.choice(seeds))
    for _ in range(rng.randint(1, 4)):
        at, end = sorted((rng.randint(0, len(data)), rng.randint(0, len(data))))
        way = rng.randrange(4)
        if way == 0 and data:
            data[rng.randrange(len(data))] = rng.randrange(256)
        elif way == 1:
            del data[at:end]
        elif way == 2:
            data[at:at] = data[at:end]
        else:
            data[at:end] = rng.choice(seeds)[at:end]
    return bytes(data)


@pytest.fixture
def fuzz_one(request, monkeypatch):
    if request.param == "request_guard":
        pytest.importorskip("starlette")
        pytest.importorskip("python_multipart")
    monkeypatch.delenv("SWIRLGATE_CONSOLE_ANY_HOST", raising=False)     # conftest.py's escape from the Host check
    return request.param, importlib.import_module(f"fuzz.{request.param}").fuzz_one


@pytest.mark.parametrize("fuzz_one", TARGETS, indirect=True)
def test_a_target_takes_its_seeds_and_what_is_near_them(fuzz_one):
    name, one = fuzz_one
    seeds = [p.read_bytes() for p in sorted(engine.corpus(name).iterdir())]
    assert len(seeds) >= 5
    rng = random.Random(name)
    for data in [b"", *seeds, *(changed(rng, seeds) for _ in range(ROUNDS))]:
        try:
            one(data)
        except Exception as e:
            pytest.fail(f"{name} on {data!r}: {type(e).__name__}: {e}")


@pytest.mark.parametrize("name", TARGETS)
def test_a_target_starts_itself_under_the_fuzzer_and_has_a_dictionary(name):
    text = (engine.HERE / f"{name}.py").read_text()
    assert f'engine.run("{name}")' in text
    assert "atheris" not in text                # the fuzzer is imported in one place, so a target imports without it
    lines = (engine.HERE / "dictionaries" / f"{name}.dict").read_text().splitlines()
    assert lines and all(re.fullmatch(r'"(?:[^"\\]|\\["\\]|\\x[0-9a-f]{2})+"', line) for line in lines)


def test_every_corpus_belongs_to_a_target():
    assert sorted(p.name for p in (engine.HERE / "corpus").iterdir()) == TARGETS


def test_the_workflow_installs_the_versions_pyproject_pins():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    wanted = dict(p.split("==") for p in [*project["dependencies"], *project["optional-dependencies"]["web"]])
    installed = dict(re.findall(r"^([a-z-]+)==(\S+)", (ROOT / ".github/requirements-fuzz.txt").read_text(), re.M))
    assert {"tomli-w", "starlette", "python-multipart"} <= wanted.keys() & installed.keys()
    assert {n: v for n, v in installed.items() if n in wanted} == {n: wanted[n] for n in installed if n in wanted}


def test_the_readme_lists_every_target():
    rows = re.findall(r"^\| `(\w+)` \|", (engine.HERE / "README.md").read_text(), re.M)
    assert sorted(rows) == TARGETS
