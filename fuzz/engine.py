"""Runs one target under Atheris, Google's coverage-guided fuzzer for Python.

A target module has `fuzz_one(data: bytes)` and imports neither Atheris nor this at its top, so the test suite can call it
on a machine without the fuzzer. Started as a program (`python -m fuzz.<target> [corpus directories] [libFuzzer options]`)
it calls `run`."""
from __future__ import annotations

import importlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
# What the fuzzer watches the branches and comparisons of: the product, the parsers it hands the input to, the targets.
WATCHED = ("swirlgate", "fuzz", "starlette", "python_multipart", "ipaddress", "tomllib", "urllib")


def targets() -> list[str]:
    """Every module here that has a target."""
    return sorted(p.stem for p in HERE.glob("*.py") if p.stem not in ("__init__", "engine"))


def corpus(target: str) -> Path:
    return HERE / "corpus" / target


def run(target: str) -> None:
    import atheris
    # The target imported the product before the fuzzer could watch it: forget those modules and import them again.
    for name in [n for n in sys.modules if n.split(".")[0] in WATCHED and n not in ("fuzz", __name__)]:
        del sys.modules[name]
    atheris.enabled_hooks.add("str")
    with atheris.instrument_imports(include=list(WATCHED)):
        module = importlib.import_module(f"fuzz.{target}")
    atheris.Setup(sys.argv, module.fuzz_one)
    atheris.Fuzz()
