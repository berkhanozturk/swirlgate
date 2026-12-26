"""The whole configuration file (swirlgate/config.py `loads`), as an administrator may write or paste it.

Input: the file's text.

Expected: tomllib.TOMLDecodeError for a text that is no TOML, otherwise a Config and the list of what is wrong with it. A
document without a problem is written out and read back as the same configuration."""
from __future__ import annotations

import tomllib

from swirlgate import config, urltext


def fuzz_one(data: bytes) -> None:
    text = data.decode("utf-8", "replace")
    try:
        cfg, errors = config.loads(text)
    except tomllib.TOMLDecodeError as e:
        assert "\n" not in config.syntax_error(e)
        return
    for error in errors:
        str(error)
    if errors:
        return
    written = config.dumps(cfg)
    again, errors = config.loads(written)
    assert not errors, f"what swirlgate wrote is refused: {errors[0]}"
    assert config.dumps(again) == written
    urltext.toml(text)


if __name__ == "__main__":
    from fuzz import engine
    engine.run("config_document")
