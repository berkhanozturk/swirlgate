"""The config's checks of URLs and host names (swirlgate/config.py), and how a URL is shown (swirlgate/urltext.py).

Input: one value, as text.

Expected: every check answers for any text and raises nothing. A URL the box may fetch has one host, the same one for the
check and for the library that connects, and plain http only goes to a private address."""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from swirlgate import config, urltext

NO_CONFIG = config.Config()


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def _fetched(text: str) -> None:
    problems: list[str] = []
    config._check_fetch_url(text, "url", lambda path, message: problems.append(message))
    own = config.names_this_box(text)
    if problems or config.unreachable(text):         # both are asked before a new config is taken
        return
    host = _host(text)
    assert host and host.isascii() and "@" not in urlsplit(text).netloc
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if text.startswith("http://"):
        assert address is not None and address.is_private and not address.is_loopback
    if host == "localhost" or (address is not None and (address.is_loopback or address.is_unspecified)):
        assert own, "a URL of the box itself is not seen as one"


def fuzz_one(data: bytes) -> None:
    text = data.decode("utf-8", "replace")
    _fetched(text)
    endpoint = config.model_endpoint(text)
    refusal, where = config.model_refusal(NO_CONFIG, text), config.model_location(text)
    if endpoint is None:
        assert where is None and refusal is not None
    else:
        host, port, scheme = endpoint
        assert host == _host(text) and 1 <= port <= 65535 and scheme in ("http", "https")
        assert (refusal is None) == (where in ("private", "external"))
    if config._collector_problem(text) is None and not config.unreachable(f"http://{text}"):
        assert text.isascii() and not set(text) & set(" /@\"'\\")
    if config._peer_ok(text):
        assert text.isascii() and len(text) <= 253
    shown = urltext.bare(text)
    built_in = text.removeprefix(config.BUILTIN_PREFIX) in config.BUILTIN_FEEDS
    assert shown == urltext.HIDDEN or built_in or "://" in shown
    assert "@" not in shown
    urltext.scrub(f"could not fetch {text}", text)
    urltext.value({"url": text, "note": [text]})


if __name__ == "__main__":
    from fuzz import engine
    engine.run("config_urls")
