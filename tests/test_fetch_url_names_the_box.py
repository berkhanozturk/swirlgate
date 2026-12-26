"""A URL the box fetches as root must not name the box itself: its loopback-only services (an add-on's local
API, its metrics) are not for whoever can set a URL in the console."""
import socket
from pathlib import Path

import pytest

from swirlgate import config
from swirlgate.addons import ai
from tests.conftest import EXAMPLE


def _cfg(extra: str):
    cfg, errors = config.loads(EXAMPLE.read_text() + extra)
    return cfg, [str(e) for e in errors]


def _webhook(url: str) -> str:
    return f'\n[[notify]]\nname = "ops"\nkind = "webhook"\nurl = "{url}"\n'


@pytest.mark.parametrize("url", [
    "http://0.0.0.0:8080/",                # private and not loopback to the library; the loopback to the kernel
    "https://0.0.0.0:8080/",
    "https://127.0.0.1:8443/healthz",
    "https://127.9.9.9/",
    "https://[::1]:8080/",
    "https://[::]:8080/",
    "https://[::ffff:0.0.0.0]:8080/",
    "https://[::ffff:7f00:1]/",
    "https://localhost:6060/",
    "https://LOCALHOST./x",
    "https://box.localhost/x",
    "https://0/x",                         # the resolver reads these as addresses
    "https://127.1/x",
    "https://0x7f.1/x",
    "https://2130706433/x",
])
def test_a_url_that_names_the_box_itself(url):
    assert config.names_this_box(url)


@pytest.mark.parametrize("url", [
    "https://192.0.2.9/hook", "http://192.0.2.9:8080/hook", "https://hooks.example.net/x",
    "https://localhost.example.net/x", "https://[2001:db8::1]/x", "builtin:ads", None, 7,
])
def test_a_url_of_another_machine(url):
    assert not config.names_this_box(url)


@pytest.mark.parametrize("host, address", [
    ("192.0.2.010", "192.0.2.8"),                    # a leading zero: octal
    ("192.0.02.1", "192.0.2.1"),
    ("192.0.2", "192.0.0.2"),                        # fewer than four parts: the last one fills the rest
    ("127.1", "127.0.0.1"),
    ("0x7f.1", "127.0.0.1"),
    ("0X7F.1", "127.0.0.1"),
    ("192.0.2.0x0a", "192.0.2.10"),
    ("0xc000020a", "192.0.2.10"),
    ("3221225994", "192.0.2.10"),
    ("030000001012", "192.0.2.10"),
    ("0", "0.0.0.0"),
])
def test_a_host_the_resolver_reads_as_an_address_it_is_not_written_as(host, address):
    assert config.address_in_disguise(host) == address
    found = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM, 0, socket.AI_NUMERICHOST)   # no lookup
    assert {a[4][0] for a in found} == {address}
    [err] = config.fetch_url_errors(_cfg(_webhook(f"https://{host}:8443/hook"))[0])
    assert "this box itself" in str(err) or (f"reads the host '{host}' as the address {address}" in str(err)
                                             and "without leading zeros" in str(err))


@pytest.mark.parametrize("host", [
    "192.0.2.10", "0.0.0.0", "2001:db8::1", "example.org", "3com.example.org", "1e100.example.org", "0x7f.example.org",
    "10.example.org", "192.0.2.10.example.org", "deadbeef", "face.b00c", "0xdead.beef", "0x", "4294967296", "256.1.1.1",
    "192.0.2.08", "1.2.3.4.5", "192.0.2.10.", "",
])
def test_an_address_in_its_plain_form_and_a_name_are_no_disguise(host):
    assert config.address_in_disguise(host) is None


def test_every_url_the_box_connects_to_is_checked_for_a_disguised_address_and_a_running_one_still_boots():
    cfg, errors = _cfg('\n[[block_feed]]\nname = "bf"\nurl = "https://192.0.2.010/list"\nkind = "ip"\n'
                       '\n[[dns.feed]]\nname = "df"\nurl = "https://3221225994/hosts"\n'
                       '\n[journal_export]\nurl = "http://0xc0.0.2.10:19532"\n' + _webhook("https://192.0.2.0x0a/x"))
    assert not [e for e in errors if "url" in e]                             # validate (boot) lets them through
    found = config.fetch_url_errors(cfg)
    assert sorted(e.path for e in found) == ["block_feed[0].url", "dns.feed[0].url", "journal_export.url", "notify[0].url"]
    assert all("the resolver reads the host" in e.message for e in found)
    assert config.fetch_url_errors(cfg, running=cfg) == []


@pytest.mark.parametrize("host", ["192.0.2.010", "192.0.2", "0x7f.1", "0xc000020a", "3221225994", "192.0.2.0x0a"])
def test_the_models_url_takes_no_disguised_address_either(host):
    assert config.model_refusal(config.Config(), f"http://{host}:8081/v1") == config.MODEL_HOST_NAME


def test_a_new_webhook_to_the_unspecified_address_is_refused_and_a_running_one_still_boots():
    cfg, errors = _cfg(_webhook("http://0.0.0.0:8080/v1/watchers/login"))
    assert not [e for e in errors if "notify" in e]                          # validate (boot) lets it through
    [err] = config.fetch_url_errors(cfg)
    assert str(err).startswith("notify[") and "this box itself" in str(err)
    assert config.fetch_url_errors(cfg, running=cfg) == []                   # already running: let through
    assert any("this box itself" in str(e) for e in ai.config_errors(cfg, Path("/nonexistent"), None))


def test_every_kind_of_fetched_url_is_checked():
    cfg, errors = _cfg('\n[[block_feed]]\nname = "bf"\nurl = "http://0.0.0.0:6092/debug/pprof/"\nkind = "ip"\n'
                       '\n[[dns.feed]]\nname = "df"\nurl = "https://localhost:8080/"\n'
                       + _webhook("https://127.0.0.1:8443/healthz"))
    assert not [e for e in errors if "url" in e]
    assert sorted(str(e).split(":")[0] for e in config.fetch_url_errors(cfg)) == \
        ["block_feed[0].url", "dns.feed[0].url", "notify[0].url"]


def test_a_url_of_another_machine_is_accepted():
    cfg, errors = _cfg(_webhook("http://192.0.2.9:8080/hook")
                       + '\n[[block_feed]]\nname = "bf"\nurl = "https://feeds.example.net/list.txt"\nkind = "ip"\n')
    assert not [e for e in errors if "url" in e] and config.fetch_url_errors(cfg) == []


@pytest.mark.parametrize("url", [
    "https://[::01:db8::5]/list", "https://[]/list", "https://192.0.2.9:0/", "https://feeds.example.net:80443/list",
    "https://feeds.example.net:\u0664\u0664\u0663/list",
])
def test_a_new_url_nothing_can_connect_to_is_refused_and_a_running_one_still_boots(url):
    cfg, _ = _cfg(_webhook(url))
    [err] = config.unreachable_errors(cfg)
    assert str(err).startswith("notify[")
    assert config.unreachable_errors(cfg, running=cfg) == []
    assert any("nothing can be reached there" in str(e) for e in ai.config_errors(cfg, Path("/nonexistent"), None))


def test_a_collector_port_in_other_digits_is_refused():
    cfg, errors = _cfg('\n[netflow]\ncollector = "192.0.2.9:\u0664\u0664"\nnetworks = ["srv"]\n'
                       '\n[journal_export]\nurl = "http://192.0.2.9:\u0664\u0664"\n')
    assert not [e for e in errors if "netflow" in e or "journal" in e]        # validate (boot) lets it through
    assert [str(e).split(":")[0] for e in config.unreachable_errors(cfg)] == ["journal_export.url", "netflow.collector"]


@pytest.mark.parametrize("url", ["https://feeds.example.net/a:99999", "https://[2001:db8::1]:8443/x", "http://192.0.2.9:65535",
                                 "builtin:ai-services", None])
def test_a_url_that_can_be_connected_to(url):
    assert not config.unreachable(url)
