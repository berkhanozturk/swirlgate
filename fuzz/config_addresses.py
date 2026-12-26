"""The config's checks of addresses, networks and port lists (swirlgate/config.py, swirlgate/netparse.py).

Input: one value, as text.

Expected: None, a list or a network for any text; `netparse` refuses with ValueError and nothing else. A value that is taken
goes into nftables and systemd files, so it must hold none of the characters those give a meaning to."""
from __future__ import annotations

import ipaddress

from swirlgate import config, netparse

PLAIN = set("0123456789abcdefABCDEF:./")


def _refuses(read, text: str):
    try:
        return read(text)
    except ValueError:
        return None


def fuzz_one(data: bytes) -> None:
    text = data.decode("utf-8", "replace")
    address = config._ip(text, config.BOTH)
    network = config._net(text, config.BOTH)
    if address is not None or network is not None:
        assert set(text) <= PLAIN
        assert config._family(text) == (address or network).version
        assert ipaddress.ip_network(netparse.plain_text(text)) == (network or ipaddress.ip_network(address))
    for unmap in (False, True):
        net = _refuses(lambda t: netparse.parse_net(t, unmap=unmap), text)
        one = _refuses(lambda t: netparse.parse_addr(t, unmap=unmap), text)
        if net is not None:
            assert netparse.element(netparse.net_text(net)) and netparse.parse_net(netparse.net_text(net)) == net
        if one is not None:
            assert netparse.element(str(one)) and netparse.parse_addr(str(one)) == one
    for part in config.multiwan_dests(text) or ():
        assert set(part) <= PLAIN
    for low, high in config.upnp_ports(text) or ():
        assert config.UPNP_FIRST_PORT <= low <= high <= 65535
    for low, high in config._port_spans(text):
        assert 0 < low <= high <= 65535


if __name__ == "__main__":
    from fuzz import engine
    engine.run("config_addresses")
