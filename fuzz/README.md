# Fuzz targets

Each module here takes bytes and gives them to one reader of what the network or an administrator sends. A fuzzer
([Atheris](https://github.com/google/atheris), coverage-guided) makes up the bytes. The `fuzz` workflow runs every target
for 20 seconds on a pull request and for five and a half minutes once a week.

| Target | Reads |
|---|---|
| `request_guard` | a request's path, headers and body, in front of the console's form parser |
| `host_header` | the `Host` header |
| `config_addresses` | addresses, networks and port lists of the configuration |
| `config_urls` | URLs and host names of the configuration, and how a URL is shown in a message |
| `config_document` | the whole `swirlgate.toml` |
| `dns_query_log` | dnsmasq's query log |
| `dhcp_leases` | dnsmasq's lease file, with the host names the devices chose |
| `suricata_events` | Suricata's `eve.json` |
| `pppoe_notes` | the notes pppd's hooks leave |
| `doh_answer` | the DNS-over-HTTPS proxy's answer and its log |

**A finding** is an exception the target does not name as expected, a failed `assert` in it (an answer that breaks what the
reader promises), or an input that takes 10 seconds. The text at the top of each target says what is expected.

## Run one

PyPI has Atheris for x86-64 Linux only; elsewhere it is built from its own repository, with a `clang` that has libFuzzer. Use
Debian 13 and a virtual environment of its own that sees Debian's packages: the parser fuzzed is then the one a box runs, and
the fuzzer is no dependency of swirlgate. `.github/workflows/fuzz.yml` lists the packages.

```sh
python3 -m venv --system-site-packages /tmp/fuzz-venv
/tmp/fuzz-venv/bin/pip install --require-hashes -r .github/requirements-fuzz.txt
PYTHON=/tmp/fuzz-venv/bin/python tools/fuzz.sh 60 /tmp/fuzz-out dns_query_log
```

Without a name at the end every target runs. Without the fuzzer, `WEB=1 make test T=test_fuzz_targets` gives each target its
seeds and a few hundred changed ones; the test suite does the same on every run.

## Reproduce a crash

The input is in `<out>/<target>/crashes/`, or in the workflow run's artifact `fuzz-crashes`. It needs no fuzzer:

```sh
.venv/bin/python -c 'import sys; from fuzz.dns_query_log import fuzz_one; fuzz_one(open(sys.argv[1], "rb").read())' crash-…
```

Cut the input down by hand while it still breaks the target (libFuzzer's own `-minimize_crash` cannot start a Python
target again). Then:

1. Decide which is wrong, the reader or what the target expects of it.
2. Fix the reader, with a test of its own under `tests/`.
3. Put the small input into `fuzz/corpus/<target>/` under a name that says what it is.

A crash that is a way to attack a box goes through [`SECURITY.md`](../SECURITY.md) first, not into a public pull request.

## Add one

1. `fuzz/<target>.py` with `fuzz_one(data: bytes)`. Its top says what the input is and what is expected. Catch only the
   refusals the reader documents, never `Exception`. Assert what the reader promises: a crash is the smaller part of what
   can go wrong. End it with the two lines the others have, so that it starts under the fuzzer.
2. `fuzz/corpus/<target>/`: at least five small, realistic inputs. Documentation addresses and `example.org` only; nothing
   copied from a real network.
3. `fuzz/dictionaries/<target>.dict`: the words of the format, one in quotes a line.
4. A row in the table above. `tests/test_fuzz_targets.py` finds the target by itself.
