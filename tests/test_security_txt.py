"""The site's security.txt (RFC 9116): the template says where to report, and the build adds the date it is good until."""
import re
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = (ROOT / "website" / "security.txt.in").read_text()
SCRIPT = (ROOT / "tools" / "build-website.sh").read_text()


def fields(text):
    """[(name in lower case, value)]; every line that is not blank or a comment has to be a field."""
    out = []
    for line in text.splitlines():
        if line and not line.startswith("#"):
            name, value = re.fullmatch(r"([A-Za-z-]+): (\S.*)", line).groups()
            out.append((name.lower(), value))
    return out


def values(text, name):
    return [v for n, v in fields(text) if n == name]


def test_the_contacts_are_uris_with_the_private_report_first():
    contacts = values(TEMPLATE, "contact")
    assert contacts[0] == "https://github.com/swirlgate/swirlgate/security/advisories/new"
    assert len(contacts) == 2 and all(c.startswith(("https://", "mailto:")) for c in contacts)


def test_the_mail_address_is_the_one_the_security_policy_names():
    (mail,) = [c.removeprefix("mailto:") for c in values(TEMPLATE, "contact") if c.startswith("mailto:")]
    assert f"e-mail **{mail}**" in (ROOT / "SECURITY.md").read_text()


def test_the_other_fields_name_the_policy_and_the_files_own_address():
    assert values(TEMPLATE, "policy") == ["https://github.com/swirlgate/swirlgate/blob/main/SECURITY.md"]
    assert values(TEMPLATE, "canonical") == ["https://swirlgate.org/.well-known/security.txt"]
    assert len(values(TEMPLATE, "preferred-languages")) == 1


def test_the_template_has_no_date_and_ends_its_last_line():
    """The build appends the date: one here would make two, and an unfinished line would swallow it."""
    assert not values(TEMPLATE, "expires")
    assert TEMPLATE.endswith("\n") and "\r" not in TEMPLATE


def test_the_build_writes_the_file_with_a_date_about_half_a_year_ahead(tmp_path):
    part = re.search(r"^expires=.*?> public/\.well-known/security\.txt$", SCRIPT, re.M | re.S).group(0)
    (tmp_path / "website").mkdir()
    shutil.copy(ROOT / "website" / "security.txt.in", tmp_path / "website")
    subprocess.run(["sh", "-euc", part], cwd=tmp_path, check=True)
    text = (tmp_path / "public" / ".well-known" / "security.txt").read_text()
    assert text.startswith(TEMPLATE)
    (expires,) = values(text, "expires")
    ahead = datetime.strptime(expires, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)
    assert timedelta(days=178) < ahead < timedelta(days=182)


def test_the_build_writes_the_file_after_it_has_emptied_the_output():
    assert SCRIPT.index("rm -rf public") < SCRIPT.index("> public/.well-known/security.txt")


def test_the_file_is_served_as_plain_text_in_utf_8():
    headers = (ROOT / "website" / "_headers").read_text()
    assert "\n/.well-known/security.txt\n  Content-Type: text/plain; charset=utf-8\n" in headers
