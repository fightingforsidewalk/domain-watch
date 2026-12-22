"""The samples in examples/ are what the tool writes, not what someone typed.

examples/DASHBOARD.example.md and examples/digest.example.md come from the watch's own code:
three runs over a small made-up portfolio on the pretend internet (tests/fakenet.py), with the
clock fixed. The test renders both again and compares them byte for byte with the committed
files, so a change to what the watch writes shows up here, as a diff to read, before a reader
of the README sees a sample the tool no longer produces.

To write the samples again after a change that is meant, from the repository root:

    python3 tests/test_samples.py --write

Then read the diff: it is what every adopter's dashboard and digest will now look like.

Every name in the scenario is reserved (example.com, example.net, example.org, and names under
.test), so nothing here can be anyone's real domain. Nothing touches the network."""
import contextlib
import datetime as dt
import io
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

from fakenet import FakeNet, cert, parked_dns, rdap_body  # noqa: E402
from domainwatch import runner  # noqa: E402
from domainwatch.sources import ct  # noqa: E402
from domainwatch.sources import rdap as rdap_mod  # noqa: E402

EXAMPLES = HERE.parent / "examples"
DASHBOARD = EXAMPLES / "DASHBOARD.example.md"
DIGEST = EXAMPLES / "digest.example.md"
REGENERATE = "python3 tests/test_samples.py --write"

# The portfolio: three live domains and three parked ones.
HEALTHY, RENEW, NEWCERT = "example.com", "example.net", "example.org"
PARKED, MOVED, SILENT = "spare-name.test", "old-campaign.test", "typo-catch.test"
NS = ("ns1.provider.test", "ns2.provider.test")
ELSEWHERE = ("ns1.elsewhere.test", "ns2.elsewhere.test")

FIRST_RUN = dt.datetime(2026, 11, 2, 6, 17, tzinfo=dt.timezone.utc)
DAY = dt.timedelta(days=1)

CONFIG = f'''
[watch]
state = "file:STATE"
alert = "digest"

[domains."{HEALTHY}"]
profile = "live"
mail = true
registrar = "Example Registrar, Inc."
nameservers = ["{NS[0]}", "{NS[1]}"]
cert_issuers = ["Let's Encrypt"]

[domains."{RENEW}"]
profile = "live"
mail = true
cert_issuers = ["Let's Encrypt"]

[domains."{NEWCERT}"]
profile = "live"
mail = false
cert_issuers = ["Let's Encrypt"]

[domains."{PARKED}"]
profile = "parked"

[domains."{MOVED}"]
profile = "parked"

[domains."{SILENT}"]
profile = "parked"
'''


class Clock:
    """Stands in for the run's stopwatch, so the time a run "took" is the same every time."""
    def __init__(self, step=1.5):
        self.t, self.step = 0.0, step

    def monotonic(self):
        self.t += self.step
        return self.t


def live_dns(domain, mail):
    records = {k: v for k, v in parked_dns(domain).items() if k[1] in ("NS", "SOA")}
    records[(domain, "CAA")] = ['0 issue "letsencrypt.org"']
    if mail:
        records[(domain, "MX")] = ["10 mail.provider.test."]
        records[(domain, "TXT")] = ['"v=spf1 include:mail.provider.test -all"']
        records[(f"_dmarc.{domain}", "TXT")] = ['"v=DMARC1; p=reject; rua=mailto:dmarc@' + domain + '"']
    else:                                              # a site with no mail is held to the parked mail rules
        for (name, rtype), values in parked_dns(domain).items():
            if rtype in ("MX", "TXT"):
                records[(name, rtype)] = values
    return records


def scenario():
    """The pretend internet as it stands before the first run: everything in order, except that
    one registration is already inside the warning window."""
    net = FakeNet()
    for domain, mail in ((HEALTHY, True), (RENEW, True), (NEWCERT, False)):
        net.add_dns(live_dns(domain, mail))
        net.rdap[domain] = rdap_body()
        net.certs[domain] = [cert(4101 + len(net.certs), domain, not_before="2026-09-20T00:00:00")]
    net.rdap[RENEW] = rdap_body(expiry="2026-12-15T00:00:00Z")        # 40 days from the last run
    for domain in (PARKED, MOVED, SILENT):
        net.add_dns(parked_dns(domain))
        net.rdap[domain] = rdap_body()
    return net


def render():
    """Three daily runs. Returns what each sample file should hold: the dashboard as the last
    run wrote it, and the live digest's issue body as the last run left it."""
    tmp = Path(tempfile.mkdtemp(prefix="dw-samples-"))
    env = dict(os.environ)
    pacing = (ct.RETRY_PAUSE, rdap_mod.HOST_GAP, rdap_mod.FALLBACK_GAP, rdap_mod.HOST_GAPS, rdap_mod.BACKOFF)
    try:
        config, dash = tmp / "config.toml", tmp / "DASHBOARD.md"
        config.write_text(CONFIG.replace("STATE", str(tmp / "state.json")), encoding="utf-8")
        for k in ("DW_STATE", "DW_ALERT", "GITHUB_STEP_SUMMARY", "GITHUB_REF_NAME", "DW_GITHUB_TOKEN"):
            os.environ.pop(k, None)
        os.environ.update({"GITHUB_TOKEN": "ghs_test_token_abcdefgh", "GITHUB_REPOSITORY": "owner/repo",
                           "GITHUB_API_URL": "https://api.github.com", "DW_DASHBOARD": str(dash)})
        ct.RETRY_PAUSE = 0                                 # no pacing pauses: nothing real is being spared
        rdap_mod.HOST_GAP = rdap_mod.FALLBACK_GAP = 0
        rdap_mod.HOST_GAPS, rdap_mod.BACKOFF = {}, (0, 0)
        net = scenario()

        def run(now):
            with contextlib.redirect_stdout(io.StringIO()) as out, mock.patch.object(runner, "time", Clock()):
                res = runner.run(str(config), fetch=net, now=now)
            if res.exit_code:
                raise AssertionError(f"the sample run failed:\n{out.getvalue()}")

        run(FIRST_RUN)                                     # day one: everything is learned
        # Day two: someone moves a parked domain's nameservers, at the registry and in DNS.
        net.rdap[MOVED] = rdap_body(ns=ELSEWHERE, last_changed="2026-11-02T21:40:00Z")
        net.set_dns(MOVED, "NS", [n + "." for n in ELSEWHERE])
        run(FIRST_RUN + DAY)
        # Day three: a certificate from an authority nobody chose, and a registry that won't answer.
        net.certs[NEWCERT].append(cert(4207, NEWCERT, issuer="Example CA", cn="Example CA 1",
                                       not_before="2026-11-03T14:05:00"))
        net.rdap_429[SILENT] = 9
        run(FIRST_RUN + 2 * DAY)

        bodies = {i["title"]: i["body"] for i in net.gh_issues if i["state"] == "open"}
        return {DASHBOARD: dash.read_text(encoding="utf-8"),
                DIGEST: bodies["domain-watch: live digest"] + "\n"}    # an issue body has no last newline; a file does
    finally:
        ct.RETRY_PAUSE, rdap_mod.HOST_GAP, rdap_mod.FALLBACK_GAP, rdap_mod.HOST_GAPS, rdap_mod.BACKOFF = pacing
        os.environ.clear()
        os.environ.update(env)
        shutil.rmtree(tmp, ignore_errors=True)


def write():
    EXAMPLES.mkdir(exist_ok=True)
    for path, text in render().items():
        path.write_text(text, encoding="utf-8")
        print(f"wrote {path.relative_to(HERE.parent)}")


class TestSamples(unittest.TestCase):
    maxDiff = None

    def test_the_committed_samples_are_what_the_tool_writes(self):
        for path, text in render().items():
            name = path.relative_to(HERE.parent)
            with self.subTest(sample=str(name)):
                self.assertTrue(path.is_file(), f"{name} is missing. Write it with: {REGENERATE}")
                self.assertEqual(
                    path.read_bytes().decode("utf-8"), text,
                    f"{name} is no longer what the tool writes for the sample scenario. If the tool's output "
                    f"was meant to change, write the samples again with: {REGENERATE} and read the diff. "
                    f"If it wasn't, the change to the tool is the bug. Never edit a sample by hand.")

    def test_two_renders_are_the_same(self):
        self.assertEqual(render(), render())           # nothing in a sample depends on when it was made


if __name__ == "__main__":
    if sys.argv[1:] == ["--write"]:
        write()
    else:
        unittest.main()
