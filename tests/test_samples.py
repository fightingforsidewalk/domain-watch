"""The samples in examples/ are what the tool writes, not what someone typed.

examples/DASHBOARD.example.md and examples/digest.example.md come from the watch's own code:
three runs over a small made-up portfolio on the pretend internet (tests/fakenet.py), with the
clock fixed. The test renders both again and compares them byte for byte with the committed
files, so a change to what the watch writes shows up here, as a diff to read, before a reader
of the README sees a sample the tool no longer produces.

To write the samples again after a change that is meant, from the repository root:

    python3 tests/test_samples.py --write

Then read the diff: it is what every adopter's dashboard and digest will now look like.

The same scenario holds three more things. Every count in a dashboard summary is a count of rows
a reader can find in that domain's details. Every domain's dot is the worst status among those
rows, on the sample and on the day after it, when a failed Certificates row is carried from the
run before. And the state file is still the one 1.0.0 wrote:
tests/fixtures/ keeps the state 1.0.0 saved after the second and third of these runs, and the
watch must save the same bytes, and pick up from the 1.0.0 file as if it were its own.

Every name in the scenario is reserved (example.com, example.net, example.org, and names under
.test), so nothing here can be anyone's real domain. Nothing touches the network."""
import collections
import contextlib
import datetime as dt
import io
import json
import os
import re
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
STATE_1_0_0 = {2: HERE / "fixtures" / "state-1.0.0-day2.json",     # as 1.0.0 saved it after the second run
               3: HERE / "fixtures" / "state-1.0.0-day3.json"}     # and after the third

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
    return play()[0]


def play(state_for_day_three=None, day_four=False):
    """The three runs. Returns the two samples, the last run's reports, and the state file as
    saved after the second run and after the third. state_for_day_three: text put in place of
    the state file before the third run, to start that run from a state another version saved.
    day_four: one more run, the day after the samples, in which no certificate log can be read
    (crt.sh is down and Cert Spotter's hourly allowance is spent), so every Certificates row is
    carried from day three. What comes back is then that run's dashboard, digest and reports."""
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
        net, state = scenario(), tmp / "state.json"

        def run(now):
            with contextlib.redirect_stdout(io.StringIO()) as out, mock.patch.object(runner, "time", Clock()):
                res = runner.run(str(config), fetch=net, now=now)
            if res.exit_code:
                raise AssertionError(f"the sample run failed:\n{out.getvalue()}")
            return res

        run(FIRST_RUN)                                     # day one: everything is learned
        # Day two: someone moves a parked domain's nameservers, at the registry and in DNS.
        net.rdap[MOVED] = rdap_body(ns=ELSEWHERE, last_changed="2026-11-02T21:40:00Z")
        net.set_dns(MOVED, "NS", [n + "." for n in ELSEWHERE])
        run(FIRST_RUN + DAY)
        saved = {2: state.read_text(encoding="utf-8")}
        if state_for_day_three is not None:
            state.write_text(state_for_day_three, encoding="utf-8")
        # Day three: a certificate from an authority nobody chose, and a registry that won't answer.
        net.certs[NEWCERT].append(cert(4207, NEWCERT, issuer="Example CA", cn="Example CA 1",
                                       not_before="2026-11-03T14:05:00"))
        net.rdap_429[SILENT] = 9
        res = run(FIRST_RUN + 2 * DAY)
        saved[3] = state.read_text(encoding="utf-8")
        if day_four:
            now = FIRST_RUN + 3 * DAY
            held = json.loads(saved[3])
            held["certspotter"] = [now.isoformat(timespec="seconds")] * 10    # the hour's queries all used
            state.write_text(json.dumps(held), encoding="utf-8")
            net.down.add("crt.sh")
            res = run(now)

        bodies = {i["title"]: i["body"] for i in net.gh_issues if i["state"] == "open"}
        return ({DASHBOARD: dash.read_text(encoding="utf-8"),
                 DIGEST: bodies["domain-watch: live digest"] + "\n"},    # an issue body has no last newline; a file does
                res.reports, saved)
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


def tally(md):
    """Read a dashboard back as a reader would. For each domain: the counts its details summary
    gives ("0 fail, 1 warn, 6 unknown"), the Fail and Warn numbers in its summary table row, and
    how many rows of its details table carry each status word."""
    cells = lambda line: [c.strip() for c in re.split(r"(?<!\\)\|", line)[1:-1]]
    out, head = {}, []
    for line in md.split("## Live details")[0].split("## Parked details")[0].splitlines():
        if line.startswith("| Status | Domain |"):
            head = cells(line)
        elif line.startswith("|") and "Fail" in head and not line.startswith("|---"):
            row = dict(zip(head, cells(line)))
            domain = re.match(r"\[([^\]]+)\]", row["Domain"]).group(1)
            out[domain] = {"table": {"fail": int(row["Fail"]), "warn": int(row["Warn"])}}
        elif not line.startswith("|"):
            head = []
    for m in re.finditer(r"<summary>\S+ <b>([^<]+)</b> · [a-z]+ · ([^<]*)</summary>\n(.*?)\n</details>", md, re.S):
        domain, said, section = m.groups()
        entry = out.setdefault(domain, {})
        entry["summary"] = {word: int(n) for n, word in re.findall(r"(\d+) ([a-z]+)", said)}
        entry["rows"] = collections.Counter(
            cells(line)[1].split(" ", 1)[1] for line in section.splitlines()
            if line.startswith("|") and not line.startswith(("| Field |", "|---")))
    return out


ORDER = ("fail", "warn", "unknown", "learned", "ok")      # worst first; n/a and off count as ok


def dots(md):
    """Read a dashboard back as a reader would. For each domain: the status its summary table
    row opens with, the dot its details summary opens with, and the worst status among the rows
    of its details. A Certificates row that is unknown or learned and says the logs weren't
    read this run is left out of the worst, as the legend says it is."""
    cells = lambda line: [c.strip() for c in re.split(r"(?<!\\)\|", line)[1:-1]]
    out, head = {}, []
    for line in md.split("## Live details")[0].split("## Parked details")[0].splitlines():
        if line.startswith("| Status | Domain |"):
            head = cells(line)
        elif line.startswith("|") and "Fail" in head and not line.startswith("|---"):
            row = dict(zip(head, cells(line)))
            out[re.match(r"\[([^\]]+)\]", row["Domain"]).group(1)] = {"table": row["Status"]}
        elif not line.startswith("|"):
            head = []
    for m in re.finditer(r"<summary>(\S+) <b>([^<]+)</b> · [a-z]+ · [^<]*</summary>\n(.*?)\n</details>", md, re.S):
        dot, domain, section = m.groups()
        seen = set()
        for line in section.splitlines():
            if line.startswith("|") and not line.startswith(("| Field |", "|---")):
                name, status, _, found = cells(line)
                word = status.split(" ", 1)[1]
                if name == "Certificates" and word in ("unknown", "learned") and "not checked this run" in found:
                    continue
                seen.add(word if word in ORDER else "ok")
        entry = out.setdefault(domain, {})
        entry["dot"], entry["rows"] = dot, seen
        entry["worst"] = next((s for s in ORDER if s in seen), "unknown")
    return out


def check_dots_follow_rows(case, md):
    """Every domain's dot, in its table and on its details, is the worst status among its rows."""
    from domainwatch.dashboard import DOT
    seen = dots(md)
    case.assertTrue(seen)
    for domain, entry in seen.items():
        with case.subTest(domain=domain):
            case.assertIn("worst", entry, f"{domain} has no details section")
            case.assertIn("table", entry, f"{domain} has no summary table row")
            worst = entry["worst"]
            case.assertEqual(entry["table"], f"{DOT[worst]} {worst}",
                             f"{domain}: the table says {entry['table']}, its worst row says {worst}")
            case.assertEqual(entry["dot"], DOT[worst],
                             f"{domain}: the details open with {entry['dot']}, the worst row says {worst}")
    return seen


def check_counts_are_rows(case, md):
    """Every number a summary gives is the number of rows with that status in the domain's details."""
    seen = tally(md)
    case.assertTrue(seen)
    for domain, entry in seen.items():
        with case.subTest(domain=domain):
            case.assertIn("summary", entry, f"{domain} has no details section")
            case.assertIn("table", entry, f"{domain} has no summary table row")
            for status, n in entry["summary"].items():
                case.assertEqual(n, entry["rows"][status],
                                 f"{domain}: the summary says {n} {status}, its details show {entry['rows'][status]}")
            for status, n in entry["table"].items():
                case.assertEqual(n, entry["rows"][status],
                                 f"{domain}: the table says {n} {status}, its details show {entry['rows'][status]}")
    return seen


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

    def test_every_count_in_a_summary_is_a_count_of_rows_in_that_domains_details(self):
        texts, reports, _ = play()
        seen = check_counts_are_rows(self, texts[DASHBOARD])
        self.assertEqual(sorted(seen), sorted((HEALTHY, RENEW, NEWCERT, PARKED, MOVED, SILENT)))
        for rep in reports:                            # and no failure or warning the run found is left without one
            for level in ("fail", "warn"):
                self.assertGreaterEqual(seen[rep.subject]["rows"][level], len(rep.of(level)), (rep.subject, level))
        self.assertEqual(seen[SILENT]["summary"]["warn"], 1)     # the registry that didn't answer: one warning,
        self.assertEqual(seen[SILENT]["rows"]["warn"], 1)        # and one row that says so

    def test_every_sample_domains_dot_is_its_worst_row(self):
        seen = check_dots_follow_rows(self, DASHBOARD.read_text(encoding="utf-8"))
        self.assertEqual(sorted(seen), sorted((HEALTHY, RENEW, NEWCERT, PARKED, MOVED, SILENT)))

    def test_the_day_after_a_carried_failure_still_has_a_red_dot(self):
        """The day after the samples no certificate log can be read, so the Certificates row that
        failed on day three is carried: no failure is found this run, and the row still says
        fail. The dot beside "1 fail" is red, and the domain is still first in its table."""
        texts, reports, _ = play(day_four=True)
        md = texts[DASHBOARD]
        rep = next(r for r in reports if r.subject == NEWCERT)
        self.assertEqual(rep.of("fail"), [])                     # nothing failed this run
        seen = check_dots_follow_rows(self, md)
        self.assertEqual(sorted(seen), sorted((HEALTHY, RENEW, NEWCERT, PARKED, MOVED, SILENT)))
        self.assertEqual(seen[NEWCERT]["worst"], "fail")         # the carried row
        self.assertIn(f"<summary>🔴 <b>{NEWCERT}</b> · live · 1 fail, 0 warn</summary>", md)
        live = md.split("## Live (3)")[1].split("## Parked")[0]
        self.assertLess(live.index(f"[{NEWCERT}]"), live.index(f"[{RENEW}]"))     # failures before warnings
        self.assertEqual(seen[HEALTHY]["worst"], "ok")           # a carried row that is ok keeps its green
        check_counts_are_rows(self, md)

    def test_the_state_file_is_the_one_1_0_0_wrote(self):
        """The fixtures are the state 1.0.0 saved after the second and the third run of this
        scenario. This version saves the same bytes, so the format hasn't moved."""
        _, _, saved = play()
        for day, path in STATE_1_0_0.items():
            with self.subTest(day=day):
                self.assertEqual(saved[day], path.read_text(encoding="utf-8"))

    def test_a_state_file_from_1_0_0_loads_and_renders(self):
        """The third run starts from the file 1.0.0 left after the second. It loads as it is,
        the dashboard comes out as the committed sample, and what is saved is what 1.0.0 saved."""
        from domainwatch import state as state_mod
        old = STATE_1_0_0[2].read_text(encoding="utf-8")
        self.assertEqual(state_mod.load(f"file:{STATE_1_0_0[2]}"), json.loads(old))     # loaded unchanged
        texts, _, saved = play(state_for_day_three=old)
        self.assertEqual(texts[DASHBOARD], DASHBOARD.read_text(encoding="utf-8"))
        self.assertEqual(saved[3], STATE_1_0_0[3].read_text(encoding="utf-8"))


if __name__ == "__main__":
    if sys.argv[1:] == ["--write"]:
        write()
    else:
        unittest.main()
