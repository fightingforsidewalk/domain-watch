"""Tests for domain-watch. Run from the repository root:  python3 -m unittest discover -s tests

Every check is exercised against a pretend internet (tests/fakenet.py): first all clear, then
with one thing broken, to watch that check fail. Nothing here touches the network."""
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

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

from fakenet import FakeNet, cert, parked_dns, rdap_body  # noqa: E402
from domainwatch import runner  # noqa: E402
from domainwatch.config import ConfigError, parse  # noqa: E402
from domainwatch.model import redact  # noqa: E402
from domainwatch.sources import ct, doh  # noqa: E402
from domainwatch.sources import rdap as rdap_mod  # noqa: E402

NOW = dt.datetime(2026, 10, 6, 12, 0, tzinfo=dt.timezone.utc)
P, L = "parked.example.com", "shop.example.net"

CONFIG = f'''
[watch]
state = "file:STATE"
alert = "github"

[domains."{P}"]
profile = "parked"
registrar = "Example Registrar, Inc."
nameservers = ["ns1.provider.test", "ns2.provider.test"]

[domains."{L}"]
profile = "live"
registrar_iana_id = "9999"
nameservers = ["ns1.provider.test", "ns2.provider.test"]
cert_issuers = ["Let's Encrypt"]
records = [
  {{ name = "@", type = "MX", values = ["10 mail.provider.test."] }},
  {{ name = "www", type = "CNAME", values = ["shop.pages.test."] }},
]
'''


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dw-test-"))
        self.state = self.tmp / "state.json"
        self.config = self.tmp / "config.toml"
        self.config.write_text(CONFIG.replace("STATE", str(self.state)))
        self.env = dict(os.environ)
        os.environ.update({"GITHUB_TOKEN": "ghs_test_token_abcdefgh", "GITHUB_REPOSITORY": "owner/repo",
                           "GITHUB_API_URL": "https://api.github.com"})
        for k in ("DW_STATE", "DW_ALERT", "DW_DASHBOARD", "GITHUB_STEP_SUMMARY"):   # Actions sets the last one
            os.environ.pop(k, None)
        ct.RETRY_PAUSE = 0
        rdap_mod.HOST_GAP = rdap_mod.FALLBACK_GAP = 0      # no pacing pauses in tests
        rdap_mod.HOST_GAPS = {}
        rdap_mod.BACKOFF = (0, 0)
        self.net = FakeNet()
        self.net.add_dns(parked_dns(P))
        live = {k: v for k, v in parked_dns(L).items() if k[0] == L and k[1] in ("NS", "SOA")}
        live[(L, "MX")] = ["10 mail.provider.test."]
        live[(f"www.{L}", "CNAME")] = ["shop.pages.test."]
        live[(L, "TXT")] = ['"v=spf1 include:mail.provider.test -all"']           # meets the live mail standard
        live[(f"_dmarc.{L}", "TXT")] = ['"v=DMARC1; p=reject"']
        live[(L, "CAA")] = ['0 issue "letsencrypt.org"']                            # its one expected issuer
        self.net.add_dns(live)
        self.net.rdap[P] = rdap_body()
        self.net.rdap[L] = rdap_body()
        self.net.certs[L] = [cert(100, L)]

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_watch(self, now=NOW, **kw):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            res = runner.run(str(self.config), fetch=self.net, now=now, **kw)
        self.out = out.getvalue()
        return res

    def report(self, res, subject):
        return next(r for r in res.reports if r.subject == subject)

    def levels(self, res, subject, check):
        return [f.level for f in self.report(res, subject).findings if f.check == check]

    def messages(self, res, subject, check):
        return " | ".join(f.message for f in self.report(res, subject).findings if f.check == check)

    def baseline(self):
        res = self.run_watch()
        self.assertEqual(res.exit_code, 0, self.out)
        return res


class TestAllClear(Base):
    def test_first_and_second_runs_are_quiet(self):
        res = self.baseline()
        self.assertEqual(res.alerted, [], self.out)
        self.assertEqual(self.net.gh_issues, [])
        res = self.run_watch()
        self.assertEqual(res.alerted, [])
        self.assertTrue(self.state.exists())
        for r in res.reports:
            self.assertEqual(r.of("fail", "warn"), [], (r.subject, r.findings))


class TestRegistry(Base):
    def test_registrar_changed(self):
        self.net.rdap[P] = rdap_body(registrar="Someone Else LLC", iana="1234")
        res = self.run_watch()
        self.assertEqual(self.levels(res, P, "registrar"), ["fail"])
        self.assertIn("Someone Else LLC", self.messages(res, P, "registrar"))
        self.assertEqual(self.levels(res, L, "registrar"), ["ok"])  # L is matched by IANA id, still 9999

    def test_registrar_matched_by_iana_id(self):
        self.net.rdap[L] = rdap_body(iana="1111")
        res = self.run_watch()
        self.assertEqual(self.levels(res, L, "registrar"), ["fail"])

    def test_nameservers_changed_at_registry_and_in_dns(self):
        self.net.rdap[P] = rdap_body(ns=("ns1.hijack.test", "ns2.hijack.test"))
        self.net.set_dns(P, "NS", ["ns1.hijack.test.", "ns2.hijack.test."])
        res = self.run_watch()
        self.assertEqual(self.levels(res, P, "nameservers"), ["fail", "fail"])

    def test_transfer_lock_missing(self):
        self.net.rdap[P] = rdap_body(status=("active",))
        res = self.run_watch()
        self.assertEqual(self.levels(res, P, "transfer-lock"), ["fail"])
        self.net.rdap[P] = rdap_body(status=("clientTransferProhibited",))   # camelCase form counts too
        self.assertEqual(self.levels(self.run_watch(), P, "transfer-lock"), ["ok"])

    def test_expiry_thresholds(self):
        self.net.rdap[P] = rdap_body(expiry="2026-11-25T00:00:00Z")   # 49 days
        self.assertEqual(self.levels(self.run_watch(), P, "expiry"), ["warn"])
        self.net.rdap[P] = rdap_body(expiry="2026-10-26T00:00:00Z")   # 19 days
        self.assertEqual(self.levels(self.run_watch(), P, "expiry"), ["fail"])
        self.net.rdap[P] = rdap_body(expiry="2027-10-26T00:00:00Z")
        self.assertEqual(self.levels(self.run_watch(), P, "expiry"), ["ok"])

    def test_registry_last_changed_moves(self):
        self.baseline()
        self.net.rdap[P] = rdap_body(last_changed="2026-10-05T09:00:00Z")
        res = self.run_watch()
        self.assertEqual(self.levels(res, P, "registry-updated"), ["warn"])
        self.assertIn(P, res.alerted)
        res = self.run_watch()                      # same date again: nothing new to say
        self.assertEqual(self.levels(res, P, "registry-updated"), [])
        self.assertNotIn(P, res.alerted)

    def test_registry_unreachable_is_a_warning_once(self):
        self.baseline()
        self.net.down.add("rdap.test")
        res = self.run_watch()
        self.assertEqual(self.levels(res, P, "registry"), ["warn"])
        self.assertIn(P, res.alerted)
        self.assertNotIn(P, self.run_watch().alerted)


class TestParked(Base):
    def test_misplaced_null_mx(self):
        """The real mistake: the null MX typed with '0' in the name field, so it landed on 0.<domain>."""
        self.net.set_dns(P, "MX", [])
        self.net.set_dns(f"0.{P}", "MX", ["0 ."])
        res = self.run_watch()
        self.assertEqual(self.levels(res, P, "null-mx"), ["fail"])
        self.assertIn(f"There is an MX at 0.{P}", self.messages(res, P, "null-mx"))
        self.assertIn(P, res.alerted)

    def test_real_mx_on_parked_domain(self):
        self.net.set_dns(P, "MX", ["10 mail.example.test."])
        self.assertEqual(self.levels(self.run_watch(), P, "null-mx"), ["fail"])

    def test_spf(self):
        self.net.set_dns(P, "TXT", ['"v=spf1 include:_spf.example.test ~all"'])
        self.assertEqual(self.levels(self.run_watch(), P, "spf"), ["fail"])

    def test_spf_split_strings_are_joined(self):
        self.net.set_dns(P, "TXT", ['"v=spf1 " "-all"'])
        self.assertEqual(self.levels(self.run_watch(), P, "spf"), ["ok"])

    def test_dmarc(self):
        self.net.set_dns(f"_dmarc.{P}", "TXT", ['"v=DMARC1; p=reject; adkim=s; aspf=s"'])
        res = self.run_watch()
        self.assertEqual(self.levels(res, P, "dmarc"), ["fail"])
        self.assertIn("sp=reject", self.messages(res, P, "dmarc"))
        self.net.set_dns(f"_dmarc.{P}", "TXT", ['"v=DMARC1; p=reject; sp=reject; adkim=r; aspf=s"'])
        self.assertEqual(self.levels(self.run_watch(), P, "dmarc"), ["fail"])

    def test_dkim(self):
        self.net.set_dns(f"domainwatch-probe._domainkey.{P}", "TXT", [])
        self.assertEqual(self.levels(self.run_watch(), P, "dkim"), ["fail"])
        self.net.set_dns(f"domainwatch-probe._domainkey.{P}", "TXT", ['"v=DKIM1; k=rsa; p=MIIB"'])
        self.assertEqual(self.levels(self.run_watch(), P, "dkim"), ["fail"])

    def test_caa(self):
        self.net.set_dns(P, "CAA", [])
        self.assertEqual(self.levels(self.run_watch(), P, "caa"), ["fail"])
        self.net.set_dns(P, "CAA", ['0 issue ";"', '0 issue "letsencrypt.org"'])
        res = self.run_watch()
        self.assertEqual(self.levels(res, P, "caa"), ["fail"])
        self.assertIn("letsencrypt.org", self.messages(res, P, "caa"))

    def test_caa_extras_from_the_provider_are_reported_once(self):
        self.baseline()
        self.net.set_dns(P, "CAA", ['0 issue ";"', '0 iodef "mailto:security@provider.test"'])
        res = self.run_watch()
        self.assertEqual(self.levels(res, P, "caa"), ["ok", "warn"])
        self.assertIn(P, res.alerted)
        self.assertNotIn(P, self.run_watch().alerted)

    def test_caa_in_generic_form(self):
        self.assertEqual(doh.caa("\\# 8 00 05 69 73 73 75 65 3b"), (0, "issue", ";"))
        self.net.set_dns(P, "CAA", ["\\# 8 00 05 69 73 73 75 65 3b"])
        self.assertEqual(self.levels(self.run_watch(), P, "caa"), ["ok"])


class TestLive(Base):
    def test_record_changed(self):
        self.net.set_dns(L, "MX", ["10 mail.attacker.test."])
        res = self.run_watch()
        self.assertIn("fail", self.levels(res, L, "records"))
        self.assertIn("unexpected 10 mail.attacker.test.", self.messages(res, L, "records"))

    def test_servfail_counts_as_unreachable_not_empty(self):
        self.baseline()
        self.net.servfail = {("google", f"www.{L}", "CNAME")}
        res = self.run_watch()
        self.assertNotIn("fail", self.levels(res, L, "records"))
        self.assertEqual(self.levels(res, L, "dns"), [])                   # the other resolver answered

    def test_resolvers_disagree(self):
        self.baseline()
        self.net.set_dns(f"www.{L}", "CNAME", ["new.pages.test."], resolver="google")
        res = self.run_watch()
        self.assertIn("warn", self.levels(res, L, "dns"))


class TestCertificates(Base):
    def test_new_certificates(self):
        self.baseline()
        self.net.certs[L].append(cert(101, f"www.{L}"))                               # expected issuer
        res = self.run_watch()
        self.assertEqual(self.levels(res, L, "certificates"), ["info"])
        self.assertNotIn(L, res.alerted)
        self.net.certs[L].append(cert(102, L, issuer="Shady CA Ltd", cn="X1"))        # not expected
        res = self.run_watch()
        self.assertEqual(self.levels(res, L, "certificates"), ["fail"])
        self.assertIn("Shady CA Ltd", self.messages(res, L, "certificates"))

    def test_any_certificate_for_a_parked_domain_is_unexpected(self):
        self.baseline()
        self.net.certs[P] = [cert(200, P)]
        self.assertEqual(self.levels(self.run_watch(), P, "certificates"), ["fail"])

    def test_both_sources_down_twice_in_a_row_is_a_warning(self):
        self.baseline()
        self.net.down.update({"crt.sh", "api.certspotter.com"})
        self.net.calls.clear()
        res = self.run_watch()
        self.assertEqual(self.levels(res, L, "certificates"), ["info"])      # once: just noted
        # crt.sh asked and retried once, Cert Spotter asked once, then both skipped for the run
        self.assertEqual(len([c for c in self.net.calls if "crt.sh" in c[1]]), 2)
        self.assertEqual(len([c for c in self.net.calls if "certspotter" in c[1]]), 1)
        self.assertEqual(self.levels(self.run_watch(), L, "certificates"), ["warn"])
        self.net.down.clear()
        self.assertEqual(self.levels(self.run_watch(), L, "certificates"), ["ok"])

    def test_crtsh_404_is_retried_once(self):
        self.baseline()
        self.net.crtsh_fail = ["404"]                       # what crt.sh told GitHub's runners
        self.net.calls.clear()
        res = self.run_watch()
        self.assertEqual(self.levels(res, L, "certificates"), ["ok"])
        self.assertEqual(self.messages(res, L, "ct-source"), "certificate data from crt.sh")
        self.assertFalse([c for c in self.net.calls if "certspotter" in c[1]])

    def test_cert_spotter_answers_when_crtsh_fails_twice(self):
        self.baseline()
        self.net.crtsh_fail = ["404", "502"]
        res = self.run_watch()
        self.assertEqual(self.levels(res, L, "certificates"), ["ok"])
        self.assertIn("certificate data from Cert Spotter", self.messages(res, L, "ct-source"))
        self.assertIn("crt.sh: HTTP 502", self.messages(res, L, "ct-source"))     # and says why

    def test_a_certificate_is_the_same_certificate_from_either_source(self):
        self.baseline()                                     # crt.sh: certificate 100 on record
        self.net.down.add("crt.sh")
        res = self.run_watch()                              # Cert Spotter: same certificate, its own id
        self.assertEqual(self.levels(res, L, "certificates"), ["ok"])
        self.net.certs[L].append(cert(101, L, issuer="Shady CA Ltd", cn="X1"))
        res = self.run_watch()                              # Cert Spotter: a new one, flagged once
        self.assertEqual(self.levels(res, L, "certificates"), ["fail"])
        self.net.down.discard("crt.sh")
        res = self.run_watch()                              # back on crt.sh: neither is new again
        self.assertEqual(self.levels(res, L, "certificates"), ["ok"])
        self.assertEqual(self.messages(res, L, "ct-source"), "certificate data from crt.sh")

    def test_first_read_is_a_quiet_baseline_from_either_source(self):
        self.net.certs[P] = [cert(200, P, issuer="Shady CA Ltd")]   # a failure, were it announced
        self.net.down.add("crt.sh")
        res = self.run_watch()                              # the first answer comes from Cert Spotter
        self.assertEqual(self.levels(res, P, "certificates"), ["info"])
        self.assertIn("first run, noted", self.messages(res, P, "certificates"))
        self.assertNotIn(P, res.alerted)
        self.net.down.discard("crt.sh")
        self.assertEqual(self.levels(self.run_watch(), P, "certificates"), ["ok"])

    def test_an_older_certificate_one_source_missed_is_recorded_not_flagged(self):
        older = cert(101, L, issuer="Shady CA Ltd", not_before="2026-09-17T14:12:57")
        self.net.certs[L].append(older)
        self.net.crtsh_hides.add(older["serial_number"])
        self.baseline()                                     # crt.sh doesn't list it
        self.net.down.add("crt.sh")
        res = self.run_watch()                              # Cert Spotter does; it predates the watch
        self.assertEqual(self.levels(res, L, "certificates"), ["info", "ok"])
        self.assertIn("issued before the watch began", self.messages(res, L, "certificates"))

    def test_state_from_0_2_carries_on_without_announcing_what_it_had_seen(self):
        self.baseline()
        st = json.loads(self.state.read_text())
        for d in st["domains"].values():                    # what 0.2.0 saved: crt.sh's highest id
            d.pop("ct_seen", None)
            d.pop("ct_since", None)
            d["ct_max_id"] = 100
        self.state.write_text(json.dumps(st))
        res = self.run_watch()
        self.assertEqual(self.levels(res, L, "certificates"), ["ok"])
        saved = json.loads(self.state.read_text())["domains"][L]
        self.assertNotIn("ct_max_id", saved)
        self.assertEqual(list(saved["ct_seen"]), ["64c0ffee"])      # cert 100's serial, leading zero dropped

    def test_crtsh_query_deduplicates(self):
        self.run_watch()
        self.assertTrue(all("deduplicate=Y" in c[1] for c in self.net.calls if "crt.sh" in c[1]))


class TestRedaction(Base):
    def test_the_github_token_never_appears_in_output(self):
        token = os.environ["GITHUB_TOKEN"]
        self.net.rdap[P] = rdap_body(status=("active",))    # transfer lock off: a failure, so an issue opens
        self.run_watch()
        self.assertTrue(self.net.gh_issues)                  # control: the alert path ran
        everything = self.out + json.dumps(self.net.gh_issues) + json.dumps(self.net.gh_comments) + self.state.read_text()
        self.assertNotIn(token, everything)
        for i in range(len(token) - 7):
            self.assertNotIn(token[i:i + 8], everything)

    def test_redact_catches_fragments(self):
        token = os.environ["GITHUB_TOKEN"]
        self.assertEqual(redact(f"oops {token[3:15]} leaked"), "oops [redacted] leaked")
        self.assertEqual(redact("short ghs_ ok"), "short ghs_ ok")


class TestAlerts(Base):
    def test_issue_opened_then_updated_then_commented(self):
        self.net.rdap[P] = rdap_body(status=("active",))
        self.run_watch()
        self.assertEqual(len(self.net.gh_issues), 1)
        issue = self.net.gh_issues[0]
        self.assertEqual(issue["title"], f"domain-watch: {P}")
        self.assertEqual(issue["labels"], ["domain-watch"])
        self.assertIn("transfer-lock", issue["body"])
        self.run_watch()                                   # same failure: body refreshed, no comment
        self.assertEqual(len(self.net.gh_issues), 1)
        self.assertEqual(self.net.gh_comments, [])
        self.net.set_dns(P, "TXT", ['"v=spf1 ~all"'])      # a new failure: comment
        self.run_watch()
        self.assertEqual(len(self.net.gh_comments), 1)
        self.assertIn("spf", self.net.gh_comments[0][1].lower())

    def test_a_source_being_down_posts_no_comment(self):
        self.net.rdap[P] = rdap_body(status=("active",))    # a standing failure, so this domain has an issue
        self.run_watch()
        self.assertEqual(len(self.net.gh_issues), 1)
        self.net.down.add("crt.sh")                         # crt.sh down alone: Cert Spotter answers
        self.run_watch()
        self.run_watch()
        self.assertEqual(self.net.gh_comments, [])
        self.assertIn("certificate data from Cert Spotter", self.net.gh_issues[0]["body"])
        self.net.down.add("api.certspotter.com")            # both down, twice: a warning, in the body only
        self.run_watch()
        self.run_watch()
        self.assertIn("certificate transparency search failed", self.net.gh_issues[0]["body"])
        self.net.down.clear()                               # and back again
        self.run_watch()
        changes = lambda: [c for _, c in self.net.gh_comments if c.startswith("The findings changed")]
        self.assertEqual(changes(), [])     # auto-close may comment (0.5.0); "findings changed" never does here
        self.assertIn("certificate data from crt.sh", self.net.gh_issues[0]["body"])
        self.net.set_dns(P, "TXT", ['"v=spf1 ~all"'])       # control: a real change still comments
        self.run_watch()
        self.assertEqual(len(changes()), 1)

    def test_all_clear_sends_nothing(self):
        self.run_watch()
        self.assertFalse([c for c in self.net.calls if "api.github.com" in c[1]])

    def test_seeded_fault_opens_a_labelled_issue_and_leaves_state_alone(self):
        self.baseline()
        before = json.loads(self.state.read_text())["domains"][P]["fail_keys"]
        res = self.run_watch(seed_fault=P)
        self.assertEqual(res.exit_code, 0, self.out)
        issue = self.net.gh_issues[0]
        self.assertEqual(issue["title"], f"domain-watch: {P} (seeded fault test)")
        self.assertIn("seeded-fault", issue["labels"])
        self.assertIn("seeded-fault.invalid", issue["body"])
        self.assertEqual(json.loads(self.state.read_text())["domains"][P]["fail_keys"], before)

    def test_seeded_run_leaves_that_domains_whole_state(self):
        self.baseline()
        before = json.loads(self.state.read_text())["domains"][P]
        self.net.rdap[P] = rdap_body(last_changed="2026-10-05T09:00:00Z")
        self.run_watch(seed_fault=P)
        self.assertEqual(json.loads(self.state.read_text())["domains"][P], before)
        res = self.run_watch()                       # the real change is still reported afterwards
        self.assertEqual(self.levels(res, P, "registry-updated"), ["warn"])

    def test_one_domain_crashing_doesnt_stop_the_others(self):
        self.net.rdap[P] = {"entities": "not a list", "events": [{"eventAction": None}]}
        res = self.run_watch()
        self.assertEqual(res.exit_code, 0, self.out)
        self.assertEqual(self.levels(res, P, "watch"), ["fail"])
        self.assertEqual(self.levels(res, L, "registrar"), ["ok"])

    def test_unknown_seed_domain_is_refused(self):
        self.assertEqual(self.run_watch(seed_fault="nope.test").exit_code, 1)

    def test_missing_github_token_fails_the_run(self):
        os.environ.pop("GITHUB_TOKEN")
        self.net.rdap[P] = rdap_body(status=("active",))
        res = self.run_watch()
        self.assertEqual(res.exit_code, 1)
        self.assertIn("GITHUB_TOKEN", self.out)

    def test_dry_run_saves_nothing(self):
        self.net.rdap[P] = rdap_body(status=("active",))
        res = self.run_watch(dry_run=True)
        self.assertEqual(res.exit_code, 0)
        self.assertFalse(self.state.exists())
        self.assertEqual(self.net.gh_issues, [])


F = "fresh.example.net"          # a domain entered with just its name and profile


class DashboardBase(Base):
    def setUp(self):
        super().setUp()
        self.dash = self.tmp / "DASHBOARD.md"
        os.environ["DW_DASHBOARD"] = str(self.dash)

    def add_fresh(self, profile="live"):
        with self.config.open("a") as fh:
            fh.write(f'\n[domains."{F}"]\nprofile = "{profile}"\n')
        self.net.rdap[F] = rdap_body(registrar="Other Registrar LLC", iana="4242", ns=("ns1.other.test", "ns2.other.test"))
        self.net.add_dns({(F, "NS"): ["ns1.other.test.", "ns2.other.test."],
                          (F, "SOA"): [f"ns1.other.test. hostmaster.{F}. 1 7200 3600 86400 300"],
                          (F, "MX"): ["10 mx.other.test."], (F, "TXT"): ['"v=spf1 include:other.test -all"'],
                          (F, "CAA"): ['0 issue "letsencrypt.org"'], (f"_dmarc.{F}", "TXT"): ['"v=DMARC1; p=quarantine"']})
        self.net.certs[F] = [cert(300, F)]

    def md(self):
        return self.dash.read_text()

    def section(self, domain, md=None):
        """One domain's collapsed <details> section of the dashboard."""
        md = md if md is not None else self.md()
        self.assertIn(f"<b>{domain}</b>", md)
        return md.split(f"<b>{domain}</b>", 1)[1].split("</details>", 1)[0]

    def row(self, domain, field, md=None):
        """One field's row in one domain's section, as [field, expected, found, status] whatever
        the column order on the page (that has its own test)."""
        section = self.section(domain, md)
        for line in section.splitlines():
            cells = [c.strip() for c in re.split(r"(?<!\\)\|", line)[1:-1]]
            if cells and cells[0] == field:
                name, status, expected, found = cells
                return [name, expected, found, status]
        self.fail(f"no {field!r} row for {domain}:\n{section}")

    def learned(self, domain):
        return json.loads(self.state.read_text())["domains"][domain].get("learned", {})


class TestDashboard(DashboardBase):
    def test_both_profiles_show_expected_found_and_status(self):
        self.net.rdap[P] = rdap_body(status=("active",))            # P fails transfer-lock, so it has an issue
        self.baseline()
        md = self.md()
        self.assertIn(f"| [{P}](#parkedexamplecom) |", md)                  # a summary row per domain
        self.assertIn(f"| [{L}](#shopexamplenet) |", md)
        self.assertEqual(self.row(P, "@ MX"), ["@ MX", "`0 .` (parked standard)", "`0 .`", "🟢 ok"])
        self.assertEqual(self.row(P, "Transfer lock"), ["Transfer lock", "`on` (standard)", "`off: active`", "🔴 fail"])
        self.assertEqual(self.row(L, "@ MX"), ["@ MX", "`10 mail.provider.test.` (pinned)", "`10 mail.provider.test.`", "🟢 ok"])
        self.assertEqual(self.row(L, "Registrar")[1:], ["`IANA 9999` (pinned)", "`Example Registrar, Inc. (IANA 9999)`", "🟢 ok"])
        expiry = self.row(L, "Registration expiry")
        self.assertIn("`2027-09-01", expiry[2])
        self.assertEqual(expiry[3], "🟢 ok")
        certs = self.row(L, "Certificates")
        self.assertIn("1 on record", certs[2])
        self.assertIn("Let's Encrypt", certs[2])
        self.assertIn("newest 2026-10-06", certs[2])
        self.assertIn("from crt.sh", certs[2])
        self.assertIn("Open issue: [#1](https://github.com/owner/repo/issues/1)", self.section(P))
        self.assertIn("Open issue: none", self.section(L))
        self.assertIn("last checked 2026-10-06 12:00 UTC", md)

    def test_the_run_summary_gets_the_same_tables(self):
        summary = self.tmp / "summary.md"
        os.environ["GITHUB_STEP_SUMMARY"] = str(summary)
        self.baseline()
        self.assertIn(self.md().strip(), summary.read_text())

    def test_a_missing_field_shows_as_unknown_not_ok(self):
        self.baseline()                                             # the registry answered once
        self.net.down.add("rdap.test")
        self.run_watch()
        reg = self.row(L, "Registrar")
        self.assertEqual(reg[3], "⚪ unknown")
        self.assertIn("last seen `Example Registrar, Inc. (IANA 9999)` on 2026-10-06", reg[2])
        self.assertEqual(self.row(P, "Registration expiry")[3], "⚪ unknown")

    def test_a_crashed_domain_shows_no_ok(self):
        self.net.rdap[P] = {"entities": "not a list", "events": [{"eventAction": None}]}
        self.run_watch()
        section = self.section(P)
        self.assertIn("unexpected error", section)
        self.assertNotIn("🟢", section)

    def test_cells_cannot_break_the_table_or_add_markdown(self):
        self.net.set_dns(P, "TXT", ['"v=spf1 -all | x ![t](https://e.test/p.png) `code`"'])
        self.baseline()
        cells = self.row(P, "@ TXT (SPF)")
        self.assertEqual(len(cells), 4)
        self.assertIn("\\|", cells[2])                               # the pipe is escaped
        self.assertTrue(cells[2].startswith("`") and cells[2].endswith("`"))   # inside a code span
        self.assertEqual(cells[2].count("`"), 2)                     # the value's own backticks can't end it early

    def test_seeded_run_writes_no_dashboard_and_no_state(self):
        self.baseline()
        state_before = self.state.read_text()
        self.dash.unlink()
        res = self.run_watch(seed_fault=P, now=NOW + dt.timedelta(hours=1))
        self.assertEqual(res.exit_code, 0, self.out)
        self.assertFalse(self.dash.exists())
        self.assertEqual(self.state.read_text(), state_before)

    def test_dry_run_writes_no_dashboard(self):
        self.run_watch(dry_run=True)
        self.assertFalse(self.dash.exists())


class TestDashboardLayout(unittest.TestCase):
    """The layout, rendered straight from reports: no run needed."""

    def render(self, domains):
        from domainwatch import dashboard
        from domainwatch.config import Config, Expected, Settings
        cfg = Config(Settings(), [Expected(d, profile) for d, profile, _ in domains])
        return dashboard.render(cfg, [r for _, _, r in domains], {}, NOW)

    def rep(self, domain, fails=0, warns=0, statuses=("ok",), days="87"):
        from domainwatch.model import Report
        r = Report(domain)
        for i in range(fails):
            r.add("x", "fail", f"failure {i}", key=f"f{i}")
        for i in range(warns):
            r.add("x", "warn", f"warning {i}", key=f"w{i}")
        for s in statuses:
            r.observe(f"Field {s}", "`e`", None if s == "unknown" else "`f`", s, "standard")
        if days is not None:
            r.observe("Registration expiry", "`more than 60 days away`", f"`2027-01-01 ({days} days)`", "ok", "standard")
        return r

    def order(self, md, names):
        at = [md.index(f"[{n}](#") for n in names]
        self.assertEqual(at, sorted(at), "summary rows out of order")
        at = [md.index(f"<b>{n}</b>") for n in names]
        self.assertEqual(at, sorted(at), "details out of order")

    def test_live_then_parked_each_worst_first_then_alphabetical(self):
        md = self.render([
            ("c-ok.example.com", "live", self.rep("c-ok.example.com")), ("b-fail.example.com", "live", self.rep("b-fail.example.com", fails=1)),
            ("p-ok.example.org", "parked", self.rep("p-ok.example.org")), ("z-warn.example.com", "live", self.rep("z-warn.example.com", warns=1)),
            ("a-fail.example.com", "live", self.rep("a-fail.example.com", fails=3)), ("m-learned.example.com", "live", self.rep("m-learned.example.com", statuses=("learned",))),
            ("p-fail.example.org", "parked", self.rep("p-fail.example.org", fails=1)), ("a-ok.example.com", "live", self.rep("a-ok.example.com")),
        ])
        live, parked = md.index("\n## Live (6)\n"), md.index("\n## Parked (2)\n")
        live_d, parked_d = md.index("\n## Live details\n"), md.index("\n## Parked details\n")
        self.assertLess(live, parked)
        self.order(md[live:parked] + md[live_d:parked_d],
                   ["a-fail.example.com", "b-fail.example.com", "z-warn.example.com", "a-ok.example.com", "c-ok.example.com", "m-learned.example.com"])
        self.order(md[parked:live_d] + md[parked_d:], ["p-fail.example.org", "p-ok.example.org"])
        self.assertNotIn("p-ok.example.org", md[live:parked])               # each domain only under its own profile
        self.assertIn("| 🔴 fail | [a-fail.example.com](#a-failexamplecom) | unknown | ⚪ unknown | ⚪ unknown | 3 | 0 | 87 | none |", md)
        self.assertIn("| 🔵 learned | [m-learned.example.com](#m-learnedexamplecom) | unknown | ⚪ unknown | ⚪ unknown | 0 | 0 | 87 | none |", md)

    def test_a_profile_with_no_domains_gets_no_table(self):
        md = self.render([("a.example.com", "live", self.rep("a.example.com"))])
        self.assertIn("## Live (1)", md)
        self.assertNotIn("## Parked", md)

    def test_every_status_renders_with_its_word(self):
        md = self.render([("a.example.com", "live", self.rep("a.example.com", statuses=("ok", "fail", "warn", "unknown", "learned")))])
        cells = [c.strip() for line in md.splitlines() if line.startswith("| Field ")
                 for c in re.split(r"(?<!\\)\|", line)[1:-1]]
        for status in ("🟢 ok", "🔴 fail", "🟡 warn", "⚪ unknown", "🔵 learned"):
            self.assertIn(status, cells)

    def test_status_is_the_second_column(self):
        md = self.render([("a.example.com", "live", self.rep("a.example.com", fails=1, statuses=("fail",)))])
        self.assertIn("| Field | Status | Expected | Found |", md)
        self.assertIn("| Field fail | 🔴 fail | `e` (standard) | `f` |", md)

    def test_a_long_value_is_shortened_in_the_table_and_kept_in_full_below(self):
        from domainwatch.model import code
        long_value, short_value = "v" + "x" * 98 + "z", "s" * 40            # 100 characters, and exactly 40
        r = self.rep("a.example.com")
        r.observe("@ TXT", code(short_value), code(long_value), "fail", "pinned")
        md = self.render([("a.example.com", "live", r)])
        row = next(line for line in md.splitlines() if line.startswith("| @ TXT |"))
        shown = re.findall(r"`([^`]*)`", row)
        self.assertEqual(shown[0], short_value)                             # 40 characters: left whole
        self.assertEqual(shown[1], "v" + "x" * 19 + "…" + "x" * 18 + "z")   # first and last, 40 in all
        self.assertNotIn(long_value, row)
        below = md.split("<summary>Full values</summary>", 1)[1].split("</details>", 1)[0]
        self.assertIn(f"- @ TXT, found: `{long_value}`", below)
        self.assertNotIn(short_value, below)

    def test_no_full_values_line_when_nothing_is_long(self):
        self.assertNotIn("Full values", self.render([("a.example.com", "live", self.rep("a.example.com"))]))

    def test_a_cut_never_breaks_an_escaped_pipe(self):
        from domainwatch.model import code
        r = self.rep("a.example.com")
        r.observe("@ TXT", code("x"), code("a|" * 30), "fail", "pinned")
        row = next(line for line in self.render([("a.example.com", "live", r)]).splitlines() if line.startswith("| @ TXT |"))
        self.assertEqual(len(re.split(r"(?<!\\)\|", row)[1:-1]), 4)            # still four cells
        self.assertNotRegex(row, r"[^\\]\\[^|]")                          # no stray backslash

    def test_every_domain_has_one_collapsed_section_whose_summary_repeats_dot_and_counts(self):
        doms = [("a.example.com", "live", self.rep("a.example.com", fails=2, warns=1)), ("b.example.org", "parked", self.rep("b.example.org", days=None))]
        md = self.render(doms)
        self.assertEqual(md.count("<details open>"), 1)                     # the live domain: open
        md = md.split("</details>", 1)[1]                                   # past the header's "How to read this"
        self.assertEqual(md.count("<details>"), 1)                          # the parked one: collapsed
        self.assertEqual(md.count("</details>"), 2)
        self.assertIn('<a name="aexamplecom"></a>\n<details open>\n<summary>🔴 <b>a.example.com</b> · live · 2 fail, 1 warn</summary>\n\n', md)
        self.assertIn("<summary>🟢 <b>b.example.org</b> · parked · 0 fail, 0 warn</summary>\n\n", md)
        self.assertIn("| 🟢 ok | [b.example.org](#bexampleorg) | ⚪ unknown | ⚪ unknown | 0 | 0 | unknown | none |", md)          # no expiry seen: days unknown


class TestHeader(unittest.TestCase):
    """The top of the page: a sentence or two for the run, the open digests on a line of their
    own, and the legend as a list, folded away under "How to read this"."""
    NOTE = "This run took 28 s and read certificates for 6 of 6 domains."
    DIGESTS = [("live digest", 1, "https://github.com/owner/repo/issues/1"), ("parked digest", 2, "not-a-link")]

    def header(self, **kw):
        from domainwatch import dashboard
        from domainwatch.config import Config, Expected, Settings
        from domainwatch.model import Report
        md = dashboard.render(Config(Settings(), [Expected("a.example.com", "live")]), [Report("a.example.com")], {}, NOW, **kw)
        return md.split("## Live (1)")[0].strip().split("\n\n")

    def test_the_run_the_digests_and_the_legend_are_three_separate_things(self):
        from domainwatch import __version__, dashboard
        title, run, digests, *legend = self.header(note=self.NOTE, digests=self.DIGESTS)
        self.assertEqual(title, "# domain-watch dashboard")
        self.assertEqual(run, f"Written by domain-watch {__version__} at 2026-10-06 12:00 UTC, from public data only. {self.NOTE}")
        self.assertEqual(digests, "Open digests: [live digest #1](https://github.com/owner/repo/issues/1) · parked digest #2")
        self.assertEqual(legend[0], "<details>\n<summary>How to read this</summary>")      # collapsed: no "open"
        self.assertEqual(legend[1].splitlines(), [f"- {line}" for line in dashboard.LEGEND])
        self.assertEqual(legend[2:], ["</details>"])
        for part in (run, digests):                                       # the legend is nowhere but in its block
            self.assertNotIn("🔴", part)
            self.assertNotIn("learned", part)

    def test_the_legend_is_a_short_list_one_status_to_a_line(self):
        from domainwatch import dashboard
        lines = self.header()[3].splitlines()
        self.assertEqual(len(lines), len(dashboard.LEGEND))
        for dot, word in (("🔴", "fail"), ("🟡", "warn"), ("🟢", "ok"), ("🔵", "learned"), ("⚪", "unknown"),
                          ("➖", "n/a"), ("➖", "off (optional)")):
            self.assertEqual(sum(1 for line in lines if line.startswith(f"- {dot} {word}")), 1, word)
        self.assertTrue(all(len(line) < 160 for line in lines))

    def test_no_digests_line_without_an_open_digest_and_no_note_without_one(self):
        from domainwatch import __version__
        parts = self.header()
        self.assertEqual(parts[1], f"Written by domain-watch {__version__} at 2026-10-06 12:00 UTC, from public data only.")
        self.assertEqual(parts[2], "<details>\n<summary>How to read this</summary>")
        self.assertNotIn("Open digests", "\n".join(parts))


class TestEveryCountHasItsRows(DashboardBase):
    """A warning or failure that no field's row shows gets a row of its own, named for what
    happened, so every count in a summary is a count of rows in that domain's details."""

    def rows(self, domain, status):
        """The field names of the domain's rows with this status, in page order."""
        cells = [[c.strip() for c in re.split(r"(?<!\\)\|", line)[1:-1]] for line in self.section(domain).splitlines()
                 if line.startswith("|") and not line.startswith(("| Field |", "|---"))]
        return [c[0] for c in cells if c[1].split(" ", 1)[1] == status]

    def counts_hold(self, res=None):
        from test_samples import check_counts_are_rows
        seen = check_counts_are_rows(self, self.md())
        for rep in (res.reports if res else []):       # no failure or warning the run found is left without a row
            for level in ("fail", "warn"):
                self.assertGreaterEqual(seen[rep.subject]["rows"][level], len(rep.of(level)), (rep.subject, level))
        return seen

    def test_all_clear_has_no_rows_of_its_own(self):
        self.baseline()
        res = self.run_watch(now=NOW + dt.timedelta(days=1))
        self.counts_hold(res)
        self.assertNotIn("did not answer", self.md())
        self.assertNotIn("another finding", self.md())
        self.assertNotIn("Other finding", self.md())

    def test_a_registry_that_did_not_answer_has_a_row_saying_so(self):
        self.baseline()
        self.net.rdap_429[P] = 9
        res = self.run_watch(now=NOW + dt.timedelta(days=1))
        self.assertEqual([f.key for f in self.report(res, P).of("warn")], ["registry-unreachable"])
        self.assertEqual(self.rows(P, "warn"), ["Registry did not answer"])
        name, expected, found, status = self.row(P, "Registry did not answer")
        self.assertEqual(status, "🟡 warn")
        self.assertEqual(expected, "an answer from the domain's registry (its RDAP service)")
        self.assertRegex(found, r"^`registry lookup failed \(.*429.*\); registry checks skipped this run`$")
        self.assertIn("· parked · 0 fail, 1 warn, 6 unknown</summary>", self.md())
        self.assertEqual(self.row(P, "Registrar")[3], "⚪ unknown")           # the fields it explains stay unknown
        self.counts_hold(res)

    def test_dns_lookups_that_got_no_answer_each_have_a_row(self):
        self.baseline()
        self.net.down.update({"cloudflare", "google"})
        res = self.run_watch(now=NOW + dt.timedelta(days=1))
        warns = self.report(res, P).of("warn")
        self.assertTrue(warns and all(f.key.split(":")[0] in ("dns-unreachable", "dnssec-unreachable") for f in warns))
        names = self.rows(P, "warn")
        self.assertEqual(len(names), len(warns))
        self.assertIn(f"DNS did not answer: `{P} MX`", names)
        self.assertIn(f"DNS did not answer: `_dmarc.{P} TXT`", names)
        self.assertIn("DNSSEC test did not answer", names)
        self.assertEqual(self.row(P, "DNSSEC test did not answer")[1], "an answer from at least one of the two public DNS resolvers")
        self.counts_hold(res)

    def test_resolvers_that_disagree_have_a_row(self):
        self.baseline()
        self.net.set_dns(P, "TXT", ['"v=spf1 -all"', '"extra"'], resolver="google")
        res = self.run_watch(now=NOW + dt.timedelta(days=1))
        self.assertEqual([f.key for f in self.report(res, P).of("warn")], [f"dns-disagree:{P}:TXT"])
        self.assertEqual(self.rows(P, "warn"), [f"DNS resolvers disagree: `{P} TXT`"])
        self.assertEqual(self.row(P, f"DNS resolvers disagree: `{P} TXT`")[1], "the same answer from both public DNS resolvers")
        self.counts_hold(res)

    def test_a_second_finding_on_one_field_has_a_row(self):
        self.baseline()
        self.net.certs[L] += [cert(201, L, issuer="Example CA", not_before="2026-10-07T01:00:00"),
                              cert(202, L, issuer="Example CA", not_before="2026-10-07T02:00:00")]
        res = self.run_watch(now=NOW + dt.timedelta(days=1))
        self.assertEqual(len(self.report(res, L).of("fail")), 2)
        self.assertEqual(self.rows(L, "fail"), ["Certificates: another finding", "Certificates"])
        self.assertIn("another finding | 🔴 fail | no failure | `new certificate from an unexpected issuer, Example CA", self.section(L))
        self.assertIn("· live · 2 fail, 0 warn</summary>", self.md())
        self.counts_hold(res)

    def test_a_warning_on_a_field_whose_row_says_fail_has_a_row(self):
        self.baseline()
        self.net.set_dns(P, "CAA", ['0 issue "letsencrypt.org"', '0 iodef "mailto:security@example.com"'])
        res = self.run_watch(now=NOW + dt.timedelta(days=1))
        self.assertEqual(sorted(f.key.split(":")[0] for f in self.report(res, P).of("fail", "warn")), ["caa", "caa-extras"])
        self.assertEqual(self.rows(P, "fail"), ["@ CAA"])
        self.assertEqual(self.rows(P, "warn"), ["@ CAA: another finding"])
        self.assertEqual(self.row(P, "@ CAA: another finding")[1], "no warning")
        self.counts_hold(res)

    def test_the_watchs_own_error_has_a_row(self):
        from unittest import mock
        self.baseline()
        with mock.patch.object(runner, "check_domain", side_effect=RuntimeError("boom")):
            res = self.run_watch(now=NOW + dt.timedelta(days=1))
        section = self.section(P)
        self.assertIn("so none of its fields are shown.", section)
        self.assertEqual(self.rows(P, "fail"), ["The watch's own error"])
        self.assertIn("| 🔴 fail | every check to run | `the watch hit an unexpected error checking this domain (RuntimeError); "
                      "see the run log` |", section)
        seen = self.counts_hold(res)
        self.assertEqual(seen[P]["table"], {"fail": 1, "warn": 0})
        self.assertEqual(seen[P]["summary"], {})                              # its summary line says "error"

    def test_a_failure_its_field_shows_gets_no_second_row(self):
        """One thing broken at a time, on each profile: the field's own row is the only one."""
        breaks = {
            "transfer lock": lambda: self.net.rdap.update({P: rdap_body(status=("active",))}),
            "registrar": lambda: self.net.rdap.update({P: rdap_body(registrar="Other Registrar LLC", iana="4242")}),
            "nameservers": lambda: self.net.rdap.update({L: rdap_body(ns=("ns1.elsewhere.test", "ns2.elsewhere.test"))}),
            "expiry": lambda: self.net.rdap.update({L: rdap_body(expiry="2026-11-20T00:00:00Z")}),
            "parked mx": lambda: self.net.set_dns(P, "MX", ["10 mail.provider.test."]),
            "parked spf": lambda: self.net.set_dns(P, "TXT", ['"v=spf1 +all"']),
            "parked dmarc": lambda: self.net.set_dns(f"_dmarc.{P}", "TXT", ['"v=DMARC1; p=none"']),
            "parked dkim": lambda: self.net.set_dns(f"domainwatch-probe._domainkey.{P}", "TXT", ['"v=DKIM1; p=abc"']),
            "parked caa": lambda: self.net.set_dns(P, "CAA", ['0 issue "letsencrypt.org"']),
            "pinned record": lambda: self.net.set_dns(f"www.{L}", "CNAME", ["elsewhere.pages.test."]),
            "live dmarc": lambda: self.net.set_dns(f"_dmarc.{L}", "TXT", ['"v=DMARC1; p=none"']),
            "live spf": lambda: self.net.set_dns(L, "TXT", ['"v=spf1 +all"']),
            "live caa": lambda: self.net.set_dns(L, "CAA", ['0 issue "letsencrypt.org"', '0 issue "pki.goog"']),
            "dnssec": lambda: self.net.ad.update({"google": False}),
            "certificate": lambda: self.net.certs[L].append(cert(301, L, issuer="Example CA", not_before="2026-10-07T01:00:00")),
            "certificate logs": lambda: self.net.down.update({"crt.sh", "api.certspotter.com"}),
        }
        for what, break_it in breaks.items():
            with self.subTest(broken=what):
                self.tearDown()
                self.setUp()
                self.baseline()
                break_it()
                broke = False
                for day in (1, 2):                     # twice: a second miss of the logs is what warns
                    res = self.run_watch(now=NOW + dt.timedelta(days=day))
                    broke = broke or any(r.of("fail", "warn") for r in res.reports)
                    self.assertNotIn("another finding", self.md())
                    self.assertNotIn("Other finding", self.md())
                    self.assertNotIn("did not answer", self.md())
                    self.counts_hold(res)
                self.assertTrue(broke, "nothing broke")

    def test_a_check_this_page_does_not_know_still_gets_a_row(self):
        from domainwatch import dashboard
        from domainwatch.model import Report
        r = Report("a.example.com")
        r.observe("Transfer lock", "`on`", "`on`", "ok", "standard")
        r.add("brand-new", "warn", "something a later version checks | with a pipe and a `tick`", key="brand-new")
        shown = dashboard.rows(r)
        self.assertEqual([(f.name, f.status, f.expected, f.found) for f in shown[:1]],
                         [("Other finding: `brand-new`", "warn", "no warning",
                           "`something a later version checks \\| with a pipe and a 'tick'`")])
        self.assertEqual([f.name for f in r.fields], ["Transfer lock"])      # the report itself is left as it was
        self.assertEqual(dashboard.count(r, "warn"), 1)

    def test_a_row_of_its_own_never_carries_a_secret(self):
        from domainwatch import dashboard
        from domainwatch.model import Report
        r = Report("a.example.com")
        r.add("registry", "warn", "registry lookup failed (ghs_test_token_abcdefgh)", key="registry-unreachable")
        self.assertEqual(dashboard.rows(r)[0].found, "`registry lookup failed ([redacted])`")


class TestExpiringSoon(DashboardBase):
    def expires(self, domain, date):
        self.net.rdap[domain] = rdap_body(expiry=f"{date}T00:00:00Z")

    def test_the_dashboard_opens_with_every_domain_near_expiry_soonest_first(self):
        self.expires(P, "2026-11-20")                                      # 44 whole days from noon: a warning
        self.expires(L, "2026-10-26")                                      # 19 whole days: a failure
        self.run_watch()
        md = self.md()
        top = md.index("## Expiring soon (2)")
        self.assertLess(top, md.index("## Live"))
        section = md[top:md.index("## Live")]
        self.assertLess(section.index(L), section.index(P))                # soonest first
        self.assertIn("| 🔴 fail | [shop.example.net](#shopexamplenet) | live | 2026-10-26 | 19 |", section)
        self.assertIn("| 🟡 warn | [parked.example.com](#parkedexamplecom) | parked | 2026-11-20 | 44 |", section)

    def test_no_expiring_soon_section_when_nothing_is_near(self):
        self.baseline()
        self.assertNotIn("Expiring soon", self.md())

    def test_the_digest_opens_with_it_too(self):
        self.config.write_text(re.sub(r'alert = "[a-z]+"', 'alert = "digest"', self.config.read_text()))
        self.net.rdap[P] = rdap_body(status=("active",))                    # something else fails as well
        self.expires(L, "2026-10-10")
        self.run_watch()
        live = next(i for i in self.net.gh_issues if i["title"] == "domain-watch: live digest")["body"]
        parked = next(i for i in self.net.gh_issues if i["title"] == "domain-watch: parked digest")["body"]
        self.assertLess(live.index("Expiring soon"), live.index("| Status | Domain | Profile | What's wrong |"))
        self.assertIn("| 🔴 fail | shop.example.net | live | 2026-10-10 | 3 |", live)
        self.assertNotIn("Expiring soon", parked)                         # each digest: its own domains only

    def test_expiry_failures_sort_above_other_failures(self):
        from domainwatch import dashboard
        from domainwatch.config import Config, Expected, Settings
        from domainwatch.model import Report
        a, z = Report("a-fail.example.com"), Report("z-expiry.example.com")
        a.add("transfer-lock", "fail", "no lock", key="transfer-lock")
        z.add("expiry", "fail", "expires in 3 days", key="expiry-fail")
        md = dashboard.render(Config(Settings(), [Expected("a-fail.example.com", "live"), Expected("z-expiry.example.com", "live")]),
                              [a, z], {}, NOW)
        live = md[md.index("## Live"):]
        self.assertLess(live.index("[z-expiry.example.com]"), live.index("[a-fail.example.com]"))

    def test_live_details_open_and_parked_collapsed(self):
        self.baseline()
        md = self.md()
        self.assertRegex(md, f"<details open>\n<summary>\\S+ <b>{re.escape(L)}</b>")      # live: open
        self.assertRegex(md, f"<details>\n<summary>\\S+ <b>{re.escape(P)}</b>")           # parked: collapsed
        self.assertIn("## Live (1)", md)
        self.assertIn("## Parked (1)", md)


class TestGentleRdap(Base):
    S = "store.example"                                       # a GMO Registry domain

    def setUp(self):
        super().setUp()
        with self.config.open("a") as fh:
            fh.write(f'\n[domains."{self.S}"]\nprofile = "parked"\n')
        self.net.rdap[self.S] = rdap_body()
        self.net.add_dns(parked_dns(self.S))

    def rdap_calls(self, domain):
        return [c for c in self.net.calls if c[1].endswith(f"/domain/{domain}")]

    def test_a_429_is_retried_after_backing_off(self):
        from unittest import mock
        self.net.rdap_429[self.S] = 2                                      # twice "too many", then an answer
        with mock.patch.object(rdap_mod, "BACKOFF", (2.0, 5.0)), mock.patch.object(rdap_mod.time, "sleep") as sleep:
            res = self.run_watch()
        self.assertEqual(len(self.rdap_calls(self.S)), 3)
        self.assertNotIn("registry-unreachable", [f.key for f in self.report(res, self.S).findings])
        self.assertIn("registrar learned on first sight: Example Registrar", self.messages(res, self.S, "registrar"))
        waits = [c.args[0] for c in sleep.call_args_list]
        self.assertIn(2.0, waits)
        self.assertIn(5.0, waits)

    def test_after_two_retries_it_gives_up_for_this_run(self):
        self.net.rdap_429[self.S] = 5
        res = self.run_watch()
        self.assertEqual(len(self.rdap_calls(self.S)), 3)                  # first try and two retries
        self.assertIn("HTTP 429", self.messages(res, self.S, "registry"))

    def test_gmoregistry_gets_two_seconds_between_calls(self):
        from unittest import mock
        with mock.patch.object(rdap_mod, "HOST_GAPS", {"rdap.gmoregistry.net": 2.0}), \
                mock.patch.object(rdap_mod.time, "sleep") as sleep:
            r = rdap_mod.Rdap(self.net)
            r.lookup(self.S)
            r.lookup(self.S)
        self.assertTrue(any(c.args[0] > 1.5 for c in sleep.call_args_list), sleep.call_args_list)
        self.assertEqual(rdap_mod.DEFAULT_GAPS["rdap.gmoregistry.net"], 2.0)


class TestLiveStandards(DashboardBase):
    """Live domains are held to a standard: one for those without mail, one for those with it."""
    N = "site.example.org"            # a live domain, no mail

    def setUp(self):
        super().setUp()
        self.net.rdap[self.N] = rdap_body()
        self.net.add_dns({(self.N, "NS"): ["ns1.provider.test.", "ns2.provider.test."],
                          (self.N, "SOA"): [f"ns1.provider.test. h.{self.N}. 1 2 3 4 5"],
                          (self.N, "MX"): ["0 ."], (self.N, "TXT"): ['"v=spf1 -all"'],
                          (f"_dmarc.{self.N}", "TXT"): ['"v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s"'],
                          (f"domainwatch-probe._domainkey.{self.N}", "TXT"): ['"v=DKIM1; p="'],
                          (self.N, "CAA"): ['0 issue "letsencrypt.org"']})
        self.net.certs[self.N] = [cert(400, self.N)]                       # Let's Encrypt on record

    def add(self, domain, extra=""):
        with self.config.open("a") as fh:
            fh.write(f'\n[domains."{domain}"]\nprofile = "live"\n{extra}')

    def keys(self, res, domain):
        return {f.key: f.level for f in self.report(res, domain).findings if f.level in ("fail", "warn")}

    def test_mail_is_learned_from_mx(self):
        self.add(self.N)
        self.run_watch()
        self.assertEqual(self.row(self.N, "Mail")[2:], ["`no: null MX`", "🔵 learned"])
        self.assertEqual(self.row(L, "Mail")[2:], ["`yes: 10 mail.provider.test.`", "🔵 learned"])
        self.assertEqual(self.learned(self.N)["mail"]["value"], False)
        self.run_watch(now=NOW + DAY)
        self.assertEqual(self.row(self.N, "Mail")[1], "`no` (learned 2026-10-06, not confirmed)")

    def test_a_compliant_site_without_mail_passes(self):
        self.add(self.N)
        res = self.run_watch()
        self.assertEqual(self.keys(res, self.N), {})
        self.assertEqual(self.row(self.N, "CAA (standard)")[3], "🟢 ok")
        self.assertIn("live no-mail standard", self.row(self.N, "SPF (standard)")[1])

    def test_without_mail_each_rule_fails(self):
        self.add(self.N)
        self.run_watch()                                                    # learn: no mail
        cases = [((self.N, "MX"), ["10 mx.provider.test."], "null-mx"),
                 ((self.N, "TXT"), ['"v=spf1 ~all"'], "spf"),
                 ((f"_dmarc.{self.N}", "TXT"), ['"v=DMARC1; p=reject;"'], "dmarc"),
                 ((f"domainwatch-probe._domainkey.{self.N}", "TXT"), [], "dkim"),
                 ((self.N, "CAA"), [], "caa-missing"),
                 ((self.N, "CAA"), ['0 issue "letsencrypt.org"', '0 issue "digicert.com"'], "caa-broader")]
        for (name, rtype), broken, key in cases:
            good = list(self.net.dns["cloudflare"].get((name, rtype), []))
            self.net.set_dns(name, rtype, broken)
            res = self.run_watch(now=NOW + DAY)
            self.assertEqual(self.keys(res, self.N).get(key), "fail", f"{key}: {self.keys(res, self.N)}")
            self.net.set_dns(name, rtype, good)

    def test_with_mail_spf_dmarc_and_caa_rules(self):
        self.run_watch()                                                    # shop.example.net: learned as mail
        cases = [((L, "TXT"), ['"v=spf1 a -all"', '"v=spf1 mx -all"'], "spf", "fail"),      # two SPF records
                 ((L, "TXT"), ['"v=spf1 +all"'], "spf", "fail"),
                 ((L, "TXT"), ['"v=spf1 mx ?all"'], "spf", "fail"),
                 ((L, "TXT"), [], "spf", "fail"),                                              # none at all
                 ((f"_dmarc.{L}", "TXT"), [], "dmarc", "fail"),
                 ((f"_dmarc.{L}", "TXT"), ['"v=DMARC1; p=none"'], "dmarc-none", "warn"),
                 ((L, "CAA"), [], "caa-missing", "warn"),
                 ((L, "CAA"), ['0 issue "letsencrypt.org"', '0 issuewild "sectigo.com"'], "caa-broader", "fail"),
                 ((L, "MX"), [], "mx", "fail")]
        for (name, rtype), broken, key, level in cases:
            good = list(self.net.dns["cloudflare"].get((name, rtype), []))
            self.net.set_dns(name, rtype, broken)
            res = self.run_watch(now=NOW + DAY)
            self.assertEqual(self.keys(res, L).get(key), level, f"{key} {broken}: {self.keys(res, L)}")
            self.net.set_dns(name, rtype, good)
        self.net.set_dns(L, "TXT", ['"v=spf1 mx ~all"'])                       # ~all is allowed
        self.net.set_dns(f"_dmarc.{L}", "TXT", ['"v=DMARC1; p=quarantine"'])   # and quarantine
        res = self.run_watch(now=NOW + DAY)
        self.assertNotIn("spf", self.keys(res, L))
        self.assertNotIn("dmarc", self.keys(res, L))

    def test_pinned_mail_wins_over_mx(self):
        self.add(self.N, "mail = true\n")                                   # pinned: mail, though MX is null
        res = self.run_watch()
        self.assertEqual(self.keys(res, self.N).get("mx"), "fail")
        self.assertEqual(self.row(self.N, "Mail")[1], "`yes` (pinned)")

    def test_a_bad_mail_setting_is_refused(self):
        for bad in ({"profile": "live", "mail": "yes"}, {"profile": "parked", "mail": True}):
            with self.assertRaises(ConfigError):
                parse({"domains": {"x.example.com": bad}})

    def test_caa_may_name_any_issuer_already_on_record(self):
        self.add(self.N)
        self.net.certs[self.N].append(cert(401, self.N, issuer="Google Trust Services", not_before="2026-09-01T00:00:00"))
        self.net.set_dns(self.N, "CAA", ['0 issue "letsencrypt.org"', '0 issue "pki.goog"'])
        res = self.run_watch()
        self.assertNotIn("caa-broader", self.keys(res, self.N))

    def test_ssl_com_and_ssl_corporation_are_the_same_issuer(self):
        self.add(self.N)
        self.net.certs[self.N] = [cert(400, self.N, issuer="SSL Corporation", cn="SSL.com RSA")]
        self.net.set_dns(self.N, "CAA", ['0 issue "ssl.com"'])
        res = self.run_watch()                                              # learns "SSL Corporation"
        self.assertNotIn("caa-broader", self.keys(res, self.N))
        self.net.down.add("crt.sh")                                         # Cert Spotter names it "SSL.com"
        self.net.certs[self.N].append(cert(402, self.N, issuer="SSL.com", cn="SSL.com RSA"))
        res = self.run_watch(now=NOW + DAY)
        self.assertNotIn("fail", self.levels(res, self.N, "certificates"))  # not an unexpected issuer

    def test_a_change_that_breaks_the_standard_is_reported_once(self):
        self.add(self.N)
        self.run_watch()                                                    # learns the strict DMARC record
        self.net.set_dns(f"_dmarc.{self.N}", "TXT", ['"v=DMARC1; p=reject;"'])
        res = self.run_watch(now=NOW + DAY)
        msgs = [f for f in self.report(res, self.N).of("fail")]
        self.assertEqual([f.check for f in msgs], ["dmarc"])                 # the standard, not also "records"
        self.assertIn("changed since learned on 2026-10-06", msgs[0].message)

    def test_the_summary_tables_come_first_then_live_details_then_parked_details(self):
        self.net.rdap[P] = rdap_body(expiry="2026-11-20T00:00:00Z")          # so Expiring soon is there too
        self.run_watch()
        md = self.md()
        order = ["## Expiring soon (1)", "## Live (1)", "## Parked (1)", "## Live details", "## Parked details"]
        at = [md.index(h) for h in order]
        self.assertEqual(at, sorted(at))
        live_details = md[md.index("## Live details"):md.index("## Parked details")]
        self.assertIn(f"<b>{L}</b>", live_details)
        self.assertIn("<details open>", live_details)
        parked_details = md[md.index("## Parked details"):]
        self.assertIn(f"<b>{P}</b>", parked_details)
        self.assertNotIn("<details open>", parked_details.split("<summary>Full values")[0])
        summaries = md[md.index("## Expiring soon"):md.index("## Live details")]
        self.assertNotIn("<details", summaries)                               # no domain section among the tables
        self.assertIn(f"[{L}](#shopexamplenet)", summaries)                          # and the links still jump
        self.assertIn('<a name="shopexamplenet"></a>', live_details)

    def test_the_live_table_says_whether_each_domain_has_mail(self):
        self.add(self.N, "mail = false\n")
        self.run_watch()
        md = self.md()
        live = md[md.index("## Live ("):md.index("## Parked (")]
        self.assertIn("| Status | Domain | Mail | DNSSEC | Certs | Fail | Warn | Days to expiry | Issue |", live)
        self.assertRegex(live, r"\| \[shop\.example\.net\]\(#shopexamplenet\) \| yes \(learned\) \|")
        self.assertRegex(live, r"\| \[site\.example\.org\]\(#siteexampleorg\) \| no \|")
        parked = md[md.index("## Parked ("):md.index("## Live details")]
        self.assertIn("| Status | Domain | DNSSEC | Certs | Fail | Warn | Days to expiry | Issue |", parked)   # no Mail

    def test_a_change_that_still_meets_the_standard_is_a_warning(self):
        self.run_watch()
        self.net.set_dns(f"_dmarc.{L}", "TXT", ['"v=DMARC1; p=quarantine"'])
        res = self.run_watch(now=NOW + DAY)
        self.assertEqual(self.report(res, L).of("fail"), [])
        self.assertEqual(self.levels(res, L, "records"), ["ok", "ok", "ok", "ok", "warn"])   # MX, CNAME, TXT, CAA as were
        self.assertIn("_dmarc.shop.example.net TXT changed since learned on 2026-10-06; relearn if this was you",
                      self.messages(res, L, "records"))
        self.assertEqual(self.row(L, "_dmarc TXT")[3], "🟡 warn")
        self.assertEqual(self.row(L, "DMARC (standard)")[3], "🟢 ok")
        self.assertIn(L, res.alerted)                                         # a new warning is raised once
        res = self.run_watch(now=NOW + 2 * DAY)
        self.assertNotIn(L, res.alerted)                                      # and then stays quiet

    def test_a_change_that_breaks_the_standard_stays_a_failure(self):
        self.run_watch()
        self.net.set_dns(L, "TXT", ['"v=spf1 +all"'])                        # learned TXT changes, SPF now fails
        res = self.run_watch(now=NOW + DAY)
        self.assertEqual([f.check for f in self.report(res, L).of("fail")], ["spf"])
        self.assertEqual(self.row(L, "@ TXT")[3], "🔴 fail")
        self.assertNotIn("warn", self.levels(res, L, "records"))

    def test_a_change_whose_standard_cant_be_told_stays_a_failure(self):
        self.run_watch()
        self.net.down.update({"crt.sh", "api.certspotter.com"})
        self.net.set_dns(L, "CAA", ['0 issue "letsencrypt.org"', '0 iodef "mailto:x@y.test"'])
        state = json.loads(self.state.read_text())
        state["domains"][L].pop("ct_since")                                    # as if never read: issuers unknown
        state["domains"][L].pop("ct_issuers", None)
        state["domains"][L]["learned"].pop("cert_issuers", None)
        self.state.write_text(json.dumps(state))
        self.config.write_text(self.config.read_text().replace('cert_issuers = ["Let\'s Encrypt"]\n', ""))
        res = self.run_watch(now=NOW + DAY)
        self.assertEqual(self.row(L, "CAA (standard)")[3], "⚪ unknown")
        self.assertIn("records:shop.example.net:CAA", [f.key for f in self.report(res, L).of("fail")])


class TestLearning(DashboardBase):
    def test_a_live_domain_learns_on_first_sight_quietly(self):
        self.add_fresh()
        res = self.baseline()
        self.assertNotIn(F, res.alerted)
        self.assertEqual(self.report(res, F).of("fail"), [])
        fields = sorted(k for k in self.learned(F) if k != "dnssec")      # dnssec: memory that it was seen on
        self.assertEqual(fields, ["@ CAA", "@ MX", "@ TXT", "_dmarc TXT", "cert_issuers", "mail", "nameservers", "registrar"])
        self.assertEqual(self.learned(F)["dnssec"]["value"], "on")        # fresh.example.net is signed here
        self.assertEqual(self.row(F, "Registrar"), ["Registrar", "learned on first sight",
                                                    "`Other Registrar LLC (IANA 4242)`", "🔵 learned"])
        res = self.run_watch()                                      # the second run checks against it
        self.assertEqual(self.row(F, "@ MX"), ["@ MX", "`10 mx.other.test.` (learned 2026-10-06, not confirmed)",
                                               "`10 mx.other.test.`", "🟢 ok"])
        self.assertEqual(self.row(L, "@ MX")[1], "`10 mail.provider.test.` (pinned)")    # pinned stays pinned

    def test_a_parked_domain_learns_only_registrar_and_nameservers(self):
        self.add_fresh(profile="parked")
        self.net.add_dns(parked_dns(F) | {(F, "NS"): ["ns1.other.test.", "ns2.other.test."]})
        self.baseline()
        self.assertEqual(sorted(k for k in self.learned(F) if k != "dnssec"), ["nameservers", "registrar"])
        self.assertEqual(self.row(F, "@ MX")[1], "`0 .` (parked standard)")
        self.assertIn("none (parked standard)", self.row(F, "Certificates")[1])

    def test_a_change_after_learning_is_flagged(self):
        self.add_fresh()
        self.baseline()
        self.net.set_dns(F, "MX", ["10 mx.elsewhere.test."])
        self.net.rdap[F] = rdap_body(registrar="Thief Registrar", iana="666", ns=("ns1.other.test", "ns2.other.test"))
        res = self.run_watch()
        # the MX moved, but it's still a real mail server, as the mail standard asks: a warning
        self.assertEqual(self.levels(res, F, "records"), ["warn", "ok", "ok", "ok"])    # TXT, CAA, DMARC didn't
        self.assertIn("changed since learned on 2026-10-06", self.messages(res, F, "records"))
        self.assertIn("10 mx.other.test.", self.messages(res, F, "records"))
        self.assertEqual(self.levels(res, F, "registrar"), ["fail"])                    # no standard: still a failure
        self.assertEqual(self.row(F, "@ MX")[3], "🟡 warn")
        self.assertEqual(self.row(F, "Registrar")[3], "🔴 fail")
        self.assertIn(F, res.alerted)

    def test_learned_nameservers_that_change_still_fail(self):
        self.add_fresh()
        self.baseline()
        self.net.set_dns(F, "NS", ["ns1.elsewhere.test.", "ns2.elsewhere.test."])
        res = self.run_watch()
        self.assertEqual(self.levels(res, F, "nameservers"), ["ok", "fail"])           # registry as was; DNS moved
        self.assertEqual(self.row(F, "Nameservers, DNS")[3], "🔴 fail")

    def test_config_overrides_what_was_learned(self):
        self.add_fresh()
        self.baseline()
        self.net.set_dns(F, "MX", ["20 mx2.other.test."])           # moved on purpose, and pinned
        with self.config.open("a") as fh:
            fh.write('records = [ { name = "@", type = "MX", values = ["20 mx2.other.test."] } ]\n')
        res = self.run_watch()
        self.assertEqual(self.levels(res, F, "records"), ["ok", "ok", "ok", "ok"])
        self.assertEqual(self.row(F, "@ MX")[1:], ["`20 mx2.other.test.` (pinned)", "`20 mx2.other.test.`", "🟢 ok"])

    def test_relearn_replaces_the_baseline(self):
        self.add_fresh()
        self.baseline()
        self.net.set_dns(F, "MX", ["10 mx.elsewhere.test."])
        res = self.run_watch(relearn=F, now=NOW + dt.timedelta(days=1))
        self.assertEqual(res.exit_code, 0, self.out)
        self.assertEqual(self.levels(res, F, "records"), ["info", "info", "info", "info"])   # learned again, quietly
        self.assertEqual(self.learned(F)["@ MX"], {"value": ["10 mx.elsewhere.test."], "at": "2026-10-07"})
        res = self.run_watch(now=NOW + dt.timedelta(days=2))
        self.assertEqual(self.levels(res, F, "records"), ["ok", "ok", "ok", "ok"])

    def test_relearn_is_refused_for_an_unknown_domain_or_with_a_seeded_fault(self):
        self.assertEqual(self.run_watch(relearn="nope.test").exit_code, 1)
        self.assertEqual(self.run_watch(relearn=P, seed_fault=P).exit_code, 1)

    def test_a_seeded_fault_still_works_on_learned_nameservers(self):
        self.add_fresh()
        self.baseline()
        res = self.run_watch(seed_fault=F)
        self.assertEqual(self.levels(res, F, "nameservers"), ["fail", "fail"])
        self.assertIn("seeded-fault.invalid", self.messages(res, F, "nameservers"))


DIGEST = "domain-watch: parked digest"         # parked.example.com is the one the digest tests break
LIVE_DIGEST = "domain-watch: live digest"
DAY = dt.timedelta(days=1)


class PortfolioBase(DashboardBase):
    def use(self, alert):
        self.config.write_text(re.sub(r'alert = "[a-z]+"', f'alert = "{alert}"', self.config.read_text()))

    def add(self, domain, profile):
        with self.config.open("a") as fh:
            fh.write(f'\n[domains."{domain}"]\nprofile = "{profile}"\n')

    def breaks(self):          # P loses its transfer lock: one failure
        self.net.rdap[P] = rdap_body(status=("active",))

    def fixes(self):
        self.net.rdap[P] = rdap_body()

    def issue(self, n):
        return self.net.gh_issues[n - 1]

    def dstate(self, domain):
        return json.loads(self.state.read_text())["domains"][domain]


class TestAutoClose(PortfolioBase):
    def test_an_issue_closes_itself_after_exactly_two_clean_runs(self):
        self.breaks()
        self.run_watch()
        self.assertEqual(self.issue(1)["state"], "open")
        self.fixes()
        self.run_watch(now=NOW + DAY)
        self.assertEqual(self.issue(1)["state"], "open")                    # one clean run: not yet
        self.run_watch(now=NOW + 2 * DAY)
        self.assertEqual(self.issue(1)["state"], "closed")                  # the second: closed
        last = self.net.comments_on(1)[-1]
        self.assertIn("No failures or warnings on the last two runs (2026-10-07 and 2026-10-08)", last)
        self.run_watch(now=NOW + 3 * DAY)                                   # and left alone after that
        self.assertEqual(len(self.net.comments_on(1)), 1)

    def test_an_outage_neither_counts_nor_resets_the_clean_runs(self):
        self.breaks()
        self.run_watch()
        self.fixes()
        self.run_watch(now=NOW + DAY)                                       # clean: 1
        self.net.down.update({"cloudflare", "google"})
        self.run_watch(now=NOW + 2 * DAY)                                   # DNS unreachable: still 1
        self.assertEqual(self.dstate(P)["clean_runs"], 1)
        self.assertEqual(self.issue(1)["state"], "open")
        self.net.down.clear()
        self.run_watch(now=NOW + 3 * DAY)                                   # clean: 2, closed
        self.assertEqual(self.issue(1)["state"], "closed")

    def test_an_issue_closed_by_hand_while_failing_is_reopened(self):
        self.breaks()
        self.run_watch()
        self.net.close_by_hand(1, who="owner", when="2026-10-06T13:00:00Z")
        self.run_watch(now=NOW + DAY)
        self.assertEqual(self.issue(1)["state"], "open")
        self.assertEqual(len(self.net.gh_issues), 1)                        # reopened, not a new one
        note = self.net.comments_on(1)[-1]
        self.assertIn("closed on 2026-10-06 by @owner", note)
        self.assertIn("transfer-lock", note)

    def test_a_new_failure_after_a_real_fix_opens_a_new_issue_linking_the_old(self):
        self.breaks()
        self.run_watch()
        self.fixes()
        self.run_watch(now=NOW + DAY)                                       # fixed: one clean run
        self.net.close_by_hand(1)                                           # closed after the fix
        self.run_watch(now=NOW + 2 * DAY)
        self.assertEqual(self.issue(1)["state"], "closed")                  # stays closed
        self.breaks()
        self.run_watch(now=NOW + 3 * DAY)
        self.assertEqual(len(self.net.gh_issues), 2)
        self.assertEqual(self.issue(1)["state"], "closed")
        self.assertIn("Previously: #1", self.issue(2)["body"])

    def test_a_new_failure_after_the_watch_closed_it_also_opens_a_new_issue(self):
        self.breaks()
        self.run_watch()
        self.fixes()
        self.run_watch(now=NOW + DAY)
        self.run_watch(now=NOW + 2 * DAY)                                   # closed by the watch
        self.breaks()
        self.run_watch(now=NOW + 3 * DAY)
        self.assertEqual(self.issue(1)["state"], "closed")
        self.assertIn("Previously: #1", self.issue(2)["body"])


class TestDigest(PortfolioBase):
    def setUp(self):
        super().setUp()
        self.use("digest")

    def digest(self):
        found = [i for i in self.net.gh_issues if i["title"] == DIGEST]
        self.assertTrue(found, "no digest issue")
        return found[-1]

    def test_one_issue_lists_every_domain_that_fails_or_warns(self):
        self.breaks()
        self.run_watch()
        self.assertEqual([i["title"] for i in self.net.gh_issues], [DIGEST])
        body = self.digest()["body"]
        self.assertIn("| 🔴 fail | parked.example.com | parked | transfer-lock | [dashboard]", body)
        self.assertIn("DASHBOARD.md#parkedexamplecom", body)
        self.assertNotIn(L, body)                                           # all clear: not listed
        self.assertEqual(self.digest()["labels"], ["domain-watch", "parked"])

    def test_updated_every_run_commented_only_when_the_findings_change(self):
        self.breaks()
        self.run_watch()
        self.run_watch(now=NOW + DAY)
        self.assertEqual(self.net.gh_comments, [])                          # same findings: no comment
        self.net.set_dns(P, "TXT", ['"v=spf1 ~all"'])
        self.run_watch(now=NOW + 2 * DAY)
        self.assertEqual(len(self.net.gh_comments), 1)
        self.assertIn("parked.example.com: spf", self.net.gh_comments[0][1])
        self.net.down.update({"crt.sh", "api.certspotter.com"})             # an outage is not a change
        self.run_watch(now=NOW + 3 * DAY)
        self.run_watch(now=NOW + 4 * DAY)
        self.assertEqual(len(self.net.gh_comments), 1)

    def test_a_domain_leaves_after_two_clean_runs_and_the_digest_then_closes(self):
        self.breaks()
        self.run_watch()
        self.fixes()
        self.run_watch(now=NOW + DAY)
        body = self.digest()["body"]
        self.assertIn("parked.example.com", body)                                   # one clean run: still listed
        self.assertIn("clean 1 of 2", body)
        self.assertEqual(self.digest()["state"], "open")
        self.run_watch(now=NOW + 2 * DAY)
        self.assertEqual(self.digest()["state"], "closed")
        self.assertIn("Nothing is listed any more", self.net.comments_on(self.digest()["number"])[-1])

    def test_the_digest_closed_by_hand_while_something_fails_is_reopened(self):
        self.breaks()
        self.run_watch()
        n = self.digest()["number"]
        self.net.close_by_hand(n, who="owner", when="2026-10-06T13:00:00Z")
        self.run_watch(now=NOW + DAY)
        self.assertEqual(self.digest()["state"], "open")
        self.assertEqual(len(self.net.gh_issues), 1)
        note = self.net.comments_on(n)[-1]
        self.assertIn("closed on 2026-10-06 by @owner", note)
        self.assertIn("parked.example.com", note)

    def test_a_new_failure_after_the_digest_closed_opens_a_new_one_linking_the_old(self):
        self.breaks()
        self.run_watch()
        self.fixes()
        self.run_watch(now=NOW + DAY)
        self.run_watch(now=NOW + 2 * DAY)                                   # closed: nothing listed
        self.breaks()
        self.run_watch(now=NOW + 3 * DAY)
        self.assertEqual(len(self.net.gh_issues), 2)
        self.assertEqual(self.net.gh_issues[0]["state"], "closed")
        self.assertIn("Previously: #1", self.digest()["body"])

    def test_switching_to_the_digest_moves_open_domain_issues_to_it(self):
        self.use("github")
        self.breaks()
        self.run_watch()                                                    # per-domain issue #1
        self.use("digest")
        self.run_watch(now=NOW + DAY)
        self.assertEqual(self.issue(1)["state"], "closed")
        self.assertIn("Moved to the parked digest: #2", self.net.comments_on(1)[-1])
        self.assertEqual(self.issue(2)["title"], DIGEST)

    def test_a_seeded_run_leaves_the_digest_alone(self):
        self.breaks()
        self.run_watch()
        digest = dict(self.digest())
        self.run_watch(seed_fault=L, now=NOW + DAY)
        self.assertEqual(self.net.gh_issues[0]["state"], "open")
        self.assertEqual(self.net.gh_issues[0]["body"], digest["body"])
        self.assertEqual(self.net.comments_on(1), [])

    def test_a_seeded_fault_still_gets_its_own_issue(self):
        self.baseline()
        self.run_watch(seed_fault=P)
        self.assertIn(f"domain-watch: {P} (seeded fault test)", [i["title"] for i in self.net.gh_issues])

    def test_the_dashboard_links_listed_domains_to_the_digest(self):
        self.breaks()
        self.run_watch()
        self.assertIn("| [parked.example.com](#parkedexamplecom) | 🟢 on | 🟢 ok | 1 | 0 | 329 | [parked digest #1](https://github.com/owner/repo/issues/1) |", self.md())


class TestTwoDigests(PortfolioBase):
    def setUp(self):
        super().setUp()
        self.use("digest")

    def breaks_live(self):     # shop.example.net's pinned MX moves: a failure
        self.net.set_dns(L, "MX", ["10 elsewhere.test."])

    def fixes_live(self):
        self.net.set_dns(L, "MX", ["10 mail.provider.test."])

    def titled(self, t):
        return [i for i in self.net.gh_issues if i["title"] == t]

    def test_live_and_parked_domains_each_get_their_own_digest(self):
        self.breaks()
        self.breaks_live()
        self.run_watch()
        live, parked = self.titled(LIVE_DIGEST)[0], self.titled(DIGEST)[0]
        self.assertEqual(live["labels"], ["domain-watch", "live"])
        self.assertEqual(parked["labels"], ["domain-watch", "parked"])
        self.assertIn("| shop.example.net | live |", live["body"])
        self.assertNotIn("parked.example.com", live["body"])
        self.assertIn("| parked.example.com | parked |", parked["body"])
        self.assertNotIn("shop.example.net", parked["body"])
        self.assertIn("of 1 watched", live["body"])                       # counts its own domains

    def test_no_live_problem_opens_no_live_digest(self):
        self.breaks()
        self.run_watch()
        self.assertEqual(self.titled(LIVE_DIGEST), [])
        self.assertEqual(len(self.titled(DIGEST)), 1)

    def test_each_closes_and_reopens_on_its_own(self):
        self.breaks()
        self.breaks_live()
        self.run_watch()
        self.fixes_live()
        self.run_watch(now=NOW + DAY)
        self.run_watch(now=NOW + 2 * DAY)                                  # live: two clean runs
        self.assertEqual(self.titled(LIVE_DIGEST)[0]["state"], "closed")
        parked = self.titled(DIGEST)[0]
        self.assertEqual(parked["state"], "open")                          # parked still failing: open
        self.net.close_by_hand(parked["number"], who="owner")
        self.run_watch(now=NOW + 3 * DAY)
        self.assertEqual(parked["state"], "open")                          # reopened
        self.assertIn("closed on 2026-10-06 by @owner", self.net.comments_on(parked["number"])[-1])
        self.assertEqual(self.titled(LIVE_DIGEST)[0]["state"], "closed")   # the live one left alone
        self.assertEqual(len(self.titled(LIVE_DIGEST)), 1)

    def test_the_portfolio_digest_is_retired_with_links_to_both(self):
        self.breaks()
        self.breaks_live()
        self.net.gh_issues.append({"number": 1, "state": "open", "title": "domain-watch: portfolio digest",
                                   "labels": ["domain-watch"], "body": "", "html_url": "https://github.com/owner/repo/issues/1",
                                   "user": {"login": "github-actions[bot]"}, "closed_by": None, "closed_at": None})
        self.state.write_text(json.dumps({"version": 1, "domains": {}, "alerts": {"digest": {
            "issue": 1, "url": "https://github.com/owner/repo/issues/1", "listed": {P: ["transfer-lock"]}}}}))
        self.run_watch()
        self.assertEqual(self.issue(1)["state"], "closed")
        note = self.net.comments_on(1)[-1]
        self.assertIn("live digest #", note)
        self.assertIn("parked digest #", note)
        self.assertNotIn("digest", json.loads(self.state.read_text())["alerts"])     # forgotten once retired
        self.run_watch(now=NOW + DAY)
        self.assertEqual(len(self.net.comments_on(1)), 1)                  # retired once

    def test_the_dashboard_header_links_the_open_digests(self):
        self.breaks()
        self.run_watch()
        head = self.md().split("## ", 1)[0]
        n = self.titled(DIGEST)[0]["number"]
        self.assertIn(f"[parked digest #{n}](https://github.com/owner/repo/issues/{n})", head)
        self.assertNotIn("live digest", head)

    def test_a_change_comment_names_cleared_findings_by_check(self):
        self.breaks()                                                      # stays listed: transfer lock off
        self.net.ad["google"] = False                                      # and DNSSEC broken at Google
        self.run_watch()
        self.net.ad["google"] = True
        self.run_watch(now=NOW + DAY)
        note = self.net.gh_comments[-1][1]
        self.assertIn("parked.example.com: cleared dnssec", note)
        self.assertNotIn("dnssec-validation", note)


class TestPacing(PortfolioBase):
    PARKED = [f"p{i}.example.com" for i in range(10)]

    def crtsh_domains(self):
        return {urllib_parse(c[1]).get("q", "").lstrip("%.") for c in self.net.calls if "crt.sh" in c[1]}

    def test_live_every_run_and_every_parked_domain_within_seven_runs(self):
        for d in self.PARKED:
            self.add(d, "parked")
        seen, per_run = set(), []
        for i in range(7):
            self.net.calls.clear()
            self.run_watch(now=NOW + i * DAY)
            got = self.crtsh_domains()
            self.assertIn(L, got)                                           # live: every run
            per_run.append(len(got & (set(self.PARKED) | {P})))
            seen |= got
        self.assertTrue(set(self.PARKED) | {P} <= seen)                     # every parked domain, within 7 runs
        self.assertLess(max(per_run), len(self.PARKED) + 1)                 # and never all in one run

    def test_a_domain_not_checked_this_run_shows_when_it_last_was(self):
        for d in self.PARKED:
            self.add(d, "parked")
        for i in range(7):
            self.run_watch(now=NOW + i * DAY)
        found, status = self.row(P, "Certificates")[2:]
        self.assertTrue("last checked 2026-10" in found or "from crt.sh" in found, found)
        self.assertNotEqual(status, "⚪ unknown")
        skipped = [d for d in self.PARKED if "last checked" in self.row(d, "Certificates")[2]]
        self.assertTrue(skipped)                                            # some were skipped this run, and said so

    def test_cert_spotter_never_gets_more_than_ten_queries_an_hour(self):
        for i in range(8):
            self.add(f"l{i}.example.net", "live")
        self.net.down.add("crt.sh")
        cs = lambda: len([c for c in self.net.calls if "certspotter" in c[1]])
        self.run_watch()
        self.run_watch(now=NOW + dt.timedelta(minutes=20))
        self.assertLessEqual(cs(), 10)
        self.assertIn("allowance", self.md())                               # the rest say why
        self.run_watch(now=NOW + dt.timedelta(minutes=90))                  # an hour on: allowed again
        self.assertGreater(cs(), 10)
        self.assertLessEqual(cs(), 20)

    def test_seeded_and_dry_runs_never_use_cert_spotter(self):
        self.baseline()
        self.net.down.add("crt.sh")
        self.net.calls.clear()
        self.run_watch(dry_run=True)
        self.run_watch(seed_fault=P)
        self.assertFalse([c for c in self.net.calls if "certspotter" in c[1]])


class TestNoRdap(PortfolioBase):
    D = "plain.test"

    def setUp(self):
        super().setUp()
        self.add(self.D, "live")
        self.net.add_dns({(self.D, "NS"): ["ns1.other.test.", "ns2.other.test."],
                          (self.D, "SOA"): [f"ns1.other.test. hostmaster.{self.D}. 1 7200 3600 86400 300"],
                          (self.D, "MX"): ["10 mx.other.test."], (self.D, "TXT"): ['"v=spf1 mx -all"'],
                          (f"_dmarc.{self.D}", "TXT"): ['"v=DMARC1; p=reject"'], (self.D, "CAA"): ['0 issue ";"']})

    def test_a_tld_with_no_rdap_never_fails_warns_or_changes(self):
        for i in range(3):
            res = self.run_watch(now=NOW + i * DAY)
            rep = self.report(res, self.D)
            self.assertEqual([f for f in rep.findings if f.level in ("fail", "warn")], [], self.out)
            self.assertNotIn(self.D, res.alerted)
        self.assertFalse([c for c in self.net.calls if "rdap.org" in c[1] or self.D in c[1] and "rdap" in c[1]])
        self.assertIn("no RDAP service for .test", self.messages(res, self.D, "registry"))
        self.assertEqual(self.row(self.D, "Registrar")[2:], ["no RDAP service for .test", "➖ n/a"])
        self.assertEqual(self.row(self.D, "Registration expiry")[2:], ["n/a (no RDAP service)", "➖ n/a"])
        self.assertEqual(self.row(self.D, "Nameservers, DNS")[3], "🟢 ok")    # learned from DNS instead

    def test_rdap_org_is_asked_only_when_the_bootstrap_itself_fails(self):
        self.net.down.add("data.iana.org")
        self.net.calls.clear()
        self.run_watch()
        self.assertTrue([c for c in self.net.calls if "rdap.org" in c[1]])


class TestSpacedValues(DashboardBase):
    def test_a_long_value_with_spaces_is_not_shortened(self):
        self.baseline()
        expected = self.row(P, "_dmarc TXT")[1]
        self.assertIn("`v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s`", expected)
        self.assertNotIn("Full values", self.section(P))


class TestDeadline(PortfolioBase):
    def test_domains_past_the_soft_deadline_are_left_for_next_run(self):
        self.breaks()
        self.run_watch()
        before = self.dstate(P)
        runner.SOFT_DEADLINE = 0
        try:
            res = self.run_watch(now=NOW + DAY)
        finally:
            runner.SOFT_DEADLINE = 20 * 60
        self.assertEqual(res.exit_code, 0, self.out)
        self.assertIn("not checked this run", self.out)
        self.assertEqual(self.dstate(P)["fail_keys"], before["fail_keys"])  # nothing learned from a skip
        self.assertEqual(self.dstate(P).get("clean_runs", 0), 0)
        self.assertEqual(self.issue(1)["state"], "open")


def urllib_parse(url):
    import urllib.parse
    return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))


class TestDnssec(DashboardBase):
    """Ruled 2026-10-08: DNSSEC is optional; its loss, or breakage, alerts."""

    def unsigned(self, domain=P):
        self.net.rdap[domain] = rdap_body(signed=False)
        self.net.ad.update({"cloudflare": False, "google": False})    # an unsigned zone never validates

    def signed(self, domain=P):
        self.net.rdap[domain] = rdap_body(signed=True)
        self.net.ad.update({"cloudflare": True, "google": True})

    def test_never_signed_is_shown_as_off_and_never_alerts(self):
        self.unsigned()
        for i in range(2):
            res = self.run_watch(now=NOW + i * DAY)
            self.assertNotIn("fail", self.levels(res, P, "dnssec"))
            self.assertNotIn("warn", self.levels(res, P, "dnssec"))
            self.assertNotIn(P, res.alerted)
        self.assertEqual(self.row(P, "DNSSEC at registry")[3], "➖ off (optional)")
        self.assertEqual(self.row(P, "DNSSEC validation")[3], "➖ off (optional)")

    def test_signed_and_validating_is_ok_and_remembered(self):
        self.signed()
        res = self.baseline()
        self.assertEqual(self.levels(res, P, "dnssec"), ["ok", "ok"])
        self.assertEqual(json.loads(self.state.read_text())["domains"][P]["learned"]["dnssec"],
                         {"value": "on", "at": "2026-10-06"})

    def test_removed_after_being_seen_on_fails(self):
        self.signed()
        self.baseline()
        self.unsigned()
        res = self.run_watch(now=NOW + DAY)
        self.assertIn("fail", self.levels(res, P, "dnssec"))
        self.assertIn("DNSSEC removed (on since 2026-10-06)", self.messages(res, P, "dnssec"))
        self.assertIn(P, res.alerted)
        self.assertEqual(self.row(P, "DNSSEC at registry")[3], "🔴 fail")

    def test_relearn_accepts_a_planned_removal(self):
        self.signed()
        self.baseline()
        self.unsigned()
        res = self.run_watch(relearn=P, now=NOW + DAY)
        self.assertNotIn("fail", self.levels(res, P, "dnssec"))
        self.assertNotIn("dnssec", json.loads(self.state.read_text())["domains"][P].get("learned", {}))

    def test_required_makes_missing_dnssec_a_failure(self):
        with self.config.open("a") as fh:          # the config's last entry is shop.example.net's
            fh.write('dnssec = "required"\n')
        self.unsigned(L)
        self.net.rdap[P] = rdap_body(signed=False)                     # P unsigned too: off, not broken
        res = self.run_watch()
        self.assertIn("fail", self.levels(res, L, "dnssec"))
        self.assertIn("not delegated", self.messages(res, L, "dnssec"))
        self.assertNotIn("fail", self.levels(res, P, "dnssec"))           # not required for P: off

    def test_a_bad_dnssec_setting_is_refused(self):
        good = {"profile": "parked"}
        with self.assertRaises(ConfigError) as cm:
            parse({"domains": {"x.example.com": dict(good, dnssec="maybe")}})
        self.assertIn("dnssec", str(cm.exception))

    def test_without_rdap_validation_alone_decides(self):
        d = "plain.test"
        with self.config.open("a") as fh:
            fh.write(f'\n[domains."{d}"]\nprofile = "live"\n')
        self.net.add_dns({(d, "NS"): ["ns1.other.test."], (d, "SOA"): [f"ns1.other.test. h.{d}. 1 2 3 4 5"]})
        self.signed(P)
        self.baseline()                                                # validates: seen on
        self.net.ad.update({"cloudflare": False, "google": False})
        res = self.run_watch(now=NOW + DAY)
        self.assertIn("DNSSEC removed or broken (on since 2026-10-06)", self.messages(res, d, "dnssec"))

    def test_not_validating_at_one_resolver(self):
        self.net.ad["google"] = False
        res = self.run_watch()
        self.assertIn("fail", self.levels(res, P, "dnssec"))
        self.assertIn("google", self.messages(res, P, "dnssec"))


class TestSummaryColumns(DashboardBase):
    """The DNSSEC and Certs columns of the summary tables, read from each domain's own rows."""

    def cells(self, domain):
        """The domain's summary row, as {column heading: cell}."""
        head = None
        for line in self.md().splitlines():
            cells = [c.strip() for c in re.split(r"(?<!\\)\|", line)[1:-1]]
            if cells[:2] == ["Status", "Domain"]:
                head = cells
            elif head and len(cells) == len(head) and cells[1].startswith(f"[{domain}](#"):
                return dict(zip(head, cells))
        self.fail(f"no summary row for {domain}")

    def unsigned(self):
        self.net.rdap[P] = rdap_body(signed=False)
        self.net.ad.update({"cloudflare": False, "google": False})

    def test_on_when_delegated_and_validating(self):
        self.run_watch()
        self.assertEqual(self.cells(P)["DNSSEC"], "🟢 on")
        self.assertEqual(self.cells(L)["DNSSEC"], "🟢 on")

    def test_off_when_not_delegated(self):
        self.unsigned()
        self.run_watch()
        self.assertEqual(self.cells(P)["DNSSEC"], "➖ off")

    def test_broken_when_removed_after_being_seen_on(self):
        self.baseline()
        self.unsigned()
        self.run_watch(now=NOW + DAY)
        self.assertEqual(self.cells(P)["DNSSEC"], "🔴 broken")

    def test_broken_when_delegated_but_not_validating(self):
        self.net.ad["google"] = False
        self.run_watch()
        self.assertEqual(self.cells(P)["DNSSEC"], "🔴 broken")

    def test_unknown_when_the_resolvers_cant_be_read(self):
        self.net.down.update({"cloudflare", "google"})
        self.run_watch()
        self.assertEqual(self.row(P, "DNSSEC validation")[3], "⚪ unknown")
        self.assertEqual(self.cells(P)["DNSSEC"], "⚪ unknown")

    def test_certs_mirrors_the_certificates_row(self):
        self.run_watch()
        self.assertEqual(self.cells(P)["Certs"], self.row(P, "Certificates")[3])
        self.assertEqual(self.cells(P)["Certs"], "🟢 ok")
        self.net.certs[P] = [cert(900, P)]                                # any certificate: a parked failure
        self.net.down.add("api.certspotter.com")
        self.run_watch(now=NOW + DAY)
        self.assertEqual(self.cells(P)["Certs"], "🔴 fail")
        self.net.down.add("crt.sh")                                       # neither log: unknown, then warn
        self.run_watch(now=NOW + 2 * DAY)
        self.assertEqual(self.row(P, "Certificates")[3], "⚪ unknown")
        self.assertEqual(self.cells(P)["Certs"], "⚪ unknown")
        self.run_watch(now=NOW + 3 * DAY)
        self.assertEqual(self.cells(P)["Certs"], "🟡 warn")

    def test_certs_for_every_status_and_the_legend(self):
        from domainwatch import dashboard
        from domainwatch.config import Config, Expected, Settings
        from domainwatch.model import Report
        reps = []
        for status in ("ok", "warn", "fail", "learned", "unknown"):
            r = Report(f"{status}.example.com")
            r.observe("Certificates", "", None if status == "unknown" else "`x`", status, "standard")
            reps.append(r)
        cfg = Config(Settings(), [Expected(r.subject, "live") for r in reps] + [Expected("sale.example.com", "registration")])
        md = dashboard.render(cfg, reps + [Report("sale.example.com")], {}, NOW)
        for status, dot in (("ok", "🟢"), ("warn", "🟡"), ("fail", "🔴"), ("learned", "🔵"), ("unknown", "⚪")):
            self.assertRegex(md, rf"\[{status}\.example\.com\]\(#{status}examplecom\) \| unknown \| ⚪ unknown \| {dot} {status} \|")
        reg = md[md.index("## Registration only (1)"):]
        self.assertIn("| Status | Domain | DNSSEC | Fail | Warn | Days to expiry | Issue |", reg)
        tables, details = md[:md.index("## Live details")], md[md.index("## Live details"):]
        legend = tables[tables.index("## Registration only (1)"):]                 # under the last table
        self.assertIn("**DNSSEC** column: 🟢 on", legend)
        self.assertIn("**Certs** column:", legend)
        self.assertNotIn("**DNSSEC** column", details)


class TestCertificateFairness(PortfolioBase):
    """When Cert Spotter can't read every domain due, its allowance goes to those waiting longest."""
    LIVE = [f"l{i}.example.net" for i in range(8)]

    def setUp(self):
        super().setUp()
        for i, d in enumerate(self.LIVE):
            self.add(d, "live")
            self.net.certs[d] = [cert(500 + i, d)]

    def spotted(self):
        """The domains Cert Spotter was asked about, since the calls were last cleared."""
        return {urllib_parse(c[1])["domain"] for c in self.net.calls
                if "certspotter" in c[1] and "after" not in urllib_parse(c[1])}

    def test_a_domain_never_checked_comes_before_ones_already_read(self):
        self.baseline()                                                     # crt.sh reads every domain
        self.add("new.example.org", "live")                                         # last in the config, never read
        self.net.certs["new.example.org"] = [cert(600, "new.example.org")]
        self.net.down.add("crt.sh")
        self.net.calls.clear()
        self.run_watch(now=NOW + DAY)
        self.assertEqual(self.spotted(), {"new.example.org", "l0.example.net", "l1.example.net", "l2.example.net", "l3.example.net"})   # five reads of two

    def test_the_rest_wait_for_the_next_run_then_the_longest_waiting_go_first(self):
        self.net.down.add("crt.sh")
        self.run_watch()                                                    # nothing read yet: by name
        self.assertEqual(self.spotted(), {"l0.example.net", "l1.example.net", "l2.example.net", "l3.example.net", "l4.example.net"})
        for d in ("l5.example.net", "l7.example.net", P, L):                                # not reached: no miss counted
            self.assertEqual(self.dstate(d).get("ct_misses", 0), 0, d)
            self.assertTrue(self.dstate(d)["ct_retry"], d)
        self.assertIn("kept for domains waiting longer", self.row(P, "Certificates")[2])     # before them in the config
        self.assertIn("allowance is used up", self.row("l7.example.net", "Certificates")[2])          # after the reads were spent
        self.net.calls.clear()
        self.run_watch(now=NOW + dt.timedelta(minutes=90))                  # the allowance is back
        self.assertEqual(self.spotted(), {"l5.example.net", "l6.example.net", "l7.example.net", P, L})          # never read
        self.net.calls.clear()
        self.run_watch(now=NOW + dt.timedelta(minutes=180))
        self.assertEqual(self.spotted(), {"l0.example.net", "l1.example.net", "l2.example.net", "l3.example.net", "l4.example.net"})   # read longest ago

    def test_domains_on_cloudflare_wait_last(self):
        with self.config.open("a") as fh:
            for d in ("a-cf.example.net", "b-cf.example.net"):                              # first by name, but on Cloudflare
                fh.write(f'\n[domains."{d}"]\nprofile = "live"\n'
                         'nameservers = ["ada.ns.cloudflare.com", "bob.ns.cloudflare.com"]\n')
        self.net.down.add("crt.sh")
        self.run_watch()
        self.assertEqual(self.spotted(), {"l0.example.net", "l1.example.net", "l2.example.net", "l3.example.net", "l4.example.net"})

    def test_the_order(self):
        from domainwatch.checks import Context, ct_order
        from domainwatch.config import Expected, Settings
        prev = {"read-old.example.com": {"ct_read": "2026-10-01T11:00:00+00:00"},
                "read-new.example.com": {"ct_read": "2026-10-05T11:00:00+00:00"},
                "read-0-8.example.com": {"observed": {"Certificates": {"found": "x", "at": "2026-10-03"}}},   # before ct_read
                "cf-never.example.com": {"learned": {"nameservers": {"value": ["x.ns.cloudflare.com", "y.ns.cloudflare.com"]}}},
                "cf-old.example.com": {"ct_read": "2026-09-01T11:00:00+00:00",
                               "learned": {"nameservers": {"value": ["x.ns.cloudflare.com", "y.ns.cloudflare.com"]}}}}
        domains = [Expected(d, "live") for d in ("cf-old.example.com", "read-new.example.com", "cf-never.example.com", "z-never.example.com",
                                                 "read-0-8.example.com", "read-old.example.com")] + [Expected("sale.example.com", "registration")]
        ctx = Context(fetch=None, now=NOW, settings=Settings(), rdap=None, prev=prev)
        self.assertEqual(ct_order(domains, ctx), ["z-never.example.com", "read-old.example.com", "read-0-8.example.com", "read-new.example.com",
                                                  "cf-never.example.com", "cf-old.example.com"])


class TestOutageDot(DashboardBase):
    """A Certificates row the owner can't fix (the logs couldn't be read) doesn't hold the dot off green."""

    def summary_dot(self, domain):
        return re.search(rf"<summary>(\S+) <b>{re.escape(domain)}</b>", self.md()).group(1)

    def test_green_with_only_the_certificates_unknown(self):
        self.net.down.update({"crt.sh", "api.certspotter.com"})
        res = self.run_watch()
        self.assertEqual(self.row(P, "Certificates")[3], "⚪ unknown")              # the row still says so
        self.assertEqual(self.report(res, P).of("fail", "warn"), [])
        self.assertEqual(self.summary_dot(P), "🟢")
        self.assertRegex(self.md(), r"\| 🟢 ok \| \[parked\.example\.com\]\(#parkedexamplecom\) \|")

    def test_green_while_waiting_for_cert_spotters_allowance(self):
        self.net.down.add("crt.sh")
        self.run_watch()
        state = json.loads(self.state.read_text())
        state["certspotter"] = [NOW.isoformat(timespec="seconds")] * 10           # the hour's queries all used
        state["domains"][P].pop("observed", None)                                  # and parked.example.com never read
        state["domains"][P].pop("ct_read", None)
        state["domains"][P]["ct_retry"] = True
        self.state.write_text(json.dumps(state))
        self.run_watch(now=NOW + dt.timedelta(minutes=5))
        found, status = self.row(P, "Certificates")[2:]
        self.assertIn("allowance is used up", found)
        self.assertEqual(status, "⚪ unknown")
        self.assertEqual(self.summary_dot(P), "🟢")

    def test_only_the_certificates_row_is_excused(self):
        from domainwatch.dashboard import worst
        from domainwatch.model import Report

        def rep(*fields):
            r = Report("x.example.com")
            r.observe("Transfer lock", "`on`", "`on`", "ok", "standard")
            for name, status, outage in fields:
                r.observe(name, "", None if status == "unknown" else "`v`", status, "standard", outage=outage)
            return r
        self.assertEqual(worst(rep(("Certificates", "unknown", True))), "ok")
        self.assertEqual(worst(rep(("Certificates", "learned", True))), "ok")        # carried from an earlier read
        self.assertEqual(worst(rep(("Certificates", "unknown", False))), "unknown")  # not yet its turn: no outage
        self.assertEqual(worst(rep(("Nameservers, DNS", "unknown", False))), "unknown")
        self.assertEqual(worst(rep(("Certificates", "unknown", True), ("CAA (standard)", "unknown", False))), "unknown")
        self.assertEqual(worst(rep(("Certificates", "unknown", True), ("Registrar", "learned", False))), "learned")


class TestDotFollowsRows(PortfolioBase):
    """A domain's dot, its Status cell and its place in its table follow the worst row shown for
    it, so a Fail count that isn't 0 never sits beside a dot that isn't red."""
    PARKED = [f"p{i}.example.com" for i in range(10)]

    def summary_dot(self, domain):
        return re.search(rf"<summary>(\S+) <b>{re.escape(domain)}</b>", self.md()).group(1)

    def test_a_parked_certificates_row_carried_as_fail_keeps_the_dot_red(self):
        """Parked certificate checks take turns. A certificate turns up for a parked domain: the
        run that reads it fails, and the runs between its turns carry the row, still saying fail,
        with no failure found. Before 1.1.1 those runs showed "1 fail" beside a green dot."""
        from test_samples import check_dots_follow_rows
        for d in self.PARKED:                          # ten more parked domains, all in order
            self.add(d, "parked")
            self.net.add_dns(parked_dns(d))
            self.net.rdap[d] = rdap_body()
        self.baseline()
        carried, added = 0, False
        for i in range(1, 17):
            res = self.run_watch(now=NOW + i * DAY)
            found, status = self.row(P, "Certificates")[2:]
            if not added and "not checked yet" not in found:                    # its first turn has come:
                when = (NOW + i * DAY + dt.timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%S")
                self.net.certs[P] = [cert(200, P, not_before=when)]             # now a certificate turns up
                added = True
            if status != "🔴 fail" or self.report(res, P).of("fail"):
                continue                               # not read yet, or the run that read it
            carried += 1
            self.assertIn("last checked", found)                                # carried, and says so
            self.assertEqual(self.summary_dot(P), "🔴")
            self.assertRegex(self.md(), r"\| 🔴 fail \| \[parked\.example\.com\]\(#parkedexamplecom\) \| \S+ \S+ \| 🔴 fail \| 1 \| 0 \|")
            table = self.md().split("## Parked (11)\n\n")[1].split("\n\n")[0].splitlines()
            self.assertIn(f"[{P}]", table[2])                                   # first in its table, before p0
            check_dots_follow_rows(self, self.md())
        self.assertGreater(carried, 0, "no run carried the failed row: the case this test is for never happened")

    def test_the_dot_is_the_worst_row_whatever_the_findings_say(self):
        from domainwatch.dashboard import rank, worst
        from domainwatch.model import Report

        def rep(*fields, findings=()):
            r = Report("x.example.com")
            r.observe("Transfer lock", "`on`", "`on`", "ok", "standard")
            for name, status in fields:
                r.observe(name, "`e`", "`f`", status, "standard", as_of="2026-10-01")
            for check, level in findings:
                r.add(check, level, "said so", key=check)
            return r
        self.assertEqual(worst(rep(("Certificates", "fail"))), "fail")          # a row, and no finding
        self.assertEqual(rank(rep(("Certificates", "fail"))), 1)
        self.assertEqual(worst(rep(("Certificates", "warn"))), "warn")
        self.assertEqual(rank(rep(("Certificates", "warn"))), 2)
        self.assertEqual(worst(rep(("Certificates", "warn"), ("@ CAA", "fail"))), "fail")
        self.assertEqual(rank(rep(("Registration expiry", "fail"))), 0)         # expiry failures still first
        self.assertEqual(worst(rep(findings=[("registry", "warn")])), "warn")   # a finding with a row of its own
        self.assertEqual(worst(rep(findings=[("watch", "fail")])), "fail")
        self.assertEqual((worst(rep()), rank(rep())), ("ok", 3))


class TestRegistrationProfile(PortfolioBase):
    """A domain listed for sale: the marketplace controls its DNS, so only its registration is watched."""
    R = "forsale.example.com"

    def setUp(self):
        super().setUp()
        self.add(self.R, "registration")
        self.net.rdap[self.R] = rdap_body(ns=("ns1.market.test", "ns2.market.test"))
        self.net.add_dns({(self.R, "NS"): ["ns1.market.test.", "ns2.market.test."],
                          (self.R, "SOA"): [f"ns1.market.test. h.{self.R}. 1 2 3 4 5"],
                          (self.R, "MX"): ["10 mx.market.test."], (self.R, "TXT"): ['"for sale"'],
                          (self.R, "A"): ["192.0.2.1"]})
        self.net.certs[self.R] = [cert(800, self.R, issuer="Sectigo Limited")]

    def test_only_the_registration_is_checked(self):
        res = self.baseline()
        rep = self.report(res, self.R)
        self.assertEqual({f.name for f in rep.fields},
                         {"Registrar", "Nameservers, registry", "Nameservers, DNS", "Transfer lock",
                          "Registration expiry", "Registry last changed", "DNSSEC at registry", "DNSSEC validation"})
        self.assertEqual(rep.of("fail", "warn"), [])
        self.assertFalse([c for c in self.net.calls if self.R in c[1] and ("crt.sh" in c[1] or "certspotter" in c[1])])
        asked = [urllib_parse(c[1]) for c in self.net.calls if "cloudflare-dns.com" in c[1] or "dns.google" in c[1]]
        self.assertEqual({q["type"] for q in asked if q["name"].endswith(self.R)}, {"NS", "SOA"})   # no record lookups
        self.assertEqual(sorted(k for k in self.learned(self.R) if k != "dnssec"), ["nameservers", "registrar"])
        res = self.run_watch(now=NOW + DAY)
        self.assertEqual(self.report(res, self.R).of("fail", "warn"), [])
        md = self.md()
        order = ["## Live (1)", "## Parked (1)", "## Registration only (1)", "## Live details", "## Parked details",
                 "## Registration only details"]
        at = [md.index(h) for h in order]
        self.assertEqual(at, sorted(at))
        self.assertIn("<b>forsale.example.com</b> · registration · 0 fail, 0 warn", md)
        self.assertRegex(md, r"\| 🟢 ok \| \[forsale\.example\.com\]\(#forsaleexamplecom\) \| 🟢 on \| 0 \| 0 \|")   # no Certs

    def test_registry_changes_still_fail(self):
        self.baseline()
        self.net.rdap[self.R] = rdap_body(registrar="Thief Registrar", iana="666", ns=("ns1.market.test", "ns2.market.test"),
                                          status=("active",))
        res = self.run_watch(now=NOW + DAY)
        self.assertEqual(sorted(f.check for f in self.report(res, self.R).of("fail")), ["registrar", "transfer-lock"])

    def test_its_alerts_go_in_the_parked_digest(self):
        self.use("digest")
        self.net.rdap[self.R] = rdap_body(ns=("ns1.market.test", "ns2.market.test"), status=("active",))
        self.run_watch()
        self.assertEqual([i["title"] for i in self.net.gh_issues], [DIGEST])
        self.assertIn("| 🔴 fail | forsale.example.com | registration | transfer-lock | [dashboard]", self.issue(1)["body"])

    def test_the_config_accepts_it_and_refuses_what_it_doesnt_check(self):
        cfg = parse({"domains": {"x.example.com": {"profile": "registration", "registrar_iana_id": "1", "dnssec": "required"}}})
        self.assertEqual(cfg.domains[0].profile, "registration")
        for extra, says in (({"mail": False}, "mail applies only to live domains"),
                            ({"records": []}, "records apply only to live domains"),
                            ({"cert_issuers": []}, "cert_issuers doesn't apply to a registration domain")):
            with self.assertRaises(ConfigError) as cm:
                parse({"domains": {"x.example.com": dict({"profile": "registration"}, **extra)}})
            self.assertIn(says, str(cm.exception))
        with self.assertRaises(ConfigError) as cm:
            parse({"domains": {"x.example.com": {"profile": "sale"}}})
        self.assertIn("'parked', 'live' or 'registration'", str(cm.exception))


class TestPlumbing(unittest.TestCase):
    def test_cut_off_response_is_a_fetch_error(self):
        import http.client
        from unittest import mock
        from domainwatch.http import FetchError, fetch_json
        with mock.patch("urllib.request.urlopen", side_effect=http.client.IncompleteRead(b"par")), \
                mock.patch("time.sleep"):
            with self.assertRaises(FetchError):
                fetch_json("https://crt.sh/?q=x")

    def test_times_with_fractions(self):
        from domainwatch.checks import parse_time
        self.assertEqual(parse_time("2027-09-01T00:00:00.123Z").year, 2027)
        self.assertEqual(parse_time("2027-09-01T00:00:00.5+00:00").month, 9)
        self.assertIsNone(parse_time("not a date"))


GUIDE_ORDER = ["profile", "mail", "registrar", "registrar_iana_id", "nameservers", "cert_issuers", "dnssec", "records"]


def key_order(block):
    """The keys of a printed or templated entry, in the order they appear."""
    return [m.group(1) for m in re.finditer(r"^([a-z_]+) = ", block, re.M)]


class TestSuggest(Base):
    def suggest(self, domain, profile, *extra, config=None):
        from unittest import mock
        from domainwatch import cli
        out, err = io.StringIO(), io.StringIO()
        config = config or self.tmp / "no-config.toml"     # by default, a config that doesn't list it
        with mock.patch.object(cli, "fetch_json", self.net), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(["suggest", domain, "--profile", profile, "--config", str(config), *extra])
            except SystemExit as e:                     # argparse refuses by exiting
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def test_live_mail_yes_and_no_are_printed_in_the_guide_order(self):
        import tomllib
        for answer, want in (("yes", True), ("no", False)):
            code, out, err = self.suggest(L, "live", "--mail", answer)
            self.assertEqual(code, 0, err)
            self.assertIn(f"mail = {'true' if want else 'false'}\n", out)
            self.assertEqual(parse(tomllib.loads(out)).domains[0].mail, want)
            keys = key_order(out)
            self.assertEqual(keys, [k for k in GUIDE_ORDER if k in keys])
            self.assertEqual(keys[:2], ["profile", "mail"])

    def test_live_without_mail_leaves_it_to_be_learned(self):
        import tomllib
        code, out, err = self.suggest(L, "live")
        self.assertEqual(code, 0, err)
        self.assertNotIn("mail =", out)
        self.assertIsNone(parse(tomllib.loads(out)).domains[0].mail)

    def test_mail_is_refused_for_a_parked_domain_before_any_lookup(self):
        for answer in ("yes", "no"):
            code, out, err = self.suggest(P, "parked", "--mail", answer)
            self.assertEqual(code, 2)
            self.assertIn("--mail applies only with --profile live", err)
            self.assertEqual(out, "")
        self.assertEqual(self.net.calls, [])

    def test_mail_without_a_profile_is_refused_too(self):
        from unittest import mock
        from domainwatch import cli
        err = io.StringIO()
        with mock.patch.object(cli, "fetch_json", self.net), contextlib.redirect_stderr(err), \
                self.assertRaises(SystemExit) as cm:
            cli.main(["suggest", L, "--mail", "yes"])        # the profile defaults to parked
        self.assertEqual(cm.exception.code, 2)
        self.assertIn("--mail applies only with --profile live", err.getvalue())

    def test_a_domain_already_listed_shows_its_entry_and_prints_no_block(self):
        code, out, err = self.suggest(L, "live", config=self.config)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")                                   # nothing to append by mistake
        line = self.config.read_text().split("\n").index(f'[domains."{L}"]') + 1
        self.assertIn(f"{L} is already in {self.config}, on line {line}:", err)
        self.assertIn('registrar_iana_id = "9999"', err)
        self.assertIn('{ name = "www", type = "CNAME"', err)
        self.assertNotIn(f'[domains."{P}"]', err)                  # only its own entry
        self.assertIn("add --anyway", err)
        self.assertEqual(self.net.calls, [])                        # decided before any lookup

    def test_the_entry_shown_stops_before_the_next_entrys_comments(self):
        text = self.config.read_text().replace(f'[domains."{L}"]', f'# the shop\n[domains."{L}"]')
        self.config.write_text(text)
        code, out, err = self.suggest(P, "parked", config=self.config)
        self.assertEqual(code, 1)
        self.assertNotIn("# the shop", err)

    def test_anyway_prints_a_block_for_a_listed_domain(self):
        import tomllib
        code, out, err = self.suggest(L, "live", "--anyway", config=self.config)
        self.assertEqual(code, 0, err)
        self.assertEqual(parse(tomllib.loads(out)).domains[0].domain, L)

    def test_a_listed_domain_is_found_however_it_was_typed(self):
        code, out, err = self.suggest(L.upper() + ".", "live", config=self.config)
        self.assertEqual(code, 1)
        self.assertIn(f"{L} is already in", err)

    def test_a_json_config_is_checked_too(self):
        cfg = self.tmp / "config.json"
        cfg.write_text(json.dumps({"domains": {L: {"profile": "live"}}}))
        code, out, err = self.suggest(L, "live", config=cfg)
        self.assertEqual(code, 1)
        self.assertIn('"profile": "live"', err)

    def test_mail_takes_only_yes_or_no(self):
        code, out, err = self.suggest(L, "live", "--mail", "maybe")
        self.assertEqual(code, 2)
        self.assertIn("invalid choice", err)

    def test_live_entry_parses_and_lists_records(self):
        import tomllib
        self.net.set_dns(L, "TXT", ['"v=spf1 include:mail.provider.test -all"'])
        self.net.set_dns(f"_dmarc.{L}", "TXT", ['"v=DMARC1; p=reject"'])
        self.net.set_dns(L, "CAA", [])                 # none published, which suggest should say
        code, out, err = self.suggest(L, "live")
        self.assertEqual(code, 0, err)
        cfg = parse(tomllib.loads(out))
        recs = {(r.name, r.type): r.values for r in cfg.domains[0].records}
        self.assertEqual(recs[("@", "MX")], ["10 mail.provider.test."])
        self.assertEqual(recs[("_dmarc", "TXT")], ["v=DMARC1; p=reject"])
        self.assertIn("CAA (none published)", err)

    def test_one_resolver_down_the_other_answers(self):
        self.net.down.add("cloudflare")
        code, out, err = self.suggest(L, "live")
        self.assertIn('type = "MX"', out)

    def test_doh_blocked_falls_back_to_this_computers_dns(self):
        from unittest import mock
        from domainwatch import cli
        self.net.down.update({"cloudflare", "google"})
        fake_dig = {(L, "MX"): ["10 mail.provider.test."], (L, "TXT"): ['"v=spf1 -all"'],
                    (f"_dmarc.{L}", "TXT"): [], (L, "CAA"): ['0 issue "letsencrypt.org"']}
        with mock.patch.object(cli, "system_dns", lambda n, t: fake_dig.get((n, t), [])):
            code, out, err = self.suggest(L, "live")
        self.assertIn("Using this computer's own DNS instead", err)
        self.assertIn('{ name = "@", type = "MX", values = ["10 mail.provider.test."] }', out)
        self.assertIn('values = ["0 issue \\"letsencrypt.org\\""]', out)

    def test_nothing_reachable_is_said_not_hidden(self):
        from unittest import mock
        from domainwatch import cli
        self.net.down.update({"cloudflare", "google"})
        with mock.patch.object(cli, "system_dns", lambda n, t: None):
            code, out, err = self.suggest(L, "live")
        self.assertIn("MX (couldn't look it up)", err)
        self.assertIn("A live domain needs at least one record", err)

    def test_live_issuers_come_from_caa_when_the_logs_dont_answer(self):
        self.net.down.add("crt.sh")
        self.net.set_dns(L, "CAA", ['0 issue "letsencrypt.org"', '0 issue "pki.goog; cansignhttpexchanges=yes"', '0 iodef "mailto:x@y.test"'])
        code, out, err = self.suggest(L, "live")
        self.assertIn('cert_issuers = ["Google Trust Services", "Let\'s Encrypt"]  # from the CAA record; check it', out)

    def test_suggest_refuses_a_non_domain(self):
        self.assertEqual(self.suggest("-rf /", "parked")[0], 1)

    def test_parked_entry_parses(self):
        import tomllib
        code, out, err = self.suggest(P, "parked")
        self.assertEqual(parse(tomllib.loads(out)).domains[0].profile, "parked")


class TestConfig(Base):
    def test_secrets_are_refused_in_the_file(self):
        good = {"profile": "parked", "registrar": "R", "nameservers": ["ns1.x"]}
        with self.assertRaises(ConfigError) as cm:
            parse({"watch": {"api_token": "x"}, "domains": {"x.example.com": good}})
        self.assertIn("must not be in the config file", str(cm.exception))

    def test_bad_entries(self):
        good = {"profile": "parked", "registrar": "R", "nameservers": ["ns1.x"]}
        for bad, says in ((dict(good, profile="other"), "profile"), ({"registrar": "R"}, "profile"),
                          (dict(good, records=[{"name": "@"}]), "each record needs")):
            with self.assertRaises(ConfigError) as cm:
                parse({"domains": {"x.example.com": bad}})
            self.assertIn(says, str(cm.exception))

    def test_a_name_and_a_profile_are_enough(self):
        cfg = parse({"domains": {"x.example.com": {"profile": "parked"}, "y.example.com": {"profile": "live"}}})
        x, y = cfg.domains
        self.assertEqual((x.registrar, x.registrar_iana_id, x.nameservers, x.cert_issuers), ("", "", [], None))
        self.assertEqual((y.records, y.cert_issuers), ([], None))

    def test_domain_names_are_validated(self):
        good = {"profile": "parked", "registrar": "R", "nameservers": ["ns1.x"]}
        for bad in ("../etc", "a b.example.com", "x", "foo/bar.example.com", "-x.example.com"):
            with self.assertRaises(ConfigError):
                parse({"domains": {bad: good}})
        self.assertEqual(parse({"domains": {"Sub.Example.Org.": good}}).domains[0].domain, "sub.example.org")

    def test_environment_overrides_backends(self):
        os.environ["DW_ALERT"] = "log"
        os.environ["DW_STATE"] = f"file:{self.tmp / 'other.json'}"
        self.net.rdap[P] = rdap_body(status=("active",))
        res = self.run_watch()
        self.assertEqual(self.net.gh_issues, [])
        self.assertIn("ALERT domain-watch: parked.example.com", self.out)
        self.assertTrue((self.tmp / "other.json").exists())

    def test_malformed_config_is_reported_not_raised(self):
        self.config.write_text("this is = = not toml")
        self.assertEqual(self.run_watch().exit_code, 1)
        self.assertIn("couldn't read", self.out)

    def refused(self, raw):
        with self.assertRaises(ConfigError) as cm:
            parse(raw)
        return str(cm.exception)

    def test_an_unknown_key_in_a_domain_entry_is_refused_with_the_likely_key(self):
        says = self.refused({"domains": {"x.example.com": {"profile": "live", "mial": True}}})
        self.assertIn("x.example.com: unknown key 'mial': did you mean 'mail'?", says)

    def test_an_unknown_key_in_watch_is_refused_with_the_likely_key(self):
        says = self.refused({"watch": {"aler": "log"}, "domains": {"x.example.com": {"profile": "parked"}}})
        self.assertIn("[watch]: unknown key 'aler': did you mean 'alert'?", says)

    def test_an_unknown_table_is_refused(self):
        says = self.refused({"wacth": {"alert": "log"}, "domains": {"x.example.com": {"profile": "parked"}}})
        self.assertIn("unknown key 'wacth': did you mean 'watch'?", says)

    def test_no_suggestion_when_nothing_is_close_and_every_unknown_key_is_named(self):
        says = self.refused({"domains": {"x.example.com": {"profile": "parked", "colour": "blue", "nameserver": ["a.b"]}}})
        self.assertIn("unknown key 'colour' (", says.replace("; ", " ("))
        self.assertNotIn("'colour': did you mean", says)
        self.assertIn("unknown key 'nameserver': did you mean 'nameservers'?", says)
        self.assertIn("valid keys: profile, mail,", says)

    def test_a_secret_in_watch_still_gets_the_secret_message(self):
        says = self.refused({"watch": {"github_token": "x"}, "domains": {"x.example.com": {"profile": "parked"}}})
        self.assertIn("secrets come only from the environment", says)

    def test_an_entry_that_isnt_a_table_is_refused(self):
        self.assertIn("x.example.com: an entry must be a table", self.refused({"domains": {"x.example.com": "parked"}}))

    def test_alert_is_checked_at_load_even_with_nothing_to_alert_on(self):
        ok = {"x.example.com": {"profile": "parked"}}
        for bad in ("slack", "Log", "sns:", "ses: ", "email:a@b.test", ""):
            self.assertIn("[watch]: alert must be github, digest, log", self.refused({"watch": {"alert": bad}, "domains": ok}))
        for good in ("github", "digest", "log", "sns:arn:aws:sns:us-east-1:1:t", "ses:a@b.test"):
            self.assertEqual(parse({"watch": {"alert": good}, "domains": ok}).settings.alert, good)
        os.environ["DW_ALERT"] = "slack"
        self.assertIn("DW_ALERT: alert must be", self.refused({"watch": {"alert": "log"}, "domains": ok}))

    def test_records_on_a_parked_domain_are_refused(self):
        rec = [{"name": "@", "type": "MX", "values": ["0 ."]}]
        for records in (rec, []):
            says = self.refused({"domains": {"x.example.com": {"profile": "parked", "records": records}}})
            self.assertIn("x.example.com: records apply only to live domains", says)
        self.assertEqual(len(parse({"domains": {"x.example.com": {"profile": "live", "records": rec}}}).domains[0].records), 1)

    def test_a_typo_stops_the_run_before_any_lookup_naming_the_domain_key_and_line(self):
        text = self.config.read_text() + '\n[domains."typo.example.com"]\nprofile = "live"\nmial = true\n'
        self.config.write_text(text)
        line = text.split("\n").index("mial = true") + 1
        self.assertEqual(self.run_watch().exit_code, 1)
        self.assertIn(f"typo.example.com: unknown key 'mial' on line {line}: did you mean 'mail'?", self.out)
        self.assertEqual(self.net.calls, [])

    def test_a_typo_in_watch_and_a_misspelt_table_name_their_lines(self):
        from domainwatch.config import load
        text = self.config.read_text().replace('alert = "github"', 'alret = "github"')
        self.config.write_text(text)
        with self.assertRaises(ConfigError) as cm:
            load(str(self.config))
        line = text.split("\n").index('alret = "github"') + 1
        self.assertIn(f"[watch]: unknown key 'alret' on line {line}: did you mean 'alert'?", str(cm.exception))
        self.config.write_text(text.replace("[watch]", "[wacth]"))
        with self.assertRaises(ConfigError) as cm:
            load(str(self.config))
        self.assertIn(f"unknown key 'wacth' on line {text.split(chr(10)).index('[watch]') + 1}: did you mean 'watch'?",
                      str(cm.exception))

    def test_a_domain_listed_twice_is_named_with_both_lines_before_the_reader_sees_it(self):
        from domainwatch.config import load
        text = self.config.read_text() + f'\n# again, by mistake\n[domains."{P.upper()}."]  # note\nprofile = "parked"\n'
        self.config.write_text(text)
        lines = text.split("\n")
        first = lines.index(f'[domains."{P}"]') + 1
        second = next(i for i, l in enumerate(lines) if l.startswith(f'[domains."{P.upper()}."]')) + 1
        with self.assertRaises(ConfigError) as cm:
            load(str(self.config))
        self.assertIn(f"{P} is listed twice, on lines {first} and {second}. Keep one entry", str(cm.exception))
        self.assertNotIn("Cannot", str(cm.exception))              # not the TOML reader's own words
        self.assertEqual(self.run_watch().exit_code, 1)
        self.assertIn(f"{P} is listed twice", self.out)
        self.assertEqual(self.net.calls, [])

    def test_an_exact_duplicate_is_named_instead_of_the_readers_terse_error(self):
        from domainwatch.config import load
        text = self.config.read_text() + f'\n[domains."{L}"]\nprofile = "live"\n'
        self.config.write_text(text)
        lines = text.split("\n")
        first, second = [i + 1 for i, l in enumerate(lines) if l == f'[domains."{L}"]']
        with self.assertRaises(ConfigError) as cm:
            load(str(self.config))
        self.assertEqual(str(cm.exception), f"{L} is listed twice, on lines {first} and {second}. "
                                             "Keep one entry for each and delete the other.")

    def test_watch_listed_twice_is_named_too(self):
        from domainwatch.config import load
        self.config.write_text(self.config.read_text() + '\n[watch]\nalert = "log"\n')
        with self.assertRaises(ConfigError) as cm:
            load(str(self.config))
        self.assertIn("[watch] is listed twice, on lines 2 and", str(cm.exception))

    def test_the_same_domain_written_two_ways_is_refused_in_a_json_config_too(self):
        says = self.refused({"domains": {"x.example.com": {"profile": "parked"}, "X.Example.com.": {"profile": "parked"}}})
        self.assertIn("x.example.com is listed twice", says)

    def test_a_commented_out_heading_is_not_mistaken_for_a_second_entry(self):
        from domainwatch.config import load
        text = self.config.read_text() + f'# [domains."{P}"]  (a commented-out copy)\n'
        self.config.write_text(text)
        self.assertEqual(len(load(str(self.config)).domains), 2)


ROOT = HERE.parent
EXAMPLE = ROOT / "examples" / "config.example.toml"
# The example always; and a config of your own at the default path, when this checkout has one.
CONFIGS = tuple(p for p in (ROOT / "instance" / "config.toml", EXAMPLE) if p.is_file())


def guide(path):
    """The settings guide and templates at the top of a config file: from the Settings heading
    to the first line that isn't a comment."""
    lines = path.read_text(encoding="utf-8").split("\n")
    start = next(i for i, l in enumerate(lines) if l.startswith("# ── Settings"))
    end = next(i for i in range(start, len(lines)) if not lines[i].startswith("#"))
    return lines[start:end]


def templates(path):
    """Each template in a config's guide, as its commented lines."""
    lines = guide(path)
    found, cur = [], None
    for l in lines[next(i for i, l in enumerate(lines) if l.startswith("# ── Templates")):]:
        if l.startswith("# [domains."):
            cur = [l]
            found.append(cur)
        elif cur is not None and l.startswith("# "):
            cur.append(l)
        else:
            cur = None
    return found


def uncomment(lines, times):
    out = []
    for l in lines:
        for _ in range(times):
            l = l[2:] if l.startswith("# ") else l
        out.append(l)
    return "\n".join(out) + "\n"


class TestConfigGuide(unittest.TestCase):
    def test_both_configs_still_load_with_the_guide(self):
        from domainwatch.config import load
        for path in CONFIGS:
            self.assertTrue(load(str(path)).domains, path)

    def test_the_guide_is_the_same_in_both(self):
        for path in CONFIGS:
            self.assertEqual(guide(path), guide(EXAMPLE), path)

    def test_the_guide_names_every_setting_the_config_reads(self):
        from dataclasses import fields
        from domainwatch.config import Expected, Settings
        text = "\n".join(guide(EXAMPLE))
        names = [f.name for f in fields(Settings)] + \
                [f.name for f in fields(Expected) if f.name not in ("domain", "seeded")]   # the table key; a run flag
        for name in names:
            self.assertRegex(text, rf"(?m)^#   {name} ", name)
        self.assertIn(", ".join(GUIDE_ORDER), " ".join(l[2:] for l in guide(EXAMPLE)))

    def test_templates_parse_bare_and_with_every_optional_line(self):
        import tomllib
        found = {}
        for lines in templates(EXAMPLE):
            bare = parse(tomllib.loads(uncomment(lines, 1)))
            full_text = uncomment(lines, 2)
            full = parse(tomllib.loads(full_text)).domains[0]
            self.assertEqual(key_order(full_text), [k for k in GUIDE_ORDER if k in key_order(full_text)])
            found[full.profile] = (bare.domains[0], full, set(key_order(full_text)))
        self.assertEqual(set(found), {"parked", "live"})
        for profile, (bare, full, keys) in found.items():
            self.assertEqual(bare.profile, profile)
            self.assertEqual((bare.registrar, bare.nameservers, bare.cert_issuers, bare.records, bare.mail),
                             ("", [], None, [], None))      # optional lines stay commented after one pass
            want = set(GUIDE_ORDER) - ({"mail", "records"} if profile == "parked" else set())
            self.assertEqual(keys, want, profile)
        self.assertIs(found["live"][1].mail, True)
        self.assertEqual(found["live"][1].dnssec, "required")


if __name__ == "__main__":
    unittest.main()
