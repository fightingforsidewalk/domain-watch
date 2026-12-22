"""Command line. `python -m domainwatch run` is what the scheduled workflow and the container call."""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from typing import List, Optional

from . import __version__
from .http import FetchError, fetch_json
from .runner import run
from .sources import ct, doh
from .sources.rdap import Rdap


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="domainwatch", description="Watch domains; alert only on change or failure.")
    p.add_argument("--version", action="version", version=f"domain-watch {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="check every domain, alert, save state and (with DW_DASHBOARD) the dashboard")
    r.add_argument("--config", default=os.environ.get("DW_CONFIG", "instance/config.toml"))
    r.add_argument("--seed-fault", default="", help="expect a nonexistent nameserver for this domain, to prove alerts work; "
                   "saves no state and no dashboard")
    r.add_argument("--relearn", default="", help="replace this domain's learned baseline with what this run finds")
    r.add_argument("--dry-run", action="store_true", help="print findings; send no alerts, save no state, write no dashboard")
    s = sub.add_parser("suggest", help="print a starting config entry for a domain from public sources")
    s.add_argument("domain")
    s.add_argument("--profile", choices=["parked", "live"], default="parked")
    s.add_argument("--mail", choices=["yes", "no"], help="live only: pin whether the domain handles mail")
    s.add_argument("--config", default=os.environ.get("DW_CONFIG", "instance/config.toml"),
                   help="the config to check for an entry the domain already has")
    s.add_argument("--anyway", action="store_true", help="print a new block even if the domain is already listed")
    a = p.parse_args(argv)
    if a.cmd == "run":
        return run(a.config, seed_fault=a.seed_fault, relearn=a.relearn, dry_run=a.dry_run).exit_code
    if a.mail and a.profile != "live":
        p.error("--mail applies only with --profile live (a parked domain never has mail)")
    mail = None if a.mail is None else a.mail == "yes"
    return suggest(a.domain.lower().rstrip("."), a.profile, mail, config=a.config, anyway=a.anyway)



# CAA "issue" values for the common certificate authorities, so a live domain's expected issuers
# can be filled in from its CAA record when the certificate logs don't answer.
CAA_ISSUERS = {"letsencrypt.org": "Let's Encrypt", "pki.goog": "Google Trust Services",
               "digicert.com": "DigiCert", "sectigo.com": "Sectigo", "comodoca.com": "Sectigo",
               "ssl.com": "SSL.com", "amazon.com": "Amazon", "globalsign.com": "GlobalSign"}


def system_dns(name: str, rtype: str) -> Optional[List[str]]:
    """Ask the computer's own DNS through `dig`, for when DNS over HTTPS is blocked or intercepted
    on this machine. Returns None if dig isn't available or fails."""
    dig = shutil.which("dig")
    if not dig:
        return None
    try:
        r = subprocess.run([dig, "+short", "+time=5", "+tries=1", rtype, name],
                           capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    return [line.strip() for line in r.stdout.splitlines() if line.strip() and not line.startswith(";")]


def suggest(domain: str, profile: str, mail: Optional[bool] = None, config: str = "", anyway: bool = False) -> int:
    """Print what public sources say now, as a config entry to check and paste. It doesn't decide
    what should be true: read it before trusting it. mail, for a live domain, is the owner's
    answer, printed as given; None leaves it out, to be learned from the MX. A domain already in
    config gets its existing entry shown instead, unless anyway: a second entry for it would stop
    every run from loading the file."""
    def say(msg: str) -> None:
        print(msg, file=sys.stderr, flush=True)

    def quick(url, headers=None, **kw):  # one try, short wait: this is an interactive helper
        kw["retries"] = 0
        kw["timeout"] = min(kw.get("timeout", 15), 15)
        return fetch_json(url, headers, **kw)

    from .config import DOMAIN_RE, ConfigError, find_entry
    if not DOMAIN_RE.fullmatch(domain):
        say(f"{domain!r} isn't a domain name")
        return 1
    if config and not anyway:
        try:
            found = find_entry(config, domain)
        except ConfigError as e:
            found = None
            say(f"Couldn't check {config} for an existing entry ({e}); carrying on.")
        if found:
            line, entry = found
            # The entry goes to stderr, so `suggest ... >> config.toml` can't add it a second time.
            say(f"{domain} is already in {config}" + (f", on line {line}" if line else "") + ":")
            say("")
            say(entry)
            say("")
            say("No new block printed. Edit that entry, or add --anyway to print a fresh one to compare.")
            return 1
    say(f"Asking the registry about {domain}...")
    try:
        reg = Rdap(quick).lookup(domain)
    except FetchError as e:
        say(f"Registry lookup failed: {e}")
        return 1
    issuers: List[str] = []
    say("Asking the certificate logs (crt.sh is sometimes slow; giving it 15 seconds)...")
    try:
        issuers = sorted({c.issuer for c in ct.certificates(quick, domain, timeout=15)})
    except FetchError as e:
        say(f"Certificate logs didn't answer ({e}); leaving cert_issuers empty.")
    say("")
    from_caa = False
    if profile == "live" and not issuers:
        issuers, from_caa = live_issuers_from_caa(domain, quick), True
    print(f'[domains."{domain}"]')
    print(f'profile = "{profile}"')
    if mail is not None:
        print(f"mail = {'true' if mail else 'false'}")
    print(f'registrar = "{reg.registrar}"')
    if reg.registrar_iana_id:
        print(f'registrar_iana_id = "{reg.registrar_iana_id}"')
    print("nameservers = [" + ", ".join(f'"{n}"' for n in sorted(reg.nameservers)) + "]")
    note = "  # parked: usually none" if profile == "parked" else ("  # from the CAA record; check it" if from_caa and issuers else "")
    print("cert_issuers = [" + ", ".join(f'"{i}"' for i in issuers) + "]" + note)
    if profile == "live" and not issuers:
        say("No expected certificate issuers found. Fill cert_issuers in, or every renewal will be flagged.")
    if profile == "live":
        # Addresses (A/AAAA) are left out: behind a CDN or proxy they change on their own and would
        # alarm daily. Mail, SPF, DMARC and CAA are the records whose change usually matters.
        wanted = [("@", domain, "MX"), ("@", domain, "TXT"), ("_dmarc", f"_dmarc.{domain}", "TXT"), ("@", domain, "CAA")]
        lines, missing, caa_values = [], [], []
        doh_blocked = False
        for label, name, rtype in wanted:
            data = None
            if not doh_blocked:
                problems = []
                for resolver in doh.RESOLVERS:
                    try:
                        data = doh.query(quick, resolver, name, rtype).data
                        break
                    except FetchError as e:
                        problems.append(f"{resolver}: {e}")
                if data is None:
                    doh_blocked = True
                    say("DNS over HTTPS didn't work from this computer (" + "; ".join(problems) + ").")
                    say("Using this computer's own DNS instead. The scheduled run on GitHub isn't affected.")
            if data is None:
                data = system_dns(name, rtype)
            if data is None:
                missing.append(f"{name} {rtype} (couldn't look it up)")
                continue
            if not data:
                missing.append(f"{name} {rtype} (none published)")
                continue
            if rtype == "CAA":
                caa_values += [doh.caa(d) for d in data]
            vals = ", ".join('"' + doh.normalise(rtype, d).replace('"', '\\"') + '"' for d in data)
            lines.append(f'  {{ name = "{label}", type = "{rtype}", values = [{vals}] }},')
        print("records = [")
        for line in lines:
            print(line)
        print("]")
        if missing:
            say("")
            say("Not included: " + "; ".join(missing) + ".")
        if not lines:
            say("A live domain needs at least one record to check; add the ones that matter by hand (see examples/config.example.toml).")
    return 0


def live_issuers_from_caa(domain: str, fetch) -> List[str]:
    """The certificate authorities a domain's CAA record allows, by name."""
    data = None
    for resolver in doh.RESOLVERS:
        try:
            data = doh.query(fetch, resolver, domain, "CAA").data
            break
        except FetchError:
            continue
    if data is None:
        data = system_dns(domain, "CAA") or []
    names = []
    for d in data:
        flags, tag, value = doh.caa(d)
        if tag in ("issue", "issuewild"):
            ca = value.split(";")[0].strip().lower()
            name = CAA_ISSUERS.get(ca)
            if name and name not in names:
                names.append(name)
    return sorted(names)
