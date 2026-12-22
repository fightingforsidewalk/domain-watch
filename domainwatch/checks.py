"""The checks. Nothing in here knows how the watch was started, where state lives or how alerts
go out: it takes expectations, a fetch function and last run's state, and returns findings, plus
the fields the dashboard shows (what each check expected and found)."""
from __future__ import annotations

import copy
import datetime as dt
import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .config import Expected, Settings
from .http import FetchError
from .model import FAIL, FIRST_SIGHT, INFO, LEARNED, N_A, OFF, OK, UNKNOWN, WARN, Report, code, codes
from .sources import certspotter, ct, doh
from .sources.rdap import NoRdapService, Rdap, Registration

DKIM_PROBE = "domainwatch-probe._domainkey"
SEED_NS = "seeded-fault.invalid"   # what a seeded-fault run adds to the expected nameservers
CT_SOURCES = (("crt.sh", ct.certificates), ("Cert Spotter", certspotter.certificates))
CT_PREDATING = dt.timedelta(days=2)   # CAs often date a certificate up to a day before its issue
CT_ROTA = 7          # with more parked domains than this, each run checks a seventh of them, so every
                     # one is covered within seven runs while crt.sh and Cert Spotter aren't flooded


@dataclass
class Context:
    fetch: Callable
    now: dt.datetime
    settings: Settings
    rdap: Rdap
    prev: Dict[str, dict]                      # last run's state, per domain
    new: Dict[str, dict] = field(default_factory=dict)
    ct_down: Dict[str, str] = field(default_factory=dict)   # CT source -> why it failed; not asked again this run
    run_number: int = 0                        # counts saved runs; sets which parked domains get certificates
    rota: bool = False                         # True when parked certificate checks take turns (see CT_ROTA)
    cert_spotter: Optional[certspotter.Allowance] = None    # None: not asked this run (seeded and dry runs)
    dns: Dict[Tuple[str, str], Optional[Set[str]]] = field(default_factory=dict)   # answers already had this run
    ct_order: List[str] = field(default_factory=list)       # domains due for certificates, in Cert Spotter's order
    ct_done: Set[str] = field(default_factory=set)          # domains whose turn in this run has come


# ── helpers ────────────────────────────────────────────────────────────────

def fqdn(domain: str, label: str) -> str:
    return domain if label in ("@", "", domain) else f"{label}.{domain}"


def resolve(ctx: Context, name: str, rtype: str, rep: Report) -> Optional[Set[str]]:
    """Ask both resolvers. Returns the normalised answer, or None if neither could be reached.
    A disagreement between them is reported as a warning, with the first answer used. An answer
    is asked for once a run: the live standards and the learned records read the same ones."""
    if (name, rtype) in ctx.dns:
        return ctx.dns[(name, rtype)]
    ctx.dns[(name, rtype)] = got = _resolve(ctx, name, rtype, rep)
    return got


def _resolve(ctx: Context, name: str, rtype: str, rep: Report) -> Optional[Set[str]]:
    answers, failed = [], []
    for r in doh.RESOLVERS:
        try:
            answers.append(doh.query(ctx.fetch, r, name, rtype))
        except FetchError as e:
            failed.append(str(e))
    if not answers:
        rep.add("dns", WARN, f"couldn't look up {name} {rtype}: {'; '.join(failed)}", key=f"dns-unreachable:{name}:{rtype}")
        return None
    sets = [{doh.normalise(rtype, d) for d in a.data} for a in answers]
    if len(sets) == 2 and sets[0] != sets[1]:
        rep.add("dns", WARN, f"the two resolvers disagree on {name} {rtype} "
                f"({answers[0].resolver}: {fmt(sets[0])}; {answers[1].resolver}: {fmt(sets[1])}); "
                f"often a change still spreading", key=f"dns-disagree:{name}:{rtype}")
    return sets[0]


def fmt(values) -> str:
    return ", ".join(sorted(values)) if values else "nothing"


def tags(record: str) -> Dict[str, str]:
    out = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip().lower()] = v.strip()
    return out


def parse_time(s: str) -> Optional[dt.datetime]:
    if not s:
        return None
    s = re.sub(r"(\.\d+)(?=Z|[+-]\d\d:?\d\d$|$)", "", s.strip())   # older Pythons can't read fractions
    try:
        t = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


# ── what each field is checked against ─────────────────────────────────────

class Baseline:
    """What a field is checked against: the config's value when it has one (pinned), otherwise
    the value learned the first time the field was seen. Learned values live in the domain's state
    under "learned", one entry per field, each with the date it was learned. Parked domains learn
    only their registrar and nameservers; everything else they are held to is the parked standard."""

    def __init__(self, state: dict, now: dt.datetime):
        self.learned: Dict[str, dict] = state.setdefault("learned", {})
        self.today = now.date().isoformat()

    def get(self, key: str, pinned: Any, given: Optional[bool] = None) -> Tuple[Any, str]:
        """(value, basis), basis being "pinned", "learned <date>", or "" when there's nothing yet."""
        if (bool(pinned) if given is None else given):
            return pinned, "pinned"
        if key in self.learned:
            return self.learned[key]["value"], f"learned {self.learned[key]['at']}"
        return None, ""

    def learn(self, key: str, value: Any) -> str:
        self.learned[key] = {"value": value, "at": self.today}
        return FIRST_SIGHT


def since(basis: str) -> str:
    """For a learned field's failure: "changed since learned on <date>"."""
    return f"changed since learned on {basis.split(' ', 1)[1]}"


# ── the checks ─────────────────────────────────────────────────────────────

def check_domain(exp: Expected, ctx: Context) -> Report:
    rep = Report(exp.domain)
    state = copy.deepcopy(ctx.prev.get(exp.domain, {}))
    base = Baseline(state, ctx.now)
    reg: Optional[Registration] = None
    no_rdap = ""
    try:
        reg = ctx.rdap.lookup(exp.domain)
    except NoRdapService as e:
        no_rdap = e.tld
        rep.add("registry", INFO, f"no RDAP service for .{e.tld}: IANA lists none, so the registry checks "
                "(registrar, transfer lock, expiry) don't apply to this domain")
    except FetchError as e:
        rep.add("registry", WARN, f"registry lookup failed ({e}); registry checks skipped this run", key="registry-unreachable")

    ns, ns_basis = nameserver_baseline(exp, reg, base, ctx, rep)
    if reg:
        check_registrar(exp, reg, base, rep)
        check_nameservers_registry(ns, ns_basis, reg, rep)
        check_transfer_lock(reg, rep)
        check_expiry(reg, ctx, rep)
        check_registry_updated(reg, state, rep)
    elif no_rdap:
        registry_none(no_rdap, ns, ns_basis, ctx, rep)
    else:
        registry_unseen(exp, ns, ns_basis, base, ctx, rep)
    check_nameservers_dns(ns, ns_basis, exp, ctx, rep)
    check_dnssec(exp, reg, ctx, rep, no_rdap, base)
    if exp.profile == "parked":
        check_parked(exp, ctx, rep)
        check_certificates(exp, ctx, state, base, rep)
    elif exp.profile == "live":
        mail, quiet = check_live_standard(exp, ctx, base, rep)
        check_certificates(exp, ctx, state, base, rep)          # first: CAA needs the issuers on record
        if mail is not None:
            quiet |= check_caa_standard(exp, ctx, base, state, rep, mail)
        check_live(exp, ctx, base, rep, quiet)
    # registration: the registry, the nameservers and DNSSEC only. Whoever holds the domain for
    # sale (a marketplace) controls its records, so no records or certificates are checked.
    remember(rep, state, ctx.now)
    ctx.new[exp.domain] = state
    return rep


def remember(rep: Report, state: dict, now: dt.datetime) -> None:
    """Keep the last value seen for each field, so a run that can't see one can say what it was."""
    seen = state.setdefault("observed", {})
    for f in rep.fields:
        if f.as_of:
            continue                                  # carried from an earlier run: already on record
        if f.found is not None:
            seen[f.name] = {"found": f.found, "at": now.date().isoformat(), "status": f.status}
        elif f.name in seen:
            f.last_seen = f"{seen[f.name]['found']} on {seen[f.name]['at']}"


def nameserver_baseline(exp: Expected, reg: Optional[Registration], base: Baseline, ctx: Context,
                        rep: Report) -> Tuple[Optional[List[str]], str]:
    ns, basis = base.get("nameservers", exp.nameservers)
    if ns is None:
        found = sorted(reg.nameservers) if reg and reg.nameservers else None
        if found is None:                       # no registry answer: learn from DNS instead
            got = resolve(ctx, exp.domain, "NS", Report(exp.domain))
            found = sorted(n.rstrip(".") for n in got) if got else None
        if found:
            ns, basis = found, base.learn("nameservers", found)
            rep.add("nameservers", INFO, f"nameservers learned on first sight: {fmt(found)}; "
                    "pin them in the config to confirm")
    if exp.seeded:
        ns = list(ns or []) + [SEED_NS]
    return ns, basis


def registrar_text(name: str, iana: str) -> str:
    if name and iana:
        return f"{name} (IANA {iana})"
    return f"IANA {iana}" if iana else name


def registry_unseen(exp: Expected, ns: Optional[List[str]], ns_basis: str, base: Baseline, ctx: Context,
                    rep: Report) -> None:
    """The registry didn't answer: its fields show as unknown, never as ok."""
    want, basis = base.get("registrar", registrar_text(exp.registrar, exp.registrar_iana_id))
    if isinstance(want, dict):
        want = registrar_text(want["name"], want["iana"])
    rep.observe("Registrar", code(want) if want else "", None, UNKNOWN, basis)
    rep.observe("Nameservers, registry", codes(ns or []), None, UNKNOWN, ns_basis)
    rep.observe("Transfer lock", code("on"), None, UNKNOWN, "standard")
    rep.observe("Registration expiry", code(f"more than {ctx.settings.expiry_warn_days} days away"), None, UNKNOWN, "standard")
    rep.observe("Registry last changed", code("unchanged since last run"), None, UNKNOWN, "standard")


def registry_none(tld: str, ns: Optional[List[str]], ns_basis: str, ctx: Context, rep: Report) -> None:
    """No RDAP service for the TLD: its registry fields are n/a, which is never a failure, a
    warning or a change. The nameservers are still checked in DNS."""
    none = f"no RDAP service for .{tld}"
    rep.observe("Registrar", "n/a", none, N_A)
    rep.observe("Nameservers, registry", codes(ns or []), none, N_A, ns_basis)
    rep.observe("Transfer lock", code("on"), none, N_A, "standard")
    rep.observe("Registration expiry", code(f"more than {ctx.settings.expiry_warn_days} days away"),
                "n/a (no RDAP service)", N_A, "standard")
    rep.observe("Registry last changed", code("unchanged since last run"), none, N_A, "standard")


def check_registrar(exp: Expected, reg: Registration, base: Baseline, rep: Report) -> None:
    found = registrar_text(reg.registrar or "no name", reg.registrar_iana_id or "none")
    if exp.registrar or exp.registrar_iana_id:
        if exp.registrar_iana_id:
            same = reg.registrar_iana_id == exp.registrar_iana_id
            want, got = f"IANA ID {exp.registrar_iana_id}", f"IANA ID {reg.registrar_iana_id or 'none'} ({reg.registrar or 'no name'})"
        else:
            same = reg.registrar.strip().lower() == exp.registrar.strip().lower()
            want, got = exp.registrar, reg.registrar or "no registrar listed"
        if same:
            rep.add("registrar", OK, f"registrar is {reg.registrar}")
        else:
            rep.add("registrar", FAIL, f"registrar changed: expected {want}, registry says {got}", key="registrar")
        rep.observe("Registrar", code(registrar_text(exp.registrar, exp.registrar_iana_id)), code(found),
                    OK if same else FAIL, "pinned")
        return
    learned, basis = base.get("registrar", None)
    if learned is None:
        basis = base.learn("registrar", {"name": reg.registrar, "iana": reg.registrar_iana_id})
        rep.add("registrar", INFO, f"registrar learned on first sight: {found}; pin it in the config to confirm")
        rep.observe("Registrar", "", code(found), LEARNED, basis)
        return
    same = (learned["iana"] == reg.registrar_iana_id) if learned.get("iana") else \
        (learned["name"].strip().lower() == reg.registrar.strip().lower())
    was = registrar_text(learned["name"], learned["iana"])
    if same:
        rep.add("registrar", OK, f"registrar is {reg.registrar}")
    else:
        rep.add("registrar", FAIL, f"registrar {since(basis)}: was {was}, registry says {found}", key="registrar")
    rep.observe("Registrar", code(was), code(found), OK if same else FAIL, basis)


def check_nameservers_registry(ns: Optional[List[str]], basis: str, reg: Registration, rep: Report) -> None:
    want = set(ns or [])
    if reg.nameservers == want:
        if basis != FIRST_SIGHT:
            rep.add("nameservers", OK, "registry nameservers as expected")
        status = LEARNED if basis == FIRST_SIGHT else OK
    else:
        what = "differ: expected" if basis in ("pinned", FIRST_SIGHT) else f"{since(basis)}: learned"
        rep.add("nameservers", FAIL, f"registry nameservers {what} {fmt(want)}, registry has {fmt(reg.nameservers)}",
                key="nameservers-registry")
        status = FAIL
    rep.observe("Nameservers, registry", codes(want), codes(reg.nameservers), status, basis)


def check_nameservers_dns(ns: Optional[List[str]], basis: str, exp: Expected, ctx: Context, rep: Report) -> None:
    want = set(ns or [])
    got = resolve(ctx, exp.domain, "NS", rep)
    if got is None:
        rep.observe("Nameservers, DNS", codes(want), None, UNKNOWN, basis)
        return
    got = {n.rstrip(".") for n in got}
    if got == want:
        if basis != FIRST_SIGHT:
            rep.add("nameservers", OK, "DNS nameservers as expected")
        status = LEARNED if basis == FIRST_SIGHT else OK
    else:
        what = "differ: expected" if basis in ("pinned", FIRST_SIGHT) else f"{since(basis)}: learned"
        rep.add("nameservers", FAIL, f"DNS nameservers {what} {fmt(want)}, DNS answers {fmt(got)}",
                key="nameservers-dns")
        status = FAIL
    rep.observe("Nameservers, DNS", codes(want), codes(got), status, basis)


def check_transfer_lock(reg: Registration, rep: Report) -> None:
    if "client transfer prohibited" in reg.statuses or "server transfer prohibited" in reg.statuses:
        rep.add("transfer-lock", OK, "transfer lock is on")
        rep.observe("Transfer lock", code("on"), code("on"), OK, "standard")
    else:
        rep.add("transfer-lock", FAIL, f"no transfer lock: registry status is {fmt(reg.statuses)}", key="transfer-lock")
        rep.observe("Transfer lock", code("on"), code(f"off: {fmt(reg.statuses)}"), FAIL, "standard")


def check_expiry(reg: Registration, ctx: Context, rep: Report) -> None:
    s = ctx.settings
    want = code(f"more than {s.expiry_warn_days} days away")
    when = parse_time(reg.expiry)
    if not when:
        rep.add("expiry", WARN, "the registry gives no expiry date", key="expiry-missing")
        rep.observe("Registration expiry", want, None, WARN, "standard")
        return
    days = (when - ctx.now).days
    if days < s.expiry_fail_days:
        rep.add("expiry", FAIL, f"expires in {days} days ({when.date()}); renew now", key="expiry-fail")
        status = FAIL
    elif days < s.expiry_warn_days:
        rep.add("expiry", WARN, f"expires in {days} days ({when.date()})", key="expiry-warn")
        status = WARN
    else:
        rep.add("expiry", OK, f"expires {when.date()} ({days} days)")
        status = OK
    rep.observe("Registration expiry", want, code(f"{when.date()} ({days} days)"), status, "standard")


def check_registry_updated(reg: Registration, state: dict, rep: Report) -> None:
    before, now = state.get("last_changed"), reg.last_changed
    if now:
        state["last_changed"] = now
    if before and now and before != now:
        rep.add("registry-updated", WARN, f"the registry record changed: last changed was {before}, now {now}. "
                f"Check this was you.", key=f"registry-updated:{now}")
    elif not before and now:
        rep.add("registry-updated", INFO, f"registry last changed {now} (first run, noted)")
    changed = bool(before and now and before != now)
    rep.observe("Registry last changed", code("unchanged since last run"), code(now) if now else None,
                WARN if changed else OK, "standard")


def check_dnssec(exp: Expected, reg: Optional[Registration], ctx: Context, rep: Report, no_rdap: str = "",
                 base: Optional[Baseline] = None) -> None:
    """DNSSEC is optional (ruled 2026-10-08) unless the entry says dnssec = "required".
    Off, and never seen on: shown as off, never a failure. On: remembered (in the learned
    baseline, so a relearn forgets it). Seen on and now gone: a failure, because removing DNSSEC
    is a step in taking a domain over. On but not validating: a failure, as it always was."""
    required = exp.dnssec == "required"
    seen = (base.learned.get("dnssec") if base else None) or {}
    since = f"on since {seen['at']}" if seen else ""
    # the DS record at the registry: True, False, or None when the registry can't say
    ds = None if (no_rdap or reg is None or reg.delegation_signed is None) else reg.delegation_signed is True
    want_reg, want_val = code("delegated"), code(f"validates at {' and '.join(doh.RESOLVERS)}")
    if no_rdap:
        rep.observe("DNSSEC at registry", want_reg, f"no RDAP service for .{no_rdap}", N_A, "standard")
    elif reg is None:
        rep.observe("DNSSEC at registry", want_reg, None, UNKNOWN, "standard")
    elif ds:
        rep.add("dnssec", OK, "registry shows DNSSEC delegated")
        rep.observe("DNSSEC at registry", want_reg, code("delegated"), OK, "standard")
    elif seen:
        rep.add("dnssec", FAIL, f"DNSSEC removed ({since}): the registry no longer has a DS record. "
                "If that was planned, relearn the domain.", key="dnssec-removed")
        rep.observe("DNSSEC at registry", want_reg, code("not delegated"), FAIL, since)
    elif required:
        rep.add("dnssec", FAIL, "DNSSEC is not delegated at the registry (no DS record)", key="dnssec-delegation")
        rep.observe("DNSSEC at registry", want_reg, code("not delegated"), FAIL, "pinned")
    else:
        rep.add("dnssec", INFO, "DNSSEC is off; that's allowed for this domain (optional)")
        rep.observe("DNSSEC at registry", want_reg, code("not delegated"), OFF, "optional")

    if ds is False and not required:              # unsigned: the resolvers can't validate, by design
        rep.observe("DNSSEC validation", want_val, code("not signed"), FAIL if seen else OFF,
                    since if seen else "optional")
        return
    validated, failed = [], []
    for r in doh.RESOLVERS:
        try:
            a = doh.query(ctx.fetch, r, exp.domain, "SOA")
            (validated if a.ad else failed).append(r)
        except FetchError:
            pass
    bits = ([f"validates at {', '.join(validated)}"] if validated else []) + ([f"fails at {', '.join(failed)}"] if failed else [])
    if failed and ds is None and not required and not validated:
        # the registry can't say whether a DS record exists, and nothing validates: either never
        # signed (fine) or signed once and now gone or broken (not fine)
        if seen:
            rep.add("dnssec", FAIL, f"DNSSEC removed or broken ({since}): it doesn't validate at "
                    f"{', '.join(failed)}", key="dnssec-removed")
            rep.observe("DNSSEC validation", want_val, code("; ".join(bits)), FAIL, since)
        else:
            rep.observe("DNSSEC validation", want_val, code("not signed"), OFF, "optional")
        return
    if failed:
        rep.add("dnssec", FAIL, f"DNSSEC doesn't validate at {', '.join(failed)}", key="dnssec-validation")
        rep.observe("DNSSEC validation", want_val, code("; ".join(bits)), FAIL, "standard")
    elif validated:
        rep.add("dnssec", OK, f"DNSSEC validates ({', '.join(validated)})")
        rep.observe("DNSSEC validation", want_val, code("; ".join(bits)), OK, "standard")
    else:
        rep.add("dnssec", WARN, "couldn't reach either resolver to test DNSSEC", key="dnssec-unreachable")
        rep.observe("DNSSEC validation", want_val, None, UNKNOWN, "standard")
    if base is not None and not seen and (ds or (ds is None and validated and not failed)):
        base.learn("dnssec", "on")                    # seen on: from now on, its loss alerts

def check_parked(exp: Expected, ctx: Context, rep: Report) -> None:
    d = exp.domain
    std = "parked standard"
    # Null MX at the apex: the domain receives no mail.
    mx = resolve(ctx, d, "MX", rep)
    if mx is not None:
        if mx == {"0 ."}:
            rep.add("null-mx", OK, "null MX at the apex")
        else:
            msg = f"expected only a null MX (0 .) at the apex, found {fmt(mx)}"
            stray = resolve(ctx, f"0.{d}", "MX", rep)
            if not mx and stray:
                msg += f". There is an MX at 0.{d}: the null MX was probably entered with '0' in the name field"
            rep.add("null-mx", FAIL, msg, key="null-mx")
    rep.observe("@ MX", code("0 ."), None if mx is None else codes(mx), OK if mx == {"0 ."} else FAIL, std)
    # SPF: nothing may send as this domain.
    txt = resolve(ctx, d, "TXT", rep)
    spf: List[str] = []
    if txt is not None:
        spf = [t for t in txt if t.lower().startswith("v=spf1")]
        if spf == ["v=spf1 -all"]:
            rep.add("spf", OK, "SPF is v=spf1 -all")
        else:
            rep.add("spf", FAIL, f"expected one SPF record 'v=spf1 -all', found {fmt(spf)}", key="spf")
    rep.observe("@ TXT (SPF)", code("v=spf1 -all"), None if txt is None else codes(spf),
                OK if spf == ["v=spf1 -all"] else FAIL, std)
    # DMARC: reject, for subdomains too, with strict alignment.
    dm = resolve(ctx, f"_dmarc.{d}", "TXT", rep)
    dmarc_ok = False
    if dm is not None:
        recs = [t for t in dm if t.lower().startswith("v=dmarc1")]
        if len(recs) != 1:
            rep.add("dmarc", FAIL, f"expected one DMARC record, found {len(recs)}", key="dmarc")
        else:
            t = tags(recs[0])
            wrong = [f"{k}={v}" for k, v in (("p", "reject"), ("sp", "reject"), ("adkim", "s"), ("aspf", "s"))
                     if t.get(k, "").lower() != v]
            if wrong:
                rep.add("dmarc", FAIL, f"DMARC needs {', '.join(wrong)}; record is '{recs[0]}'", key="dmarc")
            else:
                rep.add("dmarc", OK, "DMARC p=reject, sp=reject, strict alignment")
                dmarc_ok = True
    rep.observe("_dmarc TXT", code("v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s"),
                None if dm is None else codes(dm), OK if dmarc_ok else FAIL, std)
    # DKIM: a wildcard empty key revokes any selector.
    dk = resolve(ctx, f"{DKIM_PROBE}.{d}", "TXT", rep)
    dkim_ok = False
    if dk is not None:
        keys = [tags(t) for t in dk if "v=dkim1" in t.lower().replace(" ", "")]
        if keys and all(k.get("p", "x") == "" for k in keys):
            rep.add("dkim", OK, "wildcard DKIM key is empty")
            dkim_ok = True
        else:
            rep.add("dkim", FAIL, f"expected a wildcard empty DKIM key (*._domainkey: v=DKIM1; p=), "
                    f"a probe selector found {fmt(dk)}", key="dkim")
    rep.observe("DKIM probe", code("v=DKIM1; p="), None if dk is None else codes(dk), OK if dkim_ok else FAIL, std)
    # CAA: no certificate authority may issue.
    cs = resolve(ctx, d, "CAA", rep)
    caa_status = FAIL
    if cs is not None:
        parsed = {doh.caa(c) for c in cs}
        permits = sorted(doh.caa_text(c) for c in parsed if c[1] in ("issue", "issuewild") and c[2].strip() != ";")
        extras = sorted(doh.caa_text(c) for c in parsed if c != (0, "issue", ";") and doh.caa_text(c) not in permits)
        if (0, "issue", ";") not in parsed:
            rep.add("caa", FAIL, f"CAA doesn't forbid issuance: expected 0 issue \";\", found {fmt(cs)}", key="caa")
        elif permits:
            rep.add("caa", FAIL, f"CAA forbids issuance but also allows {', '.join(permits)}", key="caa-permits")
        else:
            rep.add("caa", OK, "CAA forbids issuance")
            caa_status = OK
        if extras:
            rep.add("caa", WARN, f"extra CAA entries, perhaps added by the DNS provider: {', '.join(extras)}",
                    key="caa-extras:" + "|".join(extras))
            if caa_status == OK:
                caa_status = WARN
    rep.observe("@ CAA", code('0 issue ";"'), None if cs is None else codes(cs), caa_status, std)


LEARNED_RECORDS = (("@", "MX"), ("@", "TXT"), ("@", "CAA"), ("_dmarc", "TXT"))   # what a live domain learns
STANDARD_OF = {("@", "MX"): "MX (standard)", ("@", "TXT"): "SPF (standard)", ("_dmarc", "TXT"): "DMARC (standard)",
               ("@", "CAA"): "CAA (standard)"}   # each learned record's row in the live standard


def check_live(exp: Expected, ctx: Context, base: Baseline, rep: Report,
               quiet: Optional[Set[Tuple[str, str]]] = None) -> None:
    """The records a live domain pins or learned, checked for change. quiet: records whose change
    the live standard has already reported, as part of a failure, so they aren't reported twice.
    A learned record that changed while its standard row still passes (ok or warn) is a warning:
    the change may well be the owner's. One whose standard fails, or can't be told, stays a failure."""
    pinned = {(fqdn(exp.domain, r.name), r.type) for r in exp.records}
    for r in exp.records:
        check_record(exp.domain, r.name, r.type, {doh.normalise(r.type, v) for v in r.values}, "pinned", ctx, rep,
                     quiet=quiet)
    standard = {f.name: f.status for f in rep.fields}
    for label, rtype in LEARNED_RECORDS:
        if (fqdn(exp.domain, label), rtype) in pinned:
            continue
        key = f"{label} {rtype}"
        want, basis = base.get(key, None)
        meets = standard.get(STANDARD_OF[(label, rtype)]) in (OK, WARN)
        check_record(exp.domain, label, rtype, None if want is None else set(want), basis, ctx, rep, base, quiet,
                     meets_standard=meets)


def check_record(domain: str, label: str, rtype: str, want: Optional[Set[str]], basis: str, ctx: Context,
                 rep: Report, base: Optional[Baseline] = None, quiet: Optional[Set[Tuple[str, str]]] = None,
                 meets_standard: bool = False) -> None:
    name, field_name = fqdn(domain, label), f"{label} {rtype}"
    got = resolve(ctx, name, rtype, rep)
    if got is None:
        rep.observe(field_name, codes(want) if want is not None else "", None, UNKNOWN, basis)
        return
    if want is None and base is not None:             # first sight: learn it, quietly
        basis = base.learn(field_name, sorted(got))
        rep.add("records", INFO, f"{name} {rtype} learned on first sight: {fmt(got)}; pin it in the config to confirm")
        rep.observe(field_name, "", codes(got), LEARNED, basis)
        return
    want = want or set()
    if got == want:
        rep.add("records", OK, f"{name} {rtype} as expected")
        rep.observe(field_name, codes(want), codes(got), OK, basis)
        return
    if basis == "pinned":
        missing, extra = want - got, got - want
        bits = []
        if missing:
            bits.append(f"missing {fmt(missing)}")
        if extra:
            bits.append(f"unexpected {fmt(extra)}")
        msg = f"{name} {rtype}: {'; '.join(bits)}"
    else:
        msg = f"{name} {rtype} {since(basis)}: learned {fmt(want)}, now {fmt(got)}"
        if meets_standard:                            # compliant: worth a look, not an alarm
            rep.add("records", WARN, f"{name} {rtype} {since(basis)}; relearn if this was you "
                    f"(learned {fmt(want)}, now {fmt(got)}; it still meets the standard)", key=f"records:{name}:{rtype}")
            rep.observe(field_name, codes(want), codes(got), WARN, basis)
            return
    if (name, rtype) not in (quiet or set()):         # else the live standard's failure already says so
        rep.add("records", FAIL, msg, key=f"records:{name}:{rtype}")
    rep.observe(field_name, codes(want), codes(got), FAIL, basis)


def check_certificates(exp: Expected, ctx: Context, state: dict, base: Baseline, rep: Report) -> None:
    if exp.profile == "parked":                       # parked: no certificates, unless the config says otherwise
        allowed, basis = (exp.cert_issuers, "pinned") if exp.cert_issuers else ([], "parked standard")
    else:
        allowed, basis = base.get("cert_issuers", exp.cert_issuers, given=exp.cert_issuers is not None)
    expected = f"issuers: {codes(allowed or [])}" if allowed is not None else ""
    if not ct_due(exp, state, ctx):
        carry(rep, state, expected, basis, f"due by run {next_turn(exp.domain, ctx)}")
        return
    certs, source, problems, waiting = None, "", [], False
    for name, read in CT_SOURCES:
        fetch = ctx.fetch
        if name == "Cert Spotter":
            if ctx.cert_spotter is None:              # a run that saves nothing mustn't spend the allowance
                problems.append("Cert Spotter: not asked on a seeded or dry run")
                waiting = True
                continue
            if ctx.cert_spotter.left() < certspotter.PER_READ:
                problems.append("Cert Spotter: this hour's keyless allowance is used up")
                waiting = True
                continue
            if not cert_spotter_turn(exp.domain, ctx):
                problems.append("Cert Spotter: this hour's keyless allowance is kept for domains waiting longer")
                waiting = True
                continue
            fetch = ctx.cert_spotter.fetcher(ctx.fetch)
        if name not in ctx.ct_down:
            try:
                certs, source = read(fetch, exp.domain), name
                break
            except FetchError as e:
                ctx.ct_down[name] = str(e)
        problems.append(ctx.ct_down[name])
    if certs is None and waiting:                     # not covered this run: try again next run, no miss counted
        state["ct_retry"] = True
        rep.add("certificates", INFO, f"certificates not checked this run ({'; '.join(problems)}); next run tries again")
        carry(rep, state, expected, basis, "next run", why="; ".join(problems))
        return
    if certs is None:
        state["ct_retry"] = True
        misses = int(state.get("ct_misses", 0)) + 1
        state["ct_misses"] = misses
        # the searches are often briefly down; only a second miss in a row is worth a warning
        level = WARN if misses >= 2 else INFO
        rep.add("certificates", level, f"certificate transparency search failed ({'; '.join(problems)}); "
                "will catch up next run", key="ct-unreachable")
        rep.observe("Certificates", f"issuers: {codes(allowed or [])}" if allowed is not None else "", None,
                    WARN if level == WARN else UNKNOWN, basis, outage=True)
        return
    state["ct_misses"] = 0
    state.pop("ct_retry", None)
    state["ct_read"] = ctx.now.isoformat(timespec="seconds")      # for Cert Spotter's order (see ct_order)
    state["ct_issuers"] = sorted(set(state.get("ct_issuers") or []) | {c.issuer for c in certs})   # for CAA
    rep.add("ct-source", INFO, f"certificate data from {source}" + (f" ({'; '.join(problems)})" if problems else ""))
    if allowed is None:                               # a live domain's issuers, learned from what's on record
        allowed = sorted({c.issuer for c in certs})
        basis = base.learn("cert_issuers", allowed)
        rep.add("certificates", INFO, f"certificate issuers learned on first sight: {fmt(allowed)}; "
                "pin them in the config to confirm")

    # Certificates are known by serial. "seen" holds every serial on record, "since" when the
    # watch began; a serial not seen before is new only if it was issued after that.
    seen: Dict[str, str] = dict(state.get("ct_seen") or {})       # serial -> not_after
    began = parse_time(state.get("ct_since", ""))
    if began is None and "ct_max_id" in state:                     # left by 0.2.0, which kept crt.sh ids
        began = parse_time(state.get("last_run", "")) or ctx.now
        if source == "crt.sh":
            seen.update({c.serial: c.not_after for c in certs if 0 < c.crtsh_id <= int(state["ct_max_id"])})
    state.pop("ct_max_id", None)
    first = began is None
    new: List[ct.Cert] = []
    older = 0
    for c in certs:
        if c.serial in seen:
            continue
        issued = parse_time(c.not_before)
        if not first:
            if issued is not None and issued < began - CT_PREDATING:
                older += 1
            else:
                new.append(c)
        seen[c.serial] = c.not_after
    state["ct_seen"] = {s: t for s, t in sorted(seen.items()) if (parse_time(t) or ctx.now) > ctx.now}
    state["ct_since"] = (began or ctx.now).isoformat(timespec="seconds")

    unexpected = False
    if first:
        rep.add("certificates", INFO, f"{len(certs)} unexpired certificate(s) on record (first run, noted)")
    else:
        if older:
            rep.add("certificates", INFO, f"{older} certificate(s) issued before the watch began seen for the first time "
                    f"(from {source}); recorded, not flagged")
        wanted = [i.lower() for i in allowed]
        for c in new:
            ok = issuer_expected(c, allowed) if wanted else False
            if ok:
                rep.add("certificates", INFO, f"new certificate from {c.issuer} for {c.names} (serial {c.serial})")
            else:
                unexpected = True
                rep.add("certificates", FAIL, f"new certificate from an unexpected issuer, {c.issuer}, for {c.names} "
                        f"({c.link})", key=f"ct:{c.serial}")
        if not new:
            rep.add("certificates", OK, "no new certificates")
    found = [f"{len(state['ct_seen'])} on record"]
    if certs:
        newest = max(certs, key=lambda c: c.not_before)
        found += [f"issuers {codes({c.issuer for c in certs})}", f"newest {newest.not_before[:10]} ({code(newest.issuer)})"]
    found.append(f"from {source}")
    status = FAIL if unexpected else (LEARNED if basis == FIRST_SIGHT else OK)
    rep.observe("Certificates", f"issuers: {codes(allowed)}", " · ".join(found), status, basis)


def ct_slot(domain: str) -> int:
    return int(hashlib.sha256(domain.encode()).hexdigest(), 16) % CT_ROTA


def ct_due(exp: Expected, state: dict, ctx: Context) -> bool:
    """Live domains every run; parked ones every run too unless there are more than CT_ROTA of
    them, in which case each takes its turn once in CT_ROTA runs, plus the run after any miss."""
    if exp.profile == "live" or not ctx.rota or state.get("ct_retry"):
        return True
    return ct_slot(exp.domain) == ctx.run_number % CT_ROTA


def next_turn(domain: str, ctx: Context) -> int:
    """The run number (counting from 1, as the dashboard does) of the domain's next turn."""
    return ctx.run_number + (ct_slot(domain) - ctx.run_number) % CT_ROTA + 1


CLOUDFLARE_NS = ".ns.cloudflare.com"


def on_cloudflare(exp: Expected, state: dict) -> bool:
    """Whether the domain's nameservers (pinned, else learned) are all Cloudflare's. Cloudflare's
    own Certificate Transparency Monitoring can cover those, so they wait last for Cert Spotter."""
    ns = exp.nameservers or ((state.get("learned") or {}).get("nameservers") or {}).get("value") or []
    return bool(ns) and all(n.lower().rstrip(".").endswith(CLOUDFLARE_NS) for n in ns)


def last_read(state: dict) -> str:
    """When the domain's certificates were last read: a time (ct_read), or a date for state from
    before 0.9.0 (the Certificates field's last sighting); "" when they never have been."""
    return state.get("ct_read") or ((state.get("observed") or {}).get("Certificates") or {}).get("at", "")


def ct_order(domains: List[Expected], ctx: Context) -> List[str]:
    """The domains due for certificates this run, in the order Cert Spotter's allowance goes to
    them when it can't cover them all: never read first, then longest since the last good read,
    with domains on Cloudflare's nameservers after every other."""
    due = [(e, ctx.prev.get(e.domain, {})) for e in domains if e.profile in ("parked", "live")]
    due = [(e, s) for e, s in due if ct_due(e, s, ctx)]
    due.sort(key=lambda x: (on_cloudflare(*x), bool(last_read(x[1])), last_read(x[1]), x[0].domain))
    return [e.domain for e, _ in due]


def cert_spotter_turn(domain: str, ctx: Context) -> bool:
    """Whether Cert Spotter's allowance reaches this domain: its place among the domains still to
    come (in ct_order) is within the whole reads left. So a domain later in the config that has
    waited longer keeps its read. A domain not in the order (none was set) may always ask."""
    if domain not in ctx.ct_order or ctx.cert_spotter is None:
        return True
    waiting = [d for d in ctx.ct_order if d == domain or d not in ctx.ct_done]
    return waiting.index(domain) < ctx.cert_spotter.left() // certspotter.PER_READ


def carry(rep: Report, state: dict, expected: str, basis: str, due: str, why: str = "") -> None:
    """A Certificates field for a run that didn't check them: the last result, with its date. why:
    the sources couldn't be read this run, which marks the field as an outage (see model.Field)."""
    last = (state.get("observed") or {}).get("Certificates")
    note = f" · not checked this run: {why}" if why else ""
    if last:
        rep.observe("Certificates", expected, f"{last['found']} · last checked {last['at']}{note}",
                    last.get("status", OK), basis, as_of=last["at"], outage=bool(why))
    else:
        rep.observe("Certificates", expected, f"not checked yet; {due}{note}", UNKNOWN, basis, as_of="never",
                    outage=bool(why))


# ── certificate authorities, by the names CAA and the logs use ─────────────

# CAA names a CA by domain; certificate logs name it by organisation, and not always the same
# one (crt.sh says "SSL Corporation" where Cert Spotter says "SSL.com"). Both map to one key.
CAA_FAMILIES = {"letsencrypt.org": "letsencrypt", "pki.goog": "google", "ssl.com": "sslcom",
                "sectigo.com": "sectigo", "comodoca.com": "sectigo", "digicert.com": "digicert",
                "amazon.com": "amazon", "amazontrust.com": "amazon", "awstrust.com": "amazon",
                "globalsign.com": "globalsign"}
ORG_FAMILIES = (("let's encrypt", "letsencrypt"), ("isrg", "letsencrypt"), ("google trust", "google"),
                ("ssl.com", "sslcom"), ("ssl corporation", "sslcom"), ("sectigo", "sectigo"),
                ("comodo", "sectigo"), ("digicert", "digicert"), ("amazon", "amazon"), ("globalsign", "globalsign"))


def org_family(name: str) -> str:
    n = name.lower()
    return next((fam for words, fam in ORG_FAMILIES if words in n), n.strip())


def caa_family(value: str) -> str:
    """The CA a CAA issue value names: "letsencrypt.org; accounturi=..." is Let's Encrypt."""
    dom = value.split(";", 1)[0].strip().lower().rstrip(".")
    return CAA_FAMILIES.get(dom, dom)


def issuer_expected(c: ct.Cert, allowed: List[str]) -> bool:
    if any(a.lower() in c.issuer.lower() or a.lower() in c.issuer_name.lower() for a in allowed):
        return True
    fams = {org_family(a) for a in allowed}
    return org_family(c.issuer) in fams or org_family(c.issuer_name) in fams


# ── the live standards ─────────────────────────────────────────────────────

LIVE_MAIL, LIVE_NO_MAIL = "live mail standard", "live no-mail standard"


def check_live_standard(exp: Expected, ctx: Context, base: Baseline, rep: Report) -> Tuple[Optional[bool], Set[Tuple[str, str]]]:
    """A live domain's mail class (pinned, or learned from whether it has a real MX), then the
    standard for that class: without mail, parked's rules for mail; with mail, a floor. Returns
    the class (None when its MX couldn't be seen) and the records whose standard failed because
    they changed, so the learned-record check doesn't report the same change again."""
    d, quiet = exp.domain, set()
    mx = resolve(ctx, d, "MX", rep)
    real = None if mx is None else bool(mx) and mx != {"0 ."}
    mail, basis = base.get("mail", exp.mail, given=exp.mail is not None)
    if mail is None:
        if real is None:
            rep.observe("Mail", "", None, UNKNOWN)
            return None, quiet
        mail, basis = real, base.learn("mail", real)
        rep.add("mail", INFO, f"mail learned on first sight: {'yes' if real else 'no'}, from its MX; "
                "pin mail = true or false in the config to confirm")
    seen = None if mx is None else (f"yes: {fmt(mx)}" if real else "no: null MX" if mx == {"0 ."} else "no: no MX")
    rep.observe("Mail", "" if basis == FIRST_SIGHT else code("yes" if mail else "no"),
                code(seen) if seen else None, LEARNED if basis == FIRST_SIGHT else OK, basis)
    std = LIVE_MAIL if mail else LIVE_NO_MAIL

    def fail(label: str, rtype: str, got: Optional[Set[str]], check: str, key: str, msg: str) -> None:
        note = changed_note(exp, base, label, rtype, got)
        if note:
            quiet.add((fqdn(d, label), rtype))
        rep.add(check, FAIL, msg + note, key=key)

    # MX
    if mx is not None:
        if mail and not real:
            fail("@", "MX", mx, "mx", "mx", f"mail is expected, but there's no real MX at the apex (found {fmt(mx)})")
        elif not mail and mx != {"0 ."}:
            fail("@", "MX", mx, "null-mx", "null-mx", f"expected only a null MX (0 .) at the apex, found {fmt(mx)}")
        ok = (real if mail else mx == {"0 ."})
        rep.observe("MX (standard)", code("a real mail server" if mail else "0 ."), codes(mx), OK if ok else FAIL, std)
    else:
        rep.observe("MX (standard)", code("a real mail server" if mail else "0 ."), None, UNKNOWN, std)
    # SPF
    txt = resolve(ctx, d, "TXT", rep)
    want_spf = code("one SPF record, not +all or ?all" if mail else "v=spf1 -all")
    if txt is not None:
        spf = [t for t in txt if t.lower().startswith("v=spf1")]
        if not mail:
            ok = spf == ["v=spf1 -all"]
            if not ok:
                fail("@", "TXT", txt, "spf", "spf", f"expected one SPF record 'v=spf1 -all', found {fmt(spf)}")
        elif len(spf) != 1:
            ok = False
            fail("@", "TXT", txt, "spf", "spf", f"expected exactly one SPF record, found {len(spf)}: {fmt(spf)}")
        else:
            loose = [t for t in spf[0].lower().split()[1:] if t in ("+all", "?all", "all")]
            ok = not loose
            if loose:
                fail("@", "TXT", txt, "spf", "spf", f"SPF ends in {loose[0]}, which lets anyone send as this domain: "
                     f"'{spf[0]}'")
        rep.observe("SPF (standard)", want_spf, codes(spf), OK if ok else FAIL, std)
    else:
        rep.observe("SPF (standard)", want_spf, None, UNKNOWN, std)
    # DMARC
    dm = resolve(ctx, f"_dmarc.{d}", "TXT", rep)
    want_dm = code("p=quarantine or p=reject" if mail else "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s")
    if dm is not None:
        recs = [t for t in dm if t.lower().startswith("v=dmarc1")]
        status = OK
        if len(recs) != 1:
            status = FAIL
            fail("_dmarc", "TXT", dm, "dmarc", "dmarc", "no DMARC record" if not recs else
                 f"expected one DMARC record, found {len(recs)}")
        elif not mail:
            t = tags(recs[0])
            wrong = [f"{k}={v}" for k, v in (("p", "reject"), ("sp", "reject"), ("adkim", "s"), ("aspf", "s"))
                     if t.get(k, "").lower() != v]
            if wrong:
                status = FAIL
                fail("_dmarc", "TXT", dm, "dmarc", "dmarc", f"DMARC needs {', '.join(wrong)}; record is '{recs[0]}'")
        else:
            p = tags(recs[0]).get("p", "").lower()
            if p == "none":
                status = WARN
                rep.add("dmarc", WARN, f"DMARC p=none only reports; p=quarantine or p=reject protects: '{recs[0]}'",
                        key="dmarc-none")
            elif p not in ("quarantine", "reject"):
                status = FAIL
                fail("_dmarc", "TXT", dm, "dmarc", "dmarc", f"DMARC needs p=quarantine or p=reject; record is '{recs[0]}'")
        rep.observe("DMARC (standard)", want_dm, codes(recs), status, std)
    else:
        rep.observe("DMARC (standard)", want_dm, None, UNKNOWN, std)
    # DKIM: only without mail, where a wildcard empty key revokes any selector
    if not mail:
        dk = resolve(ctx, f"{DKIM_PROBE}.{d}", "TXT", rep)
        if dk is not None:
            keys = [tags(t) for t in dk if "v=dkim1" in t.lower().replace(" ", "")]
            ok = bool(keys) and all(k.get("p", "x") == "" for k in keys)
            if not ok:
                rep.add("dkim", FAIL, f"expected a wildcard empty DKIM key (*._domainkey: v=DKIM1; p=), "
                        f"a probe selector found {fmt(dk)}", key="dkim")
            rep.observe("DKIM (standard)", code("v=DKIM1; p="), codes(dk), OK if ok else FAIL, std)
        else:
            rep.observe("DKIM (standard)", code("v=DKIM1; p="), None, UNKNOWN, std)
    return mail, quiet


def expected_issuers(exp: Expected, base: Baseline, state: dict) -> Optional[List[str]]:
    """For CAA: the pinned issuers; else the learned ones plus every issuer of a certificate on
    record. None while the certificates have never been read, so nothing is known yet."""
    if exp.cert_issuers is not None:
        return list(exp.cert_issuers)
    learned = (base.learned.get("cert_issuers") or {}).get("value")
    if learned is None and not state.get("ct_since"):
        return None
    return sorted(set(learned or []) | set(state.get("ct_issuers") or []))


def check_caa_standard(exp: Expected, ctx: Context, base: Baseline, state: dict, rep: Report,
                       mail: bool) -> Set[Tuple[str, str]]:
    """CAA must say which CAs may issue, and name none beyond the expected issuers. Without one:
    a failure for a domain without mail, a warning for one with it. Broader: a failure."""
    d, quiet = exp.domain, set()
    std = LIVE_MAIL if mail else LIVE_NO_MAIL
    allowed = expected_issuers(exp, base, state)
    want = code(f"only {fmt(allowed)}" if allowed else '0 issue ";"') if allowed is not None else ""
    cs = resolve(ctx, d, "CAA", rep)
    if cs is None:
        rep.observe("CAA (standard)", want, None, UNKNOWN, std)
        return quiet
    if allowed is None:
        rep.observe("CAA (standard)", "", codes(cs) + " · expected issuers not known yet: the certificates "
                    "haven't been read", UNKNOWN, std)
        return quiet
    parsed = {doh.caa(c) for c in cs}
    values = [v for _, tag, v in parsed if tag in ("issue", "issuewild")]
    if not values:
        msg = "no CAA record says which certificate authorities may issue for this domain"
        if mail:
            rep.add("caa", WARN, msg, key="caa-missing")
        else:
            note = changed_note(exp, base, "@", "CAA", cs)
            if note:
                quiet.add((d, "CAA"))
            rep.add("caa", FAIL, msg + note, key="caa-missing")
        rep.observe("CAA (standard)", want, codes(cs), WARN if mail else FAIL, std)
        return quiet
    fams = {org_family(a) for a in allowed}
    beyond = sorted({v.split(";", 1)[0].strip() for v in values
                     if v.split(";", 1)[0].strip() and caa_family(v) not in fams})
    if beyond:
        note = changed_note(exp, base, "@", "CAA", cs)
        if note:
            quiet.add((d, "CAA"))
        rep.add("caa", FAIL, f"CAA allows {', '.join(beyond)}, beyond the expected issuers "
                f"({fmt(allowed) if allowed else 'none'})" + note, key="caa-broader")
    rep.observe("CAA (standard)", want, codes(cs), FAIL if beyond else OK, std)
    return quiet


def changed_note(exp: Expected, base: Baseline, label: str, rtype: str, got: Optional[Set[str]]) -> str:
    """" (changed since learned on <date>)" when a record that broke the standard also changed
    from what was learned (or " (differs from the config)" for a pinned one); else ""."""
    if got is None:
        return ""
    name = fqdn(exp.domain, label)
    pinned = next((r for r in exp.records if fqdn(exp.domain, r.name) == name and r.type == rtype), None)
    if pinned:
        return " (differs from the config)" if {doh.normalise(rtype, v) for v in pinned.values} != got else ""
    learned = base.learned.get(f"{label} {rtype}")
    if not learned:
        return ""
    return f" (changed since learned on {learned['at']})" if set(learned["value"]) != got else ""
