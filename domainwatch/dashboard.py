"""DASHBOARD.md: one view of every watched domain, rewritten after every run that saves state.
Domains near expiry first, then live domains, then parked ones, then registration-only ones,
each as a summary table, one row per domain, worst first (expiry failures before any other), and
under it each of those domains' fields in a <details> section, open for live domains and
collapsed for the others: what was expected (and why: pinned in the config, a standard, or
learned on first sight), what this run found, and the status. A warning or failure that no
field's row shows (a source that didn't answer, say) gets a row of its own, so the counts in a
summary are counts of rows a reader can find (see rows), and a domain's dot and its place in
its table follow those same rows (see worst). GitHub strips colour styling, so a
status is an emoji dot with its word beside it, for screen readers and for search. Every value
from outside arrives already made safe by model.code(), so nothing a DNS record or a registry
says can turn into a link, an image or a broken table here."""
from __future__ import annotations

import datetime as dt
import os
import re
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import __version__
from .config import Config
from .model import FAIL, FIRST_SIGHT, LEARNED, N_A, OFF, OK, UNKNOWN, WARN, Field, Finding, Report, code, redact

FIRST = ("Registrar", "Nameservers, registry", "Nameservers, DNS", "Transfer lock", "Registration expiry",
         "Registry last changed", "DNSSEC at registry", "DNSSEC validation")   # then the records, then certificates
# GitHub lets a table shrink to the page by wrapping its cells, but a code span only wraps at
# spaces, so the longest unbroken value in a column sets how narrow the table can get. Values
# with no spaces that are longer than this show their ends with "…" between, and the domain's
# full values are listed under its table. Values with spaces wrap, so they are left whole.
LONG = 40
DOT = {OK: "🟢", FAIL: "🔴", WARN: "🟡", UNKNOWN: "⚪", LEARNED: "🔵", N_A: "➖", OFF: "➖"}
LEGEND_TITLE = "How to read this"
LEGEND = ("🔴 fail", "🟡 warn", "🟢 ok",
          "🔵 learned (recorded on first sight and not yet confirmed: pin the value in the config to confirm it)",
          "⚪ unknown (not seen this run; never shown as ok)",
          "➖ n/a (doesn't apply: the domain's TLD has no RDAP service, so its registry fields and expiry "
          "aren't watched)",
          "➖ off (optional) (DNSSEC isn't used and isn't required; removing it once it was on is a failure)",
          "A Certificates row that is unknown or learned only because the certificate logs couldn't be read "
          "this run doesn't hold the domain's dot off green.")
COLUMNS = ("**DNSSEC** column: 🟢 on (delegated and validating) · ➖ off (not delegated; optional) · 🔴 broken "
           "(removed after being seen on, or not validating) · ⚪ unknown (the sources couldn't be read).",
           "**Certs** column: the Certificates row's own status, as in the domain's details "
           "(live and parked only; a registration domain's certificates aren't checked).")

# Which field's row shows a check's warning or failure, the live standard's row before the
# record's own. A check not named here (a DNS or registry lookup that got no answer, the watch's
# own error, any check added later) has no field, so its findings get rows of their own.
OWNERS = {"registrar": ("Registrar",), "transfer-lock": ("Transfer lock",), "expiry": ("Registration expiry",),
          "registry-updated": ("Registry last changed",), "dnssec": ("DNSSEC at registry", "DNSSEC validation"),
          "mx": ("MX (standard)",), "null-mx": ("MX (standard)", "@ MX"), "spf": ("SPF (standard)", "@ TXT (SPF)"),
          "dmarc": ("DMARC (standard)", "_dmarc TXT"), "dkim": ("DKIM (standard)", "DKIM probe"),
          "caa": ("CAA (standard)", "@ CAA"), "certificates": ("Certificates",)}
NS_OWNERS = {"nameservers-registry": ("Nameservers, registry",), "nameservers-dns": ("Nameservers, DNS",)}
RESOLVERS = "an answer from at least one of the two public DNS resolvers"


def render(cfg: Config, reports: List[Report], issues: Optional[Dict[str, Tuple[int, str]]],
           now: dt.datetime, note: str = "", issue_prefix: str = "#", digests: Optional[List[tuple]] = None) -> str:
    by_domain = {r.subject: r for r in reports}
    when = f"{now:%Y-%m-%d %H:%M} UTC"
    opened = " · ".join(f"[{label} #{n}]({url})" if url.startswith("https://") else f"{label} #{n}"
                        for label, n, url in (digests or []))
    # the header: a sentence or two for the run, the open digests on a line, the legend folded away
    parts = ["# domain-watch dashboard",
             f"Written by domain-watch {__version__} at {when}, from public data only.{' ' + note if note else ''}"]
    if opened:
        parts.append(f"Open digests: {opened}")
    parts.append("\n".join(["<details>", f"<summary>{LEGEND_TITLE}</summary>", ""] + [f"- {line}" for line in LEGEND]
                           + ["", "</details>"]))
    soon = expiring(cfg, by_domain)
    if soon:                                           # the first thing to see, when there is anything
        rows = ["## Expiring soon " + f"({len(soon)})", "",
                "| Status | Domain | Profile | Expires | Days left | Issue |", "|---|---|---|---|---|---|"]
        rows += [f"| {status_cell(st)} | [{r.subject}](#{anchor(r.subject)}) | {profile} | {date} | {days} | "
                 f"{issue_link(issues, r.subject, issue_prefix)} |" for r, profile, date, days, st in soon]
        parts.append("\n".join(rows))
    groups = []
    for profile, heading in (("live", "Live"), ("parked", "Parked"), ("registration", "Registration only")):
        reps = sorted((by_domain.get(e.domain) or Report(e.domain) for e in cfg.domains if e.profile == profile),
                      key=lambda r: (rank(r), r.subject))
        if reps:                                       # a profile with no domains gets no table
            groups.append((heading, profile, reps))
    # every summary table first, then the details, live (open) before the others (collapsed)
    parts += [table(heading, profile, reps, issues, issue_prefix) for heading, profile, reps in groups]
    if groups:                                         # what the two summary columns mean, under the tables
        parts.append("\n".join(f"{line}<br>" if i < len(COLUMNS) - 1 else line for i, line in enumerate(COLUMNS)))
    for heading, profile, reps in groups:
        parts.append(f"## {heading} details\n\n" + "\n\n".join(
            section(r.subject, profile, r, issue_link(issues, r.subject, issue_prefix), when) for r in reps))
    return "\n\n".join(parts) + "\n"


def table(heading: str, profile: str, reps: List[Report], issues: Optional[Dict[str, Tuple[int, str]]],
          issue_prefix: str = "#") -> str:
    live, certs = profile == "live", profile != "registration"
    rows = [f"## {heading} ({len(reps)})", "",
            "| Status | Domain |" + (" Mail |" if live else "") + " DNSSEC |" + (" Certs |" if certs else "")
            + " Fail | Warn | Days to expiry | Issue |",
            "|---|---|" + ("---|" if live else "") + "---|" + ("---|" if certs else "") + "---|---|---|---|"]
    for rep in reps:
        d = rep.subject
        rows.append(f"| {status_cell(worst(rep))} | [{d}](#{anchor(d)}) |" + (f" {mail_cell(rep)} |" if live else "")
                    + f" {dnssec_cell(rep)} |" + (f" {certs_cell(rep)} |" if certs else "")
                    + f" {count(rep, FAIL)} | {count(rep, WARN)} | {days_to_expiry(rep)} | "
                    f"{issue_link(issues, d, issue_prefix)} |")
    return "\n".join(rows)


def dnssec_cell(rep: Report) -> str:
    """From the two DNSSEC rows: broken when either fails (removed after being seen on, or not
    validating); otherwise what validation says, on or off; unknown when it couldn't be told."""
    rows = {f.name: f.status for f in rep.fields if f.name in ("DNSSEC at registry", "DNSSEC validation")}
    if FAIL in rows.values():
        return "🔴 broken"
    return {OK: "🟢 on", OFF: "➖ off"}.get(rows.get("DNSSEC validation", ""), "⚪ unknown")


def certs_cell(rep: Report) -> str:
    """The Certificates row's own status, dot and word; unknown when the domain has no such row."""
    f = next((f for f in rep.fields if f.name == "Certificates"), None)
    return status_cell(f.status if f is not None and f.status in DOT else UNKNOWN)


def mail_cell(rep: Report) -> str:
    """yes or no, from the Mail field, with "(learned)" unless the config pins it."""
    f = next((f for f in rep.fields if f.name == "Mail"), None)
    if f is None or (f.found is None and not f.expected):
        return "unknown"
    says = (f.expected or f.found or "").strip("`")
    answer = "yes" if says.startswith("yes") else "no" if says.startswith("no") else "unknown"
    return answer if f.basis == "pinned" else f"{answer} (learned)"


def rank(rep: Report) -> int:
    """Expiry failures first, then other failures, then warnings, then the rest: by the rows
    shown for the domain, as its dot is (see worst), so a table's order agrees with its dots."""
    if any(f.check == "expiry" for f in rep.of(FAIL)) or any(
            f.name == "Registration expiry" and f.status == FAIL for f in rep.fields):
        return 0
    return {FAIL: 1, WARN: 2}.get(worst(rep), 3)


def expiring(cfg: Config, by_domain: Dict[str, Report]) -> List[Tuple[Report, str, str, int, str]]:
    """Every domain whose registration ends inside the warning threshold, soonest first, as
    (report, profile, date, days left, status). Read from the Registration expiry field, which
    check_expiry writes as "<date> (<n> days)" and marks warn or fail inside the thresholds."""
    out = []
    for e in cfg.domains:
        rep = by_domain.get(e.domain)
        near = expiry_of(rep) if rep else None
        if near:
            out.append((rep, e.profile) + near)
    return sorted(out, key=lambda x: (x[3], x[0].subject))


def expiry_of(rep: Report) -> Optional[Tuple[str, int, str]]:
    """(date, days left, status) when the domain's registration ends inside the warning threshold."""
    f = next((f for f in rep.fields if f.name == "Registration expiry"), None)
    m = re.search(r"(\d{4}-\d\d-\d\d) \((-?\d+) days\)", f.found or "") if f else None
    return (m.group(1), int(m.group(2)), f.status) if m and f.status in (WARN, FAIL) else None


def worst(rep: Report) -> str:
    """The domain's dot: the worst status among the rows shown for it (see rows). Any row that
    says fail, else any that says warn, else any field unseen, else any learned. So the dot is
    red whenever the Fail count beside it isn't 0, whether the failure was found this run or is
    a Certificates row carried from an earlier one. A Certificates field that is unknown or
    learned only because the logs couldn't be read this run doesn't count: the owner can't fix
    an outage. Every other row counts."""
    shown = [f.status for f in rows(rep)]
    for status in (FAIL, WARN):
        if status in shown:
            return status
    counted = [f for f in rep.fields if not (f.name == "Certificates" and f.outage)]
    for status in (UNKNOWN, LEARNED):
        if any(f.status == status for f in counted):
            return status
    return OK if rep.fields else UNKNOWN


def days_to_expiry(rep: Report) -> str:
    """From the Registration expiry field, which check_expiry writes as "<date> (<n> days)"."""
    m = re.search(r"\((-?\d+) days\)", field_found(rep, "Registration expiry"))
    return m.group(1) if m else "unknown"


def section(domain: str, profile: str, rep: Report, link: str, when: str) -> str:
    lines = [f'<a name="{anchor(domain)}"></a>', "<details open>" if profile == "live" else "<details>",
             f"<summary>{DOT[worst(rep)]} <b>{domain}</b> · {profile} · {summary(rep)}</summary>", "",
             f"Open issue: {link} · registration expires {field_found(rep, 'Registration expiry')} · "
             f"last checked {when}", ""]
    skipped = any(f.check == "deadline" for f in rep.findings)
    if any(f.check == "watch" for f in rep.findings):
        lines += ["The watch hit an unexpected error checking this domain this run (see the run log), "
                  "so none of its fields are shown.", ""]
    elif skipped:
        lines.append("Not checked this run: the run reached its time limit. The next run checks it.")
    if not skipped:
        full: Dict[str, List[str]] = {}            # a long value, in full -> where it appears
        lines += ["| Field | Status | Expected | Found |", "|---|---|---|---|"]
        for f in rows(rep):
            lines.append(f"| {f.name} | {status_cell(f.status)} | {shorten(expected_cell(f), full, f'{f.name}, expected')} | "
                         f"{shorten(found_cell(f), full, f'{f.name}, found')} |")
        if full:
            lines += ["", "<details>", "<summary>Full values</summary>", ""]
            lines += [f"- {'; '.join(places)}: {span}" for span, places in full.items()]
            lines += ["", "</details>"]
    lines += ["", "</details>"]
    return "\n".join(lines)


def shorten(cell: str, full: Dict[str, List[str]], where: str) -> str:
    """Every code span in the cell longer than LONG characters becomes its first and last
    characters with "…" between; the whole span is recorded in full with where it was. Cells
    come from model.code(), whose spans hold no backtick and write "|" as "\\|"."""
    def cut(m: "re.Match[str]") -> str:
        value = m.group(1).replace("\\|", "|")
        if len(value) <= LONG or " " in value:
            return m.group(0)
        full.setdefault(m.group(0), []).append(where)
        head, tail = LONG // 2, LONG - LONG // 2 - 1
        return "`" + (value[:head] + "…" + value[-tail:]).replace("|", "\\|") + "`"
    return re.sub(r"`([^`]*)`", cut, cell)


def ordered(fields: List[Field]) -> List[Field]:
    rank = {name: i for i, name in enumerate(FIRST)}
    return sorted(fields, key=lambda f: (rank.get(f.name, len(FIRST)), f.name == "Certificates"))


def rows(rep: Report) -> List[Field]:
    """Every row of a domain's details: first a row for each warning or failure that no field's
    row shows, then the fields in order. A field's row shows one finding of its own check when
    the row's status is the finding's level. So a lookup that got no answer, a second finding on
    one field, and a warning on a field whose row says fail each get a row, named for what
    happened. A check this function doesn't know gets a row too: the mistake to avoid is a count
    with nothing to point at. Nothing here is saved or alerted on: rep.fields is left as it is."""
    fields, taken, extra = ordered(rep.fields), set(), []
    for f in rep.of(FAIL, WARN):
        names = owners(f, rep.subject)
        row = next((x for n in names for x in fields if x.name == n and x.status == f.level and id(x) not in taken), None)
        if row is not None:
            taken.add(id(row))
        else:
            extra.append(unseen(f, next((x.name for n in names for x in fields if x.name == n), "")))
    return extra + fields


def owners(f: Finding, domain: str) -> Tuple[str, ...]:
    """The names of the fields whose row can show this finding, likeliest first."""
    if f.check == "nameservers":
        return NS_OWNERS.get(f.key, ())
    if f.check == "records":                           # key: records:<full name>:<type>, field: "<label> <type>"
        name, _, rtype = f.key[len("records:"):].rpartition(":")
        labels = [name] + (["@", ""] if name == domain else [name[:-len(domain) - 1]] if name.endswith("." + domain) else [])
        return tuple(f"{label} {rtype}" for label in labels)
    return OWNERS.get(f.check, ())


def unseen(f: Finding, field: str) -> Field:
    """The row for a warning or failure no field's row shows. field: the field it belongs to, if
    any. What was found is the finding's own sentence, made safe as every outside value is."""
    kind, _, rest = f.key.partition(":")
    what = code(rest.replace(":", " "))                # for a DNS lookup: the name and the record type
    if kind == "registry-unreachable":
        name, want = "Registry did not answer", "an answer from the domain's registry (its RDAP service)"
    elif kind == "dns-unreachable":
        name, want = f"DNS did not answer: {what}", RESOLVERS
    elif kind == "dns-disagree":
        name, want = f"DNS resolvers disagree: {what}", "the same answer from both public DNS resolvers"
    elif kind == "dnssec-unreachable":
        name, want = "DNSSEC test did not answer", RESOLVERS
    elif f.check == "watch":
        name, want = "The watch's own error", "every check to run"
    else:
        name = f"{field}: another finding" if field else f"Other finding: {code(f.check)}"
        want = "no failure" if f.level == FAIL else "no warning"
    return Field(name, want, code(redact(f.message)), f.level)


def count(rep: Report, status: str) -> int:
    """How many rows of the domain's details have this status: the number its summaries give."""
    return sum(1 for f in rows(rep) if f.status == status)


def expected_cell(f: Field) -> str:
    if f.basis == FIRST_SIGHT:
        return "learned on first sight"
    if f.basis.startswith("learned "):
        why = f"{f.basis}, not confirmed"
    else:
        why = f.basis
    if not f.expected:
        return f"unknown ({why})" if why else "unknown"
    return f"{f.expected} ({why})" if why else f.expected


def found_cell(f: Field) -> str:
    if f.found is not None:
        return f.found
    return f"unknown (last seen {f.last_seen})" if f.last_seen else "unknown"


def status_cell(status: str) -> str:
    return f"{DOT[status]} {status}"


def field_found(rep: Report, name: str) -> str:
    f = next((f for f in rep.fields if f.name == name), None)
    return f.found if f is not None and f.found is not None else "unknown"


def summary(rep: Report) -> str:
    if any(f.check == "watch" for f in rep.findings):
        return "error"
    bits = [f"{count(rep, FAIL)} fail", f"{count(rep, WARN)} warn"]
    for status in (LEARNED, UNKNOWN):
        n = sum(1 for f in rep.fields if f.status == status)
        if n:
            bits.append(f"{n} {status}")
    return ", ".join(bits)


def issue_link(issues: Optional[Dict[str, Tuple[int, str]]], domain: str, prefix: str = "#") -> str:
    if issues is None:
        return "unknown"
    if domain not in issues:
        return "none"
    n, url = issues[domain][:2]
    prefix = issues[domain][2] if len(issues[domain]) > 2 else prefix   # a digest says which one
    return f"[{prefix}{n}]({url})" if url.startswith("https://") else f"{prefix}{n}"


def anchor(domain: str) -> str:
    """The anchor for a domain's section: lower case, dots dropped. Domain names are validated
    by config.DOMAIN_RE, so what's left is letters, digits and hyphens, safe in an attribute."""
    return domain.lower().replace(".", "")


def write(path: str, text: str) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".dashboard-", dir=str(p.parent))
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, p)
