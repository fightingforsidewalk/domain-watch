"""How findings go out. GitHub issues are the default for a repository-hosted watch, either one
issue per domain ("github") or one digest issue for the whole portfolio ("digest"); log, SNS
and SES are the others.

Issues look after themselves. One closes after two runs in a row with no failure and no warning
(in the digest, a domain leaves the list, and the digest closes once nothing is listed). One
closed by hand while its domain still fails is reopened. A failure after a real fix opens a new
issue that links the old. What the watch remembers to do this (issue numbers, the digest's list)
lives in the state, under "alerts"."""
from __future__ import annotations

import datetime as dt
import os
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set, Tuple

from . import __version__
from .config import ConfigError
from .dashboard import DOT, anchor, expiry_of
from .http import FetchError
from .model import FAIL, INFO, ORDER, WARN, Report, log, redact

LABEL = "domain-watch"
SEED_LABEL = "seeded-fault"
OLD_DIGEST_TITLE = f"{LABEL}: portfolio digest"   # 0.5 and 0.6: one digest for everything; retired
GROUPS = (("live", "1d76db"), ("parked", "c5def5"))  # digest mode keeps one issue per profile, labelled so


def group_of(profile: str) -> str:
    """The digest a profile's domains go in: registration-only domains go in the parked one."""
    return "live" if profile == "live" else "parked"


def digest_title(group: str) -> str:
    return f"{LABEL}: {group} digest"


def is_digest(t: str) -> bool:
    return t == OLD_DIGEST_TITLE or t in {digest_title(g) for g, _ in GROUPS}
CLEAN_RUNS = 2       # runs in a row with no failure and no warning before an issue closes
IN_WORDS = {2: "two", 3: "three"}


@dataclass
class Alert:
    report: Report
    changed: bool          # findings differ from the last run's, outages aside (see is_outage)
    new_keys: List[str]    # keys of fails and warnings not seen last run
    seeded: bool = False
    alerting: bool = True  # anything fails, or a warning is new: the domain needs its issue this run
    profile: str = ""
    clean_runs: int = 0    # runs in a row with no failure and no warning, this one included
    prev_clean_runs: int = 0
    clean_dates: List[str] = field(default_factory=list)    # the dates of the last clean runs
    skipped: bool = False  # not checked this run (the run reached its time limit)


class AlertError(Exception):
    pass


def is_outage(key: str) -> bool:
    """A finding that a source couldn't be reached (dns-unreachable:..., registry-unreachable,
    dnssec-unreachable, ct-unreachable). It shows in the issue body but is not a change in the
    domain, so it never decides whether the findings changed, and never earns a comment."""
    return key.split(":", 1)[0].endswith("-unreachable")


def changed(now_keys: Set[str], before_keys: Set[str]) -> bool:
    return {k for k in now_keys if not is_outage(k)} != {k for k in before_keys if not is_outage(k)}


def wrong(a: Alert) -> List[str]:
    """What's wrong with a domain this run: the keys of its failures and warnings, outages aside."""
    return sorted({f.key for f in a.report.of(FAIL, WARN) if not is_outage(f.key)})


def title(a: Alert) -> str:
    return f"{LABEL}: {a.report.subject}" + (" (seeded fault test)" if a.seeded else "")


def body(a: Alert, now: dt.datetime, previous: int = 0) -> str:
    rows = sorted([f for f in a.report.findings if f.level in (FAIL, WARN, INFO)], key=lambda f: ORDER[f.level])
    lines = [f"**domain-watch** checked `{a.report.subject}` at {now:%Y-%m-%d %H:%M} UTC.", ""]
    if previous:
        lines += [f"Previously: #{previous}.", ""]
    if a.seeded:
        lines += ["This run was told to expect a nameserver that doesn't exist, to prove alerts reach you. "
                  "Close this issue once you've seen it.", ""]
    lines += ["| | Check | Finding |", "|---|---|---|"]
    mark = {FAIL: "fail", WARN: "warn", INFO: "note"}
    for f in rows:
        new = " (new)" if f.key in a.new_keys else ""
        lines.append(f"| {mark[f.level]}{new} | {f.check} | {f.message.replace('|', '/')} |")
    lines += ["", f"<sub>domain-watch {__version__}. This issue is updated on each run while anything fails, "
              f"and gets a comment when the findings change. It closes itself after {CLEAN_RUNS} runs in a row "
              f"with no failure and no warning.</sub>"]
    return redact("\n".join(lines))


def deliver(spec: str, alerts: List[Alert], fetch: Callable, now: dt.datetime,
            memory: Optional[dict] = None) -> None:
    """Send this run's alerts. alerts holds every domain checked, alerting or not, because issues
    also close and reopen; memory is the state's "alerts" entry, read and updated here."""
    memory = {} if memory is None else memory
    if spec == "github":
        GitHub(fetch).send(alerts, now, memory)
        return
    if spec == "digest":
        GitHub(fetch).send_digest(alerts, now, memory)
        return
    due = [a for a in alerts if a.alerting and not a.skipped]
    if not due:
        return
    if spec == "log":
        for a in due:
            log(f"ALERT {title(a)}\n{body(a, now)}")
    elif spec.startswith("sns:"):
        _sns(spec[4:], due, now)
    elif spec.startswith("ses:"):
        _ses(spec[4:], due, now)
    else:
        raise ConfigError(f"alert must be github, digest, log, sns:<topic-arn> or ses:<to-address>, not {spec!r}")


def open_issues(spec: str, fetch: Callable) -> Optional[Dict[str, Tuple[int, str]]]:
    """Each domain's open alert issue as (number, link), for the dashboard. Empty for a backend
    without issues; None when GitHub couldn't be asked, so the dashboard can say "unknown"."""
    if spec != "github":
        return {}
    try:
        gh = GitHub(fetch)
        items = gh._call("GET", f"/issues?state=open&labels={LABEL}&per_page=100") or []
    except AlertError as e:
        log(f"couldn't list the open issues for the dashboard: {e}")
        return None
    prefix, out = f"{LABEL}: ", {}
    for i in items:
        t = i.get("title", "") if isinstance(i, dict) and "pull_request" not in i else ""
        if t.startswith(prefix) and not t.endswith("(seeded fault test)") and not is_digest(t):
            out[t[len(prefix):]] = (int(i.get("number") or 0), str(i.get("html_url") or ""))
    return out


def closed_note(issue: dict) -> str:
    who = (issue.get("closed_by") or {}).get("login") or "someone"
    return f"closed on {str(issue.get('closed_at') or '')[:10]} by @{who}"


def closed_by_watch(issue: dict) -> bool:
    """The watch closes issues with the token that opened them, so the closer is the author."""
    closer = (issue.get("closed_by") or {}).get("login")
    return bool(closer) and closer == (issue.get("user") or {}).get("login")


# a finding key's check, for a key no longer in the report (a cleared finding the digest never
# named): the keys that differ from their check's name
KEY_CHECKS = {"dnssec-delegation": "dnssec", "dnssec-validation": "dnssec", "dnssec-removed": "dnssec",
              "dnssec-unreachable": "dnssec", "nameservers-registry": "nameservers", "nameservers-dns": "nameservers",
              "expiry-fail": "expiry", "expiry-warn": "expiry", "expiry-missing": "expiry", "caa-permits": "caa",
              "caa-extras": "caa", "ct": "certificates", "ct-unreachable": "certificates", "dns-disagree": "dns",
              "dns-unreachable": "dns", "registry-unreachable": "registry", "watch-crash": "watch"}


def checks_of(a: Alert, keys: List[str], names: Optional[Dict[str, str]] = None) -> str:
    """Check names for some of a domain's finding keys, counted: "dnssec ×2, spf"."""
    by_key = dict(names or {})
    by_key.update({f.key: f.check for f in a.report.findings})
    counts = Counter(by_key.get(k) or KEY_CHECKS.get(k.split(":", 1)[0], k.split(":", 1)[0]) for k in keys)
    return ", ".join(f"{c} ×{n}" if n > 1 else c for c, n in sorted(counts.items()))


class GitHub:
    def __init__(self, fetch: Callable):
        self.fetch = fetch
        self.token = os.environ.get("GITHUB_TOKEN") or os.environ.get("DW_GITHUB_TOKEN") or ""
        self.repo = os.environ.get("GITHUB_REPOSITORY", "")
        self.api = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
        if not self.token or not self.repo:
            raise AlertError("GitHub issue alerts need GITHUB_TOKEN and GITHUB_REPOSITORY in the environment")

    def _call(self, method: str, path: str, payload=None):
        headers = {"Authorization": "Bearer " + self.token, "Accept": "application/vnd.github+json",
                   "X-GitHub-Api-Version": "2022-11-28"}
        try:
            status, data = self.fetch(f"{self.api}/repos/{self.repo}{path}", headers, method=method, body=payload)
        except FetchError as e:
            raise AlertError(f"GitHub API unreachable: {e}")
        if status >= 400 and not (status == 422 and path == "/labels"):
            msg = data.get("message") if isinstance(data, dict) else ""
            raise AlertError(f"GitHub API {method} {path.split('?')[0]}: HTTP {status} {msg}")
        return data

    # small verbs, so the rules below read as rules
    def _labels(self, seeded: bool) -> None:
        self._call("POST", "/labels", {"name": LABEL, "color": "b60205", "description": "opened by domain-watch"})
        if seeded:
            self._call("POST", "/labels", {"name": SEED_LABEL, "color": "fbca04", "description": "alert test"})

    def _open_by_title(self) -> Dict[str, dict]:
        items = self._call("GET", f"/issues?state=open&labels={LABEL}&per_page=100") or []
        return {i.get("title"): i for i in items if isinstance(i, dict) and "pull_request" not in i}

    def _get(self, n: int) -> Optional[dict]:
        return self._call("GET", f"/issues/{n}") if n else None

    def _new(self, t: str, b: str, labels: List[str]) -> dict:
        made = self._call("POST", "/issues", {"title": t, "body": b, "labels": labels})
        log(f"opened issue #{made.get('number')}: {t}")
        return made

    def _comment(self, n: int, text: str) -> None:
        self._call("POST", f"/issues/{n}/comments", {"body": redact(text)})

    def _close(self, n: int, why: str) -> None:
        self._comment(n, why)
        self._call("PATCH", f"/issues/{n}", {"state": "closed", "state_reason": "completed"})
        log(f"closed issue #{n}")

    def _reopen(self, n: int, b: str, why: str) -> None:
        self._call("PATCH", f"/issues/{n}", {"state": "open", "body": b})
        self._comment(n, why)
        log(f"reopened issue #{n}")

    # one issue per domain
    def send(self, alerts: List[Alert], now: dt.datetime, memory: dict) -> None:
        live = [a for a in alerts if not a.skipped]
        issues: Dict[str, int] = memory.setdefault("issues", {})
        believed_open: List[str] = memory.setdefault("open", [])
        closing = [a for a in live if a.clean_runs >= CLEAN_RUNS and a.report.subject in believed_open]
        if not any(a.alerting for a in live) and not closing:
            return                                    # a quiet day: GitHub isn't even asked
        self._labels(any(a.seeded and a.alerting for a in live))
        open_now = self._open_by_title()
        for t, i in open_now.items():                 # adopt open issues the watch doesn't know (older versions)
            d = t[len(f"{LABEL}: "):] if t.startswith(f"{LABEL}: ") else ""
            if d and not d.endswith("(seeded fault test)") and not is_digest(t):
                issues.setdefault(d, int(i.get("number") or 0))
        believed_open[:] = sorted(d for d in issues if open_now.get(f"{LABEL}: {d}"))
        for a in live:
            d, t = a.report.subject, title(a)
            existing = open_now.get(t)
            if a.seeded:                              # a seeded fault proves the path; nothing more
                if a.alerting:
                    self._update_or_open(a, existing, now)
                continue
            if a.alerting:
                if existing:
                    self._update_or_open(a, existing, now)
                    issues[d] = int(existing.get("number") or 0)
                    if d not in believed_open:
                        believed_open.append(d)
                    continue
                old = self._get(issues.get(d, 0))
                if old and old.get("state") == "closed" and a.prev_clean_runs == 0 and not closed_by_watch(old):
                    n = int(old["number"])            # closed by hand while still failing: reopen
                    self._reopen(n, body(a, now), f"Reopened: this was {closed_note(old)}, but it still fails: "
                                 f"{checks_of(a, wrong(a))}.")
                else:                                  # first failure, or a new one after a real fix
                    n = int(self._new(t, body(a, now, previous=int(old["number"]) if old else 0), [LABEL])["number"])
                issues[d] = n
                if d not in believed_open:
                    believed_open.append(d)
            elif existing and a.clean_runs >= CLEAN_RUNS:
                self._close(int(existing["number"]), f"No failures or warnings on the last "
                            f"{IN_WORDS.get(CLEAN_RUNS, CLEAN_RUNS)} runs ({' and '.join(a.clean_dates[-CLEAN_RUNS:])}). "
                            "Closing; a new failure opens a new issue.")
                if d in believed_open:
                    believed_open.remove(d)

    def _update_or_open(self, a: Alert, existing: Optional[dict], now: dt.datetime) -> None:
        t, b = title(a), body(a, now)
        if existing is None:
            self._new(t, b, [LABEL] + ([SEED_LABEL] if a.seeded else []))
            return
        n = int(existing.get("number") or 0)
        self._call("PATCH", f"/issues/{n}", {"body": b})
        if a.changed:
            news = [f for f in a.report.findings if f.key in a.new_keys and not is_outage(f.key)]
            self._comment(n, "\n".join(["The findings changed on this run."] + [f"- {f.level}: {f.message}" for f in news]))
        log(f"updated issue #{n}: {t}")

    # digest mode: one issue for the live domains, one for the parked
    def send_digest(self, alerts: List[Alert], now: dt.datetime, memory: dict) -> None:
        seeded = [a for a in alerts if a.seeded and a.alerting]
        self._labels(bool(seeded))
        open_now = self._open_by_title()
        for a in seeded:                              # a seeded fault still gets its own issue
            self._update_or_open(a, open_now.get(title(a)), now)
        if any(a.seeded for a in alerts):             # and a seeded run leaves the digests as they were
            return
        for group, colour in GROUPS:
            self._call("POST", "/labels", {"name": group, "color": colour, "description": f"{group} domains"})
        digests: Dict[str, dict] = memory.setdefault("digests", {})
        old = memory.get("digest") or {}              # 0.5 and 0.6 kept one portfolio digest
        mine: Dict[str, Alert] = {a.report.subject: a for a in alerts if not a.seeded}
        for group, _ in GROUPS:
            dg = digests.setdefault(group, {})
            ours = {d: a for d, a in mine.items() if group_of(a.profile) == group}
            if old and "listed" not in dg:            # carry the old list over, so nothing loses its place
                dg["listed"] = {d: ks for d, ks in (old.get("listed") or {}).items() if d in ours}
            self._digest(group, ours, now, dg)
        opened = {g: dg for g, dg in digests.items() if dg.get("open")}
        links = " and ".join(f"the {g} digest #{dg['issue']}" for g, dg in sorted(opened.items())) or "no digest yet"
        retire = {int(i["number"]) for t, i in open_now.items() if t == OLD_DIGEST_TITLE}
        if old.get("issue") and old.get("open", True):
            retire.add(int(old["issue"]))
        for n in sorted(retire):
            if (self._get(n) or {}).get("state") == "open":
                self._close(n, f"Replaced by two digests, one for live domains and one for parked: {links}.")
        memory.pop("digest", None)
        for t, i in open_now.items():                 # issues from per-domain mode move to their digest
            d = t[len(f"{LABEL}: "):] if t.startswith(f"{LABEL}: ") else ""
            if d in mine:
                g = group_of(mine[d].profile)
                dg = digests[g]
                self._close(int(i["number"]), f"Moved to the {g} digest: #{dg['issue']}." if dg.get("issue")
                            else f"Moved to the {g} digest, which lists nothing at the moment.")

    def _digest(self, group: str, by_domain: Dict[str, Alert], now: dt.datetime, dg: dict) -> None:
        """One digest: list, open, update, comment, close, reopen, exactly as the single digest did."""
        t = digest_title(group)
        before: Dict[str, List[str]] = dg.get("listed", {})
        names: Dict[str, str] = dict(dg.get("names") or {})         # finding key -> check name, kept for cleared ones
        listed: Dict[str, List[str]] = {}
        for d, a in by_domain.items():
            if a.skipped:
                if d in before:
                    listed[d] = before[d]             # not checked this run: as it was
                continue
            names.update({f.key: f.check for f in a.report.findings})
            keys = wrong(a)
            if keys or (d in before and a.clean_runs < CLEAN_RUNS):
                listed[d] = keys
        was = {(d, k) for d, ks in before.items() for k in ks}
        now_set = {(d, k) for d, ks in listed.items() for k in ks}
        n = int(dg.get("issue") or 0)
        issue = self._get(n)
        if listed:
            fresh = issue is None or (issue.get("state") == "closed" and closed_by_watch(issue))
            b = digest_body(group, listed, by_domain, now, new=set() if fresh else now_set - was,
                            previous=n if fresh and issue else 0, total=len(by_domain))
            if issue and issue.get("state") == "open":
                self._call("PATCH", f"/issues/{n}", {"body": b})
                log(f"updated issue #{n}: {t}")
                if now_set != was:
                    self._comment(n, digest_changes(now_set - was, was - now_set, by_domain, names))
            elif not fresh:                            # closed by hand while something still fails
                self._reopen(n, b, f"Reopened: this was {closed_note(issue)}, but these still fail: "
                             f"{', '.join(d for d, ks in sorted(listed.items()) if ks)}.")
            else:
                made = self._new(t, b, [LABEL, group])
                n = int(made["number"])
                dg["url"] = str(made.get("html_url") or "")
            dg["open"] = True
        elif issue and issue.get("state") == "open":
            self._close(n, f"Nothing is listed any more: every {group} domain has had {CLEAN_RUNS} runs in a row with "
                        "no failure and no warning. Closing this digest; a new failure opens a new one.")
            dg["open"] = False
        else:
            dg["open"] = False
        listed_keys = {k for ks in listed.values() for k in ks}
        dg["issue"], dg["listed"] = n, listed
        dg["names"] = {k: v for k, v in names.items() if k in listed_keys}

def digest_body(group: str, listed: Dict[str, List[str]], by_domain: Dict[str, Alert], now: dt.datetime,
                new: Set[Tuple[str, str]], previous: int, total: int) -> str:
    repo, ref = os.environ.get("GITHUB_REPOSITORY", ""), os.environ.get("GITHUB_REF_NAME") or "main"
    board = f"https://github.com/{repo}/blob/{ref}/DASHBOARD.md"

    def status(d: str) -> str:
        r = by_domain[d].report
        return FAIL if r.of(FAIL) else WARN if r.of(WARN) else "ok"
    def rank(d: str) -> int:                          # expiry failures first, as on the dashboard
        r = by_domain[d].report
        return 0 if any(f.check == "expiry" for f in r.of(FAIL)) else {FAIL: 1, WARN: 2, "ok": 3}[status(d)]
    rows = sorted(listed, key=lambda d: (rank(d), d))
    fails = sum(1 for d in rows if status(d) == FAIL)
    warns = sum(1 for d in rows if status(d) == WARN)
    lines = [f"**domain-watch {group} digest** · run {now:%Y-%m-%d %H:%M} UTC · {DOT[FAIL]} {fails} failing · "
             f"{DOT[WARN]} {warns} warning · of {total} watched ([dashboard]({board}))", ""]
    if previous:
        lines += [f"Previously: #{previous}.", ""]
    soon = sorted((x + (d,) for d, a in by_domain.items() if (x := expiry_of(a.report))), key=lambda x: (x[1], x[3]))
    if soon:                                          # what can't wait goes first
        lines += [f"**Expiring soon ({len(soon)})**", "",
                  "| Status | Domain | Profile | Expires | Days left |", "|---|---|---|---|---|"]
        lines += [f"| {DOT[st]} {st} | {d} | {by_domain[d].profile} | {date} | {days} |" for date, days, st, d in soon]
        lines += [""]
    lines += ["| Status | Domain | Profile | What's wrong | Details |", "|---|---|---|---|---|"]
    for d in rows:
        a, keys = by_domain[d], listed[d]
        if keys:
            fresh = [k for k in keys if (d, k) in new]
            what = checks_of(a, [k for k in keys if (d, k) not in new])
            what = ", ".join(x for x in (what, f"{checks_of(a, fresh)} (new)" if fresh else "") if x)
        else:
            what = f"clean {a.clean_runs} of {CLEAN_RUNS}: leaves the list after one more clean run"
        lines.append(f"| {DOT[status(d)]} {status(d)} | {d} | {a.profile} | {what} | [dashboard]({board}#{anchor(d)}) |")
    lines += ["", f"<sub>domain-watch {__version__} · updated every run, with a comment when the findings change · "
              f"a domain leaves after {CLEAN_RUNS} clean runs in a row · closes itself when nothing is listed</sub>"]
    return redact("\n".join(lines))


def digest_changes(added: Set[Tuple[str, str]], cleared: Set[Tuple[str, str]], by_domain: Dict[str, Alert],
                   names: Optional[Dict[str, str]] = None) -> str:
    lines = ["The findings changed on this run."]
    for d in sorted({d for d, _ in added}):
        lines.append(f"- {d}: {checks_of(by_domain[d], sorted(k for x, k in added if x == d))}")
    for d in sorted({d for d, _ in cleared}):
        keys = sorted(k for x, k in cleared if x == d)
        nobody = Alert(Report(d), False, [])          # a domain no longer watched: names come from memory
        lines.append(f"- {d}: cleared {checks_of(by_domain.get(d, nobody), keys, names)}")
    return "\n".join(lines)


def _sns(topic: str, alerts: List[Alert], now: dt.datetime) -> None:
    import boto3  # untested outside AWS; see the README
    sns = boto3.client("sns")
    for a in alerts:
        sns.publish(TopicArn=topic, Subject=title(a)[:100], Message=body(a, now))


def _ses(to: str, alerts: List[Alert], now: dt.datetime) -> None:
    import boto3  # untested outside AWS; see the README
    sender = os.environ.get("DW_SES_FROM", "")
    if not sender:
        raise AlertError("SES alerts need DW_SES_FROM, a verified sender address")
    ses = boto3.client("sesv2")
    for a in alerts:
        ses.send_email(FromEmailAddress=sender, Destination={"ToAddresses": [to]},
                       Content={"Simple": {"Subject": {"Data": title(a)}, "Body": {"Text": {"Data": body(a, now)}}}})
