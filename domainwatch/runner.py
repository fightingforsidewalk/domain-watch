"""One run: load config and state, run every check, alert on failures and new warnings, save
state, write the dashboard. Used by the command line, the container and the Lambda handler alike."""
from __future__ import annotations

import datetime as dt
import os
import time
from dataclasses import dataclass, field
from typing import Callable, List, Optional

from . import alerts as alerts_mod
from . import config as config_mod
from . import dashboard
from . import state as state_mod
from .checks import CT_ROTA, Context, check_domain, ct_order
from .http import fetch_json
from .model import FAIL, INFO, WARN, Report, log
from .sources.certspotter import Allowance
from .sources.rdap import Rdap

SOFT_DEADLINE = 20 * 60   # seconds; domains not reached by then wait for the next run (the job allows 30 minutes)
DNS_DOWN = ("dns-unreachable", "dnssec-unreachable")   # a run that couldn't see the domain's DNS


@dataclass
class Result:
    reports: List[Report] = field(default_factory=list)
    alerted: List[str] = field(default_factory=list)
    exit_code: int = 0
    seconds: float = 0.0

    def summary(self) -> dict:
        return {"exit_code": self.exit_code, "alerted": self.alerted,
                "subjects": {r.subject: {"fail": len(r.of(FAIL)), "warn": len(r.of(WARN))} for r in self.reports}}


def run(config_path: str, *, seed_fault: str = "", relearn: str = "", dry_run: bool = False,
        fetch: Callable = fetch_json, now: Optional[dt.datetime] = None) -> Result:
    now = now or dt.datetime.now(dt.timezone.utc)
    res = Result()
    try:
        cfg = config_mod.load(config_path)
        st = state_mod.load(cfg.settings.state)
    except (config_mod.ConfigError, ValueError, OSError) as e:
        log(f"error: {e}")
        res.exit_code = 1
        return res

    seed = seed_fault.strip().lower().rstrip(".")
    again = relearn.strip().lower().rstrip(".")
    watched = {d.domain: d for d in cfg.domains}
    for flag, name in (("--seed-fault", seed), ("--relearn", again)):
        if name and name not in watched:
            log(f"error: {flag} {name} is not one of the watched domains")
            res.exit_code = 1
            return res
    if seed and again:
        log("error: --seed-fault and --relearn can't be combined: a seeded run saves nothing, so it can't relearn")
        res.exit_code = 1
        return res
    if seed:
        watched[seed].seeded = True
    if again:
        st["domains"].get(again, {}).pop("learned", None)     # this run learns that domain afresh
        log(f"relearning {again}: its learned baseline is replaced by what this run finds")

    saving = not (dry_run or seed)
    allowance = Allowance(st.get("certspotter", []), now) if saving else None
    parked = sum(1 for d in cfg.domains if d.profile == "parked")
    ctx = Context(fetch=fetch, now=now, settings=cfg.settings, rdap=Rdap(fetch), prev=st["domains"],
                  run_number=int(st.get("runs", 0)), rota=parked > CT_ROTA, cert_spotter=allowance)
    ctx.ct_order = ct_order(cfg.domains, ctx)       # who Cert Spotter reads first when it can't read them all

    started, skipped = time.monotonic(), set()
    for exp in cfg.domains:
        if time.monotonic() - started > SOFT_DEADLINE:
            rep = Report(exp.domain)
            rep.add("deadline", INFO, f"not checked this run: the run reached its {SOFT_DEADLINE // 60}-minute limit; "
                    "the next run checks it")
            skipped.add(exp.domain)
            res.reports.append(rep)
            continue
        took = time.monotonic()
        ctx.ct_done.add(exp.domain)                 # its turn has come, whether or not it gets that far
        try:
            rep = check_domain(exp, ctx)
        except Exception as e:   # one domain's surprise must not cost the others their run
            rep = Report(exp.domain)
            rep.add("watch", FAIL, f"the watch hit an unexpected error checking this domain ({e.__class__.__name__}); "
                    f"see the run log", key="watch-crash")
            log(f"error checking {exp.domain}: {e.__class__.__name__}: {e}")
            ctx.new[exp.domain] = dict(st["domains"].get(exp.domain, {}))
        res.reports.append(rep)
        log(f"checked {exp.domain} in {time.monotonic() - took:.1f} s")
    if skipped:
        log(f"not checked this run (time limit): {len(skipped)} domain(s): {', '.join(sorted(skipped))}")

    to_send: List[alerts_mod.Alert] = []
    profiles = {d.domain: d.profile for d in cfg.domains}
    for rep in res.reports:
        prev = st["domains"].get(rep.subject, {})
        if rep.subject in skipped:                   # nothing learned from a domain the run didn't reach
            to_send.append(alerts_mod.Alert(rep, False, [], alerting=False, profile=profiles[rep.subject],
                                            clean_runs=int(prev.get("clean_runs", 0)), skipped=True))
            continue
        before = set(prev.get("fail_keys", [])) | set(prev.get("warn_keys", []))
        fails = {f.key for f in rep.of(FAIL)}
        warns = {f.key for f in rep.of(WARN)}
        new = (fails | warns) - before
        new_warn = warns - set(prev.get("warn_keys", []))
        seeded = bool(seed) and rep.subject == seed
        # Clean: no failure and no warning, outages aside. A run that couldn't see the domain's DNS
        # neither counts toward the clean runs nor resets them, so an outage never closes an issue.
        was_clean, dates = int(prev.get("clean_runs", 0)), list(prev.get("clean_dates", []))
        if fails or any(not alerts_mod.is_outage(k) for k in warns):
            clean, dates = 0, []
        elif any(k.split(":", 1)[0] in DNS_DOWN for k in warns):
            clean = was_clean
        else:
            clean, dates = was_clean + 1, (dates + [now.date().isoformat()])[-alerts_mod.CLEAN_RUNS:]
        alerting = bool(fails or new_warn)
        to_send.append(alerts_mod.Alert(rep, changed=alerts_mod.changed(fails | warns, before), new_keys=sorted(new),
                                        seeded=seeded, alerting=alerting, profile=profiles[rep.subject],
                                        clean_runs=clean, prev_clean_runs=was_clean, clean_dates=dates))
        if alerting:
            res.alerted.append(rep.subject)
        if seeded:
            continue    # a seeded fault must not teach the state anything: that domain's state stays as it was
        target = ctx.new.get(rep.subject, {})
        st["domains"][rep.subject] = target
        target["fail_keys"] = sorted(fails)
        target["warn_keys"] = sorted(warns)
        target["last_run"] = now.isoformat(timespec="seconds")
        target["clean_runs"], target["clean_dates"] = clean, dates

    for rep in res.reports:
        f, w = len(rep.of(FAIL)), len(rep.of(WARN))
        log(f"{rep.subject}: {'all clear' if not f and not w else f'{f} fail, {w} warn'}")
        for x in rep.of(FAIL, WARN):
            log(f"  {x.level}: [{x.check}] {x.message}")

    res.seconds = time.monotonic() - started
    log(f"checked {len(res.reports) - len(skipped)} domain(s) in {res.seconds:.0f} s")
    if dry_run:
        log("dry run: no alerts sent, state not saved")
        return res
    memory = st.setdefault("alerts", {})
    if seed:     # a seeded run proves the alert path for one domain; it changes nothing else's issues
        to_send = [a for a in to_send if a.seeded]
    try:
        alerts_mod.deliver(cfg.settings.alert, to_send, fetch, now, memory)
    except (alerts_mod.AlertError, config_mod.ConfigError) as e:
        log(f"error: alerts not delivered: {e}")
        res.exit_code = 1
    if seed:
        log("seeded run: state and dashboard left as they were")
        return res
    st["runs"] = int(st.get("runs", 0)) + 1
    if allowance is not None:
        st["certspotter"] = allowance.calls
    try:
        state_mod.save(cfg.settings.state, st)
    except (OSError, config_mod.ConfigError) as e:
        log(f"error: state not saved: {e}")
        res.exit_code = 1
    checked = sum(1 for r in res.reports if any(f.check == "ct-source" for f in r.findings))
    note = (f"This run took {res.seconds:.0f} s and read certificates for {checked} of {len(res.reports)} domains"
            + (f"; Cert Spotter has {allowance.left()} of its {allowance.limit} keyless queries left this hour."
               if allowance is not None else "."))
    write_dashboard(cfg, res, fetch, now, memory, note)
    return res


def write_dashboard(cfg: config_mod.Config, res: Result, fetch: Callable, now: dt.datetime,
                    memory: Optional[dict] = None, note: str = "") -> None:
    """DASHBOARD.md where DW_DASHBOARD says, and the same tables in the GitHub Actions run summary
    when there is one. Neither is written unless asked for, so the container and Lambda write none."""
    path, summary = os.environ.get("DW_DASHBOARD", ""), os.environ.get("GITHUB_STEP_SUMMARY", "")
    if not (path or summary):
        return
    digests: List[tuple] = []
    if cfg.settings.alert == "digest":           # listed domains link their own digest
        issues: Optional[dict] = {}
        for group, dg in sorted(((memory or {}).get("digests") or {}).items()):
            n, url = int(dg.get("issue") or 0), str(dg.get("url") or "")
            if n and dg.get("open"):
                digests.append((f"{group} digest", n, url))
                issues.update({d: (n, url, f"{group} digest #") for d in dg.get("listed", {})})
    else:
        issues = alerts_mod.open_issues(cfg.settings.alert, fetch)
    text = dashboard.render(cfg, res.reports, issues, now, note=note, digests=digests)
    try:
        if path:
            dashboard.write(path, text)
        if summary:
            with open(summary, "a", encoding="utf-8") as fh:
                fh.write(text)
    except OSError as e:
        log(f"error: dashboard not written: {e}")
        res.exit_code = 1

