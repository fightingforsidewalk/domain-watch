# domain-watch

A scheduled checker for the domains you own. It looks at each one from the outside every day, compares what it sees with what you expect, and alerts only when something has changed or failed. On a quiet day it says nothing.

It uses public data only, from free sources, and needs no secrets and no paid services:

- **DNS over HTTPS** from two public resolvers, Cloudflare (1.1.1.1) and Google, including whether DNSSEC actually validates.
- **RDAP**, the registry's own record: registrar, nameservers, status codes, expiry, last-updated date and DNSSEC delegation.
- **Certificate transparency** logs, for every certificate issued for the domain: crt.sh's search first, and Cert Spotter's public API when crt.sh doesn't answer. Neither needs a key.

## What you get

Two things to read, and both have a sample here:

- **A dashboard**, one page with every domain on it, worst first: [examples/DASHBOARD.example.md](examples/DASHBOARD.example.md).
- **A digest issue** that lists only the domains needing you, and notifies you when that list changes: [examples/digest.example.md](examples/digest.example.md).

The samples show six made-up domains on the third day of a watch: two with nothing wrong, one whose registration ends in 40 days, one with a certificate from an authority it never chose, one whose nameservers were changed, and one whose registry didn't answer that day. The tool's own code wrote both files from a simulated internet, and a test fails if they stop matching what it writes. Every name in them is a reserved one, and their links to issues and to a repository lead nowhere.

## What it checks

Each domain has an entry in the config file, with a profile: **parked** (owned but not used), **live**, or **registration** (listed for sale on a marketplace that controls its DNS). A registration domain gets checks 1 to 4 and 6 only: its registrar, nameservers, transfer lock, expiry, DNSSEC and registry record. Its records and certificates are the marketplace's, so they aren't checked, and its alerts go in the parked digest.

1. **Registrar and nameservers unchanged**, at the registry and in DNS.
2. **Transfer lock on** (client or server transfer prohibited).
3. **Expiry**: a warning under 60 days, a failure under 30.
4. **DNSSEC**, optional for every domain. Without it, the dashboard shows ➖ off (optional), and that never alerts. With it on, the DS record must be at the registry and must validate at both resolvers. Once the watch has seen it on, its removal is a failure, "DNSSEC removed (on since <date>)", because removing DNSSEC is a step in a domain takeover. Relearn the domain if the removal was planned. Add `dnssec = "required"` to a domain's entry to make missing DNSSEC a failure. For a TLD with no RDAP service, the watch can only tell from validation: once it has validated, a domain that stops validating is a failure.
5. **Records.** A parked domain must have:
   - a null MX at the apex (`0 .`), so it receives no mail;
   - SPF `v=spf1 -all`, so nothing may send as it;
   - DMARC `p=reject` with `sp=reject` and strict alignment (`adkim=s`, `aspf=s`);
   - an empty wildcard DKIM key (`*._domainkey`: `v=DKIM1; p=`);
   - CAA forbidding issuance (`0 issue ";"`).

   A live domain is held to a standard too, by mail class: `mail = true` or `false` in its entry, otherwise learned from its MX on first sight. **Without mail**, it's held to the parked rules above, plus a CAA record allowing only its expected issuers (pinned `cert_issuers`, otherwise the learned ones plus every issuer of a certificate on record); a missing CAA is a failure. **With mail**, it needs a real MX; exactly one SPF record, never `+all` or `?all`; and DMARC at `p=quarantine` or `p=reject`, where `p=none` is a warning and none at all a failure. CAA is a warning when missing and a failure when it allows an authority beyond the expected issuers. The certificate logs call SSL.com both "SSL.com" and "SSL Corporation", so the watch treats those, and the other common CA names, as the same issuer. When one DNS change both alters a learned record and breaks the standard, it's reported once, as the standard's failure, noting the change.

   For exactly what to enter at your registrar, see [HARDENING.md](HARDENING.md).

   CAA entries anyone else adds, including a DNS provider adding its own, are reported. If the null MX is missing from the apex but turns up at `0.<domain>`, the watch says it was probably typed with "0" in the name field. A live domain is checked against the records its entry lists, plus its apex MX, TXT and CAA and its `_dmarc` TXT as learned on first sight, wherever the entry doesn't list them. A learned record that changes while the matching standard check (MX, SPF, DMARC or CAA) still passes is a warning, "changed since learned on <date>; relearn if this was you", since a compliant change is most likely your own. If the standard fails, or can't be told yet, the change is a failure. A listed (pinned) record that differs is always a failure, and so is a change of the learned registrar or nameservers, which have no standard to fall back on.
6. **Registry record changed**: a warning when the registry's last-updated date moves.
7. **New certificates** since the last run, flagged when the issuer isn't on that domain's expected list. For a parked domain, any new certificate is flagged. A certificate is known by its serial number, which both sources report, so a run that switches source never re-announces one already seen. One that a source missed earlier but was issued before the watch began is recorded and noted, not flagged. The issue says which source answered.

A source that can't be reached is a warning, not a crash, and nothing is concluded from a missing answer. If one domain hits something unexpected, it gets a failure saying so and the other domains are still checked.

## When it alerts

A failure keeps its alert current on every run until it's fixed. A warning is raised once, the first run it appears, and stays quiet after that. A day with nothing failing and nothing new sends nothing at all. A source being unreachable shows in the issue but never counts as a change, so it never posts a comment on its own.

There are two ways to get GitHub alerts, set with `alert` in `[watch]`:

- **`alert = "digest"`**, for a portfolio: two issues, "domain-watch: live digest" and "domain-watch: parked digest", labelled `domain-watch` plus `live` or `parked`. A live problem stands out on its own, and the parked domains are a list to work through. A digest with nothing to list isn't opened. Each one's body opens with the same **Expiring soon** table as the dashboard, when there is one, and then lists every domain with a failure or a warning, worst first, expiry failures before any other. Each row gives its dot, the domain, its profile, what's wrong (with new items marked) and a link to its section of the dashboard. You're notified when the digest opens, and by a comment whenever the set of findings across the portfolio changes. Outages don't count as a change, and a domain whose only problem is an outage isn't listed.
- **`alert = "github"`**: one issue per domain, labelled `domain-watch`, reused while it stays open. You're notified when it opens and whenever its findings change (as a comment).

Either way, each run refreshes the issue's table, and that edit sends no notification, so a failure that simply continues doesn't ping you every day. The issues also look after themselves:

- **They close themselves when fixed.** After two runs in a row with no failure and no warning, the watch comments that the domain is clean and closes its issue. In the digest, the domain leaves the list instead, and the digest closes once nothing is listed. A run where the domain's DNS couldn't be reached neither counts toward those two runs nor resets them, so an outage never closes anything. A registry or certificate-log outage doesn't hold a domain back.
- **Closed too early, they reopen.** An issue (or the digest) closed by hand while its domain still fails is reopened on the next run, with a comment giving the date it was closed, who closed it and what still fails.
- **A new failure after a real fix starts fresh.** It opens a new issue (or a new digest), which links the previous one.

Each digest keeps its own list, Expiring soon table, change comments, two-clean-run removal, auto-close and reopen. A change comment names cleared findings by their check ("cleared dnssec"). A seeded-fault run always gets its own "(seeded fault test)" issue and leaves the digests and every other issue alone. Switching an existing watch to digest mode moves its open per-domain issues into the digest for their profile: each gets a comment pointing to it and is closed. The single "portfolio digest" of versions 0.5 and 0.6 is closed on the first run after the upgrade, with a comment linking the two that replace it. The dashboard's header links whichever digests are open.

## How it's built

One core of checks that knows nothing about where it runs, and three pluggable pieces:

| Piece | Options | Set with |
|---|---|---|
| How it starts | command line, container, AWS Lambda handler | how you run it |
| Where it keeps the last run's state | a file (in the repository or anywhere), or S3 | `state` in the config, or `DW_STATE` |
| How it alerts | a live and a parked digest issue, a GitHub issue per domain, plain log, SNS, SES email | `alert` in the config (`digest`, `github`, `log`, `sns:…`, `ses:…`), or `DW_ALERT` |

Configuration comes from one file and from environment variables, which win. The checks need no secrets. The only one the tool ever handles is the token an alert backend uses (`GITHUB_TOKEN` for GitHub issues, which GitHub Actions supplies to each run), and it comes only from the environment. The config file refuses to load if it contains a token, and logs and alerts never print a secret or any part of one.

Python 3.9 or later; reading a TOML config needs 3.11 (or use a `.json` config). Standard library only, except `boto3` for the S3, SNS and SES options.

```
python3 -m domainwatch run [--config FILE] [--dry-run] [--seed-fault DOMAIN] [--relearn DOMAIN]
python3 -m domainwatch suggest DOMAIN [--profile parked|live] [--mail yes|no] [--config FILE] [--anyway]
```

- **`run`** does everything. `--dry-run` prints the findings and changes nothing. `--seed-fault DOMAIN` makes that domain expect a nameserver that doesn't exist, so an alert fires and you can see that alerts reach you. The seeded issue is titled "(seeded fault test)", and a seeded run saves no state and writes no dashboard. `--relearn DOMAIN` throws away what was learned about that domain and learns it again from this run (see below). With `DW_DASHBOARD` set to a path, `run` also writes the dashboard there.
- **`suggest`** prints a starting config entry for a domain from what public sources show now. Check every line before you trust it: it records what is, not what should be. For a live domain, `--mail yes` or `--mail no` adds `mail = true` or `mail = false` to the entry, which is your answer rather than something it looked up; with `--profile parked` it is refused, since a parked domain never has mail. For example:

  ```
  python3 -m domainwatch suggest example.net --profile live --mail yes
  ```

## The config file

See `examples/config.example.toml`. Copy it to `instance/config.toml`, the path the watch reads by default, or keep it anywhere and point `--config` or `DW_CONFIG` at it. The top of the file explains every setting and ends with a parked and a live template to copy. The file is checked as it loads: an unknown key, an `alert` value it can't use, `records` on a parked domain or a domain listed twice stops the run with a message naming the domain, the key and the line, such as "unknown key 'mial' on line 40: did you mean 'mail'?". `suggest` for a domain that's already listed shows its entry instead of printing a second one.

Adding a domain takes two lines:

```toml
[domains."example.org"]
profile = "parked"      # or "live"
```

The first run that reaches each source **learns** the rest from what it sees: the registrar and nameservers and, for a live domain, its certificate issuers and its records at the apex (MX, TXT, CAA) and at `_dmarc` (TXT). The dashboard shows these as "learned <date>, not confirmed". From then on, any difference is a failure, "changed since learned". A parked domain learns only its registrar and nameservers. Everything else it's held to is the fixed parked standard above, including "no certificates".

Anything you write in the entry is **pinned** and always wins over what was learned: the registrar (by name, or by `registrar_iana_id`), `nameservers`, `cert_issuers`, and for a live domain any `records`, using `@` for the apex. `dnssec = "required"` makes DNSSEC mandatory for that domain; without it, DNSSEC is optional. A relearn also forgets that DNSSEC was seen on, so a planned removal doesn't fail. To confirm a learned value, copy it from the dashboard into the entry. To accept a change on purpose without pinning, relearn the domain: run the workflow with the domain in the `relearn` box, or use `--relearn DOMAIN`. That run replaces the domain's learned values with what it finds, and leaves pinned values and the certificate history alone.

## The dashboard

The dashboard is one Markdown file that shows every watched domain at once, written wherever `DW_DASHBOARD` points. The example workflow writes it as `DASHBOARD.md` at the root of your repository after every run that saves state, and commits it with the state. Each run's summary page in Actions shows the same tables.

The page opens with a sentence or two about the run: the version, the time, how long the run took, how many domains had their certificates read, and what is left of Cert Spotter's hourly allowance. Under that is one line linking the open digests, when there are any, and then the legend, folded away under "How to read this".

First among the tables, when any domain's registration ends within the warning threshold (60 days by default), an **Expiring soon** table lists each one, soonest first, with the date and the days left. When nothing is near, it isn't shown. Then domains come in up to three tables, **Live**, **Parked** and **Registration only**, each headed with how many it holds. A profile with no domains gets no table. Each row gives a status dot, the domain, its **DNSSEC** state, its **Certs** status (Live and Parked only), its counts of failures and warnings, the days left until its registration expires, and its open issue. DNSSEC reads 🟢 on (delegated and validating), ➖ off (not delegated, which is allowed), 🔴 broken (removed after being seen on, or not validating) or ⚪ unknown (the sources couldn't be read). Certs repeats the status of the domain's Certificates row. A short legend under the tables says the same. Rows are worst first, by the dot: expiry failures, then other failures, then warnings, then the rest, alphabetical within each group. So at 70 domains the ones that need you are at the top.

Statuses are a coloured dot with the word beside it, because GitHub strips colour from Markdown and the word keeps the page readable aloud and searchable: 🔴 fail, 🟡 warn, 🟢 ok, 🔵 learned, ⚪ unknown. A domain's dot is the worst status among the rows in its details: any row that says fail, else any that says warn, else any field unseen, else any field learned. So a domain whose Fail count isn't 0 always has a red dot, including when the failing row is a Certificates row carried from an earlier run because this run didn't read the certificate logs. One exception: a Certificates row that is unknown or learned only because the certificate logs couldn't be read this run doesn't hold the dot off green, since that's nothing you can fix. The row itself still says unknown or learned, and why. Every other row counts as before.

The Live table also has a **Mail** column, before DNSSEC, saying yes or no, with "(learned)" when it was learned from the MX rather than pinned. After all the summary tables come **Live details**, every live domain's section open, then **Parked details** and **Registration only details**, every section collapsed until you click it. Both are in the same order as their tables. Each section's summary line repeats the dot, the domain and its counts, and a domain's name in a table links to its section. The counts are counts of rows: "1 warn" means one row in that domain's details is marked warn. So a warning or failure that belongs to no field gets a row of its own at the top of the table, named for what happened: "Registry did not answer", "DNS did not answer" with the name and record type that were asked for, "DNS resolvers disagree", "DNSSEC test did not answer". The same goes for a second finding on one field, such as two unexpected certificates in one run. Where two rows fail for one cause, each row counts, so a count can be higher than the number of findings in the run log or the issue. Each field shows its status, then what was expected and why (pinned, a standard, or learned on first sight), then what this run found. A value longer than 40 characters, such as a site-verification TXT string, is shortened in the table to its first and last characters so the table fits the page; the domain's full values are in a collapsed "Full values" line under its table. A field this run couldn't see is unknown, never ok, with the last value seen and its date. The Certificates row shows how many are on record, their issuers, the newest, and which source answered. Every value from outside is shown as code, so nothing a DNS record says can become a link or an image there.

## Running it daily on GitHub Actions

`examples/workflow.yml` is a workflow for a repository of your own, the one that holds your config: it runs the watch every day and on demand. It is an example to copy, not something this repository runs. It runs on GitHub's machines, outside your DNS provider on purpose: the thing doing the watching shouldn't depend on the thing it watches. Each run checks out your repository and this tool beside it, and afterwards saves the state file and `DASHBOARD.md` back to your repository.

Copy it to `.github/workflows/domain-watch.yml` in your repository and replace every placeholder in angle brackets: the path of your config (in two places), the time of the daily run, the repository and version of this tool to check out, and the address its state commits are made under. The top of the file lists them.

Pushing a change to your config on `main` also starts a run, so the dashboard shows the change within minutes, and a config the watch refuses shows up as a red run straight away. A push that doesn't touch the config doesn't start one, and neither do the run's own state commits. Runs never overlap: one that arrives while another is going waits its turn, then starts from the latest `main`.

1. Put your domains in your config file. Until it lists at least one, every run stops with "no domains in the config file".
2. In your repository, under Actions, choose domain-watch, then "Run workflow", to run it once now. Then open `DASHBOARD.md`: the first run marks what it learned, and a green run with no issue means all clear.
3. Run it once more with a domain in the `seed_fault` box. An issue titled "domain-watch: <domain> (seeded fault test)" should open. Close it once you've seen it.
4. When you change something on purpose, such as moving a domain's mail, either pin the new value in the config or run the workflow with the domain in the `relearn` box.

The workflow needs no secrets of your own: GitHub supplies the token it uses to open issues and save state.

## Running it elsewhere

**Container.** The `Dockerfile` builds a small image that runs as a non-root user. Mount your config at `/config/config.toml` and a writable `/state`. It alerts to the log by default and needs no secrets; if you switch it to GitHub issues, pass `GITHUB_TOKEN` from your host's secret store. Rebuild the image periodically (monthly is reasonable) so the Python base picks up security fixes; it doesn't update itself.

**AWS Lambda.** `domainwatch/lambda_handler.py` has a `handler(event, context)` entry point. Package the `domainwatch` folder with your config, then set `DW_CONFIG`, `DW_STATE=s3://...` and `DW_ALERT=sns:<topic-arn>` (or `ses:<address>` with `DW_SES_FROM`), give the function's role access to them, and schedule it with EventBridge. **Untested so far**: the Lambda path, S3 state, and SNS and SES alerts haven't yet been run on AWS.

## Tests

```
python3 -m unittest discover -s tests
```

The suite needs Python 3.11 or later, since it reads TOML. The tests run every check against a pretend internet (`tests/fakenet.py`), first all clear and then with one thing broken, to watch that check fail. That includes the null MX entered as `0.<domain>` instead of at the apex. Nothing in the tests touches the network.

On every push, GitHub Actions runs the suite (`.github/workflows/tests.yml`) and a second check (`.github/workflows/signers.yml`), which fails unless every commit on `main` and every release tag is signed by a key listed in `.github/allowed_signers`.

## Limits

- crt.sh is a free public service and is sometimes slow or down; GitHub's runners have had HTTP 404 from it. Each crt.sh query gets one retry, whatever the error, and if crt.sh still fails the watch asks Cert Spotter instead. A source that fails isn't asked again for the rest of that run. If both fail, the watch notes the miss and warns only if it misses twice in a row. The next good run catches up on anything issued meanwhile.
- Cert Spotter answers a limited number of unauthenticated queries an hour (10 as of October 2026), meant for personal use. A domain takes two queries, and only on runs where crt.sh fails. The watch counts the queries it has made in the past hour, across runs, in its state. It starts a Cert Spotter read only if a whole one fits, and it can never make an eleventh query. A domain that doesn't fit isn't counted as a miss: it shows its last result, with "last checked <date>", and is tried again on the next run. When the allowance can't cover every domain due, it goes by priority, not config order: domains never read first, then those longest since their last good read, with domains on Cloudflare's nameservers last of all (Cloudflare's own Certificate Transparency Monitoring, once you turn it on, emails you about any certificate Cloudflare didn't issue, so those domains have a second watch). A domain early in the config waits when one later has waited longer, and says so. Seeded and dry runs, which save nothing, never ask Cert Spotter. The watch never uses a Cert Spotter key.
- **Certificates take turns on a big portfolio.** Live domains are checked every run. Parked domains are checked every run too, unless there are more than seven of them. Then each one gets a turn once every seven runs (counted in runs, not days), plus the run after any miss, so every parked domain is covered at least weekly on a daily schedule. A domain not checked on a run shows its last result and when it was checked, not "unknown".
- **Some country-code domains have no RDAP service**, including .co, .io, .la, .me, .ph and .us as of October 2026. When IANA's bootstrap file lists no RDAP server for a domain's TLD, the watch doesn't ask anyone. Its registry fields, including registration expiry, show ➖ n/a ("no RDAP service for .ph"), which is never a failure, a warning or a change. So expiry isn't watched for those domains, and nameservers are learned and checked in DNS instead. rdap.org is asked only when the bootstrap file itself can't be fetched, and then at most once a second, its published limit being 10 requests in 10 seconds. Each registry's own RDAP server is asked at most twice a second, and GMO Registry's (rdap.gmoregistry.net, for .shop and .tokyo) at most once every two seconds, since it refused faster. A registry that answers "429 Too Many Requests" is asked again after 2 seconds, then after 5. If it still refuses, that domain's registry fields wait for the next run. The watch can't read a Retry-After header yet, because its fetch layer doesn't pass headers on, so these fixed waits stand in for it.
- **Run time.** The watch checks domains one at a time and logs each domain's time and the total. The dashboard shows the total too. At about 74 domains a run takes a few minutes. The job allows 30 minutes, and the watch stops starting new domains at 20 minutes. Domains not reached show "not checked this run", keep their state as it was, and are checked on the next run.
- The first run notes the registry date and the certificates on record, and alerts on nothing that already existed. It watches for change from then on.

## Changes

- **1.1.1** (2026-12-22). A domain's dot now agrees with the counts beside it; no check, standard, alert or digest changed, and the state file is the same. The dot, the Status column and the order of each table follow the worst status among the rows shown in the domain's details. In 1.1.0 the Fail and Warn numbers counted rows while the dot and the order still followed the run's findings, so a domain could show "1 fail" beside a green dot, low in its table: a Certificates row that failed on one run and was carried on the next, when the certificate logs weren't read, still said fail with no finding behind it. Now that domain's dot is red and it sorts with the failures until the row clears. A Certificates row that is unknown or learned only because the logs couldn't be read still doesn't hold the dot off green. A digest issue's own dots are unchanged: they follow the findings it lists.
- **1.1.0** (2026-12-22). The dashboard is easier to read; no check, standard, alert or digest changed, and the state file is the same, so a 1.0.0 state carries on as it is. Every warning and failure a summary counts now has a row you can find: one that belongs to no field, such as a registry or a DNS lookup that didn't answer, gets its own row in that domain's details, named for what happened. The Fail and Warn numbers, in the tables and in each summary line, are now counts of those rows. They used to count findings, so they could name a warning with no row to show for it, and where two rows fail for one cause they now say 2 where they said 1. The header is no longer one paragraph: a sentence or two about the run, a line with the open digests, and the legend as a list folded under "How to read this". Also new since 1.0.0: a sample dashboard and a sample digest issue, `examples/DASHBOARD.example.md` and `examples/digest.example.md`, linked from a new "What you get" section. The tool's own code writes them, from a made-up portfolio on reserved names run against the tests' simulated internet with the clock fixed. `tests/test_samples.py` fails when either file differs from what the tool writes, and `python3 tests/test_samples.py --write` writes them again.
- **1.0.0** (2026-12-22). The first public release. No check, standard or alert changed from 0.9.1. The watch looks at each domain you own from the outside every day: its registrar and nameservers, transfer lock, expiry, DNSSEC, mail and CAA records, and any new certificate, from public data only, alerting only when something changes or fails. Run it on GitHub Actions with `examples/workflow.yml`, in the container, or through the AWS Lambda handler, which is still untested on AWS.
- **2026-12-22** (no version change: the watch is untouched). The tool now has a repository of its own, under the MIT License. The scheduled workflow becomes an example for your own repository, `examples/workflow.yml`, which checks this tool out beside your config. A new check fails when a commit or release tag isn't signed by a key in `.github/allowed_signers`.
- **2026-12-21** (no version change: the watch is untouched). HARDENING.md: a live domain on Cloudflare takes four visible CAA records (`letsencrypt.org`, `pki.goog`, `ssl.com`, `sectigo.com`) and no `digicert.com` record, since Cloudflare publishes that entry itself while Universal SSL is on; `cert_issuers` still pins all five names, because the watch checks the published answer. New rule: never copy a CAA set from another zone (ruled 2026-11-28).
- **2026-12-21** (no version change: the watch is untouched). Dependabot now proposes updates to the actions the workflows run (`.github/dependabot.yml`), weekly, and only once a release is seven days old; a fix for a published advisory isn't held back. Nothing merges those pull requests automatically. `tests/test_dependabot.py` fails if the seven-day wait is ever removed.
- **0.9.1** (2026-10-08). The summary tables show each domain's DNSSEC state (on, off, broken or unknown) and, for live and parked domains, its Certificates status, so they can be scanned without opening the details. Display only: no check, standard or alert changed.
- **0.9.0** (2026-10-08). Cert Spotter's hourly allowance goes to the domains that have waited longest, Cloudflare-hosted ones last, so a long crt.sh outage no longer leaves the bottom of the config unread. A Certificates row that's unknown or learned only because the logs couldn't be read no longer holds a domain's dot off green. New profile `registration` for domains listed for sale, whose DNS a marketplace controls: registry, nameservers and DNSSEC only, in its own dashboard table and the parked digest. A learned record that changes but still meets its standard is a warning, not a failure. HARDENING.md: all five authorities Cloudflare adds, and Universal SSL off for a parked domain on Cloudflare.

## License

MIT License, copyright (c) 2026 Fighting For Sidewalk. See [LICENSE](LICENSE).
