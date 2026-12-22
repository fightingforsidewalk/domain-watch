# domain-watch dashboard

Written by domain-watch 1.1.0 at 2026-11-04 06:17 UTC, from public data only. This run took 28 s and read certificates for 6 of 6 domains; Cert Spotter has 10 of its 10 keyless queries left this hour.

Open digests: [live digest #1](https://github.com/owner/repo/issues/1) · [parked digest #2](https://github.com/owner/repo/issues/2)

<details>
<summary>How to read this</summary>

- 🔴 fail
- 🟡 warn
- 🟢 ok
- 🔵 learned (recorded on first sight and not yet confirmed: pin the value in the config to confirm it)
- ⚪ unknown (not seen this run; never shown as ok)
- ➖ n/a (doesn't apply: the domain's TLD has no RDAP service, so its registry fields and expiry aren't watched)
- ➖ off (optional) (DNSSEC isn't used and isn't required; removing it once it was on is a failure)
- A Certificates row that is unknown or learned only because the certificate logs couldn't be read this run doesn't hold the domain's dot off green.

</details>

## Expiring soon (1)

| Status | Domain | Profile | Expires | Days left | Issue |
|---|---|---|---|---|---|
| 🟡 warn | [example.net](#examplenet) | live | 2026-12-15 | 40 | [live digest #1](https://github.com/owner/repo/issues/1) |

## Live (3)

| Status | Domain | Mail | DNSSEC | Certs | Fail | Warn | Days to expiry | Issue |
|---|---|---|---|---|---|---|---|---|
| 🔴 fail | [example.org](#exampleorg) | no | 🟢 on | 🔴 fail | 1 | 0 | 300 | [live digest #1](https://github.com/owner/repo/issues/1) |
| 🟡 warn | [example.net](#examplenet) | yes | 🟢 on | 🟢 ok | 0 | 1 | 40 | [live digest #1](https://github.com/owner/repo/issues/1) |
| 🟢 ok | [example.com](#examplecom) | yes | 🟢 on | 🟢 ok | 0 | 0 | 300 | none |

## Parked (3)

| Status | Domain | DNSSEC | Certs | Fail | Warn | Days to expiry | Issue |
|---|---|---|---|---|---|---|---|
| 🔴 fail | [old-campaign.test](#old-campaigntest) | 🟢 on | 🟢 ok | 2 | 0 | 300 | [parked digest #2](https://github.com/owner/repo/issues/2) |
| 🟡 warn | [typo-catch.test](#typo-catchtest) | 🟢 on | 🟢 ok | 0 | 1 | unknown | none |
| 🟢 ok | [spare-name.test](#spare-nametest) | 🟢 on | 🟢 ok | 0 | 0 | 300 | none |

**DNSSEC** column: 🟢 on (delegated and validating) · ➖ off (not delegated; optional) · 🔴 broken (removed after being seen on, or not validating) · ⚪ unknown (the sources couldn't be read).<br>
**Certs** column: the Certificates row's own status, as in the domain's details (live and parked only; a registration domain's certificates aren't checked).

## Live details

<a name="exampleorg"></a>
<details open>
<summary>🔴 <b>example.org</b> · live · 1 fail, 0 warn</summary>

Open issue: [live digest #1](https://github.com/owner/repo/issues/1) · registration expires `2027-09-01 (300 days)` · last checked 2026-11-04 06:17 UTC

| Field | Status | Expected | Found |
|---|---|---|---|
| Registrar | 🟢 ok | `Example Registrar, Inc. (IANA 9999)` (learned 2026-11-02, not confirmed) | `Example Registrar, Inc. (IANA 9999)` |
| Nameservers, registry | 🟢 ok | `ns1.provider.test`<br>`ns2.provider.test` (learned 2026-11-02, not confirmed) | `ns1.provider.test`<br>`ns2.provider.test` |
| Nameservers, DNS | 🟢 ok | `ns1.provider.test`<br>`ns2.provider.test` (learned 2026-11-02, not confirmed) | `ns1.provider.test`<br>`ns2.provider.test` |
| Transfer lock | 🟢 ok | `on` (standard) | `on` |
| Registration expiry | 🟢 ok | `more than 60 days away` (standard) | `2027-09-01 (300 days)` |
| Registry last changed | 🟢 ok | `unchanged since last run` (standard) | `2026-01-15T10:00:00Z` |
| DNSSEC at registry | 🟢 ok | `delegated` (standard) | `delegated` |
| DNSSEC validation | 🟢 ok | `validates at cloudflare and google` (standard) | `validates at cloudflare, google` |
| Mail | 🟢 ok | `no` (pinned) | `no: null MX` |
| MX (standard) | 🟢 ok | `0 .` (live no-mail standard) | `0 .` |
| SPF (standard) | 🟢 ok | `v=spf1 -all` (live no-mail standard) | `v=spf1 -all` |
| DMARC (standard) | 🟢 ok | `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s` (live no-mail standard) | `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s` |
| DKIM (standard) | 🟢 ok | `v=DKIM1; p=` (live no-mail standard) | `v=DKIM1; p=` |
| CAA (standard) | 🟢 ok | `only Let's Encrypt` (live no-mail standard) | `0 issue "letsencrypt.org"` |
| @ MX | 🟢 ok | `0 .` (learned 2026-11-02, not confirmed) | `0 .` |
| @ TXT | 🟢 ok | `v=spf1 -all` (learned 2026-11-02, not confirmed) | `v=spf1 -all` |
| @ CAA | 🟢 ok | `0 issue "letsencrypt.org"` (learned 2026-11-02, not confirmed) | `0 issue "letsencrypt.org"` |
| _dmarc TXT | 🟢 ok | `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s` (learned 2026-11-02, not confirmed) | `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s` |
| Certificates | 🔴 fail | issuers: `Let's Encrypt` (pinned) | 2 on record · issuers `Example CA`<br>`Let's Encrypt` · newest 2026-11-03 (`Example CA`) · from crt.sh |

</details>

<a name="examplenet"></a>
<details open>
<summary>🟡 <b>example.net</b> · live · 0 fail, 1 warn</summary>

Open issue: [live digest #1](https://github.com/owner/repo/issues/1) · registration expires `2026-12-15 (40 days)` · last checked 2026-11-04 06:17 UTC

| Field | Status | Expected | Found |
|---|---|---|---|
| Registrar | 🟢 ok | `Example Registrar, Inc. (IANA 9999)` (learned 2026-11-02, not confirmed) | `Example Registrar, Inc. (IANA 9999)` |
| Nameservers, registry | 🟢 ok | `ns1.provider.test`<br>`ns2.provider.test` (learned 2026-11-02, not confirmed) | `ns1.provider.test`<br>`ns2.provider.test` |
| Nameservers, DNS | 🟢 ok | `ns1.provider.test`<br>`ns2.provider.test` (learned 2026-11-02, not confirmed) | `ns1.provider.test`<br>`ns2.provider.test` |
| Transfer lock | 🟢 ok | `on` (standard) | `on` |
| Registration expiry | 🟡 warn | `more than 60 days away` (standard) | `2026-12-15 (40 days)` |
| Registry last changed | 🟢 ok | `unchanged since last run` (standard) | `2026-01-15T10:00:00Z` |
| DNSSEC at registry | 🟢 ok | `delegated` (standard) | `delegated` |
| DNSSEC validation | 🟢 ok | `validates at cloudflare and google` (standard) | `validates at cloudflare, google` |
| Mail | 🟢 ok | `yes` (pinned) | `yes: 10 mail.provider.test.` |
| MX (standard) | 🟢 ok | `a real mail server` (live mail standard) | `10 mail.provider.test.` |
| SPF (standard) | 🟢 ok | `one SPF record, not +all or ?all` (live mail standard) | `v=spf1 include:mail.provider.test -all` |
| DMARC (standard) | 🟢 ok | `p=quarantine or p=reject` (live mail standard) | `v=DMARC1; p=reject; rua=mailto:dmarc@example.net` |
| CAA (standard) | 🟢 ok | `only Let's Encrypt` (live mail standard) | `0 issue "letsencrypt.org"` |
| @ MX | 🟢 ok | `10 mail.provider.test.` (learned 2026-11-02, not confirmed) | `10 mail.provider.test.` |
| @ TXT | 🟢 ok | `v=spf1 include:mail.provider.test -all` (learned 2026-11-02, not confirmed) | `v=spf1 include:mail.provider.test -all` |
| @ CAA | 🟢 ok | `0 issue "letsencrypt.org"` (learned 2026-11-02, not confirmed) | `0 issue "letsencrypt.org"` |
| _dmarc TXT | 🟢 ok | `v=DMARC1; p=reject; rua=mailto:dmarc@example.net` (learned 2026-11-02, not confirmed) | `v=DMARC1; p=reject; rua=mailto:dmarc@example.net` |
| Certificates | 🟢 ok | issuers: `Let's Encrypt` (pinned) | 1 on record · issuers `Let's Encrypt` · newest 2026-09-20 (`Let's Encrypt`) · from crt.sh |

</details>

<a name="examplecom"></a>
<details open>
<summary>🟢 <b>example.com</b> · live · 0 fail, 0 warn</summary>

Open issue: none · registration expires `2027-09-01 (300 days)` · last checked 2026-11-04 06:17 UTC

| Field | Status | Expected | Found |
|---|---|---|---|
| Registrar | 🟢 ok | `Example Registrar, Inc.` (pinned) | `Example Registrar, Inc. (IANA 9999)` |
| Nameservers, registry | 🟢 ok | `ns1.provider.test`<br>`ns2.provider.test` (pinned) | `ns1.provider.test`<br>`ns2.provider.test` |
| Nameservers, DNS | 🟢 ok | `ns1.provider.test`<br>`ns2.provider.test` (pinned) | `ns1.provider.test`<br>`ns2.provider.test` |
| Transfer lock | 🟢 ok | `on` (standard) | `on` |
| Registration expiry | 🟢 ok | `more than 60 days away` (standard) | `2027-09-01 (300 days)` |
| Registry last changed | 🟢 ok | `unchanged since last run` (standard) | `2026-01-15T10:00:00Z` |
| DNSSEC at registry | 🟢 ok | `delegated` (standard) | `delegated` |
| DNSSEC validation | 🟢 ok | `validates at cloudflare and google` (standard) | `validates at cloudflare, google` |
| Mail | 🟢 ok | `yes` (pinned) | `yes: 10 mail.provider.test.` |
| MX (standard) | 🟢 ok | `a real mail server` (live mail standard) | `10 mail.provider.test.` |
| SPF (standard) | 🟢 ok | `one SPF record, not +all or ?all` (live mail standard) | `v=spf1 include:mail.provider.test -all` |
| DMARC (standard) | 🟢 ok | `p=quarantine or p=reject` (live mail standard) | `v=DMARC1; p=reject; rua=mailto:dmarc@example.com` |
| CAA (standard) | 🟢 ok | `only Let's Encrypt` (live mail standard) | `0 issue "letsencrypt.org"` |
| @ MX | 🟢 ok | `10 mail.provider.test.` (learned 2026-11-02, not confirmed) | `10 mail.provider.test.` |
| @ TXT | 🟢 ok | `v=spf1 include:mail.provider.test -all` (learned 2026-11-02, not confirmed) | `v=spf1 include:mail.provider.test -all` |
| @ CAA | 🟢 ok | `0 issue "letsencrypt.org"` (learned 2026-11-02, not confirmed) | `0 issue "letsencrypt.org"` |
| _dmarc TXT | 🟢 ok | `v=DMARC1; p=reject; rua=mailto:dmarc@example.com` (learned 2026-11-02, not confirmed) | `v=DMARC1; p=reject; rua=mailto:dmarc@example.com` |
| Certificates | 🟢 ok | issuers: `Let's Encrypt` (pinned) | 1 on record · issuers `Let's Encrypt` · newest 2026-09-20 (`Let's Encrypt`) · from crt.sh |

</details>

## Parked details

<a name="old-campaigntest"></a>
<details>
<summary>🔴 <b>old-campaign.test</b> · parked · 2 fail, 0 warn</summary>

Open issue: [parked digest #2](https://github.com/owner/repo/issues/2) · registration expires `2027-09-01 (300 days)` · last checked 2026-11-04 06:17 UTC

| Field | Status | Expected | Found |
|---|---|---|---|
| Registrar | 🟢 ok | `Example Registrar, Inc. (IANA 9999)` (learned 2026-11-02, not confirmed) | `Example Registrar, Inc. (IANA 9999)` |
| Nameservers, registry | 🔴 fail | `ns1.provider.test`<br>`ns2.provider.test` (learned 2026-11-02, not confirmed) | `ns1.elsewhere.test`<br>`ns2.elsewhere.test` |
| Nameservers, DNS | 🔴 fail | `ns1.provider.test`<br>`ns2.provider.test` (learned 2026-11-02, not confirmed) | `ns1.elsewhere.test`<br>`ns2.elsewhere.test` |
| Transfer lock | 🟢 ok | `on` (standard) | `on` |
| Registration expiry | 🟢 ok | `more than 60 days away` (standard) | `2027-09-01 (300 days)` |
| Registry last changed | 🟢 ok | `unchanged since last run` (standard) | `2026-11-02T21:40:00Z` |
| DNSSEC at registry | 🟢 ok | `delegated` (standard) | `delegated` |
| DNSSEC validation | 🟢 ok | `validates at cloudflare and google` (standard) | `validates at cloudflare, google` |
| @ MX | 🟢 ok | `0 .` (parked standard) | `0 .` |
| @ TXT (SPF) | 🟢 ok | `v=spf1 -all` (parked standard) | `v=spf1 -all` |
| _dmarc TXT | 🟢 ok | `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s` (parked standard) | `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s` |
| DKIM probe | 🟢 ok | `v=DKIM1; p=` (parked standard) | `v=DKIM1; p=` |
| @ CAA | 🟢 ok | `0 issue ";"` (parked standard) | `0 issue ";"` |
| Certificates | 🟢 ok | issuers: none (parked standard) | 0 on record · from crt.sh |

</details>

<a name="typo-catchtest"></a>
<details>
<summary>🟡 <b>typo-catch.test</b> · parked · 0 fail, 1 warn, 6 unknown</summary>

Open issue: none · registration expires unknown · last checked 2026-11-04 06:17 UTC

| Field | Status | Expected | Found |
|---|---|---|---|
| Registry did not answer | 🟡 warn | an answer from the domain's registry (its RDAP service) | `registry lookup failed (RDAP: HTTP 429 for typo-catch.test, after 2 retries; next run tries again); registry checks skipped this run` |
| Registrar | ⚪ unknown | `Example Registrar, Inc. (IANA 9999)` (learned 2026-11-02, not confirmed) | unknown (last seen `Example Registrar, Inc. (IANA 9999)` on 2026-11-03) |
| Nameservers, registry | ⚪ unknown | `ns1.provider.test`<br>`ns2.provider.test` (learned 2026-11-02, not confirmed) | unknown (last seen `ns1.provider.test`<br>`ns2.provider.test` on 2026-11-03) |
| Nameservers, DNS | 🟢 ok | `ns1.provider.test`<br>`ns2.provider.test` (learned 2026-11-02, not confirmed) | `ns1.provider.test`<br>`ns2.provider.test` |
| Transfer lock | ⚪ unknown | `on` (standard) | unknown (last seen `on` on 2026-11-03) |
| Registration expiry | ⚪ unknown | `more than 60 days away` (standard) | unknown (last seen `2027-09-01 (301 days)` on 2026-11-03) |
| Registry last changed | ⚪ unknown | `unchanged since last run` (standard) | unknown (last seen `2026-01-15T10:00:00Z` on 2026-11-03) |
| DNSSEC at registry | ⚪ unknown | `delegated` (standard) | unknown (last seen `delegated` on 2026-11-03) |
| DNSSEC validation | 🟢 ok | `validates at cloudflare and google` (standard) | `validates at cloudflare, google` |
| @ MX | 🟢 ok | `0 .` (parked standard) | `0 .` |
| @ TXT (SPF) | 🟢 ok | `v=spf1 -all` (parked standard) | `v=spf1 -all` |
| _dmarc TXT | 🟢 ok | `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s` (parked standard) | `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s` |
| DKIM probe | 🟢 ok | `v=DKIM1; p=` (parked standard) | `v=DKIM1; p=` |
| @ CAA | 🟢 ok | `0 issue ";"` (parked standard) | `0 issue ";"` |
| Certificates | 🟢 ok | issuers: none (parked standard) | 0 on record · from crt.sh |

</details>

<a name="spare-nametest"></a>
<details>
<summary>🟢 <b>spare-name.test</b> · parked · 0 fail, 0 warn</summary>

Open issue: none · registration expires `2027-09-01 (300 days)` · last checked 2026-11-04 06:17 UTC

| Field | Status | Expected | Found |
|---|---|---|---|
| Registrar | 🟢 ok | `Example Registrar, Inc. (IANA 9999)` (learned 2026-11-02, not confirmed) | `Example Registrar, Inc. (IANA 9999)` |
| Nameservers, registry | 🟢 ok | `ns1.provider.test`<br>`ns2.provider.test` (learned 2026-11-02, not confirmed) | `ns1.provider.test`<br>`ns2.provider.test` |
| Nameservers, DNS | 🟢 ok | `ns1.provider.test`<br>`ns2.provider.test` (learned 2026-11-02, not confirmed) | `ns1.provider.test`<br>`ns2.provider.test` |
| Transfer lock | 🟢 ok | `on` (standard) | `on` |
| Registration expiry | 🟢 ok | `more than 60 days away` (standard) | `2027-09-01 (300 days)` |
| Registry last changed | 🟢 ok | `unchanged since last run` (standard) | `2026-01-15T10:00:00Z` |
| DNSSEC at registry | 🟢 ok | `delegated` (standard) | `delegated` |
| DNSSEC validation | 🟢 ok | `validates at cloudflare and google` (standard) | `validates at cloudflare, google` |
| @ MX | 🟢 ok | `0 .` (parked standard) | `0 .` |
| @ TXT (SPF) | 🟢 ok | `v=spf1 -all` (parked standard) | `v=spf1 -all` |
| _dmarc TXT | 🟢 ok | `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s` (parked standard) | `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s` |
| DKIM probe | 🟢 ok | `v=DKIM1; p=` (parked standard) | `v=DKIM1; p=` |
| @ CAA | 🟢 ok | `0 issue ";"` (parked standard) | `0 issue ";"` |
| Certificates | 🟢 ok | issuers: none (parked standard) | 0 on record · from crt.sh |

</details>
