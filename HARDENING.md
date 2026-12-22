# Hardening a domain: what to enter

Exact values for the records domain-watch expects, ready to copy into a registrar or DNS provider's form. Field names differ between providers; the notes say what each value means so it lands in the right box. After saving, give it an hour, then run the watch (Actions, domain-watch, Run workflow) and check the dashboard.

## A parked domain (owned, not used)

A parked domain receives no mail, sends no mail and needs no certificate. Five changes, and a sixth that's optional:

| # | Type | Host name | Value | Other fields |
|---|------|-----------|-------|--------------|
| 1 | MX | `@` | `.` | Priority `0` |
| 2 | TXT (SPF) | `@` | `v=spf1 -all` | |
| 3 | TXT (DMARC) | `_dmarc` | `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s` | |
| 4 | TXT (DKIM) | `*._domainkey` | `v=DKIM1; p=` | |
| 5 | CAA | `@` | `;` | Flag `0`, tag (type) `issue` |
| 6 | DNSSEC | | | Optional. Turn it on if the registrar makes it a simple switch |

Before you start: delete the registrar's existing MX records and replace, rather than add to, any existing SPF or DMARC record. A domain must end up with exactly one SPF record and one DMARC record.

What the preview should show, with `example.com` standing for the domain:

```
example.com                 MX    0 .
example.com                 TXT   "v=spf1 -all"
_dmarc.example.com          TXT   "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s"
*._domainkey.example.com    TXT   "v=DKIM1; p="
example.com                 CAA   0 issue ";"
```

Mistakes that are easy to make in the form:

- **The 0 goes in Priority (MX) or Flag (CAA), never in Host name.** If the preview starts `0.example.com`, the record is on the wrong name. When the apex has no MX at all, the watch points out a null MX sitting at `0.example.com`; otherwise it only reports the apex MX as wrong.
- **The MX points to a single dot**, `.`, meaning "no mail server". A preview of `MX 0 0` is wrong. If the form refuses `.`, stop and raise it with the Build chat rather than enter something else: the parked standard is fixed in the watch's code, so accepting a different value is a code change, not a setting.
- **DMARC must start with `v=DMARC1;`.** Without it, mail servers ignore the record.
- **Check first that the domain doesn't forward web visitors** to another site over HTTPS. The CAA record above forbids every certificate, which would break that forwarding.
- **Add no other CAA records to a parked domain.** Anything besides `0 issue ";"`, such as an `iodef` contact or one a DNS provider adds itself, is reported as a warning.
- On IONOS, DNSSEC is a setting on the domain, and IONOS publishes the matching registry record itself when it also hosts the DNS.

## A parked domain on Cloudflare DNS

Enter the same five records as any parked domain, with CAA `0 issue ";"`. Then turn off Universal SSL: in Cloudflare, SSL/TLS, then Edge Certificates, choose Disable Universal SSL. While Universal SSL is on, Cloudflare adds its own hidden CAA entries to any zone that has a CAA record, so the parked `0 issue ";"` would quietly allow its authorities after all. With it off, Cloudflare adds nothing and orders no certificate. That's safe for a parked domain when the zone has no A, AAAA or CNAME records, since nothing is served that would need a certificate. If the zone has any of those, find out what they serve before turning it off.

## DNSSEC is optional, but its loss alerts

The watch doesn't require DNSSEC for any domain, parked or live. A domain without it shows "➖ off (optional)" on the dashboard and never alerts for it. Once the watch has seen DNSSEC on for a domain, two things fail:

- **DNSSEC removed**, if the DS record later disappears from the registry. Removing DNSSEC is a known step in taking a domain over. If you turn it off on purpose, run the workflow once with `relearn` set to the domain, so the watch accepts that.
- **DNSSEC doesn't validate**, if the DS record is there but the resolvers can't verify the signatures. This usually means the DS record and the DNS provider's keys don't match, and it makes the domain unreachable for many people.

To require DNSSEC for a domain, add `dnssec = "required"` to its entry in `instance/config.toml`. Then a domain without DNSSEC fails.

## A live domain that doesn't handle mail

A website with no mail of its own. The watch learns this from its MX, a null MX meaning no mail, or you can pin `mail = false` in its entry. It's held to parked's mail rules, plus a CAA record that names its certificate authorities:

| # | Type | Host name | Value | Other fields |
|---|------|-----------|-------|--------------|
| 1 | MX | `@` | `.` | Priority `0` |
| 2 | TXT (SPF) | `@` | `v=spf1 -all` | |
| 3 | TXT (DMARC) | `_dmarc` | `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s` | |
| 4 | TXT (DKIM) | `*._domainkey` | `v=DKIM1; p=` | |
| 5 | CAA | `@` | one record per authority that issues its certificates, e.g. `letsencrypt.org` | Flag `0`, tag `issue` |

Every row is required: a missing or different value is a failure. For CAA, a record allowing an authority that isn't among the domain's expected issuers is a failure too. The expected issuers are `cert_issuers` if the entry pins them, otherwise those learned on first sight plus every issuer of a certificate on record.

**Before adding CAA**, open the domain's Certificates row on the dashboard and see which authorities issue its certificates, and include every one of them. If the row is empty ("not checked yet"), wait for the rota to check it first. A CAA record that leaves out an authority the site already uses blocks its next certificate, and the watch reports anything beyond the expected issuers as a failure.

## A live domain that handles mail

The watch learns this from a real MX, or you can pin `mail = true`. Mail records come from the mail provider and stay as they are. The watch holds them to a floor:

| What | The floor | Below it |
|------|-----------|----------|
| MX | a real mail server | none: a failure |
| SPF | exactly one `v=spf1` record, ending `~all` or `-all`, listing every service that sends as the domain | none, two, or `+all` / `?all`: a failure |
| DMARC | `p=quarantine` or `p=reject` (reject once the reports look clean) | none: a failure; `p=none`, which only reports: a warning |
| CAA | one `issue` record per authority that issues the site's certificates | none: a warning; an authority beyond the expected issuers: a failure |

DKIM is set up through the mail provider, who knows the selectors; the watch doesn't check it for a domain with mail.

**Before adding CAA**, open the domain's Certificates row on the dashboard and see which authorities issue its certificates, and include every one of them. If the row is empty ("not checked yet"), wait for the rota to check it first. A CAA record that leaves out an authority the site already uses blocks its next certificate, and the watch reports anything beyond the expected issuers as a failure.

## A live domain on Cloudflare DNS

Live domains keep their own mail and web records. The CAA records harden them. DNSSEC (rows 1 and 2) is recommended where the registrar makes it easy, but it's optional, and it's the step to skip if it isn't easy.

| # | Where | What |
|---|-------|------|
| 1 | Cloudflare: DNS, then Settings | Optional, recommended: enable DNSSEC. Cloudflare shows a DS record. |
| 2 | The registrar | Give the registrar the DS record exactly as Cloudflare shows it (key tag, algorithm, digest type, digest, and for IONOS the public key too). See the IONOS note below. |
| 3 | Cloudflare: DNS, then Records | Four CAA records on `@`, each flag `0`, tag `issue`: `letsencrypt.org`, `pki.goog`, `ssl.com` and `sectigo.com`. No `digicert.com` record: Cloudflare publishes that one itself (see below). Add one more for any other authority on the domain's Certificates row (see "Before adding CAA" above). |
| 4 | `instance/config.toml` | In the domain's entry, all five names, DigiCert included: `cert_issuers = ["Google Trust Services", "Let's Encrypt", "SSL.com", "Sectigo", "DigiCert"]`, plus any other authority you added in row 3. |

The rule: four visible records, five pinned names. The fifth authority, DigiCert, needs no record of yours, because Cloudflare publishes it. With Universal SSL on and any CAA record in the zone, Cloudflare adds `0 issue "digicert.com; cansignhttpexchanges=yes"` and its `issuewild` twin to the zone's CAA answer. No record in the dashboard creates that entry, and none removes it. The watch saw it on one of these zones on 2026-10-08, before any DigiCert record existed there, and on 2026-11-28 two zones still returned it just after their visible `digicert.com` records were deleted. So the recipe adds no `digicert.com` record. Row 4 still pins all five because the watch checks the published answer, not the dashboard's list: every authority in that answer must be among the domain's expected issuers, or the watch reports CAA as broader than expected. Cloudflare's own page on this (Edge Certificates, CAA records) lists four authorities and says the list isn't complete. Check the domain's CAA row on the dashboard after the next run.

**Never copy a CAA set from another zone.** These four records are for a domain on Cloudflare DNS with Universal SSL on. A domain on other DNS lists only the authority on its own Certificates row (see "Before adding CAA" above).

Do the DS record carefully: a wrong one makes the domain unreachable for anyone whose resolver checks signatures. Harden a parked domain first as practice.

**IONOS with Cloudflare DNS.** IONOS has no self-service DS setting for domains on external nameservers; its DNSSEC switch works only with IONOS's own nameservers. Instead: turn off Domain Guard on the domain, email transfer@ionos.com with the subject "Manual DS record required for external DNS provider", the domain name and the values from Cloudflare's DNSSEC panel in IONOS's JSON template (keyTag, alg, digestType, digest, and keyData with flags, protocol, alg and pubKey), then turn Domain Guard back on once IONOS confirms. Enabling DNSSEC in Cloudflare first is harmless: nothing checks the signatures until the DS record is at the registry.

After the CAA records are in, run the workflow once with `relearn` set to the domain, so the dashboard takes the new CAA as its baseline instead of flagging the change.

## Registration only: a domain listed for sale

A domain listed on a marketplace such as Afternic or Sedo usually points at the marketplace's nameservers, and the marketplace controls its DNS: its sale page, its MX, its TXT. Its records can never meet the parked standard, and fixing them isn't yours to do while it's listed. Give it `profile = "registration"` in `instance/config.toml`. The watch then checks only what stays yours: the registrar, the nameservers (at the registry and in DNS), the transfer lock, the registration expiry, the registry's last-changed date and DNSSEC (optional, as for every domain). It checks no mail records, no CAA, no certificates and no other records. Its alerts go in the parked digest, and the dashboard lists it in its own Registration only table.

Nothing to enter at the registrar beyond keeping the transfer lock on. When the listing ends, set the profile back to `parked` (or `live`) and harden the domain as above.
