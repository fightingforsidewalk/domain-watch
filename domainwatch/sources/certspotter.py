"""Cert Spotter's public issuances API, read without a key: the certificate transparency source
for when crt.sh doesn't answer. It reports certificates as DER rather than with a serial field,
so the serial is read out of the DER, to match what crt.sh reports."""
from __future__ import annotations

import base64
import datetime as dt
import urllib.parse
from typing import Callable, Dict, List, Tuple

from ..http import FetchError
from .ct import Cert, _utc, organisation, serial_hex

CERTSPOTTER = "https://api.certspotter.com/v1/issuances"
MAX_PAGES = 5         # 10 unauthenticated queries an hour (x-ratelimit-limit, 2026-10-06); a domain here needs two
LIMIT = 10            # keyless queries allowed per hour
PER_READ = 2          # a domain's read: its page, then the empty page that says it's done


class Allowance:
    """Cert Spotter's keyless allowance, counted across runs: the times of the queries made in
    the last hour, kept in state. A read starts only if a whole one fits, and the fetch it is
    given refuses once the hour's queries are used, so a long read can't go over either."""

    def __init__(self, calls: List[str], now: dt.datetime, limit: int = LIMIT):
        hour_ago = now - dt.timedelta(hours=1)
        self.now, self.limit = now, limit
        self.calls = [c for c in calls if _when(c) > hour_ago]

    def left(self) -> int:
        return self.limit - len(self.calls)

    def fetcher(self, fetch: Callable) -> Callable:
        def counted(url, headers=None, **kw):
            if self.left() <= 0:
                raise FetchError("api.certspotter.com: this hour's keyless allowance is used up")
            self.calls.append(self.now.isoformat(timespec="seconds"))
            return fetch(url, headers, **kw)
        return counted


def _when(stamp: str) -> dt.datetime:
    try:
        t = dt.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except ValueError:
        return dt.datetime.min.replace(tzinfo=dt.timezone.utc)
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def certificates(fetch: Callable, domain: str, timeout: float = 30) -> List[Cert]:
    """Every unexpired issuance for the domain and its subdomains, paged by id until an empty page."""
    seen: Dict[str, Cert] = {}
    after = ""
    for _ in range(MAX_PAGES):
        params: List[Tuple[str, str]] = [("domain", domain), ("include_subdomains", "true"),
                                         ("expand", "dns_names"), ("expand", "issuer"), ("expand", "cert_der")]
        if after:
            params.append(("after", after))
        status, body = fetch(CERTSPOTTER + "?" + urllib.parse.urlencode(params), None, timeout=timeout)
        if status != 200 or not isinstance(body, list):
            code = body.get("code") if isinstance(body, dict) else ""
            raise FetchError(f"api.certspotter.com: HTTP {status}" + (f" ({code})" if code else ""))
        if not body:
            return sorted(seen.values(), key=lambda c: (c.not_before, c.serial))
        for item in body:
            serial = serial_from_der(item.get("cert_der", ""))
            if serial and serial not in seen:
                issuer = item.get("issuer") or {}
                dn = issuer.get("name", "")
                seen[serial] = Cert(serial, issuer.get("friendly_name") or organisation(dn), dn,
                                    ", ".join(item.get("dns_names") or []), _utc(item.get("not_before", "")),
                                    _utc(item.get("not_after", "")), f"https://crt.sh/?serial={serial}")
        after = str(body[-1].get("id", ""))
    raise FetchError(f"api.certspotter.com: more than {MAX_PAGES} pages of certificates")


def serial_from_der(b64: str) -> str:
    """The serial number from a certificate's DER: Certificate, then tbsCertificate, then an
    optional [0] version, then the serial INTEGER. "" if the bytes don't have that shape."""
    try:
        der = base64.b64decode(b64, validate=True)
        _, i, _ = _tlv(der, 0)          # Certificate SEQUENCE: step inside
        _, i, _ = _tlv(der, i)          # tbsCertificate SEQUENCE: step inside
        tag, v, n = _tlv(der, i)
        if tag == 0xA0:                 # version, present in every v3 certificate
            tag, v, n = _tlv(der, v + n)
        if tag != 0x02 or v + n > len(der):
            return ""
        return serial_hex(der[v:v + n].hex())
    except (ValueError, IndexError):
        return ""


def _tlv(der: bytes, i: int) -> Tuple[int, int, int]:
    """(tag, where the value starts, its length) for the DER element at i."""
    tag, n = der[i], der[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        if not 0 < k <= 4:
            raise ValueError("unsupported DER length")
        n = int.from_bytes(der[i:i + k], "big")
        i += k
    return tag, i, n
