"""Certificate transparency, through crt.sh's public JSON search, read without a key. Cert
Spotter (certspotter.py) is asked when crt.sh doesn't answer. A certificate is identified by its
serial number, which both report, so moving between them never makes an old one look new."""
from __future__ import annotations

import re
import time
import urllib.parse
from dataclasses import dataclass
from typing import Callable, Dict, List

from ..http import FetchError

CRTSH = "https://crt.sh/"
RETRY_PAUSE = 2.0     # seconds before crt.sh's one retry


@dataclass
class Cert:
    serial: str        # hex, lower case, no leading zeros: the identity both sources share
    issuer: str        # the issuer's organisation, e.g. "Let's Encrypt"
    issuer_name: str   # the full issuer distinguished name
    names: str
    not_before: str
    not_after: str
    link: str          # where a person can look at it
    crtsh_id: int = 0  # crt.sh's own id, when the answer came from crt.sh


def organisation(dn: str) -> str:
    m = re.search(r"(?:^|,\s*)O=(\"[^\"]*\"|[^,]*)", dn)
    return (m.group(1).strip('"') if m else dn).strip()


def serial_hex(s: str) -> str:
    return s.strip().lower().replace(":", "").lstrip("0") or "0"


def certificates(fetch: Callable, domain: str, timeout: float = 30) -> List[Cert]:
    """crt.sh: the domain itself, then its subdomains."""
    seen: Dict[str, Cert] = {}
    for q in (domain, "%." + domain):
        url = CRTSH + "?" + urllib.parse.urlencode({"q": q, "output": "json", "exclude": "expired", "deduplicate": "Y"})
        for row in _crtsh_rows(fetch, url, timeout):
            serial = serial_hex(str(row.get("serial_number", "")))
            if serial != "0" and serial not in seen:
                dn = row.get("issuer_name", "")
                seen[serial] = Cert(serial, organisation(dn), dn, row.get("name_value", "").replace("\n", ", "),
                                    _utc(row.get("not_before", "")), _utc(row.get("not_after", "")),
                                    f"https://crt.sh/?id={row.get('id')}", int(row.get("id", 0)))
    return sorted(seen.values(), key=lambda c: (c.not_before, c.serial))


def _crtsh_rows(fetch: Callable, url: str, timeout: float) -> list:
    """When crt.sh is overloaded it answers 404, a 5xx or an HTML page, all of which mean "try
    again", so each gets one retry. fetch_json's own retry covers only 5xx, so it is switched off
    here; RDAP, where a 404 means "no such domain", keeps it."""
    problem = ""
    for attempt in range(2):
        if attempt:
            time.sleep(RETRY_PAUSE)
        try:
            status, body = fetch(url, None, timeout=timeout, retries=0)
        except FetchError as e:
            problem = str(e)
            continue
        if status == 200 and isinstance(body, list):
            return body
        problem = f"crt.sh: HTTP {status}"
    raise FetchError(problem)


def _utc(t: str) -> str:
    """crt.sh gives UTC times without a zone; Cert Spotter writes them with Z. Make them alike."""
    t = t.strip()
    return t if not t or t.endswith("Z") or "+" in t[10:] else t + "Z"
