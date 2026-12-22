"""RDAP: the registry's own record of a domain. The server for each top-level domain comes from
IANA's bootstrap file. A top-level domain the bootstrap doesn't list has no RDAP service at all
(several country codes don't run one), which is a fact about the domain, not an outage. rdap.org
is asked only when the bootstrap file itself can't be had."""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set

from ..http import FetchError

BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
FALLBACK = "https://rdap.org/"
HOST_GAP = 0.5        # seconds between calls to one registry's RDAP server
DEFAULT_GAPS = {"rdap.gmoregistry.net": 2.0}   # registries that want more: GMO (.shop, .tokyo) said 429 at 0.5 s
HOST_GAPS = dict(DEFAULT_GAPS)
FALLBACK_GAP = 1.1    # rdap.org allows 10 requests in 10 seconds
BACKOFF = (2.0, 5.0)  # after "429 Too Many Requests": wait, retry; wait longer, retry once more


class NoRdapService(Exception):
    """The top-level domain has no RDAP service listed with IANA."""

    def __init__(self, tld: str):
        super().__init__(f"no RDAP service for .{tld}")
        self.tld = tld


@dataclass
class Registration:
    registrar: str = ""
    registrar_iana_id: str = ""
    nameservers: Set[str] = field(default_factory=set)
    statuses: Set[str] = field(default_factory=set)
    expiry: str = ""            # ISO date-time, as the registry gives it
    last_changed: str = ""
    delegation_signed: Optional[bool] = None


def status_words(s: str) -> str:
    """'clientTransferProhibited' and 'client transfer prohibited' both become the latter."""
    s = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", s.strip())
    return " ".join(s.lower().split())


class Rdap:
    def __init__(self, fetch: Callable):
        self.fetch = fetch
        self._servers: Optional[Dict[str, str]] = None
        self._bootstrap_ok = False
        self._last: Dict[str, float] = {}         # RDAP host -> when it was last asked

    def server_for(self, domain: str) -> str:
        if self._servers is None:
            self._servers = {}
            try:
                status, body = self.fetch(BOOTSTRAP)
                if status == 200 and isinstance(body, dict):
                    self._bootstrap_ok = True
                    for tlds, urls in body.get("services", []):
                        https = [u for u in urls if u.startswith("https://")] or urls
                        for t in tlds:
                            self._servers[t.lower()] = https[0]
            except FetchError:
                pass
        tld = domain.rsplit(".", 1)[-1].lower()
        if self._bootstrap_ok and tld not in self._servers:
            raise NoRdapService(tld)
        base = self._servers.get(tld, FALLBACK)
        return base if base.endswith("/") else base + "/"

    def lookup(self, domain: str) -> Registration:
        """A 429 is retried after BACKOFF's waits. Retry-After isn't honoured: fetch_json doesn't
        return response headers, so the fixed waits stand in for it."""
        url = self.server_for(domain) + "domain/" + domain
        status, body = 0, None
        for wait in (0.0,) + tuple(BACKOFF):
            if wait:
                time.sleep(wait)
            self._pace(url)
            try:
                status, body = self.fetch(url, {"Accept": "application/rdap+json, application/json"})
            except FetchError as e:
                if "HTTP 429" not in str(e):
                    raise
                status, body = 429, None
            if status != 429:
                break
        if status == 429:
            raise FetchError(f"RDAP: HTTP 429 for {domain}, after {len(BACKOFF)} retries; next run tries again")
        if status == 404:
            raise FetchError(f"RDAP: {domain} not found at the registry")
        if status != 200 or not isinstance(body, dict):
            raise FetchError(f"RDAP: HTTP {status} for {domain}")
        return parse(body)

    def _pace(self, url: str) -> None:
        host = url.split("/")[2]
        gap = FALLBACK_GAP if url.startswith(FALLBACK) else HOST_GAPS.get(host, HOST_GAP)
        wait = self._last.get(host, -gap) + gap - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self._last[host] = time.monotonic()


def parse(body: dict) -> Registration:
    r = Registration()
    for ent in body.get("entities", []) or []:
        if "registrar" in [x.lower() for x in ent.get("roles", [])]:
            for item in (ent.get("vcardArray") or [None, []])[1]:
                if item and item[0] == "fn":
                    r.registrar = str(item[3])
            for pid in ent.get("publicIds", []) or []:
                if "iana" in pid.get("type", "").lower():
                    r.registrar_iana_id = str(pid.get("identifier", ""))
    r.nameservers = {ns.get("ldhName", "").lower().rstrip(".") for ns in body.get("nameservers", []) or [] if ns.get("ldhName")}
    r.statuses = {status_words(s) for s in body.get("status", []) or []}
    for ev in body.get("events", []) or []:
        action = ev.get("eventAction", "").lower()
        if action == "expiration":
            r.expiry = ev.get("eventDate", "")
        elif action == "last changed":
            r.last_changed = ev.get("eventDate", "")
    sec = body.get("secureDNS")
    if isinstance(sec, dict) and "delegationSigned" in sec:
        r.delegation_signed = bool(sec.get("delegationSigned"))
    return r
