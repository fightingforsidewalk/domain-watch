"""DNS over HTTPS, JSON flavour, from two public resolvers. The AD flag in the answer says the
resolver validated DNSSEC for it."""
from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

RESOLVERS = {
    "cloudflare": "https://cloudflare-dns.com/dns-query",
    "google": "https://dns.google/resolve",
}
TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "DS": 43, "DNSKEY": 48, "CAA": 257}
NXDOMAIN = 3


@dataclass
class Answer:
    resolver: str
    status: int
    ad: bool
    data: List[str] = field(default_factory=list)   # raw data strings for the asked type


def query(fetch: Callable, resolver: str, name: str, rtype: str) -> Answer:
    url = RESOLVERS[resolver] + "?" + urllib.parse.urlencode({"name": name, "type": rtype, "do": "1", "cd": "0"})
    status, body = fetch(url, {"Accept": "application/dns-json"})
    if status != 200 or not isinstance(body, dict):
        from ..http import FetchError
        raise FetchError(f"{resolver} resolver: HTTP {status}")
    rcode = int(body.get("Status", -1))
    if rcode not in (0, NXDOMAIN):
        from ..http import FetchError
        raise FetchError(f"{resolver} resolver: DNS status {rcode} for {name} {rtype}")
    want = TYPES[rtype]
    data = [a.get("data", "") for a in body.get("Answer", []) or [] if a.get("type") == want]
    return Answer(resolver, int(body.get("Status", -1)), bool(body.get("AD")), data)


def query_both(fetch: Callable, name: str, rtype: str) -> List[Answer]:
    return [query(fetch, r, name, rtype) for r in RESOLVERS]


# ── normalising answers so two resolvers, and the expected records, can be compared ──

def name(n: str) -> str:
    return n.strip().lower().rstrip(".")


def txt(data: str) -> str:
    """A TXT answer arrives quoted, sometimes split into several quoted strings. Join them."""
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', data)
    if not parts:
        return data.strip()
    return "".join(p.replace('\\"', '"').replace("\\\\", "\\") for p in parts)


def mx(data: str) -> str:
    bits = data.split()
    if len(bits) != 2:
        return data.strip().lower()
    host = bits[1].lower()
    if not host.endswith("."):
        host += "."
    return f"{int(bits[0])} {host}"


def caa(data: str) -> Tuple[int, str, str]:
    """Presentation form `0 issue ";"`, or the generic form `\\# 7 00 05 69 73 73 75 65 3b`
    that some resolvers use for record types they don't format."""
    d = data.strip()
    if d.startswith("\\#"):
        hexbytes = bytes.fromhex("".join(d.split()[2:]))
        flags, taglen = hexbytes[0], hexbytes[1]
        tag = hexbytes[2:2 + taglen].decode("ascii", "replace").lower()
        value = hexbytes[2 + taglen:].decode("utf-8", "replace")
        return flags, tag, value
    m = re.match(r'^(\d+)\s+(\S+)\s+(.*)$', d)
    if not m:
        return -1, "?", d
    value = m.group(3).strip()
    if value.startswith('"') and value.endswith('"') and len(value) >= 2:
        value = value[1:-1]
    return int(m.group(1)), m.group(2).lower(), value


def caa_text(c: Tuple[int, str, str]) -> str:
    return f'{c[0]} {c[1]} "{c[2]}"'


def normalise(rtype: str, data: str) -> str:
    rtype = rtype.upper()
    if rtype == "TXT":
        return txt(data)
    if rtype == "MX":
        return mx(data)
    if rtype == "CAA":
        return caa_text(caa(data))
    if rtype in ("CNAME", "NS"):
        return name(data) + "."
    return data.strip().lower()
