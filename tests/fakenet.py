"""A pretend internet for the tests: DoH resolvers, RDAP, crt.sh, Cert Spotter and GitHub, all
answering from dictionaries the test can change. Nothing here touches the network."""
from __future__ import annotations

import base64
import copy
import json
import urllib.parse
from typing import Any, Dict, List, Tuple

from domainwatch.sources.doh import TYPES

BOT = "github-actions[bot]"     # who the workflow's token acts as


def parked_dns(domain: str) -> Dict[Tuple[str, str], List[str]]:
    return {
        (domain, "NS"): ["ns1.provider.test.", "ns2.provider.test."],
        (domain, "SOA"): [f"ns1.provider.test. hostmaster.{domain}. 1 7200 3600 86400 300"],
        (domain, "MX"): ["0 ."],
        (domain, "TXT"): ['"v=spf1 -all"'],
        (f"_dmarc.{domain}", "TXT"): ['"v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s"'],
        (f"domainwatch-probe._domainkey.{domain}", "TXT"): ['"v=DKIM1; p="'],
        (domain, "CAA"): ['0 issue ";"'],
    }


def rdap_body(registrar="Example Registrar, Inc.", iana="9999", ns=("ns1.provider.test", "ns2.provider.test"),
              status=("client transfer prohibited", "client delete prohibited"), expiry="2027-09-01T00:00:00Z",
              last_changed="2026-01-15T10:00:00Z", signed=True) -> dict:
    return {
        "objectClassName": "domain",
        "entities": [{"roles": ["registrar"], "publicIds": [{"type": "IANA Registrar ID", "identifier": iana}],
                      "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", registrar]]]}],
        "nameservers": [{"ldhName": n.upper()} for n in ns],
        "status": list(status),
        "events": [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
                   {"eventAction": "expiration", "eventDate": expiry},
                   {"eventAction": "last changed", "eventDate": last_changed}],
        "secureDNS": {"delegationSigned": signed},
    }


class FakeNet:
    def __init__(self):
        self.dns: Dict[str, Dict[Tuple[str, str], List[str]]] = {"cloudflare": {}, "google": {}}
        self.ad: Dict[str, bool] = {"cloudflare": True, "google": True}
        self.down: set = set()                    # hosts or resolver names that fail
        self.servfail: set = set()                # (resolver, name, type) answered with DNS status 2
        self.rdap: Dict[str, dict] = {}
        self.rdap_429: Dict[str, int] = {}        # domain -> how many 429s its registry answers first
        self.certs: Dict[str, List[dict]] = {}    # crt.sh rows; Cert Spotter describes the same certificates
        self.crtsh_fail: List[str] = []           # HTTP codes crt.sh answers its next calls with, one per call
        self.crtsh_hides: set = set()             # serials crt.sh leaves out of its answers
        self.gh_issues: List[dict] = []
        self.gh_clock = "2026-10-06T12:00:00Z"   # what GitHub records as the time the watch closed an issue
        self.gh_comments: List[Tuple[int, str]] = []
        self.calls: List[Tuple[str, str, Any]] = []

    def add_dns(self, records: Dict[Tuple[str, str], List[str]]):
        for r in ("cloudflare", "google"):
            self.dns[r].update(copy.deepcopy(records))

    def set_dns(self, name, rtype, values, resolver=None):
        for r in ([resolver] if resolver else ["cloudflare", "google"]):
            self.dns[r][(name, rtype)] = list(values)

    # the fetch function the code under test calls
    def __call__(self, url, headers=None, *, method="GET", body=None, timeout=20, retries=1):
        from domainwatch.http import FetchError
        self.calls.append((method, url, body))
        u = urllib.parse.urlsplit(url)
        q = dict(urllib.parse.parse_qsl(u.query))
        host = u.hostname
        if host in self.down:
            raise FetchError(f"{host}: unreachable (test)")
        if host in ("cloudflare-dns.com", "dns.google"):
            res = "cloudflare" if host == "cloudflare-dns.com" else "google"
            if res in self.down:
                raise FetchError(f"{host}: unreachable (test)")
            name, rtype = q["name"].lower().rstrip("."), q["type"]
            if (res, name, rtype) in self.servfail:
                return 200, {"Status": 2, "AD": False}
            data = self.dns[res].get((name, rtype))
            if data is None:
                return 200, {"Status": 0, "AD": self.ad[res], "Answer": []}
            return 200, {"Status": 0, "AD": self.ad[res],
                         "Answer": [{"name": name + ".", "type": TYPES[rtype], "TTL": 300, "data": d} for d in data]}
        if host == "data.iana.org":
            tlds = sorted({d.rsplit(".", 1)[1] for d in self.rdap} | {"com", "net"})
            # GMO Registry's, as in IANA's file; .example stands in for them, so the tests need no real name
            gmo = [t for t in tlds if t in ("shop", "tokyo", "example")]
            return 200, {"services": [[[t for t in tlds if t not in gmo], ["https://rdap.test/"]],
                                      [gmo, ["https://rdap.gmoregistry.net/rdap/"]]]}
        if host == "rdap.org":                   # the fallback knows no more than IANA does
            return 404, {"errorCode": 404}
        if host in ("rdap.test", "rdap.gmoregistry.net"):
            dom = u.path.rsplit("/", 1)[1]
            if self.rdap_429.get(dom, 0) > 0:                         # "too many requests", this many times
                self.rdap_429[dom] -= 1
                return 429, {"errorCode": 429, "title": "Too Many Requests"}
            return (200, self.rdap[dom]) if dom in self.rdap else (404, {"errorCode": 404})
        if host == "crt.sh":
            if self.crtsh_fail:
                # crt.sh's error pages are HTML, which fetch_json reports like this
                raise FetchError(f"crt.sh: HTTP {self.crtsh_fail.pop(0)}, not JSON")
            dom = q["q"].lstrip("%.")
            rows = [r for r in self.certs.get(dom, []) if r["serial_number"] not in self.crtsh_hides]
            if q["q"].startswith("%."):
                rows = [r for r in rows if r["name_value"] != dom]
            return 200, rows
        if host == "api.certspotter.com":
            if q.get("after"):
                return 200, []                    # everything here fits on the first page
            return 200, [certspotter_issuance(r) for r in self.certs.get(q["domain"], [])]
        if host == "api.github.com":
            return self._github(method, u.path, q, body)
        raise AssertionError(f"unexpected URL in test: {url}")

    def _github(self, method, path, q, body):
        tail = path.split("/repos/owner/repo", 1)[1]
        if tail == "/labels":
            return 201, {"name": body["name"]}
        if tail == "/issues" and method == "GET":
            return 200, [i for i in self.gh_issues if i["state"] == "open"]
        if tail == "/issues" and method == "POST":
            n = len(self.gh_issues) + 1
            issue = {"number": n, "state": "open", "html_url": f"https://github.com/owner/repo/issues/{n}",
                     "user": {"login": BOT}, "closed_by": None, "closed_at": None, **body}
            self.gh_issues.append(issue)
            return 201, issue
        if tail.startswith("/issues/") and tail.endswith("/comments"):
            self.gh_comments.append((int(tail.split("/")[2]), body["body"]))
            return 201, {}
        if tail.startswith("/issues/") and method == "GET":
            return 200, self.gh_issues[int(tail.split("/")[2]) - 1]
        if tail.startswith("/issues/") and method == "PATCH":
            n = int(tail.split("/")[2])
            issue = self.gh_issues[n - 1]
            if body.get("state") == "closed" and issue["state"] != "closed":
                issue.update(closed_by={"login": BOT}, closed_at=self.gh_clock)
            if body.get("state") == "open":
                issue.update(closed_by=None, closed_at=None)
            issue.update(body)
            return 200, issue
        raise AssertionError(f"unexpected GitHub call {method} {path}")

    def close_by_hand(self, n, who="owner", when="2026-10-06T13:00:00Z"):
        """What clicking "Close issue" on GitHub leaves behind."""
        self.gh_issues[n - 1].update(state="closed", closed_by={"login": who}, closed_at=when)

    def comments_on(self, n):
        return [c for i, c in self.gh_comments if i == n]


def cert(cid, domain, issuer="Let's Encrypt", cn="R11", not_before="2026-10-06T00:00:00", serial=""):
    """A certificate as crt.sh's JSON describes it."""
    return {"id": cid, "issuer_name": f"C=US, O={issuer}, CN={cn}", "name_value": domain,
            "not_before": not_before, "not_after": "2027-01-04T00:00:00", "common_name": domain,
            "serial_number": serial or f"0{cid:x}c0ffee"}


def certspotter_issuance(row: dict) -> dict:
    """The same certificate as Cert Spotter describes it: its own id, RFC 3339 times, and the
    certificate's DER, which carries the serial, instead of a serial field."""
    org = row["issuer_name"].split("O=", 1)[1].split(",", 1)[0]
    return {"id": str(9_000_000 + row["id"]), "tbs_sha256": f"{row['id']:064x}", "dns_names": [row["name_value"]],
            "issuer": {"friendly_name": org, "name": row["issuer_name"]},
            "not_before": row["not_before"] + "Z", "not_after": row["not_after"] + "Z", "revoked": False,
            "cert_der": base64.b64encode(der_with_serial(row["serial_number"])).decode()}


def _tlv(tag: int, value: bytes) -> bytes:
    n = len(value)
    size = bytes([n]) if n < 0x80 else bytes([0x82]) + n.to_bytes(2, "big")
    return bytes([tag]) + size + value


def der_with_serial(serial_hex: str) -> bytes:
    """Just enough of an X.509 certificate to read the serial out of, long-form lengths included."""
    s = bytes.fromhex(serial_hex if len(serial_hex) % 2 == 0 else "0" + serial_hex)
    if s[0] & 0x80:
        s = b"\x00" + s                           # a DER INTEGER is signed
    tbs = _tlv(0xA0, _tlv(0x02, b"\x02")) + _tlv(0x02, s) + _tlv(0x30, b"\x00" * 200)
    return _tlv(0x30, _tlv(0x30, tbs) + _tlv(0x30, b"") + _tlv(0x03, b"\x00"))
