"""Findings, the fields the dashboard shows, and the one function every piece of output goes
through on its way out."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Iterable, List, Optional

OK, WARN, FAIL, INFO = "ok", "warn", "fail", "info"
ORDER = {FAIL: 0, WARN: 1, INFO: 2, OK: 3}
LEARNED, UNKNOWN, N_A = "learned", "unknown", "n/a"   # field statuses beside ok, warn and fail
OFF = "off (optional)"                       # DNSSEC not used, and not required for this domain
FIRST_SIGHT = "first sight"                  # a field's basis on the run that learns it

SECRET_ENV = ("GITHUB_TOKEN", "DW_GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")


@dataclass
class Finding:
    subject: str          # the domain
    check: str            # short check name, e.g. "transfer-lock"
    level: str            # ok, info, warn or fail
    message: str          # one plain sentence
    key: str = ""         # stable identity, used to tell a new warning from one already reported

    def __post_init__(self) -> None:
        if not self.key:
            self.key = f"{self.check}:{self.message}"


@dataclass
class Field:
    """One row of the dashboard. expected and found are Markdown already made safe with code()
    or codes(); found is None when this run couldn't see the field."""
    name: str             # e.g. "Registrar", "@ MX"
    expected: str
    found: Optional[str]
    status: str           # ok, warn, fail, learned or unknown
    basis: str = ""       # pinned, standard, parked standard, learned <date>, or first sight
    last_seen: str = ""   # when found is None: the last value seen and its date, filled from state
    as_of: str = ""       # set when found is carried from an earlier run (its date); not saved again
    outage: bool = False  # the status stands only because a source couldn't be read this run


@dataclass
class Report:
    subject: str
    findings: List[Finding] = field(default_factory=list)
    fields: List[Field] = field(default_factory=list)

    def add(self, check: str, level: str, message: str, key: str = "") -> None:
        self.findings.append(Finding(self.subject, check, level, message, key))

    def of(self, *levels: str) -> List[Finding]:
        return [f for f in self.findings if f.level in levels]

    def observe(self, name: str, expected: str, found: Optional[str], status: str, basis: str = "",
                as_of: str = "", outage: bool = False) -> None:
        self.fields.append(Field(name, expected, found, status if found is not None or status == WARN else UNKNOWN,
                                 basis, as_of=as_of, outage=outage))


def code(value: str) -> str:
    """A value from outside (DNS, a registry, a certificate log) as a Markdown code span that is
    safe in a table cell: it can't become a link, an image or HTML, or end the cell early."""
    v = " ".join(str(value).split()).replace("`", "'").replace("|", "\\|")
    return f"`{v}`" if v else "`(empty)`"


def codes(values: Iterable[str]) -> str:
    vals = sorted(values)
    return "<br>".join(code(v) for v in vals) if vals else "none"


def secrets() -> List[str]:
    vals = [os.environ.get(k, "") for k in SECRET_ENV]
    return [v for v in vals if len(v) >= 8]


def redact(text: str, extra: Iterable[str] = ()) -> str:
    """Remove every known secret from text, whole or in part: any run of 8 or more characters
    that also appears in a secret is replaced, so a fragment can't leak either."""
    found = list(secrets()) + [e for e in extra if e and len(e) >= 8]
    if not found:
        return text
    out, i, n = [], 0, len(text)
    while i < n:
        j = i
        while j < n and any(text[i:j + 1] in s for s in found):
            j += 1
        if j - i >= 8:
            out.append("[redacted]")
            i = j
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def log(message: str) -> None:
    print(redact(message), flush=True)
