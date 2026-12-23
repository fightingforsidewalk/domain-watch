"""Configuration comes from one file (TOML, or JSON for Python older than 3.11) and from
environment variables, which win. Secrets only ever come from the environment."""
from __future__ import annotations

import difflib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple


class ConfigError(Exception):
    pass


DOMAIN_RE = re.compile(r"(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}")

# Every key the file may hold. Anything else is refused at load, so a misspelled key fails loudly
# instead of leaving its setting at the default.
TOP_KEYS = ("watch", "domains")
WATCH_KEYS = ("state", "alert", "expiry_warn_days", "expiry_fail_days")
DOMAIN_KEYS = ("profile", "mail", "registrar", "registrar_iana_id", "nameservers", "cert_issuers", "dnssec", "records")
SECRET_KEYS = ("token", "api_token", "cloudflare_api_token", "github_token")
ALERTS = "github, digest, log, sns:<topic-arn> or ses:<to-address>"


# What the TOML reader can't tell us: which line a table or key is on. A plain scan of the text,
# used only to make messages point at a line and to catch a domain listed twice before the reader
# refuses the whole file. [[array]] headings and dotted keys aren't used here and aren't found.
HEADER_RE = re.compile(r"^\s*\[\s*([^\[\]]+?)\s*\]\s*(?:#.*)?$")
KEY_RE = re.compile(r"""^\s*(?:"([^"]*)"|'([^']*)'|([A-Za-z0-9_-]+))\s*=""")
PART_RE = re.compile(r"""\s*(?:"([^"]*)"|'([^']*)'|([A-Za-z0-9_-]+))\s*(?:\.|$)""")


def _table(inner: str) -> Tuple[str, ...]:
    """'domains."example.com"' -> ("domains", "example.com")."""
    return tuple(a or b or c for a, b, c in PART_RE.findall(inner))


def headings(text: str) -> List[Tuple[int, Tuple[str, ...]]]:
    """Every [table] heading in the text, with its line number."""
    found = []
    for n, line in enumerate(text.split("\n"), 1):
        m = HEADER_RE.match(line)
        if m:
            found.append((n, _table(m.group(1))))
    return found


def _same(name: Tuple[str, ...]) -> Tuple[str, ...]:
    """Two headings that name the same thing: a domain's case and final dot don't matter."""
    if len(name) == 2 and name[0] == "domains":
        return ("domains", name[1].strip().lower().rstrip("."))
    return name


def refuse_duplicates(text: str) -> None:
    """A table listed twice makes the TOML reader refuse the whole file with a terse error, so a run
    checks nothing. Say which, and where, in plain words first."""
    first: Dict[Tuple[str, ...], int] = {}
    twice = []
    for n, name in headings(text):
        key = _same(name)
        if key in first:
            what = key[1] if key[0] == "domains" and len(key) == 2 else "[" + ".".join(name) + "]"
            twice.append(f"{what} is listed twice, on lines {first[key]} and {n}")
        else:
            first[key] = n
    if twice:
        raise ConfigError("; ".join(twice) + ". Keep one entry for each and delete the other.")


def line_of(text: str, table: Tuple[str, ...], key: str) -> int:
    """The line where key is set inside table (() for the top level, where a key is a table's
    heading), or 0 when the scan can't find it."""
    cur: Optional[Tuple[str, ...]] = ()
    for n, line in enumerate(text.split("\n"), 1):
        m = HEADER_RE.match(line)
        if m:
            cur = _table(m.group(1))
            if not table and cur and cur[0] == key:
                return n
            continue
        k = KEY_RE.match(line)
        if k and cur == table and (k.group(1) or k.group(2) or k.group(3)) == key:
            return n
    return 0


def refuse_unknown(where: str, table: dict, known: tuple, text: str = "", path: Tuple[str, ...] = ()) -> None:
    """Refuse every key of table that isn't in known, naming where it is, its line when the text
    is to hand and, when one is close, the key that was probably meant."""
    bad = []
    for k in table:
        if k not in known:
            near = difflib.get_close_matches(k, known, n=1, cutoff=0.6)
            n = line_of(text, path, k) if text else 0
            bad.append(f"unknown key {k!r}" + (f" on line {n}" if n else "") +
                       (f": did you mean {near[0]!r}?" if near else ""))
    if bad:
        raise ConfigError(f"{where}: " + "; ".join(bad) + f" (valid keys: {', '.join(known)})")


def find_entry(path: str, domain: str) -> Optional[Tuple[int, str]]:
    """A domain's entry as written in the config file, with its line, or None when the file or the
    entry isn't there. Reads the text only, so it works without a TOML reader."""
    p = Path(path)
    if not p.is_file():
        return None
    text = p.read_text(encoding="utf-8")
    if p.suffix == ".json":
        try:
            raw = json.loads(text)
        except ValueError as e:
            raise ConfigError(f"couldn't read {path}: {e}")
        for dom, d in (raw.get("domains", {}) or {}).items():
            if dom.strip().lower().rstrip(".") == domain:
                return 0, json.dumps({dom: d}, indent=2)
        return None
    lines = text.split("\n")
    heads = headings(text)
    for i, (n, name) in enumerate(heads):
        if _same(name) == ("domains", domain):
            end = heads[i + 1][0] - 1 if i + 1 < len(heads) else len(lines)
            block = lines[n - 1:end]
            while block and (not block[-1].strip() or block[-1].lstrip().startswith("#")):
                block.pop()                           # blank lines and the next entry's comments
            return n, "\n".join(block)
    return None


def check_alert(spec: str, source: str) -> None:
    if spec in ("github", "digest", "log"):
        return
    for prefix in ("sns:", "ses:"):
        if spec.startswith(prefix) and spec[len(prefix):].strip():
            return
    raise ConfigError(f"{source}: alert must be {ALERTS}, not {spec!r}")


@dataclass
class Record:
    name: str            # "@" for the apex, or a label such as "www"
    type: str
    values: List[str]


@dataclass
class Expected:
    """One domain's entry. Only the name and profile are required; whatever else is left out is
    learned on first sight (see checks.Baseline). An empty value means "not pinned"."""
    domain: str
    profile: str                         # "parked", "live" or "registration"
    registrar: str = ""
    registrar_iana_id: str = ""
    nameservers: List[str] = field(default_factory=list)
    cert_issuers: Optional[List[str]] = None   # None: not in the config; [] pins "no issuer expected"
    records: List[Record] = field(default_factory=list)
    dnssec: str = ""                     # "required": missing DNSSEC fails; otherwise it's optional
    mail: Optional[bool] = None          # live only: does it handle mail? None: learned from its MX
    seeded: bool = False                 # this run expects a nameserver that doesn't exist


@dataclass
class Settings:
    expiry_warn_days: int = 60
    expiry_fail_days: int = 30
    state: str = "file:state/state.json"
    alert: str = "log"


@dataclass
class Config:
    settings: Settings
    domains: List[Expected]


def _read(path: Path, text: str) -> dict:
    if path.suffix == ".json":
        return json.loads(text)
    refuse_duplicates(text)
    try:
        import tomllib  # Python 3.11+
    except ImportError:
        try:
            import tomli as tomllib  # type: ignore
        except ImportError:
            raise ConfigError("reading TOML needs Python 3.11 or later (or the tomli package); "
                              "use a .json config instead")
    return tomllib.loads(text)


def load(path: str) -> Config:
    p = Path(path)
    if not p.is_file():
        raise ConfigError(f"no config file at {path}")
    try:
        text = p.read_text(encoding="utf-8")
        raw = _read(p, text)
    except ConfigError:
        raise
    except Exception as e:  # malformed file: say where, not a traceback
        raise ConfigError(f"couldn't read {path}: {e}")
    return parse(raw, "" if p.suffix == ".json" else text)


def parse(raw: dict, text: str = "") -> Config:
    """text, the TOML the dict came from when there is one, only lets messages name a line."""
    refuse_unknown("the config file", raw, TOP_KEYS, text)
    w = raw.get("watch", {}) or {}
    if not isinstance(w, dict):
        raise ConfigError("[watch] must be a table of settings")
    for k in SECRET_KEYS:
        if k in w:
            raise ConfigError(f"'{k}' must not be in the config file; secrets come only from the environment")
    refuse_unknown("[watch]", w, WATCH_KEYS, text, ("watch",))
    s = Settings(
        expiry_warn_days=int(w.get("expiry_warn_days", 60)),
        expiry_fail_days=int(w.get("expiry_fail_days", 30)),
        state=os.environ.get("DW_STATE") or w.get("state", "file:state/state.json"),
        alert=os.environ.get("DW_ALERT") or w.get("alert", "log"),
    )
    if s.expiry_fail_days >= s.expiry_warn_days:
        raise ConfigError("expiry_fail_days must be smaller than expiry_warn_days")
    check_alert(s.alert, "DW_ALERT" if os.environ.get("DW_ALERT") else "[watch]")
    domains: List[Expected] = []
    for written, d in (raw.get("domains", {}) or {}).items():
        dom = written.strip().lower().rstrip(".")
        if not DOMAIN_RE.fullmatch(dom):
            raise ConfigError(f"{dom!r} isn't a domain name (letters, digits and hyphens, separated by dots)")
        if any(e.domain == dom for e in domains):     # the same domain written two ways, such as Example.com and example.com
            raise ConfigError(f"{dom} is listed twice. Keep one entry and delete the other.")
        if not isinstance(d, dict):
            raise ConfigError(f"{dom}: an entry must be a table, such as [domains.\"{dom}\"] with profile = \"parked\"")
        refuse_unknown(dom, d, DOMAIN_KEYS, text, ("domains", written))
        profile = d.get("profile", "")
        if profile not in ("parked", "live", "registration"):
            raise ConfigError(f"{dom}: profile must be 'parked', 'live' or 'registration'")
        ns = [n.strip().lower().rstrip(".") for n in d.get("nameservers", [])]
        recs = []
        for r in d.get("records", []) or []:
            if not all(k in r for k in ("name", "type", "values")):
                raise ConfigError(f"{dom}: each record needs name, type and values")
            recs.append(Record(str(r["name"]), str(r["type"]).upper(), [str(v) for v in r["values"]]))
        issuers = None if d.get("cert_issuers") is None else [str(i) for i in d["cert_issuers"]]
        dnssec = str(d.get("dnssec", ""))
        if dnssec not in ("", "required"):
            raise ConfigError(f"{dom}: dnssec can only be \"required\" (or left out, which makes it optional)")
        mail = d.get("mail")
        if mail is not None and not isinstance(mail, bool):
            raise ConfigError(f"{dom}: mail must be true or false")
        if mail is not None and profile != "live":
            raise ConfigError(f"{dom}: mail applies only to live domains (a {profile} domain's mail isn't checked)")
        if "records" in d and profile != "live":
            raise ConfigError(f"{dom}: records apply only to live domains (a parked domain is held to the fixed "
                              "parked standard and a registration domain's records aren't checked, so they would "
                              "never be)")
        if issuers is not None and profile == "registration":
            raise ConfigError(f"{dom}: cert_issuers doesn't apply to a registration domain (its certificates "
                              "aren't checked)")
        domains.append(Expected(dom, profile, str(d.get("registrar", "")), str(d.get("registrar_iana_id", "")),
                                ns, issuers, recs, dnssec=dnssec, mail=mail))
    if not domains:
        raise ConfigError("no domains in the config file")
    return Config(s, domains)
