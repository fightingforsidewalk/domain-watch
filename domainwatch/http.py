"""The one place that talks to the network. Every source takes a `fetch` function with
this signature, so tests can hand in canned answers and nothing else needs to know how
requests are made."""
from __future__ import annotations

import http.client
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional, Tuple

from . import __version__

USER_AGENT = f"domain-watch/{__version__} (+https://github.com/fightingforsidewalk)"


class FetchError(Exception):
    """A source could not be reached or did not answer with JSON. The message names the host
    and the reason, never the request headers, so it is safe to log."""


def fetch_json(url: str, headers: Optional[Dict[str, str]] = None, *, method: str = "GET",
               body: Any = None, timeout: float = 20, retries: int = 1) -> Tuple[int, Any]:
    """Return (HTTP status, parsed JSON). HTTP error statuses are returned, not raised, when the
    body is JSON, because some APIs explain a refusal in the body. Network failures and non-JSON
    bodies raise FetchError after `retries` extra attempts."""
    host = urllib.parse.urlsplit(url).hostname or url
    data = json.dumps(body).encode() if body is not None else None
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    hdrs.update(headers or {})
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    last = "no attempt made"
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
                status = resp.status
        except urllib.error.HTTPError as e:
            raw, status = e.read(), e.code
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as e:
            last = getattr(e, "reason", None) or e.__class__.__name__
            if attempt < retries:
                time.sleep(2 * (attempt + 1))
            continue
        if not raw:
            return status, None
        try:
            return status, json.loads(raw)
        except ValueError:
            last = f"HTTP {status}, not JSON"
            if status >= 500 and attempt < retries:
                time.sleep(2 * (attempt + 1))
                continue
            break
    raise FetchError(f"{host}: {last}")
