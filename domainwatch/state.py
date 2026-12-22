"""Where the last run's state lives: a JSON file (the repository's, or any local path) or an S3
object. State holds no secrets: dates, certificate ids and the keys of findings already reported."""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from .config import ConfigError

EMPTY = {"version": 1, "domains": {}}


def load(spec: str) -> dict:
    if spec.startswith("file:"):
        p = Path(spec[5:])
        if not p.exists():
            return json.loads(json.dumps(EMPTY))
        data = json.loads(p.read_text(encoding="utf-8"))
    elif spec.startswith("s3://"):
        data = _s3_get(spec)
    else:
        raise ConfigError(f"state must be file:<path> or s3://<bucket>/<key>, not {spec!r}")
    data.setdefault("version", 1)
    data.setdefault("domains", {})
    data.pop("cloudflare", None)   # left by 0.1.0's Cloudflare account check, which is gone
    return data


def save(spec: str, data: dict) -> None:
    text = json.dumps(data, indent=2, sort_keys=True) + "\n"
    if spec.startswith("file:"):
        p = Path(spec[5:])
        p.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".state-", dir=str(p.parent))
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, p)
    elif spec.startswith("s3://"):
        _s3_put(spec, text)
    else:
        raise ConfigError(f"state must be file:<path> or s3://<bucket>/<key>, not {spec!r}")


def _split(spec: str):
    bucket, _, key = spec[5:].partition("/")
    if not bucket or not key:
        raise ConfigError(f"S3 state needs s3://<bucket>/<key>, not {spec!r}")
    return bucket, key


def _s3_get(spec: str) -> dict:
    import boto3  # present in AWS Lambda; install it elsewhere if you use S3 state
    bucket, key = _split(spec)
    s3 = boto3.client("s3")
    try:
        obj = s3.get_object(Bucket=bucket, Key=key)
    except s3.exceptions.NoSuchKey:
        return json.loads(json.dumps(EMPTY))
    return json.loads(obj["Body"].read())


def _s3_put(spec: str, text: str) -> None:
    import boto3
    bucket, key = _split(spec)
    boto3.client("s3").put_object(Bucket=bucket, Key=key, Body=text.encode(), ContentType="application/json")
