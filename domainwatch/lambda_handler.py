"""AWS Lambda entry point. Untested on AWS so far; see the README.

Set DW_CONFIG to the config file packaged with the function, DW_STATE to an s3:// location and
DW_ALERT to sns:<topic-arn> or ses:<address>. Secrets come from the function's environment,
filled from AWS Secrets Manager or Parameter Store, never from the package."""
from __future__ import annotations

import os

from .runner import run


def handler(event, context):
    event = event or {}
    result = run(os.environ.get("DW_CONFIG", "config.toml"), seed_fault=str(event.get("seed_fault", "")))
    return result.summary()
