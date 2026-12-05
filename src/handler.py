"""AWS Lambda entry point: S3 upload -> parse/score Nmap output -> S3 + DynamoDB.

Trigger : s3:ObjectCreated on  incoming/*
Outputs : processed/json/<scan_id>.json   full structured result
          processed/ports/<scan_id>.jsonl one JSON row per port (Athena-friendly)
          DynamoDB item per host           (scan_id, ip) -> risk summary
Bad file: failed/<name> + failed/<name>.error.json  (no retry loop)

Design notes
- scan_id = first 16 hex chars of SHA-256 of the file, so re-processing the same
  file overwrites the same keys/items: the function is idempotent, which matters
  because S3 events are delivered at-least-once.
- Bad *input* (ParseError) is quarantined and swallowed: retrying cannot fix it.
- Bad *infrastructure* (throttling, permissions, network) raises, so Lambda's
  async retries run and, if they fail, the event lands in the SQS dead-letter queue.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import urllib.parse
from datetime import datetime, timezone
from decimal import Decimal
from functools import lru_cache

import boto3

from scanpipe import enrich, parser, storage
from scanpipe.parser import ParseError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

INCOMING_PREFIX = "incoming/"
DEFAULT_MAX_BYTES = 5 * 1024 * 1024


@lru_cache(maxsize=None)
def _s3():
    return boto3.client("s3")


@lru_cache(maxsize=None)
def _table():
    return boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _log(**fields) -> None:
    logger.info(json.dumps(fields, default=str))


def _quarantine(bucket: str, key: str, reason: str, body: bytes | None = None) -> str:
    """Store the bad file (if we read it) and a small error report under failed/."""
    name = key[len(INCOMING_PREFIX):]
    if body is not None:
        _s3().put_object(Bucket=bucket, Key=f"failed/{name}", Body=body)
    err_key = f"failed/{name}.error.json"
    report = {"source_key": key, "reason": reason, "failed_at": _now()}
    _s3().put_object(Bucket=bucket, Key=err_key, Body=json.dumps(report).encode(),
                     ContentType="application/json")
    return err_key


def _write_hosts(scan_id: str, data: dict, source_key: str, processed_at: str) -> int:
    """One DynamoDB item per host. DynamoDB rejects float, so scores become Decimal."""
    with _table().batch_writer() as batch:
        for h in data["hosts"]:
            item = {
                "scan_id": scan_id,
                "ip": h["ip"],
                "risk_score": Decimal(str(h["risk_score"])),
                "risk_level": h["risk_level"],
                "open_ports": sum(1 for p in h["ports"] if p["state"] == "open"),
                "source_key": source_key,
                "processed_at": processed_at,
            }
            if h["hostname"]:
                item["hostname"] = h["hostname"]
            batch.put_item(Item=item)
    return len(data["hosts"])


def process_object(bucket: str, key: str) -> dict:
    max_bytes = int(os.environ.get("MAX_BYTES", DEFAULT_MAX_BYTES))
    obj = _s3().get_object(Bucket=bucket, Key=key)

    if obj["ContentLength"] > max_bytes:
        err = _quarantine(bucket, key, f"file larger than {max_bytes} bytes")
        _log(event="quarantined", key=key, reason="too_large", error_key=err)
        return {"key": key, "status": "failed", "reason": "too_large"}

    body = obj["Body"].read()
    scan_id = hashlib.sha256(body).hexdigest()[:16]

    try:
        scan = parser.parse_text(body.decode("utf-8", errors="replace"))
    except ParseError as exc:
        err = _quarantine(bucket, key, str(exc), body)
        _log(event="quarantined", key=key, reason=str(exc), error_key=err)
        return {"key": key, "status": "failed", "reason": str(exc)}

    enrich.enrich(scan)
    processed_at = _now()
    data = storage.to_dict(scan)
    data.update(scan_id=scan_id, source={"bucket": bucket, "key": key}, processed_at=processed_at)

    json_key = f"processed/json/{scan_id}.json"
    rows_key = f"processed/ports/{scan_id}.jsonl"
    _s3().put_object(Bucket=bucket, Key=json_key, Body=json.dumps(data).encode(),
                     ContentType="application/json")
    rows = [dict(r, scan_id=scan_id) for r in storage.flatten(data)]
    _s3().put_object(Bucket=bucket, Key=rows_key,
                     Body="\n".join(json.dumps(r) for r in rows).encode(),
                     ContentType="application/x-ndjson")
    hosts = _write_hosts(scan_id, data, key, processed_at)

    _log(event="processed", key=key, scan_id=scan_id, hosts=hosts, port_rows=len(rows),
         skipped_lines=scan.skipped_lines)
    return {"key": key, "status": "processed", "scan_id": scan_id, "hosts": hosts,
            "port_rows": len(rows), "json_key": json_key, "rows_key": rows_key}


def lambda_handler(event, context):
    results = []
    for record in event.get("Records", []):
        bucket = record["s3"]["bucket"]["name"]
        key = urllib.parse.unquote_plus(record["s3"]["object"]["key"])  # S3 URL-encodes keys
        if not key.startswith(INCOMING_PREFIX) or key.endswith("/"):
            _log(event="ignored", key=key)
            continue
        results.append(process_object(bucket, key))
    return {"processed": sum(r["status"] == "processed" for r in results), "results": results}
