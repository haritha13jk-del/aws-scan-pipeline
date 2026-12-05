import json
from decimal import Decimal
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

BUCKET = "test-scan-bucket"
TABLE = "ScanHosts"
SAMPLE = (Path(__file__).parent.parent / "samples" / "sample_nmap.txt").read_bytes()


@pytest.fixture
def aws(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                 "AWS_SESSION_TOKEN": "testing", "AWS_DEFAULT_REGION": "us-east-1",
                 "TABLE_NAME": TABLE}.items():
        monkeypatch.setenv(k, v)
    with mock_aws():
        import handler
        handler._s3.cache_clear()
        handler._table.cache_clear()
        s3 = boto3.client("s3")
        s3.create_bucket(Bucket=BUCKET)
        table = boto3.resource("dynamodb").create_table(
            TableName=TABLE,
            KeySchema=[{"AttributeName": "scan_id", "KeyType": "HASH"},
                       {"AttributeName": "ip", "KeyType": "RANGE"}],
            AttributeDefinitions=[{"AttributeName": "scan_id", "AttributeType": "S"},
                                  {"AttributeName": "ip", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        yield handler, s3, table
        handler._s3.cache_clear()
        handler._table.cache_clear()


def event(key):
    return {"Records": [{"s3": {"bucket": {"name": BUCKET}, "object": {"key": key}}}]}


def keys(s3, prefix):
    return sorted(o["Key"] for o in s3.list_objects_v2(Bucket=BUCKET, Prefix=prefix).get("Contents", []))


def test_valid_scan_writes_json_jsonl_and_dynamodb(aws):
    handler, s3, table = aws
    s3.put_object(Bucket=BUCKET, Key="incoming/scan1.txt", Body=SAMPLE)

    out = handler.lambda_handler(event("incoming/scan1.txt"), None)

    res = out["results"][0]
    assert out["processed"] == 1 and res["status"] == "processed"
    sid = res["scan_id"]
    assert keys(s3, "processed/") == [f"processed/json/{sid}.json", f"processed/ports/{sid}.jsonl"]

    doc = json.loads(s3.get_object(Bucket=BUCKET, Key=res["json_key"])["Body"].read())
    assert doc["summary"]["hosts"] == 4 and doc["scan_id"] == sid

    lines = s3.get_object(Bucket=BUCKET, Key=res["rows_key"])["Body"].read().decode().splitlines()
    assert len(lines) == sum(len(h["ports"]) for h in doc["hosts"])
    assert all(json.loads(l)["scan_id"] == sid for l in lines)

    items = table.scan()["Items"]
    assert len(items) == 4
    top = max(items, key=lambda i: i["risk_score"])
    assert top["ip"] == "192.168.56.101" and top["risk_score"] == Decimal("10.0")
    assert top["risk_level"] == "critical" and top["hostname"] == "metasploitable.lab"


def test_reprocessing_same_file_is_idempotent(aws):
    handler, s3, table = aws
    s3.put_object(Bucket=BUCKET, Key="incoming/scan1.txt", Body=SAMPLE)
    handler.lambda_handler(event("incoming/scan1.txt"), None)
    handler.lambda_handler(event("incoming/scan1.txt"), None)  # S3 events can be delivered twice
    assert len(keys(s3, "processed/")) == 2
    assert len(table.scan()["Items"]) == 4


def test_invalid_file_is_quarantined_not_retried(aws):
    handler, s3, table = aws
    s3.put_object(Bucket=BUCKET, Key="incoming/bad.txt", Body=b"definitely not nmap output")

    out = handler.lambda_handler(event("incoming/bad.txt"), None)  # must not raise

    assert out["processed"] == 0 and out["results"][0]["status"] == "failed"
    assert keys(s3, "failed/") == ["failed/bad.txt", "failed/bad.txt.error.json"]
    assert keys(s3, "processed/") == []
    assert table.scan()["Items"] == []
    err = json.loads(s3.get_object(Bucket=BUCKET, Key="failed/bad.txt.error.json")["Body"].read())
    assert err["source_key"] == "incoming/bad.txt" and err["reason"]


def test_oversized_file_is_quarantined(aws, monkeypatch):
    handler, s3, _ = aws
    monkeypatch.setenv("MAX_BYTES", "10")
    s3.put_object(Bucket=BUCKET, Key="incoming/big.txt", Body=SAMPLE)
    out = handler.lambda_handler(event("incoming/big.txt"), None)
    assert out["results"][0]["reason"] == "too_large"
    assert keys(s3, "failed/") == ["failed/big.txt.error.json"]


def test_keys_outside_incoming_are_ignored(aws):
    handler, s3, table = aws
    s3.put_object(Bucket=BUCKET, Key="processed/x.txt", Body=SAMPLE)
    out = handler.lambda_handler(event("processed/x.txt"), None)
    assert out == {"processed": 0, "results": []}
    assert table.scan()["Items"] == []


def test_url_encoded_key_is_decoded(aws):
    handler, s3, _ = aws
    s3.put_object(Bucket=BUCKET, Key="incoming/my scan.txt", Body=SAMPLE)
    out = handler.lambda_handler(event("incoming/my+scan.txt"), None)  # how S3 sends it
    assert out["processed"] == 1


def test_empty_event_is_safe(aws):
    handler, _, _ = aws
    assert handler.lambda_handler({}, None) == {"processed": 0, "results": []}
