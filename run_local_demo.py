
"""Run the AWS scan pipeline locally using mocked AWS services.

No real AWS account or deployment is required.

Run:
    python run_local_demo.py
"""

import json
import os
import sys
from pathlib import Path

# Configure mock AWS credentials
os.environ.update({
    "AWS_ACCESS_KEY_ID": "testing",
    "AWS_SECRET_ACCESS_KEY": "testing",
    "AWS_SESSION_TOKEN": "testing",
    "AWS_DEFAULT_REGION": "eu-north-1",
    "TABLE_NAME": "ScanHosts",
})

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT / "src"))

import boto3
from moto import mock_aws

BUCKET = "demo-scan-bucket"


def event(key):
    """Create an S3 event for the Lambda handler."""
    return {
        "Records": [{
            "s3": {
                "bucket": {"name": BUCKET},
                "object": {"key": key}
            }
        }]
    }


def list_keys(s3, prefix):
    """List objects stored under an S3 prefix."""
    response = s3.list_objects_v2(
        Bucket=BUCKET,
        Prefix=prefix
    )
    return sorted(
        obj["Key"] for obj in response.get("Contents", [])
    )


def main():
    with mock_aws():

        # Import handler while AWS services are mocked
        import handler

        s3 = boto3.client("s3")

        # Create mock S3 bucket
        s3.create_bucket(
            Bucket=BUCKET,
            CreateBucketConfiguration={
                "LocationConstraint": "eu-north-1"
            }
        )

        # Create mock DynamoDB table
        dynamodb = boto3.resource("dynamodb")

        table = dynamodb.create_table(
            TableName="ScanHosts",
            KeySchema=[
                {"AttributeName": "scan_id", "KeyType": "HASH"},
                {"AttributeName": "ip", "KeyType": "RANGE"}
            ],
            AttributeDefinitions=[
                {"AttributeName": "scan_id", "AttributeType": "S"},
                {"AttributeName": "ip", "AttributeType": "S"}
            ],
            BillingMode="PAY_PER_REQUEST",
        )

        # Sample Nmap scan and invalid file
        uploads = {
            "incoming/sample_nmap.txt": (
                ROOT / "samples" / "sample_nmap.txt"
            ).read_bytes(),

            "incoming/bad.txt": b"this is not nmap output",
        }

        # Upload files and invoke Lambda
        for key, body in uploads.items():
            s3.put_object(
                Bucket=BUCKET,
                Key=key,
                Body=body
            )

            print(f"\n>>> Uploading {key}")
            print(">>> Invoking Lambda handler")

            result = handler.lambda_handler(event(key), None)

            print(json.dumps(
                result["results"][0],
                indent=2
            ))

        # Display processed files
        print("\n=== S3: processed/ ===")

        for key in list_keys(s3, "processed/"):
            print(" ", key)

        # Display failed files
        print("\n=== S3: failed/ ===")

        for key in list_keys(s3, "failed/"):
            print(" ", key)

        # Display DynamoDB results
        print("\n=== DynamoDB: Hosts (highest risk first) ===")

        items = sorted(
            table.scan()["Items"],
            key=lambda item: -float(item["risk_score"])
        )

        for item in items:
            print(
                f"  {item['ip']:<16} "
                f"Risk: {float(item['risk_score']):>4} "
                f"Level: {item['risk_level']:<9} "
                f"Open ports: {item['open_ports']} "
                f"{item.get('hostname', '')}"
            )

        # Display JSON Lines output
        port_files = list_keys(s3, "processed/ports/")

        if port_files:
            rows_key = port_files[0]

            lines = (
                s3.get_object(
                    Bucket=BUCKET,
                    Key=rows_key
                )["Body"]
                .read()
                .decode()
                .splitlines()
            )

            print(
                f"\n=== First rows of {rows_key} "
                "(JSON Lines) ==="
            )

            for line in lines[:3]:
                print(" ", line[:160])


if __name__ == "__main__":
    main()
