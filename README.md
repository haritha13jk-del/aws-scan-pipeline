# aws-scan-pipeline

Serverless data pipeline on AWS. Upload a raw Nmap scan to S3 and a Lambda function
parses it with regex, scores the risk of each open port, and stores the results as
JSON and JSON Lines in S3, plus a per-host summary in DynamoDB. Failed inputs are
quarantined, and infrastructure failures go to a dead-letter queue.

The parsing and scoring logic comes from my [scan-pipeline](https://github.com/haritha13jk-del/scan-pipeline)
project and is vendored into `src/scanpipe/`.

```
                    incoming/*                        +--> processed/json/<scan_id>.json
  upload  ------>  [ S3 bucket ] --ObjectCreated-->  [ Lambda ] --+--> processed/ports/<scan_id>.jsonl --> Athena (SQL)
                          ^                              |       +--> DynamoDB  (scan_id, ip) -> risk summary
                          |                              |
                  failed/<name> (+ .error.json)  <-------+  bad input: quarantined, no retry
                                                         |
                                                         +--> SQS dead-letter queue (infrastructure errors after retries)
```

## Stack

S3, Lambda (Python 3.12), DynamoDB (on-demand), SQS, IAM, CloudFormation via AWS SAM.
Optional: Athena for SQL over the JSONL output (`docs/athena.sql`).

## Design decisions

- **Idempotent.** `scan_id` is a hash of the file contents, so output keys and DynamoDB
  items are deterministic. S3 delivers events at least once, so reprocessing must be safe.
- **Two kinds of failure, handled differently.** A malformed file (`ParseError`) can never
  succeed on retry, so it is moved to `failed/` with an error report. Throttling,
  permissions or network problems raise, so Lambda retries and then sends the event to the DLQ.
- **No recursion.** The trigger only watches `incoming/`; the function writes to
  `processed/` and `failed/`.
- **Least-privilege IAM.** Read on `incoming/*`, write on `processed/*` and `failed/*`,
  write on the one table. Nothing else.
- **Bucket hardening.** Public access blocked, default encryption, `failed/` expires after 30 days.
- **DynamoDB float rule.** DynamoDB rejects Python floats, so scores are stored as `Decimal`.
- **Input guard.** Files over 5 MB are quarantined rather than loaded into memory.

## Deploy

Prerequisites: an AWS account, the [AWS CLI](https://aws.amazon.com/cli/) and the
[SAM CLI](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html).
Use an IAM user with limited permissions, **not** the root account, and create a
budget alert in AWS Billing first.

```bash
aws configure                      # IAM user access key; never commit keys
sam validate
sam build
sam deploy --guided                # when asked, set BucketName to a globally unique name
```

## Try it

```bash
BUCKET=your-bucket-name
aws s3 cp samples/sample_nmap.txt s3://$BUCKET/incoming/sample_nmap.txt
sam logs --stack-name <your-stack-name> --tail          # structured JSON log lines
aws s3 ls s3://$BUCKET/processed/ --recursive
aws dynamodb scan --table-name <TableName from stack outputs>

# failure path
echo "not a scan" > bad.txt
aws s3 cp bad.txt s3://$BUCKET/incoming/bad.txt
aws s3 ls s3://$BUCKET/failed/
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q        # 7 tests against mocked S3 and DynamoDB (moto)
cfn-lint template.yaml     # template validation
```

Tests cover: the happy path (JSON, JSONL and DynamoDB output), idempotent reprocessing,
quarantine of invalid input, the size limit, ignoring keys outside `incoming/`,
URL-encoded keys (S3 sends spaces as `+`), and empty events.

Tests use mocked AWS. They do not replace a real deployment, so deploy once and run
the steps in "Try it" before relying on this.

## Clean up (avoid charges)

```bash
aws s3 rm s3://$BUCKET --recursive
sam delete
```

## Limitations / next steps

- Only Nmap normal output (`-oN`) is supported.
- No alerting yet. Next: SNS or email when a critical finding is stored.
- One file per invocation; large-scale ingestion would use SQS between S3 and Lambda.
- Risk scores are heuristic, not CVSS.
