# Using real CloudTrail data (optional)
Only analyse accounts you own or are explicitly authorised to investigate.

## Option A – file upload (recommended, no credentials in SentinelX)
Export events yourself (S3 log files or `aws cloudtrail lookup-events`) and upload the JSON in **Ingestion → Upload logs**.
CloudTrail S3 files (`{"Records": [...]}`) are supported directly.

## Option B – built-in read-only pull
1. `pip install boto3`, set `SENTINELX_ENABLE_AWS=true` on the API.
2. Provide credentials via the standard AWS chain (env vars / profile / role) to the API process.
3. Least-privilege IAM policy:
```json
{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "cloudtrail:LookupEvents", "Resource": "*"}]}
```
`LookupEvents` covers management events for the last 90 days. For S3 data events or longer history use Option A with Athena/S3 exports.
CloudWatch and IAM are not queried by SentinelX; CloudWatch Logs exports of CloudTrail can be uploaded as JSON Lines.
