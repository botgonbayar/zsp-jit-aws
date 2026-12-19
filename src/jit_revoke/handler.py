import json
import os
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

iam = boto3.client("iam")
dynamodb = boto3.client("dynamodb")
scheduler = boto3.client("scheduler")

TARGET_ROLE_ARN = os.environ["TARGET_ROLE_ARN"]
DDB_TABLE_NAME = os.environ["DDB_TABLE_NAME"]
SCHEDULE_GROUP_NAME = os.environ["SCHEDULE_GROUP_NAME"]


def emit_log(event_type, request_id, requester_arn, approver_id, ticket_id, decision, **extra):
    payload = {
        "event_type": event_type,
        "request_id": request_id,
        "requester_arn": requester_arn,
        "approver_id": approver_id,
        "ticket_id": ticket_id,
        "decision": decision,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    payload.update(extra)
    print(json.dumps(payload, separators=(",", ":")))


def lambda_handler(event, context):
    request_id = str(event.get("request_id", "manual-revocation")).strip()
    schedule_name = str(event.get("schedule_name", "")).strip()
    reason = str(event.get("reason", "SCHEDULED_EXPIRATION")).strip()

    now = datetime.now(timezone.utc)
    revocation_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    target_role_name = TARGET_ROLE_ARN.split("/")[-1]

    # 1. Revert target role trust policy to locked-down Zero-Standing-Access state
    locked_trust_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "ZeroStandingAccessLock",
                "Effect": "Deny",
                "Principal": {"AWS": "*"},
                "Action": "sts:AssumeRole",
            }
        ],
    }

    iam.update_assume_role_policy(
        RoleName=target_role_name,
        PolicyDocument=json.dumps(locked_trust_policy),
    )

    # 2. Invalidate any active STS session tokens issued before revocation_iso
    revoke_sessions_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AWSRevokeOlderSessions",
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*",
                "Condition": {
                    "DateLessThan": {"aws:TokenIssueTime": revocation_iso}
                },
            }
        ],
    }

    iam.put_role_policy(
        RoleName=target_role_name,
        PolicyName="AWSRevokeOlderSessions",
        PolicyDocument=json.dumps(revoke_sessions_policy),
    )

    # 3. Update DynamoDB audit ledger status to REVOKED
    requester_arn = "unknown"
    approver_id = "system"
    ticket_id = "n/a"

    if request_id != "manual-revocation":
        existing = dynamodb.get_item(
            TableName=DDB_TABLE_NAME,
            Key={"request_id": {"S": request_id}},
        ).get("Item", {})

        requester_arn = existing.get("requester_arn", {}).get("S", "unknown")
        approver_id = existing.get("approver_id", {}).get("S", "system")
        ticket_id = existing.get("ticket_id", {}).get("S", "n/a")
        if not schedule_name:
            schedule_name = existing.get("schedule_name", {}).get("S", "")

        dynamodb.update_item(
            TableName=DDB_TABLE_NAME,
            Key={"request_id": {"S": request_id}},
            UpdateExpression="SET #s = :revoked, revoked_at = :revoked_at, revocation_reason = :reason",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={
                ":revoked": {"S": "REVOKED"},
                ":revoked_at": {"S": revocation_iso},
                ":reason": {"S": reason},
            },
        )

    # 4. Clean up the one-time EventBridge schedule if present
    if schedule_name:
        try:
            scheduler.delete_schedule(
                Name=schedule_name,
                GroupName=SCHEDULE_GROUP_NAME,
            )
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                raise

    emit_log(
        "JIT_ELEVATION_REVOKED",
        request_id,
        requester_arn,
        approver_id,
        ticket_id,
        "REVOKED",
        target_role_arn=TARGET_ROLE_ARN,
        revocation_reason=reason,
    )

    return {
        "statusCode": 200,
        "body": json.dumps(
            {
                "status": "REVOKED",
                "request_id": request_id,
                "revoked_at": revocation_iso,
                "reason": reason,
            }
        ),
    }
