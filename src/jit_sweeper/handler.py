import json
import os
from datetime import datetime, timezone

import boto3

dynamodb = boto3.client("dynamodb")
lambda_client = boto3.client("lambda")

DDB_TABLE_NAME = os.environ["DDB_TABLE_NAME"]
REVOKE_LAMBDA_ARN = os.environ["REVOKE_LAMBDA_ARN"]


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
    now_epoch = int(datetime.now(timezone.utc).timestamp())

    response = dynamodb.query(
        TableName=DDB_TABLE_NAME,
        IndexName="status-expires_at-index",
        KeyConditionExpression="#s = :active AND expires_at <= :now",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={
            ":active": {"S": "ACTIVE"},
            ":now": {"N": str(now_epoch)},
        },
    )

    items = response.get("Items", [])
    revoked_ids = []

    for item in items:
        request_id = item["request_id"]["S"]
        schedule_name = item.get("schedule_name", {}).get("S", "")
        requester_arn = item.get("requester_arn", {}).get("S", "unknown")
        ticket_id = item.get("ticket_id", {}).get("S", "n/a")

        lambda_client.invoke(
            FunctionName=REVOKE_LAMBDA_ARN,
            InvocationType="RequestResponse",
            Payload=json.dumps(
                {
                    "request_id": request_id,
                    "schedule_name": schedule_name,
                    "reason": "FAILSAFE_SWEEPER",
                }
            ).encode("utf-8"),
        )
        revoked_ids.append(request_id)

        emit_log(
            "JIT_SWEEPER_REMEDIATED",
            request_id,
            requester_arn,
            "jit-sweeper",
            ticket_id,
            "REVOKED_BY_SWEEPER",
        )

    return {
        "statusCode": 200,
        "body": json.dumps(
            {
                "swept_count": len(revoked_ids),
                "revoked_request_ids": revoked_ids,
            }
        ),
    }
