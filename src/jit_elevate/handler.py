import json
import os
import re
import uuid
from datetime import datetime, timedelta, timezone

import boto3
from botocore.exceptions import ClientError

import approval

iam = boto3.client("iam")
dynamodb = boto3.client("dynamodb")
scheduler = boto3.client("scheduler")

TARGET_ROLE_ARN = os.environ["TARGET_ROLE_ARN"]
DDB_TABLE_NAME = os.environ["DDB_TABLE_NAME"]
REVOKE_LAMBDA_ARN = os.environ["REVOKE_LAMBDA_ARN"]
SCHEDULER_ROLE_ARN = os.environ["SCHEDULER_ROLE_ARN"]
SCHEDULE_GROUP_NAME = os.environ["SCHEDULE_GROUP_NAME"]
MAX_DURATION_MINUTES = int(os.environ.get("MAX_DURATION_MINUTES", "60"))

ASSUMED_ROLE_RE = re.compile(
    r"^arn:aws:sts::(\d{12}):assumed-role/([^/]+)/.+$"
)
IAM_PRINCIPAL_RE = re.compile(
    r"^arn:aws:iam::(\d{12}):(user|role)/.+$"
)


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


def build_trust_statement(raw_arn):
    """Build a least-privilege AssumeRole trust statement for IAM users, IAM roles, or STS assumed-role ARNs.

    STS assumed-role ARNs omit IAM role path prefixes (e.g., AWS managed/SSO reserved paths),
    so delegating Principal to the account root and constraining aws:PrincipalArn with exact
    root-or-pathed role patterns avoids MalformedPolicyDocument while preserving strict scoping.
    """
    assumed_match = ASSUMED_ROLE_RE.match(raw_arn)
    if assumed_match:
        account_id, role_name = assumed_match.groups()
        return {
            "Sid": "TemporaryJitElevationGrant",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
            "Action": "sts:AssumeRole",
            "Condition": {
                "ArnLike": {
                    "aws:PrincipalArn": [
                        f"arn:aws:iam::{account_id}:role/{role_name}",
                        f"arn:aws:iam::{account_id}:role/*/{role_name}",
                    ]
                }
            },
        }, f"arn:aws:iam::{account_id}:role/*/{role_name}"

    if IAM_PRINCIPAL_RE.match(raw_arn):
        return {
            "Sid": "TemporaryJitElevationGrant",
            "Effect": "Allow",
            "Principal": {"AWS": raw_arn},
            "Action": "sts:AssumeRole",
            "Condition": {
                "ArnEquals": {"aws:PrincipalArn": raw_arn}
            },
        }, raw_arn

    return None, None


def lambda_handler(event, context):
    request_id = f"jit-{uuid.uuid4().hex[:12]}"
    if not isinstance(event, dict):
        event = {}

    def field(key):
        value = event.get(key)
        return value.strip() if isinstance(value, str) else ""

    requester_actor = field("requester_github_actor")
    approver_actor = field("approver_github_actor")
    requester_arn = field("requester_arn")
    ticket_id = field("ticket_id")
    justification = field("justification")
    github_run_id = field("github_run_id")
    duration_minutes = event.get("duration_minutes")

    def deny_approval(reason):
        emit_log(
            "JIT_ELEVATION_REQUEST", request_id, requester_arn, "unverified",
            ticket_id, "DENIED_SOD", reason=reason, github_run_id=github_run_id,
        )
        return {"statusCode": 403, "body": json.dumps({"error": f"DENIED_SOD: {reason}"})}

    if not requester_actor or not approver_actor:
        return deny_approval("Both GitHub identities are required.")
    if requester_actor.casefold() == approver_actor.casefold():
        return deny_approval("Requester and approver must be distinct identities.")
    if event.get("target_role_arn", TARGET_ROLE_ARN) != TARGET_ROLE_ARN:
        return deny_approval("The request must be for the configured JIT role.")

    if not requester_arn or not ticket_id or not justification:
        emit_log(
            "JIT_ELEVATION_REQUEST",
            request_id,
            requester_arn,
            "unverified",
            ticket_id,
            "DENIED_INVALID_INPUT",
        )
        return {
            "statusCode": 400,
            "body": json.dumps(
                {"error": "Missing required fields: requester_arn, ticket_id, justification."}
            ),
        }

    if type(duration_minutes) is not int or not 1 <= duration_minutes <= MAX_DURATION_MINUTES:
        emit_log(
            "JIT_ELEVATION_REQUEST",
            request_id,
            requester_arn,
            "unverified",
            ticket_id,
            "DENIED_DURATION_CAP",
            requested_minutes=duration_minutes,
        )
        return {
            "statusCode": 400,
            "body": json.dumps(
                {"error": f"duration_minutes must be between 1 and {MAX_DURATION_MINUTES}."}
            ),
        }

    trust_statement, trust_principal_label = build_trust_statement(requester_arn)
    if not trust_statement:
        emit_log(
            "JIT_ELEVATION_REQUEST",
            request_id,
            requester_arn,
            "unverified",
            ticket_id,
            "DENIED_INVALID_ARN",
        )
        return {
            "statusCode": 400,
            "body": json.dumps(
                {"error": "requester_arn must be a valid IAM user/role ARN or STS assumed-role ARN."}
            ),
        }

    # Caller-supplied names alone are never proof of an approval.
    try:
        actor, peer = approval.verified_peer(event)
    except approval.ApprovalError as exc:
        return deny_approval(str(exc))
    except (KeyError, TypeError, AttributeError):
        return deny_approval("Incomplete request or GitHub approval data.")
    if peer["login"] != approver_actor:
        return deny_approval("Approver does not match GitHub's review.")

    # A single conditional write reserves the run before changing IAM. Concurrent
    # invocations and retries cannot extend a grant or reopen a revoked one.
    request_id = f"jit-gh-{github_run_id}"
    approver_id = peer["login"]
    now = datetime.now(timezone.utc)
    expires_dt = now + timedelta(minutes=duration_minutes)
    expires_iso = expires_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    expires_epoch = int(expires_dt.timestamp())
    schedule_at = expires_dt.strftime("%Y-%m-%dT%H:%M:%S")
    schedule_name = f"revoke-{request_id}"

    target_role_name = TARGET_ROLE_ARN.split("/")[-1]

    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [trust_statement],
    }

    try:
        dynamodb.put_item(
            TableName=DDB_TABLE_NAME,
            ConditionExpression="attribute_not_exists(request_id)",
            Item={
                "request_id": {"S": request_id},
                "status": {"S": "PENDING"},
                "expires_at": {"N": str(expires_epoch)},
                "expires_at_utc": {"S": expires_iso},
                "requester_arn": {"S": requester_arn},
                "trust_principal_arn": {"S": trust_principal_label},
                "requester_github_actor": {"S": actor["login"]},
                "requester_github_id": {"N": str(actor["id"])},
                "approver_id": {"S": approver_id},
                "approver_github_id": {"N": str(peer["id"])},
                "ticket_id": {"S": ticket_id},
                "justification": {"S": justification},
                "schedule_name": {"S": schedule_name},
                "github_run_id": {"S": github_run_id},
                "github_repository": {"S": os.environ["GITHUB_REPOSITORY"]},
                "request_digest": {"S": approval.request_digest(event)},
                "target_role_arn": {"S": TARGET_ROLE_ARN},
            },
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return deny_approval("This GitHub run has already been used.")
        raise

    # Install the scheduled revocation before opening trust.
    scheduler.create_schedule(
        Name=schedule_name,
        GroupName=SCHEDULE_GROUP_NAME,
        ScheduleExpression=f"at({schedule_at})",
        ScheduleExpressionTimezone="UTC",
        FlexibleTimeWindow={"Mode": "OFF"},
        Target={
            "Arn": REVOKE_LAMBDA_ARN,
            "RoleArn": SCHEDULER_ROLE_ARN,
            "Input": json.dumps(
                {
                    "request_id": request_id,
                    "schedule_name": schedule_name,
                    "reason": "SCHEDULED_EXPIRATION",
                }
            ),
        },
    )

    # ACTIVE authorizations must be visible to the sweeper before IAM opens.
    granted_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    dynamodb.update_item(
        TableName=DDB_TABLE_NAME,
        Key={"request_id": {"S": request_id}},
        UpdateExpression="SET #s = :active, granted_at = :now",
        ConditionExpression="#s = :pending",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={
            ":active": {"S": "ACTIVE"},
            ":pending": {"S": "PENDING"},
            ":now": {"S": granted_iso},
        },
    )

    iam.update_assume_role_policy(
        RoleName=target_role_name,
        PolicyDocument=json.dumps(trust_policy),
    )
    emit_log(
        "JIT_ELEVATION_GRANTED",
        request_id,
        requester_arn,
        approver_id,
        ticket_id,
        "APPROVED",
        github_run_id=github_run_id,
        requester_github_actor=actor["login"],
        target_role_arn=TARGET_ROLE_ARN,
        expires_at_utc=expires_iso,
        schedule_name=schedule_name,
    )

    return {
        "statusCode": 200,
        "body": json.dumps(
            {
                "status": "ACTIVE",
                "request_id": request_id,
                "target_role_arn": TARGET_ROLE_ARN,
                "requester_arn": requester_arn,
                "granted_at": granted_iso,
                "expires_at": expires_iso,
                "schedule_name": schedule_name,
            }
        ),
    }
