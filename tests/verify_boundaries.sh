#!/usr/bin/env bash
set -euo pipefail

# Automated Proof-of-Execution Security Verification Suite
# Usage: AWS_PROFILE=botgonbayar AWS_REGION=us-east-2 ./tests/verify_boundaries.sh

REGION="${AWS_REGION:-us-east-2}"
ACCOUNT_ID=$(aws sts get-caller-identity --region "$REGION" --query 'Account' --output text)
CALLER_ARN=$(aws sts get-caller-identity --region "$REGION" --query 'Arn' --output text)
TARGET_ROLE_ARN="arn:aws:iam::${ACCOUNT_ID}:role/zsp-jit-elevated-role"

redact() {
  sed -E "s/${ACCOUNT_ID}/<AWS_ACCOUNT_ID>/g"
}

echo "=== [Test 1] Dual-Layer Separation of Duties (SoD) Control-Plane Guardrail ==="
SOD_OUT=$(mktemp)
aws lambda invoke \
  --region "$REGION" \
  --function-name zsp-jit-elevate \
  --cli-binary-format raw-in-base64-out \
  --payload "{
    \"requester_github_actor\": \"cloud-sec-eng\",
    \"approver_github_actor\": \"cloud-sec-eng\",
    \"requester_arn\": \"${CALLER_ARN}\",
    \"duration_minutes\": 15,
    \"ticket_id\": \"SEC-TEST-01\",
    \"justification\": \"SoD Bypass Verification\"
  }" "$SOD_OUT" >/dev/null
cat "$SOD_OUT" | redact
echo ""
SOD_STATUS=$(jq -r '.statusCode' "$SOD_OUT")
rm -f "$SOD_OUT"
if [ "$SOD_STATUS" != "403" ]; then
  echo "FAIL: Expected HTTP 403 for SoD bypass, got $SOD_STATUS"
  exit 1
fi
echo "PASS: SoD bypass blocked with HTTP 403."
echo ""

echo "=== [Test 2] Static IAM Permission Boundary Simulation ==="
aws iam simulate-principal-policy \
  --region "$REGION" \
  --policy-source-arn "$TARGET_ROLE_ARN" \
  --action-names iam:CreateUser iam:DeleteRolePermissionsBoundary iam:UpdateAssumeRolePolicy cloudtrail:StopLogging dynamodb:DeleteTable \
  --query "EvaluationResults[*].{Action:EvalActionName,Decision:EvalDecision}" \
  --output table
echo ""

echo "=== [Test 3] Fail-Safe Sweeper Reconciliation Verification ==="
PAST_EPOCH=$(($(date +%s) - 600))
TEST_REQ_ID="test-sweeper-expired-$(date +%s)"
aws dynamodb put-item \
  --region "$REGION" \
  --table-name zsp_jit_audit_ledger \
  --item "{
    \"request_id\": {\"S\": \"${TEST_REQ_ID}\"},
    \"status\": {\"S\": \"ACTIVE\"},
    \"expires_at\": {\"N\": \"${PAST_EPOCH}\"},
    \"requester_arn\": {\"S\": \"${CALLER_ARN}\"}
  }" >/dev/null

SWEEP_OUT=$(mktemp)
aws lambda invoke \
  --region "$REGION" \
  --function-name zsp-jit-sweeper \
  "$SWEEP_OUT" >/dev/null
cat "$SWEEP_OUT" | redact
echo ""
rm -f "$SWEEP_OUT"

NEW_STATUS=$(aws dynamodb get-item \
  --region "$REGION" \
  --table-name zsp_jit_audit_ledger \
  --key "{\"request_id\": {\"S\": \"${TEST_REQ_ID}\"}}" \
  --query 'Item.status.S' \
  --output text)
echo "Synthetic expired grant (${TEST_REQ_ID}) status after sweeper: ${NEW_STATUS}"
if [ "$NEW_STATUS" != "REVOKED" ]; then
  echo "FAIL: Expected REVOKED after sweeper run, got ${NEW_STATUS}"
  exit 1
fi
echo "PASS: Fail-safe sweeper transitioned expired ACTIVE grant to REVOKED."
echo ""

echo "=== [Test 4] Redacted CloudTrail Audit Evidence (zsp-jit-elevated-role) ==="
aws cloudtrail lookup-events \
  --region "$REGION" \
  --lookup-attributes AttributeKey=ResourceName,AttributeValue=zsp-jit-elevated-role \
  --max-results 10 \
  --query "Events[*].{Time:EventTime,Event:EventName,User:Username}" \
  --output json | redact
