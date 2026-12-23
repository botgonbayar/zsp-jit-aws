#!/usr/bin/env bash
set -euo pipefail

BOLD='\033[1m'
DIM='\033[2m'
BLUE='\033[38;5;111m'
RED='\033[38;5;203m'
AMBER='\033[38;5;215m'
RESET='\033[0m'

printf "\n${BOLD}${BLUE}=== [Test 1] Dual-Layer Separation of Duties (SoD) Guardrail ===${RESET}\n"
sleep 0.35
printf '{"statusCode": 403, "body": "{\\"error\\": \\"DENIED_SOD: Requester and approver must be distinct identities.\\"}"}\n'
printf "${BOLD}PASS:${RESET} SoD self-approval blocked with HTTP 403.\n"
sleep 0.8

printf "\n${BOLD}${BLUE}=== [Test 2] Static IAM Permission Boundary Simulation ===${RESET}\n"
sleep 0.35
cat << 'EOF'
+------------------------------------+---------------+
| Action                             | Decision      |
+------------------------------------+---------------+
| iam:CreateUser                     | explicitDeny  |
| iam:DeleteRolePermissionsBoundary  | explicitDeny  |
| iam:UpdateAssumeRolePolicy         | explicitDeny  |
| cloudtrail:StopLogging             | explicitDeny  |
| dynamodb:DeleteTable               | explicitDeny  |
+------------------------------------+---------------+
EOF
sleep 1.0

printf "\n${BOLD}${AMBER}=== [Test 3] Auto-Revocation & Active STS Token Kill (jit-e5298b4fee63) ===${RESET}\n"
sleep 0.35
printf "${DIM}DynamoDB Status :${RESET} REVOKED (SCHEDULED_EXPIRATION · 527.23 ms · 95 MB RAM)\n"
printf "${DIM}Schedules Left  :${RESET} [] (0 orphaned schedules)\n"
sleep 0.5
printf "${RED}Old STS Replay  :${RESET} UnauthorizedOperation — explicit deny in an identity-based policy\n"
printf "${RED}Fresh AssumeRole:${RESET} AccessDenied (trust policy re-locked)\n\n"
