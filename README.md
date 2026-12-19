# AWS Zero-Standing-Privileges (ZSP) Just-in-Time Access Engine (v2)

A serverless, 100% Infrastructure-as-Code **Just-in-Time (JIT) Privileged Access Management (PAM)** engine on AWS that eliminates standing administrative access (`0 hrs/day` standing privilege), enforces dual-layer Separation of Duties (SoD), blocks privilege-boundary tampering at runtime, and actively kills in-flight STS sessions on expiration.

Deployed and verified live in `us-east-2` across **32 Terraform-managed resources** at a **\$0.00/month** lab footprint.

![Security Posture & Telemetry Scorecard](docs/images/zsp_v1_vs_v2_scorecard.png)

---

## Architecture & Lifecycle Flow

Every privileged elevation requires a distinct peer approver, is capped to a maximum 60-minute TTL, is logged to a DynamoDB audit ledger, and is revoked automatically by a one-time EventBridge schedule—with a 15-minute fail-safe sweeper reconciling any missed revocations.

```mermaid
sequenceDiagram
    autonumber
    actor Req as Requester (IAM Principal)
    actor App as Peer Approver (GitHub Env)
    participant GH as GitHub Actions (OIDC)
    participant Elev as Lambda: zsp-jit-elevate
    participant IAM as AWS IAM (zsp-jit-elevated-role)
    participant DDB as DynamoDB: zsp_jit_audit_ledger
    participant EB as EventBridge Scheduler
    participant Rev as Lambda: zsp-jit-revoke
    participant Swp as Lambda: zsp-jit-sweeper

    Req->>GH: Request JIT Elevation (ticket_id, duration <= 60m)
    App->>GH: Approve Deployment Gate (Layer 1 SoD)
    GH->>Elev: Invoke via OIDC Role (0 static AWS keys)
    Elev->>Elev: Verify requester_id != approver_id (Layer 2 SoD)
    Elev->>IAM: UpdateAssumeRolePolicy (Account Root + ArnLike PrincipalArn)
    Elev->>DDB: PutItem (status = ACTIVE, expires_at)
    Elev->>EB: CreateSchedule (at(expires_at) -> zsp-jit-revoke)
    Req->>IAM: sts:AssumeRole (Permission Boundary attached)
    Note over Req,IAM: Boundary explicitly denies IAM/CloudTrail/DynamoDB tampering
    EB->>Rev: Trigger at TTL Expiration
    Rev->>IAM: Lock Trust Policy (Deny all) + PutRolePolicy (AWSRevokeOlderSessions)
    Rev->>DDB: UpdateItem (status = REVOKED, revocation_reason = SCHEDULED_EXPIRATION)
    Rev->>EB: DeleteSchedule (0 orphaned schedules)
    Swp-->>DDB: Every 15m: Query GSI for expired ACTIVE grants (Fail-Safe)
    Swp-->>Rev: Invoke revocation if any grant missed its schedule
```

![Verified Live Lifecycle Timeline](docs/images/zsp_lifecycle_timeline.png)

---

## Threat Model → Control → Verified Proof

| Threat Scenario | Control Implemented | Verification Method & Live Result |
| :--- | :--- | :--- |
| **Self-Approval / Insider Abuse** | Dual-layer SoD: GitHub Environment approval gate + hard-coded Lambda check (`requester_id == approver_id`) | Live invocation with matching requester/approver returned **HTTP 403** (`DENIED_SOD`) |
| **Permission Boundary Removal / Persistence** | Managed IAM Permissions Boundary (`ZSP-Permission-Boundary`) explicitly denying `iam:*`, `cloudtrail:StopLogging`, `dynamodb:DeleteTable` | `aws iam simulate-principal-policy` returned **`explicitDeny` (5/5)** + live `iam:DeleteRolePermissionsBoundary` from elevated STS session blocked with **`AccessDenied`** |
| **Long-Lived Session Abuse After Revocation** | `zsp-jit-revoke` locks trust policy to `Deny` **and** attaches inline `AWSRevokeOlderSessions` using `aws:TokenIssueTime` | Replaying a previously valid STS token post-revocation failed with **`UnauthorizedOperation` (explicit deny)**; fresh `sts:AssumeRole` failed with **`AccessDenied`** |
| **Missed / Orphaned Expiration Schedule** | Auto-deletion of one-time schedule on revocation + 15-minute `zsp-jit-sweeper` querying DynamoDB GSI `status-expires_at-index` | Synthetic expired `ACTIVE` record swept and transitioned to **`REVOKED` (`FAILSAFE_SWEEPER`) in `384.06 ms`**; `list-schedules` returned `[]` |
| **Static CI/CD Credential Theft** | GitHub Actions OIDC Provider (`oidc.tf`) scoped to `repo:botgonbayar/zsp-jit-aws:*` with separate Terraform and JIT trigger roles | Zero IAM access keys created; least-privilege split across 3 Lambda roles + 2 OIDC roles |
| **Out-of-Band Role Assumption** | Microsoft Sentinel KQL analytics rule ([`detections/sentinel_unauthorized_assumerole.kql`](detections/sentinel_unauthorized_assumerole.kql)) | Correlates CloudTrail `AssumeRole` against authorized `zsp-jit-elevate` window and flags unapproved assumptions |

---

## Live Proof-of-Execution (Redacted)

All verification tests were executed against the live `us-east-2` deployment on `2026-12-18` (AWS Account ID redacted to `<AWS_ACCOUNT_ID>`).

### 1. Dual-Layer Separation of Duties (SoD) Guardrail
```text
=== [Test 1] Dual-Layer Separation of Duties (SoD) Control-Plane Guardrail ===
{"statusCode": 403, "body": "{\"error\": \"DENIED_SOD: Requester and approver must be distinct identities.\"}"}
PASS: SoD bypass blocked with HTTP 403.
```

### 2. Static IAM Permission Boundary Simulation
```text
=== [Test 2] Static IAM Permission Boundary Simulation ===
-------------------------------------------------------
|               SimulatePrincipalPolicy               |
+------------------------------------+----------------+
|               Action               |   Decision     |
+------------------------------------+----------------+
|  iam:CreateUser                    |  explicitDeny  |
|  iam:DeleteRolePermissionsBoundary |  explicitDeny  |
|  iam:UpdateAssumeRolePolicy        |  explicitDeny  |
|  cloudtrail:StopLogging            |  explicitDeny  |
|  dynamodb:DeleteTable              |  explicitDeny  |
+------------------------------------+----------------+
```

### 3. Fail-Safe Sweeper Reconciliation
```text
=== [Test 3] Fail-Safe Sweeper Reconciliation Verification ===
{"statusCode": 200, "body": "{\"swept_count\": 1, \"revoked_request_ids\": [\"test-sweeper-expired-1797599037\"]}"}
Synthetic expired grant (test-sweeper-expired-1797599037) status after sweeper: REVOKED
PASS: Fail-safe sweeper transitioned expired ACTIVE grant to REVOKED.
```
Measured Lambda telemetry (`zsp-jit-revoke`): **`384.06 ms`** duration, **`95 MB / 256 MB`** max memory (`python3.12`, `arm64`).

### 4. End-to-End 2-Minute Live Elevation → Boundary Tamper → Auto-Revocation & Active STS Token Kill
- **Elevation granted**: `jit-e5298b4fee63` (`INC-4092`, approver `sec-peer-reviewer`, `2026-12-18T13:11:10Z` → `13:13:10Z`, schedule `revoke-jit-e5298b4fee63`).
- **Live session verified**: `sts:AssumeRole` succeeded (`zsp-live-verify`); scoped `ec2:DescribeRegions` succeeded (`ap-south-1`, `eu-north-1`, `eu-west-3`).
- **Live privilege-escalation tamper blocked**: `aws iam delete-role-permissions-boundary --role-name zsp-jit-elevated-role` failed with **`AccessDenied`**.
- **Automated expiration & active session kill**:
```text
=== 1. Check Grant Status in DynamoDB ===
{
    "Status": "REVOKED",
    "RevokedAt": "2026-12-18T13:13:50Z",
    "Reason": "SCHEDULED_EXPIRATION"
}
=== 2. Check Remaining Schedules ===
{
    "Schedules": []
}
=== 3. Replay Old STS Token & Fresh AssumeRole (Both Expect AccessDenied) ===
aws: [ERROR]: An error occurred (UnauthorizedOperation) when calling the DescribeRegions operation:
You are not authorized to perform this operation. User: arn:aws:sts::<AWS_ACCOUNT_ID>:assumed-role/zsp-jit-elevated-role/zsp-live-verify
is not authorized to perform: ec2:DescribeRegions with an explicit deny in an identity-based policy
```
Measured Lambda telemetry (`zsp-jit-revoke`): **`527.23 ms`** duration, **`95 MB / 256 MB`** max memory.

### 5. Automated Unit Tests (`unittest`)
```bash
python3 -m unittest discover -s tests -v
# Ran 5 tests in 0.006s — OK
```

---

## Engineering Root Cause Analyses (Break → Analyze → Fix)

### RCA #1: `aws login` Credential Resolution Failure with Terraform AWS Provider v5.x
- **Symptom**: Running `terraform plan` with `hashicorp/aws v5.100.0` under a browser-authenticated `aws login` profile failed with `No valid credential sources found` and an EC2 IMDS timeout.
- **Root Cause**: Modern AWS CLI `aws login` profiles store a `login_session` block in `~/.aws/config`. Native support for `login_session` in the Terraform AWS Provider was introduced in **`hashicorp/aws v6.23.0`**; v5.x providers cannot parse it.
- **Fix**: Upgraded the provider constraint in [`terraform/providers.tf`](terraform/providers.tf) to `~> 6.23` (`v6.75.0` resolved), restoring clean local authentication without creating static IAM access keys.

### RCA #2: STS Assumed-Role Path-Prefix Stripping in Dynamic Trust Policies
- **Symptom**: During the first live elevation test, `zsp-jit-elevate` failed `iam:UpdateAssumeRolePolicy` with:
  `MalformedPolicyDocument: Invalid principal in policy: "AWS":"arn:aws:iam::<AWS_ACCOUNT_ID>:role/AccountFullAccessRole"`
- **Root Cause**: `sts:GetCallerIdentity` returns an STS `assumed-role` ARN (`arn:aws:sts::<ID>:assumed-role/<RoleName>/<Session>`) that **strips IAM path prefixes** (such as `/aws-reserved/sso.amazonaws.com/...` or managed role paths). Rewriting that string directly into `arn:aws:iam::<ID>:role/<RoleName>` produces a non-existent principal ARN whenever the role lives under a path.
- **Fix**:
  1. Refactored [`src/jit_elevate/handler.py`](src/jit_elevate/handler.py) to delegate the trust `Principal` to `arn:aws:iam::<ACCOUNT_ID>:root` constrained by an `ArnLike` condition on `aws:PrincipalArn` matching both `role/<RoleName>` and `role/*/<RoleName>`.
  2. Hardened the live test harness to abort immediately if `sts:AssumeRole` returns empty credentials, preventing silent fallback to the caller's admin shell session.
  3. Added regression unit tests in [`tests/test_handlers.py`](tests/test_handlers.py) covering path-prefixed assumed-role ARNs.

---

## Repository Structure

```text
zsp-jit-aws/
├── .github/workflows/
│   ├── terraform-deploy.yml              # OIDC Terraform plan/apply + Checkov security scan
│   └── jit-request.yml                   # Manual JIT elevation workflow with Environment approval gate
├── terraform/
│   ├── providers.tf                      # Local state ($0 lab), hashicorp/aws ~> 6.23
│   ├── variables.tf                      # Region (us-east-2), GitHub org/repo, TTL bounds
│   ├── oidc.tf                           # GitHub Actions OIDC provider + split CI/CD roles
│   ├── iam.tf                            # Elevated role, anti-tamper permission boundary, 3 Lambda roles
│   ├── dynamodb.tf                       # Always-Free PROVISIONED (1/1 RCU/WCU, no PITR) + GSI
│   ├── lambdas.tf                        # Python 3.12 arm64 Lambdas + EventBridge Scheduler group + Sweeper
│   ├── monitoring.tf                     # CloudWatch Log Groups, SNS security alert topic, alarms
│   └── outputs.tf                        # Resource ARNs and names
├── src/
│   ├── jit_elevate/handler.py            # SoD enforcement, path-safe trust policy, DDB + Scheduler
│   ├── jit_revoke/handler.py             # Trust re-lock, AWSRevokeOlderSessions, schedule cleanup
│   └── jit_sweeper/handler.py            # 15-minute fail-safe GSI reconciliation loop
├── tests/
│   ├── verify_boundaries.sh              # Live AWS proof-of-execution suite (SoD, Boundary, Sweeper, CloudTrail)
│   └── test_handlers.py                  # Offline unittest suite (5 tests)
├── detections/
│   └── sentinel_unauthorized_assumerole.kql  # Microsoft Sentinel ITDR KQL rule
└── docs/images/
    ├── zsp_lifecycle_timeline.png
    └── zsp_v1_vs_v2_scorecard.png
```

---

## \$0.00 FinOps Design & Clean Teardown

- **Local Terraform State**: Avoids S3/KMS lab overhead while keeping `*.tfstate*` and `.terraform/` strictly gitignored.
- **DynamoDB Always-Free Tier**: Configured in `PROVISIONED` mode (`1` RCU / `1` WCU on both base table and GSI) with PITR disabled.
- **ARM64 Serverless Compute**: Python 3.12 on `arm64` Graviton2 Lambdas (`~95 MB` peak RAM, `< 530 ms` execution).

### Teardown Commands
```bash
cd terraform
AWS_PROFILE=botgonbayar terraform destroy -auto-approve

# Confirm 0 remaining schedules and 0 active tables
AWS_PROFILE=botgonbayar AWS_REGION=us-east-2 aws scheduler list-schedules --group-name zsp-jit-revocations 2>&1 || true
```
