# AWS Zero-Standing-Privileges (ZSP) Just-in-Time Access Engine (v2)

A serverless **Just-in-Time (JIT) Privileged Access Management (PAM)** engine on AWS. A peer approves temporary access to one role. A permissions boundary limits what the role can do, and automatic revocation invalidates existing sessions.

The original `us-east-2` lab used **32 Terraform-managed resources**. Its live results below predate the GitHub approval checks in this revision. The new checks have been tested offline.

![Security Posture & Telemetry Scorecard](docs/images/zsp_scorecard.jpg)

---

## Peer approval

**New requests are blocked until a reviewer is configured.** The workflow checks the environment before requesting AWS credentials. The Lambda independently reads the [environment rules](https://docs.github.com/en/rest/deployments/environments#get-an-environment), [workflow run and review history](https://docs.github.com/en/rest/actions/workflow-runs#get-the-review-history-for-a-workflow-run), and [job list](https://docs.github.com/en/rest/actions/workflow-jobs#list-jobs-for-a-workflow-run) from GitHub. Missing evidence, ambiguous reviews and GitHub API errors all deny access.

### Enable requests

1. Deploy the updated Lambda and its Terraform configuration before enabling the workflow. The Lambda uses `GITHUB_REPOSITORY` from Terraform and reads public GitHub metadata over HTTPS. A private repository or [API rate limit](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api) will block these checks.
2. In **Settings → Environments**, [configure](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments) `jit-approvals`. Add a trusted individual under **Required reviewers** and enable **Prevent self-review**. A team alone is insufficient because this lab checks individual GitHub user IDs. Disable administrator bypass and restrict deployments to the `main` branch.
3. Set the `AWS_ACCOUNT_ID` variable on **that environment** for the OIDC trigger role. A repository-wide variable of the same name also enables the separate Terraform deployment workflow.
4. Start a fresh **Request JIT AWS Privilege Elevation** run on `main`. The target is always the configured `zsp-jit-elevated-role`. The workflow reads the approver from GitHub. Re-running a previous dispatch cannot grant access.

### Check a request before approving

The gated job name contains a SHA-256 digest of the request. Review the private ticket, confirm the AWS principal belongs to the requester, and compare the job name with the output of the command below. Use the run ID from the Actions URL, the original GitHub login and the exact request values. Keep the run ID as a string and the duration as an integer. Use a private file outside the checkout.

```json
{
  "github_run_id": "12345",
  "requester_github_actor": "alice",
  "requester_arn": "arn:aws:iam::111122223333:user/alice",
  "duration_minutes": 15,
  "ticket_id": "INC-200",
  "justification": "Emergency read-only triage"
}
```

```bash
python3 src/jit_elevate/approval.py digest < /path/to/private-request.json
```

Approve only if the entire `JIT …` name matches. The workflow trims surrounding whitespace from the ARN, ticket and justification. The ledger reserves each run once with a [conditional write](https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_PutItem.html). If a request fails after reservation, inspect the ledger and scheduled revocation before starting a new request. An `ACTIVE` authorization makes the grant eligible for cleanup. The Lambda emits `JIT_ELEVATION_GRANTED` only after IAM accepts the trust change.

## Architecture & Lifecycle Flow

Every privileged elevation requires a distinct peer approver, is capped to a maximum 60-minute TTL, is logged to a DynamoDB audit ledger, and is revoked automatically by a one-time EventBridge schedule—with a 15-minute fail-safe sweeper reconciling any missed revocations.

![AWS ZSP JIT Control Plane Architecture](docs/images/zsp_control_plane.jpg)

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
    GH->>GH: Check required reviewers and compute request digest
    App->>GH: Approve Deployment Gate (Layer 1 SoD)
    GH->>GH: Verify reviewer and request before requesting AWS credentials
    GH->>Elev: Invoke via OIDC Role (0 static AWS keys)
    Elev->>GH: Verify environment, run, peer and request digest (Layer 2 SoD)
    Elev->>DDB: Reserve run once (PENDING)
    Elev->>EB: CreateSchedule (at(expires_at) -> zsp-jit-revoke)
    Elev->>DDB: Mark authorization ACTIVE for the sweeper
    Elev->>IAM: Open trust for the approved principal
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
| **Self-Approval / Insider Abuse** | GitHub requires a peer. Lambda verifies distinct user IDs, the active run and its request digest. | Historical self-approval test returned **403** (`DENIED_SOD`). Offline tests also cover missing reviewers, forged identities, changed requests, API failure and replay. |
| **Permission Boundary Removal / Persistence** | Managed IAM Permissions Boundary (`ZSP-Permission-Boundary`) explicitly denying `iam:*`, `cloudtrail:StopLogging`, `dynamodb:DeleteTable` | `aws iam simulate-principal-policy` returned **`explicitDeny` (5/5)** + live `iam:DeleteRolePermissionsBoundary` from elevated STS session blocked with **`AccessDenied`** |
| **Long-Lived Session Abuse After Revocation** | `zsp-jit-revoke` locks trust policy to `Deny` **and** attaches inline `AWSRevokeOlderSessions` using `aws:TokenIssueTime` | Replaying a previously valid STS token post-revocation failed with **`UnauthorizedOperation` (explicit deny)**; fresh `sts:AssumeRole` failed with **`AccessDenied`** |
| **Missed / Orphaned Expiration Schedule** | Auto-deletion of one-time schedule on revocation + 15-minute `zsp-jit-sweeper` querying DynamoDB GSI `status-expires_at-index` | Synthetic expired `ACTIVE` record swept and transitioned to **`REVOKED` (`FAILSAFE_SWEEPER`) in `384.06 ms`**; `list-schedules` returned `[]` |
| **Static CI/CD Credential Theft** | GitHub Actions OIDC Provider (`oidc.tf`) scoped to `repo:botgonbayar/zsp-jit-aws:*` with separate Terraform and JIT trigger roles | Zero IAM access keys created; least-privilege split across 3 Lambda roles + 2 OIDC roles |
| **Out-of-Band Role Assumption** | Microsoft Sentinel KQL analytics rule ([`detections/sentinel_unauthorized_assumerole.kql`](detections/sentinel_unauthorized_assumerole.kql)) | Correlates CloudTrail `AssumeRole` against authorized `zsp-jit-elevate` window and flags unapproved assumptions |

---

## Live Proof-of-Execution (Redacted)

These results come from the original `us-east-2` deployment on `2026-12-18` (AWS Account ID redacted to `<AWS_ACCOUNT_ID>`).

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

## Offline verification

Use Python 3.12. Tests simulate GitHub and AWS, including a full dispatch through the approval checks and the elevation handler.

```bash
python3 -m unittest discover -s tests -v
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
│   ├── jit_elevate/approval.py           # GitHub approval checks and offline request digest
│   ├── jit_elevate/handler.py            # SoD enforcement, path-safe trust policy, DDB + Scheduler
│   ├── jit_revoke/handler.py             # Trust re-lock, AWSRevokeOlderSessions, schedule cleanup
│   └── jit_sweeper/handler.py            # 15-minute fail-safe GSI reconciliation loop
├── tests/
│   ├── verify_boundaries.sh              # Live AWS proof-of-execution suite (SoD, Boundary, Sweeper, CloudTrail)
│   └── test_handlers.py                  # Offline workflow and Lambda tests
├── detections/
│   └── sentinel_unauthorized_assumerole.kql  # Microsoft Sentinel ITDR KQL rule
└── docs/images/
    ├── zsp_control_plane.jpg
    ├── zsp_lifecycle_timeline.png
    └── zsp_scorecard.jpg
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
