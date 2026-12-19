# terraform/iam.tf
# Step 1: Anti-Tamper Permission Boundary & Locked-Down JIT Target Role

data "aws_caller_identity" "current" {}

resource "aws_iam_policy" "zsp_permission_boundary" {
  name        = "ZSP-Permission-Boundary"
  description = "Hardened permission boundary preventing privilege escalation and audit tampering"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowScopedOperationalTasks"
        Effect = "Allow"
        Action = [
          "ec2:Describe*",
          "s3:GetObject",
          "s3:ListBucket",
          "rds:Describe*",
          "cloudwatch:GetMetricData",
          "logs:FilterLogEvents",
          "logs:DescribeLogGroups"
        ]
        Resource = "*"
      },
      {
        Sid    = "DenyPrivilegeEscalationAndPersistence"
        Effect = "Deny"
        Action = [
          "iam:DeleteRolePermissionsBoundary",
          "iam:PutRolePermissionsBoundary",
          "iam:UpdateAssumeRolePolicy",
          "iam:CreateUser",
          "iam:CreateAccessKey",
          "iam:AttachRolePolicy",
          "iam:PutRolePolicy",
          "iam:CreatePolicyVersion"
        ]
        Resource = "*"
      },
      {
        Sid    = "DenyAuditAndControlPlaneTampering"
        Effect = "Deny"
        Action = [
          "cloudtrail:DeleteTrail",
          "cloudtrail:StopLogging",
          "cloudtrail:UpdateTrail",
          "dynamodb:DeleteItem",
          "dynamodb:DeleteTable",
          "scheduler:DeleteSchedule"
        ]
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_role" "jit_target_role" {
  name                 = "zsp-jit-elevated-role"
  permissions_boundary = aws_iam_policy.zsp_permission_boundary.arn
  max_session_duration = 3600

  # Default locked-down trust policy: zero standing principals permitted
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "ZeroStandingAccessLock"
        Effect    = "Deny"
        Principal = { AWS = "*" }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "jit_target_ops" {
  role       = aws_iam_role.jit_target_role.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
