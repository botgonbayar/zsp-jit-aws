# terraform/lambdas.tf
# Step 3: Event-Driven JIT Engine & Fail-Safe Sweeper

# --- Deployment Packages ---
data "archive_file" "jit_elevate_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../src/jit_elevate"
  output_path = "${path.module}/.build/jit_elevate.zip"
}

data "archive_file" "jit_revoke_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../src/jit_revoke"
  output_path = "${path.module}/.build/jit_revoke.zip"
}

data "archive_file" "jit_sweeper_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../src/jit_sweeper"
  output_path = "${path.module}/.build/jit_sweeper.zip"
}

# --- CloudWatch Log Groups (Explicit 30-Day Retention) ---
resource "aws_cloudwatch_log_group" "jit_elevate_logs" {
  name              = "/aws/lambda/zsp-jit-elevate"
  retention_in_days = 30
}

resource "aws_cloudwatch_log_group" "jit_revoke_logs" {
  name              = "/aws/lambda/zsp-jit-revoke"
  retention_in_days = 30
}

resource "aws_cloudwatch_log_group" "jit_sweeper_logs" {
  name              = "/aws/lambda/zsp-jit-sweeper"
  retention_in_days = 30
}

# --- EventBridge Scheduler Group ---
resource "aws_scheduler_schedule_group" "jit_revocations" {
  name = "zsp-jit-revocations"
}

# --- Shared Lambda AssumeRole Policy ---
data "aws_iam_policy_document" "lambda_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

# --- 1. Elevate Lambda Least-Privilege IAM Role ---
resource "aws_iam_role" "jit_elevate_role" {
  name               = "zsp-jit-elevate-exec-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

resource "aws_iam_role_policy" "jit_elevate_policy" {
  name = "JitElevateLeastPrivilege"
  role = aws_iam_role.jit_elevate_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "WriteCloudWatchLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.jit_elevate_logs.arn}:*"
      },
      {
        Sid      = "UpdateTargetRoleTrustPolicyOnly"
        Effect   = "Allow"
        Action   = ["iam:UpdateAssumeRolePolicy"]
        Resource = aws_iam_role.jit_target_role.arn
      },
      {
        Sid      = "WriteAuditLedger"
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem", "dynamodb:UpdateItem"]
        Resource = aws_dynamodb_table.jit_audit_ledger.arn
      },
      {
        Sid      = "CreateOneTimeRevocationSchedule"
        Effect   = "Allow"
        Action   = ["scheduler:CreateSchedule"]
        Resource = "arn:aws:scheduler:${var.aws_region}:${data.aws_caller_identity.current.account_id}:schedule/${aws_scheduler_schedule_group.jit_revocations.name}/*"
      },
      {
        Sid      = "PassSchedulerExecutionRoleOnly"
        Effect   = "Allow"
        Action   = ["iam:PassRole"]
        Resource = aws_iam_role.scheduler_exec_role.arn
      }
    ]
  })
}

# --- 2. Revoke Lambda Least-Privilege IAM Role ---
resource "aws_iam_role" "jit_revoke_role" {
  name               = "zsp-jit-revoke-exec-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

resource "aws_iam_role_policy" "jit_revoke_policy" {
  name = "JitRevokeLeastPrivilege"
  role = aws_iam_role.jit_revoke_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "WriteCloudWatchLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.jit_revoke_logs.arn}:*"
      },
      {
        Sid      = "LockTrustAndInvalidateActiveSessions"
        Effect   = "Allow"
        Action   = ["iam:UpdateAssumeRolePolicy", "iam:PutRolePolicy"]
        Resource = aws_iam_role.jit_target_role.arn
      },
      {
        Sid      = "UpdateAuditLedgerStatus"
        Effect   = "Allow"
        Action   = ["dynamodb:UpdateItem", "dynamodb:GetItem"]
        Resource = aws_dynamodb_table.jit_audit_ledger.arn
      },
      {
        Sid      = "CleanupCompletedSchedule"
        Effect   = "Allow"
        Action   = ["scheduler:DeleteSchedule"]
        Resource = "arn:aws:scheduler:${var.aws_region}:${data.aws_caller_identity.current.account_id}:schedule/${aws_scheduler_schedule_group.jit_revocations.name}/*"
      }
    ]
  })
}

# --- 3. Fail-Safe Sweeper Lambda Least-Privilege IAM Role ---
resource "aws_iam_role" "jit_sweeper_role" {
  name               = "zsp-jit-sweeper-exec-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

resource "aws_iam_role_policy" "jit_sweeper_policy" {
  name = "JitSweeperLeastPrivilege"
  role = aws_iam_role.jit_sweeper_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "WriteCloudWatchLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.jit_sweeper_logs.arn}:*"
      },
      {
        Sid      = "QueryExpiredActiveGrantsGSI"
        Effect   = "Allow"
        Action   = ["dynamodb:Query"]
        Resource = "${aws_dynamodb_table.jit_audit_ledger.arn}/index/status-expires_at-index"
      },
      {
        Sid      = "InvokeRevokeLambdaOnly"
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = aws_lambda_function.jit_revoke.arn
      }
    ]
  })
}

# --- 4. EventBridge Scheduler Execution Role ---
resource "aws_iam_role" "scheduler_exec_role" {
  name = "zsp-scheduler-revoke-invoker-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "scheduler.amazonaws.com"
        }
        Action = "sts:AssumeRole"
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = data.aws_caller_identity.current.account_id
          }
        }
      }
    ]
  })
}

resource "aws_iam_role_policy" "scheduler_invoke_revoke" {
  name = "SchedulerInvokeRevokeOnly"
  role = aws_iam_role.scheduler_exec_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = aws_lambda_function.jit_revoke.arn
      }
    ]
  })
}

# --- Lambda Functions (Python 3.12, arm64) ---
resource "aws_lambda_function" "jit_elevate" {
  function_name    = "zsp-jit-elevate"
  role             = aws_iam_role.jit_elevate_role.arn
  handler          = "handler.lambda_handler"
  runtime          = "python3.12"
  architectures    = ["arm64"]
  timeout          = 30
  memory_size      = 256
  filename         = data.archive_file.jit_elevate_zip.output_path
  source_code_hash = data.archive_file.jit_elevate_zip.output_base64sha256

  environment {
    variables = {
      TARGET_ROLE_ARN      = aws_iam_role.jit_target_role.arn
      GITHUB_REPOSITORY    = "${var.github_org}/${var.github_repo}"
      DDB_TABLE_NAME       = aws_dynamodb_table.jit_audit_ledger.name
      REVOKE_LAMBDA_ARN    = aws_lambda_function.jit_revoke.arn
      SCHEDULER_ROLE_ARN   = aws_iam_role.scheduler_exec_role.arn
      SCHEDULE_GROUP_NAME  = aws_scheduler_schedule_group.jit_revocations.name
      MAX_DURATION_MINUTES = "60"
    }
  }

  depends_on = [aws_cloudwatch_log_group.jit_elevate_logs]
}

resource "aws_lambda_function" "jit_revoke" {
  function_name    = "zsp-jit-revoke"
  role             = aws_iam_role.jit_revoke_role.arn
  handler          = "handler.lambda_handler"
  runtime          = "python3.12"
  architectures    = ["arm64"]
  timeout          = 30
  memory_size      = 256
  filename         = data.archive_file.jit_revoke_zip.output_path
  source_code_hash = data.archive_file.jit_revoke_zip.output_base64sha256

  environment {
    variables = {
      TARGET_ROLE_ARN     = aws_iam_role.jit_target_role.arn
      DDB_TABLE_NAME      = aws_dynamodb_table.jit_audit_ledger.name
      SCHEDULE_GROUP_NAME = aws_scheduler_schedule_group.jit_revocations.name
    }
  }

  depends_on = [aws_cloudwatch_log_group.jit_revoke_logs]
}

resource "aws_lambda_function" "jit_sweeper" {
  function_name    = "zsp-jit-sweeper"
  role             = aws_iam_role.jit_sweeper_role.arn
  handler          = "handler.lambda_handler"
  runtime          = "python3.12"
  architectures    = ["arm64"]
  timeout          = 30
  memory_size      = 256
  filename         = data.archive_file.jit_sweeper_zip.output_path
  source_code_hash = data.archive_file.jit_sweeper_zip.output_base64sha256

  environment {
    variables = {
      DDB_TABLE_NAME    = aws_dynamodb_table.jit_audit_ledger.name
      REVOKE_LAMBDA_ARN = aws_lambda_function.jit_revoke.arn
    }
  }

  depends_on = [aws_cloudwatch_log_group.jit_sweeper_logs]
}

# --- Fail-Safe Sweeper Periodic Backstop (Every 15 Minutes) ---
resource "aws_cloudwatch_event_rule" "sweeper_schedule" {
  name                = "zsp-jit-sweeper-backstop"
  description         = "Fail-safe 15-minute reconciliation for expired active JIT grants"
  schedule_expression = "rate(15 minutes)"
}

resource "aws_cloudwatch_event_target" "sweeper_target" {
  rule      = aws_cloudwatch_event_rule.sweeper_schedule.name
  target_id = "TriggerJitSweeper"
  arn       = aws_lambda_function.jit_sweeper.arn
}

resource "aws_lambda_permission" "allow_eventbridge_sweeper" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.jit_sweeper.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.sweeper_schedule.arn
}
