# terraform/outputs.tf

output "aws_region" {
  description = "Deployed AWS Region"
  value       = var.aws_region
}

output "github_oidc_provider_arn" {
  description = "ARN of the GitHub Actions OIDC Provider"
  value       = aws_iam_openid_connect_provider.github.arn
}

output "github_terraform_role_arn" {
  description = "ARN of the GitHub Actions Terraform CI/CD OIDC role"
  value       = aws_iam_role.github_terraform.arn
}

output "github_jit_trigger_role_arn" {
  description = "ARN of the GitHub Actions JIT trigger OIDC role"
  value       = aws_iam_role.github_jit_trigger.arn
}

output "jit_target_role_arn" {
  description = "ARN of the Zero-Standing-Privileges elevated target role"
  value       = aws_iam_role.jit_target_role.arn
}

output "permission_boundary_arn" {
  description = "ARN of the anti-tamper ZSP permission boundary policy"
  value       = aws_iam_policy.zsp_permission_boundary.arn
}

output "dynamodb_table_name" {
  description = "Name of the DynamoDB JIT audit ledger table"
  value       = aws_dynamodb_table.jit_audit_ledger.name
}

output "jit_elevate_lambda_name" {
  description = "Name of the JIT Elevate Lambda function"
  value       = aws_lambda_function.jit_elevate.function_name
}

output "jit_revoke_lambda_name" {
  description = "Name of the JIT Revoke Lambda function"
  value       = aws_lambda_function.jit_revoke.function_name
}

output "jit_sweeper_lambda_name" {
  description = "Name of the Fail-Safe Sweeper Lambda function"
  value       = aws_lambda_function.jit_sweeper.function_name
}

output "security_alerts_topic_arn" {
  description = "ARN of the SNS topic for ZSP security alerts"
  value       = aws_sns_topic.security_alerts.arn
}
