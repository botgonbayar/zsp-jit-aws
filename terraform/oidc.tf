# terraform/oidc.tf
# Step 1 & Step 3: GitHub Actions OIDC Identity Provider & Scoped Execution Roles

resource "aws_iam_openid_connect_provider" "github" {
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1", "1c58a3a8518e8759bf075b76b750d4f2df264fcd"]
}

# 1. Role for Terraform CI/CD deployments (scoped to 'production' environment)
resource "aws_iam_role" "github_terraform" {
  name = "zsp-github-terraform-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Federated = aws_iam_openid_connect_provider.github.arn
        }
        Action = "sts:AssumeRoleWithWebIdentity"
        Condition = {
          StringEquals = {
            "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
            "token.actions.githubusercontent.com:sub" = "repo:${var.github_org}/${var.github_repo}:environment:production"
          }
        }
      }
    ]
  })
}

# 2. Role for JIT elevation workflow (scoped strictly to 'jit-approvals' environment)
resource "aws_iam_role" "github_jit_trigger" {
  name = "zsp-github-jit-trigger-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Federated = aws_iam_openid_connect_provider.github.arn
        }
        Action = "sts:AssumeRoleWithWebIdentity"
        Condition = {
          StringEquals = {
            "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
            "token.actions.githubusercontent.com:sub" = "repo:${var.github_org}/${var.github_repo}:environment:jit-approvals"
          }
        }
      }
    ]
  })
}

resource "aws_iam_role_policy" "github_jit_trigger_invoke" {
  name = "InvokeJitElevateOnly"
  role = aws_iam_role.github_jit_trigger.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AllowInvokeElevateLambdaOnly"
        Effect   = "Allow"
        Action   = "lambda:InvokeFunction"
        Resource = aws_lambda_function.jit_elevate.arn
      }
    ]
  })
}
