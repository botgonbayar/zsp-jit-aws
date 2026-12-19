# terraform/monitoring.tf
# Step 4: Control-Plane Threat Detection & Break-Glass Alerting

resource "aws_sns_topic" "security_alerts" {
  name              = "zsp-jit-security-alerts"
  kms_master_key_id = "alias/aws/sns"
}

resource "aws_sns_topic_policy" "allow_eventbridge" {
  arn = aws_sns_topic.security_alerts.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowEventBridgePublish"
        Effect = "Allow"
        Principal = {
          Service = "events.amazonaws.com"
        }
        Action   = "sns:Publish"
        Resource = aws_sns_topic.security_alerts.arn
      }
    ]
  })
}

# Rule 1: Break-Glass / Elevated Role AssumeRole Detection
resource "aws_cloudwatch_event_rule" "breakglass_assumerole" {
  name        = "zsp-detect-elevated-assumerole"
  description = "Alert whenever the ZSP JIT role or Break-Glass role is assumed"

  event_pattern = jsonencode({
    source      = ["aws.sts"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["sts.amazonaws.com"]
      eventName   = ["AssumeRole"]
      requestParameters = {
        roleArn = [aws_iam_role.jit_target_role.arn]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "breakglass_sns" {
  rule      = aws_cloudwatch_event_rule.breakglass_assumerole.name
  target_id = "SendBreakGlassAlertToSNS"
  arn       = aws_sns_topic.security_alerts.arn
}

# Rule 2: Control-Plane IAM Boundary & Trust-Policy Tampering Detection
resource "aws_cloudwatch_event_rule" "iam_control_plane_tampering" {
  name        = "zsp-detect-iam-control-plane-tampering"
  description = "Detect boundary modifications, CloudTrail tampering, or unauthorized trust edits"

  event_pattern = jsonencode({
    source      = ["aws.iam", "aws.cloudtrail"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventName = [
        "DeleteRolePermissionsBoundary",
        "PutRolePermissionsBoundary",
        "UpdateAssumeRolePolicy",
        "DeleteTrail",
        "StopLogging"
      ]
      userIdentity = {
        sessionContext = {
          sessionIssuer = {
            arn = [{
              "anything-but" = [
                aws_iam_role.jit_elevate_role.arn,
                aws_iam_role.jit_revoke_role.arn,
                aws_iam_role.github_terraform.arn
              ]
            }]
          }
        }
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "tampering_sns" {
  rule      = aws_cloudwatch_event_rule.iam_control_plane_tampering.name
  target_id = "SendTamperingAlertToSNS"
  arn       = aws_sns_topic.security_alerts.arn
}
