# terraform/dynamodb.tf
# Step 2: Immutable Audit Ledger & Active-Grant State
# $0.00 Lab Adjustment #2: Always-Free PROVISIONED mode (1 RCU / 1 WCU)
# with Point-in-Time Recovery disabled.

resource "aws_dynamodb_table" "jit_audit_ledger" {
  name           = "zsp_jit_audit_ledger"
  billing_mode   = "PROVISIONED"
  read_capacity  = 1
  write_capacity = 1
  hash_key       = "request_id"

  attribute {
    name = "request_id"
    type = "S"
  }

  attribute {
    name = "status"
    type = "S"
  }

  attribute {
    name = "expires_at"
    type = "N"
  }

  global_secondary_index {
    name            = "status-expires_at-index"
    hash_key        = "status"
    range_key       = "expires_at"
    projection_type = "ALL"
    read_capacity   = 1
    write_capacity  = 1
  }

  point_in_time_recovery {
    enabled = false
  }

  server_side_encryption {
    enabled = true
  }
}
