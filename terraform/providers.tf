# terraform/providers.tf
# $0.00 Lab Adjustment #1: Using local Terraform state instead of an S3 backend.
# To migrate to an encrypted S3 backend with native lockfile later, add a
# backend "s3" { ... use_lockfile = true } block inside terraform {}.

terraform {
  required_version = ">= 1.10.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.23"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.7"
    }
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = "ZSP-JIT-Access-Engine"
      Environment = "production"
      ManagedBy   = "Terraform"
    }
  }
}
