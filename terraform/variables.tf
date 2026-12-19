# terraform/variables.tf

variable "aws_region" {
  description = "Selected AWS Region for the ZSP JIT Access Engine project"
  type        = string
  default     = "us-east-2"
}

variable "github_org" {
  description = "GitHub username or organization owning the ZSP JIT repository"
  type        = string
  default     = "botgonbayar"
}

variable "github_repo" {
  description = "GitHub repository name bound to the OIDC trust policies"
  type        = string
  default     = "zsp-jit-aws"
}
