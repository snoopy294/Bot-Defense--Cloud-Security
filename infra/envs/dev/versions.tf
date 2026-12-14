terraform {
  required_version = ">= 1.7" # removed blocks

  required_providers {
    random = {
      source  = "hashicorp/random"
      version = "~> 3.7"
    }
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
  }

  # Remote state. Partial config — supply values at init time:
  #   terraform init -backend-config=backend.hcl
  backend "s3" {}
}
