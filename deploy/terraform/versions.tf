terraform {
  required_version = ">= 1.5.7"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = var.region

  # Every resource carries this, so anything left behind is easy to find.
  default_tags {
    tags = {
      Project = var.name
    }
  }
}
