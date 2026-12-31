variable "region" {
  type    = string
  default = "ap-south-1"
}

variable "name" {
  type    = string
  default = "patchclock"
}

variable "kubernetes_version" {
  type    = string
  default = "1.36"
}

variable "allowed_cidr" {
  description = "Your public IP with /32. Only this address can reach the cluster API."
  type        = string

  validation {
    condition     = can(cidrhost(var.allowed_cidr, 0)) && var.allowed_cidr != "0.0.0.0/0"
    error_message = "Give one address range such as 203.0.113.7/32, not the whole internet."
  }
}
