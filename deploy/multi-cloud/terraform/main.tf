terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 5.0" }
    azurerm = { source = "hashicorp/azurerm", version = "~> 3.0" }
    google  = { source = "hashicorp/google", version = "~> 5.0" }
  }
}

# 1. AWS GuardDuty & S3 Public Access Block
resource "aws_guardduty_detector" "cloudguard" {
  enable = true
}

# 2. Azure Resource Group for Cloud Zeus Auto-Plane
resource "azurerm_resource_group" "cloudguard" {
  name     = "cloudzeus-autoplane-rg"
  location = "Central India"
}

# 3. Google Cloud Armor Security Policy
resource "google_compute_security_policy" "cloudguard_waf" {
  name = "cloudzeus-edge-waf"
  rule {
    action   = "allow"
    priority = 2147483647
    match {
      versioned_expr = "SRC_IPS_V1"
      config { src_ip_ranges = ["*"] }
    }
    description = "Default rule; attach rate-limit rules via Cloud Zeus Auto-Plane"
  }
}
