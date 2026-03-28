"""
aws_security.py
---------------
Simulates AWS security controls:
  - IAM policy design (least-privilege, inline, managed policies)
  - KMS key configuration (customer-managed keys)
  - Secrets Manager secret config
  - Security Hub finding helpers
  - GuardDuty configuration
  - CloudWatch alarms, log groups, and metric filters
  - Security Group and NACL rule generation
  - VPC Endpoint config

No live AWS API calls — pure data modelling and validation.
"""

from __future__ import annotations

import re
from typing import Any


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

IAM_EFFECT_VALUES = {"Allow", "Deny"}
VALID_KEY_USAGES = {"ENCRYPT_DECRYPT", "SIGN_VERIFY", "GENERATE_VERIFY_MAC"}
CW_COMPARISON_OPS = {
    "GreaterThanThreshold", "GreaterThanOrEqualToThreshold",
    "LessThanThreshold", "LessThanOrEqualToThreshold",
    "GreaterThanUpperThreshold", "LessThanLowerThreshold",
}
CW_STATISTICS = {"Average", "Sum", "Minimum", "Maximum", "SampleCount"}
VPC_EP_TYPES = {"Gateway", "Interface"}


# ---------------------------------------------------------------------------
# IAM policy helpers
# ---------------------------------------------------------------------------

def build_iam_policy_document(
    statements: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build and validate an IAM policy document."""
    for stmt in statements:
        effect = stmt.get("Effect", "")
        if effect not in IAM_EFFECT_VALUES:
            raise ValueError(f"Invalid IAM Effect: {effect!r}")
        if "Action" not in stmt:
            raise ValueError("Each statement must have an 'Action'")
        if "Resource" not in stmt:
            raise ValueError("Each statement must have a 'Resource'")
    return {"Version": "2012-10-17", "Statement": statements}


def build_least_privilege_policy(
    service: str,
    allowed_actions: list[str],
    resource_arn: str,
) -> dict[str, Any]:
    """Return a least-privilege IAM policy document for a service."""
    if not allowed_actions:
        raise ValueError("allowed_actions cannot be empty")
    return build_iam_policy_document(
        [
            {
                "Sid": f"LeastPrivilege{service.capitalize()}",
                "Effect": "Allow",
                "Action": allowed_actions,
                "Resource": resource_arn,
            }
        ]
    )


def build_iam_role(
    role_name: str,
    trust_service: str,
    managed_policy_arns: list[str] | None = None,
    description: str = "",
) -> dict[str, Any]:
    """Return an IAM role configuration dict."""
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": trust_service},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    return {
        "roleName": role_name,
        "description": description,
        "assumeRolePolicyDocument": trust_policy,
        "managedPolicyArns": managed_policy_arns or [],
    }


def generate_eks_iam_role(cluster_name: str, account_id: str) -> dict[str, Any]:
    """Return a minimal EKS cluster IAM role configuration."""
    return build_iam_role(
        f"{cluster_name}-role",
        trust_service="eks.amazonaws.com",
        managed_policy_arns=[
            "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy",
        ],
        description=f"EKS cluster role for {cluster_name}",
    )


def apply_permission_boundary(
    role: dict[str, Any],
    boundary_arn: str,
) -> dict[str, Any]:
    """Return a copy of the role dict with a permission boundary applied."""
    if not boundary_arn.startswith("arn:aws:iam::"):
        raise ValueError(f"Invalid permission boundary ARN: {boundary_arn!r}")
    updated = dict(role)
    updated["permissionsBoundary"] = boundary_arn
    return updated


# ---------------------------------------------------------------------------
# KMS helpers
# ---------------------------------------------------------------------------

def create_kms_key_config(
    description: str,
    key_usage: str = "ENCRYPT_DECRYPT",
    multi_region: bool = False,
    enable_key_rotation: bool = True,
    deletion_window_days: int = 30,
) -> dict[str, Any]:
    """Return a KMS customer-managed key configuration dict."""
    if key_usage not in VALID_KEY_USAGES:
        raise ValueError(f"Invalid key usage: {key_usage!r}")
    if not 7 <= deletion_window_days <= 30:
        raise ValueError("deletion_window_days must be 7-30")
    return {
        "description": description,
        "keyUsage": key_usage,
        "multiRegion": multi_region,
        "enableKeyRotation": enable_key_rotation,
        "pendingWindowInDays": deletion_window_days,
        "enabled": True,
    }


def create_kms_key_policy(
    account_id: str,
    admin_arns: list[str],
    user_arns: list[str],
) -> dict[str, Any]:
    """Return a KMS key policy document."""
    if not admin_arns:
        raise ValueError("admin_arns cannot be empty")
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "Enable IAM policies",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "Allow key admins",
                "Effect": "Allow",
                "Principal": {"AWS": admin_arns},
                "Action": [
                    "kms:Create*", "kms:Describe*", "kms:Enable*",
                    "kms:List*", "kms:Put*", "kms:Update*", "kms:Revoke*",
                    "kms:Disable*", "kms:Get*", "kms:Delete*", "kms:ScheduleKeyDeletion",
                    "kms:CancelKeyDeletion",
                ],
                "Resource": "*",
            },
            {
                "Sid": "Allow key users",
                "Effect": "Allow",
                "Principal": {"AWS": user_arns},
                "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey"],
                "Resource": "*",
            },
        ],
    }


# ---------------------------------------------------------------------------
# Secrets Manager helpers
# ---------------------------------------------------------------------------

def create_secret_config(
    secret_name: str,
    description: str = "",
    kms_key_id: str | None = None,
    rotation_days: int | None = None,
) -> dict[str, Any]:
    """Return a Secrets Manager secret configuration dict."""
    if not re.match(r"^[a-zA-Z0-9/_+=.@\-]{1,512}$", secret_name):
        raise ValueError(f"Invalid secret name: {secret_name!r}")
    config: dict[str, Any] = {
        "name": secret_name,
        "description": description,
    }
    if kms_key_id:
        config["kmsKeyId"] = kms_key_id
    if rotation_days is not None:
        if rotation_days < 1:
            raise ValueError("rotation_days must be >= 1")
        config["rotationRules"] = {"automaticallyAfterDays": rotation_days}
    return config


# ---------------------------------------------------------------------------
# CloudWatch helpers
# ---------------------------------------------------------------------------

def create_cloudwatch_alarm(
    alarm_name: str,
    metric_name: str,
    namespace: str,
    threshold: float,
    comparison_operator: str = "GreaterThanThreshold",
    period: int = 60,
    evaluation_periods: int = 3,
    statistic: str = "Average",
    alarm_actions: list[str] | None = None,
) -> dict[str, Any]:
    """Return a CloudWatch alarm configuration dict."""
    if comparison_operator not in CW_COMPARISON_OPS:
        raise ValueError(f"Invalid comparison operator: {comparison_operator!r}")
    if statistic not in CW_STATISTICS:
        raise ValueError(f"Invalid statistic: {statistic!r}")
    if period < 10:
        raise ValueError("period must be >= 10 seconds")
    if evaluation_periods < 1:
        raise ValueError("evaluation_periods must be >= 1")
    return {
        "alarmName": alarm_name,
        "metricName": metric_name,
        "namespace": namespace,
        "threshold": threshold,
        "comparisonOperator": comparison_operator,
        "period": period,
        "evaluationPeriods": evaluation_periods,
        "statistic": statistic,
        "alarmActions": alarm_actions or [],
        "treatMissingData": "notBreaching",
    }


def create_log_group(
    log_group_name: str,
    retention_days: int = 30,
    kms_key_id: str | None = None,
) -> dict[str, Any]:
    """Return a CloudWatch log group configuration dict."""
    valid_retentions = {1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1827, 3653}
    if retention_days not in valid_retentions:
        raise ValueError(f"Invalid retention_days: {retention_days}. Must be one of {sorted(valid_retentions)}")
    config: dict[str, Any] = {
        "logGroupName": log_group_name,
        "retentionInDays": retention_days,
    }
    if kms_key_id:
        config["kmsKeyId"] = kms_key_id
    return config


def create_metric_filter(
    filter_name: str,
    log_group_name: str,
    filter_pattern: str,
    metric_name: str,
    metric_namespace: str,
    metric_value: str = "1",
) -> dict[str, Any]:
    """Return a CloudWatch metric filter configuration dict."""
    if not filter_pattern:
        raise ValueError("filter_pattern cannot be empty")
    return {
        "filterName": filter_name,
        "logGroupName": log_group_name,
        "filterPattern": filter_pattern,
        "metricTransformations": [
            {
                "metricName": metric_name,
                "metricNamespace": metric_namespace,
                "metricValue": metric_value,
            }
        ],
    }


# ---------------------------------------------------------------------------
# Security Group helpers
# ---------------------------------------------------------------------------

def create_security_group(
    group_name: str,
    description: str,
    vpc_id: str,
    ingress_rules: list[dict[str, Any]] | None = None,
    egress_rules: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Return a security group configuration dict."""
    if not description:
        raise ValueError("description cannot be empty")
    return {
        "groupName": group_name,
        "description": description,
        "vpcId": vpc_id,
        "ingress": ingress_rules or [],
        "egress": egress_rules or [
            {"protocol": "-1", "fromPort": 0, "toPort": 0, "cidrIpv4": "0.0.0.0/0"}
        ],
    }


def add_sg_rule(
    sg: dict[str, Any],
    direction: str,
    protocol: str,
    from_port: int,
    to_port: int,
    cidr: str = "0.0.0.0/0",
) -> dict[str, Any]:
    """Add an ingress or egress rule to a security group dict."""
    if direction not in {"ingress", "egress"}:
        raise ValueError(f"Invalid direction: {direction!r}")
    if from_port > to_port:
        raise ValueError("from_port must be <= to_port")
    updated = dict(sg)
    updated[direction] = list(sg.get(direction, []))
    updated[direction].append(
        {"protocol": protocol, "fromPort": from_port, "toPort": to_port, "cidrIpv4": cidr}
    )
    return updated


# ---------------------------------------------------------------------------
# VPC Endpoint helpers
# ---------------------------------------------------------------------------

def create_vpc_endpoint(
    service_name: str,
    vpc_id: str,
    endpoint_type: str = "Interface",
    subnet_ids: list[str] | None = None,
    private_dns_enabled: bool = True,
) -> dict[str, Any]:
    """Return a VPC endpoint configuration dict."""
    if endpoint_type not in VPC_EP_TYPES:
        raise ValueError(f"Invalid endpoint type: {endpoint_type!r}")
    config: dict[str, Any] = {
        "serviceName": service_name,
        "vpcId": vpc_id,
        "vpcEndpointType": endpoint_type,
    }
    if endpoint_type == "Interface":
        config["subnetIds"] = subnet_ids or []
        config["privateDnsEnabled"] = private_dns_enabled
    return config
