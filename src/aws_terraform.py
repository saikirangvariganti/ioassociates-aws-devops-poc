"""
aws_terraform.py
----------------
Generates Terraform HCL configuration dicts for core AWS resources.
Covers: EKS, ECS, RDS, S3, VPC, IAM, ECR, CloudFormation stacks.
No live AWS API calls — pure data transformation and validation.
"""

from __future__ import annotations

import json
import re
from typing import Any


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

VALID_AWS_REGIONS = {
    "us-east-1", "us-east-2", "us-west-1", "us-west-2",
    "eu-west-1", "eu-west-2", "eu-central-1",
    "ap-southeast-1", "ap-southeast-2", "ap-northeast-1",
}

VALID_EC2_INSTANCE_TYPES = {
    "t3.micro", "t3.small", "t3.medium", "t3.large",
    "m5.large", "m5.xlarge", "m5.2xlarge",
    "c5.large", "c5.xlarge", "c5.2xlarge",
    "r5.large", "r5.xlarge",
}

VALID_RDS_INSTANCE_CLASSES = {
    "db.t3.micro", "db.t3.small", "db.t3.medium",
    "db.m5.large", "db.m5.xlarge",
    "db.r5.large", "db.r5.xlarge",
}

S3_ACL_OPTIONS = {"private", "public-read", "authenticated-read", "log-delivery-write"}

VALID_RDS_ENGINES = {
    "mysql", "postgres", "mariadb", "oracle-se2", "sqlserver-ex",
}


# ---------------------------------------------------------------------------
# EKS cluster
# ---------------------------------------------------------------------------

def generate_eks_cluster_tf(
    cluster_name: str,
    region: str,
    k8s_version: str = "1.28",
    subnet_ids: list[str] | None = None,
    endpoint_private_access: bool = True,
    endpoint_public_access: bool = False,
) -> dict[str, Any]:
    """Return a dict representing an EKS cluster Terraform resource block."""
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9\-]{0,99}$", cluster_name):
        raise ValueError(f"Invalid EKS cluster name: {cluster_name!r}")
    if region not in VALID_AWS_REGIONS:
        raise ValueError(f"Unsupported AWS region: {region}")
    return {
        "resource": "aws_eks_cluster",
        "name": cluster_name,
        "region": region,
        "version": k8s_version,
        "vpc_config": {
            "subnet_ids": subnet_ids or [],
            "endpoint_private_access": endpoint_private_access,
            "endpoint_public_access": endpoint_public_access,
        },
        "enabled_cluster_log_types": [
            "api", "audit", "authenticator", "controllerManager", "scheduler"
        ],
        "tags": {"managed_by": "terraform"},
    }


def generate_eks_node_group_tf(
    node_group_name: str,
    cluster_name: str,
    instance_types: list[str] | None = None,
    min_size: int = 1,
    max_size: int = 10,
    desired_size: int = 3,
    disk_size: int = 50,
    capacity_type: str = "ON_DEMAND",
) -> dict[str, Any]:
    """Return a dict representing an EKS managed node group Terraform resource."""
    if instance_types is None:
        instance_types = ["m5.large"]
    for it in instance_types:
        if it not in VALID_EC2_INSTANCE_TYPES:
            raise ValueError(f"Invalid instance type: {it}")
    if capacity_type not in {"ON_DEMAND", "SPOT"}:
        raise ValueError(f"Invalid capacity_type: {capacity_type}")
    if min_size < 1 or max_size < min_size or desired_size < min_size or desired_size > max_size:
        raise ValueError("Invalid scaling bounds")
    return {
        "resource": "aws_eks_node_group",
        "node_group_name": node_group_name,
        "cluster_name": cluster_name,
        "instance_types": instance_types,
        "capacity_type": capacity_type,
        "disk_size": disk_size,
        "scaling_config": {
            "min_size": min_size,
            "max_size": max_size,
            "desired_size": desired_size,
        },
        "update_config": {"max_unavailable": 1},
    }


# ---------------------------------------------------------------------------
# ECS resources
# ---------------------------------------------------------------------------

def generate_ecs_cluster_tf(
    cluster_name: str,
    enable_container_insights: bool = True,
) -> dict[str, Any]:
    """Return a dict representing an ECS cluster Terraform resource."""
    return {
        "resource": "aws_ecs_cluster",
        "name": cluster_name,
        "setting": {
            "name": "containerInsights",
            "value": "enabled" if enable_container_insights else "disabled",
        },
    }


def generate_ecs_task_definition(
    family: str,
    cpu: int = 256,
    memory: int = 512,
    launch_type: str = "FARGATE",
    containers: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Return a dict representing an ECS task definition Terraform resource."""
    if launch_type not in {"FARGATE", "EC2"}:
        raise ValueError(f"Invalid launch type: {launch_type}")
    if cpu not in {256, 512, 1024, 2048, 4096}:
        raise ValueError(f"Invalid Fargate CPU value: {cpu}")
    valid_memory = {512, 1024, 2048, 4096, 8192, 16384}
    if memory not in valid_memory:
        raise ValueError(f"Invalid memory value: {memory}")
    return {
        "resource": "aws_ecs_task_definition",
        "family": family,
        "cpu": str(cpu),
        "memory": str(memory),
        "requires_compatibilities": [launch_type],
        "network_mode": "awsvpc" if launch_type == "FARGATE" else "bridge",
        "container_definitions": containers or [],
    }


def generate_ecs_service_tf(
    service_name: str,
    cluster_arn: str,
    task_definition: str,
    desired_count: int = 2,
    launch_type: str = "FARGATE",
    assign_public_ip: bool = False,
) -> dict[str, Any]:
    """Return a dict representing an ECS service Terraform resource."""
    if desired_count < 0:
        raise ValueError("desired_count cannot be negative")
    return {
        "resource": "aws_ecs_service",
        "name": service_name,
        "cluster": cluster_arn,
        "task_definition": task_definition,
        "desired_count": desired_count,
        "launch_type": launch_type,
        "network_configuration": {
            "assign_public_ip": assign_public_ip,
        },
        "deployment_minimum_healthy_percent": 100,
        "deployment_maximum_percent": 200,
    }


# ---------------------------------------------------------------------------
# RDS
# ---------------------------------------------------------------------------

def generate_rds_instance_tf(
    identifier: str,
    engine: str = "postgres",
    engine_version: str = "14.9",
    instance_class: str = "db.t3.medium",
    multi_az: bool = True,
    storage_gb: int = 100,
    encrypted: bool = True,
) -> dict[str, Any]:
    """Return a dict representing an RDS instance Terraform resource."""
    if engine not in VALID_RDS_ENGINES:
        raise ValueError(f"Unsupported RDS engine: {engine}")
    if instance_class not in VALID_RDS_INSTANCE_CLASSES:
        raise ValueError(f"Invalid RDS instance class: {instance_class}")
    if storage_gb < 20:
        raise ValueError("storage_gb must be >= 20")
    return {
        "resource": "aws_db_instance",
        "identifier": identifier,
        "engine": engine,
        "engine_version": engine_version,
        "instance_class": instance_class,
        "multi_az": multi_az,
        "allocated_storage": storage_gb,
        "storage_encrypted": encrypted,
        "backup_retention_period": 7,
        "skip_final_snapshot": False,
        "deletion_protection": True,
        "performance_insights_enabled": True,
    }


# ---------------------------------------------------------------------------
# S3 bucket
# ---------------------------------------------------------------------------

def generate_s3_bucket_tf(
    bucket_name: str,
    region: str,
    versioning: bool = True,
    block_public_access: bool = True,
    lifecycle_days: int = 90,
) -> dict[str, Any]:
    """Return a dict representing an S3 bucket Terraform resource."""
    if lifecycle_days < 1:
        raise ValueError("lifecycle_days must be >= 1")
    return {
        "resource": "aws_s3_bucket",
        "bucket": bucket_name,
        "region": region,
        "versioning": {"enabled": versioning},
        "server_side_encryption_configuration": {
            "rule": {
                "apply_server_side_encryption_by_default": {
                    "sse_algorithm": "aws:kms"
                }
            }
        },
        "block_public_acls": block_public_access,
        "block_public_policy": block_public_access,
        "ignore_public_acls": block_public_access,
        "restrict_public_buckets": block_public_access,
        "lifecycle_rules": [
            {
                "enabled": True,
                "expiration": {"days": lifecycle_days},
                "noncurrent_version_expiration": {"days": lifecycle_days},
            }
        ],
    }


# ---------------------------------------------------------------------------
# Terraform S3/DynamoDB state backend
# ---------------------------------------------------------------------------

def generate_s3_backend_tf(
    bucket: str,
    key: str,
    region: str,
    dynamodb_table: str,
    encrypt: bool = True,
) -> dict[str, Any]:
    """Return a dict representing an S3 Terraform remote state backend."""
    if not bucket or not key:
        raise ValueError("bucket and key cannot be empty")
    return {
        "terraform": {
            "backend": "s3",
            "bucket": bucket,
            "key": key,
            "region": region,
            "dynamodb_table": dynamodb_table,
            "encrypt": encrypt,
        }
    }


# ---------------------------------------------------------------------------
# ECR repository
# ---------------------------------------------------------------------------

def generate_ecr_repo_tf(
    repo_name: str,
    scan_on_push: bool = True,
    lifecycle_count: int = 10,
    mutability: str = "IMMUTABLE",
) -> dict[str, Any]:
    """Return a dict representing an ECR repository Terraform resource."""
    if mutability not in {"MUTABLE", "IMMUTABLE"}:
        raise ValueError(f"Invalid mutability: {mutability}")
    if lifecycle_count < 1:
        raise ValueError("lifecycle_count must be >= 1")
    return {
        "resource": "aws_ecr_repository",
        "name": repo_name,
        "image_tag_mutability": mutability,
        "image_scanning_configuration": {"scan_on_push": scan_on_push},
        "lifecycle_policy": {
            "rules": [
                {
                    "rulePriority": 1,
                    "description": f"Keep last {lifecycle_count} images",
                    "selection": {
                        "tagStatus": "any",
                        "countType": "imageCountMoreThan",
                        "countNumber": lifecycle_count,
                    },
                    "action": {"type": "expire"},
                }
            ]
        },
    }


# ---------------------------------------------------------------------------
# VPC
# ---------------------------------------------------------------------------

def generate_vpc_tf(
    vpc_name: str,
    cidr_block: str,
    enable_dns_hostnames: bool = True,
    enable_dns_support: bool = True,
) -> dict[str, Any]:
    """Return a dict representing a VPC Terraform resource."""
    if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2}$", cidr_block):
        raise ValueError(f"Invalid CIDR block: {cidr_block}")
    return {
        "resource": "aws_vpc",
        "tags": {"Name": vpc_name},
        "cidr_block": cidr_block,
        "enable_dns_hostnames": enable_dns_hostnames,
        "enable_dns_support": enable_dns_support,
    }


# ---------------------------------------------------------------------------
# JSON serialisation
# ---------------------------------------------------------------------------

def render_tf_as_json(resource_dict: dict[str, Any]) -> str:
    """Serialise a resource dict to JSON string."""
    return json.dumps(resource_dict, indent=2)
