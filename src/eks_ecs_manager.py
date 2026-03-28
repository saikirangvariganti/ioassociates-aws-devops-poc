"""
eks_ecs_manager.py
------------------
Simulates EKS and ECS cluster management logic:
  - EKS cluster/node group configuration
  - OIDC provider setup for IRSA (IAM Roles for Service Accounts)
  - Helm release manifests
  - ECS task definition and service scaling
  - Fargate profile configuration
  - Container Insights / CloudWatch integration helpers

No live AWS API calls — pure data modelling and validation.
"""

from __future__ import annotations

import re
from typing import Any


# ---------------------------------------------------------------------------
# EKS helpers
# ---------------------------------------------------------------------------

def build_eks_cluster_config(
    name: str,
    region: str,
    version: str = "1.28",
    private_endpoint: bool = True,
    public_endpoint: bool = False,
    log_types: list[str] | None = None,
) -> dict[str, Any]:
    """Return an EKS cluster configuration dict."""
    all_log_types = {"api", "audit", "authenticator", "controllerManager", "scheduler"}
    chosen = log_types if log_types is not None else list(all_log_types)
    for lt in chosen:
        if lt not in all_log_types:
            raise ValueError(f"Invalid log type: {lt}")
    return {
        "name": name,
        "region": region,
        "version": version,
        "endpointPrivateAccess": private_endpoint,
        "endpointPublicAccess": public_endpoint,
        "enabledLogTypes": chosen,
        "status": "ACTIVE",
    }


def build_eks_node_group(
    name: str,
    cluster_name: str,
    instance_type: str = "m5.large",
    min_size: int = 1,
    max_size: int = 10,
    desired_size: int = 3,
    labels: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Return an EKS managed node group configuration dict."""
    if min_size < 1:
        raise ValueError("min_size must be >= 1")
    if max_size < min_size:
        raise ValueError("max_size must be >= min_size")
    if not (min_size <= desired_size <= max_size):
        raise ValueError("desired_size must be between min_size and max_size")
    return {
        "nodegroupName": name,
        "clusterName": cluster_name,
        "instanceTypes": [instance_type],
        "scalingConfig": {
            "minSize": min_size,
            "maxSize": max_size,
            "desiredSize": desired_size,
        },
        "labels": labels or {},
        "status": "ACTIVE",
    }


def build_oidc_provider(cluster_name: str, issuer_url: str) -> dict[str, Any]:
    """Return an OIDC provider config dict for IRSA."""
    if not issuer_url.startswith("https://"):
        raise ValueError("issuer_url must start with https://")
    return {
        "clusterName": cluster_name,
        "oidcIssuerUrl": issuer_url,
        "thumbprintList": ["9e99a48a9960b14926bb7f3b02e22da2b0ab7280"],
        "clientIdList": ["sts.amazonaws.com"],
    }


def build_irsa_role(
    role_name: str,
    cluster_oidc_issuer: str,
    namespace: str,
    service_account: str,
) -> dict[str, Any]:
    """Return an IAM role trust policy dict for IRSA."""
    return {
        "roleName": role_name,
        "trustPolicy": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {
                        "Federated": f"arn:aws:iam::123456789012:oidc-provider/{cluster_oidc_issuer}"
                    },
                    "Action": "sts:AssumeRoleWithWebIdentity",
                    "Condition": {
                        "StringEquals": {
                            f"{cluster_oidc_issuer}:sub": f"system:serviceaccount:{namespace}:{service_account}"
                        }
                    },
                }
            ],
        },
    }


def generate_helm_release(
    release_name: str,
    chart: str,
    chart_version: str,
    namespace: str,
    values: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return a Helm release config dict."""
    if not release_name:
        raise ValueError("release_name cannot be empty")
    return {
        "name": release_name,
        "chart": chart,
        "version": chart_version,
        "namespace": namespace,
        "createNamespace": True,
        "atomic": True,
        "values": values or {},
    }


def can_upgrade_eks(current_version: str, target_version: str) -> bool:
    """Return True if target is a valid minor-version upgrade from current."""
    def _parse(v: str) -> tuple[int, int]:
        parts = v.split(".")
        return int(parts[0]), int(parts[1])

    cur = _parse(current_version)
    tgt = _parse(target_version)
    if tgt[0] < cur[0]:
        return False
    if tgt[0] == cur[0] and tgt[1] < cur[1]:
        return False
    return True


# ---------------------------------------------------------------------------
# ECS helpers
# ---------------------------------------------------------------------------

def build_ecs_container_definition(
    name: str,
    image: str,
    cpu: int,
    memory: int,
    port_mappings: list[dict[str, int]] | None = None,
    environment: dict[str, str] | None = None,
    log_group: str = "/ecs/default",
) -> dict[str, Any]:
    """Return a container definition dict for an ECS task."""
    if cpu < 1:
        raise ValueError("cpu must be >= 1")
    if memory < 4:
        raise ValueError("memory must be >= 4 MiB")
    return {
        "name": name,
        "image": image,
        "cpu": cpu,
        "memory": memory,
        "portMappings": port_mappings or [],
        "environment": [{"name": k, "value": v} for k, v in (environment or {}).items()],
        "logConfiguration": {
            "logDriver": "awslogs",
            "options": {
                "awslogs-group": log_group,
                "awslogs-region": "eu-west-2",
                "awslogs-stream-prefix": name,
            },
        },
        "essential": True,
    }


def build_ecs_task_definition(
    family: str,
    containers: list[dict[str, Any]],
    task_cpu: int = 256,
    task_memory: int = 512,
    launch_type: str = "FARGATE",
    execution_role_arn: str = "",
    task_role_arn: str = "",
) -> dict[str, Any]:
    """Return an ECS task definition dict."""
    if not containers:
        raise ValueError("containers cannot be empty")
    if launch_type not in {"FARGATE", "EC2"}:
        raise ValueError(f"Invalid launch type: {launch_type}")
    return {
        "family": family,
        "requiresCompatibilities": [launch_type],
        "networkMode": "awsvpc" if launch_type == "FARGATE" else "bridge",
        "cpu": str(task_cpu),
        "memory": str(task_memory),
        "containerDefinitions": containers,
        "executionRoleArn": execution_role_arn,
        "taskRoleArn": task_role_arn,
    }


def build_ecs_service(
    name: str,
    cluster_arn: str,
    task_definition: str,
    desired_count: int = 2,
    launch_type: str = "FARGATE",
    health_check_grace_period: int = 30,
) -> dict[str, Any]:
    """Return an ECS service config dict."""
    if desired_count < 0:
        raise ValueError("desired_count cannot be negative")
    if health_check_grace_period < 0:
        raise ValueError("health_check_grace_period cannot be negative")
    return {
        "serviceName": name,
        "cluster": cluster_arn,
        "taskDefinition": task_definition,
        "desiredCount": desired_count,
        "launchType": launch_type,
        "healthCheckGracePeriodSeconds": health_check_grace_period,
        "deploymentConfiguration": {
            "minimumHealthyPercent": 100,
            "maximumPercent": 200,
        },
        "status": "ACTIVE",
    }


def calculate_fargate_cost(
    vcpu: float,
    memory_gb: float,
    hours: float,
) -> dict[str, float]:
    """Estimate Fargate task cost (EU West pricing approximation)."""
    if vcpu <= 0 or memory_gb <= 0 or hours <= 0:
        raise ValueError("All values must be positive")
    cpu_cost = round(vcpu * 0.04656 * hours, 4)
    mem_cost = round(memory_gb * 0.00511 * hours, 4)
    return {
        "cpu_cost_usd": cpu_cost,
        "memory_cost_usd": mem_cost,
        "total_cost_usd": round(cpu_cost + mem_cost, 4),
    }


# ---------------------------------------------------------------------------
# ECR helpers
# ---------------------------------------------------------------------------

def build_ecr_lifecycle_policy(max_image_count: int = 10) -> dict[str, Any]:
    """Return an ECR lifecycle policy dict."""
    if max_image_count < 1:
        raise ValueError("max_image_count must be >= 1")
    return {
        "rules": [
            {
                "rulePriority": 1,
                "description": f"Keep last {max_image_count} images",
                "selection": {
                    "tagStatus": "any",
                    "countType": "imageCountMoreThan",
                    "countNumber": max_image_count,
                },
                "action": {"type": "expire"},
            }
        ]
    }


def build_ecr_cross_account_policy(
    repo_name: str,
    account_ids: list[str],
) -> dict[str, Any]:
    """Return an ECR resource-based policy for cross-account access."""
    if not account_ids:
        raise ValueError("account_ids cannot be empty")
    principals = [f"arn:aws:iam::{aid}:root" for aid in account_ids]
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "CrossAccountPull",
                "Effect": "Allow",
                "Principal": {"AWS": principals},
                "Action": [
                    "ecr:GetDownloadUrlForLayer",
                    "ecr:BatchGetImage",
                    "ecr:BatchCheckLayerAvailability",
                ],
                "Resource": f"arn:aws:ecr:eu-west-2:123456789012:repository/{repo_name}",
            }
        ],
    }
