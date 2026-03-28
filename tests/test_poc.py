"""
test_poc.py
-----------
90+ pytest tests for the ioassociates-aws-devops-poc modules.

Covers:
  - aws_terraform:    EKS, ECS, RDS, S3, ECR, VPC, Terraform backend
  - eks_ecs_manager:  EKS cluster/node group, OIDC, Helm, ECS task/service, ECR
  - aws_cicd:         Jenkins pipelines, GitHub Actions workflows, CodeBuild
  - aws_security:     IAM, KMS, Secrets Manager, CloudWatch, Security Groups, VPC endpoints
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

# ---------------------------------------------------------------------------
# Path setup
# ---------------------------------------------------------------------------
REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT))

from src.aws_terraform import (
    generate_eks_cluster_tf,
    generate_eks_node_group_tf,
    generate_ecs_cluster_tf,
    generate_ecs_task_definition,
    generate_ecs_service_tf,
    generate_rds_instance_tf,
    generate_s3_bucket_tf,
    generate_s3_backend_tf,
    generate_ecr_repo_tf,
    generate_vpc_tf,
    render_tf_as_json,
)
from src.eks_ecs_manager import (
    build_eks_cluster_config,
    build_eks_node_group,
    build_oidc_provider,
    build_irsa_role,
    generate_helm_release,
    can_upgrade_eks,
    build_ecs_container_definition,
    build_ecs_task_definition,
    build_ecs_service,
    calculate_fargate_cost,
    build_ecr_lifecycle_policy,
    build_ecr_cross_account_policy,
)
from src.aws_cicd import (
    generate_jenkins_pipeline,
    build_jenkins_stage,
    generate_eks_deploy_jenkins_pipeline,
    validate_jenkins_pipeline,
    generate_github_actions_workflow,
    generate_aws_oidc_job,
    generate_eks_deploy_workflow,
    generate_github_actions_step,
    validate_github_workflow,
    generate_codebuild_project,
)
from src.aws_security import (
    build_iam_policy_document,
    build_least_privilege_policy,
    build_iam_role,
    generate_eks_iam_role,
    apply_permission_boundary,
    create_kms_key_config,
    create_kms_key_policy,
    create_secret_config,
    create_cloudwatch_alarm,
    create_log_group,
    create_metric_filter,
    create_security_group,
    add_sg_rule,
    create_vpc_endpoint,
)


# ===========================================================================
# aws_terraform — EKS cluster
# ===========================================================================

def test_eks_cluster_tf_returns_dict():
    result = generate_eks_cluster_tf("my-cluster", "eu-west-2")
    assert isinstance(result, dict)

def test_eks_cluster_tf_resource_type():
    result = generate_eks_cluster_tf("my-cluster", "eu-west-2")
    assert result["resource"] == "aws_eks_cluster"

def test_eks_cluster_tf_name():
    result = generate_eks_cluster_tf("prod-cluster", "us-east-1")
    assert result["name"] == "prod-cluster"

def test_eks_cluster_tf_version():
    result = generate_eks_cluster_tf("my-cluster", "eu-west-2", k8s_version="1.29")
    assert result["version"] == "1.29"

def test_eks_cluster_tf_private_endpoint():
    result = generate_eks_cluster_tf("my-cluster", "eu-west-2", endpoint_private_access=True)
    assert result["vpc_config"]["endpoint_private_access"] is True

def test_eks_cluster_tf_log_types():
    result = generate_eks_cluster_tf("my-cluster", "eu-west-2")
    assert "api" in result["enabled_cluster_log_types"]

def test_eks_cluster_tf_invalid_name_raises():
    with pytest.raises(ValueError):
        generate_eks_cluster_tf("123-invalid", "eu-west-2")

def test_eks_cluster_tf_invalid_region_raises():
    with pytest.raises(ValueError):
        generate_eks_cluster_tf("my-cluster", "moon-south-1")

# ===========================================================================
# aws_terraform — EKS node group
# ===========================================================================

def test_eks_node_group_tf_returns_dict():
    result = generate_eks_node_group_tf("ng-1", "my-cluster")
    assert isinstance(result, dict)

def test_eks_node_group_tf_scaling():
    result = generate_eks_node_group_tf("ng-1", "my-cluster", min_size=2, max_size=10, desired_size=5)
    assert result["scaling_config"]["min_size"] == 2
    assert result["scaling_config"]["max_size"] == 10
    assert result["scaling_config"]["desired_size"] == 5

def test_eks_node_group_tf_capacity_spot():
    result = generate_eks_node_group_tf("ng-spot", "my-cluster", capacity_type="SPOT")
    assert result["capacity_type"] == "SPOT"

def test_eks_node_group_tf_invalid_instance_type_raises():
    with pytest.raises(ValueError):
        generate_eks_node_group_tf("ng-1", "my-cluster", instance_types=["z9.huge"])

def test_eks_node_group_tf_invalid_capacity_type_raises():
    with pytest.raises(ValueError):
        generate_eks_node_group_tf("ng-1", "my-cluster", capacity_type="PREEMPTIBLE")

def test_eks_node_group_tf_invalid_scaling_raises():
    with pytest.raises(ValueError):
        generate_eks_node_group_tf("ng-1", "my-cluster", min_size=5, max_size=3, desired_size=4)

# ===========================================================================
# aws_terraform — ECS
# ===========================================================================

def test_ecs_cluster_tf_returns_dict():
    result = generate_ecs_cluster_tf("my-ecs-cluster")
    assert isinstance(result, dict)

def test_ecs_cluster_tf_container_insights_enabled():
    result = generate_ecs_cluster_tf("my-cluster", enable_container_insights=True)
    assert result["setting"]["value"] == "enabled"

def test_ecs_cluster_tf_container_insights_disabled():
    result = generate_ecs_cluster_tf("my-cluster", enable_container_insights=False)
    assert result["setting"]["value"] == "disabled"

def test_ecs_task_definition_tf_returns_dict():
    result = generate_ecs_task_definition("my-task")
    assert isinstance(result, dict)

def test_ecs_task_definition_tf_fargate_network_mode():
    result = generate_ecs_task_definition("my-task", launch_type="FARGATE")
    assert result["network_mode"] == "awsvpc"

def test_ecs_task_definition_tf_ec2_network_mode():
    result = generate_ecs_task_definition("my-task", launch_type="EC2")
    assert result["network_mode"] == "bridge"

def test_ecs_task_definition_tf_invalid_launch_type_raises():
    with pytest.raises(ValueError):
        generate_ecs_task_definition("my-task", launch_type="KUBERNETES")

def test_ecs_task_definition_tf_invalid_cpu_raises():
    with pytest.raises(ValueError):
        generate_ecs_task_definition("my-task", cpu=100)

def test_ecs_service_tf_returns_dict():
    result = generate_ecs_service_tf("my-svc", "arn:cluster", "task:1")
    assert isinstance(result, dict)

def test_ecs_service_tf_desired_count():
    result = generate_ecs_service_tf("my-svc", "arn:cluster", "task:1", desired_count=3)
    assert result["desired_count"] == 3

def test_ecs_service_tf_invalid_count_raises():
    with pytest.raises(ValueError):
        generate_ecs_service_tf("svc", "arn", "task", desired_count=-1)

# ===========================================================================
# aws_terraform — RDS
# ===========================================================================

def test_rds_instance_tf_returns_dict():
    result = generate_rds_instance_tf("my-db")
    assert isinstance(result, dict)

def test_rds_instance_tf_multi_az():
    result = generate_rds_instance_tf("my-db", multi_az=True)
    assert result["multi_az"] is True

def test_rds_instance_tf_encryption():
    result = generate_rds_instance_tf("my-db", encrypted=True)
    assert result["storage_encrypted"] is True

def test_rds_instance_tf_deletion_protection():
    result = generate_rds_instance_tf("my-db")
    assert result["deletion_protection"] is True

def test_rds_instance_tf_invalid_engine_raises():
    with pytest.raises(ValueError):
        generate_rds_instance_tf("my-db", engine="mongodb")

def test_rds_instance_tf_invalid_class_raises():
    with pytest.raises(ValueError):
        generate_rds_instance_tf("my-db", instance_class="db.z9.huge")

def test_rds_instance_tf_storage_too_small_raises():
    with pytest.raises(ValueError):
        generate_rds_instance_tf("my-db", storage_gb=10)

# ===========================================================================
# aws_terraform — S3
# ===========================================================================

def test_s3_bucket_tf_returns_dict():
    result = generate_s3_bucket_tf("my-bucket", "eu-west-2")
    assert isinstance(result, dict)

def test_s3_bucket_tf_versioning():
    result = generate_s3_bucket_tf("my-bucket", "eu-west-2", versioning=True)
    assert result["versioning"]["enabled"] is True

def test_s3_bucket_tf_block_public_access():
    result = generate_s3_bucket_tf("my-bucket", "eu-west-2", block_public_access=True)
    assert result["block_public_acls"] is True

def test_s3_bucket_tf_sse_kms():
    result = generate_s3_bucket_tf("my-bucket", "eu-west-2")
    sse = result["server_side_encryption_configuration"]["rule"]
    assert sse["apply_server_side_encryption_by_default"]["sse_algorithm"] == "aws:kms"

def test_s3_bucket_tf_invalid_lifecycle_raises():
    with pytest.raises(ValueError):
        generate_s3_bucket_tf("b", "eu-west-2", lifecycle_days=0)

# ===========================================================================
# aws_terraform — Terraform backend
# ===========================================================================

def test_s3_backend_tf_returns_dict():
    result = generate_s3_backend_tf("tf-state", "env/prod/terraform.tfstate", "eu-west-2", "tf-lock")
    assert isinstance(result, dict)

def test_s3_backend_tf_dynamodb():
    result = generate_s3_backend_tf("tf-state", "env/prod/terraform.tfstate", "eu-west-2", "tf-lock")
    assert result["terraform"]["dynamodb_table"] == "tf-lock"

def test_s3_backend_tf_encrypt():
    result = generate_s3_backend_tf("b", "k", "eu-west-2", "t", encrypt=True)
    assert result["terraform"]["encrypt"] is True

def test_s3_backend_tf_empty_bucket_raises():
    with pytest.raises(ValueError):
        generate_s3_backend_tf("", "key", "eu-west-2", "table")

# ===========================================================================
# aws_terraform — ECR
# ===========================================================================

def test_ecr_repo_tf_returns_dict():
    result = generate_ecr_repo_tf("my-app")
    assert isinstance(result, dict)

def test_ecr_repo_tf_scan_on_push():
    result = generate_ecr_repo_tf("my-app", scan_on_push=True)
    assert result["image_scanning_configuration"]["scan_on_push"] is True

def test_ecr_repo_tf_immutable():
    result = generate_ecr_repo_tf("my-app", mutability="IMMUTABLE")
    assert result["image_tag_mutability"] == "IMMUTABLE"

def test_ecr_repo_tf_invalid_mutability_raises():
    with pytest.raises(ValueError):
        generate_ecr_repo_tf("my-app", mutability="READONLY")

def test_ecr_repo_tf_lifecycle_count():
    result = generate_ecr_repo_tf("my-app", lifecycle_count=5)
    rule = result["lifecycle_policy"]["rules"][0]
    assert rule["selection"]["countNumber"] == 5

# ===========================================================================
# aws_terraform — VPC
# ===========================================================================

def test_vpc_tf_returns_dict():
    result = generate_vpc_tf("my-vpc", "10.0.0.0/16")
    assert isinstance(result, dict)

def test_vpc_tf_cidr():
    result = generate_vpc_tf("my-vpc", "10.0.0.0/16")
    assert result["cidr_block"] == "10.0.0.0/16"

def test_vpc_tf_dns_hostnames():
    result = generate_vpc_tf("my-vpc", "10.0.0.0/16", enable_dns_hostnames=True)
    assert result["enable_dns_hostnames"] is True

def test_vpc_tf_invalid_cidr_raises():
    with pytest.raises(ValueError):
        generate_vpc_tf("my-vpc", "not-a-cidr")

def test_render_tf_as_json():
    data = {"resource": "aws_s3_bucket", "name": "test"}
    result = render_tf_as_json(data)
    parsed = json.loads(result)
    assert parsed["name"] == "test"

# ===========================================================================
# eks_ecs_manager — EKS cluster config
# ===========================================================================

def test_build_eks_cluster_config_returns_dict():
    result = build_eks_cluster_config("prod-cluster", "eu-west-2")
    assert isinstance(result, dict)

def test_build_eks_cluster_config_status():
    result = build_eks_cluster_config("prod-cluster", "eu-west-2")
    assert result["status"] == "ACTIVE"

def test_build_eks_cluster_config_private_endpoint():
    result = build_eks_cluster_config("prod-cluster", "eu-west-2", private_endpoint=True)
    assert result["endpointPrivateAccess"] is True

def test_build_eks_cluster_config_invalid_log_type_raises():
    with pytest.raises(ValueError):
        build_eks_cluster_config("c", "eu-west-2", log_types=["invalid-type"])

# ===========================================================================
# eks_ecs_manager — node group
# ===========================================================================

def test_build_eks_node_group_returns_dict():
    result = build_eks_node_group("ng-1", "prod-cluster")
    assert isinstance(result, dict)

def test_build_eks_node_group_scaling():
    result = build_eks_node_group("ng-1", "prod-cluster", min_size=2, max_size=8, desired_size=4)
    assert result["scalingConfig"]["desiredSize"] == 4

def test_build_eks_node_group_invalid_min_raises():
    with pytest.raises(ValueError):
        build_eks_node_group("ng-1", "c", min_size=0)

def test_build_eks_node_group_invalid_desired_raises():
    with pytest.raises(ValueError):
        build_eks_node_group("ng-1", "c", min_size=2, max_size=5, desired_size=1)

# ===========================================================================
# eks_ecs_manager — OIDC / IRSA
# ===========================================================================

def test_build_oidc_provider_returns_dict():
    result = build_oidc_provider("cluster-1", "https://oidc.eks.eu-west-2.amazonaws.com/id/ABC")
    assert isinstance(result, dict)

def test_build_oidc_provider_invalid_url_raises():
    with pytest.raises(ValueError):
        build_oidc_provider("cluster-1", "http://insecure.oidc.url")

def test_build_irsa_role_returns_dict():
    result = build_irsa_role("my-role", "oidc.eks.eu-west-2.amazonaws.com/id/ABC", "default", "sa-1")
    assert isinstance(result, dict)

def test_build_irsa_role_trust_policy():
    result = build_irsa_role("my-role", "oidc.eks.eu-west-2.amazonaws.com/id/ABC", "default", "sa-1")
    assert "trustPolicy" in result
    assert result["trustPolicy"]["Statement"][0]["Action"] == "sts:AssumeRoleWithWebIdentity"

# ===========================================================================
# eks_ecs_manager — Helm & upgrade
# ===========================================================================

def test_generate_helm_release_returns_dict():
    result = generate_helm_release("prometheus", "prometheus-community/kube-prometheus-stack", "55.0.0", "monitoring")
    assert isinstance(result, dict)

def test_generate_helm_release_create_namespace():
    result = generate_helm_release("prom", "chart", "1.0", "ns")
    assert result["createNamespace"] is True

def test_generate_helm_release_empty_name_raises():
    with pytest.raises(ValueError):
        generate_helm_release("", "chart", "1.0", "ns")

def test_can_upgrade_eks_forward():
    assert can_upgrade_eks("1.27", "1.28") is True

def test_can_upgrade_eks_same_version():
    assert can_upgrade_eks("1.28", "1.28") is True

def test_cannot_downgrade_eks():
    assert can_upgrade_eks("1.28", "1.27") is False

# ===========================================================================
# eks_ecs_manager — ECS
# ===========================================================================

def test_build_ecs_container_definition_returns_dict():
    result = build_ecs_container_definition("app", "nginx:latest", 256, 512)
    assert isinstance(result, dict)

def test_build_ecs_container_definition_essential():
    result = build_ecs_container_definition("app", "nginx:latest", 256, 512)
    assert result["essential"] is True

def test_build_ecs_container_definition_log_config():
    result = build_ecs_container_definition("app", "nginx:latest", 256, 512)
    assert result["logConfiguration"]["logDriver"] == "awslogs"

def test_build_ecs_container_definition_invalid_cpu_raises():
    with pytest.raises(ValueError):
        build_ecs_container_definition("app", "nginx:latest", 0, 512)

def test_build_ecs_task_definition_returns_dict():
    containers = [build_ecs_container_definition("app", "nginx:latest", 256, 512)]
    result = build_ecs_task_definition("my-family", containers)
    assert isinstance(result, dict)

def test_build_ecs_task_definition_fargate_network():
    containers = [build_ecs_container_definition("app", "nginx:latest", 256, 512)]
    result = build_ecs_task_definition("my-family", containers, launch_type="FARGATE")
    assert result["networkMode"] == "awsvpc"

def test_build_ecs_task_definition_empty_containers_raises():
    with pytest.raises(ValueError):
        build_ecs_task_definition("fam", [])

def test_build_ecs_service_returns_dict():
    result = build_ecs_service("my-svc", "arn:aws:ecs:region:account:cluster/name", "fam:1")
    assert isinstance(result, dict)

def test_build_ecs_service_desired_count():
    result = build_ecs_service("my-svc", "arn:cluster", "fam:1", desired_count=4)
    assert result["desiredCount"] == 4

def test_build_ecs_service_invalid_count_raises():
    with pytest.raises(ValueError):
        build_ecs_service("svc", "arn", "task", desired_count=-1)

def test_calculate_fargate_cost_positive():
    result = calculate_fargate_cost(1.0, 2.0, 720.0)
    assert result["total_cost_usd"] > 0

def test_calculate_fargate_cost_components():
    result = calculate_fargate_cost(1.0, 2.0, 1.0)
    assert "cpu_cost_usd" in result
    assert "memory_cost_usd" in result

def test_calculate_fargate_cost_invalid_raises():
    with pytest.raises(ValueError):
        calculate_fargate_cost(-1, 2, 10)

# ===========================================================================
# eks_ecs_manager — ECR
# ===========================================================================

def test_build_ecr_lifecycle_policy_returns_dict():
    result = build_ecr_lifecycle_policy(10)
    assert isinstance(result, dict)

def test_build_ecr_lifecycle_policy_rule_count():
    result = build_ecr_lifecycle_policy(5)
    assert result["rules"][0]["selection"]["countNumber"] == 5

def test_build_ecr_lifecycle_policy_invalid_count_raises():
    with pytest.raises(ValueError):
        build_ecr_lifecycle_policy(0)

def test_build_ecr_cross_account_policy_returns_dict():
    result = build_ecr_cross_account_policy("my-repo", ["111111111111"])
    assert isinstance(result, dict)

def test_build_ecr_cross_account_policy_principals():
    result = build_ecr_cross_account_policy("my-repo", ["111111111111", "222222222222"])
    principals = result["Statement"][0]["Principal"]["AWS"]
    assert len(principals) == 2

def test_build_ecr_cross_account_policy_empty_accounts_raises():
    with pytest.raises(ValueError):
        build_ecr_cross_account_policy("repo", [])

# ===========================================================================
# aws_cicd — Jenkins
# ===========================================================================

def test_generate_jenkins_pipeline_returns_dict():
    result = generate_jenkins_pipeline("my-app")
    assert isinstance(result, dict)

def test_generate_jenkins_pipeline_agent():
    result = generate_jenkins_pipeline("my-app", agent_type="docker")
    assert result["agent"] == "docker"

def test_generate_jenkins_pipeline_invalid_agent_raises():
    with pytest.raises(ValueError):
        generate_jenkins_pipeline("my-app", agent_type="spaceship")

def test_build_jenkins_stage_returns_dict():
    result = build_jenkins_stage("Build", ["sh 'make build'"])
    assert isinstance(result, dict)

def test_build_jenkins_stage_with_when():
    result = build_jenkins_stage("Deploy", ["sh 'deploy.sh'"], when_condition="branch 'main'")
    assert "when" in result

def test_build_jenkins_stage_empty_name_raises():
    with pytest.raises(ValueError):
        build_jenkins_stage("", ["sh 'test'"])

def test_build_jenkins_stage_empty_steps_raises():
    with pytest.raises(ValueError):
        build_jenkins_stage("Build", [])

def test_generate_eks_deploy_jenkins_pipeline_stages():
    result = generate_eks_deploy_jenkins_pipeline("my-app", "123.dkr.ecr.eu-west-2.amazonaws.com", "prod-cluster")
    assert len(result["stages"]) >= 3

def test_validate_jenkins_pipeline_valid():
    pipeline = generate_jenkins_pipeline("app")
    errors = validate_jenkins_pipeline(pipeline)
    assert errors == []

def test_validate_jenkins_pipeline_missing_stages():
    pipeline = {"pipeline": "app", "agent": "any"}
    errors = validate_jenkins_pipeline(pipeline)
    assert any("stages" in e for e in errors)

# ===========================================================================
# aws_cicd — GitHub Actions
# ===========================================================================

def test_generate_github_actions_workflow_returns_dict():
    result = generate_github_actions_workflow("CI/CD")
    assert isinstance(result, dict)

def test_generate_github_actions_workflow_name():
    result = generate_github_actions_workflow("My Workflow")
    assert result["name"] == "My Workflow"

def test_generate_github_actions_workflow_on_events():
    result = generate_github_actions_workflow("CI", on_events=["push", "pull_request"])
    assert "push" in result["on"]

def test_generate_github_actions_workflow_invalid_event_raises():
    with pytest.raises(ValueError):
        generate_github_actions_workflow("CI", on_events=["deploy"])

def test_generate_aws_oidc_job_returns_dict():
    result = generate_aws_oidc_job("deploy", "arn:aws:iam::123456789012:role/my-role", "eu-west-2")
    assert isinstance(result, dict)

def test_generate_aws_oidc_job_permissions():
    result = generate_aws_oidc_job("deploy", "arn:aws:iam::123456789012:role/my-role", "eu-west-2")
    assert result["permissions"]["id-token"] == "write"

def test_generate_aws_oidc_job_invalid_arn_raises():
    with pytest.raises(ValueError):
        generate_aws_oidc_job("deploy", "not-an-arn", "eu-west-2")

def test_generate_eks_deploy_workflow_returns_dict():
    result = generate_eks_deploy_workflow(
        "my-app", "123.dkr.ecr.eu-west-2.amazonaws.com",
        "prod-cluster", "eu-west-2",
        "arn:aws:iam::123456789012:role/github-role",
    )
    assert isinstance(result, dict)

def test_generate_github_actions_step_run():
    result = generate_github_actions_step("Run tests", run="pytest tests/ -v")
    assert result["run"] == "pytest tests/ -v"

def test_generate_github_actions_step_uses():
    result = generate_github_actions_step("Checkout", uses="actions/checkout@v4")
    assert result["uses"] == "actions/checkout@v4"

def test_generate_github_actions_step_no_run_or_uses_raises():
    with pytest.raises(ValueError):
        generate_github_actions_step("Empty step")

def test_validate_github_workflow_valid():
    wf = generate_github_actions_workflow("CI", jobs={"build": {}})
    errors = validate_github_workflow(wf)
    assert errors == []

def test_validate_github_workflow_missing_jobs():
    wf = {"name": "CI", "on": ["push"]}
    errors = validate_github_workflow(wf)
    assert any("job" in e.lower() for e in errors)

# ===========================================================================
# aws_cicd — CodeBuild
# ===========================================================================

def test_generate_codebuild_project_returns_dict():
    result = generate_codebuild_project("my-build", "https://github.com/user/repo")
    assert isinstance(result, dict)

def test_generate_codebuild_project_name():
    result = generate_codebuild_project("my-build", "https://github.com/user/repo")
    assert result["name"] == "my-build"

def test_generate_codebuild_project_invalid_compute_type_raises():
    with pytest.raises(ValueError):
        generate_codebuild_project("b", "https://github.com/u/r", compute_type="BUILD_GIANT")

# ===========================================================================
# aws_security — IAM
# ===========================================================================

def test_build_iam_policy_document_returns_dict():
    result = build_iam_policy_document([
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}
    ])
    assert isinstance(result, dict)

def test_build_iam_policy_document_version():
    result = build_iam_policy_document([
        {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}
    ])
    assert result["Version"] == "2012-10-17"

def test_build_iam_policy_document_invalid_effect_raises():
    with pytest.raises(ValueError):
        build_iam_policy_document([{"Effect": "Maybe", "Action": "s3:*", "Resource": "*"}])

def test_build_iam_policy_document_missing_action_raises():
    with pytest.raises(ValueError):
        build_iam_policy_document([{"Effect": "Allow", "Resource": "*"}])

def test_build_least_privilege_policy_returns_dict():
    result = build_least_privilege_policy("s3", ["s3:GetObject", "s3:PutObject"], "arn:aws:s3:::my-bucket/*")
    assert isinstance(result, dict)

def test_build_least_privilege_policy_empty_actions_raises():
    with pytest.raises(ValueError):
        build_least_privilege_policy("s3", [], "arn:aws:s3:::bucket/*")

def test_build_iam_role_returns_dict():
    result = build_iam_role("my-role", "ec2.amazonaws.com")
    assert isinstance(result, dict)

def test_build_iam_role_trust_service():
    result = build_iam_role("my-role", "eks.amazonaws.com")
    stmt = result["assumeRolePolicyDocument"]["Statement"][0]
    assert stmt["Principal"]["Service"] == "eks.amazonaws.com"

def test_generate_eks_iam_role_returns_dict():
    result = generate_eks_iam_role("prod-cluster", "123456789012")
    assert isinstance(result, dict)

def test_generate_eks_iam_role_managed_policy():
    result = generate_eks_iam_role("prod-cluster", "123456789012")
    assert "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy" in result["managedPolicyArns"]

def test_apply_permission_boundary_returns_dict():
    role = build_iam_role("my-role", "ec2.amazonaws.com")
    result = apply_permission_boundary(role, "arn:aws:iam::123456789012:policy/boundary")
    assert "permissionsBoundary" in result

def test_apply_permission_boundary_invalid_arn_raises():
    role = build_iam_role("my-role", "ec2.amazonaws.com")
    with pytest.raises(ValueError):
        apply_permission_boundary(role, "not-an-arn")

# ===========================================================================
# aws_security — KMS
# ===========================================================================

def test_create_kms_key_config_returns_dict():
    result = create_kms_key_config("EKS secrets encryption key")
    assert isinstance(result, dict)

def test_create_kms_key_config_rotation():
    result = create_kms_key_config("test key", enable_key_rotation=True)
    assert result["enableKeyRotation"] is True

def test_create_kms_key_config_invalid_usage_raises():
    with pytest.raises(ValueError):
        create_kms_key_config("key", key_usage="HASH")

def test_create_kms_key_config_invalid_deletion_window_raises():
    with pytest.raises(ValueError):
        create_kms_key_config("key", deletion_window_days=3)

def test_create_kms_key_policy_returns_dict():
    result = create_kms_key_policy(
        "123456789012",
        ["arn:aws:iam::123456789012:role/admin"],
        ["arn:aws:iam::123456789012:role/app"],
    )
    assert isinstance(result, dict)

def test_create_kms_key_policy_statements():
    result = create_kms_key_policy("123456789012", ["arn:aws:iam::123456789012:role/admin"], [])
    assert len(result["Statement"]) >= 2

def test_create_kms_key_policy_empty_admins_raises():
    with pytest.raises(ValueError):
        create_kms_key_policy("123456789012", [], [])

# ===========================================================================
# aws_security — Secrets Manager
# ===========================================================================

def test_create_secret_config_returns_dict():
    result = create_secret_config("prod/db-password")
    assert isinstance(result, dict)

def test_create_secret_config_name():
    result = create_secret_config("prod/app-secret")
    assert result["name"] == "prod/app-secret"

def test_create_secret_config_rotation():
    result = create_secret_config("db-pass", rotation_days=30)
    assert result["rotationRules"]["automaticallyAfterDays"] == 30

def test_create_secret_config_invalid_rotation_raises():
    with pytest.raises(ValueError):
        create_secret_config("my-secret", rotation_days=0)

def test_create_secret_config_invalid_name_raises():
    with pytest.raises(ValueError):
        create_secret_config("my secret with spaces!")

# ===========================================================================
# aws_security — CloudWatch
# ===========================================================================

def test_create_cloudwatch_alarm_returns_dict():
    result = create_cloudwatch_alarm("High CPU", "CPUUtilization", "AWS/EC2", 80.0)
    assert isinstance(result, dict)

def test_create_cloudwatch_alarm_threshold():
    result = create_cloudwatch_alarm("Alarm", "CPUUtilization", "AWS/EC2", 90.0)
    assert result["threshold"] == 90.0

def test_create_cloudwatch_alarm_invalid_operator_raises():
    with pytest.raises(ValueError):
        create_cloudwatch_alarm("Alarm", "CPU", "AWS/EC2", 80.0, comparison_operator="BiggerThan")

def test_create_cloudwatch_alarm_invalid_statistic_raises():
    with pytest.raises(ValueError):
        create_cloudwatch_alarm("Alarm", "CPU", "AWS/EC2", 80.0, statistic="Median")

def test_create_cloudwatch_alarm_invalid_period_raises():
    with pytest.raises(ValueError):
        create_cloudwatch_alarm("Alarm", "CPU", "AWS/EC2", 80.0, period=5)

def test_create_log_group_returns_dict():
    result = create_log_group("/ecs/my-app")
    assert isinstance(result, dict)

def test_create_log_group_retention():
    result = create_log_group("/ecs/my-app", retention_days=30)
    assert result["retentionInDays"] == 30

def test_create_log_group_invalid_retention_raises():
    with pytest.raises(ValueError):
        create_log_group("/ecs/app", retention_days=45)

def test_create_metric_filter_returns_dict():
    result = create_metric_filter("error-filter", "/ecs/app", "[ERROR]", "ErrorCount", "Custom")
    assert isinstance(result, dict)

def test_create_metric_filter_pattern():
    result = create_metric_filter("filter", "/logs", "ERROR", "ErrCount", "App")
    assert result["filterPattern"] == "ERROR"

def test_create_metric_filter_empty_pattern_raises():
    with pytest.raises(ValueError):
        create_metric_filter("f", "/logs", "", "M", "NS")

# ===========================================================================
# aws_security — Security Groups
# ===========================================================================

def test_create_security_group_returns_dict():
    result = create_security_group("web-sg", "Web tier security group", "vpc-12345")
    assert isinstance(result, dict)

def test_create_security_group_default_egress():
    result = create_security_group("web-sg", "Web tier", "vpc-12345")
    assert len(result["egress"]) >= 1

def test_create_security_group_empty_description_raises():
    with pytest.raises(ValueError):
        create_security_group("sg", "", "vpc-12345")

def test_add_sg_rule_ingress():
    sg = create_security_group("web-sg", "desc", "vpc-12345")
    updated = add_sg_rule(sg, "ingress", "tcp", 80, 80, "0.0.0.0/0")
    assert len(updated["ingress"]) == 1

def test_add_sg_rule_invalid_direction_raises():
    sg = create_security_group("sg", "desc", "vpc-12345")
    with pytest.raises(ValueError):
        add_sg_rule(sg, "both", "tcp", 80, 80)

def test_add_sg_rule_invalid_port_range_raises():
    sg = create_security_group("sg", "desc", "vpc-12345")
    with pytest.raises(ValueError):
        add_sg_rule(sg, "ingress", "tcp", 443, 80)

# ===========================================================================
# aws_security — VPC Endpoints
# ===========================================================================

def test_create_vpc_endpoint_returns_dict():
    result = create_vpc_endpoint("com.amazonaws.eu-west-2.s3", "vpc-12345", endpoint_type="Gateway")
    assert isinstance(result, dict)

def test_create_vpc_endpoint_interface_type():
    result = create_vpc_endpoint("com.amazonaws.eu-west-2.ecr.api", "vpc-12345", endpoint_type="Interface")
    assert result["vpcEndpointType"] == "Interface"

def test_create_vpc_endpoint_private_dns():
    result = create_vpc_endpoint("com.amazonaws.eu-west-2.ecr.api", "vpc-12345", endpoint_type="Interface", private_dns_enabled=True)
    assert result["privateDnsEnabled"] is True

def test_create_vpc_endpoint_invalid_type_raises():
    with pytest.raises(ValueError):
        create_vpc_endpoint("svc", "vpc-12345", endpoint_type="Peering")
