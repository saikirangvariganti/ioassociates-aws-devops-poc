"""
aws_cicd.py
-----------
Generates CI/CD pipeline configurations for:
  - Jenkins Declarative pipeline (Jenkinsfile dict / YAML equivalent)
  - GitHub Actions workflow YAML structure (as dicts)
  - AWS CodePipeline / CodeBuild config dicts (for comparison)

No live API calls — pure data generation and validation.
"""

from __future__ import annotations

import re
from typing import Any


# ---------------------------------------------------------------------------
# Jenkins pipeline generation
# ---------------------------------------------------------------------------

VALID_JENKINS_AGENTS = {"any", "none", "docker", "kubernetes", "label"}
VALID_TRIGGER_TYPES = {"cron", "pollSCM", "upstream", "githubPush"}


def generate_jenkins_pipeline(
    pipeline_name: str,
    agent_type: str = "any",
    stages: list[dict[str, Any]] | None = None,
    triggers: list[dict[str, str]] | None = None,
    post_actions: dict[str, list[str]] | None = None,
    environment: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Return a Jenkins Declarative pipeline configuration dict."""
    if agent_type not in VALID_JENKINS_AGENTS:
        raise ValueError(f"Invalid Jenkins agent type: {agent_type!r}")
    if stages is None:
        stages = []
    return {
        "pipeline": pipeline_name,
        "agent": agent_type,
        "environment": environment or {},
        "triggers": triggers or [],
        "stages": stages,
        "post": post_actions or {
            "always": ["cleanWs()"],
            "failure": ["emailNotification()"],
        },
    }


def build_jenkins_stage(
    stage_name: str,
    steps: list[str],
    when_condition: str | None = None,
) -> dict[str, Any]:
    """Return a Jenkins pipeline stage dict."""
    if not stage_name:
        raise ValueError("stage_name cannot be empty")
    if not steps:
        raise ValueError("steps cannot be empty")
    stage: dict[str, Any] = {"name": stage_name, "steps": steps}
    if when_condition:
        stage["when"] = when_condition
    return stage


def generate_eks_deploy_jenkins_pipeline(
    app_name: str,
    ecr_registry: str,
    cluster_name: str,
    namespace: str = "default",
) -> dict[str, Any]:
    """Return a Jenkins pipeline for building and deploying to EKS."""
    stages = [
        build_jenkins_stage("Checkout", ["checkout scm"]),
        build_jenkins_stage("Unit Tests", ["sh 'pytest tests/ -v'"]),
        build_jenkins_stage(
            "Build & Push Image",
            [
                f"sh 'docker build -t {ecr_registry}/{app_name}:$BUILD_NUMBER .'",
                f"sh 'docker push {ecr_registry}/{app_name}:$BUILD_NUMBER'",
            ],
        ),
        build_jenkins_stage(
            "Deploy to EKS",
            [
                f"sh 'kubectl set image deployment/{app_name} {app_name}={ecr_registry}/{app_name}:$BUILD_NUMBER -n {namespace}'",
                f"sh 'kubectl rollout status deployment/{app_name} -n {namespace}'",
            ],
        ),
    ]
    return generate_jenkins_pipeline(
        app_name,
        agent_type="docker",
        stages=stages,
        environment={"CLUSTER": cluster_name, "NAMESPACE": namespace},
    )


def validate_jenkins_pipeline(pipeline: dict[str, Any]) -> list[str]:
    """Return a list of validation errors for a pipeline dict (empty = valid)."""
    errors = []
    if "pipeline" not in pipeline:
        errors.append("Missing 'pipeline' key")
    if "stages" not in pipeline:
        errors.append("Missing 'stages' key")
    elif not isinstance(pipeline["stages"], list):
        errors.append("'stages' must be a list")
    if "agent" not in pipeline:
        errors.append("Missing 'agent' key")
    return errors


# ---------------------------------------------------------------------------
# GitHub Actions workflow generation
# ---------------------------------------------------------------------------

VALID_GH_EVENTS = {
    "push", "pull_request", "schedule", "workflow_dispatch",
    "release", "create", "delete",
}


def generate_github_actions_workflow(
    workflow_name: str,
    on_events: list[str] | None = None,
    jobs: dict[str, Any] | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Return a GitHub Actions workflow configuration dict."""
    if on_events is None:
        on_events = ["push"]
    for ev in on_events:
        base_ev = ev.split(":")[0]
        if base_ev not in VALID_GH_EVENTS:
            raise ValueError(f"Invalid GitHub Actions event: {ev!r}")
    return {
        "name": workflow_name,
        "on": on_events,
        "env": env or {},
        "jobs": jobs or {},
    }


def generate_aws_oidc_job(
    job_name: str,
    role_arn: str,
    aws_region: str,
    steps: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Return a GitHub Actions job dict with AWS OIDC authentication."""
    if not role_arn.startswith("arn:aws:iam::"):
        raise ValueError(f"Invalid IAM role ARN: {role_arn!r}")
    oidc_step = {
        "name": "Configure AWS credentials",
        "uses": "aws-actions/configure-aws-credentials@v4",
        "with": {
            "role-to-assume": role_arn,
            "aws-region": aws_region,
        },
    }
    all_steps = [oidc_step] + (steps or [])
    return {
        "name": job_name,
        "runs-on": "ubuntu-latest",
        "permissions": {"id-token": "write", "contents": "read"},
        "steps": all_steps,
    }


def generate_eks_deploy_workflow(
    app_name: str,
    ecr_registry: str,
    cluster_name: str,
    aws_region: str,
    oidc_role_arn: str,
) -> dict[str, Any]:
    """Return a full GitHub Actions workflow for EKS deployment."""
    deploy_steps = [
        {"name": "Checkout", "uses": "actions/checkout@v4"},
        {"name": "Set up Python", "uses": "actions/setup-python@v5", "with": {"python-version": "3.11"}},
        {"name": "Run tests", "run": "pip install pytest && pytest tests/ -v"},
        {
            "name": "Login to ECR",
            "id": "login-ecr",
            "uses": "aws-actions/amazon-ecr-login@v2",
        },
        {
            "name": "Build and push",
            "env": {"ECR_REGISTRY": ecr_registry, "IMAGE_TAG": "${{ github.sha }}"},
            "run": f"docker build -t $ECR_REGISTRY/{app_name}:$IMAGE_TAG . && docker push $ECR_REGISTRY/{app_name}:$IMAGE_TAG",
        },
        {
            "name": "Deploy to EKS",
            "run": f"aws eks update-kubeconfig --name {cluster_name} --region {aws_region} && kubectl set image deployment/{app_name} {app_name}=$ECR_REGISTRY/{app_name}:$IMAGE_TAG",
        },
    ]
    job = generate_aws_oidc_job("deploy", oidc_role_arn, aws_region, deploy_steps)
    return generate_github_actions_workflow(
        f"Deploy {app_name} to EKS",
        on_events=["push"],
        jobs={"deploy": job},
    )


def generate_github_actions_step(
    name: str,
    run: str | None = None,
    uses: str | None = None,
    env: dict[str, str] | None = None,
    with_params: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Return a single GitHub Actions step dict."""
    if run is None and uses is None:
        raise ValueError("Either 'run' or 'uses' must be provided")
    step: dict[str, Any] = {"name": name}
    if uses:
        step["uses"] = uses
    if run:
        step["run"] = run
    if env:
        step["env"] = env
    if with_params:
        step["with"] = with_params
    return step


def validate_github_workflow(workflow: dict[str, Any]) -> list[str]:
    """Return a list of validation errors for a GitHub Actions workflow dict."""
    errors = []
    if "name" not in workflow:
        errors.append("Missing 'name' field")
    if "on" not in workflow:
        errors.append("Missing 'on' trigger")
    if "jobs" not in workflow or not workflow["jobs"]:
        errors.append("Workflow must have at least one job")
    return errors


# ---------------------------------------------------------------------------
# CodeBuild project config
# ---------------------------------------------------------------------------

def generate_codebuild_project(
    project_name: str,
    source_repo: str,
    buildspec_path: str = "buildspec.yml",
    compute_type: str = "BUILD_GENERAL1_SMALL",
    image: str = "aws/codebuild/standard:7.0",
    environment_vars: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Return a CodeBuild project configuration dict."""
    valid_compute_types = {
        "BUILD_GENERAL1_SMALL", "BUILD_GENERAL1_MEDIUM",
        "BUILD_GENERAL1_LARGE", "BUILD_GENERAL1_2XLARGE",
    }
    if compute_type not in valid_compute_types:
        raise ValueError(f"Invalid compute type: {compute_type!r}")
    return {
        "name": project_name,
        "source": {
            "type": "GITHUB",
            "location": source_repo,
            "buildspec": buildspec_path,
        },
        "environment": {
            "type": "LINUX_CONTAINER",
            "computeType": compute_type,
            "image": image,
            "privilegedMode": True,
            "environmentVariables": [
                {"name": k, "value": v, "type": "PLAINTEXT"}
                for k, v in (environment_vars or {}).items()
            ],
        },
        "artifacts": {"type": "NO_ARTIFACTS"},
    }
