# ioassociates-aws-devops-poc

## Project Description

A Python-based proof-of-concept demonstrating AWS DevOps Engineering skills aligned to the iO Associates AWS DevOps Engineer contract role. This POC simulates core AWS infrastructure management patterns including Terraform/CloudFormation IaC generation, EKS/ECS cluster configuration, Jenkins and GitHub Actions CI/CD pipeline authoring, AWS security controls (IAM, KMS, Secrets Manager), and CloudWatch observability — all implemented as pure-Python modules with comprehensive pytest coverage.

## Tech Stack (from JD)

- **AWS Compute & Containers:** EKS (Kubernetes), ECS (Fargate + EC2 launch type), EC2, Lambda
- **AWS Storage & Database:** S3, RDS, DynamoDB
- **AWS Networking:** VPC, Security Groups, NACLs, PrivateLink, VPC Endpoints
- **AWS Security:** IAM (least-privilege), KMS (customer-managed keys), Secrets Manager, Security Hub, GuardDuty
- **AWS Observability:** CloudWatch (metrics, log groups, alarms, Container Insights), Prometheus, Grafana
- **IaC:** Terraform (modular, S3/DynamoDB state backend), CloudFormation (stacks, nested stacks, change sets)
- **CI/CD:** Jenkins (Declarative/Scripted pipelines, shared libraries), GitHub Actions (OIDC, self-hosted runners)
- **Container Registry:** ECR (image scanning, lifecycle rules, cross-account access)
- **GitOps:** ArgoCD / Flux patterns
- **Cost Optimisation:** AWS Cost Explorer, Savings Plans
- **Scripting:** Python, Bash

## Project Structure

```
ioassociates-aws-devops-poc/
├── README.md
├── requirements.txt
├── src/
│   ├── __init__.py
│   ├── aws_terraform.py       # Terraform IaC config generation for AWS resources
│   ├── eks_ecs_manager.py     # EKS/ECS cluster, task definition, and service logic
│   ├── aws_cicd.py            # Jenkins pipeline & GitHub Actions workflow generation
│   └── aws_security.py        # IAM, KMS, Secrets Manager, Security Hub, CloudWatch
└── tests/
    ├── __init__.py
    └── test_poc.py             # 90+ pytest test functions
```

## Setup

```bash
pip install -r requirements.txt
```

## Run Tests

```bash
pytest tests/test_poc.py -v -p no:asyncio
```

## Expected Output

90+ passing tests covering:
- Terraform HCL generation for EKS, ECS, RDS, S3, VPC, IAM
- CloudFormation stack and change set configuration
- EKS cluster and node group configuration (RBAC, OIDC, Helm)
- ECS task definitions and service scaling (Fargate + EC2)
- Jenkins Declarative pipeline generation and validation
- GitHub Actions workflow generation with AWS OIDC
- IAM policy design (least-privilege, CMKs, resource-based policies)
- KMS key and Secrets Manager configuration
- CloudWatch alarms, log groups, and Container Insights
- ECR lifecycle policies and image scanning
- VPC security groups and NACLs
