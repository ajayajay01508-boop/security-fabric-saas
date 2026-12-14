"""Clearly-labelled synthetic AWS discovery fixtures for local validation and demos when AWS credentials are unset."""
from app.connectors.aws.discovery import DiscoverySnapshotPayload, evaluate_iam_statements


def build_synthetic_aws_discovery_payload(
    account_id: str = "123456789012",
    region: str = "ap-south-1",
) -> DiscoverySnapshotPayload:
    """Return a realistic, clearly labelled synthetic AWS environment for Attack Graph testing."""
    web_policy_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["iam:PassRole", "s3:GetObject"],
                "Resource": "*",
            }
        ],
    }
    admin_policy_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "*", "Resource": "*"},
            {"Effect": "Deny", "Action": "organizations:LeaveOrganization", "Resource": "*"},
        ],
    }
    web_pol_arn = f"arn:aws:iam::{account_id}:policy/WebAppPolicy"
    admin_pol_arn = f"arn:aws:iam::{account_id}:policy/PlatformAdminPolicy"
    web_role_arn = f"arn:aws:iam::{account_id}:role/WebAppInstanceRole"
    admin_role_arn = f"arn:aws:iam::{account_id}:role/PlatformAdminRole"

    return DiscoverySnapshotPayload(
        account_id=account_id,
        caller_arn=f"arn:aws:sts::{account_id}:assumed-role/CloudZeusReadOnly/synthetic",
        region=region,
        source_mode="synthetic_fixture",
        iam_policies={
            web_pol_arn: {"arn": web_pol_arn, "name": "WebAppPolicy", "document": web_policy_doc},
            admin_pol_arn: {"arn": admin_pol_arn, "name": "PlatformAdminPolicy", "document": admin_policy_doc},
        },
        iam_roles=[
            {
                "RoleName": "WebAppInstanceRole",
                "Arn": web_role_arn,
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "ec2.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                "trust_policy": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "ec2.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                "attached_policies": [{"PolicyArn": web_pol_arn, "PolicyName": "WebAppPolicy"}],
                "evaluated_permissions": evaluate_iam_statements([web_policy_doc]),
            },
            {
                "RoleName": "PlatformAdminRole",
                "Arn": admin_role_arn,
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                "trust_policy": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                "attached_policies": [{"PolicyArn": admin_pol_arn, "PolicyName": "PlatformAdminPolicy"}],
                "evaluated_permissions": evaluate_iam_statements([admin_policy_doc]),
            },
        ],
        iam_users=[
            {
                "UserName": "ci-deployer",
                "Arn": f"arn:aws:iam::{account_id}:user/ci-deployer",
                "groups": [],
                "attached_policies": [{"PolicyArn": web_pol_arn, "PolicyName": "WebAppPolicy"}],
                "evaluated_permissions": evaluate_iam_statements([web_policy_doc]),
            }
        ],
        vpcs=[{"VpcId": "vpc-0a1b2c3d", "CidrBlock": "10.0.0.0/16"}],
        subnets=[{"SubnetId": "subnet-01112222", "VpcId": "vpc-0a1b2c3d", "CidrBlock": "10.0.1.0/24"}],
        security_groups=[
            {
                "GroupId": "sg-0web80443",
                "GroupName": "public-web-sg",
                "VpcId": "vpc-0a1b2c3d",
                "IpPermissions": [
                    {"FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                    {"FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                ],
            }
        ],
        load_balancers=[
            {
                "LoadBalancerArn": f"arn:aws:elasticloadbalancing:{region}:{account_id}:loadbalancer/app/zeus-edge-alb/1234",
                "LoadBalancerName": "zeus-edge-alb",
                "Scheme": "internet-facing",
                "DNSName": "zeus-edge-alb.ap-south-1.elb.amazonaws.com",
                "SecurityGroups": ["sg-0web80443"],
            }
        ],
        ec2_instances=[
            {
                "InstanceId": "i-0zeusweb01",
                "VpcId": "vpc-0a1b2c3d",
                "PublicIpAddress": "203.0.113.10",
                "SecurityGroups": [{"GroupId": "sg-0web80443"}],
                "IamInstanceProfile": {"RoleArn": web_role_arn},
            }
        ],
        s3_buckets=[
            {"Name": "zeus-prod-customer-datalake", "IsPublic": True, "Encrypted": False},
            {"Name": "zeus-prod-audit-archive", "IsPublic": False, "Encrypted": True},
        ],
        rds_instances=[
            {
                "DBInstanceIdentifier": "zeus-core-pg",
                "DBInstanceArn": f"arn:aws:rds:{region}:{account_id}:db:zeus-core-pg",
                "Engine": "postgres",
                "PubliclyAccessible": False,
                "StorageEncrypted": True,
            }
        ],
        kms_keys=[
            {
                "KeyId": "11112222-3333-4444-5555-666677778888",
                "Arn": f"arn:aws:kms:{region}:{account_id}:key/11112222-3333-4444-5555-666677778888",
                "KeyState": "Enabled",
            }
        ],
        secrets=[
            {
                "Name": "prod/zeus/db-master",
                "ARN": f"arn:aws:secretsmanager:{region}:{account_id}:secret:prod/zeus/db-master-AbCdEf",
                "Description": "Synthetic production DB secret metadata",
            }
        ],
        access_analyzer_findings=[
            {
                "id": "aa-finding-001",
                "resource": "arn:aws:s3:::zeus-prod-customer-datalake",
                "status": "ACTIVE",
                "findingType": "ExternalAccess",
            }
        ],
        analyzers_found=1,
        scp_available=False,
        services_checked=["sts", "iam", "ec2_network", "elbv2", "s3", "rds", "kms", "secretsmanager", "accessanalyzer"],
        permissions_status={
            "sts": True,
            "iam": True,
            "ec2_network": True,
            "elbv2": True,
            "s3": True,
            "rds": True,
            "kms": True,
            "secretsmanager": True,
            "accessanalyzer": True,
        },
        errors=[],
    )
