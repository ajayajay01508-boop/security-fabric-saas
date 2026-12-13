"""AWS credential resolution, STS AssumeRole session factory, and identity validation."""
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Callable
import boto3
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError


@dataclass(frozen=True)
class CallerIdentity:
    account_id: str
    arn: str
    user_id: str
    validated_at: datetime


class AwsCredentialProvider:
    """Resolves AWS credentials via default SDK chain or STS AssumeRole (never stores static keys)."""

    def __init__(
        self,
        role_arn: str | None = None,
        external_id: str | None = None,
        session_name: str = "cloud-zeus-readonly",
        duration_seconds: int = 3600,
    ):
        self.role_arn = role_arn
        self.external_id = external_id
        self.session_name = session_name
        self.duration_seconds = duration_seconds

    def get_session(
        self,
        region_name: str = "ap-south-1",
        base_session: boto3.Session | None = None,
        sts_client: Any = None,
    ) -> boto3.Session:
        session = base_session or boto3.Session(region_name=region_name)
        if not self.role_arn:
            return session

        sts = sts_client or session.client("sts", region_name=region_name)
        params: dict[str, Any] = {
            "RoleArn": self.role_arn,
            "RoleSessionName": self.session_name,
            "DurationSeconds": self.duration_seconds,
        }
        if self.external_id:
            params["ExternalId"] = self.external_id

        resp = sts.assume_role(**params)
        creds = resp["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name=region_name,
        )


class AwsSessionFactory:
    """Creates regional boto3 clients with optional injectable client builder for testing."""

    def __init__(
        self,
        credential_provider: AwsCredentialProvider | None = None,
        client_factory: Callable[[str, str], Any] | None = None,
    ):
        self.credential_provider = credential_provider or AwsCredentialProvider()
        self._client_factory = client_factory
        self._sessions: dict[str, boto3.Session] = {}

    def get_client(self, service_name: str, region_name: str = "ap-south-1") -> Any:
        if self._client_factory is not None:
            return self._client_factory(service_name, region_name)
        if region_name not in self._sessions:
            self._sessions[region_name] = self.credential_provider.get_session(region_name=region_name)
        return self._sessions[region_name].client(service_name, region_name=region_name)


class AwsIdentityValidator:
    """Validates AWS identity using STS GetCallerIdentity."""

    def __init__(self, session_factory: AwsSessionFactory):
        self.session_factory = session_factory

    def validate(self, region_name: str = "ap-south-1") -> tuple[CallerIdentity | None, str | None]:
        try:
            sts = self.session_factory.get_client("sts", region_name)
            resp = sts.get_caller_identity()
            return (
                CallerIdentity(
                    account_id=resp["Account"],
                    arn=resp["Arn"],
                    user_id=resp["UserId"],
                    validated_at=datetime.now(UTC),
                ),
                None,
            )
        except NoCredentialsError:
            return None, "AWS credentials not configured in runtime environment"
        except (ClientError, BotoCoreError) as exc:
            return None, f"STS validation failed: {exc}"
        except Exception as exc:
            return None, f"Unexpected AWS identity error: {exc}"
