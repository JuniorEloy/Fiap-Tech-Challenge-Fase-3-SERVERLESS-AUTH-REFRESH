import os
from dataclasses import dataclass
from typing import Any

import boto3


@dataclass(frozen=True)
class AppSettings:
    aws_region: str
    ssm_db_prefix: str
    secret_db_password_name: str
    ssm_jwt_secret_key: str
    algorithm: str
    jwt_issuer: str
    jwt_audience: str
    access_token_minutes: int
    refresh_token_hours: int
    grace_window_seconds: int

    @classmethod
    def from_env(cls) -> "AppSettings":
        return cls(
            aws_region=os.environ.get("AWS_REGION", "us-east-1"),
            ssm_db_prefix=os.environ.get("SSM_DB_PREFIX", "/mecanicar/database"),
            secret_db_password_name=os.environ.get(
                "SECRET_DB_PASSWORD_NAME", "mecanicar/database/password"
            ),
            ssm_jwt_secret_key=os.environ.get(
                "SSM_JWT_SECRET_KEY", "/mecanicar/jwt/secret_key"
            ),
            algorithm=os.environ.get("ALGORITHM", "HS256"),
            jwt_issuer=os.environ.get("JWT_ISSUER", "oficina-api"),
            jwt_audience=os.environ.get("JWT_AUDIENCE", "oficina-web"),
            access_token_minutes=int(os.environ.get("ACCESS_TOKEN_MINUTES", "15")),
            refresh_token_hours=int(os.environ.get("REFRESH_TOKEN_HOURS", "8")),
            grace_window_seconds=int(os.environ.get("GRACE_WINDOW_SECONDS", "10")),
        )


@dataclass(frozen=True)
class RuntimeConfig:
    host: str
    port: int
    dbname: str
    user: str
    password: str
    jwt_secret: str


class ConfigProvider:
    """Carrega e mantém em cache parâmetros do SSM Parameter Store e Secrets Manager."""

    def __init__(
        self,
        settings: AppSettings,
        ssm_client: Any | None = None,
        secrets_client: Any | None = None,
    ) -> None:
        self._settings = settings
        self._ssm = ssm_client or boto3.client(
            "ssm", region_name=settings.aws_region
        )
        self._secrets = secrets_client or boto3.client(
            "secretsmanager", region_name=settings.aws_region
        )
        self._cache: RuntimeConfig | None = None

    def get_config(self) -> RuntimeConfig:
        if self._cache is not None:
            return self._cache

        prefix = self._settings.ssm_db_prefix
        params = self._ssm.get_parameters(
            Names=[
                f"{prefix}/host",
                f"{prefix}/port",
                f"{prefix}/name",
                f"{prefix}/user",
                self._settings.ssm_jwt_secret_key,
            ],
            WithDecryption=True,
        )
        mapa = {p["Name"]: p["Value"] for p in params["Parameters"]}
        db_password = self._secrets.get_secret_value(
            SecretId=self._settings.secret_db_password_name
        )["SecretString"]

        self._cache = RuntimeConfig(
            host=mapa[f"{prefix}/host"],
            port=int(mapa[f"{prefix}/port"]),
            dbname=mapa[f"{prefix}/name"],
            user=mapa[f"{prefix}/user"],
            password=db_password,
            jwt_secret=mapa[self._settings.ssm_jwt_secret_key],
        )
        return self._cache

    def reset_cache(self) -> None:
        self._cache = None
