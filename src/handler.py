import json
from typing import Any

from config import AppSettings, ConfigProvider
from repository import DatabaseConnectionManager, PostgresRefreshRepository
from schemas import RefreshNaoAutorizadoError, RefreshRequest
from security import TokenService
from service import RefreshService

# Estado global reutilizado entre invocações quentes da AWS Lambda
_settings = AppSettings.from_env()
_config_provider = ConfigProvider(_settings)
_conn_manager = DatabaseConnectionManager()
_token_service = TokenService(
    algorithm=_settings.algorithm,
    issuer=_settings.jwt_issuer,
    audience=_settings.jwt_audience,
    access_token_minutes=_settings.access_token_minutes,
)


def _resposta(
    status_code: int,
    body: dict[str, Any],
    cookies: list[str] | None = None,
    extra_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    headers = {"Content-Type": "application/json"}
    if extra_headers:
        headers.update(extra_headers)

    resp: dict[str, Any] = {
        "statusCode": status_code,
        "headers": headers,
        "body": json.dumps(body),
    }
    if cookies:
        resp["cookies"] = cookies
    return resp


def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    try:
        request = RefreshRequest.from_event(event)
    except RefreshNaoAutorizadoError as exc:
        return _resposta(
            401,
            {"detail": str(exc)},
            extra_headers={"WWW-Authenticate": "Bearer"},
        )

    cfg = _config_provider.get_config()
    conn = _conn_manager.get_connection(cfg)
    repository = PostgresRefreshRepository(conn)

    service = RefreshService(
        repository=repository,
        token_service=_token_service,
        jwt_secret=cfg.jwt_secret,
        access_token_minutes=_settings.access_token_minutes,
        refresh_token_hours=_settings.refresh_token_hours,
        grace_window_seconds=_settings.grace_window_seconds,
    )

    try:
        resultado = service.executar(request)
    except RefreshNaoAutorizadoError as exc:
        return _resposta(
            401,
            {"detail": str(exc)},
            extra_headers={"WWW-Authenticate": "Bearer"},
        )

    max_age = _settings.refresh_token_hours * 3600
    cookie = (
        f"refresh_token={resultado.refresh_token}; "
        f"HttpOnly; Secure; SameSite=Lax; Max-Age={max_age}; Path=/auth/refresh"
    )

    return _resposta(
        200,
        {
            "access_token": resultado.access_token,
            "token_type": resultado.token_type,
            "expires_in_seconds": resultado.expires_in_seconds,
        },
        cookies=[cookie],
    )
