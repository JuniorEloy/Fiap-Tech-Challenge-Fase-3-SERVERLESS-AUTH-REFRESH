from dataclasses import dataclass
from datetime import datetime
from typing import Any


class RefreshNaoAutorizadoError(Exception):
    """Erro de validação/autenticação do Refresh Token (HTTP 401)."""


@dataclass(frozen=True)
class RefreshSessionRecord:
    id: str
    usuario_id: str
    token_hash: str
    revogado: bool
    expira_em: datetime
    created_at: datetime | None


@dataclass(frozen=True)
class UsuarioAtivoRecord:
    id: str
    role: str
    ativo: bool


@dataclass(frozen=True)
class RefreshResponse:
    access_token: str
    expires_in_seconds: int
    refresh_token: str
    token_type: str = "bearer"


@dataclass(frozen=True)
class RefreshRequest:
    refresh_token: str

    @classmethod
    def from_event(cls, event: dict[str, Any]) -> "RefreshRequest":
        token = _extrair_cookie_refresh(event)
        if not token:
            raise RefreshNaoAutorizadoError("Cookie de Refresh Token não fornecido.")
        return cls(refresh_token=token)


def _extrair_cookie_refresh(event: dict[str, Any]) -> str | None:
    # Formato padrão HTTP API v2 (lista `cookies`: ["refresh_token=..."])
    cookies_list = event.get("cookies") or []
    for item in cookies_list:
        if isinstance(item, str) and "=" in item:
            nome, valor = item.split("=", 1)
            if nome.strip() == "refresh_token" and valor.strip():
                return valor.strip()

    # Fallback: header `Cookie` (case-insensitive)
    headers = {
        str(k).lower(): str(v) for k, v in (event.get("headers") or {}).items()
    }
    cookie_header = headers.get("cookie", "")
    for parte in cookie_header.split(";"):
        if "=" in parte:
            nome, valor = parte.split("=", 1)
            if nome.strip() == "refresh_token" and valor.strip():
                return valor.strip()

    return None
