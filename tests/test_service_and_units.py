from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import jwt
import pytest
from uuid6 import uuid7

from repository import PostgresRefreshRepository
from schemas import (
    RefreshNaoAutorizadoError,
    RefreshRequest,
    RefreshSessionRecord,
    UsuarioAtivoRecord,
)
from security import TokenService
from service import (
    MSG_REUSO_DETECTADO,
    MSG_SESSAO_INVALIDA,
    MSG_USUARIO_INATIVO,
    RefreshService,
)

JWT_SECRET = "segredo-unitario-isolado-hs256"


class FakeRefreshRepository:
    """Repositório em memória para testar o RefreshService sem banco nem boto3."""

    def __init__(
        self,
        sessao: RefreshSessionRecord | None = None,
        usuario: UsuarioAtivoRecord | None = None,
    ) -> None:
        self.sessao = sessao
        self.usuario = usuario
        self.sessoes_revogadas_por_violacao: list[tuple[str, datetime]] = []
        self.rotacoes: list[dict] = []

    def buscar_sessao_por_hash(
        self, token_hash: str
    ) -> RefreshSessionRecord | None:
        if self.sessao and self.sessao.token_hash == token_hash:
            return self.sessao
        return None

    def revogar_todas_sessoes_usuario(
        self, usuario_id: str, revogado_em: datetime
    ) -> None:
        self.sessoes_revogadas_por_violacao.append((usuario_id, revogado_em))

    def buscar_usuario_por_id(
        self, usuario_id: str
    ) -> UsuarioAtivoRecord | None:
        if self.usuario and self.usuario.id == usuario_id:
            return self.usuario
        return None

    def rotacionar_sessao(
        self,
        sessao_antiga_id: str,
        nova_sessao_id: str,
        usuario_id: str,
        novo_token_hash: str,
        expira_em: datetime,
        agora: datetime,
    ) -> None:
        self.rotacoes.append(
            {
                "sessao_antiga_id": sessao_antiga_id,
                "nova_sessao_id": nova_sessao_id,
                "usuario_id": usuario_id,
                "novo_token_hash": novo_token_hash,
                "expira_em": expira_em,
                "agora": agora,
            }
        )


def _criar_token_service() -> TokenService:
    return TokenService(
        algorithm="HS256",
        issuer="oficina-api",
        audience="oficina-web",
        access_token_minutes=15,
    )


def test_service_rotaciona_sessao_e_emite_jwt_sem_dependencias_externas():
    token_service = _criar_token_service()
    raw_token = "raw_refresh_token_teste_isolado"
    agora = datetime.now(timezone.utc)
    usuario_id = str(uuid7())
    sessao_id = str(uuid7())

    repo = FakeRefreshRepository(
        sessao=RefreshSessionRecord(
            id=sessao_id,
            usuario_id=usuario_id,
            token_hash=token_service.gerar_hash_token(raw_token),
            revogado=False,
            expira_em=agora + timedelta(hours=2),
            created_at=agora - timedelta(minutes=10),
        ),
        usuario=UsuarioAtivoRecord(
            id=usuario_id,
            role="MECANICO",
            ativo=True,
        ),
    )

    service = RefreshService(
        repository=repo,
        token_service=token_service,
        jwt_secret=JWT_SECRET,
        access_token_minutes=15,
    )

    resultado = service.executar(RefreshRequest(refresh_token=raw_token), agora=agora)

    assert resultado.refresh_token != raw_token
    assert resultado.expires_in_seconds == 900
    assert len(repo.rotacoes) == 1
    assert repo.rotacoes[0]["sessao_antiga_id"] == sessao_id
    assert repo.rotacoes[0]["expira_em"] == agora + timedelta(hours=8)

    payload = jwt.decode(
        resultado.access_token,
        JWT_SECRET,
        algorithms=["HS256"],
        audience="oficina-web",
        issuer="oficina-api",
    )
    assert payload["sub"] == usuario_id
    assert payload["role"] == "MECANICO"


def test_service_aceita_datas_naive_do_banco_sem_erro():
    token_service = _criar_token_service()
    raw_token = "token_com_datetime_naive"
    agora = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    usuario_id = str(uuid7())

    repo = FakeRefreshRepository(
        sessao=RefreshSessionRecord(
            id=str(uuid7()),
            usuario_id=usuario_id,
            token_hash=token_service.gerar_hash_token(raw_token),
            revogado=True,
            expira_em=datetime(2026, 12, 23, 18, 0, 0),  # naive
            created_at=datetime(2026, 12, 23, 11, 59, 55),  # naive (5s atrás)
        ),
        usuario=UsuarioAtivoRecord(id=usuario_id, role="GERENTE", ativo=True),
    )

    service = RefreshService(
        repository=repo,
        token_service=token_service,
        jwt_secret=JWT_SECRET,
        access_token_minutes=15,
    )

    with pytest.raises(RefreshNaoAutorizadoError, match=MSG_SESSAO_INVALIDA):
        service.executar(RefreshRequest(refresh_token=raw_token), agora=agora)

    assert repo.sessoes_revogadas_por_violacao == []


def test_service_reuso_sem_created_at_revoga_sessoes_por_seguranca():
    token_service = _criar_token_service()
    raw_token = "token_sem_created_at"
    agora = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    usuario_id = str(uuid7())

    repo = FakeRefreshRepository(
        sessao=RefreshSessionRecord(
            id=str(uuid7()),
            usuario_id=usuario_id,
            token_hash=token_service.gerar_hash_token(raw_token),
            revogado=True,
            expira_em=agora + timedelta(hours=2),
            created_at=None,
        ),
        usuario=UsuarioAtivoRecord(id=usuario_id, role="GERENTE", ativo=True),
    )

    service = RefreshService(
        repository=repo,
        token_service=token_service,
        jwt_secret=JWT_SECRET,
        access_token_minutes=15,
    )

    with pytest.raises(RefreshNaoAutorizadoError) as exc_info:
        service.executar(RefreshRequest(refresh_token=raw_token), agora=agora)

    assert str(exc_info.value) == MSG_REUSO_DETECTADO
    assert repo.sessoes_revogadas_por_violacao == [(usuario_id, agora)]


def test_service_usuario_inativo_lanca_erro_explicito():
    token_service = _criar_token_service()
    raw_token = "token_usuario_inativo"
    agora = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    usuario_id = str(uuid7())

    repo = FakeRefreshRepository(
        sessao=RefreshSessionRecord(
            id=str(uuid7()),
            usuario_id=usuario_id,
            token_hash=token_service.gerar_hash_token(raw_token),
            revogado=False,
            expira_em=agora + timedelta(hours=2),
            created_at=agora,
        ),
        usuario=UsuarioAtivoRecord(id=usuario_id, role="GERENTE", ativo=False),
    )

    service = RefreshService(
        repository=repo,
        token_service=token_service,
        jwt_secret=JWT_SECRET,
        access_token_minutes=15,
    )

    with pytest.raises(RefreshNaoAutorizadoError, match=MSG_USUARIO_INATIVO):
        service.executar(RefreshRequest(refresh_token=raw_token), agora=agora)


def test_repository_faz_rollback_quando_falha_rotacao_ou_revogacao():
    conn_mock = MagicMock()
    cursor_mock = MagicMock()
    cursor_mock.execute.side_effect = RuntimeError("Erro simulado no RDS")
    conn_mock.cursor.return_value.__enter__.return_value = cursor_mock

    repo = PostgresRefreshRepository(conn_mock)
    agora = datetime.now(timezone.utc)

    with pytest.raises(RuntimeError):
        repo.rotacionar_sessao("old", "new", "user", "hash", agora, agora)
    conn_mock.rollback.assert_called_once()

    conn_mock.reset_mock()
    with pytest.raises(RuntimeError):
        repo.revogar_todas_sessoes_usuario("user", agora)
    conn_mock.rollback.assert_called_once()


def test_config_provider_usa_variaveis_de_ambiente_sem_chamar_aws(monkeypatch):
    from unittest.mock import MagicMock
    from config import AppSettings, ConfigProvider

    monkeypatch.setenv("DB_HOST", "rds.interno.local")
    monkeypatch.setenv("DB_PORT", "5432")
    monkeypatch.setenv("DB_NAME", "mecanicar")
    monkeypatch.setenv("DB_USER", "mecanicar_admin")
    monkeypatch.setenv("DB_PASSWORD", "senha-super-secreta")
    monkeypatch.setenv("JWT_SECRET_KEY", "jwt-secret-env")

    ssm_mock = MagicMock()
    secrets_mock = MagicMock()
    provider = ConfigProvider(AppSettings.from_env(), ssm_client=ssm_mock, secrets_client=secrets_mock)

    cfg = provider.get_config()

    assert cfg.host == "rds.interno.local"
    assert cfg.port == 5432
    assert cfg.dbname == "mecanicar"
    assert cfg.user == "mecanicar_admin"
    assert cfg.password == "senha-super-secreta"
    assert cfg.jwt_secret == "jwt-secret-env"
    ssm_mock.get_parameters.assert_not_called()
    secrets_mock.get_secret_value.assert_not_called()
