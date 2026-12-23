from datetime import datetime, timedelta, timezone

from uuid6 import uuid7

from repository import RefreshRepositoryProtocol
from schemas import (
    RefreshNaoAutorizadoError,
    RefreshRequest,
    RefreshResponse,
    RefreshSessionRecord,
)
from security import TokenService

MSG_SESSAO_INVALIDA = "Sessão de refresh inválida, expirada ou revogada."
MSG_REUSO_DETECTADO = (
    "Sessão de refresh inválida, expirada ou revogada. "
    "Detectada tentativa de reuso (violação de segurança)."
)
MSG_USUARIO_INATIVO = "Operador inativo ou não cadastrado no sistema."


def _normalizar_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


class RefreshService:
    """Caso de uso de renovação de tokens com Refresh Token Rotation (RTR)."""

    def __init__(
        self,
        repository: RefreshRepositoryProtocol,
        token_service: TokenService,
        jwt_secret: str,
        access_token_minutes: int,
        refresh_token_hours: int = 8,
        grace_window_seconds: int = 10,
    ) -> None:
        self._repository = repository
        self._token_service = token_service
        self._jwt_secret = jwt_secret
        self._access_token_minutes = access_token_minutes
        self._refresh_token_hours = refresh_token_hours
        self._grace_window_seconds = grace_window_seconds

    def _validar_expiracao(
        self, sessao: RefreshSessionRecord, agora: datetime
    ) -> None:
        expira_em = _normalizar_utc(sessao.expira_em)
        if expira_em < agora:
            raise RefreshNaoAutorizadoError(MSG_SESSAO_INVALIDA)

    def _tratar_sessao_revogada(
        self, sessao: RefreshSessionRecord, agora: datetime
    ) -> None:
        if not sessao.revogado:
            return

        fora_da_janela = True
        if sessao.created_at is not None:
            criado_em = _normalizar_utc(sessao.created_at)
            tempo_decorrido = agora - criado_em
            fora_da_janela = tempo_decorrido > timedelta(
                seconds=self._grace_window_seconds
            )

        if fora_da_janela:
            self._repository.revogar_todas_sessoes_usuario(
                usuario_id=sessao.usuario_id,
                revogado_em=agora,
            )
            raise RefreshNaoAutorizadoError(MSG_REUSO_DETECTADO)

        raise RefreshNaoAutorizadoError(MSG_SESSAO_INVALIDA)

    def executar(
        self, request: RefreshRequest, agora: datetime | None = None
    ) -> RefreshResponse:
        instante = agora or datetime.now(timezone.utc)
        token_hash = self._token_service.gerar_hash_token(request.refresh_token)

        sessao = self._repository.buscar_sessao_por_hash(token_hash)
        if not sessao:
            raise RefreshNaoAutorizadoError(MSG_SESSAO_INVALIDA)

        self._validar_expiracao(sessao, instante)
        self._tratar_sessao_revogada(sessao, instante)

        usuario = self._repository.buscar_usuario_por_id(sessao.usuario_id)
        if not usuario or not usuario.ativo:
            raise RefreshNaoAutorizadoError(MSG_USUARIO_INATIVO)

        novo_refresh_bruto, novo_token_hash = (
            self._token_service.criar_refresh_token_bruto()
        )
        nova_sessao_id = str(uuid7())
        exp_refresh = instante + timedelta(hours=self._refresh_token_hours)

        novo_access_token = self._token_service.criar_access_token(
            usuario_id=usuario.id,
            role=usuario.role,
            jwt_secret=self._jwt_secret,
            agora=instante,
        )

        self._repository.rotacionar_sessao(
            sessao_antiga_id=sessao.id,
            nova_sessao_id=nova_sessao_id,
            usuario_id=usuario.id,
            novo_token_hash=novo_token_hash,
            expira_em=exp_refresh,
            agora=instante,
        )

        return RefreshResponse(
            access_token=novo_access_token,
            expires_in_seconds=self._access_token_minutes * 60,
            refresh_token=novo_refresh_bruto,
        )
