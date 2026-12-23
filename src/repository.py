from datetime import datetime
from typing import Any, Protocol

import psycopg2
from psycopg2.extras import RealDictCursor

from config import RuntimeConfig
from schemas import RefreshSessionRecord, UsuarioAtivoRecord


class RefreshRepositoryProtocol(Protocol):
    def buscar_sessao_por_hash(
        self, token_hash: str
    ) -> RefreshSessionRecord | None: ...

    def revogar_todas_sessoes_usuario(
        self, usuario_id: str, revogado_em: datetime
    ) -> None: ...

    def buscar_usuario_por_id(
        self, usuario_id: str
    ) -> UsuarioAtivoRecord | None: ...

    def rotacionar_sessao(
        self,
        sessao_antiga_id: str,
        nova_sessao_id: str,
        usuario_id: str,
        novo_token_hash: str,
        expira_em: datetime,
        agora: datetime,
    ) -> None: ...


class DatabaseConnectionManager:
    """Gerencia a conexão psycopg2 reutilizável entre invocações quentes da Lambda."""

    def __init__(self) -> None:
        self._conn: Any = None

    def get_connection(self, cfg: RuntimeConfig) -> Any:
        if self._conn is None or self._conn.closed != 0:
            self._conn = psycopg2.connect(
                host=cfg.host,
                port=cfg.port,
                dbname=cfg.dbname,
                user=cfg.user,
                password=cfg.password,
                connect_timeout=5,
            )
        return self._conn

    def reset_connection(self) -> None:
        self._conn = None


class PostgresRefreshRepository:
    """Repositório PostgreSQL para consulta e rotação atômica de Refresh Tokens (RTR)."""

    def __init__(self, conn: Any) -> None:
        self._conn = conn

    def buscar_sessao_por_hash(
        self, token_hash: str
    ) -> RefreshSessionRecord | None:
        with self._conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                """
                SELECT id, usuario_id, token_hash, revogado, expira_em, created_at
                FROM refresh_token_sessions
                WHERE token_hash = %s
                LIMIT 1
                """,
                (token_hash,),
            )
            row = cur.fetchone()

        if not row:
            return None

        return RefreshSessionRecord(
            id=str(row["id"]),
            usuario_id=str(row["usuario_id"]),
            token_hash=str(row["token_hash"]),
            revogado=bool(row["revogado"]),
            expira_em=row["expira_em"],
            created_at=row.get("created_at"),
        )

    def revogar_todas_sessoes_usuario(
        self, usuario_id: str, revogado_em: datetime
    ) -> None:
        try:
            with self._conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute(
                    """
                    UPDATE refresh_token_sessions
                    SET revogado = TRUE, revogado_em = %s
                    WHERE usuario_id = %s AND revogado = FALSE
                    """,
                    (revogado_em, usuario_id),
                )
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

    def buscar_usuario_por_id(
        self, usuario_id: str
    ) -> UsuarioAtivoRecord | None:
        with self._conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                """
                SELECT id, role, ativo
                FROM usuarios
                WHERE id = %s
                LIMIT 1
                """,
                (usuario_id,),
            )
            row = cur.fetchone()

        if not row:
            return None

        return UsuarioAtivoRecord(
            id=str(row["id"]),
            role=str(row["role"]),
            ativo=bool(row["ativo"]),
        )

    def rotacionar_sessao(
        self,
        sessao_antiga_id: str,
        nova_sessao_id: str,
        usuario_id: str,
        novo_token_hash: str,
        expira_em: datetime,
        agora: datetime,
    ) -> None:
        try:
            with self._conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute(
                    """
                    UPDATE refresh_token_sessions
                    SET revogado = TRUE, revogado_em = %s, substituido_por_id = %s
                    WHERE id = %s
                    """,
                    (agora, nova_sessao_id, sessao_antiga_id),
                )
                cur.execute(
                    """
                    INSERT INTO refresh_token_sessions (
                        id, usuario_id, token_hash, revogado, expira_em, created_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (
                        nova_sessao_id,
                        usuario_id,
                        novo_token_hash,
                        False,
                        expira_em,
                        agora,
                    ),
                )
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise
