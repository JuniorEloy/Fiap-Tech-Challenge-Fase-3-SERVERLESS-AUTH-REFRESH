import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import jwt
import pytest
from uuid6 import uuid7

import handler as handler_mod

JWT_SECRET_TESTE = "segredo-super-seguro-para-testes-unitarios-hs256"
TOKEN_REFRESH_VALIDO = "refresh_token_bruto_valido_1234567890"


@pytest.fixture(autouse=True)
def resetar_estado_global():
    """Garante isolamento total entre testes limpando os caches globais da Lambda."""
    handler_mod._config_provider.reset_cache()
    handler_mod._conn_manager.reset_connection()
    yield
    handler_mod._config_provider.reset_cache()
    handler_mod._conn_manager.reset_connection()


@pytest.fixture
def sessao_ativa():
    agora = datetime.now(timezone.utc)
    return {
        "id": str(uuid7()),
        "usuario_id": str(uuid7()),
        "token_hash": hashlib.sha256(TOKEN_REFRESH_VALIDO.encode()).hexdigest(),
        "revogado": False,
        "expira_em": agora + timedelta(hours=8),
        "created_at": agora - timedelta(minutes=5),
    }


@pytest.fixture
def usuario_ativo(sessao_ativa):
    return {
        "id": sessao_ativa["usuario_id"],
        "role": "GERENTE",
        "ativo": True,
    }


@pytest.fixture
def mock_infra(sessao_ativa, usuario_ativo):
    """Simula SSM Parameter Store, Secrets Manager e conexão PostgreSQL (psycopg2)."""
    ssm_mock = MagicMock()
    ssm_mock.get_parameters.return_value = {
        "Parameters": [
            {"Name": "/mecanicar/database/host", "Value": "localhost"},
            {"Name": "/mecanicar/database/port", "Value": "5432"},
            {"Name": "/mecanicar/database/name", "Value": "mecanicar"},
            {"Name": "/mecanicar/database/user", "Value": "postgres"},
            {"Name": "/mecanicar/jwt/secret_key", "Value": JWT_SECRET_TESTE},
        ]
    }

    secrets_mock = MagicMock()
    secrets_mock.get_secret_value.return_value = {"SecretString": "senha-rds-teste"}

    cursor_mock = MagicMock()
    cursor_mock.fetchone.side_effect = [sessao_ativa, usuario_ativo]

    conn_mock = MagicMock()
    conn_mock.closed = 0
    conn_mock.cursor.return_value.__enter__.return_value = cursor_mock

    with (
        patch.object(handler_mod._config_provider, "_ssm", ssm_mock),
        patch.object(handler_mod._config_provider, "_secrets", secrets_mock),
        patch("repository.psycopg2.connect", return_value=conn_mock) as connect_mock,
    ):
        yield {
            "ssm": ssm_mock,
            "secrets": secrets_mock,
            "connect": connect_mock,
            "conn": conn_mock,
            "cursor": cursor_mock,
            "sessao": sessao_ativa,
            "usuario": usuario_ativo,
        }


# =============================================================================
# 🎯 TESTES DE SUCESSO (200 OK - RTR)
# =============================================================================


def test_refresh_com_cookie_valido_deve_rotacionar_tokens(mock_infra):
    """
    Cenário: Cliente envia cookie refresh_token válido no formato HTTP API v2.
    Resultado esperado:
    1. Status 200 OK com novo access_token JWT válido (HS256, iss, aud, jti UUIDv7).
    2. Novo cookie refresh_token diferente do anterior com HttpOnly, Secure, SameSite=Lax.
    3. Sessão antiga marcada como revogada com substituido_por_id e nova sessão salva no banco.
    """
    evento = {"cookies": [f"refresh_token={TOKEN_REFRESH_VALIDO}"]}

    resposta = handler_mod.handler(evento, None)

    assert resposta["statusCode"] == 200
    assert resposta["headers"]["Content-Type"] == "application/json"

    body = json.loads(resposta["body"])
    assert "access_token" in body
    assert body["token_type"] == "bearer"
    assert body["expires_in_seconds"] == 900

    payload_jwt = jwt.decode(
        body["access_token"],
        JWT_SECRET_TESTE,
        algorithms=["HS256"],
        audience="oficina-web",
        issuer="oficina-api",
    )
    assert payload_jwt["sub"] == mock_infra["usuario"]["id"]
    assert payload_jwt["role"] == "GERENTE"
    assert payload_jwt["type"] == "access"
    assert uuid.UUID(payload_jwt["jti"]).version == 7

    cookies = resposta.get("cookies", [])
    assert len(cookies) == 1
    novo_cookie = cookies[0]
    assert novo_cookie.startswith("refresh_token=")
    assert "httponly" in novo_cookie.lower()
    assert "secure" in novo_cookie.lower()
    assert "samesite=lax" in novo_cookie.lower()
    assert "max-age=28800" in novo_cookie.lower()
    assert "path=/auth/refresh" in novo_cookie.lower()

    novo_token_bruto = novo_cookie.split(";")[0].split("=", 1)[1]
    assert novo_token_bruto != TOKEN_REFRESH_VALIDO
    novo_hash_esperado = hashlib.sha256(novo_token_bruto.encode()).hexdigest()

    cursor = mock_infra["cursor"]
    # 1: SELECT sessao, 2: SELECT usuario, 3: UPDATE sessao antiga, 4: INSERT nova sessao
    assert cursor.execute.call_count == 4

    sql_update, params_update = cursor.execute.call_args_list[2][0]
    assert "UPDATE refresh_token_sessions" in sql_update
    assert params_update[2] == mock_infra["sessao"]["id"]

    sql_insert, params_insert = cursor.execute.call_args_list[3][0]
    assert "INSERT INTO refresh_token_sessions" in sql_insert
    nova_sessao_id, usuario_id, token_hash, revogado, expira_em, created_at = (
        params_insert
    )
    assert uuid.UUID(nova_sessao_id).version == 7
    assert usuario_id == mock_infra["usuario"]["id"]
    assert token_hash == novo_hash_esperado
    assert revogado is False
    assert expira_em - created_at == timedelta(hours=8)
    assert params_update[1] == nova_sessao_id

    mock_infra["conn"].commit.assert_called_once()


def test_refresh_com_cookie_via_header_deve_funcionar(mock_infra):
    """Garante fallback para leitura do cookie no header HTTP `Cookie`."""
    evento = {
        "headers": {
            "Cookie": f"outro=123; refresh_token={TOKEN_REFRESH_VALIDO}; tema=escuro"
        }
    }

    resposta = handler_mod.handler(evento, None)

    assert resposta["statusCode"] == 200
    assert "access_token" in json.loads(resposta["body"])


# =============================================================================
# 🔒 TESTES DE SEGURANÇA, EXPIRAÇÃO E DETECÇÃO DE REUSO (401)
# =============================================================================


@pytest.mark.parametrize(
    "evento",
    [
        {},
        {"cookies": []},
        {"cookies": ["outro_cookie=abc"]},
        {"cookies": ["refresh_token=   "]},
        {"headers": {"cookie": "outro=123"}},
    ],
)
def test_refresh_sem_cookie_deve_retornar_401(mock_infra, evento):
    """Sem cookie refresh_token, deve retornar 401 antes mesmo de consultar SSM/RDS."""
    resposta = handler_mod.handler(evento, None)

    assert resposta["statusCode"] == 401
    assert resposta["headers"]["WWW-Authenticate"] == "Bearer"
    assert (
        json.loads(resposta["body"])["detail"]
        == "Cookie de Refresh Token não fornecido."
    )
    mock_infra["connect"].assert_not_called()


def test_refresh_com_token_inexistente_deve_retornar_401(mock_infra):
    mock_infra["cursor"].fetchone.side_effect = [None]

    resposta = handler_mod.handler(
        {"cookies": ["refresh_token=token_invalido"]}, None
    )

    assert resposta["statusCode"] == 401
    assert (
        "Sessão de refresh inválida, expirada ou revogada."
        in json.loads(resposta["body"])["detail"]
    )
    mock_infra["conn"].commit.assert_not_called()


def test_refresh_com_token_expirado_deve_retornar_401(mock_infra, sessao_ativa):
    sessao_expirada = {
        **sessao_ativa,
        "expira_em": datetime.now(timezone.utc) - timedelta(hours=1),
    }
    mock_infra["cursor"].fetchone.side_effect = [sessao_expirada]

    resposta = handler_mod.handler(
        {"cookies": [f"refresh_token={TOKEN_REFRESH_VALIDO}"]}, None
    )

    assert resposta["statusCode"] == 401
    assert (
        json.loads(resposta["body"])["detail"]
        == "Sessão de refresh inválida, expirada ou revogada."
    )
    mock_infra["conn"].commit.assert_not_called()


def test_reuso_token_revogado_fora_janela_de_graca_deve_revogar_todas_sessoes(
    mock_infra, sessao_ativa
):
    sessao_comprometida = {
        **sessao_ativa,
        "revogado": True,
        "created_at": datetime.now(timezone.utc) - timedelta(seconds=15),
    }
    mock_infra["cursor"].fetchone.side_effect = [sessao_comprometida]

    resposta = handler_mod.handler(
        {"cookies": [f"refresh_token={TOKEN_REFRESH_VALIDO}"]}, None
    )

    assert resposta["statusCode"] == 401
    detail = json.loads(resposta["body"])["detail"].lower()
    assert "reuso" in detail or "violação" in detail

    sql_revogar = mock_infra["cursor"].execute.call_args_list[1][0][0]
    assert "UPDATE refresh_token_sessions" in sql_revogar
    assert "WHERE usuario_id = %s AND revogado = FALSE" in sql_revogar
    mock_infra["conn"].commit.assert_called_once()


def test_reuso_token_revogado_dentro_janela_de_graca_nao_revoga_sessoes(
    mock_infra, sessao_ativa
):
    sessao_recente = {
        **sessao_ativa,
        "revogado": True,
        "created_at": datetime.now(timezone.utc) - timedelta(seconds=5),
    }
    mock_infra["cursor"].fetchone.side_effect = [sessao_recente]

    resposta = handler_mod.handler(
        {"cookies": [f"refresh_token={TOKEN_REFRESH_VALIDO}"]}, None
    )

    assert resposta["statusCode"] == 401
    assert (
        json.loads(resposta["body"])["detail"]
        == "Sessão de refresh inválida, expirada ou revogada."
    )
    assert mock_infra["cursor"].execute.call_count == 1
    mock_infra["conn"].commit.assert_not_called()


@pytest.mark.parametrize(
    "usuario_db",
    [
        None,
        {"id": str(uuid7()), "role": "GERENTE", "ativo": False},
    ],
)
def test_refresh_usuario_inativo_ou_inexistente_deve_retornar_401(
    mock_infra, sessao_ativa, usuario_db
):
    mock_infra["cursor"].fetchone.side_effect = [sessao_ativa, usuario_db]

    resposta = handler_mod.handler(
        {"cookies": [f"refresh_token={TOKEN_REFRESH_VALIDO}"]}, None
    )

    assert resposta["statusCode"] == 401
    assert (
        json.loads(resposta["body"])["detail"]
        == "Operador inativo ou não cadastrado no sistema."
    )
    mock_infra["conn"].commit.assert_not_called()


# =============================================================================
# ⚡ TESTES DE CACHE QUENTE E RECONEXÃO
# =============================================================================


def test_invocacao_quente_deve_reutilizar_cache_ssm_secrets_e_conexao(
    mock_infra, sessao_ativa, usuario_ativo
):
    mock_infra["cursor"].fetchone.side_effect = [
        sessao_ativa,
        usuario_ativo,
        sessao_ativa,
        usuario_ativo,
    ]
    evento = {"cookies": [f"refresh_token={TOKEN_REFRESH_VALIDO}"]}

    r1 = handler_mod.handler(evento, None)
    r2 = handler_mod.handler(evento, None)

    assert r1["statusCode"] == 200
    assert r2["statusCode"] == 200
    mock_infra["ssm"].get_parameters.assert_called_once()
    mock_infra["secrets"].get_secret_value.assert_called_once()
    mock_infra["connect"].assert_called_once()


def test_conexao_fechada_deve_abrir_nova_conexao_com_rds(
    mock_infra, sessao_ativa, usuario_ativo
):
    mock_infra["cursor"].fetchone.side_effect = [
        sessao_ativa,
        usuario_ativo,
        sessao_ativa,
        usuario_ativo,
    ]
    evento = {"cookies": [f"refresh_token={TOKEN_REFRESH_VALIDO}"]}

    handler_mod.handler(evento, None)
    mock_infra["conn"].closed = 1
    handler_mod.handler(evento, None)

    assert mock_infra["connect"].call_count == 2
