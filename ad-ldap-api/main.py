from __future__ import annotations

import os
from datetime import datetime, timezone, timedelta
from typing import Optional, List, Dict, Any

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel
from ldap3 import Server, Connection, ALL, SUBTREE, Tls
import ssl

load_dotenv()

app = FastAPI(title="AD LDAP API", version="1.0.0")


# ---------------------------
# Config
# ---------------------------
AD_SERVER = os.getenv("AD_SERVER", "")
AD_USE_SSL = os.getenv("AD_USE_SSL", "false").lower() == "true"
AD_USER = os.getenv("AD_USER", "")
AD_PASSWORD = os.getenv("AD_PASSWORD", "")
AD_BASE_DN = os.getenv("AD_BASE_DN", "")
AD_USERS_OU_DN = os.getenv("AD_USERS_OU_DN")  # optional

if not AD_SERVER or not AD_USER or not AD_PASSWORD or not AD_BASE_DN:
    # Não derrubo a app, mas aviso: endpoints vão falhar se não configurar.
    pass


# ---------------------------
# Helpers
# ---------------------------
def _get_search_base() -> str:
    return AD_USERS_OU_DN if AD_USERS_OU_DN else AD_BASE_DN


def _filetime_to_dt(filetime: Any) -> Optional[datetime]:
    """
    Converte Windows FILETIME (100ns desde 1601-01-01) em datetime UTC.
    AD costuma retornar lastLogonTimestamp, pwdLastSet etc. como int/str.
    """
    if filetime in (None, "", 0, "0"):
        return None
    try:
        ft = int(filetime)
        # 116444736000000000 = diferença entre 1601-01-01 e 1970-01-01 em 100ns
        unix_100ns = ft - 116444736000000000
        seconds = unix_100ns / 10_000_000
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    except Exception:
        return None


def _dt_to_iso_br(dt: Optional[datetime]) -> Optional[str]:
    if not dt:
        return None
    # converte para horário local (-03:00) só para exibição (ajuste se quiser)
    br_tz = timezone(timedelta(hours=-3))
    return dt.astimezone(br_tz).strftime("%Y-%m-%d %H:%M:%S %z")


def _is_disabled(user_account_control: Optional[int]) -> Optional[bool]:
    if user_account_control is None:
        return None
    # UF_ACCOUNTDISABLE = 0x0002
    return (int(user_account_control) & 2) == 2


def _is_locked(lockout_time: Any) -> Optional[bool]:
    # lockoutTime = 0 quando não está bloqueado
    if lockout_time is None:
        return None
    try:
        return int(lockout_time) != 0
    except Exception:
        return None


def _connect() -> Connection:
    """
    Abre conexão LDAP com o AD.
    Para LDAPS com validação de certificado, configure TLS adequadamente.
    """
    if AD_USE_SSL:
        # Se você tiver CA confiável, deixe ssl.CERT_REQUIRED e configure ca_certs_file.
        tls = Tls(validate=ssl.CERT_NONE, version=ssl.PROTOCOL_TLSv1_2)
        server = Server(AD_SERVER, use_ssl=True, get_info=ALL, tls=tls)
    else:
        server = Server(AD_SERVER, use_ssl=False, get_info=ALL)

    conn = Connection(
        server,
        user=AD_USER,
        password=AD_PASSWORD,
        auto_bind=True,
        receive_timeout=10,
    )
    return conn


def _safe_first(entry, attr: str):
    if not entry:
        return None
    if attr not in entry:
        return None
    val = entry[attr].value
    return val


def _build_user_payload(entry) -> Dict[str, Any]:
    uac = _safe_first(entry, "userAccountControl")
    lockout_time = _safe_first(entry, "lockoutTime")
    last_logon_ts = _safe_first(entry, "lastLogonTimestamp")
    pwd_last_set = _safe_first(entry, "pwdLastSet")

    last_logon_dt = _filetime_to_dt(last_logon_ts)
    pwd_last_set_dt = _filetime_to_dt(pwd_last_set)

    return {
        "dn": entry.entry_dn,
        "login": _safe_first(entry, "sAMAccountName"),
        "nome": _safe_first(entry, "displayName") or _safe_first(entry, "cn"),
        "email": _safe_first(entry, "mail"),
        "ativo": None if uac is None else (not _is_disabled(uac)),
        "desabilitado": _is_disabled(uac),
        "bloqueado": _is_locked(lockout_time),
        "ultimoLogon": _dt_to_iso_br(last_logon_dt),
        "senhaUltimaAlteracao": _dt_to_iso_br(pwd_last_set_dt),
        "departamento": _safe_first(entry, "department"),
        "titulo": _safe_first(entry, "title"),
    }


# ---------------------------
# Models
# ---------------------------
class UserResponse(BaseModel):
    dn: str
    login: Optional[str] = None
    nome: Optional[str] = None
    email: Optional[str] = None
    ativo: Optional[bool] = None
    desabilitado: Optional[bool] = None
    bloqueado: Optional[bool] = None
    ultimoLogon: Optional[str] = None
    senhaUltimaAlteracao: Optional[str] = None
    departamento: Optional[str] = None
    titulo: Optional[str] = None


class GroupsResponse(BaseModel):
    login: str
    grupos: List[str]


class InactiveUsersResponse(BaseModel):
    dias: int
    quantidade: int
    usuarios: List[UserResponse]


# ---------------------------
# Endpoints
# ---------------------------
@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/ad/usuario", response_model=UserResponse)
def get_user(
    login: Optional[str] = Query(default=None, description="sAMAccountName"),
    email: Optional[str] = Query(default=None, description="mail"),
):
    if not login and not email:
        raise HTTPException(status_code=400, detail="Informe login ou email.")

    search_base = _get_search_base()

    # Filtro LDAP: procura por sAMAccountName ou mail
    if login:
        flt = f"(&(objectClass=user)(sAMAccountName={login}))"
    else:
        flt = f"(&(objectClass=user)(mail={email}))"

    attrs = [
        "cn", "displayName", "mail", "sAMAccountName",
        "userAccountControl", "lockoutTime",
        "lastLogonTimestamp", "pwdLastSet",
        "department", "title",
    ]

    try:
        conn = _connect()
        conn.search(search_base, flt, search_scope=SUBTREE, attributes=attrs)
        if not conn.entries:
            raise HTTPException(status_code=404, detail="Usuário não encontrado.")
        entry = conn.entries[0]
        return _build_user_payload(entry)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Erro ao consultar AD: {e}")


@app.get("/ad/usuario/grupos", response_model=GroupsResponse)
def get_user_groups(login: str = Query(..., description="sAMAccountName")):
    search_base = _get_search_base()
    flt = f"(&(objectClass=user)(sAMAccountName={login}))"
    attrs = ["memberOf", "sAMAccountName"]

    try:
        conn = _connect()
        conn.search(search_base, flt, search_scope=SUBTREE, attributes=attrs)
        if not conn.entries:
            raise HTTPException(status_code=404, detail="Usuário não encontrado.")

        entry = conn.entries[0]
        member_of = entry["memberOf"].values if "memberOf" in entry else []
        # memberOf vem como DNs. Vamos pegar o CN=...
        grupos = []
        for dn in member_of:
            # exemplo: CN=VPN-Users,OU=Grupos,DC=...
            cn_part = dn.split(",")[0]
            if cn_part.upper().startswith("CN="):
                grupos.append(cn_part[3:])
            else:
                grupos.append(dn)

        return {"login": login, "grupos": sorted(grupos)}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Erro ao consultar grupos no AD: {e}")


@app.get("/ad/usuarios-inativos", response_model=InactiveUsersResponse)
def get_inactive_users(
    dias: int = Query(90, ge=1, le=3650, description="Inatividade em dias (baseado em lastLogonTimestamp)"),
    limit: int = Query(50, ge=1, le=500, description="Limite de retorno"),
):
    """
    Lista usuários cujo lastLogonTimestamp é menor/igual a (agora - dias).
    Observação: lastLogonTimestamp NÃO é exato em tempo real; é replicado e pode ter atraso.
    """
    search_base = _get_search_base()

    # Calcula o FILETIME de (agora - dias)
    cutoff = datetime.now(tz=timezone.utc) - timedelta(days=dias)
    cutoff_unix = int(cutoff.timestamp())
    cutoff_filetime = cutoff_unix * 10_000_000 + 116444736000000000

    # Filtra usuários "pessoa" (objectCategory=person) e que tenham lastLogonTimestamp antigo.
    # Também ignora contas desabilitadas? (opcional) — aqui vou retornar todas e você filtra no bot se quiser.
    flt = f"(&(objectCategory=person)(objectClass=user)(lastLogonTimestamp<={cutoff_filetime}))"

    attrs = [
        "cn", "displayName", "mail", "sAMAccountName",
        "userAccountControl", "lockoutTime",
        "lastLogonTimestamp", "pwdLastSet",
        "department", "title",
    ]

    try:
        conn = _connect()
        conn.search(search_base, flt, search_scope=SUBTREE, attributes=attrs, size_limit=limit)

        users = []
        for entry in conn.entries:
            users.append(_build_user_payload(entry))

        return {
            "dias": dias,
            "quantidade": len(users),
            "usuarios": users,
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Erro ao consultar inativos no AD: {e}")
