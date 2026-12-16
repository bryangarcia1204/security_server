"""Autenticacion JWT + bcrypt nativo + refresh tokens persistentes + SQLite.

NOTA: Usamos bcrypt directamente, NO passlib.
passlib 1.7.4 es incompatible con bcrypt >= 4.1 (problema de padding bits).
"""
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Optional

import bcrypt
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt

from app.config import settings
from app.db import (
    get_user, is_refresh_token_valid, register_user_login,
    revoke_all_user_tokens as db_revoke_all, revoke_refresh_token,
    save_refresh_token, update_password,
)

bearer_scheme = HTTPBearer(auto_error=False)

# Hash dummy para constant-time cuando el usuario no existe.
# Es un hash bcrypt valido de una password aleatoria, generado una vez.
_DUMMY_HASH = b"$2b$12$C6UzMDM.H6dfI/f/IKcEeO7ZBcEuxlrJXH/3L/2gZ3zVxH2wvH0yK"


# ══════════════════════════════════════════════════════════════════════
# PASSWORD (bcrypt nativo)
# ══════════════════════════════════════════════════════════════════════

def hash_password(password: str) -> str:
    """
    Hashea una password con bcrypt.
    bcrypt tiene un limite de 72 bytes, pero como validamos
    longitud maxima 128, truncamos a 72 para no romper.
    """
    pwd_bytes = password.encode("utf-8")[:72]
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(pwd_bytes, salt)
    return hashed.decode("utf-8")


def verify_password(plain: str, hashed: str) -> bool:
    """
    Verifica una password contra un hash bcrypt.
    Retorna False ante cualquier error (hash malformado, etc.).
    """
    try:
        pwd_bytes = plain.encode("utf-8")[:72]
        hash_bytes = hashed.encode("utf-8") if isinstance(hashed, str) else hashed
        return bcrypt.checkpw(pwd_bytes, hash_bytes)
    except (ValueError, TypeError):
        return False


def needs_rehash(hashed: str) -> bool:
    """
    Detecta si un hash fue generado con un cost factor menor al actual.
    Util para migrar hashes viejos cuando subimos el rounds.
    """
    try:
        hash_bytes = hashed.encode("utf-8") if isinstance(hashed, str) else hashed
        # Extraer el cost: formato $2b$<cost>$...
        parts = hash_bytes.decode("utf-8", errors="ignore").split("$")
        if len(parts) >= 3:
            cost = int(parts[2])
            return cost < 12
    except Exception:
        pass
    return False


def validate_password_strength(password: str) -> Optional[str]:
    """
    Retorna None si es valida, o mensaje de error.
    Los requisitos se leen de settings (config/settings.json).
    """
    if len(password) < settings.PASSWORD_MIN_LENGTH:
        return f"Minimo {settings.PASSWORD_MIN_LENGTH} caracteres"
    if settings.PASSWORD_REQUIRE_UPPER and not re.search(r"[A-Z]", password):
        return "Debe contener al menos una mayuscula"
    if settings.PASSWORD_REQUIRE_LOWER and not re.search(r"[a-z]", password):
        return "Debe contener al menos una minuscula"
    if settings.PASSWORD_REQUIRE_DIGIT and not re.search(r"\d", password):
        return "Debe contener al menos un digito"
    if settings.PASSWORD_REQUIRE_SPECIAL and not re.search(
        r"[!@#$%^&*(),.?\":{}|<>\-_=+\[\]\\;'/`~]", password
    ):
        return "Debe contener al menos un caracter especial"
    return None


# ══════════════════════════════════════════════════════════════════════
# JWT
# ══════════════════════════════════════════════════════════════════════

def create_access_token(subject: str, extra: dict = None) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": subject,
        "iat": now,
        "exp": now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES),
        "type": "access",
        **(extra or {}),
    }
    return jwt.encode(
        payload, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM
    )


def create_refresh_token(subject: str) -> str:
    """
    Crea un refresh token y lo persiste en DB.
    Retorna el token JWT.
    """
    now = datetime.now(timezone.utc)
    jti = f"{subject}-{int(time.time() * 1000)}-{id(now)}"
    exp_ts = (now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)).timestamp()

    payload = {
        "sub": subject,
        "iat": now,
        "exp": datetime.fromtimestamp(exp_ts, tz=timezone.utc),
        "type": "refresh",
        "jti": jti,
    }
    token = jwt.encode(
        payload, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM
    )

    save_refresh_token(jti, subject, exp_ts)

    return token


def decode_token(token: str, expected_type: str = "access") -> dict:
    """
    Decodifica y valida un token JWT.
    Para refresh tokens, tambien verifica que el jti siga activo en DB.
    """
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET,
            algorithms=[settings.JWT_ALGORITHM],
        )
    except JWTError as e:
        raise HTTPException(status_code=401, detail=f"Token invalido: {e}")

    if payload.get("type") != expected_type:
        raise HTTPException(status_code=401, detail="Tipo de token incorrecto")

    if expected_type == "refresh":
        jti = payload.get("jti")
        if not jti:
            raise HTTPException(status_code=401, detail="Token sin jti")
        if not is_refresh_token_valid(jti):
            raise HTTPException(
                status_code=401, detail="Token revocado o expirado"
            )

    return payload


def revoke_all_user_tokens(username: str) -> int:
    """Revoca TODOS los refresh tokens del usuario (persistente)."""
    return db_revoke_all(username)


# ══════════════════════════════════════════════════════════════════════
# CHECK CREDENTIALS (constant-time)
# ══════════════════════════════════════════════════════════════════════

def check_credentials(username: str, password: str) -> Optional[dict]:
    """
    Constant-time:
    - Si el usuario no existe, hace un verify contra un dummy hash.
    - Si existe pero esta disabled, hace verify normal y retorna None.
    - NUNCA distingue entre "usuario no existe" y "password mala".

    Retorna el user dict si todo OK, o None.
    """
    user = get_user(username)

    if not user:
        # Consumir tiempo similar a un hash real
        verify_password(password, _DUMMY_HASH.decode("utf-8"))
        return None

    ok = verify_password(password, user["password_hash"])
    if not ok:
        return None

    if user.get("disabled"):
        return None

    # Rehash si el hash es obsoleto
    if needs_rehash(user["password_hash"]):
        try:
            update_password(username, hash_password(password))
        except Exception:
            pass

    try:
        register_user_login(username)
    except Exception:
        pass

    return user


# ══════════════════════════════════════════════════════════════════════
# DEPENDENCIAS FASTAPI
# ══════════════════════════════════════════════════════════════════════

def _extract_token(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials],
) -> Optional[str]:
    if credentials and credentials.credentials:
        return credentials.credentials
    return request.cookies.get("access_token")


async def require_admin(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
) -> dict:
    token = _extract_token(request, credentials)
    if not token:
        raise HTTPException(status_code=401, detail="Token requerido")

    payload = decode_token(token, "access")
    user = get_user(payload.get("sub"))
    if not user or not user.get("is_admin"):
        raise HTTPException(status_code=403, detail="Acceso denegado")
    if user.get("disabled"):
        raise HTTPException(status_code=403, detail="Usuario deshabilitado")

    return payload