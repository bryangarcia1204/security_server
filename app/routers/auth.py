"""Autenticacion: login, refresh, logout, logout-all."""
from fastapi import APIRouter, HTTPException, Request, Response

from app.auth import (
    check_credentials, create_access_token, create_refresh_token,
    decode_token, revoke_all_user_tokens, validate_password_strength,
)
from app.config import settings
from app.db import audit, revoke_refresh_token
from app.middleware.rate_limiter import brute_force
from app.models import LoginRequest, RefreshRequest, TokenResponse

router = APIRouter()


def _set_auth_cookies(response: Response, access: str, refresh: str):
    """Setea las cookies httpOnly con SameSite=Strict."""
    secure = settings.HTTPS
    response.set_cookie(
        key="access_token",
        value=access,
        httponly=True,
        samesite="strict",
        secure=secure,
        max_age=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        path="/",
    )
    response.set_cookie(
        key="refresh_token",
        value=refresh,
        httponly=True,
        samesite="strict",
        secure=secure,
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400,
        path="/api/auth",
    )


@router.post("/login", response_model=TokenResponse)
async def login(req: LoginRequest, request: Request, response: Response):
    client_ip = request.client.host if request.client else "unknown"

    # Rate limit por IP + usuario
    blocked, retry_after = brute_force.check(client_ip, req.username)
    if blocked:
        audit(req.username, "login_blocked", req.username, client_ip,
              f"retry_after={retry_after}")
        raise HTTPException(
            status_code=429,
            detail=f"Demasiados intentos. Espere {retry_after}s",
            headers={"Retry-After": str(retry_after)},
        )

    user = check_credentials(req.username, req.password)
    if not user:
        delay = brute_force.register_failure(client_ip, req.username)
        audit(req.username, "login_failed", req.username, client_ip,
              f"delay={delay}")
        raise HTTPException(
            status_code=401,
            detail="Credenciales invalidas",
            headers={"WWW-Authenticate": "Bearer"},
        )

    brute_force.register_success(client_ip, req.username)
    access = create_access_token(req.username)
    refresh = create_refresh_token(req.username)

    _set_auth_cookies(response, access, refresh)

    audit(req.username, "login_success", req.username, client_ip)

    # IMPORTANTE: el refresh_token NO se devuelve en el body.
    # Solo va por cookie httpOnly. Asi JS nunca puede leerlo.
    return TokenResponse(
        access_token=access,
        refresh_token="",  # Vacio a proposito
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


@router.post("/refresh", response_model=TokenResponse)
async def refresh(req: RefreshRequest, request: Request, response: Response):
    # Leer el refresh token de la cookie httpOnly (preferido)
    # o del body (compatibilidad con clientes que no soportan cookies)
    token = request.cookies.get("refresh_token") or req.refresh_token

    if not token:
        raise HTTPException(status_code=401, detail="Refresh token requerido")

    payload = decode_token(token, "refresh")

    # Rotar: revocar el actual, emitir uno nuevo
    jti = payload.get("jti")
    if jti:
        revoke_refresh_token(jti)

    new_access = create_access_token(payload["sub"])
    new_refresh = create_refresh_token(payload["sub"])

    _set_auth_cookies(response, new_access, new_refresh)

    return TokenResponse(
        access_token=new_access,
        refresh_token="",
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


@router.post("/logout")
async def logout(request: Request, response: Response):
    client_ip = request.client.host if request.client else "unknown"

    # Revocar el refresh token actual (leido de cookie)
    refresh_cookie = request.cookies.get("refresh_token")
    if refresh_cookie:
        try:
            payload = decode_token(refresh_cookie, "refresh")
            jti = payload.get("jti")
            if jti:
                revoke_refresh_token(jti)
            audit(payload["sub"], "logout", payload["sub"], client_ip)
        except Exception:
            pass

    response.delete_cookie("access_token", path="/")
    response.delete_cookie("refresh_token", path="/api/auth")
    return {"status": "logged_out"}


@router.post("/logout-all")
async def logout_all(request: Request, response: Response):
    """
    Revoca TODOS los refresh tokens del usuario (todas las sesiones).
    Requiere estar autenticado.
    """
    from app.auth import require_admin
    from fastapi import Depends

    # Verificar manualmente el token actual
    token = request.cookies.get("access_token")
    if not token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:]

    if not token:
        raise HTTPException(status_code=401, detail="Token requerido")

    payload = decode_token(token, "access")
    username = payload["sub"]
    client_ip = request.client.host if request.client else "unknown"

    count = revoke_all_user_tokens(username)
    audit(username, "logout_all", username, client_ip, f"revoked={count}")

    response.delete_cookie("access_token", path="/")
    response.delete_cookie("refresh_token", path="/api/auth")
    return {"status": "all_sessions_revoked", "revoked_count": count}


@router.get("/me")
async def me(request: Request):
    token = request.cookies.get("access_token")
    if not token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:]
    if not token:
        raise HTTPException(status_code=401, detail="No autenticado")

    payload = decode_token(token, "access")
    return {
        "username": payload["sub"],
        "expires_at": payload.get("exp"),
    }