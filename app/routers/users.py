"""Gestion de usuarios con validacion estricta de password."""
from fastapi import APIRouter, Depends, HTTPException, Request

from app.auth import (
    hash_password, require_admin, revoke_all_user_tokens,
)
from app.db import (
    audit, count_users, create_user, delete_user, get_user,
    list_users_full, update_password, update_user,
)
from app.models import (
    ChangePasswordRequest, CreateUserRequest, UpdateUserRequest,
)

router = APIRouter()


@router.get("")
async def list_users(user: dict = Depends(require_admin)):
    return list_users_full()


@router.get("/count")
async def users_count(user: dict = Depends(require_admin)):
    return {"count": count_users()}


@router.post("")
async def create_new_user(
    req: CreateUserRequest,
    request: Request,
    user: dict = Depends(require_admin),
):
    if get_user(req.username):
        raise HTTPException(400, "Usuario ya existe")

    create_user(
        req.username,
        hash_password(req.password),
        is_admin=req.is_admin,
    )
    ip = request.client.host if request.client else "unknown"
    audit(user.get("sub"), "user_create", req.username, ip)
    return {"status": "created", "username": req.username}


@router.put("/{username}")
async def update_existing_user(
    username: str,
    req: UpdateUserRequest,
    request: Request,
    user: dict = Depends(require_admin),
):
    if not get_user(username):
        raise HTTPException(404, "Usuario no encontrado")

    if username == user.get("sub") and req.disabled is True:
        raise HTTPException(400, "No puedes deshabilitarte a ti mismo")

    # Proteger al ultimo admin
    if req.is_admin is False or req.disabled is True:
        admins = [
            u for u in list_users_full()
            if u["is_admin"] and not u["disabled"]
        ]
        if len(admins) <= 1 and any(a["username"] == username for a in admins):
            raise HTTPException(
                400, "No puedes deshabilitar al ultimo administrador"
            )

    ok = update_user(username, is_admin=req.is_admin, disabled=req.disabled)

    # Si se deshabilita al usuario, revocar todas sus sesiones
    if req.disabled is True:
        revoke_all_user_tokens(username)

    ip = request.client.host if request.client else "unknown"
    audit(user.get("sub"), "user_update", username, ip)
    return {"status": "updated" if ok else "no_change"}


@router.delete("/{username}")
async def delete_existing_user(
    username: str,
    request: Request,
    user: dict = Depends(require_admin),
):
    if username == user.get("sub"):
        raise HTTPException(400, "No puedes eliminarte a ti mismo")

    target = get_user(username)
    if not target:
        raise HTTPException(404, "Usuario no encontrado")

    # Proteger al ultimo admin
    if target.get("is_admin"):
        admins = [
            u for u in list_users_full()
            if u["is_admin"] and not u["disabled"]
        ]
        if len(admins) <= 1:
            raise HTTPException(
                400, "No puedes eliminar al ultimo administrador"
            )

    # Revocar sesiones antes de borrar
    revoke_all_user_tokens(username)

    if not delete_user(username):
        raise HTTPException(404, "Usuario no encontrado")

    ip = request.client.host if request.client else "unknown"
    audit(user.get("sub"), "user_delete", username, ip)
    return {"status": "deleted"}


@router.post("/{username}/password")
async def change_user_password(
    username: str,
    req: ChangePasswordRequest,
    request: Request,
    user: dict = Depends(require_admin),
):
    if not get_user(username):
        raise HTTPException(404, "Usuario no encontrado")

    update_password(username, hash_password(req.password))

    # Revocar sesiones del usuario afectado
    revoked = revoke_all_user_tokens(username)

    ip = request.client.host if request.client else "unknown"
    audit(
        user.get("sub"), "user_password_change", username, ip,
        f"revoked_sessions={revoked}",
    )
    return {"status": "password_updated", "revoked_sessions": revoked}