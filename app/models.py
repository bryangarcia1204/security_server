"""Modelos Pydantic estrictos con validacion de password."""
import ipaddress
import re
import time
from typing import Literal, Optional

from pydantic import (
    BaseModel, Field, constr, field_validator, model_validator,
)

from app.config import settings


# ══════════════════════════════════════════════════════════════════════
# BASE: validador de complejidad de payload
# ══════════════════════════════════════════════════════════════════════

class StrictPayload(BaseModel):
    """
    Rechaza estructuras profundas o masivas.
    Los modelos que hereden de esta clase obtienen validacion automatica.
    """
    model_config = {"extra": "forbid"}

    @model_validator(mode="before")
    @classmethod
    def reject_complex_structures(cls, data):
        if not isinstance(data, dict):
            raise ValueError("El payload debe ser un objeto JSON")

        def measure(obj, depth=0):
            if depth > settings.MAX_PAYLOAD_DEPTH:
                raise ValueError(
                    f"Profundidad maxima excedida ({settings.MAX_PAYLOAD_DEPTH})"
                )
            if isinstance(obj, dict):
                if len(obj) > settings.MAX_PAYLOAD_KEYS:
                    raise ValueError(
                        f"Demasiadas claves ({len(obj)} > {settings.MAX_PAYLOAD_KEYS})"
                    )
                return sum(measure(v, depth + 1) for v in obj.values()) + len(obj)
            if isinstance(obj, list):
                if len(obj) > settings.MAX_ARRAY_SIZE:
                    raise ValueError(
                        f"Array demasiado grande ({len(obj)} > {settings.MAX_ARRAY_SIZE})"
                    )
                return sum(measure(item, depth + 1) for item in obj)
            return 1

        total = measure(data)
        if total > settings.MAX_TOTAL_COMPLEXITY:
            raise ValueError(
                f"Complejidad total excedida ({total} > {settings.MAX_TOTAL_COMPLEXITY})"
            )
        return data


# ══════════════════════════════════════════════════════════════════════
# HELPERS DE VALIDACION
# ══════════════════════════════════════════════════════════════════════

def _validate_password(v: str) -> str:
    """Valida complejidad de password segun settings."""
    if len(v) < settings.PASSWORD_MIN_LENGTH:
        raise ValueError(
            f"Minimo {settings.PASSWORD_MIN_LENGTH} caracteres"
        )
    if settings.PASSWORD_REQUIRE_UPPER and not re.search(r"[A-Z]", v):
        raise ValueError("Debe contener al menos una mayuscula")
    if settings.PASSWORD_REQUIRE_LOWER and not re.search(r"[a-z]", v):
        raise ValueError("Debe contener al menos una minuscula")
    if settings.PASSWORD_REQUIRE_DIGIT and not re.search(r"\d", v):
        raise ValueError("Debe contener al menos un digito")
    if settings.PASSWORD_REQUIRE_SPECIAL and not re.search(
        r"[!@#$%^&*(),.?\":{}|<>\-_=+\[\]\\;'/`~]", v
    ):
        raise ValueError("Debe contener al menos un caracter especial")

    # Rechazar passwords comunes
    common = {
        "password", "admin", "12345678", "qwerty", "letmein",
        "welcome", "admin123", "password123", "123456789",
        "qwerty123", "admin1234", "changeme",
    }
    if v.lower() in common or v.lower().startswith("password"):
        raise ValueError("Password demasiado comun")

    return v


def _validate_username(v: str) -> str:
    """Valida formato de username."""
    if not re.match(r"^[a-zA-Z0-9._-]+$", v):
        raise ValueError(
            "Username solo puede contener letras, numeros, . _ -"
        )
    if v.lower() in ("admin", "root", "system", "administrator") and len(v) < 5:
        raise ValueError("Username reservado")
    return v


# ══════════════════════════════════════════════════════════════════════
# AUTH
# ══════════════════════════════════════════════════════════════════════

class LoginRequest(StrictPayload):
    username: constr(min_length=3, max_length=64, strip_whitespace=True)
    password: constr(min_length=8, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str = ""  # Vacio a proposito (va por cookie httpOnly)
    token_type: str = "bearer"
    expires_in: int


class RefreshRequest(BaseModel):
    refresh_token: str = ""


# ══════════════════════════════════════════════════════════════════════
# ADMIN
# ══════════════════════════════════════════════════════════════════════

class BlockIPRequest(StrictPayload):
    ip: constr(min_length=7, max_length=45)
    reason: Optional[constr(max_length=200)] = None
    duration_seconds: Optional[int] = Field(None, ge=60, le=86400 * 30)

    @field_validator("ip")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        try:
            ipaddress.ip_address(v)
        except ValueError:
            raise ValueError(f"IP invalida: {v}")
        return v


class WhitelistRequest(StrictPayload):
    ip: constr(min_length=7, max_length=45)
    reason: Optional[constr(max_length=200)] = None

    @field_validator("ip")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        try:
            ipaddress.ip_address(v)
        except ValueError:
            raise ValueError(f"IP invalida: {v}")
        return v


# ══════════════════════════════════════════════════════════════════════
# USERS
# ══════════════════════════════════════════════════════════════════════

class CreateUserRequest(StrictPayload):
    username: constr(min_length=3, max_length=64, strip_whitespace=True)
    password: constr(min_length=8, max_length=128)
    is_admin: bool = False

    @field_validator("username")
    @classmethod
    def check_username(cls, v: str) -> str:
        return _validate_username(v)

    @field_validator("password")
    @classmethod
    def check_password(cls, v: str) -> str:
        return _validate_password(v)


class UpdateUserRequest(StrictPayload):
    is_admin: Optional[bool] = None
    disabled: Optional[bool] = None


class ChangePasswordRequest(StrictPayload):
    password: constr(min_length=8, max_length=128)

    @field_validator("password")
    @classmethod
    def check_password(cls, v: str) -> str:
        return _validate_password(v)


# ══════════════════════════════════════════════════════════════════════
# CONFIG (runtime editable)
# ══════════════════════════════════════════════════════════════════════

class ConfigUpdateRequest(StrictPayload):
    """
    Configuracion editable en runtime.
    Solo se permiten las claves definidas en ALLOWED_DYNAMIC_KEYS.
    """
    rate_limit_requests: Optional[int] = Field(None, ge=10, le=100000)
    rate_limit_window: Optional[int] = Field(None, ge=10, le=86400)
    packet_filter_mode: Optional[Literal["log", "drop"]] = None
    packet_filter_sample_rate: Optional[int] = Field(None, ge=1, le=1000)
    deauth_enabled: Optional[bool] = None
    ransomware_enabled: Optional[bool] = None
    block_c2_enabled: Optional[bool] = None


# ══════════════════════════════════════════════════════════════════════
# RESPUESTAS
# ══════════════════════════════════════════════════════════════════════

class AlertResponse(BaseModel):
    id: Optional[int] = None
    type: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    source_ip: str
    destination_ip: Optional[str] = None
    description: str
    timestamp: float = Field(default_factory=time.time)
    action: Optional[str] = None
    metadata: dict = Field(default_factory=dict)


class StatsResponse(BaseModel):
    total_alerts: int
    blocked_ips: int
    packets_processed: int
    uptime_seconds: float
    platform: str
    threats_by_type: dict
    native_module_loaded: bool
    waf_enabled: bool
    xdp_enabled: bool
    wifi_monitor_running: bool
    ransomware_monitor_running: bool
    wifi_interface: Optional[str] = None
    packet_filter_mode: str = "log"
    total_users: int = 0
    monitor_running: bool = False
    deployment_mode: str = "auto"
    # Thresholds actuales (para el panel)
    deauth_threshold: int = 10
    deauth_window: int = 5
    ransomware_smb_threshold_mb: int = 50