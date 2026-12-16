"""Capa de persistencia con SQLAlchemy.

Soporta SQLite (actual) y PostgreSQL (futuro) sin cambios de codigo.
Configura DATABASE_URL en .env para cambiar de backend.

Ejemplos:
  SQLite:      sqlite:///security.db
  PostgreSQL:  postgresql+psycopg2://user:pass@localhost:5432/security
"""
import ipaddress
import json
import logging
import time
from contextlib import contextmanager
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    JSON, Boolean, Float, Integer, String, Text,
    create_engine, func, select,
)
from sqlalchemy.orm import (
    DeclarativeBase, Mapped, Session, mapped_column, sessionmaker,
)
from sqlalchemy.pool import StaticPool

from app.config import settings

logger = logging.getLogger(__name__)


# ══════════════════════════════════════════════════════════════════════
# CONFIGURACION DE LA BASE DE DATOS
# ══════════════════════════════════════════════════════════════════════

def _build_database_url() -> str:
    url = getattr(settings, "DATABASE_URL", None)
    if url:
        return url
    db_path = settings.BASE_DIR / settings.SQLITE_PATH
    return f"sqlite:///{db_path}"


DATABASE_URL = _build_database_url()
IS_SQLITE = DATABASE_URL.startswith("sqlite")


def _engine_kwargs() -> dict:
    if IS_SQLITE:
        return {
            "echo": False,
            "future": True,
            "connect_args": {
                "check_same_thread": False,
                "timeout": 15,
            },
            "poolclass": StaticPool,
        }
    return {
        "echo": False,
        "future": True,
        "pool_size": 10,
        "max_overflow": 20,
        "pool_pre_ping": True,
        "pool_recycle": 3600,
    }


engine = create_engine(DATABASE_URL, **_engine_kwargs())
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False, future=True)


@contextmanager
def get_session() -> Session:
    session = SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


# ══════════════════════════════════════════════════════════════════════
# MODELOS
# ══════════════════════════════════════════════════════════════════════

class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    username: Mapped[str] = mapped_column(String(64), primary_key=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[float] = mapped_column(Float, default=time.time, nullable=False)
    last_login: Mapped[Optional[float]] = mapped_column(Float)
    login_count: Mapped[int] = mapped_column(Integer, default=0)
    disabled: Mapped[bool] = mapped_column(Boolean, default=False)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "username": self.username,
            "is_admin": bool(self.is_admin),
            "created_at": self.created_at,
            "last_login": self.last_login,
            "login_count": self.login_count,
            "disabled": bool(self.disabled),
        }


class RefreshToken(Base):
    """
    Refresh tokens persistentes.
    Sustituye a `_refresh_tokens` y `_revoked_tokens` en memoria.
    """
    __tablename__ = "refresh_tokens"

    jti: Mapped[str] = mapped_column(String(64), primary_key=True)
    username: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    expires_at: Mapped[float] = mapped_column(Float, nullable=False, index=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    created_at: Mapped[float] = mapped_column(Float, default=time.time, nullable=False)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "jti": self.jti,
            "username": self.username,
            "expires_at": self.expires_at,
            "revoked": bool(self.revoked),
            "created_at": self.created_at,
        }


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[float] = mapped_column(Float, nullable=False, index=True)
    threat_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    source_ip: Mapped[Optional[str]] = mapped_column(String(45), index=True)
    destination_ip: Mapped[Optional[str]] = mapped_column(String(45))
    description: Mapped[str] = mapped_column(Text, default="")
    action: Mapped[Optional[str]] = mapped_column(String(64))
    metadata_json: Mapped[Optional[dict]] = mapped_column(
        "metadata", JSON, default=dict
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "type": self.threat_type,
            "severity": self.severity,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "description": self.description,
            "action": self.action,
            "metadata": self.metadata_json or {},
        }


class BlockedIP(Base):
    __tablename__ = "blocked_ips"

    ip: Mapped[str] = mapped_column(String(45), primary_key=True)
    reason: Mapped[Optional[str]] = mapped_column(String(255))
    blocked_at: Mapped[float] = mapped_column(Float, nullable=False)
    expires_at: Mapped[Optional[float]] = mapped_column(Float)
    blocked_by: Mapped[Optional[str]] = mapped_column(String(64))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ip": self.ip,
            "reason": self.reason,
            "blocked_at": self.blocked_at,
            "expires_at": self.expires_at,
            "blocked_by": self.blocked_by,
        }


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[float] = mapped_column(Float, nullable=False, index=True)
    username: Mapped[Optional[str]] = mapped_column(String(64), index=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    target: Mapped[Optional[str]] = mapped_column(String(255))
    ip_address: Mapped[Optional[str]] = mapped_column(String(45))
    details: Mapped[Optional[str]] = mapped_column(Text)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "username": self.username,
            "action": self.action,
            "target": self.target,
            "ip_address": self.ip_address,
            "details": self.details,
        }


class WhitelistEntry(Base):
    __tablename__ = "whitelist"

    ip: Mapped[str] = mapped_column(String(45), primary_key=True)
    reason: Mapped[Optional[str]] = mapped_column(String(255))
    added_at: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)
    added_by: Mapped[Optional[str]] = mapped_column(String(64))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ip": self.ip,
            "reason": self.reason,
            "added_at": self.added_at,
            "added_by": self.added_by,
        }


class DynamicConfig(Base):
    """
    Configuracion editable en runtime desde el panel.
    Sobrescribe los valores del JSON para las secciones permitidas.
    """
    __tablename__ = "dynamic_config"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text, nullable=False)  # JSON serializado
    updated_at: Mapped[float] = mapped_column(Float, default=time.time)
    updated_by: Mapped[Optional[str]] = mapped_column(String(64))

    def to_dict(self) -> Dict[str, Any]:
        try:
            parsed = json.loads(self.value)
        except Exception:
            parsed = self.value
        return {
            "key": self.key,
            "value": parsed,
            "updated_at": self.updated_at,
            "updated_by": self.updated_by,
        }


# ══════════════════════════════════════════════════════════════════════
# INICIALIZACION
# ══════════════════════════════════════════════════════════════════════

def init_db():
    try:
        Base.metadata.create_all(bind=engine)
        backend = "SQLite" if IS_SQLITE else "PostgreSQL"
        logger.info(f"Base de datos inicializada ({backend})")
    except Exception as e:
        logger.error(f"Error inicializando DB: {e}")
        raise


# ══════════════════════════════════════════════════════════════════════
# HELPERS INTERNOS
# ══════════════════════════════════════════════════════════════════════

def _sanitize_source_ip(source_ip) -> str:
    """
    Fuerza que source_ip sea una IP valida o 'unknown'.
    Previene persistir payloads en la columna source_ip.
    """
    if not source_ip:
        return "unknown"
    candidate = str(source_ip).strip()
    if "%" in candidate:
        candidate = candidate.split("%")[0]
    try:
        ipaddress.ip_address(candidate)
        return candidate
    except (ValueError, TypeError):
        logger.debug(
            f"source_ip invalido descartado: {candidate[:80]!r}"
        )
        return "unknown"


# ══════════════════════════════════════════════════════════════════════
# USERS
# ══════════════════════════════════════════════════════════════════════

def create_user(username: str, password_hash: str, is_admin: bool = False):
    with get_session() as s:
        user = s.get(User, username)
        if user:
            user.password_hash = password_hash
            user.is_admin = bool(is_admin)
        else:
            s.add(User(
                username=username,
                password_hash=password_hash,
                is_admin=bool(is_admin),
            ))


def get_user(username: str) -> Optional[Dict[str, Any]]:
    """Retorna el usuario INCLUYENDO password_hash. Solo para auth interna."""
    with get_session() as s:
        user = s.get(User, username)
        if not user:
            return None
        return {
            "username": user.username,
            "password_hash": user.password_hash,
            "is_admin": bool(user.is_admin),
            "disabled": bool(user.disabled),
            "created_at": user.created_at,
        }


def get_user_public(username: str) -> Optional[Dict[str, Any]]:
    with get_session() as s:
        user = s.get(User, username)
        return user.to_dict() if user else None


def update_password(username: str, password_hash: str):
    with get_session() as s:
        user = s.get(User, username)
        if user:
            user.password_hash = password_hash


def list_users_full() -> List[Dict[str, Any]]:
    with get_session() as s:
        rows = s.execute(select(User).order_by(User.username)).scalars().all()
        return [r.to_dict() for r in rows]


def count_users() -> int:
    with get_session() as s:
        return s.execute(select(func.count(User.username))).scalar() or 0


def update_user(username: str, is_admin: bool = None, disabled: bool = None):
    with get_session() as s:
        user = s.get(User, username)
        if not user:
            return False
        if is_admin is not None:
            user.is_admin = bool(is_admin)
        if disabled is not None:
            user.disabled = bool(disabled)
        return True


def delete_user(username: str) -> bool:
    with get_session() as s:
        user = s.get(User, username)
        if user:
            s.delete(user)
            return True
        return False


def register_user_login(username: str):
    with get_session() as s:
        user = s.get(User, username)
        if user:
            user.last_login = time.time()
            user.login_count = (user.login_count or 0) + 1


# ══════════════════════════════════════════════════════════════════════
# REFRESH TOKENS (persistentes)
# ══════════════════════════════════════════════════════════════════════

def save_refresh_token(jti: str, username: str, expires_at: float):
    with get_session() as s:
        s.add(RefreshToken(
            jti=jti,
            username=username,
            expires_at=expires_at,
            revoked=False,
        ))


def is_refresh_token_valid(jti: str) -> bool:
    with get_session() as s:
        row = s.get(RefreshToken, jti)
        if not row:
            return False
        if row.revoked:
            return False
        if row.expires_at < time.time():
            return False
        return True


def revoke_refresh_token(jti: str) -> bool:
    with get_session() as s:
        row = s.get(RefreshToken, jti)
        if not row:
            return False
        row.revoked = True
        return True


def revoke_all_user_tokens(username: str) -> int:
    """Marca como revocados todos los refresh tokens de un usuario."""
    with get_session() as s:
        rows = s.execute(
            select(RefreshToken).where(
                RefreshToken.username == username,
                RefreshToken.revoked == False,  # noqa: E712
            )
        ).scalars().all()
        count = 0
        for row in rows:
            row.revoked = True
            count += 1
        return count


def purge_expired_refresh_tokens() -> int:
    """Elimina tokens expirados hace mas de 24h."""
    from sqlalchemy import delete
    cutoff = time.time() - 86400
    with get_session() as s:
        result = s.execute(
            delete(RefreshToken).where(RefreshToken.expires_at < cutoff)
        )
        return result.rowcount or 0


# ══════════════════════════════════════════════════════════════════════
# WHITELIST
# ══════════════════════════════════════════════════════════════════════

def add_to_whitelist(ip: str, reason: str, added_by: str):
    with get_session() as s:
        existing = s.get(WhitelistEntry, ip)
        if existing:
            existing.reason = reason
            existing.added_by = added_by
            existing.added_at = time.time()
        else:
            s.add(WhitelistEntry(ip=ip, reason=reason, added_by=added_by))


def remove_from_whitelist(ip: str) -> bool:
    with get_session() as s:
        entry = s.get(WhitelistEntry, ip)
        if entry:
            s.delete(entry)
            return True
        return False


def get_whitelist() -> List[Dict[str, Any]]:
    with get_session() as s:
        rows = s.execute(
            select(WhitelistEntry).order_by(WhitelistEntry.added_at.desc())
        ).scalars().all()
        return [r.to_dict() for r in rows]


def is_whitelisted(ip: str) -> bool:
    with get_session() as s:
        return s.get(WhitelistEntry, ip) is not None


# ══════════════════════════════════════════════════════════════════════
# ALERTS
# ══════════════════════════════════════════════════════════════════════

def insert_alert(alert: Dict[str, Any]):
    """Inserta una alerta con source_ip sanitizado."""
    with get_session() as s:
        s.add(Alert(
            timestamp=alert.get("timestamp", time.time()),
            threat_type=alert.get("type", "unknown"),
            severity=alert.get("severity", "info"),
            source_ip=_sanitize_source_ip(alert.get("source_ip")),
            destination_ip=alert.get("destination_ip"),
            description=alert.get("description", ""),
            action=alert.get("action"),
            metadata_json=alert.get("metadata") or {},
        ))


def get_alerts(limit: int = 100, severity: Optional[str] = None) -> List[Dict[str, Any]]:
    with get_session() as s:
        stmt = select(Alert).order_by(Alert.timestamp.desc()).limit(limit)
        if severity:
            stmt = stmt.where(Alert.severity == severity)
        rows = s.execute(stmt).scalars().all()
        return [r.to_dict() for r in rows]


def count_alerts() -> int:
    with get_session() as s:
        return s.execute(select(func.count(Alert.id))).scalar() or 0


def get_alert_summary() -> Dict[str, Any]:
    with get_session() as s:
        rows = s.execute(
            select(Alert.severity, func.count(Alert.id)).group_by(Alert.severity)
        ).all()
    summary = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for sev, count in rows:
        if sev in summary:
            summary[sev] = count
    return {"total": sum(summary.values()), "by_severity": summary}


def get_alert_stats_hourly(hours: int = 24) -> List[Dict[str, Any]]:
    now = time.time()
    cutoff = now - (hours * 3600)
    with get_session() as s:
        rows = s.execute(
            select(Alert).where(Alert.timestamp >= cutoff)
        ).scalars().all()
    buckets: Dict[int, Dict[str, int]] = {
        h: {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for h in range(hours)
    }
    for r in rows:
        offset = int((r.timestamp - cutoff) // 3600)
        if 0 <= offset < hours and r.severity in buckets[offset]:
            buckets[offset][r.severity] += 1
    return [
        {
            "hour_offset": h,
            "timestamp": cutoff + (h * 3600),
            "counts": buckets[h],
            "total": sum(buckets[h].values()),
        }
        for h in range(hours)
    ]


def get_top_source_ips(limit: int = 10) -> List[Dict[str, Any]]:
    with get_session() as s:
        rows = s.execute(
            select(
                Alert.source_ip,
                func.count(Alert.id).label("count"),
                func.max(Alert.severity).label("max_severity"),
            )
            .where(Alert.source_ip.isnot(None))
            .group_by(Alert.source_ip)
            .order_by(func.count(Alert.id).desc())
            .limit(limit)
        ).all()
        return [
            {"ip": r[0], "count": r[1], "max_severity": r[2]}
            for r in rows
        ]


def get_alert_types() -> List[Dict[str, Any]]:
    with get_session() as s:
        rows = s.execute(
            select(Alert.threat_type, func.count(Alert.id).label("count"))
            .group_by(Alert.threat_type)
            .order_by(func.count(Alert.id).desc())
        ).all()
        return [{"type": r[0], "count": r[1]} for r in rows]


def delete_alert(alert_id: int) -> bool:
    with get_session() as s:
        alert = s.get(Alert, alert_id)
        if alert:
            s.delete(alert)
            return True
        return False


def clear_alerts() -> int:
    from sqlalchemy import delete
    with get_session() as s:
        result = s.execute(delete(Alert))
        return result.rowcount or 0


def purge_old_alerts(days: int = None) -> int:
    """Elimina alertas mas antiguas que `days`. Usa settings si no se pasa."""
    from sqlalchemy import delete
    if days is None:
        days = settings.ALERTS_RETENTION_DAYS
    cutoff = time.time() - (days * 86400)
    with get_session() as s:
        result = s.execute(delete(Alert).where(Alert.timestamp < cutoff))
        return result.rowcount or 0


# ══════════════════════════════════════════════════════════════════════
# BLOCKED IPS
# ══════════════════════════════════════════════════════════════════════

def block_ip_db(ip: str, reason: str, expires_at: Optional[float], blocked_by: str):
    with get_session() as s:
        obj = s.get(BlockedIP, ip)
        if obj:
            obj.reason = reason
            obj.blocked_at = time.time()
            obj.expires_at = expires_at
            obj.blocked_by = blocked_by
        else:
            s.add(BlockedIP(
                ip=ip,
                reason=reason,
                blocked_at=time.time(),
                expires_at=expires_at,
                blocked_by=blocked_by,
            ))


def unblock_ip_db(ip: str):
    with get_session() as s:
        obj = s.get(BlockedIP, ip)
        if obj:
            s.delete(obj)


def get_blocked_ips() -> List[Dict[str, Any]]:
    with get_session() as s:
        rows = s.execute(
            select(BlockedIP).order_by(BlockedIP.blocked_at.desc())
        ).scalars().all()
        return [r.to_dict() for r in rows]


def is_blocked(ip: str) -> bool:
    with get_session() as s:
        obj = s.get(BlockedIP, ip)
        if not obj:
            return False
        if obj.expires_at and time.time() > obj.expires_at:
            s.delete(obj)
            return False
        return True


# ══════════════════════════════════════════════════════════════════════
# AUDIT LOG
# ══════════════════════════════════════════════════════════════════════

def audit(username: Optional[str], action: str, target: Optional[str] = None,
          ip_address: Optional[str] = None, details: str = ""):
    try:
        with get_session() as s:
            s.add(AuditLog(
                timestamp=time.time(),
                username=username,
                action=action,
                target=target,
                ip_address=ip_address,
                details=details,
            ))
    except Exception as e:
        logger.debug(f"Error en audit log: {e}")


def get_audit_log(limit: int = 100) -> List[Dict[str, Any]]:
    with get_session() as s:
        rows = s.execute(
            select(AuditLog).order_by(AuditLog.timestamp.desc()).limit(limit)
        ).scalars().all()
        return [r.to_dict() for r in rows]


# ══════════════════════════════════════════════════════════════════════
# DYNAMIC CONFIG (runtime overrides)
# ══════════════════════════════════════════════════════════════════════

ALLOWED_DYNAMIC_KEYS = {
    "rate_limit_requests",
    "rate_limit_window",
    "packet_filter_mode",
    "packet_filter_sample_rate",
    "deauth_enabled",
    "ransomware_enabled",
    "block_c2_enabled",
}


def get_dynamic_config(key: str) -> Any:
    with get_session() as s:
        row = s.get(DynamicConfig, key)
        if not row:
            return None
        return row.to_dict()["value"]


def set_dynamic_config(key: str, value: Any, updated_by: str) -> bool:
    if key not in ALLOWED_DYNAMIC_KEYS:
        raise ValueError(f"Clave no permitida: {key}")
    with get_session() as s:
        row = s.get(DynamicConfig, key)
        serialized = json.dumps(value)
        if row:
            row.value = serialized
            row.updated_at = time.time()
            row.updated_by = updated_by
        else:
            s.add(DynamicConfig(
                key=key,
                value=serialized,
                updated_by=updated_by,
            ))
    return True


def get_all_dynamic_config() -> Dict[str, Any]:
    with get_session() as s:
        rows = s.execute(select(DynamicConfig)).scalars().all()
        return {r.key: r.to_dict()["value"] for r in rows}


def clear_dynamic_config(key: str = None):
    from sqlalchemy import delete
    with get_session() as s:
        if key:
            s.execute(delete(DynamicConfig).where(DynamicConfig.key == key))
        else:
            s.execute(delete(DynamicConfig))