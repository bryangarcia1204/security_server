"""
Configuracion centralizada.

Fuentes por prioridad (mayor a menor):
  1. Variables de entorno (para secretos y overrides en CI/CD)
  2. .env en la raiz del proyecto (para secretos locales)
  3. config/settings.json (configuracion no sensible)
  4. Defaults hardcodeados (ultimo recurso)
"""
import ipaddress
import json
import logging
import os
import secrets
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

BASE_DIR = Path(__file__).resolve().parent.parent
ENV_FILE = BASE_DIR / ".env"
SETTINGS_FILE = BASE_DIR / "config" / "settings.json"

try:
    from dotenv import load_dotenv
    if ENV_FILE.exists():
        load_dotenv(dotenv_path=ENV_FILE, override=False)
except ImportError:
    pass


def _load_settings_file() -> Dict[str, Any]:
    if not SETTINGS_FILE.exists():
        logging.warning(
            f"config/settings.json no encontrado en {SETTINGS_FILE}. "
            f"Usando valores por defecto."
        )
        return {}
    try:
        with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return {k: v for k, v in data.items() if not k.startswith("_")}
    except json.JSONDecodeError as e:
        logging.error(f"Error parseando {SETTINGS_FILE}: {e}")
        raise RuntimeError(f"config/settings.json invalido: {e}")


_JSON = _load_settings_file()


def _get(section: str, key: str, default: Any = None,
         env_var: Optional[str] = None, cast=None):
    if env_var:
        env_value = os.getenv(env_var)
        if env_value is not None:
            if cast is bool:
                return env_value.lower() in ("1", "true", "yes", "on")
            if cast:
                try:
                    return cast(env_value)
                except (ValueError, TypeError):
                    pass
            return env_value
    value = _JSON.get(section, {}).get(key, default)
    if cast is bool and not isinstance(value, bool):
        value = bool(value)
    return value


def _get_nested(section: str, key: str, default=None):
    return _JSON.get(section, {}).get(key, default)


class Settings:
    # ── Servidor ──────────────────────────────────────────────────
    HOST: str = _get("server", "host", "0.0.0.0", "SEC_HOST")
    PORT: int = _get("server", "port", 8000, "SEC_PORT", cast=int)
    WORKERS: int = _get("server", "workers", 1, "SEC_WORKERS", cast=int)
    HTTPS: bool = _get("server", "https", False, "SEC_HTTPS", cast=bool)
    DEBUG: bool = _get("server", "debug", True, "SEC_DEBUG", cast=bool)
    SSL_CERT: str = _get("server", "ssl_cert", "cert.pem")
    SSL_KEY: str = _get("server", "ssl_key", "key.pem")
    PROXY_HEADERS: bool = _get("server", "proxy_headers", False)

    # ── Seguridad ─────────────────────────────────────────────────
    RATE_LIMIT_REQUESTS: int = _get(
        "security", "rate_limit_requests", 120, cast=int)
    RATE_LIMIT_WINDOW: int = _get(
        "security", "rate_limit_window", 60, cast=int)
    MAX_PAYLOAD_DEPTH: int = _get(
        "security", "max_payload_depth", 5, cast=int)
    MAX_PAYLOAD_KEYS: int = _get(
        "security", "max_payload_keys", 30, cast=int)
    MAX_ARRAY_SIZE: int = _get(
        "security", "max_array_size", 50, cast=int)
    MAX_TOTAL_COMPLEXITY: int = _get(
        "security", "max_total_complexity", 100, cast=int)
    MAX_BODY_SIZE: int = _get(
        "security", "max_body_size", 1024 * 1024, cast=int)
    PASSWORD_MIN_LENGTH: int = _get(
        "security", "password_min_length", 12, cast=int)
    PASSWORD_REQUIRE_UPPER: bool = _get(
        "security", "password_require_upper", True, cast=bool)
    PASSWORD_REQUIRE_LOWER: bool = _get(
        "security", "password_require_lower", True, cast=bool)
    PASSWORD_REQUIRE_DIGIT: bool = _get(
        "security", "password_require_digit", True, cast=bool)
    PASSWORD_REQUIRE_SPECIAL: bool = _get(
        "security", "password_require_special", True, cast=bool)
    WAF_LOG_DEDUP_WINDOW: int = _get(
        "security", "waf_log_dedup_window", 60, cast=int)
    CSRF_PROTECTION: bool = _get(
        "security", "csrf_protection", True, cast=bool)

    # ── JWT ───────────────────────────────────────────────────────
    JWT_ALGORITHM: str = _get("jwt", "algorithm", "HS256")
    ACCESS_TOKEN_EXPIRE_MINUTES: int = _get(
        "jwt", "access_token_expire_minutes", 30, cast=int)
    REFRESH_TOKEN_EXPIRE_DAYS: int = _get(
        "jwt", "refresh_token_expire_days", 7, cast=int)

    # ── Rate limits ───────────────────────────────────────────────
    RATE_LIMIT_ENDPOINTS: Dict[str, Tuple[int, int]] = {
        k: tuple(v) for k, v in _get_nested(
            "rate_limits", "endpoints",
            {"/api/auth/login": [10, 60], "/api/admin": [60, 60]}
        ).items()
    }
    RATE_LIMIT_DEFAULT: Tuple[int, int] = tuple(_get_nested(
        "rate_limits", "default", [120, 60]))
    RATE_LIMIT_PER_USER_MULTIPLIER: int = _get_nested(
        "rate_limits", "per_user_multiplier", 2)
    WS_MESSAGES_PER_MINUTE: int = _get_nested(
        "rate_limits", "websocket_messages_per_minute", 60)

    # ── Database ──────────────────────────────────────────────────
    SQLITE_PATH: str = _get("database", "sqlite_path", "security.db")
    ALERTS_RETENTION_DAYS: int = _get(
        "database", "alerts_retention_days", 30, cast=int)
    BACKUP_ENABLED: bool = _get(
        "database", "backup_enabled", True, cast=bool)
    BACKUP_HOUR_UTC: int = _get(
        "database", "backup_hour_utc", 3, cast=int)
    BACKUP_RETENTION_COUNT: int = _get(
        "database", "backup_retention_count", 7, cast=int)

    # ── Network ───────────────────────────────────────────────────
    MONITOR_MODE: str = "auto"
    MONITOR_INTERFACES: List[str] = []
    MONITOR_EXCLUDE_LOOPBACK: bool = True
    MONITOR_EXCLUDE_VIRTUAL: bool = False
    MONITOR_RETRY_SECONDS: int = 30
    MONITOR_MAX_RETRIES: int = 5

    _mon_cfg = _get_nested("network", "monitor", {}) or {}
    if isinstance(_mon_cfg, dict):
        MONITOR_MODE = _mon_cfg.get("mode", "auto")
        MONITOR_INTERFACES = list(_mon_cfg.get("interfaces", []))
        MONITOR_EXCLUDE_LOOPBACK = bool(
            _mon_cfg.get("exclude_loopback", True))
        MONITOR_EXCLUDE_VIRTUAL = bool(
            _mon_cfg.get("exclude_virtual", False))
        MONITOR_RETRY_SECONDS = int(_mon_cfg.get("retry_on_fail_seconds", 30))
        MONITOR_MAX_RETRIES = int(_mon_cfg.get("max_retries", 5))

    MONITOR_INTERFACE: str = _get("network", "monitor_interface", "Wi-Fi")
    WIFI_INTERFACE: str = _get("network", "wifi_interface", "Wi-Fi")
    WIFI_MONITOR_INTERFACE: str = _get(
        "network", "wifi_monitor_interface", "wlan0mon")
    PACKET_FILTER_MODE: str = _get(
        "network", "packet_filter_mode", "log")
    PACKET_FILTER_SAMPLE_RATE: int = _get(
        "network", "packet_filter_sample_rate", 5, cast=int)
    DEPLOYMENT_MODE: str = _get("network", "deployment_mode", "auto")
    INTERNAL_SUBNET: str = _get(
        "network", "internal_subnet", "192.168.53.0/24")
    INTERNAL_GATEWAY_IP: str = _get(
        "network", "internal_gateway_ip", "192.168.53.123")
    EXTERNAL_IFACE: str = _get("network", "external_iface", "")
    MONITOR_IFACE: str = _get("network", "monitor_iface", "")
    LAN_ISOLATE_CLIENTS: bool = _get(
        "network", "isolate_clients", False, cast=bool)

    # ── DHCP ──────────────────────────────────────────────────────
    DHCP_ENABLED: bool = _get("dhcp", "enabled", True, cast=bool)
    DHCP_CONFIG_PATH: str = _get(
        "dhcp", "config_path", "config/dhcp_server.json")

    # ── Gateway ───────────────────────────────────────────────────
    ENFORCER_ENABLED: bool = _get(
        "gateway", "enforcer_enabled", True, cast=bool)
    ENFORCER_INTERVAL: int = _get(
        "gateway", "enforcer_interval", 10, cast=int)

    # ── WiFi Deauth ───────────────────────────────────────────────
    DEAUTH_THRESHOLD: int = _get(
        "wifi_deauth", "threshold", 10, cast=int)
    DEAUTH_WINDOW: int = _get(
        "wifi_deauth", "window_seconds", 5, cast=int)
    DEAUTH_BAN_DURATION: int = _get(
        "wifi_deauth", "ban_duration_seconds", 300, cast=int)

    # ── Ransomware ────────────────────────────────────────────────
    RANSOMWARE_BEACON_WINDOW: int = _get(
        "ransomware", "beacon_window_seconds", 300, cast=int)
    RANSOMWARE_BEACON_MIN_INTERVALS: int = _get(
        "ransomware", "beacon_min_intervals", 10, cast=int)
    RANSOMWARE_BEACON_REGULARITY_THRESHOLD: float = float(_get(
        "ransomware", "beacon_regularity_threshold", 0.15))
    RANSOMWARE_SMB_THRESHOLD_MB: int = _get(
        "ransomware", "smb_staging_threshold_mb", 50, cast=int)
    RANSOMWARE_ALERT_DEDUP_WINDOW: int = _get(
        "ransomware", "alert_dedup_window", 60, cast=int)

    # ── LAN Shield ────────────────────────────────────────────────
    LAN_SHIELD_ENABLED: bool = _get(
        "lan_shield", "enabled", True, cast=bool)
    LAN_SHIELD_PORT_SCAN_THRESHOLD: int = _get(
        "lan_shield", "port_scan_threshold", 15, cast=int)
    LAN_SHIELD_PORT_SCAN_WINDOW: int = _get(
        "lan_shield", "port_scan_window_seconds", 10, cast=int)
    LAN_SHIELD_DNS_QUERY_THRESHOLD: int = _get(
        "lan_shield", "dns_query_threshold", 50, cast=int)
    LAN_SHIELD_DNS_QUERY_WINDOW: int = _get(
        "lan_shield", "dns_query_window_seconds", 60, cast=int)
    LAN_SHIELD_EXFIL_THRESHOLD_MB: int = _get(
        "lan_shield", "exfil_bytes_threshold_mb", 100, cast=int)
    LAN_SHIELD_EXFIL_WINDOW: int = _get(
        "lan_shield", "exfil_window_seconds", 300, cast=int)
    LAN_SHIELD_AUTO_BLOCK_CRITICAL: bool = _get(
        "lan_shield", "auto_block_critical", True, cast=bool)
    LAN_SHIELD_BLOCK_DURATION: int = _get(
        "lan_shield", "block_duration_seconds", 300, cast=int)

    # ── DHCP Protection ───────────────────────────────────────────
    DHCP_PROTECTION_ENABLED: bool = _get(
        "dhcp_protection", "enabled", True, cast=bool)
    DHCP_TRUST_LEASES: bool = _get(
        "dhcp_protection", "trust_dhcp_leases", True, cast=bool)
    DHCP_BLOCK_UNKNOWN: bool = _get(
        "dhcp_protection", "block_unknown_sources", True, cast=bool)
    DHCP_SYNC_INTERVAL: int = _get(
        "dhcp_protection", "sync_interval_seconds", 30, cast=int)
    DHCP_REQUIRE_KNOWN_FOR_WAN: bool = _get(
        "dhcp_protection", "require_known_for_wan", True, cast=bool)

    # ── Pro ───────────────────────────────────────────────────────
    PRO_ENABLED: bool = _get("pro", "enabled", True, cast=bool)

    # ── Logging ───────────────────────────────────────────────────
    CONSOLE_LEVEL: str = _get("logging", "console_level", "INFO")
    FILE_LEVEL: str = _get("logging", "file_level", "DEBUG")
    LOG_DIR_STR: str = _get("logging", "log_dir", "logs")
    LOG_MAX_BYTES: int = _get(
        "logging", "max_bytes", 10 * 1024 * 1024, cast=int)
    LOG_BACKUP_COUNT: int = _get("logging", "backup_count", 10, cast=int)

    # ── Threat Intel ──────────────────────────────────────────────
    THREAT_INTEL_ENABLED: bool = _get(
        "threat_intel", "enabled", False, cast=bool)
    ABUSEIPDB_API_KEY: str = os.getenv(
        "ABUSEIPDB_API_KEY", _get("threat_intel", "abuseipdb_api_key", ""))
    SLACK_WEBHOOK_URL: str = os.getenv(
        "SLACK_WEBHOOK_URL", _get("threat_intel", "slack_webhook_url", ""))

    # ── Secretos (SOLO de .env / env vars) ────────────────────────
    _JWT_FROM_ENV = os.getenv("JWT_SECRET")
    JWT_SECRET: str = _JWT_FROM_ENV or secrets.token_urlsafe(64)
    JWT_SECRET_IS_RANDOM: bool = not _JWT_FROM_ENV

    ADMIN_USERNAME: str = os.getenv("ADMIN_USERNAME", "admin")
    ADMIN_PASSWORD: str = os.getenv("ADMIN_PASSWORD", "")
    DATABASE_URL: Optional[str] = os.getenv("DATABASE_URL")
    REDIS_URL: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")

    # ── Paths ─────────────────────────────────────────────────────
    BASE_DIR: Path = BASE_DIR
    STATIC_DIR: Path = BASE_DIR / "admin_panel" / "static"
    NATIVE_LIB_DIR: Path = BASE_DIR / "native" / "build"
    LOG_DIR: Path = BASE_DIR / _get("logging", "log_dir", "logs")
    ENV_FILE: Path = ENV_FILE
    SETTINGS_FILE: Path = SETTINGS_FILE
    BACKUP_DIR: Path = BASE_DIR / "backups"

    ALLOWED_ORIGINS: List[str] = []
    WAF_SSRF_EXCLUDED_HEADERS: List[str] = ["referer", "origin"]


def _validate_settings():
    errors = []

    try:
        ipaddress.ip_network(Settings.INTERNAL_SUBNET, strict=False)
    except ValueError as e:
        errors.append(f"INTERNAL_SUBNET invalido: {e}")

    try:
        ipaddress.ip_address(Settings.INTERNAL_GATEWAY_IP)
    except ValueError as e:
        errors.append(f"INTERNAL_GATEWAY_IP invalido: {e}")

    if not (1 <= Settings.PORT <= 65535):
        errors.append(f"PORT fuera de rango: {Settings.PORT}")

    if Settings.WORKERS < 1:
        errors.append(f"WORKERS debe ser >= 1")

    if Settings.JWT_ALGORITHM not in ("HS256", "HS384", "HS512"):
        errors.append(f"JWT_ALGORITHM inseguro: {Settings.JWT_ALGORITHM}")

    if Settings.PACKET_FILTER_MODE not in ("log", "drop"):
        errors.append(
            f"PACKET_FILTER_MODE invalido: {Settings.PACKET_FILTER_MODE}")

    if Settings.DEPLOYMENT_MODE not in ("auto", "gateway", "monitor", "hybrid"):
        errors.append(
            f"DEPLOYMENT_MODE invalido: {Settings.DEPLOYMENT_MODE}")

    if Settings.LAN_SHIELD_PORT_SCAN_THRESHOLD < 1:
        errors.append("LAN_SHIELD_PORT_SCAN_THRESHOLD debe ser >= 1")
    if Settings.LAN_SHIELD_PORT_SCAN_WINDOW < 1:
        errors.append("LAN_SHIELD_PORT_SCAN_WINDOW debe ser >= 1")
    if Settings.LAN_SHIELD_DNS_QUERY_THRESHOLD < 1:
        errors.append("LAN_SHIELD_DNS_QUERY_THRESHOLD debe ser >= 1")
    if Settings.LAN_SHIELD_EXFIL_THRESHOLD_MB < 1:
        errors.append("LAN_SHIELD_EXFIL_THRESHOLD_MB debe ser >= 1")

    if (Settings.PACKET_FILTER_MODE == "drop"
            and Settings.PACKET_FILTER_SAMPLE_RATE > 1):
        errors.append(
            "PACKET_FILTER_MODE='drop' requiere "
            "packet_filter_sample_rate=1"
        )

    if Settings.HTTPS:
        if not (Settings.BASE_DIR / Settings.SSL_CERT).exists():
            errors.append(f"SSL_CERT no existe: {Settings.SSL_CERT}")
        if not (Settings.BASE_DIR / Settings.SSL_KEY).exists():
            errors.append(f"SSL_KEY no existe: {Settings.SSL_KEY}")

    if errors:
        raise RuntimeError(
            "Errores de configuracion:\n  - " + "\n  - ".join(errors)
        )


_validate_settings()

_host = Settings.HOST
_port = Settings.PORT
Settings.ALLOWED_ORIGINS = [
    f"http://localhost:{_port}",
    f"http://127.0.0.1:{_port}",
    f"http://{_host}:{_port}",
    f"https://localhost:{_port}",
    f"https://127.0.0.1:{_port}",
    f"https://{_host}:{_port}",
]

Settings.LOG_DIR.mkdir(exist_ok=True)
Settings.BACKUP_DIR.mkdir(exist_ok=True)


def print_config_summary():
    log = logging.getLogger(__name__)
    log.info("Configuracion cargada:")
    log.info(f"  settings.json:       {SETTINGS_FILE.exists()}  ({SETTINGS_FILE})")
    log.info(f"  .env:                {ENV_FILE.exists()}  ({ENV_FILE})")
    log.info(f"  Host:Port:           {Settings.HOST}:{Settings.PORT}")
    log.info(f"  HTTPS:               {Settings.HTTPS}")
    log.info(f"  Debug:               {Settings.DEBUG}")
    log.info(f"  Proxy headers:       {Settings.PROXY_HEADERS}")
    log.info(f"  Monitor interface:   {Settings.MONITOR_INTERFACE}")
    log.info(f"  Deployment mode:     {Settings.DEPLOYMENT_MODE}")
    log.info(f"  Packet filter mode:  {Settings.PACKET_FILTER_MODE}")
    log.info(f"  Internal subnet:     {Settings.INTERNAL_SUBNET}")
    log.info(f"  Admin username:      {Settings.ADMIN_USERNAME}")
    log.info(f"  JWT secret length:   {len(Settings.JWT_SECRET)}")
    if Settings.JWT_SECRET_IS_RANDOM:
        log.warning(
            "  JWT_SECRET NO definido en .env -- "
            "se genero uno aleatorio. Los tokens se invalidaran al reiniciar. "
            "Define JWT_SECRET en .env para produccion."
        )
    log.info(f"  Rate limit default:  {Settings.RATE_LIMIT_DEFAULT}")
    log.info(f"  Alerts retention:    {Settings.ALERTS_RETENTION_DAYS} dias")
    log.info(f"  Backups:             {Settings.BACKUP_ENABLED}")
    log.info(f"  LAN Shield:          {Settings.LAN_SHIELD_ENABLED}")
    if Settings.LAN_SHIELD_ENABLED:
        log.info(
            f"  - Port scan:         "
            f"{Settings.LAN_SHIELD_PORT_SCAN_THRESHOLD} puertos / "
            f"{Settings.LAN_SHIELD_PORT_SCAN_WINDOW}s"
        )
        log.info(
            f"  - DNS tunneling:     "
            f"{Settings.LAN_SHIELD_DNS_QUERY_THRESHOLD} queries / "
            f"{Settings.LAN_SHIELD_DNS_QUERY_WINDOW}s"
        )
        log.info(
            f"  - Exfiltracion:      "
            f"{Settings.LAN_SHIELD_EXFIL_THRESHOLD_MB} MB / "
            f"{Settings.LAN_SHIELD_EXFIL_WINDOW}s"
        )
        log.info(
            f"  - Auto-block:        {Settings.LAN_SHIELD_AUTO_BLOCK_CRITICAL}"
        )
    log.info(f"  DHCP protection:     {Settings.DHCP_PROTECTION_ENABLED}")
    if Settings.DHCP_PROTECTION_ENABLED:
        log.info(f"  - Trust leases:      {Settings.DHCP_TRUST_LEASES}")
        log.info(f"  - Block unknown:     {Settings.DHCP_BLOCK_UNKNOWN}")
    log.info(f"  Client isolation:    {Settings.LAN_ISOLATE_CLIENTS}")


def reload_settings() -> Dict[str, Any]:
    global _JSON
    old = _JSON
    _JSON = _load_settings_file()
    changed = []
    for section in set(old.keys()) | set(_JSON.keys()):
        if old.get(section) != _JSON.get(section):
            changed.append(section)
    if changed:
        logging.getLogger(__name__).info(
            f"Settings recargados. Secciones cambiadas: {changed}"
        )
    return {"changed_sections": changed, "ok": True}


settings = Settings()