"""Servidor de Ciberseguridad - FastAPI."""
import asyncio
import logging
import logging.handlers
import platform
import shutil
import threading
import time
from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.config import settings, print_config_summary, ENV_FILE
from app.db import (
    init_db, get_user, create_user, insert_alert,
    purge_old_alerts, purge_expired_refresh_tokens,
    get_dynamic_config,
)
from app.auth import hash_password, validate_password_strength
from app.middleware.rate_limiter import RateLimiterMiddleware, rate_limiter
from app.middleware.security_headers import SecurityHeadersMiddleware
from app.middleware.threat_detector import ThreatDetectorMiddleware
from app.middleware.waf import WAFMiddleware
from app.network.monitor import network_monitor, NativeModuleLoader
from app.network.packet_filter import packet_filter
from app.network.ransomware_monitor import ransomware_detector
from app.network.wifi_monitor import deauth_detector
from app.routers import admin, alerts, auth, users, pro
from app.network.deployment import DeploymentManager, DeploymentMode
from app.network.gateway_enforcer import gateway_enforcer
from app.network.monitor_mode import monitor_mode
from app.dhcp.dhcp_runner import start_dhcp_server_sync, stop_dhcp_server

LOG_FILE = settings.LOG_DIR / "security.log"
LOG_FILE.parent.mkdir(exist_ok=True)

logging.basicConfig(
    level=logging.DEBUG if settings.DEBUG else logging.INFO,
    format="%(asctime)s - %(levelname)s - %(name)s - %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.handlers.RotatingFileHandler(
            LOG_FILE,
            maxBytes=settings.LOG_MAX_BYTES,
            backupCount=settings.LOG_BACKUP_COUNT,
            encoding="utf-8",
        ),
    ],
)
logger = logging.getLogger(__name__)

START_TIME = time.time()
_main_event_loop = None


def get_main_event_loop():
    return _main_event_loop


# ══════════════════════════════════════════════════════════════════════
# PACKET FILTERING
# ══════════════════════════════════════════════════════════════════════

_packet_counter = 0
_packet_lock = threading.Lock()


def _should_process_packet() -> bool:
    global _packet_counter
    rate = max(settings.PACKET_FILTER_SAMPLE_RATE, 1)
    if rate == 1:
        return True
    with _packet_lock:
        _packet_counter += 1
        return (_packet_counter % rate) == 0


_drop_logs: dict = {}
_DROP_WINDOW = 10
_DROP_MAX = 5
_DROP_LOGS_MAX_IPS = 5000


def _should_log_drop(src_ip: str) -> bool:
    now = time.time()
    if len(_drop_logs) > _DROP_LOGS_MAX_IPS:
        cutoff = now - _DROP_WINDOW
        stale = [ip for ip, dq in _drop_logs.items()
                 if not dq or dq[-1] < cutoff]
        for ip in stale[:1000]:
            _drop_logs.pop(ip, None)
    dq = _drop_logs.get(src_ip)
    if dq is None:
        dq = deque(maxlen=_DROP_MAX * 2)
        _drop_logs[src_ip] = dq
    while dq and now - dq[0] > _DROP_WINDOW:
        dq.popleft()
    if len(dq) < _DROP_MAX:
        dq.append(now)
        return True
    return False


ENCRYPTED_PORTS = frozenset({443, 8443, 465, 993, 995, 22, 587, 990})
PLAINTEXT_PORTS = frozenset({80, 8080, 8000, 8888, 21, 25, 110, 143, 23, 53,
                            119, 194})


def _is_likely_text(payload: bytes, threshold: float = 0.90) -> bool:
    if len(payload) < 4:
        return False
    printable = sum(1 for b in payload if 32 <= b <= 126 or b in (9, 10, 13))
    return (printable / len(payload)) >= threshold


def _is_private_ip(ip: str) -> bool:
    import ipaddress
    try:
        return ipaddress.ip_address(ip).is_private
    except (ValueError, TypeError):
        return False


def print_banner():
    print()
    print("=" * 62)
    print("   SECURITY CENTER v2.0")
    print("   Servidor de Ciberseguridad para Mini-Empresa")
    print("=" * 62)
    print(f"   Plataforma:      {platform.system()} {platform.release()}")
    print(f"   Python:          {platform.python_version()}")
    scheme = "https" if settings.HTTPS else "http"
    print(f"   Admin panel:     {scheme}://{settings.HOST}:{settings.PORT}/admin")
    print(f"   API docs:        {scheme}://{settings.HOST}:{settings.PORT}/docs")
    print(f"   Health check:    {scheme}://{settings.HOST}:{settings.PORT}/health")
    print(f"   Packet filter:   {settings.PACKET_FILTER_MODE.upper()}")
    print(f"   Log file:        {LOG_FILE}")
    print("=" * 62)
    print()


def _inspect_pro(pkt, src, dst, src_port, dst_port, payload) -> str:
    """Inspeccion Modo PRO: flow tracking + DPI + DNS sinkhole."""
    try:
        from app.pro import flow_tracker, dpi_engine, dns_sinkhole
        from app.pro import device_registry, network_control

        flow = flow_tracker.process_packet(pkt)

        device = device_registry.get_by_ip(src)
        if device and network_control.is_killed(device.mac):
            return "DROP"
        if device and network_control.is_quarantined(device.mac):
            if dst != settings.INTERNAL_GATEWAY_IP:
                return "DROP"

        if flow and len(payload) > 10:
            dpi_match = dpi_engine.inspect(
                payload, src, src_port, dst, dst_port,
                pkt.get("protocol", "TCP"),
            )
            if dpi_match:
                flow_tracker.update_flow_app(
                    key=flow.key(),
                    application=dpi_match.application,
                    tls_sni=dpi_match.metadata.get("sni"),
                    http_host=dpi_match.metadata.get("host"),
                    http_method=dpi_match.metadata.get("method"),
                    http_uri=dpi_match.metadata.get("uri"),
                    dns_query=dpi_match.metadata.get("domain"),
                )
                domain = (
                    dpi_match.metadata.get("domain") or
                    dpi_match.metadata.get("sni") or
                    dpi_match.metadata.get("host") or ""
                )
                if domain:
                    blocked = dns_sinkhole.is_blocked(domain)
                    if blocked:
                        logger.warning(
                            f"[DNS-SINKHOLE] Blocked {domain} from {src}"
                        )
                        try:
                            alert_callback({
                                "type": "dns_blocked",
                                "severity": "medium",
                                "source_ip": src,
                                "description": (
                                    f"Dominio bloqueado: {domain}"
                                ),
                                "metadata": {
                                    "domain": domain,
                                    "category": blocked.category,
                                },
                            })
                        except Exception:
                            pass
                        return "DROP"
    except Exception as e:
        logger.debug(f"_inspect_pro error: {e}")
    return "ACCEPT"


def packet_callback(pkt):
    """Procesa cada paquete clasificandolo primero por rol."""
    try:
        if not isinstance(pkt, dict):
            return "ACCEPT"

        if not _should_process_packet():
            return "ACCEPT"

        payload = pkt.get("payload", b"")
        src = pkt.get("src", "")
        dst = pkt.get("dst", "")
        src_port = int(pkt.get("src_port", 0))
        dst_port = int(pkt.get("dst_port", 0))

        if not src or not dst:
            return "ACCEPT"

        # PASO 1: Clasificar
        from app.network.network_roles import network_roles, TrafficRole

        traffic_role = network_roles.classify_traffic(
            src, dst, src_port, dst_port
        )

        if traffic_role == TrafficRole.INTERNET_TO_INTERNET:
            return "ACCEPT"

        # PASO 2: Rogue LAN check
        if traffic_role == TrafficRole.OUTBOUND_FROM_CLIENT:
            from app.network.dhcp_bridge import dhcp_bridge
            if (settings.DHCP_PROTECTION_ENABLED
                    and settings.DHCP_BLOCK_UNKNOWN
                    and not dhcp_bridge.is_known_ip(src)):
                logger.warning(
                    f"[ROGUE-BLOCK] {src} (no autorizado) -> "
                    f"{dst}:{dst_port}"
                )
                try:
                    alert_callback({
                        "type": "rogue_client_blocked",
                        "severity": "high",
                        "source_ip": src,
                        "destination_ip": dst,
                        "description": (
                            f"Trafico bloqueado desde cliente NO "
                            f"autorizado: {src}"
                        ),
                        "action": "DROPPED",
                        "metadata": {
                            "dst_port": dst_port,
                            "reason": "not_in_dhcp_leases",
                        },
                    })
                except Exception:
                    pass
                return "DROP"

        # Inbound -> Server
        if traffic_role == TrafficRole.INBOUND_TO_SERVER:
            if dst_port in ENCRYPTED_PORTS:
                return "ACCEPT"
            try:
                from app.pro.lan_shield import lan_shield
                threat = lan_shield.inspect_packet(pkt)
                if threat and threat.severity == "critical":
                    logger.warning(
                        f"[INBOUND-SERVER] BLOCK {threat.threat_type} "
                        f"from {src}"
                    )
                    return "DROP"
            except Exception:
                pass
            return "ACCEPT"

        # Inbound -> Client
        if traffic_role == TrafficRole.INBOUND_TO_CLIENT:
            try:
                from app.pro.lan_shield import lan_shield
                threat = lan_shield.inspect_packet(pkt)
                if threat and threat.severity == "critical":
                    logger.warning(
                        f"[INBOUND-CLIENT] BLOCK {threat.threat_type} "
                        f"-> {dst}"
                    )
                    try:
                        alert_callback({
                            "type": threat.threat_type,
                            "severity": "critical",
                            "source_ip": src,
                            "destination_ip": dst,
                            "description": (
                                f"Amenaza hacia cliente {dst}: "
                                f"{threat.description}"
                            ),
                            "action": "DROPPED",
                            "metadata": threat.metadata,
                        })
                    except Exception:
                        pass
                    return "DROP"
            except Exception:
                pass
            return "ACCEPT"

        # Outbound from Server
        if traffic_role == TrafficRole.OUTBOUND_FROM_SERVER:
            return "ACCEPT"

        # LAN <-> LAN
        if traffic_role == TrafficRole.LAN_TO_LAN:
            if settings.LAN_ISOLATE_CLIENTS:
                from app.network.network_roles import network_roles as nr
                if nr.is_server_ip(src) or nr.is_server_ip(dst):
                    return "ACCEPT"
                logger.debug(f"[LAN-ISOLATE] {src} -> {dst} blocked")
                return "DROP"
            return "ACCEPT"

        # PASO 3: Analisis de contenido (solo cliente -> internet)
        if traffic_role == TrafficRole.OUTBOUND_FROM_CLIENT:
            if not payload:
                return "ACCEPT"

            if dst_port in ENCRYPTED_PORTS or src_port in ENCRYPTED_PORTS:
                return _inspect_pro(pkt, src, dst, src_port, dst_port,
                                    payload)

            if not _is_likely_text(payload):
                return "ACCEPT"

            try:
                from app.pro.lan_shield import lan_shield
                threat = lan_shield.inspect_packet(pkt)
                if threat:
                    if threat.severity == "critical":
                        logger.warning(
                            f"[LAN-SHIELD] BLOCK {threat.threat_type} "
                            f"from {src}"
                        )
                        try:
                            alert_callback(threat.to_dict())
                        except Exception:
                            pass
                        return "DROP"
                    elif threat.severity == "high":
                        try:
                            alert_callback(threat.to_dict())
                        except Exception:
                            pass
            except Exception as e:
                logger.debug(f"LAN Shield error: {e}")

            result = _inspect_pro(pkt, src, dst, src_port, dst_port, payload)
            if result == "DROP":
                return "DROP"

            text = payload.decode("utf-8", errors="ignore")
            matches = network_monitor.analyze_payload(text, src)
            critical = [m for m in matches if m.get("severity", 0) >= 4]
            if critical and _should_log_drop(src):
                threat = critical[0]["threat_type"]
                logger.warning(
                    f"[FILTER] amenaza={threat} ip={src} "
                    f"dst_port={dst_port}"
                )
                try:
                    alert_callback({
                        "type": threat,
                        "severity": "critical",
                        "source_ip": src,
                        "destination_ip": dst,
                        "description": f"Packet filter detecto {threat}",
                        "action": "DROPPED",
                        "metadata": {"dst_port": dst_port},
                    })
                except Exception:
                    pass
                if settings.PACKET_FILTER_MODE == "drop":
                    return "DROP"

        return "ACCEPT"
    except Exception as e:
        logger.debug(f"packet_callback error: {e}")
        return "ACCEPT"


def alert_callback(alert):
    """Callback para alertas desde threads externos."""
    loop = _main_event_loop
    if loop is None or not loop.is_running():
        try:
            insert_alert(alert)
        except Exception as e:
            logger.error(f"Error persistiendo alerta (sin loop): {e}")
        return
    try:
        future = asyncio.run_coroutine_threadsafe(
            alerts.broadcast_alert(alert), loop,
        )

        def _on_done(fut):
            try:
                fut.result(timeout=5)
            except Exception as e:
                logger.debug(f"Error en broadcast_alert: {e}")
        future.add_done_callback(_on_done)
    except Exception as e:
        logger.warning(
            f"run_coroutine_threadsafe fallo ({e}). Persistiendo sincrono."
        )
        try:
            insert_alert(alert)
        except Exception as e2:
            logger.error(f"Error persistiendo alerta (fallback): {e2}")


# ══════════════════════════════════════════════════════════════════════
# BACKGROUND JOBS
# ══════════════════════════════════════════════════════════════════════

async def _purge_job():
    await asyncio.sleep(300)
    while True:
        try:
            purged_alerts = purge_old_alerts()
            purged_tokens = purge_expired_refresh_tokens()
            if purged_alerts or purged_tokens:
                logger.info(
                    f"[PURGE] Alertas eliminadas: {purged_alerts}, "
                    f"refresh tokens: {purged_tokens}"
                )
        except Exception as e:
            logger.error(f"[PURGE] Error: {e}")
        await asyncio.sleep(86400)


async def _backup_job():
    if not settings.BACKUP_ENABLED:
        return
    await asyncio.sleep(600)
    while True:
        try:
            now = time.time()
            now_dt = time.gmtime(now)
            target_hour = settings.BACKUP_HOUR_UTC
            secs_until = (
                (target_hour - now_dt.tm_hour) % 24
            ) * 3600 - now_dt.tm_min * 60 - now_dt.tm_sec
            if secs_until <= 0:
                secs_until += 86400
            await asyncio.sleep(secs_until)
            db_path = settings.BASE_DIR / settings.SQLITE_PATH
            if not db_path.exists():
                logger.warning("[BACKUP] DB no existe, saltando")
                await asyncio.sleep(3600)
                continue
            ts = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
            backup_path = settings.BACKUP_DIR / f"security-{ts}.db"
            shutil.copy2(db_path, backup_path)
            backups = sorted(
                settings.BACKUP_DIR.glob("security-*.db"),
                key=lambda p: p.stat().st_mtime,
            )
            for old in backups[:-settings.BACKUP_RETENTION_COUNT]:
                old.unlink()
            logger.info(
                f"[BACKUP] Guardado {backup_path.name} "
                f"({len(backups)} backups retenidos)"
            )
        except Exception as e:
            logger.error(f"[BACKUP] Error: {e}")
            await asyncio.sleep(3600)


async def _health_check_job():
    while True:
        await asyncio.sleep(300)
        try:
            native_ok = network_monitor.is_running
            logger.debug(f"[HEALTH] native={native_ok}")
        except Exception:
            pass


async def _dhcp_sync_job():
    """Sincroniza periodicamente leases del DHCP con el bridge."""
    await asyncio.sleep(30)
    while True:
        try:
            from app.dhcp.dhcp_runner import get_dhcp_leases
            from app.network.dhcp_bridge import dhcp_bridge
            leases = get_dhcp_leases()
            dhcp_bridge.sync_from_dhcp(leases)
            logger.debug(f"[DHCP-SYNC] {len(leases)} leases sincronizados")
        except Exception as e:
            logger.debug(f"[DHCP-SYNC] error: {e}")
        await asyncio.sleep(settings.DHCP_SYNC_INTERVAL)


async def _roles_refresh_job():
    """Redescubre roles cada 5 min por si cambian interfaces."""
    while True:
        await asyncio.sleep(300)
        try:
            from app.network.network_roles import network_roles
            network_roles.discover()
            logger.debug("[ROLES] Roles refrescados")
        except Exception as e:
            logger.debug(f"[ROLES] Error refrescando: {e}")


# ══════════════════════════════════════════════════════════════════════
# LIFESPAN
# ══════════════════════════════════════════════════════════════════════

@asynccontextmanager
async def lifespan(app: FastAPI):
    global _main_event_loop
    _main_event_loop = asyncio.get_running_loop()
    logger.info(f"Main event loop guardado: {id(_main_event_loop)}")

    print_banner()

    if ENV_FILE.exists():
        logger.info(f".env cargado desde {ENV_FILE}")
    print_config_summary()

    # 0. Deployment
    deployment = DeploymentManager(
        mode=settings.DEPLOYMENT_MODE,
        internal_subnet=settings.INTERNAL_SUBNET,
        external_iface=settings.EXTERNAL_IFACE or None,
        monitor_iface=settings.MONITOR_IFACE or None,
    )
    logger.info(f"Modo de despliegue: {deployment.mode.value.upper()}")
    if deployment.mode == DeploymentMode.GATEWAY:
        if not deployment.configure_gateway():
            logger.error("No se pudo configurar modo GATEWAY")
    elif deployment.mode == DeploymentMode.MONITOR:
        if not deployment.configure_monitor():
            logger.error("No se pudo configurar modo MONITOR")
    elif deployment.mode == DeploymentMode.HYBRID:
        deployment.configure_gateway()
        deployment.configure_monitor()

    # DB
    try:
        init_db()
        if not get_user(settings.ADMIN_USERNAME):
            if not settings.ADMIN_PASSWORD:
                logger.error("ADMIN_PASSWORD no definido en .env")
            else:
                err = validate_password_strength(settings.ADMIN_PASSWORD)
                if err:
                    logger.error(f"ADMIN_PASSWORD invalido: {err}")
                else:
                    create_user(
                        settings.ADMIN_USERNAME,
                        hash_password(settings.ADMIN_PASSWORD),
                        is_admin=True,
                    )
                    logger.info(
                        f"Usuario admin '{settings.ADMIN_USERNAME}' creado"
                    )
    except Exception as e:
        logger.error(f"Error inicializando DB: {e}")

    # Rate Limiter
    redis_ok = await rate_limiter.ping()
    logger.info(
        f"Rate limiting backend: {'REDIS' if redis_ok else 'IN-MEMORY'}"
    )

    # DHCP (arranca ANTES del monitor para que el hotspot suba)
    if settings.DHCP_ENABLED and deployment.mode in (
        DeploymentMode.GATEWAY, DeploymentMode.HYBRID
    ):
        try:
            dhcp_ok = start_dhcp_server_sync(settings.DHCP_CONFIG_PATH)
            if dhcp_ok:
                logger.info(
                    f"DHCP Server activo "
                    f"(subnet={settings.INTERNAL_SUBNET}, "
                    f"gw={settings.INTERNAL_GATEWAY_IP})"
                )
                await asyncio.sleep(3)
            else:
                logger.warning("DHCP Server no se pudo iniciar")
        except Exception as e:
            logger.error(f"Error iniciando DHCP: {e}")

    # >>> Roles de red AHORA que el hotspot existe <<<
    from app.network.network_roles import network_roles
    network_roles.discover()
    logger.info("Roles de red descubiertos (post-DHCP)")

    # Modo PRO
    try:
        from app.pro import auto_quarantine, network_control
        if deployment.internal_ip:
            network_control.set_gateway_info(deployment.internal_iface)
        auto_quarantine.set_callback(alert_callback)
        auto_quarantine.start()
        logger.info(
            f"Auto-Quarantine activo "
            f"(threshold={auto_quarantine.QUARANTINE_THRESHOLD})"
        )
    except Exception as e:
        logger.warning(f"Modo PRO no inicializado: {e}")

    # Native module
    if NativeModuleLoader.is_available():
        logger.info("Modulo nativo C++ cargado")
        if settings.MONITOR_MODE == "explicit":
            selected = settings.MONITOR_INTERFACES
            logger.info(f"Modo EXPLICIT: monitoreando {selected}")
        else:
            selected = None
            logger.info("Modo AUTO: detectando interfaces UP...")
        if network_monitor.start(selected):
            logger.info(
                f"Monitor de red iniciado en: {network_monitor.interfaces}"
            )
        else:
            logger.warning("No se pudo iniciar el monitor")
    else:
        logger.warning("Modulo nativo no disponible")

    # Packet Filter
    packet_filter.set_packet_callback(packet_callback)
    try:
        if await packet_filter.start():
            logger.info(
                f"Packet filter activo (modo {settings.PACKET_FILTER_MODE})"
            )
        else:
            logger.info("Packet filter no activo")
    except Exception as e:
        logger.warning(f"Packet filter no iniciado: {e}")

    # Gateway Enforcer
    if settings.ENFORCER_ENABLED and deployment.mode in (
        DeploymentMode.GATEWAY, DeploymentMode.HYBRID
    ):
        gateway_enforcer.set_alert_callback(alert_callback)
        if gateway_enforcer.start():
            logger.info("Gateway enforcer activo")

    # Deauth
    deauth_detector.set_alert_callback(alert_callback)
    if deauth_detector.start():
        logger.info("Monitor de deauth WiFi activo")
    elif platform.system() != "Windows":
        logger.warning("Monitor de deauth no iniciado")

    # Ransomware
    ransomware_detector.set_alert_callback(alert_callback)
    logger.info("Detector de ransomware activo")

    # Background jobs
    tasks = [
        asyncio.create_task(_purge_job()),
        asyncio.create_task(_backup_job()),
        asyncio.create_task(_health_check_job()),
        asyncio.create_task(_dhcp_sync_job()),
        asyncio.create_task(_roles_refresh_job()),
    ]
    logger.info(f"Background jobs activos: {len(tasks)}")

    app.state.deployment = deployment

    logger.info("=" * 62)
    logger.info("Servidor listo.")
    logger.info("=" * 62)

    yield

    # ═══════════════════════════════════════════════════════════════
    # SHUTDOWN ROBUSTO
    # ═══════════════════════════════════════════════════════════════
    logger.info("=" * 62)
    logger.info("Deteniendo servicios...")
    logger.info("=" * 62)

    # 1. Cancelar background jobs
    logger.info("[SHUTDOWN 1/7] Cancelando background jobs...")
    for task in tasks:
        task.cancel()
    try:
        await asyncio.wait_for(
            asyncio.gather(*tasks, return_exceptions=True),
            timeout=3.0,
        )
        logger.info("            Background jobs cancelados")
    except asyncio.TimeoutError:
        logger.warning("            Jobs no cancelaron a tiempo")

    # 2. Auto-quarantine (usa Event, es instantaneo)
    logger.info("[SHUTDOWN 2/7] Deteniendo auto_quarantine...")
    try:
        from app.pro import auto_quarantine
        auto_quarantine.stop()
        logger.info("            auto_quarantine detenido")
    except Exception as e:
        logger.warning(f"            auto_quarantine: {e}")

    # 3. DHCP (libera NAT + sockets)
    logger.info("[SHUTDOWN 3/7] Deteniendo DHCP server...")
    try:
        stop_dhcp_server()
        logger.info("            DHCP detenido")
    except Exception as e:
        logger.warning(f"            DHCP: {e}")

    # 4. Gateway enforcer (usa Event, es instantaneo)
    logger.info("[SHUTDOWN 4/7] Deteniendo gateway_enforcer...")
    try:
        gateway_enforcer.stop()
        logger.info("            gateway_enforcer detenido")
    except Exception as e:
        logger.warning(f"            gateway_enforcer: {e}")

    # 5. Packet filter (async, cierra handles WinDivert)
    logger.info("[SHUTDOWN 5/7] Deteniendo packet_filter...")
    try:
        await asyncio.wait_for(packet_filter.stop(), timeout=5.0)
        logger.info("            packet_filter detenido")
    except asyncio.TimeoutError:
        logger.warning("            packet_filter: TIMEOUT")
    except Exception as e:
        logger.warning(f"            packet_filter: {e}")

    # 6. Deauth + Monitor mode
    logger.info("[SHUTDOWN 6/7] Deteniendo deauth + monitor_mode...")
    try:
        deauth_detector.stop()
    except Exception:
        pass
    try:
        monitor_mode.stop()
    except Exception:
        pass
    logger.info("            deauth + monitor_mode detenidos")

    # 7. Network monitor (C++). Ahora SI es seguro porque ya
    #    removimos sniffer_->stop() y usamos timeout de 250ms.
    logger.info("[SHUTDOWN 7/7] Deteniendo network_monitor (C++)...")
    try:
        await asyncio.wait_for(
            asyncio.to_thread(network_monitor.stop),
            timeout=10.0,
        )
        logger.info("            network_monitor detenido")
    except asyncio.TimeoutError:
        logger.warning(
            "            network_monitor: TIMEOUT (10s) - "
            "continuando de todas formas"
        )
    except Exception as e:
        logger.warning(f"            network_monitor: {e}")

    logger.info("=" * 62)
    logger.info("Shutdown completado. Forzando salida del proceso.")
    logger.info("=" * 62)

    for handler in logging.getLogger().handlers:
        try:
            handler.flush()
        except Exception:
            pass

    import os
    os._exit(0)


app = FastAPI(
    title="Security Center API",
    description="Servidor de ciberseguridad para mini-empresa",
    version="2.0.0",
    lifespan=lifespan,
    docs_url="/docs" if (
        settings.DEBUG or settings.HOST in ("127.0.0.1", "localhost")
    ) else None,
    redoc_url=None,
)

app.add_middleware(SecurityHeadersMiddleware, is_https=settings.HTTPS)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
    max_age=600,
)
app.add_middleware(RateLimiterMiddleware)
app.add_middleware(ThreatDetectorMiddleware)
app.add_middleware(WAFMiddleware)

app.include_router(auth.router, prefix="/api/auth", tags=["auth"])
app.include_router(admin.router, prefix="/api/admin", tags=["admin"])
app.include_router(alerts.router, prefix="/api", tags=["alerts"])
app.include_router(users.router, prefix="/api/admin/users", tags=["users"])
app.include_router(pro.router, prefix="/api", tags=["pro"])

app.mount(
    "/static",
    StaticFiles(directory=str(settings.STATIC_DIR)),
    name="static",
)


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "version": "2.0.0",
        "platform": platform.system(),
        "native": NativeModuleLoader.is_available(),
        "monitor_running": network_monitor.is_running,
        "monitor_interface": network_monitor.interface,
        "packet_filter_mode": settings.PACKET_FILTER_MODE,
        "uptime_seconds": time.time() - START_TIME,
    }


@app.get("/")
async def root():
    return {"message": "Security Center API", "version": "2.0.0",
            "admin": "/admin"}


@app.get("/admin")
async def admin_panel():
    return FileResponse(settings.STATIC_DIR / "index.html")


@app.get("/login")
async def login_page():
    return FileResponse(settings.STATIC_DIR / "login.html")