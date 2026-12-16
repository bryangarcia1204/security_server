"""Endpoints de administracion: stats, config, firewall, whitelist, audit."""
import functools
import ipaddress
import platform
import subprocess
import time
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from app.auth import require_admin
from app.config import settings, reload_settings
from app.db import (
    audit, block_ip_db, count_alerts, count_users, get_audit_log,
    get_blocked_ips, get_dynamic_config, get_all_dynamic_config,
    get_whitelist, is_blocked, is_whitelisted, set_dynamic_config,
    unblock_ip_db, add_to_whitelist, remove_from_whitelist,
    get_alert_stats_hourly, get_top_source_ips, get_alert_types,
    delete_alert, clear_alerts,
)
from app.models import (
    BlockIPRequest, ConfigUpdateRequest, StatsResponse, WhitelistRequest,
)
from app.network.monitor import network_monitor, NativeModuleLoader
from app.network.wifi_monitor import deauth_detector
from app.network.ransomware_monitor import ransomware_detector

router = APIRouter()
START_TIME = time.time()


# ══════════════════════════════════════════════════════════════════════
# AUDIT DECORATOR
# ══════════════════════════════════════════════════════════════════════

def audit_action(action: str):
    def decorator(func):
        @functools.wraps(func)
        async def wrapper(*args, **kwargs):
            request: Request = kwargs.get("request")
            user = kwargs.get("user") or {}
            try:
                result = await func(*args, **kwargs)
                ip = request.client.host if request else "unknown"
                audit(user.get("sub", "unknown"), action, "", ip, "success")
                return result
            except HTTPException as e:
                ip = request.client.host if request else "unknown"
                audit(user.get("sub", "unknown"), action, "",
                      ip, f"error:{e.status_code}")
                raise
        return wrapper
    return decorator


# ══════════════════════════════════════════════════════════════════════
# STATS
# ══════════════════════════════════════════════════════════════════════

@router.get("/stats", response_model=StatsResponse)
async def get_stats(user: dict = Depends(require_admin)):
    native = network_monitor.get_stats()
    blocked = get_blocked_ips()
    return StatsResponse(
        total_alerts=count_alerts(),
        blocked_ips=len(blocked),
        packets_processed=native.get("packets_processed", 0),
        uptime_seconds=time.time() - START_TIME,
        platform=platform.system(),
        threats_by_type=native.get("threat_counters", {}),
        native_module_loaded=NativeModuleLoader.is_available(),
        waf_enabled=True,
        xdp_enabled=False,
        wifi_monitor_running=deauth_detector.running,
        ransomware_monitor_running=True,
        wifi_interface=settings.WIFI_MONITOR_INTERFACE,
        packet_filter_mode=settings.PACKET_FILTER_MODE,
        total_users=count_users(),
        monitor_running=network_monitor.is_running,
        deployment_mode=settings.DEPLOYMENT_MODE,
        deauth_threshold=settings.DEAUTH_THRESHOLD,
        deauth_window=settings.DEAUTH_WINDOW,
        ransomware_smb_threshold_mb=settings.RANSOMWARE_SMB_THRESHOLD_MB,
    )


@router.get("/traffic")
async def get_traffic(user: dict = Depends(require_admin)):
    native = network_monitor.get_stats()
    return native.get("traffic_stats", {})


# ══════════════════════════════════════════════════════════════════════
# ALERTS AGREGACIONES
# ══════════════════════════════════════════════════════════════════════

@router.get("/alerts/stats")
async def alerts_stats(hours: int = 24, user: dict = Depends(require_admin)):
    return {
        "hourly": get_alert_stats_hourly(hours),
        "top_ips": get_top_source_ips(10),
        "types": get_alert_types(),
    }


@router.delete("/alerts/{alert_id}")
async def delete_alert_endpoint(
    alert_id: int,
    request: Request,
    user: dict = Depends(require_admin),
):
    if not delete_alert(alert_id):
        raise HTTPException(404, "Alerta no encontrada")
    ip = request.client.host if request.client else "unknown"
    audit(user.get("sub"), "alert_delete", str(alert_id), ip)
    return {"status": "deleted"}


@router.delete("/alerts")
async def clear_alerts_endpoint(
    request: Request,
    user: dict = Depends(require_admin),
):
    count = clear_alerts()
    ip = request.client.host if request.client else "unknown"
    audit(user.get("sub"), "alerts_clear_all", f"{count} alerts", ip)
    return {"status": "cleared", "count": count}


# ══════════════════════════════════════════════════════════════════════
# FIREWALL
# ══════════════════════════════════════════════════════════════════════

@router.get("/firewall/blocked")
async def get_blocked(user: dict = Depends(require_admin)):
    return get_blocked_ips()


@router.post("/firewall/block")
async def block_ip(
    req: BlockIPRequest,
    request: Request,
    user: dict = Depends(require_admin),
):
    try:
        ipaddress.ip_address(req.ip)
    except ValueError:
        raise HTTPException(400, "IP invalida")

    if is_blocked(req.ip):
        raise HTTPException(400, "IP ya bloqueada")

    if is_whitelisted(req.ip):
        raise HTTPException(
            400,
            "IP esta en whitelist. Quitar de whitelist primero."
        )

    if not _apply_firewall(req.ip, block=True):
        raise HTTPException(500, "No se pudo aplicar regla de firewall")

    expires_at = (
        time.time() + req.duration_seconds if req.duration_seconds else None
    )
    block_ip_db(req.ip, req.reason or "", expires_at, user.get("sub", "unknown"))

    ip = request.client.host if request.client else "unknown"
    audit(user.get("sub", "unknown"), "firewall_block", req.ip, ip,
          f"reason={req.reason}")

    return {"status": "blocked", "ip": req.ip}


@router.post("/firewall/unblock")
async def unblock_ip(
    req: BlockIPRequest,
    request: Request,
    user: dict = Depends(require_admin),
):
    if not is_blocked(req.ip):
        raise HTTPException(400, "IP no bloqueada")

    if not _apply_firewall(req.ip, block=False):
        raise HTTPException(500, "No se pudo eliminar regla")

    unblock_ip_db(req.ip)

    ip = request.client.host if request.client else "unknown"
    audit(user.get("sub", "unknown"), "firewall_unblock", req.ip, ip)

    return {"status": "unblocked", "ip": req.ip}


def _apply_firewall(ip: str, block: bool) -> bool:
    system = platform.system()
    try:
        if system == "Linux":
            action = "-A" if block else "-D"
            subprocess.run(
                ["iptables", action, "INPUT", "-s", ip, "-j", "DROP"],
                check=True, capture_output=True, timeout=10,
            )
        elif system == "Windows":
            if block:
                subprocess.run(
                    ["netsh", "advfirewall", "firewall", "add", "rule",
                     f"name=Block_{ip}", "dir=in", "action=block",
                     f"remoteip={ip}"],
                    check=True, capture_output=True, timeout=10,
                )
            else:
                subprocess.run(
                    ["netsh", "advfirewall", "firewall", "delete", "rule",
                     f"name=Block_{ip}"],
                    check=True, capture_output=True, timeout=10,
                )
        else:
            return False
        return True
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired,
            FileNotFoundError):
        return False


# ══════════════════════════════════════════════════════════════════════
# WHITELIST
# ══════════════════════════════════════════════════════════════════════

@router.get("/whitelist")
async def get_whitelist_endpoint(user: dict = Depends(require_admin)):
    return get_whitelist()


@router.post("/whitelist")
async def add_whitelist(
    req: WhitelistRequest,
    request: Request,
    user: dict = Depends(require_admin),
):
    try:
        ipaddress.ip_address(req.ip)
    except ValueError:
        raise HTTPException(400, "IP invalida")
    if is_whitelisted(req.ip):
        raise HTTPException(400, "IP ya en whitelist")
    add_to_whitelist(req.ip, req.reason or "", user.get("sub", "unknown"))
    ip = request.client.host if request.client else "unknown"
    audit(user.get("sub"), "whitelist_add", req.ip, ip, req.reason or "")
    return {"status": "added", "ip": req.ip}


@router.delete("/whitelist/{ip}")
async def remove_whitelist(
    ip: str,
    request: Request,
    user: dict = Depends(require_admin),
):
    if not remove_from_whitelist(ip):
        raise HTTPException(404, "IP no en whitelist")
    client_ip = request.client.host if request.client else "unknown"
    audit(user.get("sub"), "whitelist_remove", ip, client_ip)
    return {"status": "removed", "ip": ip}


# ══════════════════════════════════════════════════════════════════════
# AUDIT LOG
# ══════════════════════════════════════════════════════════════════════

@router.get("/audit")
async def get_audit(
    limit: int = 100,
    user: dict = Depends(require_admin),
):
    return get_audit_log(limit=limit)


# ══════════════════════════════════════════════════════════════════════
# LOGS
# ══════════════════════════════════════════════════════════════════════

@router.get("/logs/tail")
async def tail_logs(
    lines: int = 100,
    user: dict = Depends(require_admin),
):
    lines = min(max(lines, 10), 1000)
    try:
        log_file = settings.LOG_DIR / "security.log"
        if not log_file.exists():
            return {"lines": []}
        with open(log_file, "r", encoding="utf-8", errors="replace") as f:
            all_lines = f.readlines()
            return {"lines": all_lines[-lines:]}
    except Exception as e:
        return {"lines": [], "error": str(e)}


# ══════════════════════════════════════════════════════════════════════
# SYSTEM INFO
# ══════════════════════════════════════════════════════════════════════

@router.get("/system/info")
async def system_info(user: dict = Depends(require_admin)):
    import os
    import sys
    return {
        "platform": platform.system(),
        "platform_release": platform.release(),
        "platform_version": platform.version(),
        "python_version": sys.version,
        "cpu_count": os.cpu_count(),
        "pid": os.getpid(),
        "cwd": os.getcwd(),
        "uptime_seconds": time.time() - START_TIME,
        "started_at": START_TIME,
        "total_alerts": count_alerts(),
        "total_users": count_users(),
        "blocked_ips": len(get_blocked_ips()),
        "whitelisted_ips": len(get_whitelist()),
    }


# ══════════════════════════════════════════════════════════════════════
# CONFIG (runtime editable)
# ══════════════════════════════════════════════════════════════════════

@router.get("/config")
async def get_config(user: dict = Depends(require_admin)):
    """
    Devuelve la configuracion actual (settings + overrides dinamicos).
    NO incluye secretos.
    """
    dynamic = get_all_dynamic_config()
    return {
        "static": {
            "rate_limit_requests": settings.RATE_LIMIT_REQUESTS,
            "rate_limit_window": settings.RATE_LIMIT_WINDOW,
            "packet_filter_mode": settings.PACKET_FILTER_MODE,
            "packet_filter_sample_rate": settings.PACKET_FILTER_SAMPLE_RATE,
            "deauth_enabled": True,
            "ransomware_enabled": True,
            "block_c2_enabled": True,
            "deauth_threshold": settings.DEAUTH_THRESHOLD,
            "deauth_window": settings.DEAUTH_WINDOW,
            "ransomware_smb_threshold_mb": settings.RANSOMWARE_SMB_THRESHOLD_MB,
        },
        "dynamic": dynamic,
        "settings_file": str(settings.SETTINGS_FILE),
    }


@router.put("/config")
async def update_config(
    req: ConfigUpdateRequest,
    request: Request,
    user: dict = Depends(require_admin),
):
    """
    Actualiza configuracion en runtime.
    Los cambios se persisten en la tabla dynamic_config (sobreviven reinicio).
    """
    updated = {}
    changes = req.model_dump(exclude_unset=True, exclude_none=True)
    if not changes:
        raise HTTPException(400, "Sin cambios")

    for key, value in changes.items():
        try:
            set_dynamic_config(key, value, user.get("sub", "unknown"))
            updated[key] = value
        except ValueError as e:
            raise HTTPException(400, str(e))

    ip = request.client.host if request.client else "unknown"
    audit(
        user.get("sub", "unknown"),
        "config_update",
        ",".join(updated.keys()),
        ip,
        str(updated),
    )

    # Aplicar en caliente los cambios que soporten hot-reload
    _apply_hot_config(updated)

    return {
        "status": "updated",
        "changes": updated,
        "note": "Algunos cambios requieren reinicio del servidor",
    }


@router.post("/config/reload")
async def reload_config(user: dict = Depends(require_admin)):
    """Recarga config/settings.json sin reiniciar el proceso."""
    result = reload_settings()
    return result


def _apply_hot_config(changes: dict):
    """Aplica en caliente los cambios que no requieren reinicio."""
    # packet_filter_mode: se lee de settings, no se puede cambiar en runtime
    # sin reiniciar el middleware. Solo loguear.
    if "packet_filter_mode" in changes:
        import logging
        logging.getLogger(__name__).info(
            f"packet_filter_mode cambiado a {changes['packet_filter_mode']}. "
            f"Requiere reinicio del servidor para surtir efecto."
        )


# ══════════════════════════════════════════════════════════════════════
# DHCP
# ══════════════════════════════════════════════════════════════════════

@router.get("/dhcp/status")
async def dhcp_status(user: dict = Depends(require_admin)):
    try:
        from app.dhcp.dhcp_runner import get_dhcp_instance
        inst = get_dhcp_instance()
        if not inst:
            return {"running": False}
        return {
            "running": inst.running,
            "server_id": inst.server_ip,
            "pool_start": inst.start_ip,
            "pool_end": inst.end_ip,
            "stats": inst.get_stats(),
        }
    except Exception as e:
        return {"running": False, "error": str(e)}


@router.get("/dhcp/leases")
async def dhcp_leases(user: dict = Depends(require_admin)):
    try:
        from app.dhcp.dhcp_runner import get_dhcp_instance
        inst = get_dhcp_instance()
        if not inst:
            return []
        leases = inst.get_active_leases()
        return [
            {
                "ip": l.ip,
                "mac": l.mac,
                "hostname": l.hostname,
                "start_time": l.start_time.timestamp(),
                "end_time": l.end_time.timestamp(),
                "last_renew": l.last_renew.timestamp(),
            }
            for l in leases
        ]
    except Exception as e:
        return []


# ══════════════════════════════════════════════════════════════════════
# DEPLOYMENT
# ══════════════════════════════════════════════════════════════════════

@router.get("/deployment/info")
async def deployment_info(request: Request, user: dict = Depends(require_admin)):
    deployment = getattr(request.app.state, "deployment", None)
    if not deployment:
        return {"mode": "unknown"}
    return deployment.get_info()


@router.get("/gateway/clients")
async def gateway_clients(user: dict = Depends(require_admin)):
    from app.network.gateway_enforcer import gateway_enforcer
    return gateway_enforcer.get_clients()


@router.get("/gateway/stats")
async def gateway_stats(user: dict = Depends(require_admin)):
    from app.network.gateway_enforcer import gateway_enforcer
    return gateway_enforcer.get_stats()

# ══════════════════════════════════════════════════════════════════════
# INTERFACES (listado para el panel)
# ══════════════════════════════════════════════════════════════════════

@router.get("/interfaces")
async def list_interfaces(user: dict = Depends(require_admin)):
    """Lista todas las interfaces disponibles para monitorear."""
    from app.network.monitor import network_monitor
    available = network_monitor.list_interfaces()
    return {
        "mode": settings.MONITOR_MODE,
        "explicit_list": settings.MONITOR_INTERFACES,
        "exclude_loopback": settings.MONITOR_EXCLUDE_LOOPBACK,
        "exclude_virtual": settings.MONITOR_EXCLUDE_VIRTUAL,
        "available": available,
        "currently_monitoring": network_monitor.interfaces,
    }


@router.get("/interfaces/suggest")
async def suggest_interfaces(user: dict = Depends(require_admin)):
    """Sugiere que interfaces monitorear segun la config actual."""
    from app.network.monitor import network_monitor, InterfaceSelector
    available = network_monitor.list_interfaces()
    suggested = InterfaceSelector.select(available)
    return {"suggested": suggested}