"""Endpoints del Modo PRO: control total de red."""
import logging
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field, constr

from app.auth import require_admin
from app.db import audit
from app.pro import (
    flow_tracker, device_registry, dns_sinkhole, policy_engine,
    traffic_shaper, network_control, auto_quarantine, DeviceState,
    Policy,
)

logger = logging.getLogger(__name__)
router = APIRouter()


# ══════════════════════════════════════════════════════════════════════
# MODELOS
# ══════════════════════════════════════════════════════════════════════

class DeviceActionRequest(BaseModel):
    mac: str = Field(..., min_length=11, max_length=17)
    reason: Optional[str] = Field(None, max_length=200)


class BandwidthRequest(BaseModel):
    mac: str
    kbps: int = Field(..., ge=0, le=1_000_000)


class DeviceStateRequest(BaseModel):
    mac: str
    state: str  # authorized | guest | quarantine | blocked


class BlockDomainRequest(BaseModel):
    pattern: str = Field(..., min_length=3, max_length=253)
    category: str = Field("custom", max_length=32)
    reason: Optional[str] = Field(None, max_length=200)


class WhitelistDomainRequest(BaseModel):
    domain: str = Field(..., min_length=3, max_length=253)


class PolicyRequest(BaseModel):
    name: str = Field(..., min_length=3, max_length=64)
    description: str = Field("", max_length=500)
    enabled: bool = True
    priority: int = Field(100, ge=1, le=1000)
    target_macs: List[str] = []
    target_ips: List[str] = []
    blocked_domains: List[str] = []
    blocked_ports: List[int] = []
    blocked_apps: List[str] = []
    schedule_start: Optional[str] = None
    schedule_end: Optional[str] = None
    schedule_days: List[int] = []
    action: str = "block"
    rate_limit_kbps: int = 0


# ══════════════════════════════════════════════════════════════════════
# FLOW TRACKER
# ══════════════════════════════════════════════════════════════════════

@router.get("/pro/flows")
async def get_flows(
    limit: int = Query(200, ge=1, le=2000),
    active_only: bool = Query(False),
    user: dict = Depends(require_admin),
):
    """Lista todos los flows activos y recientes."""
    return {
        "flows": flow_tracker.get_flows(limit=limit, active_only=active_only),
        "stats": flow_tracker.get_stats(),
    }


@router.get("/pro/flows/device/{ip}")
async def get_device_flows(ip: str, user: dict = Depends(require_admin)):
    return flow_tracker.get_flows_by_device(ip)


# ══════════════════════════════════════════════════════════════════════
# DEVICE REGISTRY
# ══════════════════════════════════════════════════════════════════════

@router.get("/pro/devices")
async def list_devices(
    limit: int = Query(500, ge=1, le=2000),
    user: dict = Depends(require_admin),
):
    return {
        "devices": device_registry.get_all(limit=limit),
        "stats": device_registry.get_stats(),
    }


@router.get("/pro/devices/{mac}")
async def get_device(mac: str, user: dict = Depends(require_admin)):
    device = device_registry.get_by_mac(mac)
    if not device:
        raise HTTPException(404, "Dispositivo no encontrado")
    return device.to_dict()


@router.post("/pro/devices/state")
async def set_device_state(
    req: DeviceStateRequest,
    request: Request,
    user: dict = Depends(require_admin),
):
    try:
        state = DeviceState(req.state)
    except ValueError:
        raise HTTPException(400, f"Estado invalido: {req.state}")

    device_registry.set_state(req.mac, state)

    ip = request.client.host if request.client else "unknown"
    audit(user.get("sub"), "device_state_change", req.mac, ip,
          f"state={state.value}")

    return {"status": "updated", "mac": req.mac, "state": state.value}


@router.post("/pro/devices/bandwidth")
async def set_bandwidth(
    req: BandwidthRequest,
    request: Request,
    user: dict = Depends(require_admin),
):
    device = device_registry.get_by_mac(req.mac)
    if not device:
        raise HTTPException(404, "Dispositivo no encontrado")

    success = traffic_shaper.set_limit(device.ip, req.kbps)
    if not success:
        raise HTTPException(500, "No se pudo aplicar el limite")

    device_registry.set_bandwidth_limit(req.mac, req.kbps)

    ip = request.client.host if request.client else "unknown"
    audit(user.get("sub"), "device_bandwidth", req.mac, ip,
          f"kbps={req.kbps}")

    return {
        "status": "applied",
        "mac": req.mac,
        "kbps": req.kbps,
    }


# ══════════════════════════════════════════════════════════════════════
# KILL SWITCH / QUARANTINE
# ══════════════════════════════════════════════════════════════════════

@router.post("/pro/kill")
async def kill_device(
    req: DeviceActionRequest,
    request: Request,
    user: dict = Depends(require_admin),
):
    device = device_registry.get_by_mac(req.mac)
    ip = device.ip if device else None

    success = network_control.kill_device(req.mac, ip)
    if not success:
        raise HTTPException(500, "No se pudo cortar el dispositivo")

    device_registry.set_state(req.mac, DeviceState.BLOCKED)

    client_ip = request.client.host if request.client else "unknown"
    audit(user.get("sub"), "kill_switch", req.mac, client_ip,
          f"reason={req.reason or 'manual'}")

    return {"status": "killed", "mac": req.mac}


@router.post("/pro/unkill")
async def unkill_device(
    req: DeviceActionRequest,
    request: Request,
    user: dict = Depends(require_admin),
):
    success = network_control.unkill_device(req.mac)
    if not success:
        raise HTTPException(500, "No se pudo restaurar")

    device_registry.set_state(req.mac, DeviceState.AUTHORIZED)
    auto_quarantine.reset_score(req.mac)

    ip = request.client.host if request.client else "unknown"
    audit(user.get("sub"), "unkill_switch", req.mac, ip)

    return {"status": "restored", "mac": req.mac}


@router.post("/pro/quarantine")
async def quarantine_device(
    req: DeviceActionRequest,
    request: Request,
    user: dict = Depends(require_admin),
):
    device = device_registry.get_by_mac(req.mac)
    ip = device.ip if device else None

    success = network_control.quarantine_device(req.mac, ip)
    if not success:
        raise HTTPException(500, "No se pudo aislar")

    device_registry.set_state(req.mac, DeviceState.QUARANTINE)

    client_ip = request.client.host if request.client else "unknown"
    audit(user.get("sub"), "quarantine", req.mac, client_ip)

    return {"status": "quarantined", "mac": req.mac}


@router.post("/pro/release")
async def release_device(
    req: DeviceActionRequest,
    request: Request,
    user: dict = Depends(require_admin),
):
    device = device_registry.get_by_mac(req.mac)
    ip = device.ip if device else None

    success = network_control.release_device(req.mac, ip)
    if not success:
        raise HTTPException(500, "No se pudo liberar")

    device_registry.set_state(req.mac, DeviceState.AUTHORIZED)

    client_ip = request.client.host if request.client else "unknown"
    audit(user.get("sub"), "release", req.mac, client_ip)

    return {"status": "released", "mac": req.mac}


@router.post("/pro/kill-tcp/{ip}")
async def kill_tcp(
    ip: str,
    port: Optional[int] = None,
    user: dict = Depends(require_admin),
):
    """Termina conexiones TCP de una IP via RST injection."""
    count = network_control.terminate_tcp_connections(ip, port)
    return {"status": "terminated", "ip": ip, "connections_killed": count}


@router.get("/pro/control/state")
async def get_control_state(user: dict = Depends(require_admin)):
    return network_control.get_state()


# ══════════════════════════════════════════════════════════════════════
# DNS SINKHOLE
# ══════════════════════════════════════════════════════════════════════

@router.get("/pro/dns/blocked")
async def get_blocked_domains(
    limit: int = Query(500, ge=1, le=5000),
    user: dict = Depends(require_admin),
):
    return {
        "blocked": dns_sinkhole.get_blocked(limit=limit),
        "stats": dns_sinkhole.get_stats(),
    }


@router.post("/pro/dns/block")
async def block_domain(
    req: BlockDomainRequest,
    request: Request,
    user: dict = Depends(require_admin),
):
    dns_sinkhole.block(req.pattern, req.category, req.reason or "")
    ip = request.client.host if request.client else "unknown"
    audit(user.get("sub"), "dns_block", req.pattern, ip,
          f"category={req.category}")
    return {"status": "blocked", "pattern": req.pattern}


@router.delete("/pro/dns/block/{pattern:path}")
async def unblock_domain(
    pattern: str,
    request: Request,
    user: dict = Depends(require_admin),
):
    if not dns_sinkhole.unblock(pattern):
        raise HTTPException(404, "Dominio no estaba bloqueado")
    ip = request.client.host if request.client else "unknown"
    audit(user.get("sub"), "dns_unblock", pattern, ip)
    return {"status": "unblocked", "pattern": pattern}


@router.get("/pro/dns/whitelist")
async def get_dns_whitelist(user: dict = Depends(require_admin)):
    return dns_sinkhole.get_whitelist()


@router.post("/pro/dns/whitelist")
async def add_dns_whitelist(
    req: WhitelistDomainRequest,
    user: dict = Depends(require_admin),
):
    dns_sinkhole.whitelist_add(req.domain)
    return {"status": "whitelisted", "domain": req.domain}


@router.delete("/pro/dns/whitelist/{domain:path}")
async def remove_dns_whitelist(
    domain: str,
    user: dict = Depends(require_admin),
):
    dns_sinkhole.whitelist_remove(domain)
    return {"status": "removed", "domain": domain}


# ══════════════════════════════════════════════════════════════════════
# POLICIES
# ══════════════════════════════════════════════════════════════════════

@router.get("/pro/policies")
async def list_policies(user: dict = Depends(require_admin)):
    return policy_engine.list_policies()


@router.post("/pro/policies")
async def create_policy(
    req: PolicyRequest,
    request: Request,
    user: dict = Depends(require_admin),
):
    policy = Policy(
        name=req.name,
        description=req.description,
        enabled=req.enabled,
        priority=req.priority,
        target_macs=req.target_macs,
        target_ips=req.target_ips,
        blocked_domains=req.blocked_domains,
        blocked_ports=req.blocked_ports,
        blocked_apps=req.blocked_apps,
        schedule_start=req.schedule_start,
        schedule_end=req.schedule_end,
        schedule_days=req.schedule_days,
        action=req.action,
        rate_limit_kbps=req.rate_limit_kbps,
    )
    policy_engine.add_policy(policy)

    ip = request.client.host if request.client else "unknown"
    audit(user.get("sub"), "policy_create", req.name, ip)
    return {"status": "created", "name": req.name}


@router.delete("/pro/policies/{name}")
async def delete_policy(
    name: str,
    request: Request,
    user: dict = Depends(require_admin),
):
    if not policy_engine.remove_policy(name):
        raise HTTPException(404, "Politica no encontrada")
    ip = request.client.host if request.client else "unknown"
    audit(user.get("sub"), "policy_delete", name, ip)
    return {"status": "deleted", "name": name}


# ══════════════════════════════════════════════════════════════════════
# AUTO-QUARANTINE
# ══════════════════════════════════════════════════════════════════════

@router.get("/pro/auto-quarantine/scores")
async def get_scores(user: dict = Depends(require_admin)):
    return {
        "scores": auto_quarantine.get_scores(),
        "stats": auto_quarantine.get_stats(),
    }


@router.post("/pro/auto-quarantine/reset/{mac}")
async def reset_score(
    mac: str,
    request: Request,
    user: dict = Depends(require_admin),
):
    auto_quarantine.reset_score(mac)
    ip = request.client.host if request.client else "unknown"
    audit(user.get("sub"), "score_reset", mac, ip)
    return {"status": "reset", "mac": mac}


# ══════════════════════════════════════════════════════════════════════
# DASHBOARD PRO
# ══════════════════════════════════════════════════════════════════════

@router.get("/pro/dashboard")
async def pro_dashboard(user: dict = Depends(require_admin)):
    """Resumen completo del estado de control de red."""
    return {
        "flows": flow_tracker.get_stats(),
        "devices": device_registry.get_stats(),
        "dns": dns_sinkhole.get_stats(),
        "policies": len(policy_engine.list_policies()),
        "control": network_control.get_state(),
        "auto_quarantine": auto_quarantine.get_stats(),
        "bandwidth_limits": traffic_shaper.get_limits(),
    }

# ══════════════════════════════════════════════════════════════════════
# LAN SHIELD
# ══════════════════════════════════════════════════════════════════════

@router.get("/pro/lan-shield/stats")
async def lan_shield_stats(user: dict = Depends(require_admin)):
    from app.pro.lan_shield import lan_shield
    return lan_shield.get_stats()


@router.post("/pro/lan-shield/enable")
async def lan_shield_enable(user: dict = Depends(require_admin)):
    from app.pro.lan_shield import lan_shield
    lan_shield.enable()
    return {"status": "enabled"}


@router.post("/pro/lan-shield/disable")
async def lan_shield_disable(user: dict = Depends(require_admin)):
    from app.pro.lan_shield import lan_shield
    lan_shield.disable()
    return {"status": "disabled"}


@router.get("/pro/packet-filter/stats")
async def packet_filter_stats(user: dict = Depends(require_admin)):
    from app.network.packet_filter import packet_filter
    return packet_filter.get_stats()


# ══════════════════════════════════════════════════════════════════════
# PROTECCION LAN (dashboard)
# ══════════════════════════════════════════════════════════════════════

@router.get("/pro/lan-protection/summary")
async def lan_protection_summary(user: dict = Depends(require_admin)):
    """Resumen del estado de proteccion de la LAN."""
    from app.network.packet_filter import packet_filter
    from app.pro.lan_shield import lan_shield

    return {
        "packet_filter": packet_filter.get_stats(),
        "lan_shield": lan_shield.get_stats(),
        "protection_active": True,
        "notes": (
            "El trafico de la LAN esta siendo interceptado en la capa "
            "NETWORK_FORWARD. Los ataques detectados se bloquean "
            "automaticamente."
        ),
    }

# ══════════════════════════════════════════════════════════════════════
# NETWORK ROLES
# ══════════════════════════════════════════════════════════════════════

from fastapi import Query


@router.get("/pro/network/roles")
async def get_network_roles(user: dict = Depends(require_admin)):
    """Retorna la clasificacion de interfaces y roles."""
    from app.network.network_roles import network_roles
    return network_roles.get_info()


@router.get("/pro/network/classify")
async def classify_traffic(
    src: str = Query(...),
    dst: str = Query(...),
    src_port: int = Query(0),
    dst_port: int = Query(0),
    user: dict = Depends(require_admin),
):
    """Utilidad de debug: clasifica un trafico dado."""
    from app.network.network_roles import network_roles
    role = network_roles.classify_traffic(src, dst, src_port, dst_port)
    return {
        "src": src,
        "dst": dst,
        "src_port": src_port,
        "dst_port": dst_port,
        "traffic_role": role.value,
        "src_is_internal": network_roles._is_internal(src),
        "dst_is_internal": network_roles._is_internal(dst),
        "src_is_server": network_roles.is_server_ip(src),
        "dst_is_server": network_roles.is_server_ip(dst),
        "src_is_provider": network_roles.is_provider_ip(src),
        "dst_is_provider": network_roles.is_provider_ip(dst),
    }


# ══════════════════════════════════════════════════════════════════════
# DHCP BRIDGE
# ══════════════════════════════════════════════════════════════════════

@router.get("/pro/dhcp/known-ips")
async def get_dhcp_known_ips(user: dict = Depends(require_admin)):
    from app.network.dhcp_bridge import dhcp_bridge
    return {
        "stats": dhcp_bridge.get_stats(),
        "known_ips": sorted(dhcp_bridge.get_known_ips()),
    }


@router.get("/pro/dhcp/leases")
async def get_dhcp_leases_endpoint(user: dict = Depends(require_admin)):
    from app.dhcp.dhcp_runner import get_dhcp_leases
    return get_dhcp_leases()


# ══════════════════════════════════════════════════════════════════════
# NAT INFO
# ══════════════════════════════════════════════════════════════════════

@router.get("/pro/nat/info")
async def get_nat_info(user: dict = Depends(require_admin)):
    try:
        from app.dhcp.util.nat_manager import NATManager
        from app.config import settings as _s
        nm = NATManager(_s.INTERNAL_SUBNET)
        return nm.get_info()
    except Exception as e:
        return {"error": str(e)}


@router.post("/pro/nat/verify")
async def verify_nat(user: dict = Depends(require_admin)):
    try:
        from app.dhcp.util.nat_manager import NATManager
        from app.config import settings as _s
        nm = NATManager(_s.INTERNAL_SUBNET)
        return {
            "server_internet": nm._verify_server_internet(),
            "external_iface": nm.external_iface,
            "internal_subnet": nm.internal_subnet,
        }
    except Exception as e:
        return {"error": str(e)}


# ══════════════════════════════════════════════════════════════════════
# LAN SHIELD
# ══════════════════════════════════════════════════════════════════════

@router.get("/pro/lan-shield/stats")
async def lan_shield_stats(user: dict = Depends(require_admin)):
    from app.pro.lan_shield import lan_shield
    return lan_shield.get_stats()


@router.post("/pro/lan-shield/enable")
async def lan_shield_enable(user: dict = Depends(require_admin)):
    from app.pro.lan_shield import lan_shield
    lan_shield.enable()
    return {"status": "enabled"}


@router.post("/pro/lan-shield/disable")
async def lan_shield_disable(user: dict = Depends(require_admin)):
    from app.pro.lan_shield import lan_shield
    lan_shield.disable()
    return {"status": "disabled"}


# ══════════════════════════════════════════════════════════════════════
# PACKET FILTER STATS
# ══════════════════════════════════════════════════════════════════════

@router.get("/pro/packet-filter/stats")
async def packet_filter_stats(user: dict = Depends(require_admin)):
    from app.network.packet_filter import packet_filter
    return packet_filter.get_stats()


@router.get("/pro/lan-protection/summary")
async def lan_protection_summary(user: dict = Depends(require_admin)):
    from app.network.packet_filter import packet_filter
    from app.pro.lan_shield import lan_shield
    from app.network.dhcp_bridge import dhcp_bridge
    from app.network.network_roles import network_roles

    return {
        "packet_filter": packet_filter.get_stats(),
        "lan_shield": lan_shield.get_stats(),
        "dhcp_bridge": dhcp_bridge.get_stats(),
        "network_roles": network_roles.get_info(),
        "protection_active": True,
    }
