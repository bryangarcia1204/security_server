"""
Network Roles: clasifica interfaces y trafico por ROL.

Roles de interfaz:
  - PROVIDER: interfaz WAN (conexion a Internet)
  - HOTSPOT:  interfaz LAN interna (clientes)
  - SERVER:   host del servidor mismo
  - MONITOR:  interfaz solo para captura pasiva
  - LOOPBACK: loopback

Roles de trafico (por direccion + zona):
  - INBOUND_TO_SERVER:    Internet -> Server (proteger server)
  - INBOUND_TO_CLIENT:    Internet -> Cliente LAN (proteger cliente)
  - OUTBOUND_FROM_SERVER: Server -> Internet (permitir, es el server)
  - OUTBOUND_FROM_CLIENT: Cliente LAN -> Internet (proteger, detectar C2)
  - LAN_TO_LAN:           Cliente LAN <-> Cliente LAN (aislar opcional)
  - ROGUE_LAN:            Cliente NO autorizado -> cualquier destino (BLOQUEAR)
"""
import ipaddress
import logging
import platform
import socket as _sock
import subprocess
from dataclasses import dataclass
from enum import Enum
from typing import List, Optional

from app.config import settings

logger = logging.getLogger(__name__)


class InterfaceRole(str, Enum):
    PROVIDER = "provider"   # WAN / Internet
    HOTSPOT = "hotspot"     # LAN interna
    SERVER = "server"       # el host mismo
    MONITOR = "monitor"     # captura pasiva
    LOOPBACK = "loopback"
    UNKNOWN = "unknown"


class TrafficRole(str, Enum):
    INBOUND_TO_SERVER = "inbound_to_server"
    INBOUND_TO_CLIENT = "inbound_to_client"
    OUTBOUND_FROM_SERVER = "outbound_from_server"
    OUTBOUND_FROM_CLIENT = "outbound_from_client"
    LAN_TO_LAN = "lan_to_lan"
    ROGUE_LAN = "rogue_lan"
    INTERNET_TO_INTERNET = "internet_to_internet"
    UNKNOWN = "unknown"


@dataclass
class NetworkRole:
    name: str
    ip: str
    netmask: str
    role: InterfaceRole
    is_up: bool


class NetworkRoles:
    """Clasifica interfaces y trafico por rol."""

    _VPN_MARKERS = (
        "protun", "wireguard", "wg", "openvpn", "ovpn", "tailscale",
        "zerotier", "nordlynx", "mullvad", "proton", "tap-windows",
        "tap0", "tun0", "utun", "ppp", "l2tp", "ipsec", "softether",
    )

    def __init__(self):
        self.interfaces: List[NetworkRole] = []
        self.server_ips: set = set()
        self.hotspot_iface: Optional[NetworkRole] = None
        self.hotspot_ip: Optional[str] = None
        self.provider_iface: Optional[NetworkRole] = None
        self.provider_ip: Optional[str] = None
        self.provider_gateway: Optional[str] = None

        try:
            self.internal_subnet = ipaddress.IPv4Network(
                settings.INTERNAL_SUBNET, strict=False
            )
        except Exception:
            self.internal_subnet = ipaddress.IPv4Network("192.168.53.0/24")

        self.server_lan_ip: Optional[str] = settings.INTERNAL_GATEWAY_IP

    # ══════════════════════════════════════════════════════════════
    # Descubrimiento
    # ══════════════════════════════════════════════════════════════
    def discover(self):
        """Descubre y clasifica todas las interfaces."""
        raw = self._list_interfaces()
        self.interfaces = []
        self.server_ips = set()

        for iface in raw:
            role = self._classify_interface(iface)
            nr = NetworkRole(
                name=iface["name"],
                ip=iface["ip"],
                netmask=iface["netmask"],
                role=role,
                is_up=iface["is_up"],
            )
            self.interfaces.append(nr)

            if iface["ip"]:
                self.server_ips.add(iface["ip"])

            if role == InterfaceRole.HOTSPOT:
                self.hotspot_iface = nr
                self.hotspot_ip = iface["ip"]
            elif role == InterfaceRole.PROVIDER:
                self.provider_iface = nr
                self.provider_ip = iface["ip"]

        self.provider_gateway = self._detect_provider_gateway()

        logger.info("=" * 70)
        logger.info("[ROLES] Interfaces clasificadas:")
        for i in self.interfaces:
            if i.role != InterfaceRole.LOOPBACK:
                logger.info(
                    f"  - {i.name:35s} {i.ip:15s} "
                    f"role={i.role.value:10s} up={i.is_up}"
                )
        logger.info(f"[ROLES] Server LAN IP: {self.server_lan_ip}")
        logger.info(f"[ROLES] Hotspot IP: {self.hotspot_ip}")
        logger.info(
            f"[ROLES] Provider IP: {self.provider_ip} "
            f"gw={self.provider_gateway}"
        )
        logger.info("=" * 70)

    def _list_interfaces(self) -> List[dict]:
        out = []
        try:
            if platform.system() == "Windows":
                ps = (
                    "Get-NetIPAddress -AddressFamily IPv4 | "
                    "Where-Object { $_.IPAddress -ne '127.0.0.1' } | "
                    "Select-Object InterfaceAlias, IPAddress, PrefixLength, "
                    "@{N='Status';E={(Get-NetAdapter -InterfaceIndex "
                    "$_.InterfaceIndex).Status}} | "
                    "ConvertTo-Json -Compress"
                )
                r = subprocess.run(
                    ["powershell", "-NoProfile", "-NonInteractive",
                     "-Command", ps],
                    capture_output=True, text=True, timeout=15,
                )
                if r.returncode != 0 or not r.stdout.strip():
                    return out
                import json as _json
                data = _json.loads(r.stdout)
                if isinstance(data, dict):
                    data = [data]
                for item in data:
                    prefix = int(item.get("PrefixLength", 24))
                    netmask = str(
                        ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask
                    )
                    out.append({
                        "name": item.get("InterfaceAlias", ""),
                        "ip": item.get("IPAddress", ""),
                        "netmask": netmask,
                        "is_up": item.get("Status") == "Up",
                    })
            else:
                import psutil
                addrs = psutil.net_if_addrs()
                stats = psutil.net_if_stats()
                for name, info in addrs.items():
                    ip = ""
                    netmask = ""
                    for a in info:
                        if a.family == _sock.AF_INET:
                            ip = a.address
                            netmask = a.netmask
                            break
                    if not ip:
                        continue
                    out.append({
                        "name": name,
                        "ip": ip,
                        "netmask": netmask,
                        "is_up": (
                            stats.get(name).isup if name in stats else False
                        ),
                    })
        except Exception as e:
            logger.error(f"[ROLES] Error listando interfaces: {e}")
        return out

    def _is_vpn_interface(self, name: str) -> bool:
        name_lower = name.lower()
        return any(m in name_lower for m in self._VPN_MARKERS)

    def _classify_interface(self, iface: dict) -> InterfaceRole:
        name = iface.get("name", "").lower()
        name_orig = iface.get("name", "")
        ip = iface.get("ip", "")

        if name in ("loopback", "lo", "loopback pseudo-interface 1"):
            return InterfaceRole.LOOPBACK

        # 1. ¿Está en la subred interna? → HOTSPOT
        try:
            ip_obj = ipaddress.IPv4Address(ip)
            if ip_obj in self.internal_subnet:
                return InterfaceRole.HOTSPOT
        except (ValueError, TypeError):
            pass

        # 2. ¿Es una interfaz VPN/overlay? → NO es provider
        if self._is_vpn_interface(name_orig):
            return InterfaceRole.UNKNOWN

        # 3. ¿Tiene ruta por defecto real? → PROVIDER
        if self._has_default_route(ip):
            return InterfaceRole.PROVIDER

        # 4. Cualquier otra IP (link-local, secundarias) → UNKNOWN
        if ip and not ip.startswith("169.254."):
            return InterfaceRole.UNKNOWN

        return InterfaceRole.UNKNOWN

    def _has_default_route(self, iface_ip: str) -> bool:
        """Verifica si esta interfaz tiene ruta por defecto."""
        try:
            if platform.system() == "Windows":
                ps = (
                    f"Get-NetRoute -DestinationPrefix '0.0.0.0/0' "
                    f"-ErrorAction SilentlyContinue | "
                    f"Where-Object {{ $_.NextHop -eq '0.0.0.0' "
                    f"-or $_.NextHop -ne '0.0.0.0' }} | "
                    f"ForEach-Object {{ "
                    f"  (Get-NetIPAddress -InterfaceIndex "
                    f"    $_.InterfaceIndex -AddressFamily IPv4 "
                    f"    -ErrorAction SilentlyContinue).IPAddress "
                    f"}}"
                )
                rc, out, _ = subprocess.run(
                    ["powershell", "-NoProfile", "-Command", ps],
                    capture_output=True, text=True, timeout=10,
                ).returncode, subprocess.run(
                    ["powershell", "-NoProfile", "-Command", ps],
                    capture_output=True, text=True, timeout=10,
                ).stdout, ""
                return iface_ip in out
            else:
                r = subprocess.run(
                    ["ip", "route", "show", "default"],
                    capture_output=True, text=True, timeout=5,
                )
                return iface_ip in r.stdout
        except Exception:
            # Si falla, asumir que SÍ (para no romper el flujo)
            return True

    def _detect_provider_gateway(self) -> Optional[str]:
        try:
            if platform.system() == "Windows":
                ps = (
                    "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | "
                    "Sort-Object RouteMetric | Select-Object -First 1)"
                    ".NextHop"
                )
                r = subprocess.run(
                    ["powershell", "-NoProfile", "-Command", ps],
                    capture_output=True, text=True, timeout=10,
                )
                gw = r.stdout.strip()
                return gw if gw and gw != "0.0.0.0" else None
            else:
                r = subprocess.run(
                    ["ip", "route", "show", "default"],
                    capture_output=True, text=True, timeout=5,
                )
                for line in r.stdout.splitlines():
                    if "via" in line:
                        parts = line.split()
                        return parts[parts.index("via") + 1]
        except Exception as e:
            logger.debug(f"[ROLES] Error detectando provider gateway: {e}")
        return None

    # ══════════════════════════════════════════════════════════════
    # Clasificacion de trafico
    # ══════════════════════════════════════════════════════════════
    def classify_traffic(self, src: str, dst: str,
                        src_port: int = 0,
                        dst_port: int = 0) -> TrafficRole:
        """Clasifica un paquete segun su origen/destino."""
        if dst_port in (67, 68, 53, 5353) or src_port in (67, 68, 53, 5353):
            return TrafficRole.INTERNET_TO_INTERNET

        src_private = self._is_internal(src)
        dst_private = self._is_internal(dst)

        src_is_server = src in self.server_ips or src == self.server_lan_ip
        dst_is_server = dst in self.server_ips or dst == self.server_lan_ip

        if src_private and dst_private:
            return TrafficRole.LAN_TO_LAN

        if src_is_server and not dst_private:
            return TrafficRole.OUTBOUND_FROM_SERVER

        if not src_private and dst_is_server:
            return TrafficRole.INBOUND_TO_SERVER

        if src_private and not dst_private:
            return TrafficRole.OUTBOUND_FROM_CLIENT

        if not src_private and dst_private:
            return TrafficRole.INBOUND_TO_CLIENT

        return TrafficRole.INTERNET_TO_INTERNET

    def _is_internal(self, ip: str) -> bool:
        try:
            return ipaddress.IPv4Address(ip) in self.internal_subnet
        except (ValueError, TypeError):
            return False

    def is_provider_ip(self, ip: str) -> bool:
        if not ip:
            return False
        if ip == self.provider_gateway:
            return True
        if self.provider_iface and self.provider_iface.ip:
            try:
                net = ipaddress.IPv4Network(
                    f"{self.provider_iface.ip}/"
                    f"{self.provider_iface.netmask}",
                    strict=False,
                )
                return ipaddress.IPv4Address(ip) in net
            except Exception:
                pass
        return False

    def is_server_ip(self, ip: str) -> bool:
        return ip in self.server_ips or ip == self.server_lan_ip

    def is_client_ip(self, ip: str) -> bool:
        return self._is_internal(ip) and not self.is_server_ip(ip)

    def get_info(self) -> dict:
        return {
            "server_ips": sorted(self.server_ips),
            "server_lan_ip": self.server_lan_ip,
            "hotspot_ip": self.hotspot_ip,
            "hotspot_iface": (
                self.hotspot_iface.name if self.hotspot_iface else None
            ),
            "provider_ip": self.provider_ip,
            "provider_iface": (
                self.provider_iface.name if self.provider_iface else None
            ),
            "provider_gateway": self.provider_gateway,
            "internal_subnet": str(self.internal_subnet),
            "interfaces": [
                {
                    "name": i.name,
                    "ip": i.ip,
                    "role": i.role.value,
                    "is_up": i.is_up,
                }
                for i in self.interfaces
            ],
        }


network_roles = NetworkRoles()