"""
Deteccion y gestion del modo de despliegue.

- Windows: solo GATEWAY.
- Linux:   GATEWAY, MONITOR o HYBRID.
"""
import ipaddress
import logging
import platform
import socket
import subprocess
from dataclasses import dataclass
from enum import Enum
from typing import List, Optional

from app.config import settings

logger = logging.getLogger(__name__)
IS_WINDOWS = platform.system() == "Windows"
IS_LINUX = platform.system() == "Linux"


class DeploymentMode(str, Enum):
    GATEWAY = "gateway"
    MONITOR = "monitor"
    HYBRID = "hybrid"


@dataclass
class NetworkInterface:
    name: str
    ip: str
    netmask: str
    is_up: bool
    is_loopback: bool = False
    description: str = ""


class DeploymentManager:

    def __init__(
        self,
        mode: Optional[str] = None,
        internal_subnet: str = None,
        external_iface: Optional[str] = None,
        monitor_iface: Optional[str] = None,
    ):
        self.requested_mode = mode or settings.DEPLOYMENT_MODE
        self.internal_subnet = (
            internal_subnet or settings.INTERNAL_SUBNET
        )
        self.external_iface = external_iface or settings.EXTERNAL_IFACE or None
        self.monitor_iface = (
            monitor_iface or settings.MONITOR_IFACE or None
        )

        self.mode: DeploymentMode = self._resolve_mode()
        self.interfaces: List[NetworkInterface] = self._list_interfaces()

        self.internal_ip: Optional[str] = None
        self.internal_iface: Optional[str] = None

        logger.info("=" * 70)
        logger.info("DEPLOYMENT MANAGER")
        logger.info(f"   Plataforma:      {platform.system()}")
        logger.info(f"   Modo solicitado: {mode or 'auto'}")
        logger.info(f"   Modo resuelto:   {self.mode.value}")
        logger.info(f"   Subnet interna:  {internal_subnet}")
        logger.info(f"   NICs detectadas: {len(self.interfaces)}")
        for n in self.interfaces:
            if not n.is_loopback:
                logger.info(
                    f"     - {n.name}  {n.ip}/{n.netmask}  up={n.is_up}"
                )
        logger.info("=" * 70)

    def _resolve_mode(self) -> DeploymentMode:
        requested = (self.requested_mode or "auto").lower()

        if IS_WINDOWS:
            if requested in ("monitor", "hybrid"):
                logger.warning(
                    f"Modo '{requested}' no soportado en Windows. "
                    f"Usando 'gateway'."
                )
            return DeploymentMode.GATEWAY

        if requested == "monitor":
            return DeploymentMode.MONITOR
        if requested == "hybrid":
            return DeploymentMode.HYBRID
        if requested == "gateway":
            return DeploymentMode.GATEWAY
        return DeploymentMode.GATEWAY

    def _list_interfaces(self) -> List[NetworkInterface]:
        if IS_WINDOWS:
            return self._list_windows()
        elif IS_LINUX:
            return self._list_linux()
        return []

    def _list_windows(self) -> List[NetworkInterface]:
        out = []
        try:
            ps = (
                "Get-NetIPAddress -AddressFamily IPv4 | "
                "Where-Object { $_.IPAddress -ne '127.0.0.1' } | "
                "Select-Object InterfaceAlias, IPAddress, PrefixLength, "
                "@{N='Status';E={(Get-NetAdapter -InterfaceIndex $_.InterfaceIndex).Status}} | "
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
                out.append(NetworkInterface(
                    name=item.get("InterfaceAlias", ""),
                    ip=item.get("IPAddress", ""),
                    netmask=netmask,
                    is_up=(item.get("Status") == "Up"),
                    description=item.get("InterfaceAlias", ""),
                ))
        except Exception as e:
            logger.error(f"Error listando interfaces Windows: {e}")
        return out

    def _list_linux(self) -> List[NetworkInterface]:
        out = []
        try:
            import psutil
            addrs = psutil.net_if_addrs()
            stats = psutil.net_if_stats()
            for name, info in addrs.items():
                is_loopback = name == "lo"
                ip = ""
                netmask = ""
                for a in info:
                    if a.family == socket.AF_INET:
                        ip = a.address
                        netmask = a.netmask
                        break
                if not ip:
                    continue
                is_up = stats.get(name).isup if name in stats else False
                out.append(NetworkInterface(
                    name=name,
                    ip=ip,
                    netmask=netmask,
                    is_up=is_up,
                    is_loopback=is_loopback,
                ))
        except ImportError:
            try:
                r = subprocess.run(
                    ["ip", "-4", "-o", "addr", "show"],
                    capture_output=True, text=True, timeout=5,
                )
                for line in r.stdout.splitlines():
                    parts = line.split()
                    if len(parts) >= 4:
                        name = parts[1]
                        cidr = parts[3]
                        ip = cidr.split("/")[0]
                        netmask = str(ipaddress.IPv4Network(
                            f"0.0.0.0/{cidr.split('/')[1]}"
                        ).netmask)
                        out.append(NetworkInterface(
                            name=name, ip=ip, netmask=netmask,
                            is_up=True, is_loopback=(name == "lo"),
                        ))
            except Exception as e:
                logger.error(f"Error listando interfaces Linux: {e}")
        return out

    def find_internal_interface(self) -> Optional[NetworkInterface]:
        target_net = ipaddress.IPv4Network(
            self.internal_subnet, strict=False
        )
        for iface in self.interfaces:
            if iface.is_loopback:
                continue
            try:
                iface_net = ipaddress.IPv4Network(
                    f"{iface.ip}/{iface.netmask}", strict=False
                )
                if iface_net.subnet_of(target_net) or iface_net == target_net:
                    return iface
            except ValueError:
                continue
        return None

    def configure_gateway(self) -> bool:
        logger.info("Configurando modo GATEWAY...")

        iface = self.find_internal_interface()
        if iface:
            self.internal_iface = iface.name
            self.internal_ip = iface.ip
            logger.info(
                f"NIC interna detectada: {iface.name} ({iface.ip})"
            )
        else:
            logger.warning(
                f"No hay NIC en {self.internal_subnet}. "
                f"El DHCP servira las IPs cuando el adaptador aparezca."
            )

        if IS_WINDOWS:
            ok = self._enable_forwarding_windows()
        elif IS_LINUX:
            ok = self._enable_forwarding_linux()
        else:
            ok = False

        if not ok:
            logger.error("No se pudo habilitar IP forwarding")
            return False

        logger.info("Modo GATEWAY configurado")
        return True

    def _enable_forwarding_windows(self) -> bool:
        try:
            r = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "Set-ItemProperty -Path "
                 "'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters' "
                 "-Name 'IPEnableRouter' -Value 1 -Type DWord"],
                capture_output=True, text=True, timeout=10,
            )
            return r.returncode == 0
        except Exception as e:
            logger.error(f"Error IP forwarding Windows: {e}")
            return False

    def _enable_forwarding_linux(self) -> bool:
        try:
            with open("/proc/sys/net/ipv4/ip_forward", "w") as f:
                f.write("1\n")
            return True
        except Exception as e:
            logger.error(f"Error IP forwarding Linux: {e}")
            return False

    def configure_monitor(self, iface: Optional[str] = None) -> bool:
        if IS_WINDOWS:
            logger.error("Modo MONITOR no soportado en Windows")
            return False

        iface = iface or self.monitor_iface
        if not iface:
            logger.error("No se especifico interfaz para modo MONITOR")
            return False

        try:
            r = subprocess.run(
                ["ip", "link", "set", iface, "promisc", "on"],
                capture_output=True, text=True, timeout=10,
            )
            if r.returncode != 0:
                logger.error(f"Error activando promisc: {r.stderr}")
                return False

            subprocess.run(
                ["ip", "link", "set", iface, "up"],
                capture_output=True, timeout=5,
            )

            self.monitor_iface = iface
            logger.info(f"Modo MONITOR activo en {iface} (promiscuo)")
            return True
        except Exception as e:
            logger.error(f"Error configurando modo monitor: {e}")
            return False

    def get_info(self) -> dict:
        return {
            "mode": self.mode.value,
            "platform": platform.system(),
            "internal_subnet": self.internal_subnet,
            "internal_ip": self.internal_ip,
            "internal_iface": self.internal_iface,
            "external_iface": self.external_iface,
            "monitor_iface": self.monitor_iface,
            "interfaces": [
                {
                    "name": i.name,
                    "ip": i.ip,
                    "netmask": i.netmask,
                    "is_up": i.is_up,
                    "is_loopback": i.is_loopback,
                }
                for i in self.interfaces
            ],
        }