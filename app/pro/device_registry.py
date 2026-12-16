"""
Device Registry: mantiene un registro de cada dispositivo de la red.

Fingerprinting pasivo:
  - MAC OUI (fabricante del chip de red)
  - TTL inicial (Windows=128, Linux=64, iOS/Android=64, routers=255)
  - Tamaño de ventana TCP
  - Opciones TCP
  - User-Agent (si DPI lo extrae)
  - Hostname (DHCP o mDNS)

Cada dispositivo tiene:
  - Estados: authorized, guest, quarantine, blocked
  - Politica asignada
  - Banda ancha consumida
  - Historial de actividad
"""
import ipaddress
import logging
import re
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


class DeviceState(str, Enum):
    UNKNOWN = "unknown"
    AUTHORIZED = "authorized"
    GUEST = "guest"
    QUARANTINE = "quarantine"
    BLOCKED = "blocked"


# OUI → fabricante (subset comun)
OUI_VENDORS = {
    "00:50:56": "VMware",
    "00:0c:29": "VMware",
    "00:05:69": "VMware",
    "08:00:27": "VirtualBox",
    "52:54:00": "QEMU/KVM",
    "b8:27:eb": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi",
    "00:1a:11": "Google",
    "3c:5a:b4": "Google",
    "f4:f5:d8": "Google",
    "00:17:88": "Philips Hue",
    "b0:be:76": "TP-Link",
    "a4:2b:b0": "TP-Link",
    "60:32:b1": "TP-Link",
    "00:1b:63": "Apple",
    "00:23:df": "Apple",
    "f0:18:98": "Apple",
    "dc:2b:2a": "Apple",
    "a4:c3:61": "Apple",
    "00:1e:c2": "Apple",
    "40:6c:8f": "Apple",
    "b8:e8:56": "Apple",
    "9c:04:eb": "Apple",
    "e0:5f:b9": "Apple",
    "f4:0f:24": "Apple",
    "ac:bc:32": "Apple",
    "00:1c:b3": "Apple",
    "6c:70:9f": "Apple",
    "84:38:35": "Apple",
    "48:60:bc": "Apple",
    "d0:81:7a": "Apple",
    "40:98:ad": "Apple",
    "98:01:a7": "Apple",
    "b8:41:a4": "Apple",
    "f8:ff:c2": "Apple",
    "d4:f4:6f": "Apple",
    "9c:35:eb": "Apple",
    "f0:99:bf": "Apple",
    "04:0c:ce": "Apple",
    "8c:85:90": "Apple",
    "ac:29:3a": "Apple",
    "d8:1d:72": "Apple",
    "dc:a9:04": "Apple",
}


def mac_vendor(mac: str) -> str:
    """Retorna el fabricante dado el OUI de la MAC."""
    if not mac or len(mac) < 8:
        return "Desconocido"
    prefix = mac[:8].lower().replace("-", ":")
    return OUI_VENDORS.get(prefix, "Desconocido")


def guess_os_from_ttl(ttl: int) -> str:
    """Estima el SO basandose en el TTL inicial."""
    if ttl <= 0:
        return "unknown"
    # TTL iniciales comunes
    if ttl > 200:
        return "Router/Switch"
    if 100 < ttl <= 128:
        return "Windows"
    if 60 < ttl <= 64:
        return "Linux/macOS/Android/iOS"
    if 30 < ttl <= 60:
        return "Unix/BSD"
    return f"TTL={ttl}"


@dataclass
class Device:
    mac: str
    ip: str = ""
    hostname: str = ""
    vendor: str = ""
    os_guess: str = ""
    state: DeviceState = DeviceState.UNKNOWN

    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)

    # Consumo
    bytes_sent: int = 0
    bytes_recv: int = 0
    packets_sent: int = 0
    packets_recv: int = 0

    # Actividad
    connection_count: int = 0
    blocked_count: int = 0

    # Politica
    bandwidth_limit_kbps: int = 0  # 0 = sin limite
    policy_name: str = "default"

    # Metadata
    notes: str = ""
    tags: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "mac": self.mac,
            "ip": self.ip,
            "hostname": self.hostname,
            "vendor": self.vendor,
            "os_guess": self.os_guess,
            "state": self.state.value,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "bytes_sent": self.bytes_sent,
            "bytes_recv": self.bytes_recv,
            "packets_sent": self.packets_sent,
            "packets_recv": self.packets_recv,
            "connection_count": self.connection_count,
            "blocked_count": self.blocked_count,
            "bandwidth_limit_kbps": self.bandwidth_limit_kbps,
            "policy_name": self.policy_name,
            "notes": self.notes,
            "tags": self.tags,
        }


class DeviceRegistry:
    """Registro central de dispositivos."""

    def __init__(self):
        self._devices: Dict[str, Device] = {}       # key: MAC
        self._ip_to_mac: Dict[str, str] = {}
        self._lock = threading.RLock()

    def get_or_create(self, mac: str, ip: str = None) -> Device:
        mac = mac.lower().replace("-", ":")
        with self._lock:
            device = self._devices.get(mac)
            if not device:
                device = Device(
                    mac=mac,
                    ip=ip or "",
                    vendor=mac_vendor(mac),
                )
                self._devices[mac] = device
                logger.info(f"Nuevo dispositivo: {mac} ({device.vendor})")
            if ip:
                device.ip = ip
                self._ip_to_mac[ip] = mac
            device.last_seen = time.time()
            return device

    def get_by_mac(self, mac: str) -> Optional[Device]:
        mac = mac.lower().replace("-", ":")
        with self._lock:
            return self._devices.get(mac)

    def get_by_ip(self, ip: str) -> Optional[Device]:
        with self._lock:
            mac = self._ip_to_mac.get(ip)
            if mac:
                return self._devices.get(mac)
            return None

    def update_from_packet(self, pkt: dict, ttl: int = None):
        """Actualiza el device desde un paquete."""
        src_mac = pkt.get("src_mac", "")
        src_ip = pkt.get("src", "")
        payload_len = len(pkt.get("payload", b""))

        if not src_mac or not src_ip:
            return

        device = self.get_or_create(src_mac, src_ip)
        device.bytes_sent += payload_len
        device.packets_sent += 1
        device.connection_count += 1

        if ttl and not device.os_guess:
            device.os_guess = guess_os_from_ttl(ttl)

    def update_hostname(self, mac: str, hostname: str):
        device = self.get_by_mac(mac)
        if device and hostname:
            device.hostname = hostname

    def set_state(self, mac: str, state: DeviceState):
        device = self.get_by_mac(mac)
        if device:
            device.state = state
            logger.info(f"Dispositivo {mac} -> {state.value}")

    def set_bandwidth_limit(self, mac: str, kbps: int):
        device = self.get_by_mac(mac)
        if device:
            device.bandwidth_limit_kbps = kbps

    def get_all(self, limit: int = 500) -> List[dict]:
        with self._lock:
            devices = sorted(
                self._devices.values(),
                key=lambda d: d.last_seen,
                reverse=True,
            )
            return [d.to_dict() for d in devices[:limit]]

    def get_stats(self) -> dict:
        with self._lock:
            by_state = {}
            by_vendor = {}
            for d in self._devices.values():
                by_state[d.state.value] = by_state.get(d.state.value, 0) + 1
                by_vendor[d.vendor] = by_vendor.get(d.vendor, 0) + 1
            return {
                "total_devices": len(self._devices),
                "by_state": by_state,
                "by_vendor": by_vendor,
                "tracked_ips": len(self._ip_to_mac),
            }

    def clear(self):
        with self._lock:
            self._devices.clear()
            self._ip_to_mac.clear()


device_registry = DeviceRegistry()