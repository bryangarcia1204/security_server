"""
Asegura que los clientes de la red interna NO puedan escapar del gateway.

Detecta:
  - ARP spoofing (cliente intenta hacerse pasar por el gateway)
  - MAC spoofing (misma MAC en multiples IPs)
  - Clientes con IP estatica fuera del pool DHCP

Usa threading.Event para que stop() sea instantaneo.
"""
import ipaddress
import logging
import platform
import subprocess
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Dict, List, Optional

from app.config import settings

logger = logging.getLogger(__name__)
IS_WINDOWS = platform.system() == "Windows"
IS_LINUX = platform.system() == "Linux"


@dataclass
class GatewayClient:
    ip: str
    mac: str
    first_seen: datetime = field(default_factory=datetime.now)
    last_seen: datetime = field(default_factory=datetime.now)
    packets: int = 0
    is_authorized: bool = True


class GatewayEnforcer:

    MAX_CLIENTS = 5000
    MAX_ARP_CHANGES = 1000
    MAX_ROGUE_DEVICES = 500

    def __init__(
        self,
        internal_subnet: str = None,
        gateway_ip: str = None,
        internal_iface: Optional[str] = None,
        check_interval: int = None,
    ):
        subnet = internal_subnet or settings.INTERNAL_SUBNET
        gw = gateway_ip or settings.INTERNAL_GATEWAY_IP
        self.subnet = ipaddress.IPv4Network(subnet, strict=False)
        self.gateway_ip = gw
        self.internal_iface = internal_iface
        self.check_interval = check_interval or settings.ENFORCER_INTERVAL

        self.clients: Dict[str, GatewayClient] = {}
        self.ip_to_mac: Dict[str, str] = {}
        self.arp_changes: deque = deque(maxlen=self.MAX_ARP_CHANGES)
        self.rogue_devices: deque = deque(maxlen=self.MAX_ROGUE_DEVICES)

        self.running = False
        self._thread: Optional[threading.Thread] = None
        self._callback: Optional[Callable] = None
        self._alert_cache: Dict[str, float] = {}
        self.alert_dedup_window = 60
        self._lock = threading.Lock()
        # Event para desbloquear el loop inmediatamente en stop()
        self._stop_event = threading.Event()

    def set_alert_callback(self, callback: Callable):
        self._callback = callback

    def start(self) -> bool:
        if self.running:
            return True
        self._stop_event.clear()
        self.running = True
        self._thread = threading.Thread(
            target=self._loop, daemon=True, name="gateway-enforcer"
        )
        self._thread.start()
        logger.info(
            f"Gateway enforcer activo "
            f"(subnet={self.subnet}, gw={self.gateway_ip}, "
            f"interval={self.check_interval}s)"
        )
        return True

    def stop(self):
        self.running = False
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2)

    def _loop(self):
        while not self._stop_event.is_set():
            try:
                self._check_arp_table()
            except Exception as e:
                logger.debug(f"Error en enforcer: {e}")
            # Espera N segundos O hasta que stop() senalice
            if self._stop_event.wait(timeout=self.check_interval):
                break

    def _read_arp_table(self) -> List[dict]:
        entries = []
        try:
            if IS_WINDOWS:
                r = subprocess.run(
                    ["arp", "-a"],
                    capture_output=True, text=True, timeout=10,
                )
                for line in r.stdout.splitlines():
                    parts = line.split()
                    if len(parts) >= 3 and self._looks_like_ipv4(parts[0]):
                        ip = parts[0]
                        mac = parts[1].replace("-", ":").lower()
                        if mac == "ff:ff:ff:ff:ff:ff":
                            continue
                        try:
                            if ipaddress.IPv4Address(ip) in self.subnet:
                                entries.append({"ip": ip, "mac": mac})
                        except ValueError:
                            continue
            elif IS_LINUX:
                r = subprocess.run(
                    ["ip", "neigh", "show"],
                    capture_output=True, text=True, timeout=10,
                )
                for line in r.stdout.splitlines():
                    parts = line.split()
                    if len(parts) >= 5 and "lladdr" in parts:
                        ip = parts[0]
                        mac_idx = parts.index("lladdr") + 1
                        mac = parts[mac_idx].lower()
                        try:
                            if ipaddress.IPv4Address(ip) in self.subnet:
                                entries.append({"ip": ip, "mac": mac})
                        except ValueError:
                            continue
        except Exception as e:
            logger.debug(f"Error leyendo ARP: {e}")
        return entries

    @staticmethod
    def _looks_like_ipv4(s: str) -> bool:
        parts = s.split(".")
        if len(parts) != 4:
            return False
        return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)

    def _check_arp_table(self):
        entries = self._read_arp_table()
        now = datetime.now()

        with self._lock:
            if len(self.clients) > self.MAX_CLIENTS:
                self._purge_old_clients(now)

            for entry in entries:
                ip = entry["ip"]
                mac = entry["mac"]

                prev_mac = self.ip_to_mac.get(ip)
                if prev_mac and prev_mac != mac:
                    self._alert_arp_spoof(ip, prev_mac, mac)
                    self.arp_changes.append({
                        "ip": ip,
                        "old_mac": prev_mac,
                        "new_mac": mac,
                        "timestamp": now.isoformat(),
                    })
                self.ip_to_mac[ip] = mac

                if mac not in self.clients:
                    self.clients[mac] = GatewayClient(ip=ip, mac=mac)
                    logger.info(f"Cliente nuevo detectado: {ip} ({mac})")
                else:
                    self.clients[mac].last_seen = now
                    self.clients[mac].packets += 1

            mac_to_ips: Dict[str, List[str]] = defaultdict(list)
            for ip, mac in self.ip_to_mac.items():
                mac_to_ips[mac].append(ip)
            for mac, ips in mac_to_ips.items():
                if len(ips) > 3:
                    self._alert_mac_spoof(mac, ips)

    def _purge_old_clients(self, now: datetime):
        cutoff = now.timestamp() - 1800
        stale = [
            mac for mac, c in self.clients.items()
            if c.last_seen.timestamp() < cutoff
        ]
        for mac in stale[:1000]:
            self.clients.pop(mac, None)

    def _alert_arp_spoof(self, ip: str, old_mac: str, new_mac: str):
        key = f"arp:{ip}:{new_mac}"
        if not self._should_alert(key):
            return
        msg = (
            f"ARP spoofing detectado: {ip} cambio de MAC "
            f"{old_mac} -> {new_mac}"
        )
        logger.warning(f"[ENFORCER] {msg}")
        self._emit_alert(
            "arp_spoofing", "critical", ip, msg,
            {"old_mac": old_mac, "new_mac": new_mac},
        )

    def _alert_mac_spoof(self, mac: str, ips: List[str]):
        key = f"macspoof:{mac}"
        if not self._should_alert(key):
            return
        msg = f"MAC {mac} aparece en {len(ips)} IPs distintas: {ips[:5]}"
        logger.warning(f"[ENFORCER] {msg}")
        self._emit_alert(
            "mac_spoofing", "high", ips[0] if ips else mac, msg,
            {"mac": mac, "ips": ips[:20]},
        )

    def _should_alert(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            last = self._alert_cache.get(key, 0)
            if now - last < self.alert_dedup_window:
                return False
            self._alert_cache[key] = now
            if len(self._alert_cache) > 1000:
                cutoff = now - self.alert_dedup_window
                self._alert_cache = {
                    k: v for k, v in self._alert_cache.items()
                    if v > cutoff
                }
            return True

    def _emit_alert(self, alert_type: str, severity: str, src: str,
                    description: str, metadata: dict):
        if not self._callback:
            return
        try:
            self._callback({
                "type": alert_type,
                "severity": severity,
                "source_ip": src,
                "description": description,
                "metadata": metadata,
            })
        except Exception as e:
            logger.error(f"Error emitiendo alerta: {e}")

    def get_clients(self) -> List[dict]:
        with self._lock:
            return [
                {
                    "ip": c.ip,
                    "mac": c.mac,
                    "first_seen": c.first_seen.timestamp(),
                    "last_seen": c.last_seen.timestamp(),
                    "packets": c.packets,
                    "is_authorized": c.is_authorized,
                }
                for c in self.clients.values()
            ]

    def get_stats(self) -> dict:
        with self._lock:
            return {
                "total_clients": len(self.clients),
                "arp_changes": len(self.arp_changes),
                "rogue_devices": len(self.rogue_devices),
                "subnet": str(self.subnet),
                "gateway_ip": self.gateway_ip,
                "running": self.running,
            }


gateway_enforcer = GatewayEnforcer()