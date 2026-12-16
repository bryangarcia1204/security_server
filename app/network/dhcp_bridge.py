"""
DHCP Bridge: sincroniza los leases del DHCP server con los modulos
de seguridad (Device Registry, LAN Shield, Network Control).
"""
import logging
import threading
import time
from typing import Callable, Dict, Optional, Set

logger = logging.getLogger(__name__)


class DHCPBridge:
    """Puente entre DHCP server y modulos de seguridad."""

    def __init__(self):
        self._known_ips: Set[str] = set()
        self._mac_to_ip: Dict[str, str] = {}
        self._ip_to_mac: Dict[str, str] = {}
        self._ip_to_hostname: Dict[str, str] = {}
        self._last_seen: Dict[str, float] = {}
        self._lock = threading.RLock()
        self._callback: Optional[Callable] = None

    def set_alert_callback(self, callback: Callable):
        self._callback = callback

    # ══════════════════════════════════════════════════════════════
    # Punto de entrada
    # ══════════════════════════════════════════════════════════════
    def on_lease_change(self, mac: str, ip: str, hostname: str, event: str):
        """Evento del DHCP server: assigned|renewed|released|expired."""
        mac = mac.lower().replace("-", ":")
        now = time.time()

        with self._lock:
            self._last_seen[ip] = now

            if event in ("assigned", "renewed"):
                prev_ip = self._mac_to_ip.get(mac)
                if prev_ip and prev_ip != ip:
                    prev_still_active = prev_ip in self._known_ips
                    if prev_still_active:
                        logger.warning(
                            f"[DHCP-BRIDGE] MAC {mac} cambia de "
                            f"{prev_ip} a {ip} sin liberar -> "
                            f"posible spoofing, IP anterior removida"
                        )
                        self._known_ips.discard(prev_ip)
                        self._ip_to_mac.pop(prev_ip, None)

                prev_mac = self._ip_to_mac.get(ip)
                if prev_mac and prev_mac != mac:
                    logger.warning(
                        f"[DHCP-BRIDGE] IP {ip} ya estaba asignada a "
                        f"{prev_mac}, ahora asignada a {mac}"
                    )
                    self._mac_to_ip.pop(prev_mac, None)

                self._mac_to_ip[mac] = ip
                self._ip_to_mac[ip] = mac
                self._ip_to_hostname[ip] = hostname or ""
                self._known_ips.add(ip)

                logger.info(
                    f"[DHCP-BRIDGE] Lease {event}: {ip} <- {mac} "
                    f"({hostname or 'sin hostname'})"
                )
                self._propagate_to_modules(mac, ip, hostname, event)

            elif event in ("released", "expired"):
                self._known_ips.discard(ip)
                if self._ip_to_mac.get(ip) == mac:
                    del self._ip_to_mac[ip]
                if self._mac_to_ip.get(mac) == ip:
                    del self._mac_to_ip[mac]
                self._ip_to_hostname.pop(ip, None)

                logger.info(f"[DHCP-BRIDGE] Lease {event}: {ip} <- {mac}")
                self._propagate_to_modules(mac, ip, hostname, event)

    def _propagate_to_modules(self, mac: str, ip: str, hostname: str,
                             event: str):
        """Notifica a los modulos de seguridad."""
        # 1. Device Registry
        try:
            from app.pro.device_registry import device_registry, DeviceState
            device = device_registry.get_or_create(mac, ip)
            if hostname:
                device_registry.update_hostname(mac, hostname)
            if event in ("assigned", "renewed"):
                if device.state.value in ("unknown", "guest"):
                    device.state = DeviceState.AUTHORIZED
                    logger.info(
                        f"[DHCP-BRIDGE] Device {mac} autorizado por DHCP"
                    )
        except Exception as e:
            logger.debug(f"DHCP-BRIDGE: error en device_registry: {e}")

        # 2. LAN Shield
        try:
            from app.pro.lan_shield import lan_shield
            if event in ("assigned", "renewed"):
                lan_shield.add_known_ip(ip)
            else:
                lan_shield.remove_known_ip(ip)
        except Exception as e:
            logger.debug(f"DHCP-BRIDGE: error en lan_shield: {e}")

        # 3. Audit log
        try:
            from app.db import audit
            audit("dhcp", f"lease_{event}", f"{mac}@{ip}", ip,
                  hostname or "")
        except Exception:
            pass

    # ══════════════════════════════════════════════════════════════
    # Consultas
    # ══════════════════════════════════════════════════════════════
    def is_known_ip(self, ip: str) -> bool:
        with self._lock:
            return ip in self._known_ips

    def get_mac_for_ip(self, ip: str) -> Optional[str]:
        with self._lock:
            return self._ip_to_mac.get(ip)

    def get_ip_for_mac(self, mac: str) -> Optional[str]:
        mac = mac.lower().replace("-", ":")
        with self._lock:
            return self._mac_to_ip.get(mac)

    def get_hostname(self, ip: str) -> str:
        with self._lock:
            return self._ip_to_hostname.get(ip, "")

    def get_known_ips(self) -> Set[str]:
        with self._lock:
            return set(self._known_ips)

    def sync_from_dhcp(self, leases: list):
        """Sincroniza desde una lista de leases (al arrancar)."""
        with self._lock:
            self._known_ips.clear()
            self._mac_to_ip.clear()
            self._ip_to_mac.clear()
            self._ip_to_hostname.clear()

            for lease in leases:
                mac = lease.get("mac", "").lower().replace("-", ":")
                ip = lease.get("ip", "")
                if not mac or not ip:
                    continue
                self._mac_to_ip[mac] = ip
                self._ip_to_mac[ip] = mac
                self._ip_to_hostname[ip] = lease.get("hostname", "")
                self._known_ips.add(ip)

            logger.info(
                f"[DHCP-BRIDGE] Sincronizados {len(self._known_ips)} "
                f"leases activos"
            )

    def get_stats(self) -> dict:
        with self._lock:
            return {
                "known_ips": len(self._known_ips),
                "tracked_macs": len(self._mac_to_ip),
                "sample": list(self._known_ips)[:10],
            }


dhcp_bridge = DHCPBridge()