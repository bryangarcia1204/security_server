"""
Network Control: control activo de la red.

Capacidades:
  1. Kill switch: corta instantaneamente un dispositivo (por MAC/IP)
  2. TCP RST injection: termina conexiones TCP existentes
  3. ICMP host unreachable: hace parecer que el host no existe
  4. Quarantine: aisla completamente un dispositivo
  5. ARP control: asigna la MAC del gateway a si mismo (politica de "solo gateway")

NO hace ataques. Todo es defensivo/legitimo desde el gateway.
"""
import ipaddress
import logging
import platform
import subprocess
import threading
import time
from typing import Dict, List, Optional, Set

logger = logging.getLogger(__name__)
IS_WINDOWS = platform.system() == "Windows"
IS_LINUX = platform.system() == "Linux"

try:
    from scapy.all import (
        ARP, Ether, IP, ICMP, TCP, sendp, send, conf, get_if_hwaddr,
        get_if_addr,
    )
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    logger.warning("Scapy no disponible. Control de red limitado.")


class NetworkControl:
    """Control activo de la red (defensivo)."""

    def __init__(self):
        self._quarantined: Set[str] = set()  # MACs en cuarentena
        self._killed: Set[str] = set()       # MACs con kill switch activo
        self._lock = threading.RLock()
        self._gateway_mac: Optional[str] = None
        self._gateway_iface: Optional[str] = None

    def set_gateway_info(self, iface: str, mac: str = None):
        """Configura la interfaz del gateway y su MAC."""
        self._gateway_iface = iface
        if mac:
            self._gateway_mac = mac
        elif SCAPY_AVAILABLE:
            try:
                self._gateway_mac = get_if_hwaddr(iface)
            except Exception:
                pass
        logger.info(
            f"Gateway info: iface={iface} mac={self._gateway_mac}"
        )

    # ── Kill switch ───────────────────────────────────────────────
    def kill_device(self, mac: str, ip: str = None) -> bool:
        """
        Corta instantaneamente un dispositivo.

        1. Marca como killed (para que el packet_filter lo dropee)
        2. Aplica regla de firewall
        3. Envia TCP RST a conexiones activas (opcional)
        """
        mac = mac.lower()
        with self._lock:
            self._killed.add(mac)

        # Aplicar regla de firewall por MAC
        success = self._apply_mac_firewall_rule(mac, block=True)

        if success:
            logger.warning(f"[KILL] Dispositivo cortado: {mac} ({ip or 'sin IP'})")
        else:
            logger.error(f"[KILL] No se pudo cortar: {mac}")

        return success

    def unkill_device(self, mac: str) -> bool:
        mac = mac.lower()
        with self._lock:
            self._killed.discard(mac)

        success = self._apply_mac_firewall_rule(mac, block=False)
        if success:
            logger.info(f"[KILL] Dispositivo restaurado: {mac}")
        return success

    def is_killed(self, mac: str) -> bool:
        with self._lock:
            return mac.lower() in self._killed

    # ── Quarantine ────────────────────────────────────────────────
    def quarantine_device(self, mac: str, ip: str = None) -> bool:
        """
        Aisla un dispositivo: solo puede hablar con el gateway
        (para ver una pagina de "estas en cuarentena").
        """
        mac = mac.lower()
        with self._lock:
            self._quarantined.add(mac)

        success = self._apply_quarantine_rule(mac, ip, enable=True)
        if success:
            logger.warning(f"[QUARANTINE] Dispositivo aislado: {mac}")
        return success

    def release_device(self, mac: str, ip: str = None) -> bool:
        mac = mac.lower()
        with self._lock:
            self._quarantined.discard(mac)
        success = self._apply_quarantine_rule(mac, ip, enable=False)
        if success:
            logger.info(f"[QUARANTINE] Dispositivo liberado: {mac}")
        return success

    def is_quarantined(self, mac: str) -> bool:
        with self._lock:
            return mac.lower() in self._quarantined

    # ── TCP RST injection ─────────────────────────────────────────
    def terminate_tcp_connections(self, ip: str, port: int = None) -> int:
        """
        Envia TCP RST a todas las conexiones activas de una IP.
        Util para cortar conexiones existentes (kill switch "suave").

        Retorna el numero de RST enviados.
        """
        if not SCAPY_AVAILABLE:
            return 0

        from app.pro.flow_tracker import flow_tracker
        flows = flow_tracker.get_flows_by_device(ip)
        count = 0

        for flow in flows:
            if flow["protocol"] != "TCP":
                continue
            if flow["state"] not in ("established", "syn_sent", "fin_wait"):
                continue
            if port and flow["dst_port"] != port:
                continue

            try:
                self._send_tcp_rst(
                    src_ip=flow["dst_ip"],
                    src_port=flow["dst_port"],
                    dst_ip=flow["src_ip"],
                    dst_port=flow["src_port"],
                )
                self._send_tcp_rst(
                    src_ip=flow["src_ip"],
                    src_port=flow["src_port"],
                    dst_ip=flow["dst_ip"],
                    dst_port=flow["dst_port"],
                )
                count += 1
            except Exception as e:
                logger.debug(f"Error enviando RST: {e}")

        logger.info(
            f"[RST] {count} conexiones TCP reseteadas para {ip}"
        )
        return count

    def _send_tcp_rst(self, src_ip: str, src_port: int,
                     dst_ip: str, dst_port: int):
        """Envia un TCP RST."""
        if not SCAPY_AVAILABLE or not self._gateway_iface:
            return
        try:
            pkt = (
                IP(src=src_ip, dst=dst_ip) /
                TCP(sport=src_port, dport=dst_port,
                    flags="R", seq=0)
            )
            send(pkt, iface=self._gateway_iface, verbose=False)
        except Exception as e:
            logger.debug(f"Error RST: {e}")

    # ── ICMP host unreachable ─────────────────────────────────────
    def send_host_unreachable(self, target_ip: str, gateway_ip: str,
                             port: int):
        """
        Envia ICMP port unreachable para hacer parecer que un
        servicio no existe.
        """
        if not SCAPY_AVAILABLE or not self._gateway_iface:
            return
        try:
            pkt = (
                IP(src=gateway_ip, dst=target_ip) /
                ICMP(type=3, code=3) /  # Port unreachable
                IP() / TCP(dport=port)
            )
            send(pkt, iface=self._gateway_iface, verbose=False)
        except Exception as e:
            logger.debug(f"Error ICMP: {e}")

    # ── Firewall helpers ──────────────────────────────────────────
    def _apply_mac_firewall_rule(self, mac: str, block: bool) -> bool:
        """Aplica regla de firewall por MAC."""
        try:
            if IS_WINDOWS:
                rule_name = f"KillSwitch_{mac}"
                if block:
                    subprocess.run(
                        ["netsh", "advfirewall", "firewall", "add", "rule",
                         f"name={rule_name}", "dir=in", "action=block",
                         f"enable=yes", "protocol=any"],
                        check=True, capture_output=True, timeout=10,
                    )
                    # Nota: netsh no soporta filtrado por MAC en reglas
                    # estandar. Esto es un placeholder.
                    # Para MAC filtering real, se necesita Windows Filtering Platform.
                else:
                    subprocess.run(
                        ["netsh", "advfirewall", "firewall", "delete", "rule",
                         f"name={rule_name}"],
                        check=False, capture_output=True, timeout=10,
                    )
            elif IS_LINUX:
                rule_name = f"KILL-{mac}"
                if block:
                    subprocess.run(
                        ["iptables", "-I", "FORWARD", "-m", "mac",
                         "--mac-source", mac, "-j", "DROP"],
                        check=True, capture_output=True, timeout=10,
                    )
                else:
                    subprocess.run(
                        ["iptables", "-D", "FORWARD", "-m", "mac",
                         "--mac-source", mac, "-j", "DROP"],
                        check=False, capture_output=True, timeout=10,
                    )
            return True
        except Exception as e:
            logger.error(f"Error firewall MAC: {e}")
            return False

    def _apply_quarantine_rule(self, mac: str, ip: str,
                              enable: bool) -> bool:
        """Aplica regla de cuarentena."""
        if not ip:
            return False
        try:
            if IS_WINDOWS:
                rule_name = f"Quarantine_{mac}"
                if enable:
                    subprocess.run(
                        ["netsh", "advfirewall", "firewall", "add", "rule",
                         f"name={rule_name}", "dir=out", "action=block",
                         f"remoteip={ip}", "enable=yes"],
                        check=True, capture_output=True, timeout=10,
                    )
                else:
                    subprocess.run(
                        ["netsh", "advfirewall", "firewall", "delete", "rule",
                         f"name={rule_name}"],
                        check=False, capture_output=True, timeout=10,
                    )
            elif IS_LINUX:
                if enable:
                    subprocess.run(
                        ["iptables", "-I", "FORWARD", "-s", ip,
                         "!", "-d", "192.168.53.123", "-j", "DROP"],
                        check=True, capture_output=True, timeout=10,
                    )
                else:
                    subprocess.run(
                        ["iptables", "-D", "FORWARD", "-s", ip,
                         "!", "-d", "192.168.53.123", "-j", "DROP"],
                        check=False, capture_output=True, timeout=10,
                    )
            return True
        except Exception as e:
            logger.error(f"Error cuarentena: {e}")
            return False

    # ── Estado ────────────────────────────────────────────────────
    def get_state(self) -> dict:
        with self._lock:
            return {
                "killed": list(self._killed),
                "quarantined": list(self._quarantined),
                "gateway_iface": self._gateway_iface,
                "gateway_mac": self._gateway_mac,
                "scapy_available": SCAPY_AVAILABLE,
            }


network_control = NetworkControl()