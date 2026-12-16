"""
Flow Tracker: rastrea cada conexion TCP/UDP que pasa por el gateway.

Estado por conexion:
  - 5-tuple (src_ip, src_port, dst_ip, dst_port, protocol)
  - bytes_in/out, packets_in/out
  - first_seen, last_seen
  - state (SYN_SENT, ESTABLISHED, FIN_WAIT, CLOSED)
  - application (HTTP, HTTPS, DNS, SSH, ...) - detectado por puerto/DPI
  - device_mac (si se conoce)
  - flagged (sospechoso)
  - blocked (dropeado)
"""
import ipaddress
import logging
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


class FlowState(str, Enum):
    NEW = "new"
    SYN_SENT = "syn_sent"
    ESTABLISHED = "established"
    FIN_WAIT = "fin_wait"
    CLOSED = "closed"
    UDP_ACTIVE = "udp_active"


@dataclass
class Flow:
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str  # "TCP" | "UDP" | "ICMP"

    state: FlowState = FlowState.NEW
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)

    packets_in: int = 0
    packets_out: int = 0
    bytes_in: int = 0
    bytes_out: int = 0

    application: str = "unknown"
    tls_sni: str = ""           # Domain del ClientHello (para HTTPS)
    http_host: str = ""         # Host header (para HTTP)
    http_method: str = ""       # GET/POST/...
    http_uri: str = ""          # URI pedida
    dns_query: str = ""         # Dominio consultado (para DNS)

    device_mac: str = ""        # MAC del cliente si se conoce
    flagged: bool = False       # Marcado como sospechoso
    blocked: bool = False       # Dropeado

    def key(self) -> Tuple:
        return (
            self.src_ip, self.src_port,
            self.dst_ip, self.dst_port,
            self.protocol,
        )

    def to_dict(self) -> dict:
        return {
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "state": self.state.value,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "packets_in": self.packets_in,
            "packets_out": self.packets_out,
            "bytes_in": self.bytes_in,
            "bytes_out": self.bytes_out,
            "application": self.application,
            "tls_sni": self.tls_sni,
            "http_host": self.http_host,
            "http_method": self.http_method,
            "http_uri": self.http_uri,
            "dns_query": self.dns_query,
            "device_mac": self.device_mac,
            "flagged": self.flagged,
            "blocked": self.blocked,
            "duration": self.last_seen - self.first_seen,
        }


# Mapeo de puerto -> aplicacion
PORT_APP_MAP = {
    20: "FTP-Data", 21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP", 587: "SMTP-TLS",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    993: "IMAPS",
    995: "POP3S",
    1194: "OpenVPN",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}


class FlowTracker:
    """Rastrea todas las conexiones activas y recientes."""

    MAX_FLOWS = 10000
    FLOW_TIMEOUT_TCP = 300       # 5 min
    FLOW_TIMEOUT_UDP = 60        # 1 min
    FLOW_TIMEOUT_ICMP = 30

    def __init__(self):
        # OrderedDict para poder purgar los mas viejos
        self._flows: OrderedDict = OrderedDict()
        self._lock = threading.RLock()
        self._callback = None  # Para alertas de nuevos flows

    def set_callback(self, callback):
        """Callback cuando se crea un flow nuevo."""
        self._callback = callback

    # ── Procesamiento de paquetes ─────────────────────────────────
    def process_packet(self, pkt: dict) -> Optional[Flow]:
        """
        Procesa un paquete del packet_filter y actualiza el flow.
        pkt debe tener: src, dst, src_port, dst_port, protocol, payload.
        """
        src_ip = pkt.get("src", "")
        dst_ip = pkt.get("dst", "")
        src_port = int(pkt.get("src_port", 0))
        dst_port = int(pkt.get("dst_port", 0))
        proto = pkt.get("protocol", "TCP")
        payload = pkt.get("payload", b"")

        if not src_ip or not dst_ip:
            return None

        key = (src_ip, src_port, dst_ip, dst_port, proto)

        with self._lock:
            flow = self._flows.get(key)

            # Si no existe, intentar flow inverso (respuesta)
            if flow is None:
                reverse_key = (dst_ip, dst_port, src_ip, src_port, proto)
                flow = self._flows.get(reverse_key)
                if flow is not None:
                    # Es una respuesta de un flow existente
                    flow.packets_in += 1
                    flow.bytes_in += len(payload)
                    flow.last_seen = time.time()
                    return flow

            # Crear flow nuevo si no existe
            if flow is None:
                flow = Flow(
                    src_ip=src_ip,
                    src_port=src_port,
                    dst_ip=dst_ip,
                    dst_port=dst_port,
                    protocol=proto,
                )
                flow.application = PORT_APP_MAP.get(dst_port, "unknown")
                if flow.application == "unknown":
                    flow.application = PORT_APP_MAP.get(src_port, "unknown")

                if proto == "UDP":
                    flow.state = FlowState.UDP_ACTIVE
                else:
                    flow.state = FlowState.SYN_SENT

                self._flows[key] = flow

                # Notificar (asincrono si es posible)
                if self._callback:
                    try:
                        self._callback({
                            "type": "new_flow",
                            "severity": "info",
                            "source_ip": src_ip,
                            "description": (
                                f"Nueva conexion {proto} "
                                f"{src_ip}:{src_port} -> "
                                f"{dst_ip}:{dst_port} "
                                f"({flow.application})"
                            ),
                            "metadata": flow.to_dict(),
                        })
                    except Exception:
                        pass

            # Actualizar flow existente
            flow.packets_out += 1
            flow.bytes_out += len(payload)
            flow.last_seen = time.time()

            if proto == "TCP":
                flow.state = FlowState.ESTABLISHED

            # Limitar memoria
            if len(self._flows) > self.MAX_FLOWS:
                self._evict_oldest()

        return flow

    # ── Aplicacion por payload (usado por DPI) ────────────────────
    def update_flow_app(self, key: tuple, application: str = None,
                       tls_sni: str = None, http_host: str = None,
                       http_method: str = None, http_uri: str = None,
                       dns_query: str = None):
        """Actualiza metadata del flow con info de DPI."""
        with self._lock:
            flow = self._flows.get(key)
            if not flow:
                return
            if application:
                flow.application = application
            if tls_sni:
                flow.tls_sni = tls_sni
            if http_host:
                flow.http_host = http_host
            if http_method:
                flow.http_method = http_method
            if http_uri:
                flow.http_uri = http_uri
            if dns_query:
                flow.dns_query = dns_query

    # ── Consultas ─────────────────────────────────────────────────
    def get_flows(self, limit: int = 200, active_only: bool = False) -> List[dict]:
        with self._lock:
            flows = list(self._flows.values())
            if active_only:
                now = time.time()
                flows = [
                    f for f in flows
                    if now - f.last_seen < 60
                ]
            flows.sort(key=lambda f: f.last_seen, reverse=True)
            return [f.to_dict() for f in flows[:limit]]

    def get_flow(self, key: tuple) -> Optional[Flow]:
        with self._lock:
            return self._flows.get(key)

    def get_flows_by_device(self, src_ip: str) -> List[dict]:
        with self._lock:
            return [
                f.to_dict() for f in self._flows.values()
                if f.src_ip == src_ip or f.dst_ip == src_ip
            ]

    def get_stats(self) -> dict:
        with self._lock:
            now = time.time()
            active = sum(
                1 for f in self._flows.values()
                if now - f.last_seen < 60
            )
            apps = {}
            for f in self._flows.values():
                apps[f.application] = apps.get(f.application, 0) + 1
            return {
                "total_flows": len(self._flows),
                "active_flows": active,
                "applications": apps,
            }

    # ── Mantenimiento ─────────────────────────────────────────────
    def _evict_oldest(self):
        """Elimina los flows mas antiguos."""
        to_remove = len(self._flows) - self.MAX_FLOWS + 1000
        for _ in range(min(to_remove, len(self._flows))):
            try:
                self._flows.popitem(last=False)
            except KeyError:
                break

    def cleanup_expired(self) -> int:
        """Elimina flows expirados. Retorna cuantos se eliminaron."""
        now = time.time()
        to_remove = []
        with self._lock:
            for key, flow in self._flows.items():
                timeout = (
                    self.FLOW_TIMEOUT_TCP if flow.protocol == "TCP"
                    else self.FLOW_TIMEOUT_UDP if flow.protocol == "UDP"
                    else self.FLOW_TIMEOUT_ICMP
                )
                if now - flow.last_seen > timeout:
                    to_remove.append(key)

            for key in to_remove:
                self._flows.pop(key, None)

        return len(to_remove)

    def clear(self):
        with self._lock:
            self._flows.clear()


flow_tracker = FlowTracker()