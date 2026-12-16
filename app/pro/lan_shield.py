"""
LAN Shield: reglas de IDS/IPS que protegen a los clientes de la red.
"""
import ipaddress
import logging
import re
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set

logger = logging.getLogger(__name__)


@dataclass
class LANThreat:
    threat_type: str
    severity: str
    src_ip: str
    dst_ip: str
    description: str
    metadata: dict = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "type": self.threat_type,
            "severity": self.severity,
            "source_ip": self.src_ip,
            "destination_ip": self.dst_ip,
            "description": self.description,
            "metadata": self.metadata,
            "timestamp": self.timestamp,
        }


def _is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except (ValueError, TypeError):
        return False


KNOWN_MALICIOUS_IPS: Set[str] = set()

SUSPICIOUS_OUTBOUND_PORTS = {
    445, 135, 137, 138, 139, 1433, 3306, 3389, 5900, 23, 21,
    512, 513, 514, 1080, 3128, 8080, 9001, 9030, 9050,
}

SUSPICIOUS_INBOUND_PORTS = {
    22, 3389, 5900, 23, 445, 1433, 3306, 5432,
}

DNS_SUSPICIOUS_PATTERN = re.compile(r"[a-zA-Z0-9+/=]{30,}")

CRYPTO_MINING_DOMAINS = {
    "coinhive.com", "cryptoloot.pro", "authedmine.com",
    "minero.cc", "coin-hive.com", "webminepool.com",
    "crypto-loot.com", "jsecoin.com", "deepMiner.js",
    "miner.pr0gramm.com", "webmine.cz",
}


def _get_gateway_ip() -> str:
    try:
        from app.config import settings
        return settings.INTERNAL_GATEWAY_IP
    except Exception:
        return "192.168.53.123"


class LANShield:

    def __init__(self):
        from app.config import settings

        self._callback: Optional[Callable] = None
        self._enabled = settings.LAN_SHIELD_ENABLED
        self._lock = threading.Lock()

        self.PORT_SCAN_THRESHOLD = settings.LAN_SHIELD_PORT_SCAN_THRESHOLD
        self.PORT_SCAN_WINDOW = settings.LAN_SHIELD_PORT_SCAN_WINDOW
        self.DNS_QUERY_THRESHOLD = settings.LAN_SHIELD_DNS_QUERY_THRESHOLD
        self.DNS_QUERY_WINDOW = settings.LAN_SHIELD_DNS_QUERY_WINDOW
        self.EXFIL_BYTES_THRESHOLD = (
            settings.LAN_SHIELD_EXFIL_THRESHOLD_MB * 1024 * 1024
        )
        self.EXFIL_WINDOW = settings.LAN_SHIELD_EXFIL_WINDOW
        self.AUTO_BLOCK_CRITICAL = settings.LAN_SHIELD_AUTO_BLOCK_CRITICAL
        self.BLOCK_DURATION = settings.LAN_SHIELD_BLOCK_DURATION

        self._known_ips: Set[str] = set()
        self._port_scans = defaultdict(lambda: deque(maxlen=200))
        self._dns_queries = defaultdict(lambda: deque(maxlen=500))
        self._exfil_data = defaultdict(lambda: deque(maxlen=1000))
        self._blocked_ips: Dict[str, float] = {}
        self._alert_cache: Dict[str, float] = {}

    def set_alert_callback(self, callback: Callable):
        self._callback = callback

    def enable(self):
        self._enabled = True

    def disable(self):
        self._enabled = False

    # ══════════════════════════════════════════════════════════════
    # Known IPs (sync desde DHCP)
    # ══════════════════════════════════════════════════════════════
    def add_known_ip(self, ip: str):
        with self._lock:
            self._known_ips.add(ip)

    def remove_known_ip(self, ip: str):
        with self._lock:
            self._known_ips.discard(ip)

    def is_known_ip(self, ip: str) -> bool:
        with self._lock:
            return ip in self._known_ips

    def get_known_ips(self) -> set:
        with self._lock:
            return set(self._known_ips)

    # ══════════════════════════════════════════════════════════════
    # Punto de entrada
    # ══════════════════════════════════════════════════════════════
    def inspect_packet(self, pkt: dict) -> Optional[LANThreat]:
        if not self._enabled:
            return None

        src = pkt.get("src", "")
        dst = pkt.get("dst", "")
        src_port = int(pkt.get("src_port", 0))
        dst_port = int(pkt.get("dst_port", 0))
        payload = pkt.get("payload", b"")
        direction = pkt.get("direction", "outbound")

        if not src or not dst:
            return None

        if self._is_temporarily_blocked(src):
            return LANThreat(
                threat_type="blocked_ip",
                severity="high",
                src_ip=src,
                dst_ip=dst,
                description=f"IP {src} esta en bloqueo temporal",
                metadata={"dst_port": dst_port},
            )

        if dst in KNOWN_MALICIOUS_IPS:
            return LANThreat(
                threat_type="malicious_ip",
                severity="critical",
                src_ip=src,
                dst_ip=dst,
                description=f"Conexion a IP maliciosa: {dst}",
                metadata={"dst_port": dst_port},
            )

        if direction == "outbound" and dst_port in SUSPICIOUS_OUTBOUND_PORTS:
            if not _is_private(dst):
                threat = self._check_suspicious_outbound_port(
                    src, dst, dst_port
                )
                if threat:
                    return threat

        if direction == "inbound" and dst_port in SUSPICIOUS_INBOUND_PORTS:
            threat = self._check_suspicious_inbound_port(
                src, dst, dst_port
            )
            if threat:
                return threat

        threat = self._check_port_scan(src, dst, dst_port)
        if threat:
            return threat

        if dst_port == 53 or src_port == 53:
            threat = self._check_dns_tunneling(src, payload)
            if threat:
                return threat

        if direction == "outbound" and len(payload) > 0:
            threat = self._check_exfiltration(src, dst, len(payload))
            if threat:
                return threat

        threat = self._check_crypto_mining(src, dst, payload)
        if threat:
            return threat

        # Deteccion de IPs no autorizadas (con exclusion de provider/server)
        if len(self._known_ips) > 0:
            if _is_private(src) and dst and not _is_private(dst):
                if src not in self._known_ips:
                    if src != _get_gateway_ip():
                        if dst_port not in (67, 68, 53, 5353):
                            threat = self._check_unknown_source(
                                src, dst, dst_port
                            )
                            if threat:
                                return threat

        return None

    # ══════════════════════════════════════════════════════════════
    # Detecciones
    # ══════════════════════════════════════════════════════════════
    def _check_suspicious_outbound_port(self, src: str, dst: str,
                                       dst_port: int
                                       ) -> Optional[LANThreat]:
        if dst_port == 3389 and _is_private(dst):
            return None

        if dst_port == 445 and not _is_private(dst):
            return LANThreat(
                threat_type="ransomware_smb",
                severity="critical",
                src_ip=src,
                dst_ip=dst,
                description=(
                    "SMB (445) hacia IP externa: posible ransomware"
                ),
                metadata={"dst_port": dst_port},
            )

        if dst_port in (1080, 3128, 8080, 9050):
            return LANThreat(
                threat_type="proxy_anonimo",
                severity="medium",
                src_ip=src,
                dst_ip=dst,
                description=f"Conexion a proxy anonimo: {dst}:{dst_port}",
                metadata={"dst_port": dst_port},
            )
        return None

    def _check_suspicious_inbound_port(self, src: str, dst: str,
                                      dst_port: int
                                      ) -> Optional[LANThreat]:
        if not _is_private(dst):
            return None
        return LANThreat(
            threat_type="inbound_scan",
            severity="high",
            src_ip=src,
            dst_ip=dst,
            description=(
                f"Intento de conexion entrante desde {src} "
                f"a {dst}:{dst_port}"
            ),
            metadata={
                "dst_port": dst_port,
                "service": _port_name(dst_port),
            },
        )

    def _check_port_scan(self, src: str, dst: str,
                        dst_port: int) -> Optional[LANThreat]:
        now = time.time()
        with self._lock:
            dq = self._port_scans[src]
            dq.append((now, dst_port))
            cutoff = now - self.PORT_SCAN_WINDOW
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            ports = set(p for _, p in dq)
            if len(ports) >= self.PORT_SCAN_THRESHOLD:
                key = f"scan:{src}"
                if self._should_alert(key, window=60):
                    dq.clear()
                    return LANThreat(
                        threat_type="port_scan",
                        severity="high",
                        src_ip=src,
                        dst_ip=dst,
                        description=(
                            f"Port scan detectado desde {src}: "
                            f"{len(ports)} puertos en "
                            f"{self.PORT_SCAN_WINDOW}s"
                        ),
                        metadata={
                            "ports_scanned": len(ports),
                            "sample": list(ports)[:20],
                        },
                    )
        return None

    def _check_dns_tunneling(self, src: str,
                            payload: bytes) -> Optional[LANThreat]:
        now = time.time()
        try:
            text = payload.decode("ascii", errors="ignore")
        except Exception:
            return None

        query_match = DNS_SUSPICIOUS_PATTERN.search(text)
        query_len = len(query_match.group(0)) if query_match else 0

        with self._lock:
            dq = self._dns_queries[src]
            dq.append((now, query_len))
            cutoff = now - self.DNS_QUERY_WINDOW
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            count = len(dq)
            long_queries = sum(1 for _, l in dq if l > 40)
            if count >= self.DNS_QUERY_THRESHOLD or long_queries >= 5:
                key = f"dns:{src}"
                if self._should_alert(key, window=120):
                    return LANThreat(
                        threat_type="dns_tunneling",
                        severity="critical",
                        src_ip=src,
                        dst_ip="",
                        description=(
                            f"Posible DNS tunneling desde {src}: "
                            f"{count} queries, {long_queries} largas"
                        ),
                        metadata={
                            "query_count": count,
                            "long_queries": long_queries,
                        },
                    )
        return None

    def _check_exfiltration(self, src: str, dst: str,
                           bytes_transferred: int
                           ) -> Optional[LANThreat]:
        now = time.time()
        with self._lock:
            dq = self._exfil_data[src]
            dq.append((now, bytes_transferred))
            cutoff = now - self.EXFIL_WINDOW
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            total = sum(b for _, b in dq)
            if total >= self.EXFIL_BYTES_THRESHOLD:
                key = f"exfil:{src}"
                if self._should_alert(key, window=300):
                    dq.clear()
                    return LANThreat(
                        threat_type="data_exfiltration",
                        severity="critical",
                        src_ip=src,
                        dst_ip=dst,
                        description=(
                            f"Exfiltracion desde {src}: "
                            f"{total / 1024 / 1024:.1f} MB en "
                            f"{self.EXFIL_WINDOW}s"
                        ),
                        metadata={
                            "bytes_total": total,
                            "window_seconds": self.EXFIL_WINDOW,
                        },
                    )
        return None

    def _check_crypto_mining(self, src: str, dst: str,
                            payload: bytes) -> Optional[LANThreat]:
        try:
            text = payload[:2048].decode("utf-8", errors="ignore").lower()
        except Exception:
            return None
        for domain in CRYPTO_MINING_DOMAINS:
            if domain in text:
                return LANThreat(
                    threat_type="crypto_mining",
                    severity="high",
                    src_ip=src,
                    dst_ip=dst,
                    description=(
                        f"Conexion a dominio de crypto-mining: {domain}"
                    ),
                    metadata={"domain": domain},
                )
        return None

    def _check_unknown_source(self, src: str, dst: str,
                             dst_port: int) -> Optional[LANThreat]:
        """Detecta trafico desde IP no autorizada por DHCP."""
        from app.network.network_roles import network_roles

        # Excluir server
        if network_roles.is_server_ip(src):
            return None

        # Excluir provider
        if network_roles.is_provider_ip(src):
            return None

        # Solo IPs privadas
        if not _is_private(src):
            return None

        # Excluir puertos de control
        if dst_port in (67, 68, 53, 5353):
            return None

        key = f"unknown_src:{src}"
        if not self._should_alert(key, window=120):
            return None

        return LANThreat(
            threat_type="unknown_source",
            severity="high",
            src_ip=src,
            dst_ip=dst,
            description=(
                f"Trafico desde IP no autorizada por DHCP: {src}"
            ),
            metadata={
                "reason": "IP no esta en leases DHCP",
                "dst_port": dst_port,
                "known_ips_count": len(self._known_ips),
            },
        )

    # ══════════════════════════════════════════════════════════════
    # Utilidades
    # ══════════════════════════════════════════════════════════════
    def _is_temporarily_blocked(self, ip: str) -> bool:
        with self._lock:
            expiry = self._blocked_ips.get(ip)
            if not expiry:
                return False
            if time.time() > expiry:
                del self._blocked_ips[ip]
                return False
            return True

    def block_temporarily(self, ip: str, seconds: int = None):
        seconds = seconds or self.BLOCK_DURATION
        with self._lock:
            self._blocked_ips[ip] = time.time() + seconds
        logger.warning(f"[LAN-SHIELD] IP bloqueada: {ip} por {seconds}s")

    def unblock(self, ip: str):
        with self._lock:
            self._blocked_ips.pop(ip, None)

    def _should_alert(self, key: str, window: int = 60) -> bool:
        now = time.time()
        with self._lock:
            last = self._alert_cache.get(key, 0)
            if now - last < window:
                return False
            self._alert_cache[key] = now
            if len(self._alert_cache) > 5000:
                cutoff = now - window
                self._alert_cache = {
                    k: v for k, v in self._alert_cache.items()
                    if v > cutoff
                }
            return True

    def emit_alert(self, threat: LANThreat):
        if self._callback:
            try:
                self._callback(threat.to_dict())
            except Exception as e:
                logger.error(f"Error emitiendo alerta LAN: {e}")

    def get_stats(self) -> dict:
        with self._lock:
            return {
                "enabled": self._enabled,
                "blocked_ips": len(self._blocked_ips),
                "tracked_scanners": len(self._port_scans),
                "tracked_dns": len(self._dns_queries),
                "tracked_exfil": len(self._exfil_data),
                "known_ips": len(self._known_ips),
            }


def _port_name(port: int) -> str:
    names = {
        22: "SSH", 23: "Telnet", 25: "SMTP", 80: "HTTP", 135: "RPC",
        139: "NetBIOS", 443: "HTTPS", 445: "SMB", 1433: "MSSQL",
        3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    }
    return names.get(port, "unknown")


lan_shield = LANShield()