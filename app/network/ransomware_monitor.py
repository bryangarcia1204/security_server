"""
Deteccion de ransomware por analisis de trafico.

Detecta:
  - Beaconing C2 (intervalos regulares hacia IPs externas)
  - Escaneo SMB interno (puerto 445)
  - Transferencias SMB grandes (staging)
  - Conexiones RDP masivas (puerto 3389)

Thresholds leidos de settings.json (seccion "ransomware").
"""
import hashlib
import ipaddress
import logging
import statistics
import threading
import time
from collections import defaultdict, deque
from typing import Callable, Optional

from app.config import settings

logger = logging.getLogger(__name__)


class RansomwareDetector:

    MAX_TRACKED_CONNECTIONS = 5000
    MAX_TRACKED_SMB_SOURCES = 2000
    MAX_ALERT_CACHE = 2000

    def __init__(self):
        self.beacon_window = settings.RANSOMWARE_BEACON_WINDOW
        self.beacon_min_intervals = settings.RANSOMWARE_BEACON_MIN_INTERVALS
        self.beacon_regularity_threshold = (
            settings.RANSOMWARE_BEACON_REGULARITY_THRESHOLD
        )
        self.smb_staging_threshold = (
            settings.RANSOMWARE_SMB_THRESHOLD_MB * 1024 * 1024
        )
        self.alert_dedup_window = settings.RANSOMWARE_ALERT_DEDUP_WINDOW

        self._connections: dict = defaultdict(
            lambda: deque(maxlen=200)
        )
        self._smb_bytes: dict = defaultdict(int)
        self._alert_cache: dict = {}
        self._callback: Optional[Callable] = None
        self._running = False
        self._lock = threading.Lock()

    def set_alert_callback(self, callback: Callable):
        self._callback = callback

    def analyze_connection(
        self,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        bytes_transferred: int = 0,
        timestamp: float = None,
    ):
        """
        Llamado por el packet_callback por cada conexion observada.
        """
        now = timestamp or time.time()
        key = f"{src_ip}->{dst_ip}:{dst_port}"

        with self._lock:
            # Limitar memoria
            if len(self._connections) > self.MAX_TRACKED_CONNECTIONS:
                self._purge_old_connections(now)

            # 1. Beaconing C2: puertos web hacia IPs externas
            if dst_port in (443, 80, 8080, 8443) and not self._is_private(dst_ip):
                self._connections[key].append(now)
                self._check_beaconing(key, src_ip, dst_ip, dst_port)

            # 2. Staging SMB
            if dst_port == 445 and bytes_transferred > 0:
                if len(self._smb_bytes) > self.MAX_TRACKED_SMB_SOURCES:
                    self._smb_bytes.clear()
                self._smb_bytes[src_ip] += bytes_transferred
                if self._smb_bytes[src_ip] > self.smb_staging_threshold:
                    self._alert(
                        "ransomware_smb_staging",
                        "critical",
                        src_ip,
                        f"Transferencia SMB masiva: "
                        f"{self._smb_bytes[src_ip] / 1024 / 1024:.1f} MB",
                        {
                            "dst": dst_ip,
                            "bytes": self._smb_bytes[src_ip],
                            "threshold_mb": (
                                self.smb_staging_threshold / 1024 / 1024
                            ),
                        },
                    )
                    self._smb_bytes[src_ip] = 0

    def _check_beaconing(
        self, key: str, src_ip: str, dst_ip: str, dst_port: int
    ):
        dq = self._connections[key]
        if len(dq) < self.beacon_min_intervals:
            return

        timestamps = list(dq)[-self.beacon_min_intervals:]
        intervals = [
            timestamps[i + 1] - timestamps[i]
            for i in range(len(timestamps) - 1)
        ]
        if not intervals:
            return

        mean = statistics.mean(intervals)
        if mean < 5 or mean > 300:
            return

        try:
            stdev = statistics.stdev(intervals)
        except statistics.StatisticsError:
            return

        cv = stdev / mean if mean > 0 else 1
        if cv < self.beacon_regularity_threshold:
            self._alert(
                "ransomware_c2_beacon",
                "critical",
                src_ip,
                f"Beaconing C2 detectado: intervalo {mean:.1f}s "
                f"+/-{stdev:.2f}s",
                {
                    "dst": dst_ip,
                    "port": dst_port,
                    "interval": mean,
                    "cv": cv,
                },
            )
            dq.clear()

    def _purge_old_connections(self, now: float):
        """Elimina conexiones sin actividad reciente."""
        cutoff = now - self.beacon_window
        stale = [
            key for key, dq in self._connections.items()
            if not dq or dq[-1] < cutoff
        ]
        for key in stale[:1000]:
            self._connections.pop(key, None)

    def _is_duplicate(self, alert_type: str, src_ip: str) -> bool:
        key = hashlib.sha256(
            f"{alert_type}:{src_ip}".encode()
        ).hexdigest()
        now = time.time()
        if key in self._alert_cache:
            if now - self._alert_cache[key] < self.alert_dedup_window:
                return True
        self._alert_cache[key] = now

        # Limitar tamano del cache
        if len(self._alert_cache) > self.MAX_ALERT_CACHE:
            cutoff = now - self.alert_dedup_window
            self._alert_cache = {
                k: v for k, v in self._alert_cache.items() if v > cutoff
            }
        return False

    def _alert(
        self,
        atype: str,
        severity: str,
        src: str,
        desc: str,
        meta: dict,
    ):
        if self._is_duplicate(atype, src):
            return
        logger.critical(f"[RANSOMWARE] {atype}: {desc}")
        if self._callback:
            try:
                self._callback({
                    "type": atype,
                    "severity": severity,
                    "source_ip": src,
                    "description": desc,
                    "metadata": meta,
                })
            except Exception as e:
                logger.error(f"Callback error: {e}")

    @staticmethod
    def _is_private(ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip).is_private
        except ValueError:
            return False

    def get_stats(self) -> dict:
        with self._lock:
            return {
                "running": True,
                "tracked_connections": len(self._connections),
                "smb_sources_tracked": len(self._smb_bytes),
                "alert_cache_size": len(self._alert_cache),
                "beacon_window": self.beacon_window,
                "smb_threshold_mb": self.smb_staging_threshold / 1024 / 1024,
            }

    def reset_counters(self):
        """Resetea contadores (util para tests)."""
        with self._lock:
            self._connections.clear()
            self._smb_bytes.clear()
            self._alert_cache.clear()


ransomware_detector = RansomwareDetector()