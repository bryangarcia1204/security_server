"""
Deteccion de ataques de deauthentication (Deathauth) usando Scapy.

Requiere interfaz en modo monitor y privilegios de root.
En Windows NO funciona (Npcap no soporta modo monitor).

Thresholds leidos de settings.json:
  - wifi_deauth.threshold
  - wifi_deauth.window_seconds
  - wifi_deauth.ban_duration_seconds
"""
import logging
import platform
import threading
import time
from collections import defaultdict, deque
from typing import Callable, Optional

from app.config import settings

logger = logging.getLogger(__name__)

IS_WINDOWS = platform.system() == "Windows"
IS_LINUX = platform.system() == "Linux"

try:
    from scapy.all import Dot11, Dot11Deauth, sniff, conf
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    logger.warning("Scapy no disponible. Deteccion de deauth deshabilitada.")


class DeauthDetector:
    """
    Detecta ataques de deauth mediante analisis de frecuencia.
    Un ataque tipico envia >10 tramas deauth en <5 segundos.
    """

    MAX_TRACKED_MACS = 1000

    def __init__(self, interface: str = None):
        self.interface = interface or settings.WIFI_MONITOR_INTERFACE
        self.threshold = settings.DEAUTH_THRESHOLD
        self.window = settings.DEAUTH_WINDOW
        self.ban_duration = settings.DEAUTH_BAN_DURATION

        self.running = False
        self._thread: Optional[threading.Thread] = None
        self._packets: dict = defaultdict(lambda: deque(maxlen=100))
        self._banned: dict = {}
        self._callback: Optional[Callable] = None
        self._first_error_logged = False
        self._lock = threading.Lock()

    def set_alert_callback(self, callback: Callable):
        self._callback = callback

    def start(self) -> bool:
        if IS_WINDOWS:
            logger.info(
                "Monitor de deauth no soportado en Windows "
                "(Npcap no soporta modo monitor WiFi)"
            )
            return False

        if not SCAPY_AVAILABLE:
            logger.warning("Scapy no disponible")
            return False

        if self.running:
            return True

        try:
            conf.use_pcap = True
            self._thread = threading.Thread(
                target=self._sniff_loop, daemon=True, name="deauth-monitor"
            )
            self._thread.start()
            self.running = True
            logger.info(
                f"Monitor de deauth iniciado en {self.interface} "
                f"(threshold={self.threshold}/{self.window}s)"
            )
            return True
        except Exception as e:
            logger.error(f"Error iniciando monitor de deauth: {e}")
            return False

    def stop(self):
        self.running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3)

    def _sniff_loop(self):
        try:
            sniff(
                iface=self.interface,
                prn=self._handle_packet,
                store=False,
                stop_filter=lambda _: not self.running,
            )
        except Exception as e:
            if not self._first_error_logged:
                logger.error(f"Error en sniff de deauth: {e}")
                self._first_error_logged = True
            self.running = False

    def _handle_packet(self, packet):
        if not packet.haslayer(Dot11Deauth):
            return
        try:
            src = packet.addr2 or "unknown"
            dst = packet.addr1 or "unknown"
            now = time.time()

            with self._lock:
                # Limitar memoria: si hay demasiadas MACs, limpiar las viejas
                if len(self._packets) > self.MAX_TRACKED_MACS:
                    self._purge_old_macs(now)

                dq = self._packets[src]
                dq.append(now)
                while dq and now - dq[0] > self.window:
                    dq.popleft()

                if len(dq) >= self.threshold:
                    self._on_deauth_attack(src, dst, len(dq))
                    self._banned[src] = now + self.ban_duration
                    self._packets[src].clear()

                # Limpiar bans expirados
                expired = [
                    mac for mac, exp in self._banned.items() if now > exp
                ]
                for mac in expired:
                    del self._banned[mac]

        except Exception as e:
            logger.error(f"Error procesando deauth: {e}")

    def _purge_old_macs(self, now: float):
        """Elimina MACs sin actividad reciente."""
        cutoff = now - self.window
        stale = [
            mac for mac, dq in self._packets.items()
            if not dq or dq[-1] < cutoff
        ]
        for mac in stale[:500]:
            self._packets.pop(mac, None)

    def _on_deauth_attack(self, src: str, dst: str, count: int):
        alert = {
            "type": "deauth_attack",
            "severity": "critical",
            "source_ip": src,
            "description": (
                f"Ataque de deauthentication detectado: "
                f"{count} tramas en {self.window}s"
            ),
            "metadata": {
                "target": dst,
                "count": count,
                "interface": self.interface,
                "threshold": self.threshold,
                "window": self.window,
            },
        }
        logger.critical(
            f"[DEAUTH] {alert['description']} src={src} dst={dst}"
        )
        if self._callback:
            try:
                self._callback(alert)
            except Exception as e:
                logger.error(f"Error en callback de alerta: {e}")

    def is_banned(self, mac: str) -> bool:
        with self._lock:
            expiry = self._banned.get(mac)
            if not expiry:
                return False
            if time.time() > expiry:
                del self._banned[mac]
                return False
            return True

    def get_stats(self) -> dict:
        with self._lock:
            return {
                "running": self.running,
                "interface": self.interface,
                "threshold": self.threshold,
                "window": self.window,
                "tracked_macs": len(self._packets),
                "banned_macs": len(self._banned),
            }


deauth_detector = DeauthDetector()