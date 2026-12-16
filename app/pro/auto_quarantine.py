"""
Auto-Quarantine: aisla automaticamente dispositivos sospechosos.

Sistema de scoring:
  - Cada alerta suma puntos al dispositivo
  - Si supera el umbral (default 100), se aisla
  - El score se reduce con el tiempo (decay)
  - Se puede liberar manualmente o por whitelist
"""
import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, Optional

from app.config import settings
from app.pro.device_registry import device_registry, DeviceState
from app.pro.network_control import network_control

logger = logging.getLogger(__name__)


# Puntos por tipo de amenaza
THREAT_SCORES = {
    "sqli": 40,
    "cmdi": 50,
    "xss": 30,
    "path_traversal": 35,
    "ssrf": 40,
    "xxe": 45,
    "ransomware_c2_beacon": 100,
    "ransomware_smb_staging": 100,
    "deauth_attack": 80,
    "arp_spoofing": 90,
    "mac_spoofing": 60,
    "unknown": 20,
}


@dataclass
class ThreatScore:
    mac: str
    score: float = 0.0
    last_update: float = field(default_factory=time.time)
    alerts: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "mac": self.mac,
            "score": round(self.score, 2),
            "last_update": self.last_update,
            "alert_count": len(self.alerts),
            "recent_alerts": self.alerts[-10:],
        }


class AutoQuarantine:
    """Sistema de cuarentena automatica por scoring."""

    QUARANTINE_THRESHOLD = 100
    DECAY_RATE = 5  # puntos por minuto
    MAX_ALERTS_PER_DEVICE = 50

    def __init__(self):
        self._scores: Dict[str, ThreatScore] = {}
        self._lock = threading.RLock()
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._callback = None
        # Event para desbloquear el decay loop inmediatamente en stop()
        self._stop_event = threading.Event()

    def set_callback(self, callback):
        """Callback para notificar cuando se aisla un device."""
        self._callback = callback

    def start(self):
        if self._running:
            return
        self._stop_event.clear()
        self._running = True
        self._thread = threading.Thread(
            target=self._decay_loop, daemon=True, name="auto-quarantine"
        )
        self._thread.start()
        logger.info(
            f"Auto-Quarantine activo "
            f"(threshold={self.QUARANTINE_THRESHOLD})"
        )

    def stop(self):
        self._running = False
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2)

    def _decay_loop(self):
        """Reduce el score con el tiempo. Usa Event.wait() para parar rapido."""
        while not self._stop_event.is_set():
            # Espera 60s o hasta que stop() senalice
            if self._stop_event.wait(timeout=60):
                break
            with self._lock:
                for mac, ts in list(self._scores.items()):
                    ts.score = max(0, ts.score - self.DECAY_RATE)
                    if ts.score <= 0:
                        del self._scores[mac]

    # ── Scoring ───────────────────────────────────────────────────
    def add_alert(self, alert: dict, device_mac: str = None):
        """Procesa una alerta y actualiza el score del dispositivo."""
        if not device_mac:
            ip = alert.get("source_ip", "")
            device = device_registry.get_by_ip(ip)
            if device:
                device_mac = device.mac

        if not device_mac:
            return

        mac = device_mac.lower()
        threat_type = alert.get("type", "unknown")
        points = THREAT_SCORES.get(threat_type, 20)

        with self._lock:
            ts = self._scores.get(mac)
            if not ts:
                ts = ThreatScore(mac=mac)
                self._scores[mac] = ts

            ts.score += points
            ts.last_update = time.time()
            ts.alerts.append({
                "type": threat_type,
                "severity": alert.get("severity"),
                "timestamp": time.time(),
                "points": points,
                "description": alert.get("description", "")[:100],
            })
            if len(ts.alerts) > self.MAX_ALERTS_PER_DEVICE:
                ts.alerts = ts.alerts[-self.MAX_ALERTS_PER_DEVICE:]

            current_score = ts.score

        logger.debug(
            f"[AUTO-QUAR] {mac} + {points} pts -> {current_score}"
        )

        if current_score >= self.QUARANTINE_THRESHOLD:
            self._trigger_quarantine(mac, current_score)

    def _trigger_quarantine(self, mac: str, score: float):
        """Aplica cuarentena al dispositivo."""
        if network_control.is_quarantined(mac):
            return

        device = device_registry.get_by_mac(mac)
        if not device:
            return

        # Whitelisted devices no se aislan
        if device.state == DeviceState.AUTHORIZED:
            logger.info(
                f"[AUTO-QUAR] {mac} esta autorizado, no se aisla "
                f"(score={score})"
            )
            return

        success = network_control.quarantine_device(mac, device.ip)
        if success:
            device_registry.set_state(mac, DeviceState.QUARANTINE)

            alert = {
                "type": "auto_quarantine",
                "severity": "critical",
                "source_ip": device.ip,
                "description": (
                    f"Dispositivo {mac} ({device.vendor}) aislado "
                    f"automaticamente por threat score {score:.0f}"
                ),
                "metadata": {
                    "mac": mac,
                    "ip": device.ip,
                    "vendor": device.vendor,
                    "score": score,
                    "threshold": self.QUARANTINE_THRESHOLD,
                },
            }

            if self._callback:
                try:
                    self._callback(alert)
                except Exception as e:
                    logger.error(f"Error en callback auto-quarantine: {e}")

    # ── Gestion manual ────────────────────────────────────────────
    def get_scores(self) -> list:
        with self._lock:
            scores = sorted(
                self._scores.values(),
                key=lambda t: t.score,
                reverse=True,
            )
            return [ts.to_dict() for ts in scores]

    def get_score(self, mac: str) -> float:
        with self._lock:
            ts = self._scores.get(mac.lower())
            return ts.score if ts else 0.0

    def reset_score(self, mac: str):
        with self._lock:
            self._scores.pop(mac.lower(), None)
        logger.info(f"[AUTO-QUAR] Score reseteado: {mac}")

    def get_stats(self) -> dict:
        with self._lock:
            total = len(self._scores)
            above_threshold = sum(
                1 for ts in self._scores.values()
                if ts.score >= self.QUARANTINE_THRESHOLD
            )
            avg = (
                sum(ts.score for ts in self._scores.values()) / total
                if total else 0
            )
            return {
                "tracked_devices": total,
                "above_threshold": above_threshold,
                "average_score": round(avg, 2),
                "threshold": self.QUARANTINE_THRESHOLD,
            }


auto_quarantine = AutoQuarantine()