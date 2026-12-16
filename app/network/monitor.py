"""Wrapper Python del modulo nativo C++ (security_native).

Soporta monitoreo de MULTIPLES interfaces simultaneamente.
"""
import logging
import sys
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional

from app.config import settings

logger = logging.getLogger(__name__)


class NativeModuleLoader:
    _module = None
    _tried = False

    @classmethod
    def load(cls):
        if cls._module is not None or cls._tried:
            return cls._module
        cls._tried = True

        candidates = [
            settings.NATIVE_LIB_DIR / "Release",
            settings.NATIVE_LIB_DIR,
            settings.BASE_DIR / "native" / "build",
            settings.BASE_DIR / "native",
        ]

        for path in candidates:
            if not path.exists():
                continue
            path_str = str(path)
            if path_str not in sys.path:
                sys.path.insert(0, path_str)
            try:
                import security_native
                cls._module = security_native
                logger.info(f"Modulo nativo cargado desde {path}")
                return cls._module
            except ImportError as e:
                logger.debug(f"No se pudo cargar desde {path}: {e}")

        logger.warning(
            "Modulo nativo no disponible. "
            "Ejecuta scripts/build_native.bat para compilarlo."
        )
        return None

    @classmethod
    def is_available(cls) -> bool:
        return cls.load() is not None


def _decode_error(raw) -> str:
    """get_last_error() retorna bytes; decodifica de forma segura."""
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return str(raw)


class InterfaceSelector:
    """
    Decide que interfaces monitorear segun la configuracion.
    """

    @staticmethod
    def is_virtual(name: str) -> bool:
        """Detecta interfaces virtuales (Hyper-V, WSL, VPN, etc.)."""
        name_lower = name.lower()
        virtual_markers = (
            "vethernet",
            "hyper-v",
            "wsl",
            "docker",
            "vmware",
            "virtualbox",
            "tap-",
            "tun-",
            "protun",
            "proton",
        )
        return any(m in name_lower for m in virtual_markers)

    @classmethod
    def select(cls, available: List[Dict]) -> List[str]:
        """
        Retorna la lista de friendly_names a monitorear.
        """
        mode = settings.MONITOR_MODE

        if mode == "explicit":
            explicit = settings.MONITOR_INTERFACES
            # Filtrar solo las que existen
            available_names = {i["friendly_name"] for i in available}
            selected = []
            for name in explicit:
                if name in available_names:
                    selected.append(name)
                else:
                    # Intentar match parcial
                    for avail in available_names:
                        if name.lower() in avail.lower():
                            selected.append(avail)
                            break
                    else:
                        logger.warning(
                            f"Interfaz '{name}' no encontrada. Disponibles: "
                            f"{sorted(available_names)}"
                        )
            return selected

        # mode == "auto": todas las UP (con filtros)
        selected = []
        for iface in available:
            if settings.MONITOR_EXCLUDE_LOOPBACK:
                # Solo filtrar loopback explicito
                if iface["friendly_name"].lower() in ("loopback", "lo"):
                    continue
            if settings.MONITOR_EXCLUDE_VIRTUAL:
                if cls.is_virtual(iface["friendly_name"]):
                    continue
            if not iface["is_up"]:
                continue
            selected.append(iface["friendly_name"])

        return selected


class NetworkMonitor:
    """
    Monitor de red multi-interfaz.
    Mantiene una instancia de PacketMonitor por cada interfaz monitoreada.
    """

    def __init__(self):
        self.native = NativeModuleLoader.load()
        # Lista de (friendly_name, PacketMonitor)
        self._monitors: List[tuple] = []
        self._running = False
        self._lock = threading.Lock()
        # Analizadores individuales
        self._analyzers: List = []

    # ── Listado de interfaces ─────────────────────────────────────
    def list_interfaces(self) -> List[Dict]:
        if not self.native:
            return []
        try:
            result = []
            for iface in self.native.PacketMonitor.list_interfaces():
                result.append({
                    "name": iface.name,
                    "friendly_name": iface.friendly_name,
                    "ip_address": iface.ip_address,
                    "hw_address": iface.hw_address,
                    "is_up": iface.is_up,
                    "is_virtual": InterfaceSelector.is_virtual(
                        iface.friendly_name
                    ),
                })
            return result
        except Exception as e:
            logger.error(f"Error listando interfaces: {e}")
            return []

    def resolve_interface(self, name_or_friendly: str) -> str:
        if not self.native:
            return name_or_friendly
        try:
            guid = (
                self.native.PacketMonitor
                .find_interface_by_friendly_name(name_or_friendly)
            )
            return guid if guid else name_or_friendly
        except Exception:
            return name_or_friendly

    # ── Ciclo de vida ─────────────────────────────────────────────
    def start(self, interfaces: List[str] = None) -> bool:
        """
        Inicia el monitoreo.

        Si `interfaces` es None, usa la seleccion automatica de
        InterfaceSelector basada en settings.MONITOR_MODE.
        """
        if not self.native:
            logger.error("Modulo nativo no disponible")
            return False

        if self._running:
            logger.warning("Monitor ya esta corriendo")
            return True

        # Determinar que interfaces monitorear
        if interfaces is None:
            available = self.list_interfaces()
            interfaces = InterfaceSelector.select(available)

        if not interfaces:
            logger.error("No hay interfaces para monitorear")
            return False

        logger.info(
            f"Iniciando monitoreo en {len(interfaces)} interfaz(es): "
            f"{interfaces}"
        )

        with self._lock:
            for friendly in interfaces:
                self._start_single(friendly)

        self._running = len(self._monitors) > 0
        if self._running:
            logger.info(
                f"Monitor activo en {len(self._monitors)} interfaz(es)"
            )
        return self._running

    def _start_single(self, friendly: str) -> bool:
        """Intenta iniciar el monitoreo en una interfaz."""
        try:
            monitor = self.native.PacketMonitor()
            if monitor.start(friendly):
                analyzer = monitor.get_analyzer()
                self._monitors.append((friendly, monitor))
                if analyzer:
                    self._analyzers.append(analyzer)
                logger.info(f"  [+] Monitor activo: '{friendly}'")
                return True
            else:
                err = _decode_error(monitor.get_last_error())
                logger.warning(
                    f"  [-] No se pudo iniciar '{friendly}': {err}"
                )
                return False
        except Exception as e:
            logger.error(f"  [-] Excepcion iniciando '{friendly}': {e}")
            return False

    def stop(self):
        with self._lock:
            for friendly, monitor in self._monitors:
                try:
                    monitor.stop()
                    logger.debug(f"Monitor detenido: {friendly}")
                except Exception as e:
                    logger.error(f"Error deteniendo {friendly}: {e}")
            self._monitors.clear()
            self._analyzers.clear()
        self._running = False

    # ── Analisis ──────────────────────────────────────────────────
    def analyze_payload(self, payload: str, source_ip: str) -> List[Dict]:
        """
        Analiza un payload usando TODOS los analizadores activos.
        Deduplica por (threat_type, source_ip).
        """
        if not self._analyzers:
            return []

        seen = set()
        result = []
        for analyzer in self._analyzers:
            try:
                matches = analyzer.analyze_payload(payload, source_ip)
                for m in matches:
                    key = (m.threat_type, m.source_ip)
                    if key in seen:
                        continue
                    seen.add(key)
                    result.append({
                        "threat_type": m.threat_type,
                        "matched_pattern": m.matched_pattern,
                        "source_ip": m.source_ip,
                        "severity": m.severity,
                        "timestamp": m.timestamp,
                    })
            except Exception as e:
                logger.error(f"Error en analisis: {e}")

        return result

    def check_rate_limit(self, ip: str, max_req: int, window: int) -> bool:
        if not self._analyzers:
            return True
        try:
            return self._analyzers[0].check_rate_limit(ip, max_req, window)
        except Exception:
            return True

    # ── Estadisticas ──────────────────────────────────────────────
    def get_stats(self) -> Dict:
        if not self._monitors:
            return {}

        total_packets = 0
        merged_traffic: Dict[str, Dict] = {}
        merged_counters: Dict[str, int] = {}
        max_uptime = 0.0

        with self._lock:
            for friendly, monitor in self._monitors:
                try:
                    total_packets += monitor.get_packet_count()

                    for ip, stats in monitor.get_traffic_stats().items():
                        if ip not in merged_traffic:
                            merged_traffic[ip] = {
                                "bytes_in": 0,
                                "bytes_out": 0,
                                "packets": 0,
                            }
                        merged_traffic[ip]["bytes_in"] += stats.bytes_in
                        merged_traffic[ip]["bytes_out"] += stats.bytes_out
                        merged_traffic[ip]["packets"] += stats.packets

                    analyzer = monitor.get_analyzer()
                    if analyzer:
                        for k, v in analyzer.get_threat_counters().items():
                            merged_counters[k] = merged_counters.get(k, 0) + v
                        uptime = analyzer.get_uptime_seconds()
                        if uptime > max_uptime:
                            max_uptime = uptime
                except Exception as e:
                    logger.error(f"Error stats en {friendly}: {e}")

        return {
            "packets_processed": total_packets,
            "threat_counters": merged_counters,
            "uptime": max_uptime,
            "traffic_stats": merged_traffic,
            "running": self._running,
            "interfaces": [f for f, _ in self._monitors],
        }

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def interface(self) -> Optional[str]:
        """Retorna la primera interfaz (compatibilidad)."""
        if not self._monitors:
            return None
        return self._monitors[0][0]

    @property
    def interfaces(self) -> List[str]:
        """Retorna TODAS las interfaces monitoreadas."""
        return [f for f, _ in self._monitors]


network_monitor = NetworkMonitor()