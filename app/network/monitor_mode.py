"""
Modo monitor para Linux: captura pasiva con interfaz en modo promiscuo.
Solo Linux.
"""
import logging
import platform
import subprocess
from typing import Optional

from app.config import settings

logger = logging.getLogger(__name__)
IS_LINUX = platform.system() == "Linux"


class MonitorMode:
    """Wrapper del modulo nativo C++ para modo monitor."""

    def __init__(self):
        self.iface: Optional[str] = None
        self.running = False
        self.native_monitor = None

    def start(self, iface: str = None) -> bool:
        if not IS_LINUX:
            logger.error("Modo monitor solo soportado en Linux")
            return False

        iface = iface or settings.MONITOR_IFACE
        if not iface:
            logger.error("No se especifico interfaz para modo monitor")
            return False

        if not self._set_promisc(iface, True):
            logger.error(f"No se pudo activar promiscuo en {iface}")
            return False

        try:
            from app.network.monitor import NativeModuleLoader
            native = NativeModuleLoader.load()
            if not native:
                logger.error("Modulo nativo no disponible")
                self._set_promisc(iface, False)
                return False

            self.native_monitor = native.PacketMonitor()
            if not self.native_monitor.start(iface):
                err = self.native_monitor.get_last_error()
                if isinstance(err, bytes):
                    err = err.decode("utf-8", errors="replace")
                logger.error(f"Error iniciando captura: {err}")
                self._set_promisc(iface, False)
                return False

            self.iface = iface
            self.running = True
            logger.info(f"Modo MONITOR activo en {iface}")
            return True
        except Exception as e:
            logger.error(f"Error iniciando modo monitor: {e}")
            self._set_promisc(iface, False)
            return False

    def stop(self):
        if self.native_monitor:
            try:
                self.native_monitor.stop()
            except Exception:
                pass
        if self.iface and IS_LINUX:
            self._set_promisc(self.iface, False)
        self.running = False
        self.iface = None

    def _set_promisc(self, iface: str, enable: bool) -> bool:
        state = "on" if enable else "off"
        try:
            r = subprocess.run(
                ["ip", "link", "set", iface, "promisc", state],
                capture_output=True, text=True, timeout=5,
            )
            return r.returncode == 0
        except Exception as e:
            logger.error(f"Error {state} promisc: {e}")
            return False


monitor_mode = MonitorMode()