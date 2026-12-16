"""
Traffic Shaper: control de ancho de banda por dispositivo.

En Windows: usa netsh para configurar QoS policies.
En Linux: usa tc (traffic control) con HTB.

Aplica limites en base a:
  - MAC del dispositivo
  - IP
  - Politica del dispositivo
"""
import ipaddress
import logging
import platform
import subprocess
import threading
from typing import Dict, Optional

logger = logging.getLogger(__name__)
IS_WINDOWS = platform.system() == "Windows"
IS_LINUX = platform.system() == "Linux"


class TrafficShaper:
    """Aplica limites de ancho de banda por dispositivo."""

    def __init__(self):
        self._limits: Dict[str, int] = {}  # ip -> kbps
        self._lock = threading.Lock()

    def set_limit(self, ip: str, kbps: int) -> bool:
        """
        Aplica limite de ancho de banda a una IP.
        kbps = 0 significa sin limite.
        """
        if IS_WINDOWS:
            return self._set_limit_windows(ip, kbps)
        elif IS_LINUX:
            return self._set_limit_linux(ip, kbps)
        return False

    def _set_limit_windows(self, ip: str, kbps: int) -> bool:
        """
        En Windows, usamos netsh para politicas QoS.
        El nombre de la politica es QoS_<ip>.
        """
        try:
            # Primero eliminar politica anterior si existe
            subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 f"Remove-NetQosPolicy -Name 'QoS_{ip}' "
                 f"-Confirm:$false -ErrorAction SilentlyContinue"],
                capture_output=True, timeout=10,
            )

            if kbps == 0:
                with self._lock:
                    self._limits.pop(ip, None)
                return True

            # Crear nueva politica QoS
            # ThrottleRate = kbps * 1024 bytes/sec / 8 = bytes/sec
            # Windows usa bits por segundo en ThrottleRate
            bits_per_sec = kbps * 1000

            r = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 f"New-NetQosPolicy -Name 'QoS_{ip}' "
                 f"-IPDstPrefixMatchCondition '{ip}/32' "
                 f"-ThrottleRateActionBitsPerSecond {bits_per_sec} "
                 f"-PolicyStore ActiveStore"],
                capture_output=True, text=True, timeout=15,
            )

            if r.returncode == 0:
                with self._lock:
                    self._limits[ip] = kbps
                logger.info(f"Limite QoS aplicado: {ip} -> {kbps} kbps")
                return True
            else:
                logger.error(f"Error aplicando QoS: {r.stderr}")
                return False
        except Exception as e:
            logger.error(f"Excepcion QoS Windows: {e}")
            return False

    def _set_limit_linux(self, ip: str, kbps: int) -> bool:
        """En Linux, usamos tc con HTB."""
        try:
            iface = "eth0"  # Se deberia detectar dinamicamente
            # Eliminar regla anterior
            subprocess.run(
                ["tc", "qdisc", "del", "dev", iface, "root"],
                capture_output=True, timeout=10,
            )

            if kbps == 0:
                with self._lock:
                    self._limits.pop(ip, None)
                return True

            kbit = kbps
            # Crear HTB root
            subprocess.run(
                ["tc", "qdisc", "add", "dev", iface, "root",
                 "handle", "1:", "htb", "default", "10"],
                check=True, timeout=10,
            )
            subprocess.run(
                ["tc", "class", "add", "dev", iface, "parent", "1:",
                 "classid", "1:10", "htb", "rate", f"{kbit}kbit"],
                check=True, timeout=10,
            )

            with self._lock:
                self._limits[ip] = kbps
            logger.info(f"Limite tc aplicado: {ip} -> {kbps} kbps")
            return True
        except Exception as e:
            logger.error(f"Excepcion tc Linux: {e}")
            return False

    def get_limits(self) -> Dict[str, int]:
        with self._lock:
            return dict(self._limits)

    def clear_all(self):
        """Elimina todos los limites aplicados."""
        with self._lock:
            ips = list(self._limits.keys())
        for ip in ips:
            self.set_limit(ip, 0)


traffic_shaper = TrafficShaper()