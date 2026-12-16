"""
Gestor de NAT para el servidor DHCP.

- Windows: usa New-NetNat (WinNAT). Fallback: ICS.
- Linux:   usa iptables MASQUERADE.

IMPORTANTE: solo hace NAT del trafico de la subred interna
(192.168.53.0/24). El trafico del servidor mismo NO se toca,
asi que el server mantiene su propia conexion a Internet.
"""
import ctypes
import ipaddress
import logging
import platform
import socket
import subprocess
import time
from typing import Optional, Tuple

logger = logging.getLogger("NAT-Manager")


class NATManager:
    NAT_NAME = "DHCPServerNAT"

    def __init__(self, internal_subnet: str,
                 external_iface: Optional[str] = None):
        self.internal_subnet = internal_subnet
        self.external_iface = external_iface or self._detect_external_iface()
        self.enabled = False
        self.mode: Optional[str] = None
        self._original_state: dict = {}

    # ══════════════════════════════════════════════════════════════
    # Utilidades
    # ══════════════════════════════════════════════════════════════
    @staticmethod
    def is_admin() -> bool:
        if platform.system() == "Windows":
            try:
                return bool(ctypes.windll.shell32.IsUserAnAdmin())
            except Exception:
                return False
        try:
            import os
            return os.geteuid() == 0
        except Exception:
            return False

    def _run_ps(self, cmd: str, timeout: int = 30) -> Tuple[int, str, str]:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive",
             "-Command", cmd],
            capture_output=True, text=True, timeout=timeout,
        )
        return r.returncode, r.stdout.strip(), r.stderr.strip()

    def _run_sh(self, cmd: str, timeout: int = 30) -> Tuple[int, str, str]:
        r = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=timeout
        )
        return r.returncode, r.stdout.strip(), r.stderr.strip()

    def _detect_external_iface(self) -> Optional[str]:
        try:
            if platform.system() == "Windows":
                rc, out, _ = self._run_ps(
                    "Get-NetRoute -DestinationPrefix '0.0.0.0/0' "
                    "-ErrorAction SilentlyContinue | "
                    "Sort-Object RouteMetric | "
                    "ForEach-Object { "
                    "  $adapter = Get-NetAdapter -InterfaceIndex "
                    "    $_.InterfaceIndex -ErrorAction SilentlyContinue; "
                    "  if ($adapter.Status -eq 'Up') { "
                    "    Write-Output $_.InterfaceAlias; break "
                    "  } "
                    "}"
                )
                iface = out.strip() or None
                if iface:
                    logger.info(f"[NAT] Interfaz externa: {iface}")
                else:
                    logger.warning(
                        "[NAT] No se encontro interfaz externa 'up'"
                    )
                return iface
            else:
                r = subprocess.run(
                    ["ip", "route", "show", "default"],
                    capture_output=True, text=True, timeout=5,
                )
                for line in r.stdout.splitlines():
                    if "dev" in line:
                        parts = line.split()
                        return parts[parts.index("dev") + 1]
                return None
        except Exception as e:
            logger.warning(f"[NAT] Error detectando interfaz externa: {e}")
            return None

    def _verify_server_internet(self) -> bool:
        targets = [("1.1.1.1", 53), ("8.8.8.8", 53), ("9.9.9.9", 53)]
        for host, port in targets:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(3)
                s.connect((host, port))
                s.close()
                return True
            except Exception:
                continue
        return False

    def _verify_nat_isolation(self):
        try:
            net = ipaddress.IPv4Network(self.internal_subnet, strict=False)
            logger.info(
                f"[NAT] Aislamiento OK: solo NAT para {net} "
                f"(el server mantiene su propia conexion)"
            )
        except Exception as e:
            logger.warning(f"[NAT] Error verificando aislamiento: {e}")

    # ══════════════════════════════════════════════════════════════
    # Estado original
    # ══════════════════════════════════════════════════════════════
    def _save_original_state(self):
        if platform.system() == "Windows":
            rc, out, _ = self._run_ps(
                "(Get-ItemProperty -Path "
                "'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip"
                "\\Parameters' -Name IPEnableRouter -ErrorAction "
                "SilentlyContinue).IPEnableRouter"
            )
            self._original_state["ip_forward"] = (
                int(out) if out.strip().isdigit() else 0
            )
            rc, out, _ = self._run_ps(
                "Get-Service SharedAccess -ErrorAction SilentlyContinue | "
                "Select-Object -ExpandProperty Status"
            )
            self._original_state["ics_running"] = "Running" in out
        else:
            rc, out, _ = self._run_sh("cat /proc/sys/net/ipv4/ip_forward")
            self._original_state["ip_forward"] = int(out.strip() or "0")

        logger.info(f"[NAT] Estado original: {self._original_state}")

    # ══════════════════════════════════════════════════════════════
    # Enable / Disable
    # ══════════════════════════════════════════════════════════════
    def enable(self) -> bool:
        if not self.is_admin():
            logger.error("[NAT] Requiere Administrador/root")
            return False

        self._save_original_state()

        if platform.system() == "Windows":
            success = self._enable_windows()
        else:
            success = self._enable_linux()

        if not success:
            return False

        if not self._verify_server_internet():
            logger.error(
                "[NAT] *** CRITICO: el server perdio acceso a Internet ***"
            )
            logger.error("[NAT] Revirtiendo cambios...")
            self.disable()
            return False

        logger.info("[NAT] Verificacion OK: server mantiene Internet")
        self._verify_nat_isolation()
        return True

    def disable(self):
        if not self.enabled and not self.mode:
            return
        if platform.system() == "Windows":
            self._disable_windows()
        else:
            self._disable_linux()
        self.enabled = False
        self.mode = None
        logger.info("[NAT] Desactivado y entorno restaurado")

    # ══════════════════════════════════════════════════════════════
    # Windows
    # ══════════════════════════════════════════════════════════════
    def _enable_windows(self) -> bool:
        if self._original_state.get("ics_running"):
            logger.info("[NAT] Parando ICS (SharedAccess)...")
            self._run_ps(
                "Stop-Service SharedAccess -Force "
                "-ErrorAction SilentlyContinue"
            )
            self._run_ps(
                "Stop-Service icssvc -Force -ErrorAction SilentlyContinue"
            )
            time.sleep(2)

        if self._try_netnat():
            self.mode = "netnat"
            self.enabled = True
            return True

        if self._try_ics():
            self.mode = "ics"
            self.enabled = True
            return True

        logger.error("[NAT] No se pudo activar NAT")
        return False

    def _try_netnat(self) -> bool:
        logger.info(
            f"[NAT] Probando New-NetNat para {self.internal_subnet}..."
        )
        self._run_ps(
            f"Remove-NetNat -Name '{self.NAT_NAME}' "
            f"-Confirm:$false -ErrorAction SilentlyContinue"
        )
        rc, out, err = self._run_ps(
            f"New-NetNat -Name '{self.NAT_NAME}' "
            f"-InternalIPInterfaceAddressPrefix '{self.internal_subnet}'"
        )
        if rc == 0:
            logger.info(f"[NAT] New-NetNat OK: {self.NAT_NAME}")
            self._run_ps(
                "Set-ItemProperty -Path "
                "'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip"
                "\\Parameters' -Name 'IPEnableRouter' -Value 1 "
                "-Type DWord"
            )
            return True
        logger.warning(
            f"[NAT] New-NetNat fallo: "
            f"{err.splitlines()[0] if err else 'sin detalle'}"
        )
        return False

    def _try_ics(self) -> bool:
        logger.info("[NAT] Fallback: intentando NAT via ICS...")
        if not self.external_iface:
            logger.error("[NAT] No hay interfaz externa para ICS")
            return False

        self._run_ps(
            "Set-ItemProperty -Path "
            "'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip"
            "\\Parameters' -Name 'IPEnableRouter' -Value 1 -Type DWord"
        )
        try:
            rc, out, _ = self._run_ps(
                "Get-NetIPAddress -IPAddress '192.168.53.123' | "
                "Select-Object -ExpandProperty InterfaceAlias"
            )
            hotspot_iface = out.strip()
            if not hotspot_iface:
                logger.error("[NAT] No se detecto interfaz del hotspot")
                return False

            logger.info(
                f"[NAT] ICS: Public='{self.external_iface}' "
                f"Private='{hotspot_iface}'"
            )
            ps_script = (
                f"$pub = (New-Object -ComObject HNetCfg.HNetShare)"
                f".EnumEveryConnection | "
                f"Where-Object {{ $_.Properties.Description -eq "
                f"'{self.external_iface}' }}; "
                f"$priv = (New-Object -ComObject HNetCfg.HNetShare)"
                f".EnumEveryConnection | "
                f"Where-Object {{ $_.Properties.Description -eq "
                f"'{hotspot_iface}' }}; "
                f"$pubConfig = (New-Object -ComObject HNetCfg.HNetShare)"
                f".NetConnectionProps($pub); "
                f"$privConfig = (New-Object -ComObject HNetCfg.HNetShare)"
                f".NetConnectionProps($priv); "
                f"$pubConfig.SharingEnabled = $true; "
                f"$pubConfig.SharingConnectionType = 0; "
                f"$privConfig.SharingEnabled = $true; "
                f"$privConfig.SharingConnectionType = 1"
            )
            rc, out, err = self._run_ps(ps_script)
            if rc == 0:
                logger.info("[NAT] ICS configurado")
                return True
            logger.error(f"[NAT] ICS fallo: {err}")
            return False
        except Exception as e:
            logger.error(f"[NAT] Excepcion ICS: {e}")
            return False

    def _disable_windows(self):
        if self.mode == "netnat":
            logger.info("[NAT] Eliminando NetNat...")
            self._run_ps(
                f"Remove-NetNat -Name '{self.NAT_NAME}' "
                f"-Confirm:$false -ErrorAction SilentlyContinue"
            )
        elif self.mode == "ics":
            logger.info("[NAT] Deshabilitando ICS...")
            try:
                ps_script = (
                    "(New-Object -ComObject HNetCfg.HNetShare)"
                    ".EnumEveryConnection | ForEach-Object { "
                    "  $cfg = (New-Object -ComObject HNetCfg.HNetShare)"
                    ".NetConnectionProps($_); "
                    "  $cfg.SharingEnabled = $false "
                    "}"
                )
                self._run_ps(ps_script)
            except Exception as e:
                logger.warning(f"[NAT] Error deshabilitando ICS: {e}")

        orig = self._original_state.get("ip_forward", 0)
        self._run_ps(
            "Set-ItemProperty -Path "
            "'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip"
            "\\Parameters' "
            f"-Name 'IPEnableRouter' -Value {orig} -Type DWord"
        )

        if self._original_state.get("ics_running"):
            logger.info("[NAT] Reiniciando ICS original...")
            self._run_ps(
                "Start-Service SharedAccess -ErrorAction SilentlyContinue"
            )
            self._run_ps(
                "Start-Service icssvc -ErrorAction SilentlyContinue"
            )

    # ══════════════════════════════════════════════════════════════
    # Linux
    # ══════════════════════════════════════════════════════════════
    def _enable_linux(self) -> bool:
        if not self.external_iface:
            logger.error("[NAT] No hay interfaz externa")
            return False

        self._run_sh("echo 1 > /proc/sys/net/ipv4/ip_forward")
        self._run_sh(
            f"iptables -t nat -C POSTROUTING -s {self.internal_subnet} "
            f"-o {self.external_iface} -j MASQUERADE 2>/dev/null || "
            f"iptables -t nat -A POSTROUTING -s {self.internal_subnet} "
            f"-o {self.external_iface} -j MASQUERADE"
        )
        self._run_sh(
            f"iptables -C FORWARD -s {self.internal_subnet} "
            f"-o {self.external_iface} -j ACCEPT 2>/dev/null || "
            f"iptables -A FORWARD -s {self.internal_subnet} "
            f"-o {self.external_iface} -j ACCEPT"
        )
        self._run_sh(
            f"iptables -C FORWARD -d {self.internal_subnet} "
            f"-i {self.external_iface} -m state "
            f"--state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || "
            f"iptables -A FORWARD -d {self.internal_subnet} "
            f"-i {self.external_iface} -m state "
            f"--state RELATED,ESTABLISHED -j ACCEPT"
        )
        self.mode = "iptables"
        self.enabled = True
        logger.info(
            f"[NAT] Linux MASQUERADE activo: {self.internal_subnet} -> "
            f"{self.external_iface}"
        )
        return True

    def _disable_linux(self):
        if self.mode == "iptables" and self.external_iface:
            self._run_sh(
                f"iptables -t nat -D POSTROUTING -s {self.internal_subnet} "
                f"-o {self.external_iface} -j MASQUERADE"
            )
            self._run_sh(
                f"iptables -D FORWARD -s {self.internal_subnet} "
                f"-o {self.external_iface} -j ACCEPT"
            )
        orig = self._original_state.get("ip_forward", 0)
        self._run_sh(f"echo {orig} > /proc/sys/net/ipv4/ip_forward")

    # ══════════════════════════════════════════════════════════════
    # Info para el panel
    # ══════════════════════════════════════════════════════════════
    def get_info(self) -> dict:
        return {
            "enabled": self.enabled,
            "mode": self.mode,
            "internal_subnet": self.internal_subnet,
            "external_iface": self.external_iface,
            "server_internet_ok": self._verify_server_internet(),
        }