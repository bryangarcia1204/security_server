# dhcp_server.py
"""
Servidor DHCP para redes empresariales pequeñas.

Version con:
- Creacion automatica del hotspot (Windows hosted network)
- Asignacion de IP estatica al hotspot (192.168.53.123)
- Callbacks de lease para DHCP Bridge
- Fixes de interfaz y encoding
"""

import socket
import struct
import threading
import time
import logging
import json
import random
import ipaddress
from datetime import datetime, timedelta
from typing import Dict, Optional, Tuple, List
from dataclasses import dataclass, field
from pathlib import Path
import platform
import subprocess
from .logger import LOG_DIR
from .nat_manager import NATManager

logger = logging.getLogger("DHCP-Server")

DHCP_PORT = 67
DHCP_CLIENT_PORT = 68
DHCP_MAGIC_COOKIE = b'\x63\x82\x53\x63'

# Tipos de mensaje DHCP
DHCPDISCOVER = 1
DHCPOFFER = 2
DHCPREQUEST = 3
DHCPDECLINE = 4
DHCPACK = 5
DHCPNAK = 6
DHCPRELEASE = 7
DHCPINFORM = 8

MSG_TYPE_NAMES = {
    DHCPDISCOVER: "DISCOVER",
    DHCPOFFER: "OFFER",
    DHCPREQUEST: "REQUEST",
    DHCPDECLINE: "DECLINE",
    DHCPACK: "ACK",
    DHCPNAK: "NAK",
    DHCPRELEASE: "RELEASE",
    DHCPINFORM: "INFORM",
}

# Opciones DHCP
OPTION_SUBNET_MASK = 1
OPTION_ROUTER = 3
OPTION_DNS_SERVER = 6
OPTION_HOST_NAME = 12
OPTION_DOMAIN_NAME = 15
OPTION_BROADCAST_ADDR = 28
OPTION_REQUESTED_IP = 50
OPTION_LEASE_TIME = 51
OPTION_MESSAGE_TYPE = 53
OPTION_SERVER_IDENTIFIER = 54
OPTION_RENEWAL_TIME = 58
OPTION_REBIND_TIME = 59
OPTION_END = 255


@dataclass
class DHCPLease:
    ip: str
    mac: str
    hostname: str = ""
    start_time: datetime = field(default_factory=datetime.now)
    end_time: datetime = field(default_factory=lambda: datetime.now() + timedelta(hours=24))
    is_active: bool = True
    last_renew: datetime = field(default_factory=datetime.now)

    def is_expired(self) -> bool:
        return datetime.now() > self.end_time

    def renew(self, hours: int = 24):
        self.end_time = datetime.now() + timedelta(hours=hours)
        self.last_renew = datetime.now()


class DHCPServer:
    """Servidor DHCP con creacion automatica del hotspot."""

    def __init__(self, config: dict = None):
        self.config = config or {}

        # ---------- Configuración ----------
        self.subnet = self.config.get('subnet', '192.168.1.0/24')
        self.gateway = self.config.get('gateway', "0.0.0.0")
        self.dns_servers = self.config.get('dns_servers', ["0.0.0.0", '8.8.8.8'])
        self.domain = self.config.get('domain', 'ciberseguridad.local')
        self.lease_time = self.config.get('lease_time', 86400)
        self.start_ip = self.config.get('start_ip', '192.168.1.50')
        self.end_ip = self.config.get('end_ip', '192.168.1.200')

        # ---------- Estado ----------
        self.leases: Dict[str, DHCPLease] = {}
        self.ip_leases: Dict[str, str] = {}
        self.pending_offers: Dict[str, Tuple[str, datetime]] = {}
        self.running = False
        self.sock: Optional[socket.socket] = None
        self.send_sock: Optional[socket.socket] = None
        self._lock = threading.RLock()
        self.path_leaser = Path(__file__).resolve().parent.parent / "data" / "dhcp_leases.json"

        # ---------- Callback de lease ----------
        self._lease_callback = None

        # ---------- Red ----------
        self.network = ipaddress.IPv4Network(self.subnet, strict=False)
        self.broadcast = str(self.network.broadcast_address)

        # ServerID
        self.server_ip = self.config.get("server_id") or self.gateway

        self.ip_pool = self._generate_ip_pool()

        # NAT
        self.enable_nat = self.config.get("enable_nat", True)
        self.nat_manager: Optional[NATManager] = (
            NATManager(self.subnet) if self.enable_nat else None
        )
        logger.info(f"   NAT:        {'on' if self.enable_nat else 'off'}")

        # Nombre de la interfaz del hotspot (se detecta al arrancar)
        self.hotspot_iface_name: Optional[str] = None

        self._load_leases()

        logger.info("=" * 70)
        logger.info("DHCP - Configuracion cargada")
        logger.info(f"   Subnet:     {self.subnet}")
        logger.info(f"   Network:    {self.network}")
        logger.info(f"   Netmask:    {self.network.netmask}")
        logger.info(f"   Broadcast:  {self.broadcast}")
        logger.info(f"   Pool:       {self.start_ip} -> {self.end_ip}  ({len(self.ip_pool)} IPs)")
        logger.info(f"   Gateway:    {self.gateway}")
        logger.info(f"   ServerID:   {self.server_ip}")
        logger.info(f"   DNS:        {', '.join(self.dns_servers)}")
        logger.info(f"   Dominio:    {self.domain}")
        logger.info(f"   Lease:      {self.lease_time}s ({self.lease_time/3600:.1f}h)")
        logger.info("=" * 70)

    # ══════════════════════════════════════════════════════════════════
    # Callback de lease
    # ══════════════════════════════════════════════════════════════════
    def set_lease_callback(self, callback):
        self._lease_callback = callback
        logger.info("Lease callback registrado (DHCP Bridge)")

    def _notify_lease(self, mac: str, ip: str, hostname: str, event: str):
        if not self._lease_callback:
            return
        try:
            self._lease_callback(mac, ip, hostname or "", event)
        except Exception as e:
            logger.debug(f"Error en lease callback ({event}): {e}")

    # ══════════════════════════════════════════════════════════════════
    # Hotspot interface (Windows)
    # ══════════════════════════════════════════════════════════════════
    def _run_ps(self, cmd: str, timeout: int = 15) -> Tuple[int, str, str]:
        """Ejecuta PowerShell forzando UTF-8 para evitar encoding issues."""
        try:
            r = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive",
                 "-Command",
                 "[Console]::OutputEncoding = "
                 "[System.Text.Encoding]::UTF8; " + cmd],
                capture_output=True, text=True,
                encoding="utf-8", errors="replace",
                timeout=timeout,
            )
            return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()
        except Exception as e:
            return 1, "", str(e)

    def _ensure_hotspot_interface(self) -> bool:
        """
        Asegura que exista la interfaz del hotspot con la IP correcta.

        Pasos:
          1. Verificar si ya existe una interfaz con la IP del hotspot.
          2. Si no, iniciar el hosted network (Windows) para crear la interfaz.
          3. Esperar a que aparezca.
          4. Asignar la IP `192.168.53.123/24` a esa interfaz.
          5. Esperar a que este UP.
        """
        if platform.system() != "Windows":
            return True  # En Linux la interfaz se configura aparte

        logger.info("[HOTSPOT] Verificando interfaz del hotspot...")

        # 1. Verificar si ya existe la IP en alguna interfaz
        rc, out, _ = self._run_ps(
            f"Get-NetIPAddress -IPAddress '{self.server_ip}' "
            f"-ErrorAction SilentlyContinue | "
            f"Select-Object -ExpandProperty InterfaceAlias"
        )
        existing_iface = out.strip().splitlines()[0] if out.strip() else ""
        if existing_iface:
            logger.info(
                f"[HOTSPOT] Interfaz con IP {self.server_ip} ya existe: "
                f"'{existing_iface}'"
            )
            # Verificar que este UP
            rc, out, _ = self._run_ps(
                f"(Get-NetAdapter -InterfaceAlias '{existing_iface}')"
                f".Status"
            )
            if out.strip() == "Up":
                self.hotspot_iface_name = existing_iface
                return True
            else:
                logger.info(
                    f"[HOTSPOT] Interfaz '{existing_iface}' no esta UP, "
                    f"activandola..."
                )
                self._run_ps(
                    f"Enable-NetAdapter -InterfaceAlias "
                    f"'{existing_iface}' -Confirm:$false"
                )
                time.sleep(2)
                self.hotspot_iface_name = existing_iface
                return True

        # 2. Iniciar hosted network (crea la interfaz virtual)
        logger.info("[HOTSPOT] Iniciando hosted network...")
        rc, out, err = self._run_ps(
            "netsh wlan start hostednetwork",
            timeout=30,
        )
        # Normalizar salida (por encoding)
        out_lower = (out + " " + err).lower()
        if "hostednetwork" in out_lower or "red hospedada" in out_lower:
            if "no se pudo" in out_lower or "could not" in out_lower:
                logger.warning(f"[HOTSPOT] No se pudo iniciar: {out.strip()}")
            else:
                logger.info("[HOTSPOT] Hosted network iniciado")
        else:
            logger.warning(f"[HOTSPOT] Respuesta inesperada: {out.strip()}")

        # 3. Esperar a que aparezca la interfaz
        logger.info("[HOTSPOT] Esperando interfaz virtual (max 15s)...")
        iface_name = None
        for attempt in range(15):
            time.sleep(1)
            # Buscar interface cuyo nombre empiece con "Conexión de área local*"
            # o "Local Area Connection*" sin IP en el rango del hotspot
            rc, out, _ = self._run_ps(
                "Get-NetAdapter | "
                "Where-Object { $_.Status -eq 'Up' -and "
                "($_.Name -like '*rea local*' -or "
                "$_.Name -like '*Local Area Connection*') } | "
                "Select-Object -ExpandProperty Name"
            )
            names = [n.strip() for n in out.splitlines() if n.strip()]
            for name in names:
                # Verificar si ya tiene IP del hotspot
                rc2, out2, _ = self._run_ps(
                    f"Get-NetIPAddress -InterfaceAlias '{name}' "
                    f"-AddressFamily IPv4 -ErrorAction SilentlyContinue | "
                    f"Select-Object -ExpandProperty IPAddress"
                )
                if self.server_ip in out2:
                    iface_name = name
                    break
                # Si no tiene IP en el rango del hotspot, es candidata
                if not out2.strip() or "169.254." in out2 or "192.168.137." in out2:
                    iface_name = name
                    break
            if iface_name:
                break

        if not iface_name:
            logger.error("[HOTSPOT] No se encontro la interfaz virtual")
            return False

        logger.info(f"[HOTSPOT] Interfaz detectada: '{iface_name}'")
        self.hotspot_iface_name = iface_name

        # 4. Limpiar IPs previas (link-local, ICS)
        logger.info("[HOTSPOT] Limpiando IPs previas...")
        self._run_ps(
            f"Get-NetIPAddress -InterfaceAlias '{iface_name}' "
            f"-AddressFamily IPv4 -ErrorAction SilentlyContinue | "
            f"Where-Object {{ $_.IPAddress -ne '{self.server_ip}' }} | "
            f"Remove-NetIPAddress -Confirm:$false "
            f"-ErrorAction SilentlyContinue"
        )
        # Remover rutas previas si existen
        self._run_ps(
            f"Get-NetRoute -InterfaceAlias '{iface_name}' "
            f"-ErrorAction SilentlyContinue | "
            f"Remove-NetRoute -Confirm:$false "
            f"-ErrorAction SilentlyContinue"
        )

        # 5. Asignar IP estatica
        prefix = self.network.prefixlen
        logger.info(
            f"[HOTSPOT] Asignando {self.server_ip}/{prefix} a "
            f"'{iface_name}'..."
        )
        rc, out, err = self._run_ps(
            f"New-NetIPAddress -InterfaceAlias '{iface_name}' "
            f"-IPAddress '{self.server_ip}' "
            f"-PrefixLength {prefix} "
            f"-ErrorAction Stop"
        )
        if rc != 0:
            logger.error(
                f"[HOTSPOT] Error asignando IP: {err or out}"
            )
            # Intentar de nuevo con Set-NetIPAddress si ya existe
            rc2, out2, err2 = self._run_ps(
                f"Set-NetIPAddress -InterfaceAlias '{iface_name}' "
                f"-IPAddress '{self.server_ip}' "
                f"-PrefixLength {prefix} "
                f"-ErrorAction SilentlyContinue"
            )
            if rc2 != 0:
                return False

        # 6. Esperar a que la IP este activa
        logger.info("[HOTSPOT] Verificando IP...")
        for _ in range(5):
            time.sleep(1)
            rc, out, _ = self._run_ps(
                f"Get-NetIPAddress -InterfaceAlias '{iface_name}' "
                f"-IPAddress '{self.server_ip}' "
                f"-ErrorAction SilentlyContinue | "
                f"Select-Object -ExpandProperty IPAddress"
            )
            if self.server_ip in out:
                logger.info(
                    f"[HOTSPOT] Interfaz '{iface_name}' lista con "
                    f"{self.server_ip}/{prefix}"
                )
                return True

        logger.error("[HOTSPOT] La IP no quedo asignada a tiempo")
        return False

    def _cleanup_hotspot_interface(self):
        """Limpia la configuracion de la interfaz del hotspot al detener."""
        if platform.system() != "Windows":
            return
        if not self.hotspot_iface_name:
            return
        try:
            self._run_ps(
                f"Get-NetIPAddress -InterfaceAlias "
                f"'{self.hotspot_iface_name}' "
                f"-AddressFamily IPv4 -ErrorAction SilentlyContinue | "
                f"Remove-NetIPAddress -Confirm:$false "
                f"-ErrorAction SilentlyContinue"
            )
            logger.info(
                f"[HOTSPOT] Limpieza de '{self.hotspot_iface_name}' hecha"
            )
        except Exception as e:
            logger.debug(f"[HOTSPOT] Error limpiando: {e}")

    # ══════════════════════════════════════════════════════════════════
    # Pool
    # ══════════════════════════════════════════════════════════════════
    def _generate_ip_pool(self) -> List[str]:
        start = int(ipaddress.IPv4Address(self.start_ip))
        end = int(ipaddress.IPv4Address(self.end_ip))
        return [str(ipaddress.IPv4Address(ip)) for ip in range(start, end + 1)]

    def _load_leases(self):
        try:
            with open(self.path_leaser, "r") as f:
                data = json.load(f)
                for mac, lease_data in data.items():
                    lease = DHCPLease(
                        ip=lease_data["ip"],
                        mac=mac,
                        hostname=lease_data.get("hostname", ""),
                        start_time=datetime.fromisoformat(lease_data["start_time"]),
                        end_time=datetime.fromisoformat(lease_data["end_time"]),
                        is_active=lease_data.get("is_active", True)
                    )
                    self.leases[mac] = lease
                    if lease.is_active and not lease.is_expired():
                        self.ip_leases[lease.ip] = mac
            logger.info(
                f"Leases cargados: {len(self.leases)} "
                f"({len(self.ip_leases)} activos)"
            )
        except FileNotFoundError:
            logger.info("No hay archivo de leases previo, empezando limpio")
        except Exception as e:
            logger.error(f"Error cargando leases: {e}")

    def _save_leases(self):
        try:
            data = {}
            for mac, lease in self.leases.items():
                data[mac] = {
                    "ip": lease.ip,
                    "hostname": lease.hostname,
                    "start_time": lease.start_time.isoformat(),
                    "end_time": lease.end_time.isoformat(),
                    "is_active": lease.is_active
                }
            self.path_leaser.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path_leaser, "w") as f:
                json.dump(data, f, indent=2)
        except Exception as e:
            logger.error(f"Error guardando leases: {e}")

    def _get_available_ip(self, requested_ip: Optional[str] = None) -> Optional[str]:
        with self._lock:
            if requested_ip:
                if requested_ip not in self.ip_pool:
                    logger.warning(
                        f"Cliente pidio {requested_ip} pero esta FUERA del pool"
                    )
                elif requested_ip in self.ip_leases:
                    owner = self.ip_leases[requested_ip]
                    logger.warning(
                        f"Cliente pidio {requested_ip} pero ya es de {owner}"
                    )
                else:
                    return requested_ip

            available = [ip for ip in self.ip_pool if ip not in self.ip_leases]
            if available:
                return random.choice(available)
            logger.error("POOL AGOTADO")
            return None

    # ══════════════════════════════════════════════════════════════════
    # Parsing DHCP
    # ══════════════════════════════════════════════════════════════════
    def _parse_options(self, data: bytes) -> Dict[int, bytes]:
        options: Dict[int, bytes] = {}
        try:
            pos = data.find(DHCP_MAGIC_COOKIE)
            if pos < 0:
                return options
            pos += 4
            while pos < len(data):
                opt = data[pos]
                if opt == OPTION_END:
                    break
                if opt == 0:
                    pos += 1
                    continue
                if pos + 1 >= len(data):
                    break
                length = data[pos + 1]
                value = data[pos + 2:pos + 2 + length]
                options[opt] = value
                pos += length + 2
        except Exception as e:
            logger.error(f"Error parseando opciones: {e}")
        return options

    def _extract_hostname(self, data: bytes) -> str:
        opts = self._parse_options(data)
        if OPTION_HOST_NAME in opts:
            try:
                return opts[OPTION_HOST_NAME].decode('utf-8', errors='ignore')
            except Exception:
                return ""
        return ""

    def _log_client_packet(self, data: bytes, addr: tuple, label: str):
        try:
            xid = struct.unpack('!I', data[4:8])[0]
            mac = ':'.join(f'{b:02x}' for b in data[28:34])
            opts = self._parse_options(data)
            msg_type = opts.get(OPTION_MESSAGE_TYPE, b'\x00')[0] if OPTION_MESSAGE_TYPE in opts else -1
            msg_name = MSG_TYPE_NAMES.get(msg_type, f"UNKNOWN({msg_type})")
            req_ip = "-"
            if OPTION_REQUESTED_IP in opts and len(opts[OPTION_REQUESTED_IP]) == 4:
                req_ip = socket.inet_ntoa(opts[OPTION_REQUESTED_IP])
            srv_id = "-"
            if OPTION_SERVER_IDENTIFIER in opts and len(opts[OPTION_SERVER_IDENTIFIER]) == 4:
                srv_id = socket.inet_ntoa(opts[OPTION_SERVER_IDENTIFIER])
            hostname = self._extract_hostname(data)
            flags = struct.unpack('!H', data[10:12])[0]
            bcast_flag = bool(flags & 0x8000)
            ciaddr = socket.inet_ntoa(data[12:16])

            logger.debug(f"+-- {label} ----")
            logger.debug(f"| from={addr[0]}:{addr[1]}  mac={mac}")
            logger.debug(f"| xid=0x{xid:08x}  type={msg_name}")
            logger.debug(f"| flags=0x{flags:04x}  bcast={bcast_flag}  ciaddr={ciaddr}")
            logger.debug(f"| hostname={hostname or '-'}")
            logger.debug(f"| requested_ip={req_ip}  server_id={srv_id}")
            logger.debug(f"+----")
        except Exception as e:
            logger.debug(f"No se pudo parsear {label}: {e}")

    # ══════════════════════════════════════════════════════════════════
    # Construccion DHCP
    # ══════════════════════════════════════════════════════════════════
    def _build_dhcp_response(self, xid: int, mac: str, yiaddr: str,
                             siaddr: str, message_type: int,
                             options: Dict = None) -> bytes:
        op = b'\x02'
        htype = b'\x01'
        hlen = b'\x06'
        hops = b'\x00'
        xid_bytes = struct.pack('!I', xid)
        secs = b'\x00\x00'
        flags = b'\x00\x00'
        ciaddr = b'\x00\x00\x00\x00'
        yiaddr_bytes = socket.inet_aton(yiaddr) if yiaddr else b'\x00\x00\x00\x00'
        siaddr_bytes = socket.inet_aton(siaddr) if siaddr else b'\x00\x00\x00\x00'
        giaddr = b'\x00\x00\x00\x00'
        chaddr = bytes.fromhex(mac.replace(':', '')) + b'\x00' * 10
        sname = b'\x00' * 64
        file = b'\x00' * 128

        options_data = DHCP_MAGIC_COOKIE
        options_data += bytes([OPTION_MESSAGE_TYPE, 1, message_type])
        options_data += bytes([OPTION_SERVER_IDENTIFIER, 4]) + socket.inet_aton(self.server_ip)
        options_data += bytes([OPTION_SUBNET_MASK, 4]) + self.network.netmask.packed
        options_data += bytes([OPTION_BROADCAST_ADDR, 4]) + self.network.broadcast_address.packed
        options_data += bytes([OPTION_ROUTER, 4]) + socket.inet_aton(self.gateway)
        dns_ips = [socket.inet_aton(dns) for dns in self.dns_servers]
        options_data += bytes([OPTION_DNS_SERVER, len(dns_ips) * 4]) + b''.join(dns_ips)
        domain_bytes = self.domain.encode()
        options_data += bytes([OPTION_DOMAIN_NAME, len(domain_bytes)]) + domain_bytes
        options_data += bytes([OPTION_LEASE_TIME, 4]) + struct.pack('!I', self.lease_time)
        options_data += bytes([OPTION_RENEWAL_TIME, 4]) + struct.pack('!I', self.lease_time // 2)
        options_data += bytes([OPTION_REBIND_TIME, 4]) + struct.pack('!I', int(self.lease_time * 0.875))
        if options and options.get('hostname'):
            hb = options['hostname'].encode()
            options_data += bytes([OPTION_HOST_NAME, len(hb)]) + hb
        options_data += bytes([OPTION_END])

        packet = (op + htype + hlen + hops + xid_bytes + secs + flags +
                  ciaddr + yiaddr_bytes + siaddr_bytes + giaddr +
                  chaddr + sname + file + options_data)
        return packet

    def _send_response(self, packet: bytes, label: str = "?"):
        sender = self.send_sock or self.sock
        try:
            sender.sendto(packet, (self.broadcast, DHCP_CLIENT_PORT))
            logger.debug(f"{label} enviado")
        except Exception as e:
            logger.error(f"Error enviando {label}: {e}", exc_info=True)

    # ══════════════════════════════════════════════════════════════════
    # Handlers
    # ══════════════════════════════════════════════════════════════════
    def _handle_dhcp_discover(self, data: bytes, addr: tuple):
        try:
            xid = struct.unpack('!I', data[4:8])[0]
            mac = ':'.join(f'{b:02x}' for b in data[28:34])
            self._log_client_packet(data, addr, "DISCOVER")

            with self._lock:
                existing = self.leases.get(mac)
                if existing and existing.is_active and not existing.is_expired():
                    ip = existing.ip
                else:
                    ip = self._get_available_ip()

            if not ip:
                logger.warning(f"No hay IPs para {mac}")
                return

            self.pending_offers[mac] = (ip, datetime.now())
            logger.info(f"DISCOVER de {mac} -> ofreciendo {ip}")

            response = self._build_dhcp_response(
                xid=xid, mac=mac, yiaddr=ip,
                siaddr=self.server_ip,
                message_type=DHCPOFFER
            )
            self._send_response(response, f"OFFER {ip} -> {mac}")
        except Exception as e:
            logger.error(f"Error DISCOVER: {e}", exc_info=True)

    def _handle_dhcp_request(self, data: bytes, addr: tuple):
        try:
            xid = struct.unpack('!I', data[4:8])[0]
            mac = ':'.join(f'{b:02x}' for b in data[28:34])
            self._log_client_packet(data, addr, "REQUEST")
            opts = self._parse_options(data)

            requested_ip = None
            if OPTION_REQUESTED_IP in opts and len(opts[OPTION_REQUESTED_IP]) == 4:
                requested_ip = socket.inet_ntoa(opts[OPTION_REQUESTED_IP])
            server_id = None
            if OPTION_SERVER_IDENTIFIER in opts and len(opts[OPTION_SERVER_IDENTIFIER]) == 4:
                server_id = socket.inet_ntoa(opts[OPTION_SERVER_IDENTIFIER])
            ciaddr = socket.inet_ntoa(data[12:16])

            if server_id is not None:
                state = "SELECTING"
            elif ciaddr != "0.0.0.0":
                state = "RENEWING"
            elif requested_ip is not None:
                state = "INIT-REBOOT"
            else:
                state = "UNKNOWN"

            if state == "INIT-REBOOT" and requested_ip and requested_ip not in self.ip_pool:
                logger.warning(f"INIT-REBOOT {requested_ip} fuera del pool -> NAK")
                nak = self._build_dhcp_response(
                    xid=xid, mac=mac, yiaddr='0.0.0.0',
                    siaddr=self.server_ip, message_type=DHCPNAK
                )
                self._send_response(nak, f"NAK -> {mac}")
                return

            ip = self._get_available_ip(requested_ip)
            if not ip:
                nak = self._build_dhcp_response(
                    xid=xid, mac=mac, yiaddr='0.0.0.0',
                    siaddr=self.server_ip, message_type=DHCPNAK
                )
                self._send_response(nak, f"NAK -> {mac}")
                return

            hostname = self._extract_hostname(data)
            is_renew = False

            with self._lock:
                existing = self.leases.get(mac)
                if existing and existing.is_active and existing.ip == ip:
                    existing.renew(self.lease_time // 3600)
                    if hostname:
                        existing.hostname = hostname
                    lease = existing
                    is_renew = True
                    logger.info(f"Renovado {ip} para {mac}")
                else:
                    if existing and existing.ip in self.ip_leases:
                        del self.ip_leases[existing.ip]
                    lease = DHCPLease(
                        ip=ip, mac=mac,
                        hostname=hostname or (existing.hostname if existing else ""),
                        end_time=datetime.now() + timedelta(seconds=self.lease_time)
                    )
                    self.leases[mac] = lease
                    self.ip_leases[ip] = mac
                    logger.info(f"Nuevo lease: {ip} -> {mac}")

                self.pending_offers.pop(mac, None)
                self._save_leases()

            event = "renewed" if is_renew else "assigned"
            self._notify_lease(mac, ip, lease.hostname, event)

            ack = self._build_dhcp_response(
                xid=xid, mac=mac, yiaddr=ip,
                siaddr=self.server_ip, message_type=DHCPACK,
                options={'hostname': lease.hostname} if lease.hostname else {}
            )
            self._send_response(ack, f"ACK {ip} -> {mac}")
            self._log_device_connection(mac, ip, lease.hostname)
        except Exception as e:
            logger.error(f"Error REQUEST: {e}", exc_info=True)

    def _log_device_connection(self, mac: str, ip: str, hostname: str):
        try:
            log_entry = {
                'timestamp': datetime.now().isoformat(),
                'mac': mac, 'ip': ip, 'hostname': hostname,
                'event': 'dhcp_lease'
            }
            with open(f'{LOG_DIR}/dhcp_devices.log', 'a') as f:
                f.write(json.dumps(log_entry) + '\n')
        except Exception as e:
            logger.error(f"Error log dispositivo: {e}")

    def _handle_dhcp_release(self, data: bytes, addr: tuple):
        try:
            mac = ':'.join(f'{b:02x}' for b in data[28:34])
            self._log_client_packet(data, addr, "RELEASE")
            released_ip = None
            released_hostname = ""
            with self._lock:
                if mac in self.leases:
                    ip = self.leases[mac].ip
                    released_ip = ip
                    released_hostname = self.leases[mac].hostname or ""
                    self.leases[mac].is_active = False
                    if ip in self.ip_leases:
                        del self.ip_leases[ip]
                    self._save_leases()
                    logger.info(f"RELEASE {mac}: {ip} liberada")
            if released_ip:
                self._notify_lease(mac, released_ip, released_hostname, "released")
        except Exception as e:
            logger.error(f"Error RELEASE: {e}", exc_info=True)

    # ══════════════════════════════════════════════════════════════════
    # Sockets
    # ══════════════════════════════════════════════════════════════════
    def _make_send_socket(self) -> Optional[socket.socket]:
        """Socket para enviar forzando la interfaz del hotspot."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((self.server_ip, 0))
            logger.info(f"Send-socket bindeado a {self.server_ip}:<efimero>")
            return s
        except OSError as e:
            logger.warning(
                f"No se pudo bindear send-socket a {self.server_ip}: {e}. "
                f"Usara socket principal."
            )
            return None

    # ══════════════════════════════════════════════════════════════════
    # Arranque / parada
    # ══════════════════════════════════════════════════════════════════
    def start(self):
        if self.running:
            return
        try:
            # 0. Asegurar hotspot (Windows)
            if platform.system() == "Windows":
                if not self._ensure_hotspot_interface():
                    logger.error(
                        "[HOTSPOT] No se pudo preparar la interfaz del "
                        "hotspot. El DHCP no podra servir IPs."
                    )
                    # Continuar de todas formas; puede que exista una
                    # interfaz ya configurada
                # Verificar puerto 67
                result = subprocess.run(
                    'netstat -ano | findstr ":67 "',
                    shell=True, capture_output=True, text=True
                )
                if result.stdout.strip():
                    # Filtrar por UDP (listening) solamente
                    lines = [l for l in result.stdout.splitlines()
                             if "UDP" in l and "0.0.0.0:67" in l]
                    if lines:
                        logger.warning(
                            "Puerto 67 (UDP) ocupado. "
                            "Deteniendo ICS (SharedAccess)..."
                        )
                        for svc in ("SharedAccess", "icssvc", "DHCPServer",
                                    "RemoteAccess"):
                            subprocess.run(
                                ["net", "stop", svc],
                                capture_output=True, text=True
                            )
                        time.sleep(3)
                        # Verificar de nuevo
                        result = subprocess.run(
                            'netstat -ano | findstr ":67 "',
                            shell=True, capture_output=True, text=True
                        )
                        lines = [l for l in result.stdout.splitlines()
                                 if "UDP" in l and "0.0.0.0:67" in l]
                        if lines:
                            logger.error(
                                "Puerto 67 (UDP) SIGUE ocupado:"
                            )
                            for l in lines:
                                logger.error(f"   {l}")
                        else:
                            logger.info("Puerto 67 (UDP) libre")
                    else:
                        logger.info("Puerto 67 (UDP) libre")

            # Activar NAT
            if self.nat_manager:
                try:
                    ok = self.nat_manager.enable()
                    if ok:
                        logger.info(f"NAT activado (modo: {self.nat_manager.mode})")
                    else:
                        logger.warning("NAT no se pudo activar")
                except Exception as e:
                    logger.error(f"Error NAT: {e}", exc_info=True)

            # Socket de escucha
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            self.sock.bind(('0.0.0.0', DHCP_PORT))
            self.sock.settimeout(1.0)

            # Socket de envio
            self.send_sock = self._make_send_socket()

            self.running = True
            threading.Thread(target=self._cleanup_loop, daemon=True).start()
            threading.Thread(target=self._run, daemon=True).start()

            logger.info("=" * 70)
            logger.info("SERVIDOR DHCP INICIADO")
            logger.info(f"   Escuchando en 0.0.0.0:{DHCP_PORT}")
            logger.info(f"   Enviando desde {self.server_ip}")
            logger.info(f"   ServerID:  {self.server_ip}")
            logger.info(f"   Pool:      {self.start_ip} - {self.end_ip}")
            logger.info(f"   Gateway:   {self.gateway}")
            logger.info("=" * 70)

        except PermissionError:
            logger.error("Permiso denegado puerto 67. Ejecutar como Admin.")
        except Exception as e:
            logger.error(f"Error iniciando DHCP: {e}", exc_info=True)

    def _run(self):
        logger.info("Bucle principal DHCP...")
        while self.running:
            try:
                data, addr = self.sock.recvfrom(1024)
                if DHCP_MAGIC_COOKIE not in data:
                    continue
                opts = self._parse_options(data)
                if OPTION_MESSAGE_TYPE not in opts:
                    continue
                message_type = opts[OPTION_MESSAGE_TYPE][0]
                if message_type == DHCPDISCOVER:
                    self._handle_dhcp_discover(data, addr)
                elif message_type == DHCPREQUEST:
                    self._handle_dhcp_request(data, addr)
                elif message_type == DHCPRELEASE:
                    self._handle_dhcp_release(data, addr)
            except socket.timeout:
                continue
            except OSError:
                break
            except Exception as e:
                logger.error(f"Error en bucle: {e}", exc_info=True)

    def _cleanup_loop(self):
        while self.running:
            time.sleep(60)
            expired_data = []
            with self._lock:
                for mac, lease in self.leases.items():
                    if lease.is_active and lease.is_expired():
                        expired_data.append(
                            (mac, lease.ip, lease.hostname or "")
                        )
                        if lease.ip in self.ip_leases:
                            del self.ip_leases[lease.ip]
                        lease.is_active = False
                if expired_data:
                    self._save_leases()
                    logger.info(
                        f"Limpiados {len(expired_data)} leases expirados"
                    )
            for mac, ip, hostname in expired_data:
                self._notify_lease(mac, ip, hostname, "expired")

    def stop(self):
        self.running = False
        for s in (self.send_sock, self.sock):
            if s:
                try:
                    s.close()
                except Exception:
                    pass
        if self.nat_manager:
            try:
                self.nat_manager.disable()
            except Exception as e:
                logger.error(f"Error desactivando NAT: {e}")
        self.send_sock = None
        self.sock = None
        self._save_leases()
        logger.info("Servidor DHCP detenido")
        # Limpiar interfaz del hotspot
        self._cleanup_hotspot_interface()
        # Detener hosted network
        if platform.system() == "Windows":
            try:
                self._run_ps("netsh wlan start hostednetwork")
                self._run_ps("netsh wlan start icssvc")
                logger.info("[HOTSPOT] Hosted network detenido")
            except Exception:
                pass

    # ══════════════════════════════════════════════════════════════════
    # Consultas
    # ══════════════════════════════════════════════════════════════════
    def get_active_leases(self) -> List[DHCPLease]:
        with self._lock:
            return [l for l in self.leases.values() if l.is_active]

    def get_stats(self) -> Dict:
        with self._lock:
            total = len(self.leases)
            active = sum(1 for l in self.leases.values() if l.is_active)
            available = len([ip for ip in self.ip_pool
                             if ip not in self.ip_leases])
        return {
            'total_leases': total,
            'active_leases': active,
            'available_ips': available,
            'total_pool': len(self.ip_pool),
            'server_id': self.server_ip,
            'broadcast': self.broadcast,
            'hotspot_iface': self.hotspot_iface_name,
        }


_dhcp_server: Optional[DHCPServer] = None


def start_dhcp_server(config: dict = None) -> DHCPServer:
    global _dhcp_server
    if _dhcp_server is None:
        _dhcp_server = DHCPServer(config)
        _dhcp_server.start()
    return _dhcp_server


def stop_dhcp_server():
    global _dhcp_server
    if _dhcp_server:
        _dhcp_server.stop()
        _dhcp_server = None


def get_dhcp_server() -> Optional[DHCPServer]:
    return _dhcp_server