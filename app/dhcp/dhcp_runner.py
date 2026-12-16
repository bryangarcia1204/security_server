"""
Wrapper para arrancar el DHCP server desde FastAPI (async).
Conecta con DHCP Bridge para sincronizar leases -> modulos de seguridad.
"""
import json
import logging
import threading
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

_dhcp_instance = None
_dhcp_thread: Optional[threading.Thread] = None


def start_dhcp_server_sync(config_path: str) -> bool:
    """Arranca el DHCP server y conecta con el bridge."""
    global _dhcp_instance, _dhcp_thread

    if _dhcp_instance is not None:
        logger.info("DHCP server ya estaba corriendo")
        return True

    try:
        from .util.dhcp_server import DHCPServer
        from app.network.dhcp_bridge import dhcp_bridge

        cfg_file = Path(config_path)
        if cfg_file.exists():
            with open(cfg_file, "r") as f:
                config = json.load(f)
        else:
            logger.warning(f"No se encontro {config_path}, usando defaults")
            config = {}

        _dhcp_instance = DHCPServer(config)

        # *** HOOK: conectar DHCP con el bridge ***
        _dhcp_instance.set_lease_callback(dhcp_bridge.on_lease_change)

        # Sincronizar leases existentes
        try:
            existing_leases = _dhcp_instance.get_active_leases()
            lease_list = [
                {
                    "mac": l.mac,
                    "ip": l.ip,
                    "hostname": l.hostname or "",
                }
                for l in existing_leases
            ]
            dhcp_bridge.sync_from_dhcp(lease_list)
        except Exception as e:
            logger.warning(f"Error sincronizando leases iniciales: {e}")

        _dhcp_instance.start()

        logger.info(
            f"DHCP iniciado (server_id={_dhcp_instance.server_ip}, "
            f"pool={_dhcp_instance.start_ip}-{_dhcp_instance.end_ip})"
        )
        return True

    except Exception as e:
        logger.error(f"Error arrancando DHCP: {e}", exc_info=True)
        _dhcp_instance = None
        return False


def stop_dhcp_server():
    global _dhcp_instance
    if _dhcp_instance is None:
        return
    try:
        _dhcp_instance.stop()
        logger.info("DHCP server detenido")
    except Exception as e:
        logger.error(f"Error deteniendo DHCP: {e}")
    finally:
        _dhcp_instance = None


def get_dhcp_instance():
    return _dhcp_instance


def get_dhcp_leases() -> list:
    """Retorna los leases activos para el panel."""
    inst = _dhcp_instance
    if not inst:
        return []
    try:
        return [
            {
                "ip": l.ip,
                "mac": l.mac,
                "hostname": l.hostname or "",
                "start_time": l.start_time.timestamp(),
                "end_time": l.end_time.timestamp(),
                "last_renew": l.last_renew.timestamp(),
                "is_active": l.is_active,
            }
            for l in inst.get_active_leases()
        ]
    except Exception:
        return []