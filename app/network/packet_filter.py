"""
Filtrado de paquetes: NFQUEUE (Linux) / WinDivert (Windows).

WinDivert captura DOS capas simultaneamente:
  1. NETWORK         -> trafico local del host
  2. NETWORK_FORWARD -> trafico reenviado (LAN <-> WAN) <- PROTECCION REAL

Cada capa corre en un thread dedicado. Los handles de WinDivert se
cierran explicitamente en stop() para desbloquear los recv() bloqueantes.
Usa threading.Event para senalizar parada inmediata.
"""
import asyncio
import inspect
import logging
import platform
import subprocess
import threading
from typing import Any, Callable, Dict, Optional

logger = logging.getLogger(__name__)
IS_LINUX = platform.system() == "Linux"
IS_WINDOWS = platform.system() == "Windows"

try:
    import pydivert
    PYDIVERT_AVAILABLE = True
except ImportError:
    PYDIVERT_AVAILABLE = False

try:
    from netfilterqueue import NetfilterQueue
    from scapy.all import IP, TCP
    NFQUEUE_AVAILABLE = True
except ImportError:
    NFQUEUE_AVAILABLE = False


class PacketFilter:
    def __init__(self):
        self._running = False
        self._threads = []
        self._on_packet: Optional[Callable] = None
        # Event para senalizar parada inmediata a los loops
        self._stop_event = threading.Event()
        # Handles de pydivert para cerrarlos desde stop()
        self._divert_handles: Dict[str, Any] = {}
        # Estadisticas por capa
        self._stats = {
            "local_seen": 0,
            "local_dropped": 0,
            "forward_seen": 0,
            "forward_dropped": 0,
        }
        self._lock = threading.Lock()

    def set_packet_callback(self, callback: Callable):
        self._on_packet = callback

    # ── Invocadores ──────────────────────────────────────────────
    async def _invoke_async(self, pkt: Any) -> str:
        if self._on_packet is None:
            return "ACCEPT"
        try:
            result = self._on_packet(pkt)
            if inspect.iscoroutine(result):
                result = await result
            return result if result in ("DROP", "ACCEPT") else "ACCEPT"
        except Exception as e:
            logger.error(f"Callback async error: {e}")
            return "ACCEPT"

    def _invoke_sync(self, pkt: Any) -> str:
        if self._on_packet is None:
            return "ACCEPT"
        try:
            result = self._on_packet(pkt)
            if inspect.iscoroutine(result):
                result.close()
                return "ACCEPT"
            return result if result in ("DROP", "ACCEPT") else "ACCEPT"
        except Exception as e:
            logger.error(f"Callback sync error: {e}")
            return "ACCEPT"

    def get_stats(self) -> dict:
        with self._lock:
            return dict(self._stats)

    # ── API publica ──────────────────────────────────────────────
    async def start(self) -> bool:
        self._stop_event.clear()
        if IS_LINUX:
            return await self._start_linux()
        elif IS_WINDOWS:
            return await self._start_windows()
        else:
            logger.warning(f"SO no soportado: {platform.system()}")
            return False

    async def stop(self):
        logger.info("Deteniendo packet filter...")
        self._running = False
        self._stop_event.set()

        # Cerrar handles de WinDivert para desbloquear los recv()
        with self._lock:
            handles = list(self._divert_handles.items())
            self._divert_handles.clear()

        for mode, handle in handles:
            try:
                handle.close()
                logger.debug(f"WinDivert handle '{mode}' cerrado")
            except Exception as e:
                logger.debug(f"Error cerrando handle '{mode}': {e}")

        if IS_LINUX:
            for chain in ("FORWARD", "INPUT", "OUTPUT"):
                for proto in ("tcp", "udp"):
                    subprocess.run(
                        ["iptables", "-D", chain, "-p", proto,
                         "-j", "NFQUEUE", "--queue-num", "1"],
                        check=False, capture_output=True,
                    )

        # Esperar threads con timeout corto
        for t in self._threads:
            if t.is_alive():
                t.join(timeout=2)
        self._threads.clear()
        logger.info("Packet filter detenido")

    # ══════════════════════════════════════════════════════════════
    # LINUX: NFQUEUE
    # ══════════════════════════════════════════════════════════════
    async def _start_linux(self) -> bool:
        if not NFQUEUE_AVAILABLE:
            logger.warning("NFQUEUE/Scapy no instalados")
            return False
        try:
            for chain in ("INPUT", "FORWARD", "OUTPUT"):
                for proto in ("tcp", "udp"):
                    subprocess.run(
                        ["iptables", "-I", chain, "-p", proto,
                         "-j", "NFQUEUE", "--queue-num", "1"],
                        check=False, capture_output=True,
                    )
            self._running = True
            t = threading.Thread(
                target=self._run_nfqueue, daemon=True, name="nfqueue"
            )
            t.start()
            self._threads.append(t)
            logger.info("NFQUEUE activo (INPUT + FORWARD + OUTPUT)")
            return True
        except Exception as e:
            logger.error(f"Error NFQUEUE: {e}")
            return False

    def _run_nfqueue(self):
        from netfilterqueue import NetfilterQueue
        from scapy.all import IP, TCP

        nfqueue = NetfilterQueue()

        def callback(packet):
            if self._stop_event.is_set():
                try:
                    packet.accept()
                except Exception:
                    pass
                return
            try:
                scapy_pkt = IP(packet.get_payload())
                if TCP in scapy_pkt:
                    tcp = scapy_pkt[TCP]
                    payload = bytes(tcp.payload)
                    if len(payload) == 0:
                        packet.accept()
                        return
                    if tcp.flags & 0x02:
                        packet.accept()
                        return
                verdict = self._invoke_sync({
                    "src": scapy_pkt.src,
                    "dst": scapy_pkt.dst,
                    "src_port": scapy_pkt[TCP].sport if TCP in scapy_pkt else 0,
                    "dst_port": scapy_pkt[TCP].dport if TCP in scapy_pkt else 0,
                    "protocol": "TCP" if TCP in scapy_pkt else "UDP",
                    "payload": bytes(scapy_pkt.payload),
                    "layer": "forward_or_local",
                })
                if verdict == "DROP":
                    packet.drop()
                else:
                    packet.accept()
            except Exception as e:
                logger.debug(f"NFQUEUE callback error: {e}")
                try:
                    packet.accept()
                except Exception:
                    pass

        nfqueue.bind(1, callback)
        try:
            nfqueue.run()
        except Exception as e:
            logger.error(f"NFQUEUE error: {e}")
        finally:
            try:
                nfqueue.unbind()
            except Exception:
                pass

    # ══════════════════════════════════════════════════════════════
    # WINDOWS: WinDivert (NETWORK + NETWORK_FORWARD)
    # ══════════════════════════════════════════════════════════════
    async def _start_windows(self) -> bool:
        if not PYDIVERT_AVAILABLE:
            logger.info("PyDivert no instalado (pip install pydivert)")
            return False

        self._running = True

        for mode in ("local", "forward"):
            t = threading.Thread(
                target=self._run_windivert,
                args=(mode,),
                daemon=True,
                name=f"windivert-{mode}",
            )
            t.start()
            self._threads.append(t)

        logger.info(
            "WinDivert activo en 2 capas: NETWORK (local) + "
            "NETWORK_FORWARD (LAN <-> WAN)"
        )
        return True

    def _run_windivert(self, mode: str):
        import pydivert

        if mode == "forward":
            layer = pydivert.Layer.NETWORK_FORWARD
            stats_key = "forward"
            thread_name = "windivert-forward"
        else:
            layer = pydivert.Layer.NETWORK
            stats_key = "local"
            thread_name = "windivert-local"

        w = None
        try:
            w = pydivert.WinDivert(
                "ip and (tcp or udp)", layer=layer
            )
            # Guardar handle para poder cerrarlo desde stop()
            with self._lock:
                self._divert_handles[mode] = w

            logger.info(
                f"WinDivert {thread_name} escuchando (layer={layer.value})"
            )
            with w:
                for packet in w:
                    if self._stop_event.is_set() or not self._running:
                        break
                    try:
                        if packet.tcp and packet.tcp.syn:
                            w.send(packet)
                            continue

                        payload = (
                            bytes(packet.payload)
                            if packet.payload else b""
                        )
                        if len(payload) == 0:
                            w.send(packet)
                            continue

                        with self._lock:
                            self._stats[f"{stats_key}_seen"] += 1

                        verdict = self._invoke_sync({
                            "src": packet.src_addr,
                            "dst": packet.dst_addr,
                            "src_port": packet.src_port,
                            "dst_port": packet.dst_port,
                            "protocol": "TCP" if packet.tcp else "UDP",
                            "payload": payload,
                            "layer": stats_key,
                            "direction": (
                                "outbound"
                                if _is_private(packet.src_addr)
                                else "inbound"
                            ),
                        })

                        if verdict == "DROP":
                            with self._lock:
                                self._stats[f"{stats_key}_dropped"] += 1
                            continue
                        w.send(packet)
                    except Exception as e:
                        logger.debug(f"WinDivert {thread_name} error: {e}")
                        try:
                            w.send(packet)
                        except Exception:
                            pass
        except PermissionError:
            logger.warning(
                f"WinDivert {thread_name} requiere Administrador"
            )
            if mode == "forward":
                logger.warning(
                    "Sin la capa FORWARD, NO se protege la LAN, "
                    "solo el propio servidor."
                )
        except OSError as e:
            # Si cerramos el handle desde stop(), recv() devuelve error
            if not self._stop_event.is_set():
                if getattr(e, "winerror", None) == 5:
                    logger.warning(
                        f"WinDivert {thread_name}: Acceso denegado"
                    )
                else:
                    logger.error(f"WinDivert {thread_name} error: {e}")
        except Exception as e:
            if not self._stop_event.is_set():
                logger.error(f"WinDivert {thread_name} error: {e}")
        finally:
            with self._lock:
                self._divert_handles.pop(mode, None)
            if w is not None:
                try:
                    w.close()
                except Exception:
                    pass


def _is_private(ip: str) -> bool:
    import ipaddress
    try:
        return ipaddress.ip_address(ip).is_private
    except (ValueError, TypeError):
        return False


packet_filter = PacketFilter()