"""
Test del PacketMonitor con seleccion automatica de interfaz.
Ejecutar como Administrador en Windows.
"""
import sys
import time

sys.path.insert(0, 'native/build')
import security_native


def decode_error(raw):
    if isinstance(raw, bytes):
        return raw.decode('utf-8', errors='replace')
    return str(raw)


def find_interface(friendly_name):
    """Busca una interfaz por nombre amigable y retorna su GUID."""
    guid = security_native.PacketMonitor.find_interface_by_friendly_name(
        friendly_name)
    return guid if guid else None


# ── Listar todas las interfaces disponibles ───────────────────────
print("=" * 70)
print("INTERFACES DE RED DISPONIBLES")
print("=" * 70)

interfaces = security_native.PacketMonitor.list_interfaces()
if not interfaces:
    print("[!] No se encontraron interfaces. Verifica que Npcap este instalado.")
    sys.exit(1)

for i, iface in enumerate(interfaces):
    up = "UP" if iface.is_up else "down"
    print(f"\n[{i}] {iface.friendly_name or '(sin nombre)'}")
    print(f"    GUID:  {iface.name}")
    print(f"    IP:    {iface.ip_address or '(ninguna)'}")
    print(f"    MAC:   {iface.hw_address or '(ninguna)'}")
    print(f"    Estado: {up}")

print("=" * 70)

# ── Seleccionar interfaz ──────────────────────────────────────────
# Cambia esto por el nombre amigable que quieras usar
TARGET_FRIENDLY = "Wi-Fi"

print(f"\nBuscando interfaz: {TARGET_FRIENDLY!r}")
guid = find_interface(TARGET_FRIENDLY)

if not guid:
    print(f"[!] No se encontro interfaz con nombre {TARGET_FRIENDLY!r}")
    print("    Edita TARGET_FRIENDLY en este script con el nombre correcto.")
    sys.exit(1)

print(f"[OK] GUID encontrado: {guid}")

# ── Iniciar monitor ───────────────────────────────────────────────
print(f"\nIniciando captura...")
monitor = security_native.PacketMonitor()

# Pasamos el friendly name; el modulo C++ lo resuelve al GUID internamente
success = monitor.start(TARGET_FRIENDLY)

if not success:
    err = decode_error(monitor.get_last_error())
    print(f"[ERROR] {err}")
    print()
    print("Causas posibles:")
    print("  1. No estas ejecutando PowerShell como Administrador")
    print("  2. Npcap no tiene permisos para esa interfaz")
    print("  3. El driver Npcap no esta corriendo (Get-Service npcap)")
    sys.exit(1)

print("[OK] Monitor iniciado. Capturando 10 segundos...")
print("     Genera trafico (abre una web, ping a google.com, etc.)\n")

for i in range(10):
    time.sleep(1)
    print(f"  [{i+1:2d}s] Paquetes capturados: {monitor.get_packet_count()}")

monitor.stop()
print(f"\n[OK] Total: {monitor.get_packet_count()} paquetes\n")

# ── Estadisticas de trafico ───────────────────────────────────────
stats = monitor.get_traffic_stats()
print(f"IPs observadas: {len(stats)}\n")

if stats:
    print("Top 10 IPs por trafico:")
    sorted_ips = sorted(
        stats.items(),
        key=lambda x: x[1].bytes_in + x[1].bytes_out,
        reverse=True
    )[:10]

    for ip, s in sorted_ips:
        print(f"  {ip:20s}  in={s.bytes_in:>10} B  out={s.bytes_out:>10} B  "
              f"({s.packets} pkts)")

# ── Amenazas detectadas ───────────────────────────────────────────
analyzer = monitor.get_analyzer()
if analyzer:
    counters = analyzer.get_threat_counters()
    if counters:
        print(f"\n[!] Amenazas detectadas durante la captura:")
        for threat, count in counters.items():
            print(f"  - {threat}: {count}")
    else:
        print(f"\n[OK] No se detectaron amenazas durante la captura.")