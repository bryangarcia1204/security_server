import sys
sys.path.insert(0, 'native/build')
import security_native

print("=" * 60)
print(f"Versión: {security_native.version()}")
print("=" * 60)

analyzer = security_native.ThreatAnalyzer()

# ── Test 1: SQL Injection ─────────────────────────────────────────
print("\n[Test 1] SQL Injection")
matches = analyzer.analyze_payload(
    "SELECT * FROM users WHERE '1'='1' OR 1=1--",
    "192.168.1.100"
)
print(f"  Amenazas: {len(matches)}")
for m in matches:
    print(f"    - {m.threat_type} (sev {m.severity}): {m.matched_pattern[:60]}")

# ── Test 2: XSS ───────────────────────────────────────────────────
print("\n[Test 2] XSS")
matches = analyzer.analyze_payload(
    "<script>alert('xss')</script>",
    "192.168.1.101"
)
print(f"  Amenazas: {len(matches)}")
for m in matches:
    print(f"    - {m.threat_type} (sev {m.severity}): {m.matched_pattern[:60]}")

# ── Test 3: Command Injection ─────────────────────────────────────
print("\n[Test 3] Command Injection")
matches = analyzer.analyze_payload(
    "test; cat /etc/passwd",
    "192.168.1.102"
)
print(f"  Amenazas: {len(matches)}")
for m in matches:
    print(f"    - {m.threat_type} (sev {m.severity}): {m.matched_pattern[:60]}")

# ── Test 4: Path Traversal ────────────────────────────────────────
print("\n[Test 4] Path Traversal")
matches = analyzer.analyze_payload(
    "../../../etc/passwd",
    "192.168.1.103"
)
print(f"  Amenazas: {len(matches)}")
for m in matches:
    print(f"    - {m.threat_type} (sev {m.severity}): {m.matched_pattern[:60]}")

# ── Test 5: Payload benigno ───────────────────────────────────────
print("\n[Test 5] Payload benigno (no debe alertar)")
matches = analyzer.analyze_payload(
    "Hola mundo, esto es una prueba normal",
    "192.168.1.104"
)
print(f"  Amenazas: {len(matches)} (esperado: 0)")

# ── Test 6: Rate limiting ─────────────────────────────────────────
print("\n[Test 6] Rate Limiting (límite 2 por 60s)")
print(f"  Request 1: {analyzer.check_rate_limit('10.0.0.1', 2, 60)}")
print(f"  Request 2: {analyzer.check_rate_limit('10.0.0.1', 2, 60)}")
print(f"  Request 3: {analyzer.check_rate_limit('10.0.0.1', 2, 60)} (esperado: False)")
print(f"  Otra IP:   {analyzer.check_rate_limit('10.0.0.2', 2, 60)}")

# ── Test 7: Estadísticas ──────────────────────────────────────────
print("\n[Test 7] Contadores")
for threat, count in analyzer.get_threat_counters().items():
    print(f"    {threat}: {count}")
print(f"  Uptime: {analyzer.get_uptime_seconds():.3f}s")

print("\n" + "=" * 60)
print("✅ Tests completados")
print("=" * 60)