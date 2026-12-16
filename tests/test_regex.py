"""Verifica que el patron SQLi matchea las variantes comunes."""
import re

# El patrón corregido
PATTERN = re.compile(
    r"['\"]\s*(or|and)\s+['\"][^'\"]*['\"]\s*=\s*['\"][^'\"]*",
    re.I,
)

PAYLOADS = [
    # (payload, debe_matchear)
    ("1' OR '1'='1",       True),   # <-- el que fallaba
    ("1' OR '1'='1'",      True),   # con comilla final
    ("1' or 'x'='x",       True),
    ("1' AND '1'='1",      True),
    ("admin' OR 'a'='a",   True),
    ("' OR 1=1--",         False),  # lo cubre otro patron
    ("hello world",        False),  # legitimo
    ("user@example.com",   False),
    ("John's book",        False),
    ("Mozilla/5.0",        False),
]

print("Test del patron SQLi corregido:")
print("-" * 60)
ok = 0
for payload, expected in PAYLOADS:
    matched = bool(PATTERN.search(payload))
    status = "OK" if matched == expected else "FAIL"
    icon = "[OK]" if matched == expected else "[XX]"
    if matched == expected:
        ok += 1
    print(f"  {icon} {status}: {payload!r:40s} -> matched={matched}")

print("-" * 60)
print(f"{ok}/{len(PAYLOADS)} pasados")

if ok < len(PAYLOADS):
    exit(1)