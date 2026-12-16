"""
Verificacion de readiness pre-pentest v2.1.
- Deteccion automatica del SO del servidor
- Payloads multiplataforma (Linux + Windows)
- Categoriza fallos por severidad (CRITICAL/HIGH/MEDIUM)
- Maneja cookies httpOnly automaticamente
- Verifica persistencia SQLite
- Reporte JSON exportable
- Args CLI: --quick, --url, --output, --verbose, --platform
"""
from __future__ import annotations

import argparse
import json
import os
import platform as py_platform
import socket
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field, asdict
from datetime import datetime
from http.cookiejar import CookieJar
from pathlib import Path
from typing import Optional, List, Dict, Any
from urllib.parse import urlparse


# ══════════════════════════════════════════════════════════════════════
# CONFIGURACION
# ══════════════════════════════════════════════════════════════════════

DEFAULT_URL = "http://localhost:8000"
TIMEOUT = 10


# ══════════════════════════════════════════════════════════════════════
# PAYLOADS MULTIPLATAFORMA
# ══════════════════════════════════════════════════════════════════════

# Archivos de prueba para path traversal (Linux + Windows)
PATH_TRAVERSAL_TARGETS = {
    "linux": [
        "../../../etc/passwd",
        "..%2f..%2f..%2fetc%2fpasswd",
        "....//....//....//etc/passwd",
    ],
    "windows": [
        "..\\..\\..\\windows\\win.ini",
        "..%5c..%5c..%5cwindows%5cwin.ini",
        "../../../windows/win.ini",
        "....\\\\....\\\\windows\\\\win.ini",
    ],
}

# Marcadores de exito en la respuesta (si aparece, fue exitoso)
PATH_TRAVERSAL_MARKERS = {
    "linux": ["root:x:", "root:*:", "bin/bash", "bin/sh"],
    "windows": ["[fonts]", "[extensions]", "[mci extensions]", "for 16-bit app support"],
}

# Comandos de prueba para command injection
CMDI_PAYLOADS = {
    "linux": [
        "1.2.3.4; cat /etc/passwd",
        "1.2.3.4 | id",
        "1.2.3.4 `whoami`",
        "1.2.3.4 $(uname -a)",
    ],
    "windows": [
        "1.2.3.4; type C:\\Windows\\win.ini",
        "1.2.3.4 | whoami",
        "1.2.3.4 & ipconfig",
        "1.2.3.4 && net user",
    ],
}


# ══════════════════════════════════════════════════════════════════════
# LOAD .ENV
# ══════════════════════════════════════════════════════════════════════

def load_env() -> Dict[str, str]:
    env = dict(os.environ)
    env_file = Path(".env")
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip().strip('"').strip("'")
    return env


ENV = load_env()
ADMIN_USER = ENV.get("ADMIN_USERNAME", "admin")
ADMIN_PASS = ENV.get("ADMIN_PASSWORD", "")

if not ADMIN_PASS:
    print("[!] ADMIN_PASSWORD no definido en .env ni en el entorno.")
    print("    El script no puede verificar login ni endpoints protegidos.")
    sys.exit(2)


# ══════════════════════════════════════════════════════════════════════
# COLORES
# ══════════════════════════════════════════════════════════════════════

class C:
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"

    @classmethod
    def disable(cls):
        for attr in ("RED", "GREEN", "YELLOW", "BLUE", "MAGENTA",
                     "CYAN", "BOLD", "DIM", "RESET"):
            setattr(cls, attr, "")


if not sys.stdout.isatty() or py_platform.system() == "Windows":
    # En Windows CMD sin ANSI activado, deshabilitar colores
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
    except Exception:
        C.disable()


# ══════════════════════════════════════════════════════════════════════
# RESULTADOS
# ══════════════════════════════════════════════════════════════════════

@dataclass
class TestResult:
    name: str
    category: str
    passed: bool
    detail: str = ""
    duration_ms: float = 0.0
    skipped: bool = False


@dataclass
class Report:
    target_url: str
    started_at: str = field(default_factory=lambda: datetime.now().isoformat())
    finished_at: str = ""
    duration_s: float = 0.0
    server_platform: str = "unknown"
    results: List[TestResult] = field(default_factory=list)
    config: Dict[str, Any] = field(default_factory=dict)

    def add(self, r: TestResult):
        self.results.append(r)

    def summary(self) -> Dict[str, int]:
        executed = [r for r in self.results if not r.skipped]
        return {
            "total": len(executed),
            "passed": sum(1 for r in executed if r.passed),
            "failed": sum(1 for r in executed if not r.passed),
            "skipped": sum(1 for r in self.results if r.skipped),
            "critical_failed": sum(
                1 for r in executed if not r.passed and r.category == "critical"
            ),
            "high_failed": sum(
                1 for r in executed if not r.passed and r.category == "high"
            ),
            "medium_failed": sum(
                1 for r in executed if not r.passed and r.category == "medium"
            ),
        }


# ══════════════════════════════════════════════════════════════════════
# HTTP CLIENT
# ══════════════════════════════════════════════════════════════════════

class HTTPClient:
    """Cliente HTTP con httpx. Warmup automatico para mkcert."""

    def __init__(self, base_url: str, timeout: int = TIMEOUT):
        import httpx
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

        verify = True
        if self.base_url.startswith("https://"):
            ca_path = self._find_mkcert_ca()
            if ca_path:
                verify = ca_path
                print(f"{C.DIM}[HTTP] Usando CA de mkcert: {ca_path}{C.RESET}")
            else:
                verify = False
                print(f"{C.YELLOW}[HTTP] CA de mkcert no encontrada. "
                      f"Verificacion SSL deshabilitada.{C.RESET}")

        self.client = httpx.Client(
            base_url=self.base_url,
            timeout=timeout,
            follow_redirects=True,
            trust_env=False,
            verify=verify,
            http2=False,  # HTTP/1.1 evita problemas de handshake en Windows
        )
        self.access_token: Optional[str] = None
        self._warmed_up = False

    @staticmethod
    def _find_mkcert_ca() -> Optional[str]:
        candidates = []
        local_appdata = os.environ.get("LOCALAPPDATA")
        if local_appdata:
            candidates.append(Path(local_appdata) / "mkcert" / "rootCA.pem")
        home = Path.home()
        candidates.extend([
            home / ".local" / "share" / "mkcert" / "rootCA.pem",
            home / "Library" / "Application Support" / "mkcert" / "rootCA.pem",
        ])
        env_ca = os.environ.get("MKCERT_ROOT_CA")
        if env_ca:
            candidates.insert(0, Path(env_ca))
        for p in candidates:
            if p.exists():
                return str(p)
        return None

    def warmup(self):
        """
        Pre-establece la conexion TLS. Necesario en Windows porque la
        primera validacion de mkcert CA puede tardar >10s por
        Windows Defender escaneando el certificado.
        """
        if self._warmed_up:
            return True
        if not self.base_url.startswith("https://"):
            self._warmed_up = True
            return True

        print(f"{C.DIM}[HTTP] Warmup TLS (puede tardar 20-30s la primera vez)...{C.RESET}")
        start = time.perf_counter()
        try:
            # Timeout extendido SOLO para el warmup
            resp = self.client.get(
                "/health",
                timeout=60.0,
            )
            elapsed = time.perf_counter() - start
            print(f"{C.GREEN}[HTTP] Warmup OK en {elapsed:.1f}s "
                  f"(status={resp.status_code}){C.RESET}")
            self._warmed_up = True
            return True
        except Exception as e:
            elapsed = time.perf_counter() - start
            print(f"{C.YELLOW}[HTTP] Warmup fallo en {elapsed:.1f}s: {e}{C.RESET}")
            # Reintentar una vez
            try:
                resp = self.client.get("/health", timeout=60.0)
                self._warmed_up = True
                return True
            except Exception as e2:
                print(f"{C.RED}[HTTP] Warmup fallo definitivo: {e2}{C.RESET}")
                return False

    def request(
        self,
        method: str,
        path: str,
        body: Optional[dict] = None,
        headers: Optional[dict] = None,
        use_auth: bool = False,
    ) -> tuple[int, str, dict]:
        hdrs = {}
        if headers:
            hdrs.update(headers)
        if use_auth and self.access_token:
            hdrs["Authorization"] = f"Bearer {self.access_token}"

        try:
            resp = self.client.request(
                method,
                path,
                json=body if body is not None else None,
                headers=hdrs,
            )
            return resp.status_code, resp.text, dict(resp.headers)
        except Exception as e:
            return 0, f"{type(e).__name__}: {e}", {}

    def close(self):
        try:
            self.client.close()
        except Exception:
            pass


# ══════════════════════════════════════════════════════════════════════
# RUNNER
# ══════════════════════════════════════════════════════════════════════

class Runner:
    def __init__(self, client: HTTPClient, report: Report, verbose: bool = False):
        self.client = client
        self.report = report
        self.verbose = verbose
        self.state: Dict[str, Any] = {}

    def run(self, name: str, category: str, fn) -> TestResult:
        print(f"\n{C.DIM}>> {name}{C.RESET}")
        start = time.perf_counter()
        try:
            passed, detail = fn()
        except Exception as e:
            import traceback
            if self.verbose:
                traceback.print_exc()
            passed, detail = False, f"EXCEPCION: {type(e).__name__}: {e}"
        duration = (time.perf_counter() - start) * 1000

        icon = f"{C.GREEN}[OK]{C.RESET}" if passed else f"{C.RED}[XX]{C.RESET}"
        color = C.GREEN if passed else C.RED
        print(f"   {icon} {color}{detail}{C.RESET} {C.DIM}({duration:.0f}ms){C.RESET}")

        result = TestResult(
            name=name, category=category, passed=passed,
            detail=detail, duration_ms=duration,
        )
        self.report.add(result)
        return result

    def skip(self, name: str, category: str, reason: str):
        print(f"\n{C.DIM}>> {name}{C.RESET}")
        print(f"   {C.YELLOW}[~~]{C.RESET} {C.YELLOW}SKIP: {reason}{C.RESET}")
        self.report.add(TestResult(
            name=name, category=category, passed=False,
            detail=reason, skipped=True,
        ))


def section_header(title: str):
    print()
    print(f"{C.BOLD}{C.CYAN}{'=' * 70}{C.RESET}")
    print(f"{C.BOLD}{C.CYAN}  {title}{C.RESET}")
    print(f"{C.BOLD}{C.CYAN}{'=' * 70}{C.RESET}")


# ══════════════════════════════════════════════════════════════════════
# HELPERS DE PLATAFORMA
# ══════════════════════════════════════════════════════════════════════

def get_target_platforms(r: Runner) -> List[str]:
    """
    Retorna la lista de SOs a testear en los tests de payload.
    - Si el server reporta Windows -> ['windows']
    - Si el server reporta Linux -> ['linux']
    - Si no se sabe -> ['linux', 'windows'] (testear ambos por seguridad)
    """
    p = (r.report.server_platform or "").lower()
    if "windows" in p:
        return ["windows"]
    if "linux" in p or "darwin" in p:
        return ["linux"]
    # Si es desconocido, testear ambos
    return ["linux", "windows"]


# ══════════════════════════════════════════════════════════════════════
# FASE A: Funcionalidad basica
# ══════════════════════════════════════════════════════════════════════

def test_a1_health(r: Runner):
    def run():
        status, body, _ = r.client.request("GET", "/health")
        if status != 200:
            return False, f"status={status}"
        data = json.loads(body)
        r.state["health"] = data
        r.report.server_platform = data.get("platform", "unknown")
        return True, f"200 OK (platform={data.get('platform')}, " \
                     f"native={data.get('native')})"
    r.run("A1. Health endpoint responde 200", "critical", run)


def test_a2_native(r: Runner):
    def run():
        h = r.state.get("health", {})
        if h.get("native") is True:
            return True, f"modulo nativo activo (iface={h.get('monitor_interface')})"
        return False, f"native={h.get('native')}"
    r.run("A2. Modulo nativo C++ cargado", "high", run)


def test_a3_login(r: Runner):
    def run():
        status, body, _ = r.client.request(
            "POST", "/api/auth/login",
            body={"username": ADMIN_USER, "password": ADMIN_PASS},
        )
        if status != 200:
            return False, f"status={status} body={body[:160]}"
        data = json.loads(body)
        token = data.get("access_token")
        if not token or len(token) < 50:
            return False, f"token invalido (len={len(token) if token else 0})"
        r.client.access_token = token
        r.state["token"] = token
        return True, f"JWT recibido (len={len(token)})"
    r.run("A3. Login con credenciales validas", "critical", run)


def test_a4_me(r: Runner):
    def run():
        if not r.state.get("token"):
            return False, "sin token (login fallo)"
        status, body, _ = r.client.request("GET", "/api/auth/me", use_auth=True)
        if status != 200:
            return False, f"status={status}"
        data = json.loads(body)
        if data.get("username") != ADMIN_USER:
            return False, f"username={data.get('username')}"
        return True, f"autenticado como '{data['username']}'"
    r.run("A4. /api/auth/me devuelve usuario correcto", "high", run)


def test_a5_panel(r: Runner):
    def run():
        status, _, _ = r.client.request("GET", "/admin")
        if status != 200:
            return False, f"/admin status={status}"
        status2, _, _ = r.client.request("GET", "/login")
        if status2 != 200:
            return False, f"/login status={status2}"
        status3, _, _ = r.client.request("GET", "/static/style.css")
        if status3 != 200:
            return False, f"/static/style.css status={status3}"
        return True, "/admin, /login y /static/* responden 200"
    r.run("A5. Panel admin y login cargan", "critical", run)


# ══════════════════════════════════════════════════════════════════════
# FASE B: WAF
# ══════════════════════════════════════════════════════════════════════

def test_b1_sqli(r: Runner):
    def run():
        status, body, _ = r.client.request(
            "GET", "/api/admin/stats?id=1%27%20OR%20%271%27%3D%271",
            use_auth=True,
        )
        if status == 403:
            return True, "SQLi bloqueado (403)"
        return False, f"status={status} (esperado 403)"
    r.run("B1. SQLi bloqueado en query string", "critical", run)


def test_b2_xss(r: Runner):
    def run():
        status, body, _ = r.client.request(
            "POST", "/api/auth/login",
            body={"username": "<script>alert(1)</script>", "password": "x" * 10},
        )
        if status == 403:
            return True, "XSS bloqueado (403)"
        return False, f"status={status} (esperado 403)"
    r.run("B2. XSS bloqueado en body", "critical", run)


def test_b3_cmdi(r: Runner):
    """Command injection en header. Testea payloads del SO del servidor."""
    def run():
        platforms = get_target_platforms(r)
        tested = []
        failed = []

        for plat in platforms:
            for payload in CMDI_PAYLOADS[plat]:
                # Sanitizar payload para HTTP header (no saltos de linea)
                safe_payload = payload.replace("\r", "").replace("\n", "")
                status, body, _ = r.client.request(
                    "GET", "/api/alerts",
                    headers={"X-Forwarded-For": safe_payload},
                    use_auth=True,
                )
                tested.append(f"{plat}:{payload[:30]}")
                if status != 403:
                    failed.append(f"{plat}:'{payload[:40]}' -> {status}")

        if failed:
            return False, f"no bloqueados: {failed[:2]}"
        return True, f"{len(tested)} payloads cmdi bloqueados ({platforms})"
    r.run("B3. Command injection bloqueado (multi-OS)", "critical", run)


def test_b4_path_traversal(r: Runner):
    """Path traversal. Testea payloads del SO del servidor."""
    def run():
        platforms = get_target_platforms(r)
        tested = 0
        failed = []
        leaked = []

        for plat in platforms:
            markers = PATH_TRAVERSAL_MARKERS[plat]
            for path in PATH_TRAVERSAL_TARGETS[plat]:
                tested += 1
                # Probar contra /static/ que es donde normalmente hay LFI
                status, body, _ = r.client.request("GET", f"/static/{path}")

                # ¿Se filtro contenido?
                body_lower = body.lower()
                if any(m.lower() in body_lower for m in markers):
                    leaked.append(f"{plat}:'{path}'")
                    continue

                # ¿Devolvio un codigo aceptable?
                if status not in (400, 403, 404):
                    failed.append(f"{plat}:'{path}' -> {status}")

        if leaked:
            return False, f"LFI EXITOSO: {leaked[:2]}"
        if failed:
            return False, f"codigos inesperados: {failed[:2]}"
        return True, f"{tested} payloads path traversal bloqueados ({platforms})"
    r.run("B4. Path traversal bloqueado (multi-OS)", "critical", run)


def test_b5_ssrf_fp(r: Runner):
    """Referer localhost legitimo NO debe ser bloqueado."""
    def run():
        status, body, _ = r.client.request(
            "POST", "/api/auth/login",
            headers={"Referer": "http://localhost:8000/login"},
            body={"username": ADMIN_USER, "password": "wrong_password_xyz"},
        )
        if status == 403:
            return False, f"FALSO POSITIVO: Referer legitimo bloqueado ({body[:100]})"
        return True, f"Referer con localhost pasa (status={status})"
    r.run("B5. Referer legitimo NO bloqueado", "critical", run)


def test_b6_useragent_fp(r: Runner):
    """User-Agent real NO debe ser bloqueado por cmdi."""
    def run():
        ua = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
              "AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/120.0.0.0 Safari/537.36")
        status, body, _ = r.client.request(
            "POST", "/api/auth/login",
            headers={"User-Agent": ua},
            body={"username": ADMIN_USER, "password": "wrong_password_xyz"},
        )
        if status == 403:
            return False, f"FALSO POSITIVO: UA bloqueado ({body[:100]})"
        return True, f"User-Agent real pasa (status={status})"
    r.run("B6. User-Agent real NO bloqueado", "critical", run)


def test_b7_cookie_fp(r: Runner):
    """Cookie con session token real NO debe ser bloqueada."""
    def run():
        status, _, _ = r.client.request(
            "GET", "/api/alerts",
            headers={"Cookie": "session=abc123def456; path=/; theme=dark"},
            use_auth=True,
        )
        if status == 403:
            return False, f"FALSO POSITIVO: Cookie legitima bloqueada"
        return True, f"Cookie con session pasa (status={status})"
    r.run("B7. Cookie legitima NO bloqueada", "high", run)


def test_b8_legit_passes(r: Runner):
    def run():
        status, _, _ = r.client.request("GET", "/health")
        if status != 200:
            return False, f"health status={status}"
        status, _, _ = r.client.request("GET", "/api/alerts", use_auth=True)
        if status != 200:
            return False, f"/api/alerts status={status}"
        return True, "trafico legitimo pasa sin bloqueo"
    r.run("B8. Trafico legitimo pasa (no FP general)", "critical", run)


# ══════════════════════════════════════════════════════════════════════
# FASE C: WebSocket
# ══════════════════════════════════════════════════════════════════════

def _ws_handshake(base_url: str, path: str, timeout: int = 5) -> str:
    """
    Hace un WebSocket handshake crudo, con o sin TLS segun la URL.
    Retorna la primera linea de la respuesta.
    """
    import ssl
    parsed = urlparse(base_url)
    host = parsed.hostname or "localhost"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    sock = socket.create_connection((host, port), timeout=timeout)

    # Envolver en TLS si es https
    if parsed.scheme == "https":
        ctx = ssl.create_default_context()
        # No verificar cert para tests (o confiar en mkcert)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        sock = ctx.wrap_socket(sock, server_hostname=host)

    key = "dGhlIHNhbXBsZSBub25jZQ=="
    request = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n"
        f"\r\n"
    )
    sock.sendall(request.encode())
    response = sock.recv(2048).decode("utf-8", "replace")
    sock.close()
    return response


def test_c1_ws_no_auth(r: Runner):
    def run():
        try:
            response = _ws_handshake(r.client.base_url, "/api/ws/alerts")
            first_line = response.split("\r\n")[0] if response else ""

            if "101" in first_line:
                return False, "WebSocket acepta sin token (GRAVE)"
            if "401" in response or "403" in response:
                return True, "WebSocket rechaza sin token"
            if "404" in response:
                return False, f"ruta WS incorrecta: {first_line}"
            return False, f"respuesta inesperada: {first_line or '(vacia)'}"
        except Exception as e:
            return False, f"error conectando: {e}"
    r.run("C1. WebSocket rechaza sin token", "critical", run)


def test_c2_ws_with_auth(r: Runner):
    def run():
        token = r.state.get("token")
        if not token:
            return False, "sin token (login fallo)"

        try:
            response = _ws_handshake(
                r.client.base_url,
                f"/api/ws/alerts?token={token}",
            )
            first_line = response.split("\r\n")[0] if response else ""
            if "101" in first_line:
                return True, "WebSocket acepta con token valido"
            return False, f"rechazo con token: {first_line}"
        except Exception as e:
            return False, f"error conectando: {e}"
    r.run("C2. WebSocket acepta con token valido", "high", run)


# ══════════════════════════════════════════════════════════════════════
# FASE D: Persistencia
# ══════════════════════════════════════════════════════════════════════

def test_d1_sqlite(r: Runner):
    """Verifica SQLite en la raiz del proyecto."""
    def run():
        # Buscar security.db en varias ubicaciones
        candidates = [
            Path("security.db"),
            Path("app/../security.db"),
            Path(__file__).parent / "security.db",
        ]
        for db in candidates:
            if db.exists():
                size = db.stat().st_size
                if size < 1024:
                    return False, f"DB muy pequena ({size} bytes) en {db}"
                return True, f"security.db existe ({size} bytes) en {db.parent}"
        return False, f"security.db no existe (buscado en {len(candidates)} rutas)"
    r.run("D1. Base de datos SQLite creada", "high", run)


def test_d2_audit(r: Runner):
    def run():
        status, body, _ = r.client.request(
            "GET", "/api/admin/audit?limit=5", use_auth=True,
        )
        if status != 200:
            return False, f"/api/admin/audit status={status}"
        entries = json.loads(body)
        if not isinstance(entries, list):
            return False, "respuesta no es lista"
        login_entries = [e for e in entries if e.get("action") == "login_success"]
        if not login_entries:
            return False, f"no hay login_success ({len(entries)} total)"
        return True, f"{len(entries)} entradas, login registrado"
    r.run("D2. Audit log registra acciones", "high", run)


# ══════════════════════════════════════════════════════════════════════
# FASE E: Validacion
# ══════════════════════════════════════════════════════════════════════

def test_e1_payload_complex(r: Runner):
    def run():
        deep = {"a": {"b": {"c": {"d": {"e": {"f": {"g": "x"}}}}}}}
        status, body, _ = r.client.request(
            "POST", "/api/auth/login",
            body={"username": "admin", "password": "x" * 10, **deep},
        )
        if status in (400, 422):
            return True, f"payload profundo rechazado ({status})"
        return False, f"aceptado ({status})"
    r.run("E1. Payload con profundidad excesiva rechazado", "high", run)


def test_e2_huge_payload(r: Runner):
    def run():
        # Payload de 2 MB (limite es 1 MB)
        huge = {"data": "A" * (2 * 1024 * 1024)}
        status, body, _ = r.client.request(
            "POST", "/api/auth/login",
            body={"username": "admin", "password": "x" * 10, **huge},
        )
        if status in (400, 413, 422):
            return True, f"payload grande rechazado ({status})"
        return False, f"aceptado ({status})"
    r.run("E2. Payload excesivo rechazado (>1MB)", "medium", run)


# ══════════════════════════════════════════════════════════════════════
# FASE F: Rate limiting
# ══════════════════════════════════════════════════════════════════════

def test_f1_login_bruteforce(r: Runner):
    def run():
        blocked_at = None
        for i in range(15):
            status, _, _ = r.client.request(
                "POST", "/api/auth/login",
                body={"username": ADMIN_USER, "password": "wrong_pwd_bruteforce"},
            )
            if status == 429:
                blocked_at = i + 1
                break
        if blocked_at:
            return True, f"bloqueado tras {blocked_at} intentos"
        return False, "no bloqueo en 15 intentos"
    r.run("F1. Rate limit en login (fuerza bruta)", "high", run)


def test_f2_general_rate(r: Runner):
    """Rate limit anonimo (sin JWT) en /api/alerts, limite=120/min."""
    def run():
        # Guardar y limpiar el token para probar como anonimo
        saved_token = r.client.access_token
        r.client.access_token = None

        codes = {}
        try:
            for _ in range(130):
                status, _, _ = r.client.request("GET", "/api/alerts")
                codes[status] = codes.get(status, 0) + 1
        finally:
            r.client.access_token = saved_token

        if codes.get(429, 0) > 0:
            return True, f"429 visto: {codes.get(429)}/130 anon (codes={codes})"
        return False, f"sin 429 en 130 requests anon (codes={codes})"
    r.run("F2. Rate limit general (anonimo, 120/min)", "medium", run)


# ══════════════════════════════════════════════════════════════════════
# FASE G: Headers
# ══════════════════════════════════════════════════════════════════════

def test_g1_security_headers(r: Runner):
    def run():
        _, _, headers = r.client.request("GET", "/health")
        required = [
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Content-Security-Policy",
            "Referrer-Policy",
        ]
        lower = {k.lower() for k in headers}
        missing = [h for h in required if h.lower() not in lower]
        if missing:
            return False, f"faltan: {missing}"
        return True, "todos los headers presentes"
    r.run("G1. Headers de seguridad OWASP", "medium", run)


# ══════════════════════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="Verificacion de readiness pre-pentest v2.1"
    )
    parser.add_argument("--url", default=DEFAULT_URL,
                        help=f"URL base del servidor (default: {DEFAULT_URL})")
    parser.add_argument("--quick", action="store_true",
                        help="Omitir tests de rate limiting")
    parser.add_argument("--output", default="readiness_report.json",
                        help="Fichero JSON de salida")
    parser.add_argument("--verbose", action="store_true",
                        help="Mostrar trazas completas")
    args = parser.parse_args()

    print(f"{C.BOLD}{C.MAGENTA}")
    print("=" * 70)
    print("  VERIFICACION DE READINESS PRE-PENTEST  v2.1")
    print(f"  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 70)
    print(f"{C.RESET}")

    print(f"{C.DIM}Target:{C.RESET}    {args.url}")
    print(f"{C.DIM}Admin: {C.RESET}    {ADMIN_USER}")
    print(f"{C.DIM}Quick: {C.RESET}    {args.quick}")
    print(f"{C.DIM}Cliente SO:{C.RESET} {py_platform.system()}")
    print()

    client = HTTPClient(args.url)
    client.warmup()
    report = Report(target_url=args.url)
    report.config = {
        "admin_user": ADMIN_USER,
        "quick_mode": args.quick,
        "timeout_s": TIMEOUT,
        "client_platform": py_platform.system(),
    }
    runner = Runner(client, report, verbose=args.verbose)

    start = time.perf_counter()

    # ── A: Funcionalidad basica ───────────────────────────────────────
    section_header("FASE A - Funcionalidad basica")
    test_a1_health(runner)
    test_a2_native(runner)
    test_a3_login(runner)
    test_a4_me(runner)
    test_a5_panel(runner)

    # Detectar SO del servidor tras A1
    detected = report.server_platform
    print(f"\n{C.DIM}SO del servidor detectado: {detected}{C.RESET}")

    # ── B: WAF ────────────────────────────────────────────────────────
    section_header("FASE B - WAF contra ataques reales")
    test_b1_sqli(runner)
    test_b2_xss(runner)
    test_b3_cmdi(runner)
    test_b4_path_traversal(runner)
    test_b5_ssrf_fp(runner)
    test_b6_useragent_fp(runner)
    test_b7_cookie_fp(runner)
    test_b8_legit_passes(runner)

    # ── C: WebSocket ──────────────────────────────────────────────────
    section_header("FASE C - WebSocket")
    test_c1_ws_no_auth(runner)
    test_c2_ws_with_auth(runner)

    # ── D: Persistencia ──────────────────────────────────────────────
    section_header("FASE D - Persistencia")
    test_d1_sqlite(runner)
    test_d2_audit(runner)

    # ── E: Validacion ────────────────────────────────────────────────
    section_header("FASE E - Validacion de payloads")
    test_e1_payload_complex(runner)
    test_e2_huge_payload(runner)

    # ── F: Rate limiting ─────────────────────────────────────────────
    section_header("FASE F - Rate limiting")
    if args.quick:
        runner.skip("F1. Rate limit en login", "high", "--quick activo")
        runner.skip("F2. Rate limit general", "medium", "--quick activo")
    else:
        test_f1_login_bruteforce(runner)
        test_f2_general_rate(runner)

    # ── G: Headers ───────────────────────────────────────────────────
    section_header("FASE G - Headers de seguridad")
    test_g1_security_headers(runner)

    # ── Resumen ──────────────────────────────────────────────────────
    report.duration_s = time.perf_counter() - start
    report.finished_at = datetime.now().isoformat()
    summary = report.summary()

    section_header("RESUMEN")
    print()
    print(f"  {C.BOLD}Total ejecutados:{C.RESET}    {summary['total']}")
    print(f"  {C.GREEN}Pasados:{C.RESET}             {summary['passed']}")
    print(f"  {C.RED}Fallados:{C.RESET}            {summary['failed']}")
    print(f"  {C.YELLOW}Omitidos:{C.RESET}            {summary['skipped']}")
    print()
    print(f"  {C.RED}CRITICOS fallados:{C.RESET}   {summary['critical_failed']}")
    print(f"  {C.YELLOW}HIGH fallados:{C.RESET}       {summary['high_failed']}")
    print(f"  {C.DIM}MEDIUM fallados:{C.RESET}     {summary['medium_failed']}")
    print()

    if summary["failed"] > 0:
        print(f"  {C.RED}{C.BOLD}Fallos detallados:{C.RESET}")
        for r in report.results:
            if not r.passed and not r.skipped:
                print(f"    {C.RED}[XX]{C.RESET} [{r.category.upper()}] {r.name}")
                print(f"         {C.DIM}{r.detail}{C.RESET}")
        print()

    print(f"{C.BOLD}{'-' * 70}{C.RESET}")
    if summary["critical_failed"] > 0:
        print(f"{C.RED}{C.BOLD}NO LISTO - {summary['critical_failed']} fallos criticos{C.RESET}")
        print(f"\n{C.YELLOW}Arregla los fallos CRITICOS antes de la prueba.{C.RESET}")
        exit_code = 1
    elif summary["high_failed"] > 0:
        print(f"{C.YELLOW}{C.BOLD}PARCIALMENTE LISTO - {summary['high_failed']} fallos HIGH{C.RESET}")
        print(f"\n{C.YELLOW}Puedes hacer la prueba, pero espera hallazgos.{C.RESET}")
        exit_code = 0
    elif summary["medium_failed"] > 0:
        print(f"{C.CYAN}{C.BOLD}LISTO (con mejoras pendientes){C.RESET}")
        exit_code = 0
    else:
        print(f"{C.GREEN}{C.BOLD}LISTO PARA PRUEBA{C.RESET}")
        print(f"\n{C.GREEN}Documenta los 'known issues' al pentester.{C.RESET}")
        exit_code = 0
    print(f"{C.BOLD}{'-' * 70}{C.RESET}")
    print(f"\n{C.DIM}Duracion total: {report.duration_s:.1f}s{C.RESET}")
    print(f"{C.DIM}SO del servidor: {report.server_platform}{C.RESET}")

    # ── Guardar reporte ──────────────────────────────────────────────
    try:
        out_path = Path(args.output)
        report_dict = asdict(report)
        report_dict["summary"] = summary
        out_path.write_text(
            json.dumps(report_dict, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        print(f"{C.DIM}Reporte: {out_path.resolve()}{C.RESET}")
    except Exception as e:
        print(f"{C.YELLOW}No se pudo guardar reporte: {e}{C.RESET}")

    print()
    sys.exit(exit_code)


if __name__ == "__main__":
    main()