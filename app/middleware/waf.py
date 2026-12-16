"""WAF L7 multi-capa con deduplicacion de logs."""
import hashlib
import ipaddress
import logging
import re
import time
from typing import Callable

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

logger = logging.getLogger(__name__)

try:
    import pylibinjection
    PYLIBINJECTION_AVAILABLE = True
except ImportError:
    PYLIBINJECTION_AVAILABLE = False

LEWAF_AVAILABLE = False
LEWAF_ENGINE_CLASS = None
try:
    import lewaf
    for attr in ("WAFEngine", "Lewaf", "ModSecurity"):
        if hasattr(lewaf, attr):
            LEWAF_ENGINE_CLASS = getattr(lewaf, attr)
            LEWAF_AVAILABLE = True
            break
except ImportError:
    pass

try:
    from app.network.monitor import network_monitor
    NATIVE_AVAILABLE = True
except Exception:
    NATIVE_AVAILABLE = False
    network_monitor = None


INSPECTED_HEADERS = (
    "referer", "origin", "x-forwarded-for", "x-real-ip",
    "cookie", "authorization",
)

SSRF_EXCLUDED_TARGETS = ("header.referer", "header.origin")


SHELL_COMMANDS = (
    "cat|ls|id|whoami|curl|wget|nc|netcat|bash|sh|zsh|rm|cp|mv|"
    "kill|pkill|ps|env|export|chmod|chown|sudo|su|uname|hostname|"
    "ifconfig|ipconfig|netstat|ping|nslookup|dig|tracert|"
    "sed|awk|grep|find|xargs|tar|gzip|unzip|ln|mkdir|rmdir|touch|"
    "head|tail|less|more|vi|nano|emacs|ssh|scp|rsync|tee|sort|"
    "dir|type|del|copy|move|ren|md|rd|cls|ver|vol|date|time|"
    "powershell|pwsh|cmd|wmic|reg|regedit|"
    "net|sc|schtasks|tasklist|taskkill|"
    "bitsadmin|cscript|wscript|mshta|certutil|"
    "rundll32|regsvr32|msiexec|"
    "ipconfig|systeminfo|driverquery|gpresult|gpupdate|"
    "at|shutdown|format|diskpart|fdisk|bcdedit"
)


HEURISTIC_PATTERNS = {
    "sqli": [
        re.compile(r"\b(union\s+(all\s+)?select|select\s+.*\s+from)\b", re.I),
        re.compile(r"['\"]\s*(or|and)\s+['\"][^'\"]*['\"]\s*=\s*['\"][^'\"]*['\"]", re.I),
        re.compile(r"['\"]\s*(or|and)\s+['\"][^'\"]*['\"]\s*=\s*['\"][^'\"]*", re.I),
        re.compile(r"['\"]\s*(or|and)\s+\d+\s*=\s*\d+", re.I),
        re.compile(r"\b\d+\s+(or|and)\s+\d+\s*=\s*\d+", re.I),
        re.compile(r"--\s*$", re.M),
        re.compile(r"#\s*$", re.M),
        re.compile(r"/\*!\d*.*?\*/", re.I),
        re.compile(r"\bwaitfor\s+delay\b", re.I),
        re.compile(r"\bbenchmark\s*\(", re.I),
        re.compile(r"\bsleep\s*\(\s*\d+\s*\)", re.I),
        re.compile(r"\bpg_sleep\s*\(", re.I),
    ],
    "xss": [
        re.compile(r"<\s*script[^>]*>", re.I),
        re.compile(r"javascript\s*:", re.I),
        re.compile(r"on(error|load|click|mouseover|focus|submit)\s*=\s*['\"]?", re.I),
        re.compile(r"<\s*(iframe|object|embed|applet)[^>]*>", re.I),
        re.compile(r"eval\s*\(\s*['\"]", re.I),
    ],
    "cmdi": [
        re.compile(rf"[;&|`]\s*({SHELL_COMMANDS})\b", re.I),
        re.compile(r"\$\([^)]{2,}\)"),
        re.compile(r"`[^`\s]{3,}`"),
        re.compile(rf"\|\s*({SHELL_COMMANDS})\b", re.I),
    ],
    "path_traversal": [
        re.compile(r"(\.\./){2,}"),
        re.compile(r"(\.\.\\){2,}"),
        re.compile(r"%2e%2e(%2f|%5c)", re.I),
        re.compile(r"\.\.%2f", re.I),
        re.compile(r"%2e\.%2f", re.I),
    ],
    "ssrf": [
        re.compile(r"https?://(127\.0\.0\.1|localhost|0\.0\.0\.0|169\.254\.169\.254)\b", re.I),
        re.compile(r"https?://(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)\d", re.I),
        re.compile(r"^(file|gopher|dict|ftp)://", re.I),
        re.compile(r"https?://\[::1\]", re.I),
    ],
    "xxe": [
        re.compile(r"<!ENTITY\b", re.I),
        re.compile(r"<!DOCTYPE\s+\w+\s+\[", re.I),
        re.compile(r"SYSTEM\s+['\"]", re.I),
    ],
    "ssti": [
        re.compile(r"\{\{.{2,}\}\}"),
        re.compile(r"\{%.{2,}%\}", re.I),
        re.compile(r"\$\{.+\}", re.I),
    ],
    "nosql": [
        re.compile(r"\$(where|ne|gt|regex|exists)\b", re.I),
    ],
    "prompt_injection": [
        re.compile(r"ignore\s+(previous|above|all)\s+instructions", re.I),
        re.compile(r"system\s*:\s*you\s+are", re.I),
    ],
}


def _get_excluded_threats(target_name: str) -> set:
    excluded = set()
    if target_name in SSRF_EXCLUDED_TARGETS:
        excluded.add("ssrf")
    return excluded


class WAFMiddleware(BaseHTTPMiddleware):
    _log_cache: dict = {}
    _LOG_DEDUP_WINDOW = 60

    def __init__(self, app):
        super().__init__(app)
        self.lewaf_engine = None
        if LEWAF_AVAILABLE and LEWAF_ENGINE_CLASS:
            try:
                self.lewaf_engine = LEWAF_ENGINE_CLASS()
                logger.info("LeWAF inicializado")
            except Exception as e:
                logger.warning(f"LeWAF no inicializado: {e}")

    # ── Extracción y validación de IP del cliente ────────────────
    @staticmethod
    def _extract_client_ip(request: Request) -> str:
        """
        Retorna la IP del cliente HTTP real, VALIDADA.

        - Solo usa request.client.host (nunca headers de forwarding).
        - Valida con ipaddress que sea IPv4 o IPv6 válida.
        - Si no lo es (por ejemplo, un header contaminado por
          proxy_headers=True mal configurado), retorna 'unknown'.

        IMPORTANTE: uvicorn con `proxy_headers=True` (default) reescribe
        request.client.host con el valor del header X-Forwarded-For.
        Eso permite a un atacante falsificar su IP. La solución es
        arrancar uvicorn con `proxy_headers=False`.
        """
        if not (request.client and request.client.host):
            return "unknown"

        candidate = str(request.client.host).strip()

        # Manejar IPv6 con scope (ej: "fe80::1%eth0")
        if "%" in candidate:
            candidate = candidate.split("%")[0]

        try:
            ipaddress.ip_address(candidate)
            return candidate
        except (ValueError, TypeError):
            # No es una IP. Puede ser un payload o un header contaminado.
            logger.warning(
                f"[WAF] client.host NO es una IP válida: "
                f"{candidate[:120]!r}. "
                f"Verifica que uvicorn corre con proxy_headers=False."
            )
            return "unknown"

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        path = request.url.path
        if path.startswith("/static") or path in (
            "/health", "/docs", "/openapi.json", "/favicon.ico",
        ):
            return await call_next(request)

        inspection_targets = {}

        for k, v in request.query_params.items():
            inspection_targets[f"query.{k}"] = str(v)

        for h in INSPECTED_HEADERS:
            if h in request.headers:
                inspection_targets[f"header.{h}"] = request.headers[h]

        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            try:
                body = await request.body()
                if body:
                    inspection_targets["body"] = body.decode("utf-8", errors="ignore")
            except Exception:
                pass

        client_ip = self._extract_client_ip(request)

        # Capa 1: Modulo nativo C++
        if NATIVE_AVAILABLE and network_monitor:
            for target_name, value in inspection_targets.items():
                if not value or len(value) < 3:
                    continue
                try:
                    matches = network_monitor.analyze_payload(value, client_ip)
                    excluded = _get_excluded_threats(target_name)
                    critical = [
                        m for m in matches
                        if m.get("severity", 0) >= 4
                        and m["threat_type"] not in excluded
                    ]
                    if critical:
                        threat = critical[0]["threat_type"]
                        self._log_threat(
                            request, threat, target_name,
                            f"native: {critical[0]['matched_pattern'][:60]}"
                        )
                        return await self._block(
                            request, threat, target_name, value[:200]
                        )
                except Exception as e:
                    logger.debug(f"Nativo error: {e}")

        # Capa 2: pylibinjection
        if PYLIBINJECTION_AVAILABLE:
            for target_name, value in inspection_targets.items():
                if not value or len(value) < 3:
                    continue
                try:
                    result = pylibinjection.detect_sqli(value)
                    if result.get("is_sqli"):
                        self._log_threat(request, "sqli", target_name, "")
                        return await self._block(
                            request, "sqli", target_name, value[:200]
                        )
                except Exception:
                    pass

        # Capa 3: LeWAF
        if self.lewaf_engine:
            for target_name, value in inspection_targets.items():
                try:
                    match = self.lewaf_engine.inspect(value)
                    if match:
                        rid = getattr(match, "rule_id", "owasp_crs")
                        self._log_threat(request, rid, target_name, "")
                        return await self._block(
                            request, rid, target_name, value[:200]
                        )
                except Exception:
                    pass

        # Capa 4: Heuristicas
        for target_name, value in inspection_targets.items():
            if not value or len(value) < 3:
                continue
            decoded = value
            for _ in range(2):
                try:
                    from urllib.parse import unquote
                    new = unquote(decoded)
                    if new == decoded:
                        break
                    decoded = new
                except Exception:
                    break

            excluded = _get_excluded_threats(target_name)
            for threat_type, patterns in HEURISTIC_PATTERNS.items():
                if threat_type in excluded:
                    continue
                for pattern in patterns:
                    if pattern.search(decoded):
                        self._log_threat(
                            request, threat_type, target_name,
                            f"heuristic: {pattern.pattern[:60]}"
                        )
                        return await self._block(
                            request, threat_type, target_name, value[:200]
                        )

        return await call_next(request)

    async def _publish_alert(
        self,
        request: Request,
        threat: str,
        target_name: str = "",
        target_value: str = "",
    ):
        try:
            from app.routers.alerts import broadcast_alert

            client_ip = self._extract_client_ip(request)
            severity = self._severity_for(threat)

            alert = {
                "type": threat,
                "severity": severity,
                "source_ip": client_ip,
                "destination_ip": request.headers.get("host", ""),
                "description": (
                    f"WAF bloqueó {threat} en {request.method} "
                    f"{request.url.path}"
                ),
                "action": "BLOCKED",
                "metadata": {
                    "path": str(request.url.path),
                    "method": request.method,
                    "target": target_name,
                    "target_value": target_value,
                    "user_agent": request.headers.get("user-agent", "")[:120],
                },
            }
            await broadcast_alert(alert)
        except Exception as e:
            logger.debug(f"Error publicando alerta WAF: {e}")

    @staticmethod
    def _severity_for(threat: str) -> str:
        mapping = {
            "sqli": "critical",
            "cmdi": "critical",
            "xxe": "critical",
            "xss": "high",
            "path_traversal": "high",
            "ssrf": "high",
            "ssti": "high",
            "nosql": "high",
            "prompt_injection": "medium",
        }
        base = threat.split(":")[0].lower() if threat else ""
        return mapping.get(base, "medium")

    def _log_threat(self, request, threat_type, target, detail):
        ip = self._extract_client_ip(request)
        key = hashlib.sha256(
            f"{threat_type}:{ip}:{target}:{request.url.path}".encode()
        ).hexdigest()
        now = time.time()
        last = self._log_cache.get(key, 0)
        if now - last < self._LOG_DEDUP_WINDOW:
            return
        self._log_cache[key] = now
        if len(self._log_cache) > 5000:
            cutoff = now - self._LOG_DEDUP_WINDOW
            self._log_cache = {k: v for k, v in self._log_cache.items() if v > cutoff}
        logger.warning(
            f"[WAF] threat={threat_type} ip={ip} "
            f"path={request.url.path} target={target} {detail}"
        )

    async def _block(
        self,
        request: Request,
        reason: str,
        target_name: str = "",
        target_value: str = "",
    ) -> JSONResponse:
        await self._publish_alert(request, reason, target_name, target_value)

        return JSONResponse(
            status_code=403,
            content={
                "detail": "Peticion bloqueada por el WAF",
                "threat": reason,
                "path": str(request.url.path),
            },
        )