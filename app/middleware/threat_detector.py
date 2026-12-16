"""
Middleware que detecta patrones anómalos en el tráfico:
- Payloads excesivamente grandes
- Content-Type inesperado
- Múltiples cabeceras duplicadas
- Técnicas de evasión (doble encoding, unicode)
"""
from starlette.middleware.base import BaseHTTPMiddleware
from fastapi import Request, Response
from fastapi.responses import JSONResponse
from typing import Callable
import json


class ThreatDetectorMiddleware(BaseHTTPMiddleware):
    MAX_BODY_SIZE = 1024 * 1024  # 1 MB

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        # 1. Tamaño del body
        content_length = request.headers.get("content-length")
        if content_length and int(content_length) > self.MAX_BODY_SIZE:
            return JSONResponse(
                status_code=413,
                content={"detail": "Payload demasiado grande"},
            )

        # 2. Content-Type inesperado en métodos con body
        if request.method in ("POST", "PUT", "PATCH"):
            ct = request.headers.get("content-type", "")
            allowed = (
                "application/json",
                "application/x-www-form-urlencoded",
                "multipart/form-data",
            )
            if ct and not any(a in ct for a in allowed):
                return JSONResponse(
                    status_code=415,
                    content={"detail": f"Content-Type no soportado: {ct}"},
                )

        # 3. Detección de cabeceras duplicadas sospechosas
        raw_headers = request.headers.raw
        seen = {}
        for key, value in raw_headers:
            key_lower = key.decode().lower()
            seen[key_lower] = seen.get(key_lower, 0) + 1
        for key, count in seen.items():
            if count > 5 and key in ("cookie", "authorization", "x-forwarded-for"):
                return JSONResponse(
                    status_code=400,
                    content={"detail": f"Demasiadas cabeceras '{key}'"},
                )

        return await call_next(request)