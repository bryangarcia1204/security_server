"""
Rate limiting con Redis (preferido) o memoria (fallback automatico).

DISEÑO:
  1. Al startup, rate_limiter.ping() prueba Redis UNA vez.
  2. Si responde: se usa Redis para todas las peticiones.
  3. Si NO responde: se usa memoria durante toda la sesion.
     No se reintenta Redis hasta el proximo reinicio.

Esto evita timeouts por request cuando Redis no esta disponible.
"""
import logging
import threading
import time
from collections import deque
from typing import Callable, Optional

import redis.asyncio as aioredis
from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.config import settings

logger = logging.getLogger(__name__)


# ══════════════════════════════════════════════════════════════════════
# BACKEND EN MEMORIA
# ══════════════════════════════════════════════════════════════════════

class InMemoryRateLimiter:
    """Ventana deslizante con deque por clave. Thread-safe."""

    def __init__(self, max_keys: int = 10000):
        self._store: dict = {}
        self._lock = threading.Lock()
        self._max_keys = max_keys
        self._last_cleanup = time.time()
        self._cleanup_interval = 60.0

    def check(self, key: str, limit: int, window: int):
        now = time.time()
        with self._lock:
            self._maybe_cleanup(now)

            dq = self._store.get(key)
            if dq is None:
                dq = deque(maxlen=limit + 1)
                self._store[key] = dq

            cutoff = now - window
            while dq and dq[0] < cutoff:
                dq.popleft()

            if len(dq) >= limit:
                retry_after = max(int(window - (now - dq[0])) + 1, 1)
                return False, 0, retry_after

            dq.append(now)
            remaining = max(limit - len(dq), 0)
            return True, remaining, 0

    async def reset(self, key: str):
        with self._lock:
            self._store.pop(key, None)

    def _maybe_cleanup(self, now: float):
        if now - self._last_cleanup < self._cleanup_interval:
            return
        self._last_cleanup = now
        empty = [k for k, dq in self._store.items() if not dq]
        for k in empty:
            del self._store[k]

    def stats(self) -> dict:
        with self._lock:
            return {
                "keys": len(self._store),
                "entries": sum(len(dq) for dq in self._store.values()),
            }


# ══════════════════════════════════════════════════════════════════════
# RATE LIMITER PRINCIPAL
# ══════════════════════════════════════════════════════════════════════

class RateLimiter:
    REDIS_TIMEOUT = 1.0

    def __init__(self):
        self.redis: Optional[aioredis.Redis] = None
        self._memory = InMemoryRateLimiter()
        # None = sin probar, True = disponible, False = usar memoria siempre
        self._redis_available: Optional[bool] = None

    async def ping(self) -> bool:
        """
        Prueba Redis UNA vez al startup. Marca el backend definitivo.
        Retorna True si Redis responde.
        """
        try:
            self.redis = aioredis.from_url(
                settings.REDIS_URL,
                encoding="utf-8",
                decode_responses=True,
                max_connections=50,
                socket_connect_timeout=self.REDIS_TIMEOUT,
                socket_timeout=self.REDIS_TIMEOUT,
            )
            await self.redis.ping()
            self._redis_available = True
            logger.info("Rate limiting: Redis disponible")
            return True
        except Exception as e:
            self._redis_available = False
            # Liberar el cliente roto
            if self.redis is not None:
                try:
                    await self.redis.aclose()
                except Exception:
                    pass
            self.redis = None
            logger.info(f"Rate limiting: Redis no disponible ({e}). Usando memoria.")
            return False

    async def check(self, key: str, limit: int, window: int):
        """
        Retorna (allowed, remaining, retry_after).
        Decide el backend UNA vez segun _redis_available.
        """
        # Backend decidido en ping().
        if self._redis_available is True and self.redis is not None:
            try:
                return await self._check_redis(self.redis, key, limit, window)
            except Exception as e:
                # Redis cayo en runtime. Degradar a memoria permanentemente.
                logger.warning(
                    f"Redis fallo en runtime ({e}). "
                    f"Degradando a memoria por el resto de la sesion."
                )
                self._redis_available = False
                return self._memory.check(key, limit, window)

        # Redis no disponible -> memoria
        return self._memory.check(key, limit, window)

    async def _check_redis(self, r, key: str, limit: int, window: int):
        now = time.time()
        full_key = f"rl:{key}"

        pipe = r.pipeline()
        pipe.zremrangebyscore(full_key, 0, now - window)
        pipe.zcard(full_key)
        pipe.zadd(full_key, {f"{now}:{id(now)}": now})
        pipe.expire(full_key, window + 10)
        results = await pipe.execute()

        current = results[1]
        if current >= limit:
            oldest = await r.zrange(full_key, 0, 0, withscores=True)
            if oldest:
                oldest_ts = float(oldest[0][1])
                retry_after = max(int(window - (now - oldest_ts)) + 1, 1)
            else:
                retry_after = window
            return False, 0, retry_after

        remaining = max(limit - current - 1, 0)
        return True, remaining, 0

    async def reset(self, key: str):
        if self._redis_available is True and self.redis is not None:
            try:
                await self.redis.delete(f"rl:{key}")
            except Exception:
                pass
        await self._memory.reset(key)

    def backend_name(self) -> str:
        if self._redis_available is True:
            return "redis"
        if self._redis_available is False:
            return "in-memory"
        return "unknown"


rate_limiter = RateLimiter()


# ══════════════════════════════════════════════════════════════════════
# MIDDLEWARE
# ══════════════════════════════════════════════════════════════════════

class RateLimiterMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        path = request.url.path
        if path.startswith("/static") or path in (
            "/health", "/docs", "/openapi.json", "/favicon.ico",
        ):
            return await call_next(request)

        client_ip = request.client.host if request.client else "unknown"

        if path.startswith("/api/auth/login"):
            limit, window = 10, 60
        elif path.startswith("/api/admin"):
            limit, window = 60, 60
        else:
            limit, window = settings.RATE_LIMIT_REQUESTS, settings.RATE_LIMIT_WINDOW

        parts = path.split("/")
        group = parts[2] if len(parts) > 2 else "root"

        allowed, remaining, retry_after = await rate_limiter.check(
            f"{client_ip}:{group}", limit, window,
        )

        if not allowed:
            return JSONResponse(
                status_code=429,
                content={
                    "detail": "Demasiadas peticiones",
                    "retry_after": retry_after,
                },
                headers={"Retry-After": str(retry_after)},
            )

        response = await call_next(request)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        return response


# ══════════════════════════════════════════════════════════════════════
# BRUTE FORCE PROTECTOR
# ══════════════════════════════════════════════════════════════════════

class BruteForceProtector:
    MAX_ATTEMPTS = 5
    BASE_DELAY = 2
    MAX_DELAY = 600

    def __init__(self):
        self._store: dict = {}
        self._lock = threading.Lock()

    def _key(self, ip: str, username: str) -> str:
        return f"{ip}:{username}"

    def register_failure(self, ip: str, username: str) -> int:
        key = self._key(ip, username)
        now = time.time()
        with self._lock:
            entry = self._store.setdefault(key, {"count": 0, "last": now})
            entry["count"] += 1
            entry["last"] = now
            return min(self.BASE_DELAY ** entry["count"], self.MAX_DELAY)

    def register_success(self, ip: str, username: str):
        with self._lock:
            self._store.pop(self._key(ip, username), None)

    def check(self, ip: str, username: str):
        with self._lock:
            entry = self._store.get(self._key(ip, username))
            if not entry or entry["count"] < self.MAX_ATTEMPTS:
                return False, 0
            delay = min(self.BASE_DELAY ** entry["count"], self.MAX_DELAY)
            elapsed = time.time() - entry["last"]
            if elapsed < delay:
                return True, int(delay - elapsed)
            return False, 0


brute_force = BruteForceProtector()