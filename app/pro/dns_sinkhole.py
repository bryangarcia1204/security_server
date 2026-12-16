"""
DNS Sinkhole + Domain Blocker.

Bloquea dominios por:
  1. Lista negra local (blocklist.json)
  2. Categorias predefinidas (ads, malware, tracking, adult)
  3. Whitelist (bypass)

Tecnica:
  - DNS: intercepta queries y responde NXDOMAIN o 0.0.0.0
  - HTTPS: bloquea por SNI (TLS ClientHello) si el dominio esta bloqueado
"""
import fnmatch
import ipaddress
import json
import logging
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set

from app.config import settings

logger = logging.getLogger(__name__)


# Listas minimas incluidas por defecto
DEFAULT_BLOCKED_PATTERNS = {
    "ads": [
        "*.doubleclick.net",
        "*.googleadservices.com",
        "*.googlesyndication.com",
        "*.adnxs.com",
        "*.adsrvr.org",
        "*.criteo.com",
        "*.taboola.com",
        "*.outbrain.com",
    ],
    "tracking": [
        "*.google-analytics.com",
        "*.googletagmanager.com",
        "*.facebook.com/tr",
        "*.hotjar.com",
        "*.mixpanel.com",
        "*.segment.com",
    ],
    "malware": [
        # Agregar patrones de malware conocidos
        "*.coinhive.com",
        "*.cryptoloot.pro",
    ],
}


@dataclass
class BlockedDomain:
    pattern: str
    category: str
    reason: str = ""
    added_at: float = field(default_factory=time.time)
    hits: int = 0

    def to_dict(self) -> dict:
        return {
            "pattern": self.pattern,
            "category": self.category,
            "reason": self.reason,
            "added_at": self.added_at,
            "hits": self.hits,
        }


class DNSSinkhole:
    """Gestor de bloqueo de dominios."""

    def __init__(self):
        self._blocked: Dict[str, BlockedDomain] = {}  # pattern -> BlockedDomain
        self._whitelist: Set[str] = set()
        self._lock = threading.RLock()
        self._blocklist_file = settings.BASE_DIR / "config" / "blocklist.json"

        # Cargar listas por defecto
        self._load_defaults()
        self._load_from_file()

    def _load_defaults(self):
        for category, patterns in DEFAULT_BLOCKED_PATTERNS.items():
            for pattern in patterns:
                self._blocked[pattern] = BlockedDomain(
                    pattern=pattern,
                    category=category,
                    reason="default",
                )

    def _load_from_file(self):
        if not self._blocklist_file.exists():
            return
        try:
            with open(self._blocklist_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            for entry in data.get("blocked", []):
                pattern = entry.get("pattern")
                if not pattern:
                    continue
                self._blocked[pattern] = BlockedDomain(
                    pattern=pattern,
                    category=entry.get("category", "custom"),
                    reason=entry.get("reason", ""),
                )
            for domain in data.get("whitelist", []):
                self._whitelist.add(domain.lower())
            logger.info(
                f"Blocklist cargada: {len(self._blocked)} patrones, "
                f"{len(self._whitelist)} whitelisted"
            )
        except Exception as e:
            logger.error(f"Error cargando blocklist: {e}")

    def _save_to_file(self):
        try:
            data = {
                "blocked": [d.to_dict() for d in self._blocked.values()],
                "whitelist": sorted(self._whitelist),
            }
            with open(self._blocklist_file, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
        except Exception as e:
            logger.error(f"Error guardando blocklist: {e}")

    # ── Consulta ──────────────────────────────────────────────────
    def is_blocked(self, domain: str) -> Optional[BlockedDomain]:
        """
        Retorna el BlockedDomain si esta bloqueado, o None.
        """
        if not domain:
            return None

        domain = domain.lower().strip().rstrip(".")

        with self._lock:
            # 1. Whitelist
            if domain in self._whitelist:
                return None
            for wl in self._whitelist:
                if self._matches(domain, wl):
                    return None

            # 2. Blocklist
            for pattern, entry in self._blocked.items():
                if self._matches(domain, pattern):
                    entry.hits += 1
                    return entry

        return None

    @staticmethod
    def _matches(domain: str, pattern: str) -> bool:
        """Match con wildcard (*)."""
        pattern = pattern.lower()
        if pattern.startswith("*."):
            # *.example.com matches sub.example.com AND example.com
            base = pattern[2:]
            return domain == base or domain.endswith("." + base)
        if pattern.endswith("/*"):
            return domain.startswith(pattern[:-1])
        return fnmatch.fnmatch(domain, pattern)

    # ── Gestion ───────────────────────────────────────────────────
    def block(self, pattern: str, category: str = "custom", reason: str = ""):
        with self._lock:
            self._blocked[pattern.lower()] = BlockedDomain(
                pattern=pattern.lower(),
                category=category,
                reason=reason,
            )
            self._save_to_file()
            logger.info(f"Bloqueado: {pattern} ({category})")

    def unblock(self, pattern: str) -> bool:
        with self._lock:
            if pattern.lower() in self._blocked:
                del self._blocked[pattern.lower()]
                self._save_to_file()
                logger.info(f"Desbloqueado: {pattern}")
                return True
            return False

    def whitelist_add(self, domain: str):
        with self._lock:
            self._whitelist.add(domain.lower().strip())
            self._save_to_file()

    def whitelist_remove(self, domain: str):
        with self._lock:
            self._whitelist.discard(domain.lower().strip())
            self._save_to_file()

    def get_blocked(self, limit: int = 500) -> List[dict]:
        with self._lock:
            entries = sorted(
                self._blocked.values(),
                key=lambda d: d.hits,
                reverse=True,
            )
            return [d.to_dict() for d in entries[:limit]]

    def get_whitelist(self) -> List[str]:
        with self._lock:
            return sorted(self._whitelist)

    def get_stats(self) -> dict:
        with self._lock:
            by_cat = {}
            total_hits = 0
            for d in self._blocked.values():
                by_cat[d.category] = by_cat.get(d.category, 0) + 1
                total_hits += d.hits
            return {
                "total_blocked": len(self._blocked),
                "total_whitelisted": len(self._whitelist),
                "by_category": by_cat,
                "total_hits": total_hits,
            }


dns_sinkhole = DNSSinkhole()