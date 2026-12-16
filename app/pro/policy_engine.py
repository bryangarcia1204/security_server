"""
Policy Engine: aplica politicas por dispositivo/puerto/dominio/hora.

Una politica puede:
  - Bloquear/perm itir por dominio o patron
  - Limitar ancho de banda
  - Bloquear puertos especificos
  - Aplicar horario (ej: bloquear entre 22:00 y 06:00)
  - Aplicar categoria de apps (ej: bloquear redes sociales)
  - Redirigir a cuarentena
"""
import fnmatch
import ipaddress
import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, time as dtime
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


@dataclass
class Policy:
    name: str
    description: str = ""
    enabled: bool = True
    priority: int = 100  # menor = mayor prioridad

    # A quien aplica (vacio = a todos)
    target_macs: List[str] = field(default_factory=list)
    target_ips: List[str] = field(default_factory=list)
    target_states: List[str] = field(default_factory=list)

    # Que bloquea
    blocked_domains: List[str] = field(default_factory=list)
    blocked_ports: List[int] = field(default_factory=list)
    blocked_apps: List[str] = field(default_factory=list)  # HTTP, HTTPS, SSH...

    # Cuando aplicar
    schedule_start: Optional[str] = None  # "22:00"
    schedule_end: Optional[str] = None    # "06:00"
    schedule_days: List[int] = field(default_factory=list)  # 0=Mon..6=Sun

    # Acciones
    action: str = "block"  # block, allow, quarantine, rate_limit
    rate_limit_kbps: int = 0

    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "enabled": self.enabled,
            "priority": self.priority,
            "target_macs": self.target_macs,
            "target_ips": self.target_ips,
            "target_states": self.target_states,
            "blocked_domains": self.blocked_domains,
            "blocked_ports": self.blocked_ports,
            "blocked_apps": self.blocked_apps,
            "schedule_start": self.schedule_start,
            "schedule_end": self.schedule_end,
            "schedule_days": self.schedule_days,
            "action": self.action,
            "rate_limit_kbps": self.rate_limit_kbps,
            "created_at": self.created_at,
        }


class PolicyEngine:
    """Aplica politicas a dispositivos y conexiones."""

    def __init__(self):
        self._policies: Dict[str, Policy] = {}
        self._lock = threading.RLock()

    def add_policy(self, policy: Policy):
        with self._lock:
            self._policies[policy.name] = policy
            logger.info(f"Politica agregada: {policy.name}")

    def remove_policy(self, name: str) -> bool:
        with self._lock:
            if name in self._policies:
                del self._policies[name]
                return True
            return False

    def list_policies(self) -> List[dict]:
        with self._lock:
            policies = sorted(
                self._policies.values(),
                key=lambda p: p.priority,
            )
            return [p.to_dict() for p in policies]

    def check_domain(self, domain: str, device_mac: str = None,
                    device_ip: str = None) -> Optional[Policy]:
        """Retorna la politica que bloquea este dominio, o None."""
        with self._lock:
            for policy in self._sorted_policies():
                if not policy.enabled:
                    continue
                if not self._device_matches(policy, device_mac, device_ip):
                    continue
                if not self._schedule_active(policy):
                    continue
                for pattern in policy.blocked_domains:
                    if self._domain_matches(domain, pattern):
                        return policy
        return None

    def check_port(self, dst_port: int, device_mac: str = None,
                  device_ip: str = None) -> Optional[Policy]:
        with self._lock:
            for policy in self._sorted_policies():
                if not policy.enabled:
                    continue
                if not self._device_matches(policy, device_mac, device_ip):
                    continue
                if not self._schedule_active(policy):
                    continue
                if dst_port in policy.blocked_ports:
                    return policy
        return None

    def check_app(self, application: str, device_mac: str = None,
                 device_ip: str = None) -> Optional[Policy]:
        with self._lock:
            for policy in self._sorted_policies():
                if not policy.enabled:
                    continue
                if not self._device_matches(policy, device_mac, device_ip):
                    continue
                if not self._schedule_active(policy):
                    continue
                if application in policy.blocked_apps:
                    return policy
        return None

    def get_rate_limit(self, device_mac: str = None,
                      device_ip: str = None) -> int:
        """Retorna el limite de ancho de banda (kbps), o 0 si sin limite."""
        with self._lock:
            for policy in self._sorted_policies():
                if not policy.enabled:
                    continue
                if policy.action != "rate_limit":
                    continue
                if not self._device_matches(policy, device_mac, device_ip):
                    continue
                if not self._schedule_active(policy):
                    continue
                return policy.rate_limit_kbps
        return 0

    # ── Helpers ───────────────────────────────────────────────────
    def _sorted_policies(self) -> List[Policy]:
        return sorted(self._policies.values(), key=lambda p: p.priority)

    def _device_matches(self, policy: Policy, mac: str, ip: str) -> bool:
        if not policy.target_macs and not policy.target_ips:
            return True
        if mac and mac.lower() in [m.lower() for m in policy.target_macs]:
            return True
        if ip and ip in policy.target_ips:
            return True
        return False

    def _domain_matches(self, domain: str, pattern: str) -> bool:
        pattern = pattern.lower()
        domain = domain.lower()
        if pattern.startswith("*."):
            base = pattern[2:]
            return domain == base or domain.endswith("." + base)
        return fnmatch.fnmatch(domain, pattern)

    def _schedule_active(self, policy: Policy) -> bool:
        if not policy.schedule_start and not policy.schedule_end:
            return True

        now = datetime.now()
        current_time = now.time()
        weekday = now.weekday()

        if policy.schedule_days and weekday not in policy.schedule_days:
            return False

        try:
            start = self._parse_time(policy.schedule_start)
            end = self._parse_time(policy.schedule_end)
        except Exception:
            return True

        if start and end:
            if start <= end:
                return start <= current_time <= end
            else:
                # Cruza medianoche (ej: 22:00 - 06:00)
                return current_time >= start or current_time <= end
        elif start:
            return current_time >= start
        elif end:
            return current_time <= end

        return True

    @staticmethod
    def _parse_time(s: str) -> Optional[dtime]:
        if not s:
            return None
        parts = s.split(":")
        return dtime(int(parts[0]), int(parts[1]))


policy_engine = PolicyEngine()