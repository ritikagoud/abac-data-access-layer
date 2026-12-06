"""Attribute sources: subject (users), resource (table catalog) and environment (request context)."""
from __future__ import annotations

import ipaddress
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


@dataclass(frozen=True)
class AccessRequest:
    """What the caller wants to do. Attributes are looked up by the PIP, never trusted from the caller."""
    subject_id: str
    action: str                       # read | export | aggregate
    table: str
    tenant_id: Optional[str] = None   # requested tenant slice; defaults to the subject's own tenant
    context: dict[str, Any] = field(default_factory=dict)   # client_ip, mfa_verified, device_trusted, timestamp
    request_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])


class AttributeStore:
    """Policy Information Point: assembles the four attribute categories for one request."""

    def __init__(self, users: dict, catalog: dict, corporate_networks: list[str]):
        self._users = users
        self._catalog = catalog
        self._networks = [ipaddress.ip_network(n) for n in corporate_networks]

    @classmethod
    def from_files(cls, users_path: Path, catalog_path: Path, corporate_networks: list[str]) -> "AttributeStore":
        return cls(json.loads(Path(users_path).read_text()),
                   json.loads(Path(catalog_path).read_text()), corporate_networks)

    # ---- lookups ----
    @property
    def users(self) -> dict:
        return self._users

    def table_meta(self, table: str) -> Optional[dict]:
        return self._catalog.get(table)

    def resolve(self, request: AccessRequest) -> dict[str, dict[str, Any]]:
        """Return {'subject', 'resource', 'action', 'environment'} attribute bags (missing -> empty)."""
        user = self._users.get(request.subject_id)
        subject = {"id": request.subject_id, **user} if user else {}

        meta = self._catalog.get(request.table)
        resource: dict[str, Any] = {}
        if meta is not None:
            resource = {k: v for k, v in meta.items() if k != "columns"}
            resource["name"] = request.table
            tenant = request.tenant_id or subject.get("tenant_id")
            if tenant:
                resource["tenant_id"] = tenant

        return {"subject": subject, "resource": resource,
                "action": {"name": request.action}, "environment": self._environment(request.context)}

    def _environment(self, ctx: dict[str, Any]) -> dict[str, Any]:
        raw = ctx.get("timestamp")
        now = datetime.fromisoformat(raw) if isinstance(raw, str) else raw or datetime.now(timezone.utc)
        now = (now if now.tzinfo else now.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
        return {
            "timestamp": now.isoformat(),
            "hour": now.hour,                 # UTC; a real deployment would use the tenant's timezone
            "weekday": now.weekday(),         # 0 = Monday
            "mfa_verified": bool(ctx.get("mfa_verified", False)),
            "device_trusted": bool(ctx.get("device_trusted", False)),
            "network": self._classify_network(ctx.get("client_ip")),
        }

    def _classify_network(self, ip: Optional[str]) -> str:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return "unknown"
        return "corporate" if any(addr in net for net in self._networks) else "external"
