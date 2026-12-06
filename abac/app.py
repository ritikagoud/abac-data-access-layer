"""Wiring: builds the full stack (PIP, PDP, PEP, audit, sample DB) from the config folder."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .attributes import AttributeStore
from .audit import AuditLogger
from .data_layer import DataAccessLayer
from .pdp import PolicyDecisionPoint
from .policy import PolicySet, load_policies
from .seed import build_database

DEFAULT_CONFIG = Path(__file__).resolve().parent.parent / "config"


@dataclass
class Stack:
    dal: DataAccessLayer
    store: AttributeStore
    policies: PolicySet
    audit: AuditLogger


def build_stack(audit_path="audit_log.jsonl", config_dir: Path = DEFAULT_CONFIG) -> Stack:
    policies = load_policies(config_dir / "policies.json")
    store = AttributeStore.from_files(config_dir / "users.json", config_dir / "catalog.json",
                                      policies.settings.get("corporate_networks", []))
    audit = AuditLogger(audit_path)
    dal = DataAccessLayer(build_database(), store, PolicyDecisionPoint(policies), audit)
    return Stack(dal, store, policies, audit)
