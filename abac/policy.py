"""Policy model: JSON policies, reusable named conditions, three-valued condition evaluation.

A condition evaluates to True, False, or None ("indeterminate": a needed attribute is missing).
Indeterminate results are what make deny rules fail *closed* (see pdp.py).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

MISSING = object()
OPERATORS = {
    "eq": lambda a, b: a == b,
    "ne": lambda a, b: a != b,
    "gt": lambda a, b: a > b,
    "gte": lambda a, b: a >= b,
    "lt": lambda a, b: a < b,
    "lte": lambda a, b: a <= b,
    "in": lambda a, b: a in b,
    "not_in": lambda a, b: a not in b,
    "contains": lambda a, b: b in a,
}
EFFECTS = ("permit", "deny")
MAX_USE_DEPTH = 10


class PolicyError(ValueError):
    """The policy file is malformed."""


def lookup(attrs: dict, path: str, default: Any = MISSING) -> Any:
    """Resolve 'subject.clearance_level' style paths."""
    node: Any = attrs
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return default
        node = node[part]
    return node


def evaluate(node: dict, attrs: dict) -> Optional[bool]:
    """Three-valued evaluation of an (already expanded) condition tree."""
    if "all" in node:
        unknown = False
        for child in node["all"]:
            result = evaluate(child, attrs)
            if result is False:
                return False
            unknown |= result is None
        return None if unknown else True
    if "any" in node:
        unknown = False
        for child in node["any"]:
            result = evaluate(child, attrs)
            if result is True:
                return True
            unknown |= result is None
        return None if unknown else False
    if "not" in node:
        result = evaluate(node["not"], attrs)
        return None if result is None else not result

    left = lookup(attrs, node["attr"], node.get("default", MISSING))
    right = lookup(attrs, node["ref"]) if "ref" in node else node["value"]
    if left is MISSING or right is MISSING:
        return None
    try:
        return bool(OPERATORS[node["op"]](left, right))
    except TypeError:
        return None


@dataclass(frozen=True)
class Policy:
    id: str
    description: str
    effect: str
    actions: tuple[str, ...]
    condition: dict
    obligations: dict = field(default_factory=dict)


class PolicySet:
    """Validated policies, indexed by action so each request only evaluates relevant rules."""

    def __init__(self, policies: list[Policy], settings: dict, version: str):
        self.settings = settings
        self.version = version
        self.policies = policies
        self._wildcard = [p for p in policies if "*" in p.actions]
        self._by_action: dict[str, list[Policy]] = {}
        for policy in policies:
            for action in policy.actions:
                if action != "*":
                    self._by_action.setdefault(action, []).append(policy)

    def applicable(self, action: str) -> list[Policy]:
        return sorted(self._by_action.get(action, []) + self._wildcard, key=lambda p: p.id)


# ---------- loading & validation ----------
def _expand(node: Any, named: dict, depth: int = 0) -> dict:
    """Validate a condition tree and inline {'use': name} references."""
    if depth > MAX_USE_DEPTH:
        raise PolicyError("named conditions nested too deeply (cycle?)")
    if not isinstance(node, dict):
        raise PolicyError(f"condition must be an object, got {node!r}")
    if "use" in node:
        if node["use"] not in named:
            raise PolicyError(f"unknown named condition '{node['use']}'")
        return _expand(named[node["use"]], named, depth + 1)
    for key in ("all", "any"):
        if key in node:
            if not isinstance(node[key], list) or not node[key]:
                raise PolicyError(f"'{key}' needs a non-empty list")
            return {key: [_expand(child, named, depth) for child in node[key]]}
    if "not" in node:
        return {"not": _expand(node["not"], named, depth)}
    if "attr" in node and node.get("op") in OPERATORS and ("value" in node) != ("ref" in node):
        return dict(node)
    raise PolicyError(f"invalid condition: {node}")


def load_policies(path: Path) -> PolicySet:
    raw_text = Path(path).read_text()
    doc = json.loads(raw_text)
    named = doc.get("conditions", {})
    seen: set[str] = set()
    policies: list[Policy] = []
    for entry in doc["policies"]:
        pid = entry["id"]
        if pid in seen:
            raise PolicyError(f"duplicate policy id {pid}")
        seen.add(pid)
        if entry["effect"] not in EFFECTS:
            raise PolicyError(f"{pid}: effect must be one of {EFFECTS}")
        policies.append(Policy(pid, entry["description"], entry["effect"], tuple(entry["actions"]),
                               _expand(entry["condition"], named), entry.get("obligations", {})))
    version = hashlib.sha256(raw_text.encode()).hexdigest()[:12]
    return PolicySet(policies, doc.get("settings", {}), version)
