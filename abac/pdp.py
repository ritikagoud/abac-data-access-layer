"""Policy Decision Point: deny-overrides, default-deny, fail-closed on missing attributes."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from .policy import MISSING, PolicySet, evaluate, lookup

PERMIT, DENY = "PERMIT", "DENY"


@dataclass
class Obligations:
    """Constraints the enforcement point MUST apply to a permitted request."""
    row_filters: list[dict[str, Any]] = field(default_factory=list)   # [{"column": .., "equals": ..}]
    mask_classifications: list[str] = field(default_factory=list)
    min_group_size: int = 0
    row_limit: Optional[int] = None

    def to_dict(self) -> dict[str, Any]:
        return {"row_filters": self.row_filters, "mask_classifications": self.mask_classifications,
                "min_group_size": self.min_group_size, "row_limit": self.row_limit}


@dataclass
class Decision:
    effect: str
    reasons: list[str]
    matched_policies: list[str]
    evaluated: dict[str, Optional[bool]]          # policy id -> condition result (for troubleshooting)
    obligations: Obligations = field(default_factory=Obligations)

    @property
    def permitted(self) -> bool:
        return self.effect == PERMIT


class _Unresolvable(Exception):
    pass


class PolicyDecisionPoint:
    def __init__(self, policy_set: PolicySet):
        self.policy_set = policy_set

    def decide(self, attrs: dict) -> Decision:
        action = attrs["action"]["name"]
        evaluated: dict[str, Optional[bool]] = {}
        deny_reasons: list[str] = []
        permits = []

        for policy in self.policy_set.applicable(action):
            result = evaluate(policy.condition, attrs)
            evaluated[policy.id] = result
            if policy.effect == "deny":
                if result is True:
                    deny_reasons.append(f"{policy.id} {policy.description}")
                elif result is None:   # fail closed: cannot prove the deny rule does NOT apply
                    deny_reasons.append(f"{policy.id} {policy.description} (indeterminate: missing attribute)")
            elif result is True:
                permits.append(policy)

        if deny_reasons:
            return Decision(DENY, deny_reasons, [], evaluated)
        if not permits:
            return Decision(DENY, ["no applicable permit policy (default deny)"], [], evaluated)

        try:
            obligations = self._merge([self._resolve(p.obligations, attrs) for p in permits])
        except _Unresolvable as exc:
            return Decision(DENY, [f"obligation could not be resolved: {exc}"], [], evaluated)
        return Decision(PERMIT, [f"{p.id} {p.description}" for p in permits],
                        [p.id for p in permits], evaluated, obligations)

    @staticmethod
    def _resolve(spec: dict, attrs: dict) -> Obligations:
        filters = []
        for row_filter in spec.get("row_filters", []):
            value = row_filter["equals"] if "equals" in row_filter else lookup(attrs, row_filter["equals_ref"])
            if value is MISSING or value is None:
                raise _Unresolvable(f"{row_filter}")
            filters.append({"column": row_filter["column"], "equals": value})
        return Obligations(filters, list(spec.get("mask_classifications", [])),
                           spec.get("min_group_size", 0), spec.get("row_limit"))

    @staticmethod
    def _merge(parts: list[Obligations]) -> Obligations:
        """Most restrictive wins: filters ANDed, masks unioned, largest group size, smallest row limit."""
        filters = {(f["column"], f["equals"]) for p in parts for f in p.row_filters}
        limits = [p.row_limit for p in parts if p.row_limit is not None]
        return Obligations(
            [{"column": c, "equals": v} for c, v in sorted(filters)],
            sorted({m for p in parts for m in p.mask_classifications}),
            max(p.min_group_size for p in parts),
            min(limits) if limits else None)
