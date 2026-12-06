"""Policy Enforcement Point: every data access goes through PDP -> obligations -> audit."""
from __future__ import annotations

import sqlite3
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from .attributes import AccessRequest, AttributeStore
from .audit import AuditLogger
from .pdp import Decision, Obligations, PolicyDecisionPoint

AGGREGATE_FUNCS = ("sum", "avg", "count", "min", "max")


@dataclass
class QueryResult:
    decision: Decision
    audit_id: str = ""
    rows: list[dict[str, Any]] = field(default_factory=list)
    masked_columns: list[str] = field(default_factory=list)
    suppressed_groups: int = 0

    @property
    def allowed(self) -> bool:
        return self.decision.permitted


def mask_value(value: Any) -> Any:
    if value is None:
        return None
    text = str(value)
    if "@" in text:
        local, _, domain = text.partition("@")
        return f"{local[:1]}***@{domain}"
    return "***"


class DataAccessLayer:
    def __init__(self, conn: sqlite3.Connection, store: AttributeStore,
                 pdp: PolicyDecisionPoint, audit: AuditLogger):
        self._conn, self._store, self._pdp, self._audit = conn, store, pdp, audit
        self._conn.row_factory = sqlite3.Row

    # ---------- public API ----------
    def read(self, subject_id: str, table: str, *, columns: Optional[list[str]] = None,
             tenant_id: Optional[str] = None, context: Optional[dict] = None,
             limit: Optional[int] = None, action: str = "read") -> QueryResult:
        request = AccessRequest(subject_id, action, table, tenant_id, context or {})

        def run(result: QueryResult, ob: Obligations, outcome: dict) -> None:
            cols_meta = self._columns(table)
            cols = columns or list(cols_meta)
            self._require_known(cols, cols_meta)
            result.masked_columns = [c for c in cols if cols_meta[c] in ob.mask_classifications]
            where, params = self._where(ob, cols_meta)
            caps = [n for n in (limit, ob.row_limit) if n is not None]
            sql = f"SELECT {', '.join(cols)} FROM {table}{where} LIMIT ?"
            raw = self._conn.execute(sql, [*params, min(caps) if caps else -1]).fetchall()
            masked = set(result.masked_columns)
            result.rows = [{c: (mask_value(r[c]) if c in masked else r[c]) for c in cols} for r in raw]
            outcome.update(rows_returned=len(result.rows), columns=cols, masked_columns=result.masked_columns)

        return self._enforce(request, run)

    def export(self, subject_id: str, table: str, **kwargs: Any) -> QueryResult:
        return self.read(subject_id, table, action="export", **kwargs)

    def aggregate(self, subject_id: str, table: str, *, group_by: str, metric: str, func: str = "sum",
                  tenant_id: Optional[str] = None, context: Optional[dict] = None) -> QueryResult:
        request = AccessRequest(subject_id, "aggregate", table, tenant_id, context or {})

        def run(result: QueryResult, ob: Obligations, outcome: dict) -> None:
            if func not in AGGREGATE_FUNCS:
                raise ValueError(f"unsupported aggregate '{func}'")
            cols_meta = self._columns(table)
            self._require_known([group_by, metric], cols_meta)
            blocked = [c for c in (group_by, metric) if cols_meta[c] in ob.mask_classifications]
            if blocked:
                raise ValueError(f"cannot aggregate over masked column(s): {blocked}")
            where, params = self._where(ob, cols_meta)
            sql = (f"SELECT {group_by} AS grp, {func}({metric}) AS value, COUNT(*) AS n "
                   f"FROM {table}{where} GROUP BY {group_by} ORDER BY {group_by}")
            groups = [dict(r) for r in self._conn.execute(sql, params)]
            kept = [g for g in groups if g["n"] >= ob.min_group_size]   # small-cell suppression
            result.rows, result.suppressed_groups = kept, len(groups) - len(kept)
            outcome.update(rows_returned=len(kept), suppressed_groups=result.suppressed_groups,
                           group_by=group_by, metric=f"{func}({metric})")

        return self._enforce(request, run)

    # ---------- enforcement core ----------
    def _enforce(self, request: AccessRequest,
                 handler: Callable[[QueryResult, Obligations, dict], None]) -> QueryResult:
        started = time.perf_counter()
        attrs = self._store.resolve(request)
        decision = self._pdp.decide(attrs)
        result, outcome = QueryResult(decision), {"rows_returned": 0}
        try:
            if decision.permitted:
                handler(result, decision.obligations, outcome)
        except (ValueError, sqlite3.Error) as exc:
            outcome["error"] = str(exc)
            raise
        finally:   # every request is audited: permit, deny and failure alike
            result.audit_id = self._audit.log({
                "request_id": request.request_id, "subject_id": request.subject_id,
                "subject": attrs["subject"], "action": request.action, "table": request.table,
                "resource": attrs["resource"], "environment": attrs["environment"],
                "decision": decision.effect, "reasons": decision.reasons,
                "matched_policies": decision.matched_policies, "evaluated": decision.evaluated,
                "obligations": decision.obligations.to_dict(), "outcome": outcome,
                "policy_version": self._pdp.policy_set.version,
                "latency_ms": round((time.perf_counter() - started) * 1000, 2)})
        return result

    # ---------- helpers ----------
    def _columns(self, table: str) -> dict[str, str]:
        return self._store.table_meta(table)["columns"]

    @staticmethod
    def _require_known(cols: list[str], known: dict[str, str]) -> None:
        unknown = [c for c in cols if c not in known]     # whitelist: blocks SQL injection via identifiers
        if unknown:
            raise ValueError(f"unknown column(s): {unknown}")

    def _where(self, ob: Obligations, known: dict[str, str]) -> tuple[str, list[Any]]:
        self._require_known([f["column"] for f in ob.row_filters], known)
        if not ob.row_filters:
            return "", []
        clause = " AND ".join(f"{f['column']} = ?" for f in ob.row_filters)
        return f" WHERE {clause}", [f["equals"] for f in ob.row_filters]
