"""Append-only, hash-chained audit log (JSON Lines). Any edit or deletion breaks verification."""
from __future__ import annotations

import hashlib
import json
import logging
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

log = logging.getLogger("abac.audit")
GENESIS = "0" * 64


def _digest(record: dict) -> str:
    return hashlib.sha256(json.dumps(record, sort_keys=True, default=str).encode()).hexdigest()


class AuditLogger:
    def __init__(self, path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._last_hash = self._tail_hash()

    def _tail_hash(self) -> str:
        last = GENESIS
        for entry in self.read():
            last = entry["hash"]
        return last

    def log(self, record: dict[str, Any]) -> str:
        """Persist one decision; returns its audit_id."""
        with self._lock:
            entry = {"audit_id": uuid.uuid4().hex[:12],
                     "ts": datetime.now(timezone.utc).isoformat(),
                     **record, "prev_hash": self._last_hash}
            entry["hash"] = _digest(entry)
            with self.path.open("a") as fh:
                fh.write(json.dumps(entry, sort_keys=True, default=str) + "\n")
            self._last_hash = entry["hash"]
        log.info("audit %s %s %s on %s by %s", entry["audit_id"], entry["decision"],
                 entry["action"], entry["table"], entry["subject_id"])
        return entry["audit_id"]

    def read(self) -> Iterator[dict]:
        if self.path.exists():
            with self.path.open() as fh:
                for line in fh:
                    if line.strip():
                        yield json.loads(line)

    def verify(self) -> tuple[bool, int, str]:
        """Return (ok, entries_checked, message)."""
        prev, count = GENESIS, 0
        for entry in self.read():
            stored = entry.pop("hash")
            if entry["prev_hash"] != prev or _digest(entry) != stored:
                return False, count, f"chain broken at entry {count + 1} (audit_id={entry.get('audit_id')})"
            prev, count = stored, count + 1
        return True, count, "chain intact"
