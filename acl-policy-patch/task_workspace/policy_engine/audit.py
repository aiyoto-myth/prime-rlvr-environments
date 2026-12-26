"""Tamper-evident JSONL audit log (contains intentional bugs for RLVR debugging)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


def canonical_json(payload: dict[str, Any]) -> str:
    """Serialize payload to JSON (BUGGY: unsorted keys and default spacing)."""
    return json.dumps(payload)


def compute_entry_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    """Compute SHA-256 hash for an audit entry (BUGGY: uses str(payload) instead of canonical JSON)."""
    raw = f"{prev_hash}|{str(payload)}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def append_audit_entry(log_path: str | Path, event: dict[str, Any]) -> dict[str, Any]:
    """Append a hash-chained entry to a JSONL audit log."""
    path = Path(log_path)
    prev_hash = GENESIS_HASH
    seq = 0

    if path.exists():
        lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if lines:
            last = json.loads(lines[-1])
            prev_hash = last["entry_hash"]
            seq = int(last["seq"]) + 1

    payload = {
        "seq": seq,
        "prev_hash": prev_hash,
        "event": event,
    }
    entry_hash = compute_entry_hash(prev_hash, payload)
    record = {**payload, "entry_hash": entry_hash}

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n")
    return record


def verify_audit_log(log_path: str | Path) -> dict[str, Any]:
    """Verify integrity of a JSONL audit log (BUGGY: ignores prev_hash linkage and seq monotonicity)."""
    path = Path(log_path)
    if not path.exists():
        return {"valid": True, "count": 0, "error": None}

    lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        return {"valid": True, "count": 0, "error": None}

    for idx, line in enumerate(lines):
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            return {"valid": False, "count": idx, "error": f"invalid json at line {idx}: {exc}"}

        if not isinstance(record, dict):
            return {"valid": False, "count": idx, "error": f"non-object at line {idx}"}

        # BUG: checks self-hash only; never verifies record["prev_hash"] == expected_prev_hash or seq == idx!
        payload = {
            "seq": record.get("seq"),
            "prev_hash": record.get("prev_hash"),
            "event": record.get("event"),
        }
        expected_hash = compute_entry_hash(str(record.get("prev_hash", "")), payload)
        if record.get("entry_hash") != expected_hash:
            return {"valid": False, "count": idx, "error": f"hash mismatch at line {idx}"}

    return {"valid": True, "count": len(lines), "error": None}
