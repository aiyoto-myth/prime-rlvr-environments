"""Reference fixed tamper-evident JSONL audit log."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


def canonical_json(payload: dict[str, Any]) -> str:
    """Serialize payload deterministically to compact sorted-key JSON."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_entry_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    """Compute SHA-256 hash over prev_hash and canonical JSON payload."""
    raw = f"{prev_hash}|{canonical_json(payload)}".encode("utf-8")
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
        fh.write(canonical_json(record) + "\n")
    return record


def verify_audit_log(log_path: str | Path) -> dict[str, Any]:
    """Verify full chain linkage, sequence monotonicity, types, and entry hashes."""
    path = Path(log_path)
    if not path.exists():
        return {"valid": True, "count": 0, "error": None}

    lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        return {"valid": True, "count": 0, "error": None}

    expected_prev = GENESIS_HASH
    for idx, line in enumerate(lines):
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            return {"valid": False, "count": idx, "error": f"invalid json at line {idx}: {exc}"}

        if not isinstance(record, dict):
            return {"valid": False, "count": idx, "error": f"non-object at line {idx}"}

        seq = record.get("seq")
        prev_hash = record.get("prev_hash")
        event = record.get("event")
        entry_hash = record.get("entry_hash")

        if type(seq) is not int or seq != idx:
            return {"valid": False, "count": idx, "error": f"sequence mismatch at line {idx}"}
        if type(prev_hash) is not str or prev_hash != expected_prev:
            return {"valid": False, "count": idx, "error": f"prev_hash mismatch at line {idx}"}
        if type(event) is not dict:
            return {"valid": False, "count": idx, "error": f"invalid event type at line {idx}"}
        if type(entry_hash) is not str:
            return {"valid": False, "count": idx, "error": f"invalid entry_hash type at line {idx}"}

        payload = {"seq": seq, "prev_hash": prev_hash, "event": event}
        expected_hash = compute_entry_hash(prev_hash, payload)
        if entry_hash != expected_hash:
            return {"valid": False, "count": idx, "error": f"hash mismatch at line {idx}"}

        expected_prev = entry_hash

    return {"valid": True, "count": len(lines), "error": None}
