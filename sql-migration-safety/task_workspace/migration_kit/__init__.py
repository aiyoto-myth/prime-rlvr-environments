"""Zero-downtime SQLite schema migration and batched backfill toolkit."""

from .backfill import BackfillInterruptedError, backfill_v2_data, compute_tier
from .migrator import (
    MigrationConflictError,
    MigrationError,
    ensure_v2_indexes,
    migrate_v1_to_v2,
    rollback_v2_to_v1,
)
from .schema import (
    V1_CHECKSUM,
    V2_CHECKSUM,
    get_schema_version,
    init_v1_schema,
)

__all__ = [
    "BackfillInterruptedError",
    "MigrationConflictError",
    "MigrationError",
    "V1_CHECKSUM",
    "V2_CHECKSUM",
    "backfill_v2_data",
    "compute_tier",
    "ensure_v2_indexes",
    "get_schema_version",
    "init_v1_schema",
    "migrate_v1_to_v2",
    "rollback_v2_to_v1",
]
