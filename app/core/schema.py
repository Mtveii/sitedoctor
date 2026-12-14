"""Versioning for persisted audit result snapshots."""

SCHEMA_VERSION = 1


def get_schema_version(data: dict) -> int:
    value = data.get("schema_version", 0)
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return value
