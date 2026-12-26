"""Canonical and bounded encodings shared by the public protocol modules."""

from __future__ import annotations

import json
from typing import Any

MAX_DOCUMENT_BYTES = 16 * 1024 * 1024


class EncodingError(ValueError):
    """A value cannot be represented in the required canonical format."""


def canonical_json_bytes(value: Any, *, max_bytes: int = MAX_DOCUMENT_BYTES) -> bytes:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise ValueError("max_bytes must be a positive integer")
    try:
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8", errors="strict")
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as exc:
        raise EncodingError("value is not canonical JSON data") from exc
    if len(encoded) > max_bytes:
        raise EncodingError(f"canonical document exceeds {max_bytes} bytes")
    return encoded


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise EncodingError(f"duplicate JSON member: {key!r}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise EncodingError(f"non-standard JSON constant is forbidden: {value}")


def parse_canonical_json(data: bytes, *, max_bytes: int = MAX_DOCUMENT_BYTES) -> Any:
    if not isinstance(data, bytes):
        raise TypeError("serialized document must be bytes")
    if len(data) > max_bytes:
        raise EncodingError(f"serialized document exceeds {max_bytes} bytes")
    try:
        decoded = json.loads(
            data.decode("utf-8", errors="strict"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
        canonical = canonical_json_bytes(decoded, max_bytes=max_bytes)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, EncodingError) as exc:
        raise EncodingError("invalid canonical JSON document") from exc
    if canonical != data:
        raise EncodingError("document is not in canonical JSON byte form")
    return decoded
