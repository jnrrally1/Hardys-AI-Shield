"""Shared low-level serialization primitives for versioned evidence stores.

These helpers intentionally do not own SQLite schemas, migrations, path
policies, verifier logic, or provenance claims. Callers retain those contracts.
"""
import hashlib
import json
from typing import Any


def canonical_evidence_json(value: Any, *, ensure_ascii: bool = True) -> str:
    """Serialize deterministic JSON while rejecting NaN and Infinity."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=ensure_ascii, allow_nan=False,
    )


def domain_separated_sha256(domain: str, value: Any, *, ensure_ascii: bool = True) -> str:
    """Return the existing domain-prefixed digest format used by v3/v4 stores."""
    if not isinstance(domain, str) or not domain:
        raise ValueError("A non-empty digest domain is required")
    payload = (domain + "\\0" + canonical_evidence_json(
        value, ensure_ascii=ensure_ascii
    )).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
