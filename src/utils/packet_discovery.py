import hashlib
import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


DISCOVERY_ENV_VAR = "HS_PACKET_DISCOVERY"
DISCOVERY_DIR_ENV_VAR = "HS_PACKET_LOG_DIR"

_DISCOVERY_ENABLED_VALUES = {"1", "true", "yes", "on"}
_CATEGORY_LIMITS = {
    "decoded_packets": 5,
    "unknown_packets": 25,
    "item_candidates": 25,
    "location_candidates": 25,
}
_ITEM_SIGNATURE_KEYS = {"seed", "itemid", "item_id", "gid", "rarity", "itemrarity"}
_LOCATION_KEY_RE = re.compile(
    r"(?:^|_|-)(x|y|z|pos|position|coord|coords|location|tile|cell|ground)(?:$|_|-)",
    re.IGNORECASE,
)
_ITEM_KEY_RE = re.compile(
    r"(item|loot|drop|pickup|rarity|fingerprint|inventory|ground)",
    re.IGNORECASE,
)

_write_lock = threading.Lock()
_seen_fingerprints: dict[tuple[str, str], int] = {}


def is_packet_discovery_enabled() -> bool:
    value = os.getenv(DISCOVERY_ENV_VAR, "")
    return value.strip().lower() in _DISCOVERY_ENABLED_VALUES


def _normalize_key(key: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def _is_numberlike(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    return isinstance(value, (int, float))


def _safe_value(value: Any, depth: int = 0) -> Any:
    if depth >= 4:
        return "<max-depth>"

    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda item: str(item[0]))[:50]
        return {str(key): _safe_value(item, depth + 1) for key, item in items}

    if isinstance(value, list):
        return [_safe_value(item, depth + 1) for item in value[:20]]

    if isinstance(value, (str, int, float, bool)) or value is None:
        return value

    return repr(value)


def _shape_signature(value: Any, depth: int = 0) -> str:
    if depth >= 4:
        return "..."

    if isinstance(value, dict):
        parts = [
            f"{_normalize_key(key)}:{_shape_signature(item, depth + 1)}"
            for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))[:50]
        ]
        return "{" + ",".join(parts) + "}"

    if isinstance(value, list):
        item_shapes = sorted(
            {_shape_signature(item, depth + 1) for item in value[:20]}
        )
        return "[" + ",".join(item_shapes) + "]"

    return type(value).__name__


def schema_fingerprint(value: Any) -> str:
    signature = _shape_signature(value)
    return hashlib.sha1(signature.encode("utf-8")).hexdigest()[:12]


def _trim_hints(hints: list[dict], limit: int = 15) -> list[dict]:
    return hints[:limit]


def collect_location_hints(value: Any, path: str = "root") -> list[dict]:
    hints: list[dict] = []

    if isinstance(value, dict):
        normalized_keys = {_normalize_key(key): key for key in value}
        vector = {}
        for axis in ("x", "y", "z"):
            original_key = normalized_keys.get(axis)
            if original_key is not None and _is_numberlike(value[original_key]):
                vector[axis] = value[original_key]
        if len(vector) >= 2:
            hints.append({"path": path, "kind": "vector", "value": vector})

        for key, item in value.items():
            child_path = f"{path}.{key}"
            if _LOCATION_KEY_RE.search(str(key)):
                hints.append(
                    {
                        "path": child_path,
                        "kind": "field",
                        "value": _safe_value(item),
                    }
                )
            hints.extend(collect_location_hints(item, child_path))

    elif isinstance(value, list):
        if 2 <= len(value) <= 3 and all(_is_numberlike(item) for item in value):
            hints.append({"path": path, "kind": "vector_list", "value": value})
        for index, item in enumerate(value[:10]):
            hints.extend(collect_location_hints(item, f"{path}[{index}]"))

    return _trim_hints(hints)


def collect_item_hints(value: Any, path: str = "root") -> list[dict]:
    hints: list[dict] = []

    if isinstance(value, dict):
        normalized_keys = {_normalize_key(key): key for key in value}
        signature_keys = [
            original_key
            for normalized_key, original_key in normalized_keys.items()
            if normalized_key in _ITEM_SIGNATURE_KEYS
        ]
        if len(signature_keys) >= 2:
            hints.append(
                {
                    "path": path,
                    "kind": "signature_keys",
                    "keys": sorted(signature_keys),
                }
            )

        operations_key = normalized_keys.get("operations")
        if operations_key is not None and isinstance(value[operations_key], dict):
            add_key = {
                _normalize_key(key): key for key in value[operations_key]
            }.get("add")
            if add_key is not None:
                hints.append(
                    {
                        "path": f"{path}.{operations_key}.{add_key}",
                        "kind": "inventory_add",
                    }
                )

        for key, item in value.items():
            child_path = f"{path}.{key}"
            if _ITEM_KEY_RE.search(str(key)):
                hints.append(
                    {
                        "path": child_path,
                        "kind": "field",
                        "value": _safe_value(item),
                    }
                )
            hints.extend(collect_item_hints(item, child_path))

    elif isinstance(value, list):
        for index, item in enumerate(value[:10]):
            hints.extend(collect_item_hints(item, f"{path}[{index}]"))

    return _trim_hints(hints)


def collect_observation_metadata(value: Any) -> dict:
    safe_payload = _safe_value(value)
    location_hints = collect_location_hints(value)
    item_hints = collect_item_hints(value)

    tags = []
    if item_hints:
        tags.append("item_candidate")
    if location_hints:
        tags.append("location_candidate")

    top_level_keys = []
    if isinstance(value, dict):
        top_level_keys = sorted(str(key) for key in value.keys())

    return {
        "fingerprint": schema_fingerprint(value),
        "top_level_keys": top_level_keys,
        "location_hints": location_hints,
        "item_hints": item_hints,
        "tags": tags,
        "payload": safe_payload,
    }


def _get_log_path(category: str) -> Path:
    root = Path(os.getenv(DISCOVERY_DIR_ENV_VAR, "packet_logs"))
    root.mkdir(parents=True, exist_ok=True)
    return root / f"{category}.jsonl"


def _should_write(category: str, fingerprint: str) -> bool:
    limit = _CATEGORY_LIMITS.get(category, 10)
    key = (category, fingerprint)
    with _write_lock:
        seen_count = _seen_fingerprints.get(key, 0)
        if seen_count >= limit:
            return False
        _seen_fingerprints[key] = seen_count + 1
        return True


def _append_jsonl(category: str, entry: dict):
    path = _get_log_path(category)
    with path.open("a", encoding="utf-8") as file_handle:
        file_handle.write(json.dumps(entry, ensure_ascii=True) + "\n")


def record_packet_observation(
    payload: Any,
    *,
    src: str | None = None,
    dst: str | None = None,
    event_name: str | None = None,
    reason: str | None = None,
):
    if not is_packet_discovery_enabled():
        return

    metadata = collect_observation_metadata(payload)
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "src": src,
        "dst": dst,
        "event_name": event_name,
        "reason": reason,
        "fingerprint": metadata["fingerprint"],
        "top_level_keys": metadata["top_level_keys"],
        "tags": metadata["tags"],
        "location_hints": metadata["location_hints"],
        "item_hints": metadata["item_hints"],
        "payload": metadata["payload"],
    }

    categories = ["decoded_packets"]
    if event_name is None:
        categories.append("unknown_packets")
    if "item_candidate" in metadata["tags"]:
        categories.append("item_candidates")
    if "location_candidate" in metadata["tags"]:
        categories.append("location_candidates")

    for category in categories:
        if _should_write(category, metadata["fingerprint"]):
            _append_jsonl(category, entry)
