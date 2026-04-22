from __future__ import annotations

import os


VALID_LIBLOOM_MODES = {"off", "family_only", "assist_detect"}
DEFAULT_LIBLOOM_MODE = "family_only"


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def get_libloom_mode() -> str:
    raw = str(os.environ.get("LH_LIBLOOM_MODE", "") or "").strip().lower()
    if raw in VALID_LIBLOOM_MODES:
        return raw

    # Backward compatibility:
    # no explicit mode + enabled => keep previous deep-assist behavior.
    if _env_bool("LH_LIBLOOM_ENABLE", False):
        return "assist_detect"
    return DEFAULT_LIBLOOM_MODE


def is_libloom_off() -> bool:
    return get_libloom_mode() == "off"


def is_family_only_mode() -> bool:
    return get_libloom_mode() == "family_only"


def is_assist_detect_mode() -> bool:
    return get_libloom_mode() == "assist_detect"
