from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple


TPL_PREWARM_SCHEMA_VERSION = 1
SECOND_LAYER_STATIC_SCHEMA_VERSION = 1
SECOND_LAYER_STATIC_ALGO_VERSION = "stage1_static_v1"
SECOND_LAYER_STATIC_LAYERS = (
    "family_shared",
    "version_static",
    "pre_templates",
    "coarse_templates",
    "ub_static",
)


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def project_root_dir() -> str:
    # .../Android_hunter/LibHunter/module -> .../Android_hunter
    return str(Path(__file__).resolve().parent.parent.parent)


def project_data_dir() -> str:
    return os.path.join(project_root_dir(), "data")


def tpl_cache_root_dir() -> str:
    default = os.path.join(project_data_dir(), "libhunter_tpl_cache")
    return os.path.abspath(os.environ.get("LH_TPL_CACHE_ROOT", default))


def coarse_index_dir() -> str:
    default = os.path.join(tpl_cache_root_dir(), "coarse_index")
    return os.path.abspath(os.environ.get("LH_COARSE_INDEX_DIR", default))


def libloom_index_dir() -> str:
    default = os.path.join(tpl_cache_root_dir(), "libloom_index")
    return os.path.abspath(os.environ.get("LH_LIBLOOM_INDEX_DIR", default))


def libloom_apk_profile_dir() -> str:
    default = os.path.join(libloom_index_dir(), "apk_profiles")
    return os.path.abspath(os.environ.get("LH_LIBLOOM_APK_PROFILE_DIR", default))


def second_layer_cache_root_dir() -> str:
    default = os.path.join(tpl_cache_root_dir(), "second_layer")
    return os.path.abspath(os.environ.get("LH_SECOND_LAYER_CACHE_DIR", default))


def _stable_hash_payload(payload: Dict[str, object]) -> str:
    raw = json.dumps(payload or {}, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def second_layer_config_hash(config_snapshot: Dict[str, object]) -> str:
    return _stable_hash_payload(config_snapshot or {})


def second_layer_config_dir(config_hash: str) -> str:
    safe = str(config_hash or "default")
    return os.path.join(second_layer_cache_root_dir(), f"config_{safe}")


def second_layer_layer_dirs(config_hash: str) -> Dict[str, str]:
    base = second_layer_config_dir(config_hash)
    return {
        "family_shared": os.path.join(base, "family_shared"),
        "version_static": os.path.join(base, "version_static"),
        "pre_templates": os.path.join(base, "pre_templates"),
        "coarse_templates": os.path.join(base, "coarse_templates"),
        "ub_static": os.path.join(base, "ub_static"),
    }


def ensure_second_layer_layer_dirs(config_hash: str) -> Dict[str, str]:
    dirs = second_layer_layer_dirs(config_hash)
    for path in dirs.values():
        os.makedirs(path, exist_ok=True)
    return dirs


def second_layer_family_cache_path(config_hash: str, layer: str, family: str) -> str:
    safe_family = str(family or "").replace("/", "__").replace("\\", "__")
    layer_dir = second_layer_layer_dirs(config_hash).get(layer, "")
    return os.path.join(layer_dir, f"{safe_family}.pkl")


def prewarm_manifest_path() -> str:
    return os.path.join(tpl_cache_root_dir(), "tpl_prewarm_manifest.json")


def _lib_pickle_path(pickle_dir: str, rel_path: str) -> str:
    flat_name = rel_path.replace("/", "_").replace("\\", "_")
    return os.path.join(pickle_dir, flat_name).replace(".dex", ".pkl")


def _dex_meta(lib_dex_folder: str, rel_path: str) -> dict:
    abs_path = os.path.join(lib_dex_folder, rel_path)
    st = os.stat(abs_path)
    return {
        "path": rel_path,
        "size": int(st.st_size),
        "mtime_ns": int(st.st_mtime_ns),
    }


def compute_tpl_digest(lib_dex_folder: str, rel_paths: Iterable[str]) -> str:
    metas: List[dict] = []
    for rel_path in sorted(set(rel_paths)):
        abs_path = os.path.join(lib_dex_folder, rel_path)
        if not os.path.exists(abs_path):
            continue
        metas.append(_dex_meta(lib_dex_folder, rel_path))
    payload = json.dumps(metas, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def collect_missing_pickle_count(rel_paths: Iterable[str], pickle_dir: str) -> int:
    missing = 0
    for rel_path in rel_paths:
        if not os.path.exists(_lib_pickle_path(pickle_dir, rel_path)):
            missing += 1
    return missing


def load_prewarm_manifest() -> dict:
    path = prewarm_manifest_path()
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def write_prewarm_manifest(payload: Dict[str, object]) -> str:
    root = tpl_cache_root_dir()
    os.makedirs(root, exist_ok=True)
    path = prewarm_manifest_path()
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    return path


def build_prewarm_manifest(
    *,
    lib_dex_folder: str,
    rel_paths: Iterable[str],
    pickle_dir: str,
    coarse_index_path: str,
    coarse_config_snapshot: dict,
    lib_schema_version: int,
    apk_schema_version: int,
    libloom_enabled: bool,
    libloom_mode: str,
    libloom_index_path: str,
    libloom_meta_path: str,
    second_layer_schema_version: int = 0,
    second_layer_config_hash_value: str = "",
    second_layer_layers: Optional[Dict[str, object]] = None,
) -> Dict[str, object]:
    rel_paths = sorted(set(rel_paths))
    tpl_digest = compute_tpl_digest(lib_dex_folder, rel_paths)
    missing_pickle_count = collect_missing_pickle_count(rel_paths, pickle_dir)

    coarse_exists = os.path.exists(coarse_index_path)
    coarse_meta = {}
    if coarse_exists:
        st = os.stat(coarse_index_path)
        coarse_meta = {
            "path": os.path.abspath(coarse_index_path),
            "size": int(st.st_size),
            "mtime_ns": int(st.st_mtime_ns),
            "config_snapshot": coarse_config_snapshot or {},
        }

    libloom_meta = {}
    if libloom_enabled:
        libloom_meta = {
            "index_dir": os.path.abspath(libloom_index_path),
            "index_bin_exists": bool(os.path.exists(os.path.join(libloom_index_path, "tpl_index.bin"))),
            "index_meta_exists": bool(os.path.exists(libloom_meta_path)),
            "mode": libloom_mode,
        }

    second_layer_layers = dict(second_layer_layers or {})
    return {
        "schema_version": TPL_PREWARM_SCHEMA_VERSION,
        "created_at_ms": int(time.time() * 1000),
        "lib_dex_folder": os.path.abspath(lib_dex_folder),
        "tpl_lib_count": int(len(rel_paths)),
        "tpl_digest": tpl_digest,
        "pickle_dir": os.path.abspath(pickle_dir),
        "missing_pickle_count": int(missing_pickle_count),
        "lib_schema_version": int(lib_schema_version),
        "apk_schema_version": int(apk_schema_version),
        "coarse_index": coarse_meta,
        "libloom": libloom_meta,
        "second_layer_schema_version": int(second_layer_schema_version or 0),
        "second_layer_config_hash": str(second_layer_config_hash_value or ""),
        "family_shared_ready": bool(second_layer_layers.get("family_shared_ready", False)),
        "version_static_ready": bool(second_layer_layers.get("version_static_ready", False)),
        "pre_templates_ready": bool(second_layer_layers.get("pre_templates_ready", False)),
        "coarse_templates_ready": bool(second_layer_layers.get("coarse_templates_ready", False)),
        "ub_static_ready": bool(second_layer_layers.get("ub_static_ready", False)),
        "second_layer": second_layer_layers,
    }


def runtime_prewarm_status(
    *,
    lib_dex_folder: str,
    rel_paths: Iterable[str],
    pickle_dir: str,
    lib_schema_version: int,
    apk_schema_version: int,
    require_coarse_index: bool,
    coarse_index_path: str,
    require_libloom_index: bool,
    libloom_index_path: str,
    libloom_meta_path: str,
) -> Tuple[bool, Dict[str, object]]:
    rel_paths = sorted(set(rel_paths))
    current_digest = compute_tpl_digest(lib_dex_folder, rel_paths)
    manifest = load_prewarm_manifest()

    details = {
        "manifest_found": bool(manifest),
        "manifest_path": prewarm_manifest_path(),
        "current_tpl_digest": current_digest,
        "expected_tpl_count": len(rel_paths),
        "missing_pickle_count": collect_missing_pickle_count(rel_paths, pickle_dir),
    }
    if not manifest:
        return False, details

    reasons: List[str] = []
    if int(manifest.get("schema_version", 0)) != TPL_PREWARM_SCHEMA_VERSION:
        reasons.append("schema_mismatch")
    if str(manifest.get("lib_dex_folder", "")) != os.path.abspath(lib_dex_folder):
        reasons.append("lib_dex_folder_mismatch")
    if str(manifest.get("tpl_digest", "")) != current_digest:
        reasons.append("tpl_digest_mismatch")
    if int(manifest.get("tpl_lib_count", -1)) != len(rel_paths):
        reasons.append("tpl_count_mismatch")
    if str(manifest.get("pickle_dir", "")) != os.path.abspath(pickle_dir):
        reasons.append("pickle_dir_mismatch")
    if int(manifest.get("lib_schema_version", 0)) != int(lib_schema_version):
        reasons.append("lib_schema_mismatch")
    if int(manifest.get("apk_schema_version", 0)) != int(apk_schema_version):
        reasons.append("apk_schema_mismatch")

    if require_coarse_index and not os.path.exists(coarse_index_path):
        reasons.append("coarse_index_missing")
    if require_libloom_index:
        if not os.path.exists(os.path.join(libloom_index_path, "tpl_index.bin")):
            reasons.append("libloom_index_bin_missing")
        if not os.path.exists(libloom_meta_path):
            reasons.append("libloom_index_meta_missing")

    if int(details["missing_pickle_count"]) > 0:
        reasons.append("pickle_missing")

    details["reasons"] = reasons
    details["manifest"] = manifest
    return len(reasons) == 0, details


def should_eager_prewarm_runtime() -> bool:
    return _env_bool("LH_TPL_EAGER_PREBUILD", False)


def runtime_second_layer_status(
    *,
    lib_dex_folder: str,
    rel_paths: Iterable[str],
    pickle_dir: str,
    second_layer_schema_version: int,
    second_layer_config_hash_value: str,
) -> Tuple[bool, Dict[str, object]]:
    rel_paths = sorted(set(rel_paths))
    current_digest = compute_tpl_digest(lib_dex_folder, rel_paths)
    manifest = load_prewarm_manifest()
    details: Dict[str, object] = {
        "manifest_found": bool(manifest),
        "manifest_path": prewarm_manifest_path(),
        "current_tpl_digest": current_digest,
        "expected_tpl_count": len(rel_paths),
        "current_pickle_dir": os.path.abspath(pickle_dir),
        "required_second_layer_schema_version": int(second_layer_schema_version),
        "required_second_layer_config_hash": str(second_layer_config_hash_value or ""),
    }
    if not manifest:
        details["reasons"] = ["manifest_missing"]
        return False, details

    reasons: List[str] = []
    if str(manifest.get("lib_dex_folder", "")) != os.path.abspath(lib_dex_folder):
        reasons.append("lib_dex_folder_mismatch")
    if str(manifest.get("tpl_digest", "")) != current_digest:
        reasons.append("tpl_digest_mismatch")
    if int(manifest.get("tpl_lib_count", -1)) != len(rel_paths):
        reasons.append("tpl_count_mismatch")
    if str(manifest.get("pickle_dir", "")) != os.path.abspath(pickle_dir):
        reasons.append("pickle_dir_mismatch")
    if int(manifest.get("second_layer_schema_version", 0) or 0) != int(second_layer_schema_version):
        reasons.append("second_layer_schema_mismatch")
    if str(manifest.get("second_layer_config_hash", "")) != str(second_layer_config_hash_value or ""):
        reasons.append("second_layer_config_hash_mismatch")

    sl = manifest.get("second_layer", {}) if isinstance(manifest, dict) else {}
    layer_meta = sl.get("layers", {}) if isinstance(sl, dict) else {}
    layer_ready_flags = {
        "family_shared": bool(manifest.get("family_shared_ready", False)),
        "version_static": bool(manifest.get("version_static_ready", False)),
        "pre_templates": bool(manifest.get("pre_templates_ready", False)),
        "coarse_templates": bool(manifest.get("coarse_templates_ready", False)),
        "ub_static": bool(manifest.get("ub_static_ready", False)),
    }

    missing_layers: List[str] = []
    for layer in SECOND_LAYER_STATIC_LAYERS:
        if not layer_ready_flags.get(layer, False):
            missing_layers.append(layer)
            reasons.append(f"{layer}_not_ready")
            continue
        lm = layer_meta.get(layer, {}) if isinstance(layer_meta, dict) else {}
        layer_path = str(lm.get("path", ""))
        if not layer_path or not os.path.isdir(layer_path):
            missing_layers.append(layer)
            reasons.append(f"{layer}_path_missing")
            continue
        family_file_count = int(lm.get("family_file_count", 0) or 0)
        if family_file_count <= 0:
            missing_layers.append(layer)
            reasons.append(f"{layer}_empty")

    details["missing_layers"] = sorted(set(missing_layers))
    details["manifest"] = manifest
    details["reasons"] = reasons
    return len(reasons) == 0, details
