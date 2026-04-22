from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional, Tuple

from libloom_mode import get_libloom_mode
from tpl_cache_manager import libloom_apk_profile_dir, libloom_index_dir


ADAPTER_ALGO_VERSION = "libloom-adapter-0.1"


@dataclass(frozen=True)
class LibloomBridgeConfig:
    mode: str
    enabled: bool
    java_bin: str
    jar_path: str
    index_dir: str
    apk_profile_dir: str
    build_on_miss: bool
    query_timeout_sec: int
    package_m: int
    package_k: int
    class_m: int
    class_k: int
    pkg_threshold: float
    cls_threshold: float
    family_keep_threshold: float
    max_pkg_cand: int
    max_cls_cand: int
    max_pkg_scan: int
    max_cls_scan_per_pkg: int
    max_pkg_for_class_phase: int
    per_family_versions: int
    assume_safe_hints: bool

    @classmethod
    def from_env(cls) -> "LibloomBridgeConfig":
        mode = get_libloom_mode()
        repo_root = Path(__file__).resolve().parent.parent
        default_jar = repo_root / "libloom_adapter" / "dist" / "libloom-adapter.jar"
        default_index = Path(libloom_index_dir())
        default_apk_profiles = Path(libloom_apk_profile_dir())
        return cls(
            mode=mode,
            # family_only/assist_detect 下默认启用 bridge，避免因漏配开关导致候选家族漂移。
            enabled=_env_bool("LH_LIBLOOM_ENABLE", mode != "off"),
            java_bin=os.environ.get("LH_LIBLOOM_JAVA_BIN", "java"),
            jar_path=os.environ.get("LH_LIBLOOM_JAR", str(default_jar)),
            index_dir=os.environ.get("LH_LIBLOOM_INDEX_DIR", str(default_index)),
            apk_profile_dir=os.environ.get("LH_LIBLOOM_APK_PROFILE_DIR", str(default_apk_profiles)),
            build_on_miss=_env_bool("LH_LIBLOOM_BUILD_ON_MISS", False),
            query_timeout_sec=max(10, int(os.environ.get("LH_LIBLOOM_QUERY_TIMEOUT", "180"))),
            package_m=max(64, int(os.environ.get("LH_LIBLOOM_PKG_M", "4096"))),
            package_k=max(1, int(os.environ.get("LH_LIBLOOM_PKG_K", "6"))),
            class_m=max(64, int(os.environ.get("LH_LIBLOOM_CLS_M", "1024"))),
            class_k=max(1, int(os.environ.get("LH_LIBLOOM_CLS_K", "5"))),
            pkg_threshold=max(0.0, min(1.0, float(os.environ.get("LH_LIBLOOM_PKG_TH", "0.35")))),
            cls_threshold=max(0.0, min(1.0, float(os.environ.get("LH_LIBLOOM_CLS_TH", "0.30")))),
            family_keep_threshold=max(0.0, min(1.0, float(os.environ.get("LH_LIBLOOM_FAMILY_KEEP_TH", "0.02")))),
            max_pkg_cand=max(1, int(os.environ.get("LH_LIBLOOM_MAX_PKG_CAND", "18"))),
            max_cls_cand=max(1, int(os.environ.get("LH_LIBLOOM_MAX_CLS_CAND", "12"))),
            max_pkg_scan=max(8, int(os.environ.get("LH_LIBLOOM_MAX_PKG_SCAN", "48"))),
            max_cls_scan_per_pkg=max(4, int(os.environ.get("LH_LIBLOOM_MAX_CLS_SCAN_PER_PKG", "8"))),
            max_pkg_for_class_phase=max(1, int(os.environ.get("LH_LIBLOOM_MAX_PKG_FOR_CLASS_PHASE", "3"))),
            per_family_versions=max(1, int(os.environ.get("LH_LIBLOOM_PER_FAMILY_VERSIONS", "3"))),
            assume_safe_hints=_env_bool("LH_LIBLOOM_ASSUME_SAFE_HINTS", False),
        )

    def canonical_config_string(self) -> str:
        return (
            f"packageM={self.package_m};packageK={self.package_k};"
            f"classM={self.class_m};classK={self.class_k};"
            f"algo={ADAPTER_ALGO_VERSION}"
        )

    def config_hash(self) -> str:
        return hashlib.sha256(self.canonical_config_string().encode("utf-8")).hexdigest()


class LibloomBridge:
    def __init__(self, config: Optional[LibloomBridgeConfig] = None, logger=None) -> None:
        self.config = config or LibloomBridgeConfig.from_env()
        self.logger = logger

    @property
    def enabled(self) -> bool:
        if self.config.mode == "off":
            return False
        if not self.config.enabled:
            return False
        if not os.path.isfile(self.config.jar_path):
            return False
        if shutil.which(self.config.java_bin) is None:
            return False
        return True

    def query(self, apk_path: str, tpl_input_dir: str) -> Tuple[Optional[dict], dict]:
        metrics = {
            "libloom_mode": self.config.mode,
            "enabled": bool(self.enabled),
            "jar_found": bool(os.path.isfile(self.config.jar_path)),
            "index_cache_hit": False,
            "index_cache_miss": False,
            "apk_profile_cache_hit": False,
            "apk_profile_cache_miss": False,
            "query_elapsed_ms": 0,
            "family_hits": 0,
            "pkg_candidates": 0,
            "class_candidates": 0,
            "error": "",
        }
        if not self.enabled:
            if not os.path.isfile(self.config.jar_path):
                metrics["error"] = f"jar_not_found:{self.config.jar_path}"
            elif shutil.which(self.config.java_bin) is None:
                metrics["error"] = f"java_not_found:{self.config.java_bin}"
            else:
                metrics["error"] = "disabled"
            return None, metrics

        try:
            index_ready, index_hit = self._ensure_tpl_index(tpl_input_dir)
            metrics["index_cache_hit"] = bool(index_hit)
            metrics["index_cache_miss"] = bool(not index_hit)
            if not index_ready:
                metrics["error"] = "index_missing_and_build_disabled"
                return None, metrics

            apk_profile_json, apk_hit = self._ensure_apk_profile(apk_path)
            metrics["apk_profile_cache_hit"] = bool(apk_hit)
            metrics["apk_profile_cache_miss"] = bool(not apk_hit)

            started = time.perf_counter()
            with tempfile.NamedTemporaryFile(prefix="lh_libloom_query_", suffix=".json", delete=False) as f:
                out_json = f.name
            cmd = [
                self.config.java_bin,
                "-jar",
                self.config.jar_path,
                "query",
                "--apk-profile",
                apk_profile_json,
                "--tpl-index",
                self.config.index_dir,
                "--output",
                out_json,
                "--pkg-th",
                str(self.config.pkg_threshold),
                "--cls-th",
                str(self.config.cls_threshold),
                "--family-keep-th",
                str(self.config.family_keep_threshold),
                "--max-pkg-cand",
                str(self.config.max_pkg_cand),
                "--max-cls-cand",
                str(self.config.max_cls_cand),
                "--max-pkg-scan",
                str(self.config.max_pkg_scan),
                "--max-cls-scan-per-pkg",
                str(self.config.max_cls_scan_per_pkg),
                "--max-pkg-for-class-phase",
                str(self.config.max_pkg_for_class_phase),
                "--per-family-versions",
                str(self.config.per_family_versions),
            ]
            if self.config.assume_safe_hints:
                cmd.extend(["--assume-safe-hints", "true"])
            self._run(cmd)
            metrics["query_elapsed_ms"] = int((time.perf_counter() - started) * 1000)

            with open(out_json, "r", encoding="utf-8") as rf:
                result = json.load(rf)
            try:
                os.unlink(out_json)
            except Exception:
                pass

            if self.config.mode == "family_only":
                result = self._sanitize_family_only_result(result)

            stats = result.get("stats", {}) if isinstance(result, dict) else {}
            metrics["family_hits"] = int(stats.get("surviving_families", 0) or 0)
            metrics["pkg_candidates"] = int(stats.get("pkg_candidate_pairs", 0) or 0)
            metrics["class_candidates"] = int(stats.get("class_candidates", 0) or 0)
            return result, metrics
        except Exception as e:
            metrics["error"] = str(e)
            self._log(f"[libloom] query failed: {e}")
            return None, metrics

    def ensure_tpl_index(self, tpl_input_dir: str, allow_build: bool = True) -> Tuple[bool, dict]:
        metrics = {
            "libloom_mode": self.config.mode,
            "enabled": bool(self.enabled),
            "jar_found": bool(os.path.isfile(self.config.jar_path)),
            "index_cache_hit": False,
            "index_cache_miss": False,
            "index_ready": False,
            "error": "",
            "index_dir": os.path.abspath(self.config.index_dir),
            "index_meta_path": os.path.join(self.config.index_dir, "tpl_index.meta.json"),
            "index_bin_path": os.path.join(self.config.index_dir, "tpl_index.bin"),
        }
        if not self.enabled:
            if not os.path.isfile(self.config.jar_path):
                metrics["error"] = f"jar_not_found:{self.config.jar_path}"
            elif shutil.which(self.config.java_bin) is None:
                metrics["error"] = f"java_not_found:{self.config.java_bin}"
            else:
                metrics["error"] = "disabled"
            return False, metrics

        try:
            ready, hit = self._ensure_tpl_index(tpl_input_dir, allow_build=allow_build)
            metrics["index_ready"] = bool(ready)
            metrics["index_cache_hit"] = bool(hit)
            metrics["index_cache_miss"] = bool(not hit)
            if not ready and not allow_build:
                metrics["error"] = "index_missing_and_build_disabled"
            return bool(ready), metrics
        except Exception as e:
            metrics["error"] = str(e)
            self._log(f"[libloom] ensure index failed: {e}")
            return False, metrics

    def _ensure_tpl_index(self, tpl_input_dir: str, allow_build: Optional[bool] = None) -> Tuple[bool, bool]:
        os.makedirs(self.config.index_dir, exist_ok=True)
        meta_path = os.path.join(self.config.index_dir, "tpl_index.meta.json")
        bin_path = os.path.join(self.config.index_dir, "tpl_index.bin")
        build_on_miss = self.config.build_on_miss if allow_build is None else bool(allow_build)

        expected_hash = self.config.config_hash()
        input_norm = str(Path(tpl_input_dir).resolve())

        if os.path.isfile(meta_path) and os.path.isfile(bin_path):
            try:
                with open(meta_path, "r", encoding="utf-8") as f:
                    meta = json.load(f)
                if (
                    str(meta.get("config_hash", "")) == expected_hash
                    and str(Path(meta.get("input_root", "")).resolve()) == input_norm
                ):
                    return True, True
            except Exception:
                pass

        if not build_on_miss:
            return False, False

        cmd = [
            self.config.java_bin,
            "-jar",
            self.config.jar_path,
            "build-tpl-index",
            "--input",
            tpl_input_dir,
            "--output",
            self.config.index_dir,
            "--pkg-m",
            str(self.config.package_m),
            "--pkg-k",
            str(self.config.package_k),
            "--cls-m",
            str(self.config.class_m),
            "--cls-k",
            str(self.config.class_k),
        ]
        self._run(cmd)
        return os.path.isfile(meta_path) and os.path.isfile(bin_path), False

    def _ensure_apk_profile(self, apk_path: str) -> Tuple[str, bool]:
        os.makedirs(self.config.apk_profile_dir, exist_ok=True)
        st = os.stat(apk_path)
        key_src = (
            f"{Path(apk_path).resolve()}|{int(st.st_size)}|{int(st.st_mtime)}|"
            f"{self.config.package_m}|{self.config.package_k}|{self.config.class_m}|{self.config.class_k}"
        )
        key = hashlib.sha256(key_src.encode("utf-8")).hexdigest()
        profile_json = os.path.join(self.config.apk_profile_dir, f"{key}.json")
        profile_bin = profile_json + ".bin"
        if os.path.isfile(profile_json) and os.path.isfile(profile_bin):
            return profile_json, True

        cmd = [
            self.config.java_bin,
            "-jar",
            self.config.jar_path,
            "build-apk-profile",
            "--input",
            apk_path,
            "--output",
            profile_json,
            "--pkg-m",
            str(self.config.package_m),
            "--pkg-k",
            str(self.config.package_k),
            "--cls-m",
            str(self.config.class_m),
            "--cls-k",
            str(self.config.class_k),
        ]
        self._run(cmd)
        return profile_json, False

    def _run(self, cmd: list) -> None:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=self.config.query_timeout_sec,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"libloom adapter command failed({proc.returncode}): {' '.join(cmd)}\n"
                f"stdout={proc.stdout}\n"
                f"stderr={proc.stderr}"
            )

    def _log(self, msg: str) -> None:
        if self.logger is not None:
            try:
                self.logger.info(msg)
                return
            except Exception:
                pass
        print(msg, flush=True)

    def _sanitize_family_only_result(self, result: object) -> dict:
        if not isinstance(result, dict):
            return {}

        family_details = result.get("family_details", {}) or {}
        sanitized_details = {}
        for family, info in family_details.items():
            if not isinstance(info, dict):
                continue
            sanitized_details[family] = {
                "family_score": float(info.get("family_score", 0.0) or 0.0),
                "package_coverage": float(info.get("package_coverage", 0.0) or 0.0),
                "class_coverage": float(info.get("class_coverage", 0.0) or 0.0),
                # Keep only retrieval/ranking signals.
                "safe_signals": {},
                "candidate_package_pairs": {},
                "candidate_classes": {},
            }

        sanitized = dict(result)
        sanitized["family_details"] = sanitized_details
        return sanitized


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}
