from __future__ import annotations

import os
from typing import Dict, List, Tuple

from libloom_mode import is_assist_detect_mode, is_family_only_mode


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, str(default)))
    except Exception:
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except Exception:
        return default


def extract_family_signals(libloom_query_result: dict) -> Dict[str, dict]:
    if not isinstance(libloom_query_result, dict):
        return {}
    details = libloom_query_result.get("family_details", {}) or {}
    out: Dict[str, dict] = {}
    assist_detect = is_assist_detect_mode()
    family_only = is_family_only_mode()
    for family, info in details.items():
        if not isinstance(info, dict):
            continue
        safe_signals = info.get("safe_signals", {}) or {}
        candidate_package_pairs = info.get("candidate_package_pairs", {}) or {}
        candidate_classes = info.get("candidate_classes", {}) or {}
        if family_only:
            candidate_package_pairs = {}
            candidate_classes = {}
            safe_signals = {}
        elif not assist_detect:
            candidate_package_pairs = {}
            candidate_classes = {}
            safe_signals = {}
        out[family] = {
            "family_score": float(info.get("family_score", 0.0) or 0.0),
            "package_coverage": float(info.get("package_coverage", 0.0) or 0.0),
            "class_coverage": float(info.get("class_coverage", 0.0) or 0.0),
            "candidate_package_pairs": candidate_package_pairs,
            "candidate_classes": candidate_classes,
            "safe_signals": {
                "ub_safe": bool(safe_signals.get("ub_safe", False)),
                "package_coverage_upper_hint": float(safe_signals.get("package_coverage_upper_hint", 0.0) or 0.0),
                "class_coverage_upper_hint": float(safe_signals.get("class_coverage_upper_hint", 0.0) or 0.0),
                "missing_packages": int(safe_signals.get("missing_packages", 0) or 0),
                "missing_classes": int(safe_signals.get("missing_classes", 0) or 0),
                "candidate_package_pairs": int(safe_signals.get("candidate_package_pairs", 0) or 0),
                "candidate_classes": int(safe_signals.get("candidate_classes", 0) or 0),
            },
        }
    return out


def merge_scores(
    lexical_scores: Dict[str, dict],
    libloom_signals: Dict[str, dict],
) -> Dict[str, dict]:
    weight = max(0.0, min(1.0, _env_float("LH_LIBLOOM_SCORE_WEIGHT", 0.35)))
    assist_detect = is_assist_detect_mode()
    family_only = is_family_only_mode()
    out: Dict[str, dict] = {}
    all_families = set(lexical_scores.keys()) | set(libloom_signals.keys())
    for family in all_families:
        lex = lexical_scores.get(family, {}) or {}
        lbr = libloom_signals.get(family, {}) or {}

        lex_score = float(lex.get("robust", 0.0) or 0.0)
        lb_score = float(lbr.get("family_score", 0.0) or 0.0)

        combined = lex_score * (1.0 - weight) + lb_score * weight

        merged = dict(lex)
        merged["robust"] = combined
        merged["robust_lexical"] = lex_score
        merged["robust_libloom"] = lb_score
        merged["w_lexical"] = 1.0 - weight
        merged["w_libloom"] = weight

        merged["libloom_package_coverage"] = float(lbr.get("package_coverage", 0.0) or 0.0)
        merged["libloom_class_coverage"] = float(lbr.get("class_coverage", 0.0) or 0.0)
        merged["libloom_candidate_packages"] = (
            lbr.get("candidate_package_pairs", {}) or {}
        ) if assist_detect else {}

        class_candidates = lbr.get("candidate_classes", {}) or {}
        if assist_detect:
            max_class_hints = max(100, _env_int("LH_LIBLOOM_MAX_CLASS_HINTS", 2000))
            if len(class_candidates) > max_class_hints:
                # Keep classes with the smallest candidate set first (more discriminative).
                items = sorted(class_candidates.items(), key=lambda kv: (len(kv[1]) if isinstance(kv[1], list) else 999999, kv[0]))
                class_candidates = {k: v for k, v in items[:max_class_hints]}
            merged["libloom_candidate_classes"] = class_candidates
        else:
            merged["libloom_candidate_classes"] = {}

        if assist_detect and not family_only:
            merged["libloom_safe_signals"] = lbr.get("safe_signals", {}) or {}
        else:
            merged["libloom_safe_signals"] = {}
        out[family] = merged
    return out


def libloom_metrics_summary(libloom_query_result: dict) -> Tuple[int, int, int]:
    if not isinstance(libloom_query_result, dict):
        return 0, 0, 0
    stats = libloom_query_result.get("stats", {}) or {}
    fam = int(stats.get("surviving_families", 0) or 0)
    pkg = int(stats.get("pkg_candidate_pairs", 0) or 0)
    cls = int(stats.get("class_candidates", 0) or 0)
    return fam, pkg, cls
