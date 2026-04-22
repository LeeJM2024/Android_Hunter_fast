from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Set, Tuple

from libloom_mode import is_assist_detect_mode


@dataclass
class BoundState:
    matched_opcodes: float
    remaining_upper_bound_opcodes: float
    total_opcodes: float

    @property
    def upper_bound_opcodes(self) -> float:
        return max(0.0, float(self.matched_opcodes) + float(self.remaining_upper_bound_opcodes))

    @property
    def upper_bound_rate(self) -> float:
        total = float(self.total_opcodes)
        if total <= 0:
            return 0.0
        return self.upper_bound_opcodes / total


@dataclass
class CoarseBlockBoundState:
    matched_opcodes: float
    remaining_block_upper_bound_opcodes: float
    total_opcodes: float

    @property
    def upper_bound_opcodes(self) -> float:
        return max(0.0, float(self.matched_opcodes) + float(self.remaining_block_upper_bound_opcodes))

    @property
    def upper_bound_rate(self) -> float:
        total = float(self.total_opcodes)
        if total <= 0:
            return 0.0
        return self.upper_bound_opcodes / total


def is_safe_prunable(bound: BoundState, similarity_threshold: float) -> bool:
    return float(bound.upper_bound_rate) < float(similarity_threshold)


def build_bound_state(
    matched_opcodes: float,
    remaining_upper_bound_opcodes: float,
    total_opcodes: float,
) -> BoundState:
    return BoundState(
        matched_opcodes=float(max(0.0, matched_opcodes)),
        remaining_upper_bound_opcodes=float(max(0.0, remaining_upper_bound_opcodes)),
        total_opcodes=float(max(0.0, total_opcodes)),
    )


def build_coarse_block_bound_state(
    matched_opcodes: float,
    remaining_block_upper_bound_opcodes: float,
    total_opcodes: float,
) -> CoarseBlockBoundState:
    return CoarseBlockBoundState(
        matched_opcodes=float(max(0.0, matched_opcodes)),
        remaining_block_upper_bound_opcodes=float(max(0.0, remaining_block_upper_bound_opcodes)),
        total_opcodes=float(max(0.0, total_opcodes)),
    )


def is_coarse_block_safe_prunable(bound: CoarseBlockBoundState, similarity_threshold: float) -> bool:
    return float(bound.upper_bound_rate) < float(similarity_threshold)


def build_class_upper_bounds(
    class_weights: Dict[str, float],
    safe_zero_classes: Set[str],
) -> Dict[str, float]:
    out: Dict[str, float] = {}
    safe_zero_classes = set(safe_zero_classes or set())
    for class_name, weight in (class_weights or {}).items():
        w = float(max(0.0, weight or 0.0))
        if class_name in safe_zero_classes:
            out[class_name] = 0.0
        else:
            out[class_name] = w
    return out


def sum_upper_bounds(upper_bounds: Dict[str, float]) -> float:
    total = 0.0
    for value in (upper_bounds or {}).values():
        try:
            total += float(value or 0.0)
        except Exception:
            continue
    return float(max(0.0, total))


def read_static_block_upper_bound(
    ub_static_payload: Dict[str, object],
    version_rel_path: str,
) -> float:
    """
    Read-only helper for second-layer static UB metadata.
    This does not perform pruning; it only exposes cached static maxima.
    """
    if not isinstance(ub_static_payload, dict):
        return 0.0
    per_version = ub_static_payload.get("per_version", {}) or {}
    version_meta = per_version.get(version_rel_path, {}) if isinstance(per_version, dict) else {}
    try:
        return float(version_meta.get("total_upper_bound", 0.0) or 0.0)
    except Exception:
        return 0.0


def tighten_upper_bound_with_libloom(
    bound: BoundState,
    safe_signals: Dict[str, object],
    allow_unsafe_hint: bool = False,
) -> Tuple[BoundState, float]:
    """
    Tighten an upper bound using Libloom signals.

    Returns:
        (tightened_bound, delta_opcodes)
    """
    if not is_assist_detect_mode():
        return bound, 0.0

    if not isinstance(safe_signals, dict):
        return bound, 0.0

    ub_safe = bool(safe_signals.get("ub_safe", False))
    if not ub_safe and not allow_unsafe_hint:
        return bound, 0.0

    pkg_hint = float(safe_signals.get("package_coverage_upper_hint", 1.0) or 1.0)
    cls_hint = float(safe_signals.get("class_coverage_upper_hint", 1.0) or 1.0)
    pkg_hint = min(1.0, max(0.0, pkg_hint))
    cls_hint = min(1.0, max(0.0, cls_hint))

    hinted_rate = min(pkg_hint, cls_hint)
    hinted_upper_opcodes = float(bound.total_opcodes) * hinted_rate
    current_upper_opcodes = bound.upper_bound_opcodes
    tightened_upper = min(current_upper_opcodes, hinted_upper_opcodes)
    if tightened_upper >= current_upper_opcodes:
        return bound, 0.0

    tightened = build_bound_state(
        matched_opcodes=min(float(bound.matched_opcodes), tightened_upper),
        remaining_upper_bound_opcodes=max(0.0, tightened_upper - min(float(bound.matched_opcodes), tightened_upper)),
        total_opcodes=float(bound.total_opcodes),
    )
    return tightened, float(current_upper_opcodes - tightened_upper)
