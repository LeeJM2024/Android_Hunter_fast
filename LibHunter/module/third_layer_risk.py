from __future__ import annotations

from dataclasses import dataclass
from typing import Dict


@dataclass
class FamilyRiskAssessment:
    level: str
    score: float
    reasons: list[str]
    metrics: Dict[str, float]


def assess_family_risk(
    *,
    family: str,
    version_count: int,
    total_nodes: int,
    heuristic_empty_nodes: int,
    safe_empty_nodes: int,
    candidate_classes_generated: int,
    coarse_score: float = 0.0,
    coarse_robust: float = 0.0,
) -> FamilyRiskAssessment:
    total_nodes = max(1, int(total_nodes))
    version_count = max(1, int(version_count))
    heuristic_empty_ratio = float(heuristic_empty_nodes) / float(total_nodes)
    safe_empty_ratio = float(safe_empty_nodes) / float(total_nodes)
    avg_candidates_per_node = float(candidate_classes_generated) / float(total_nodes)

    # score越高风险越高：更偏向保守回退。
    # 这里采用“MEDIUM 优先”策略：
    # - HIGH_RISK 只在极端不稳定证据下触发
    # - 大多数 family 进入 MEDIUM（排序/优先级，不做 aggressive narrowing）
    score = 0.0
    reasons = []
    if heuristic_empty_ratio > 0.82 and safe_empty_ratio < 0.03 and coarse_robust < 0.35:
        score += 2.0
        reasons.append("very_high_heuristic_empty_with_weak_coarse")
    if avg_candidates_per_node > 96.0:
        score += 1.2
        reasons.append("extreme_candidate_graph_density")
    if version_count >= 30:
        score += 0.4
        reasons.append("very_many_versions")
    if coarse_robust < 0.30:
        score += 1.0
        reasons.append("very_low_coarse_robust")
    if coarse_score < 0.10:
        score += 0.7
        reasons.append("very_low_coarse_score")

    # 降风险项：让具有稳定信号的 family 更容易进入 LOW/MEDIUM。
    if safe_empty_ratio > 0.45:
        score -= 1.0
        reasons.append("high_safe_empty_ratio")
    if avg_candidates_per_node < 32.0:
        score -= 0.6
        reasons.append("moderate_candidate_density")
    if coarse_robust > 0.70:
        score -= 0.7
        reasons.append("strong_coarse_robust")
    if coarse_score > 0.35:
        score -= 0.5
        reasons.append("strong_coarse_score")

    # 仅在证据明显不稳定时进入 HIGH，避免“全量回退”。
    high_gate = (
        heuristic_empty_ratio > 0.90
        and safe_empty_ratio < 0.02
        and coarse_robust < 0.20
        and coarse_score < 0.08
    )
    if high_gate or score >= 4.0:
        level = "HIGH_RISK"
    elif score >= 0.8:
        level = "MEDIUM_RISK"
    else:
        level = "LOW_RISK"

    return FamilyRiskAssessment(
        level=level,
        score=float(score),
        reasons=reasons,
        metrics={
            "version_count": float(version_count),
            "total_nodes": float(total_nodes),
            "heuristic_empty_ratio": float(heuristic_empty_ratio),
            "safe_empty_ratio": float(safe_empty_ratio),
            "avg_candidates_per_node": float(avg_candidates_per_node),
            "coarse_score": float(coarse_score),
            "coarse_robust": float(coarse_robust),
        },
    )
