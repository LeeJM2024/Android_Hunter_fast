from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from packaging.version import InvalidVersion, Version


@dataclass
class VersionCluster:
    key: str
    versions: List[str]
    representative: str


@dataclass
class FamilyPlan:
    family: str
    clusters: List[VersionCluster]
    ordered_versions: List[str]


@dataclass
class FamilyVerificationPlan:
    family: str
    all_versions: List[str]
    heuristic_order: List[str]
    clusters: List[VersionCluster]
    cluster_by_version: Dict[str, str]
    second_layer_order: List[str] = field(default_factory=list)


@dataclass
class FamilyVerificationResult:
    family: str
    total_versions: int
    verified_versions: int
    safe_pruned_versions: int
    executed_versions: int
    hit_versions: List[str] = field(default_factory=list)
    ambiguous: bool = False
    unresolved_versions: List[str] = field(default_factory=list)


@dataclass
class FamilyRiskPolicy:
    family: str
    risk_level: str
    third_layer_enabled: bool
    aggressive_narrow: bool
    reason: str


def _version_sort_key(path: str):
    filename = os.path.basename(path)
    stem = filename[:-4] if filename.endswith(".dex") else filename
    version = stem.split("_", 1)[-1] if "_" in stem else stem
    normalized = version.replace("_", ".").strip()
    try:
        return (0, Version(normalized), normalized)
    except InvalidVersion:
        return (1, normalized.lower(), normalized)


def extract_family_name(rel_path: str) -> str:
    if "/" in rel_path:
        return rel_path.split("/", 1)[0]
    return rel_path


def _cluster_key_from_version(rel_path: str) -> str:
    filename = os.path.basename(rel_path)
    stem = filename[:-4] if filename.endswith(".dex") else filename
    version = stem.split("_", 1)[-1] if "_" in stem else stem
    normalized = version.replace("_", ".").strip().lower()

    numeric_parts = [p for p in re.split(r"[\.-]", normalized) if p]
    if len(numeric_parts) >= 2 and numeric_parts[0].isdigit() and numeric_parts[1].isdigit():
        return f"{numeric_parts[0]}.{numeric_parts[1]}"
    if numeric_parts:
        return numeric_parts[0]
    return normalized or "default"


def _pick_small_mid_large(versions: Sequence[str]) -> List[str]:
    ordered = sorted(set(versions), key=_version_sort_key)
    if not ordered:
        return []
    if len(ordered) == 1:
        return [ordered[0]]
    if len(ordered) == 2:
        return [ordered[0], ordered[1]]

    picks = [ordered[0], ordered[len(ordered) // 2], ordered[-1]]
    out: List[str] = []
    seen: Set[str] = set()
    for v in picks:
        if v in seen:
            continue
        seen.add(v)
        out.append(v)
    return out


def _build_priority_order(clusters: Sequence[VersionCluster], all_versions: Sequence[str]) -> List[str]:
    # Heuristic-only order: small/mid/large first, then cluster reps, then remaining newest->oldest.
    ordered_all = sorted(set(all_versions), key=_version_sort_key)
    out: List[str] = []
    seen: Set[str] = set()

    def add(v: str) -> None:
        if v in seen:
            return
        seen.add(v)
        out.append(v)

    for v in _pick_small_mid_large(ordered_all):
        add(v)

    for c in clusters:
        add(c.representative)

    for v in reversed(ordered_all):
        add(v)

    return out


def build_family_plan(family: str, versions: Sequence[str]) -> FamilyPlan:
    grouped: Dict[str, List[str]] = {}
    for rel_path in sorted(set(versions), key=_version_sort_key):
        key = _cluster_key_from_version(rel_path)
        grouped.setdefault(key, []).append(rel_path)

    clusters: List[VersionCluster] = []
    for key, members in grouped.items():
        ordered = sorted(set(members), key=_version_sort_key)
        representative = ordered[-1]
        clusters.append(VersionCluster(key=key, versions=ordered, representative=representative))

    clusters.sort(key=lambda c: _version_sort_key(c.representative))
    ordered_versions = _build_priority_order(clusters, versions)
    return FamilyPlan(family=family, clusters=clusters, ordered_versions=ordered_versions)


def build_family_verification_plan(family: str, versions: Sequence[str]) -> FamilyVerificationPlan:
    plan = build_family_plan(family, versions)
    cluster_by_version: Dict[str, str] = {}
    for c in plan.clusters:
        for v in c.versions:
            cluster_by_version[v] = c.key

    all_versions = sorted(set(versions), key=_version_sort_key)
    heuristic_order = [v for v in plan.ordered_versions if v in set(all_versions)]

    return FamilyVerificationPlan(
        family=family,
        all_versions=all_versions,
        heuristic_order=heuristic_order,
        clusters=plan.clusters,
        cluster_by_version=cluster_by_version,
        second_layer_order=list(heuristic_order),
    )


def summarize_family_verification(
    family: str,
    all_versions: Sequence[str],
    version_traces: Dict[str, dict],
) -> FamilyVerificationResult:
    all_set = set(all_versions)
    traced_versions = set(version_traces.keys())
    unresolved = sorted(all_set - traced_versions, key=_version_sort_key)

    safe_pruned = 0
    executed = 0
    hits: List[str] = []
    for version, trace in version_traces.items():
        decision = str((trace or {}).get("decision", ""))
        if decision.startswith("safe_prune_"):
            safe_pruned += 1
        else:
            executed += 1
        if bool((trace or {}).get("hit", False)):
            hits.append(version)

    hits_sorted = sorted(hits, key=_version_sort_key)
    return FamilyVerificationResult(
        family=family,
        total_versions=len(all_set),
        verified_versions=len(traced_versions),
        safe_pruned_versions=safe_pruned,
        executed_versions=executed,
        hit_versions=hits_sorted,
        ambiguous=len(hits_sorted) > 1,
        unresolved_versions=unresolved,
    )


def classify_ambiguity_by_family(family_summaries: Sequence[FamilyVerificationResult]) -> Dict[str, dict]:
    out: Dict[str, dict] = {}
    for summary in family_summaries:
        if len(summary.hit_versions) == 0:
            status = "miss"
            unique_version = ""
            ambiguous_versions: List[str] = []
        elif len(summary.hit_versions) == 1:
            status = "unique"
            unique_version = summary.hit_versions[0]
            ambiguous_versions = []
        else:
            status = "ambiguous"
            unique_version = ""
            ambiguous_versions = list(summary.hit_versions)

        out[summary.family] = {
            "status": status,
            "unique_version": unique_version,
            "ambiguous_versions": ambiguous_versions,
            "hit_versions": list(summary.hit_versions),
            "total_versions": summary.total_versions,
            "verified_versions": summary.verified_versions,
            "safe_pruned_versions": summary.safe_pruned_versions,
            "executed_versions": summary.executed_versions,
            "unresolved_versions": list(summary.unresolved_versions),
            "verification_complete": len(summary.unresolved_versions) == 0,
        }
    return out


def should_enable_third_layer_for_family(
    family: str,
    versions: Sequence[str],
    *,
    hard_family_only: bool,
    family_evidence: Optional[dict] = None,
    min_versions: int = 5,
    coarse_score_floor: float = 0.0,
) -> Tuple[bool, str]:
    """
    Decide whether third-layer should run on this family.

    - hard_family_only=False: always enabled.
    - hard_family_only=True: enable only for heavy families.
    """
    if not hard_family_only:
        return True, "hard_gate_off"

    version_count = int(len(set(versions or [])))
    if version_count >= int(max(1, min_versions)):
        return True, f"version_count>={int(max(1, min_versions))}"

    evidence = family_evidence if isinstance(family_evidence, dict) else {}
    robust = float(evidence.get("robust", 0.0) or 0.0)
    score = float(evidence.get("score", 0.0) or 0.0)
    lexical = float(evidence.get("lexical", 0.0) or 0.0)
    api = float(evidence.get("api", 0.0) or 0.0)
    if score >= float(coarse_score_floor) and robust >= 0.9 and (lexical + api) > 0.0:
        return True, "high_coarse_confidence"

    return False, "hard_family_gate_filtered"


def build_family_risk_policy(
    family: str,
    *,
    risk_level: str,
    risk_gate_enabled: bool,
) -> FamilyRiskPolicy:
    level = str(risk_level or "LOW_RISK").upper()
    if not risk_gate_enabled:
        level = "LOW_RISK"
    if level == "HIGH_RISK":
        return FamilyRiskPolicy(
            family=family,
            risk_level=level,
            third_layer_enabled=True,
            aggressive_narrow=False,
            reason="semantic_ub_conservative",
        )
    if level == "MEDIUM_RISK":
        return FamilyRiskPolicy(
            family=family,
            risk_level=level,
            third_layer_enabled=True,
            aggressive_narrow=False,
            reason="semantic_ub_balanced",
        )
    return FamilyRiskPolicy(
        family=family,
        risk_level="LOW_RISK",
        third_layer_enabled=True,
        aggressive_narrow=True,
        reason="semantic_ub_aggressive",
    )
