from __future__ import annotations

import json
import os
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Optional


def env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class PerfSession:
    apk_name: str
    output_dir: str
    enabled: bool = False
    started_at: float = field(default_factory=time.perf_counter)
    coarse_metrics: Dict[str, object] = field(default_factory=dict)
    scheduler_metrics: Dict[str, object] = field(default_factory=dict)
    family_metrics: Dict[str, object] = field(default_factory=dict)
    traces: List[dict] = field(default_factory=list)

    def add_trace(self, trace: Optional[dict]) -> None:
        if not trace:
            return
        self.traces.append(dict(trace))

    def set_coarse_metrics(self, metrics: Optional[dict]) -> None:
        if metrics:
            self.coarse_metrics = dict(metrics)

    def set_scheduler_metrics(self, metrics: Optional[dict]) -> None:
        if metrics:
            self.scheduler_metrics = dict(metrics)

    def set_family_metrics(self, metrics: Optional[dict]) -> None:
        if metrics:
            self.family_metrics = dict(metrics)

    def _aggregate(self, total_elapsed_ms: int) -> dict:
        decision_counter = Counter()
        early_stop_counter = Counter()
        phase_counter = Counter()

        stage_totals = Counter()
        executed_versions = 0
        full_detect_count = 0
        safe_pruned_versions = 0
        heuristic_ordered_versions = 0
        termination_reason_counter = Counter()
        ub_tightening_from_libloom = 0.0
        libloom_assisted_safe_prunes = 0
        libloom_candidate_classes_used = 0
        libloom_pkg_candidates_used_in_detect = 0
        libloom_ub_tightening_used = 0.0
        libloom_downstream_influence = False
        trace_family_only_strict = True
        trace_modes = Counter()
        second_layer_enabled = False
        shared_prematch_enabled = False
        shared_coarsematch_enabled = False
        family_shared_pre_hits = 0
        family_shared_coarse_hits = 0
        version_delta_only_count = 0
        safe_prune_coarse_block_upper_bound = 0
        shared_core_classes_count = 0
        delta_classes_count = 0
        delta_modules_count = 0
        third_layer_enabled = False
        sad_candidate_list_enabled = False
        safe_class_ub_enabled = False
        robust_replay_enabled = False
        third_layer_risk_gate_enabled = False
        candidate_classes_generated = 0
        heuristic_empty_candidate_classes = 0
        safe_empty_candidate_classes = 0
        ub_tightening_from_class = 0.0
        robust_replay_trigger_count = 0
        replay_reason_counter = Counter()
        third_layer_new_version_suspicions = 0
        replay_confirmed_count = 0
        replay_rejected_count = 0
        third_layer_suspected_families = set()
        third_layer_hard_family_only_enabled = False
        families_using_third_layer = set()
        families_skipped_by_hard_gate = set()
        low_risk_families = set()
        medium_risk_families = set()
        high_risk_families = set()
        families_fallback_to_second_layer = set()
        robust_pruned_families = set()

        hot_records = []
        for t in self.traces:
            executed_versions += 1
            decision = str(t.get("decision", "unknown"))
            decision_counter[decision] += 1
            phase_counter[str(t.get("phase", "unknown"))] += 1
            termination_reason_counter[decision] += 1

            if decision.startswith("safe_prune_"):
                safe_pruned_versions += 1
                if bool(t.get("libloom_assisted_safe_prune", False)):
                    libloom_assisted_safe_prunes += 1

            if int(t.get("heuristic_order_rank", 0) or 0) > 0:
                heuristic_ordered_versions += 1

            try:
                ub_tightening_from_libloom += float(t.get("ub_tightening_from_libloom", 0.0) or 0.0)
            except Exception:
                pass
            try:
                libloom_ub_tightening_used += float(t.get("libloom_ub_tightening_used", 0.0) or 0.0)
            except Exception:
                pass
            try:
                libloom_candidate_classes_used += int(t.get("libloom_candidate_classes_used", 0) or 0)
            except Exception:
                pass
            try:
                libloom_pkg_candidates_used_in_detect += int(t.get("libloom_pkg_candidates_used_in_detect", 0) or 0)
            except Exception:
                pass
            if bool(t.get("libloom_downstream_influence", False)):
                libloom_downstream_influence = True
            if not bool(t.get("libloom_family_only_strict", False)):
                trace_family_only_strict = False
            trace_modes[str(t.get("libloom_mode", "unknown"))] += 1
            second_layer_enabled = second_layer_enabled or bool(t.get("second_layer_enabled", False))
            shared_prematch_enabled = shared_prematch_enabled or bool(t.get("shared_prematch_enabled", False))
            shared_coarsematch_enabled = shared_coarsematch_enabled or bool(t.get("shared_coarsematch_enabled", False))
            try:
                family_shared_pre_hits += int(t.get("family_shared_pre_hits", 0) or 0)
                family_shared_coarse_hits += int(t.get("family_shared_coarse_hits", 0) or 0)
                version_delta_only_count += int(t.get("version_delta_only", False) or 0)
                safe_prune_coarse_block_upper_bound += int(t.get("safe_prune_coarse_block_upper_bound", 0) or 0)
                shared_core_classes_count += int(t.get("shared_core_classes_count", 0) or 0)
                delta_classes_count += int(t.get("delta_classes_count", 0) or 0)
                delta_modules_count += int(t.get("delta_modules_count", 0) or 0)
            except Exception:
                pass
            third_layer_enabled = third_layer_enabled or bool(t.get("third_layer_enabled", False))
            sad_candidate_list_enabled = sad_candidate_list_enabled or bool(t.get("sad_candidate_list_enabled", False))
            safe_class_ub_enabled = safe_class_ub_enabled or bool(t.get("safe_class_ub_enabled", False))
            robust_replay_enabled = robust_replay_enabled or bool(t.get("robust_replay_enabled", False))
            third_layer_risk_gate_enabled = third_layer_risk_gate_enabled or bool(
                t.get("third_layer_risk_gate_enabled", False)
            )
            try:
                candidate_classes_generated += int(t.get("candidate_classes_generated", 0) or 0)
                heuristic_empty_candidate_classes += int(t.get("heuristic_empty_candidate_classes", 0) or 0)
                safe_empty_candidate_classes += int(t.get("safe_empty_candidate_classes", 0) or 0)
                ub_tightening_from_class += float(t.get("ub_tightening_from_class", 0.0) or 0.0)
                robust_replay_trigger_count += int(t.get("robust_replay_triggered", 0) or 0)
            except Exception:
                pass
            replay_reason = str(t.get("robust_replay_reason", "") or "").strip()
            if replay_reason:
                replay_reason_counter[replay_reason] += 1
            if bool(t.get("third_layer_suspected", False)):
                third_layer_new_version_suspicions += 1
                fam_name = str(t.get("family", "") or "")
                if fam_name:
                    third_layer_suspected_families.add(fam_name)
            if bool(t.get("third_layer_family_gate_enabled", False)):
                fam_name = str(t.get("family", "") or "")
                if fam_name:
                    families_using_third_layer.add(fam_name)
            if bool(t.get("third_layer_hard_family_only_enabled", False)):
                third_layer_hard_family_only_enabled = True
            if bool(t.get("replay_confirmed", False)):
                replay_confirmed_count += 1
            if bool(t.get("replay_rejected", False)):
                replay_rejected_count += 1

            stage_ms = t.get("stage_ms", {}) or {}
            for k, v in stage_ms.items():
                try:
                    stage_totals[k] += float(v)
                except Exception:
                    continue

            if "fine_match_ms" in stage_ms:
                full_detect_count += 1

            reason = t.get("early_stop_reason")
            if reason:
                early_stop_counter[str(reason)] += 1

            hot_records.append(
                {
                    "lib": t.get("lib"),
                    "phase": t.get("phase"),
                    "decision": decision,
                    "total_ms": float(t.get("total_ms", 0.0) or 0.0),
                    "pre_match_rate": float(t.get("pre_match_rate", 0.0) or 0.0),
                    "coarse_match_rate": float(t.get("coarse_match_rate", 0.0) or 0.0),
                    "final_rate": float(t.get("final_rate", 0.0) or 0.0),
                }
            )

        hot_records.sort(key=lambda x: x["total_ms"], reverse=True)

        ambiguous_families = []
        ambiguous_versions = []
        family_verified = 0
        family_total = 0
        unresolved_versions = 0
        if isinstance(self.family_metrics, dict):
            for family, info in self.family_metrics.items():
                if not isinstance(info, dict):
                    continue
                family_total += 1
                if bool(info.get("verification_complete", False)):
                    family_verified += 1
                unresolved_versions += len(info.get("unresolved_versions", []) or [])
                if str(info.get("status", "")) == "ambiguous":
                    ambiguous_families.append(family)
                    ambiguous_versions.extend(info.get("ambiguous_versions", []) or [])

        libloom_bridge = self.coarse_metrics.get("libloom_bridge", {}) if isinstance(self.coarse_metrics, dict) else {}
        libloom_profile_cache_hit = int(
            bool(libloom_bridge.get("index_cache_hit", False))
            and bool(libloom_bridge.get("apk_profile_cache_hit", False))
        )
        libloom_profile_cache_miss = int(
            bool(libloom_bridge.get("index_cache_miss", False))
            or bool(libloom_bridge.get("apk_profile_cache_miss", False))
        )
        full_detect_reduction_after_libloom = max(0, executed_versions - full_detect_count)
        libloom_mode = str(self.coarse_metrics.get("libloom_mode", "")) if isinstance(self.coarse_metrics, dict) else ""
        if not libloom_mode:
            libloom_mode = max(trace_modes.items(), key=lambda kv: kv[1])[0] if trace_modes else "off"
        family_only_strict = bool(
            libloom_mode == "family_only"
            and not libloom_downstream_influence
            and int(libloom_candidate_classes_used) == 0
            and int(libloom_pkg_candidates_used_in_detect) == 0
            and float(libloom_ub_tightening_used) == 0.0
            and trace_family_only_strict
        )

        # Prefer scheduler-level second-layer aggregates when available.
        if isinstance(self.scheduler_metrics, dict):
            second_layer_enabled = second_layer_enabled or bool(self.scheduler_metrics.get("second_layer_enabled", False))
            shared_prematch_enabled = shared_prematch_enabled or bool(self.scheduler_metrics.get("shared_prematch_enabled", False))
            shared_coarsematch_enabled = shared_coarsematch_enabled or bool(self.scheduler_metrics.get("shared_coarsematch_enabled", False))
            family_shared_pre_hits = int(self.scheduler_metrics.get("family_shared_pre_hits", family_shared_pre_hits))
            family_shared_coarse_hits = int(self.scheduler_metrics.get("family_shared_coarse_hits", family_shared_coarse_hits))
            version_delta_only_count = int(self.scheduler_metrics.get("version_delta_only_count", version_delta_only_count))
            safe_prune_coarse_block_upper_bound = int(
                self.scheduler_metrics.get("safe_prune_coarse_block_upper_bound", safe_prune_coarse_block_upper_bound)
            )
            shared_core_classes_count = int(self.scheduler_metrics.get("shared_core_classes_count", shared_core_classes_count))
            delta_classes_count = int(self.scheduler_metrics.get("delta_classes_count", delta_classes_count))
            delta_modules_count = int(self.scheduler_metrics.get("delta_modules_count", delta_modules_count))
            third_layer_hard_family_only_enabled = third_layer_hard_family_only_enabled or bool(
                self.scheduler_metrics.get("third_layer_hard_family_only_enabled", False)
            )
            for fam in (self.scheduler_metrics.get("families_using_third_layer", []) or []):
                families_using_third_layer.add(str(fam))
            for fam in (self.scheduler_metrics.get("families_skipped_by_hard_gate", []) or []):
                families_skipped_by_hard_gate.add(str(fam))
            for fam in (self.scheduler_metrics.get("low_risk_families", []) or []):
                low_risk_families.add(str(fam))
            for fam in (self.scheduler_metrics.get("medium_risk_families", []) or []):
                medium_risk_families.add(str(fam))
            for fam in (self.scheduler_metrics.get("high_risk_families", []) or []):
                high_risk_families.add(str(fam))
            for fam in (self.scheduler_metrics.get("families_fallback_to_second_layer", []) or []):
                families_fallback_to_second_layer.add(str(fam))
            for fam in (self.scheduler_metrics.get("robust_pruned_families", []) or []):
                robust_pruned_families.add(str(fam))

        return {
            "apk_name": self.apk_name,
            "total_elapsed_ms": int(total_elapsed_ms),
            "coarse_metrics": self.coarse_metrics,
            "scheduler_metrics": self.scheduler_metrics,
            "family_metrics": self.family_metrics,
            "executed_versions": executed_versions,
            "safe_pruned_versions": safe_pruned_versions,
            "heuristic_ordered_versions": heuristic_ordered_versions,
            "full_detect_count": full_detect_count,
            "decision_counts": dict(decision_counter),
            "phase_counts": dict(phase_counter),
            "termination_reason_counts": dict(termination_reason_counter),
            "early_stop_counts": dict(early_stop_counter),
            "family_local_verified_versions": int(self.scheduler_metrics.get("family_local_verified_versions", 0)),
            "family_local_total_versions": int(self.scheduler_metrics.get("family_local_total_versions", 0)),
            "family_verification_complete_ratio": (
                float(family_verified / family_total) if family_total > 0 else 1.0
            ),
            "family_unresolved_versions": int(unresolved_versions),
            "ambiguous_families": sorted(ambiguous_families),
            "ambiguous_versions": sorted(set(ambiguous_versions)),
            "libloom_profile_cache_hit": libloom_profile_cache_hit,
            "libloom_profile_cache_miss": libloom_profile_cache_miss,
            "libloom_family_hits": int(self.coarse_metrics.get("libloom_family_hits", 0) if isinstance(self.coarse_metrics, dict) else 0),
            "libloom_pkg_candidates": int(self.coarse_metrics.get("libloom_pkg_candidates", 0) if isinstance(self.coarse_metrics, dict) else 0),
            "libloom_class_candidates": int(self.coarse_metrics.get("libloom_class_candidates", 0) if isinstance(self.coarse_metrics, dict) else 0),
            "libloom_mode": libloom_mode,
            "libloom_downstream_influence": bool(libloom_downstream_influence),
            "libloom_candidate_classes_used": int(libloom_candidate_classes_used),
            "libloom_pkg_candidates_used_in_detect": int(libloom_pkg_candidates_used_in_detect),
            "libloom_ub_tightening_used": round(float(libloom_ub_tightening_used), 3),
            "libloom_family_only_strict": family_only_strict,
            "ub_tightening_from_libloom": round(float(ub_tightening_from_libloom), 3),
            "libloom_assisted_safe_prunes": int(libloom_assisted_safe_prunes),
            "full_detect_reduction_after_libloom": int(full_detect_reduction_after_libloom),
            "stage1_default_mode_used": bool(self.coarse_metrics.get("stage1_default_mode_used", False) if isinstance(self.coarse_metrics, dict) else False),
            "second_layer_family_shared_cache_hit": int(self.coarse_metrics.get("second_layer_family_shared_cache_hit", 0) if isinstance(self.coarse_metrics, dict) else 0),
            "second_layer_family_shared_cache_miss": int(self.coarse_metrics.get("second_layer_family_shared_cache_miss", 0) if isinstance(self.coarse_metrics, dict) else 0),
            "second_layer_version_static_cache_hit": int(self.coarse_metrics.get("second_layer_version_static_cache_hit", 0) if isinstance(self.coarse_metrics, dict) else 0),
            "second_layer_version_static_cache_miss": int(self.coarse_metrics.get("second_layer_version_static_cache_miss", 0) if isinstance(self.coarse_metrics, dict) else 0),
            "second_layer_pre_template_cache_hit": int(self.coarse_metrics.get("second_layer_pre_template_cache_hit", 0) if isinstance(self.coarse_metrics, dict) else 0),
            "second_layer_pre_template_cache_miss": int(self.coarse_metrics.get("second_layer_pre_template_cache_miss", 0) if isinstance(self.coarse_metrics, dict) else 0),
            "second_layer_coarse_template_cache_hit": int(self.coarse_metrics.get("second_layer_coarse_template_cache_hit", 0) if isinstance(self.coarse_metrics, dict) else 0),
            "second_layer_coarse_template_cache_miss": int(self.coarse_metrics.get("second_layer_coarse_template_cache_miss", 0) if isinstance(self.coarse_metrics, dict) else 0),
            "second_layer_ub_static_cache_hit": int(self.coarse_metrics.get("second_layer_ub_static_cache_hit", 0) if isinstance(self.coarse_metrics, dict) else 0),
            "second_layer_ub_static_cache_miss": int(self.coarse_metrics.get("second_layer_ub_static_cache_miss", 0) if isinstance(self.coarse_metrics, dict) else 0),
            "second_layer_cache_load_elapsed_ms": int(self.coarse_metrics.get("second_layer_cache_load_elapsed_ms", 0) if isinstance(self.coarse_metrics, dict) else 0),
            "second_layer_cache_rebuild_count": int(self.coarse_metrics.get("second_layer_cache_rebuild_count", 0) if isinstance(self.coarse_metrics, dict) else 0),
            "second_layer_enabled": bool(second_layer_enabled),
            "shared_prematch_enabled": bool(shared_prematch_enabled),
            "shared_coarsematch_enabled": bool(shared_coarsematch_enabled),
            "family_shared_pre_hits": int(family_shared_pre_hits),
            "family_shared_coarse_hits": int(family_shared_coarse_hits),
            "version_delta_only_count": int(version_delta_only_count),
            "safe_prune_coarse_block_upper_bound": int(safe_prune_coarse_block_upper_bound),
            "shared_core_classes_count": int(shared_core_classes_count),
            "delta_classes_count": int(delta_classes_count),
            "delta_modules_count": int(delta_modules_count),
            "third_layer_enabled": bool(third_layer_enabled),
            "sad_candidate_list_enabled": bool(sad_candidate_list_enabled),
            "safe_class_ub_enabled": bool(safe_class_ub_enabled),
            "robust_replay_enabled": bool(robust_replay_enabled),
            "third_layer_risk_gate_enabled": bool(third_layer_risk_gate_enabled),
            "third_layer_hard_family_only_enabled": bool(third_layer_hard_family_only_enabled),
            "families_using_third_layer": sorted(families_using_third_layer),
            "families_skipped_by_hard_gate": sorted(families_skipped_by_hard_gate),
            "low_risk_families": sorted(low_risk_families),
            "medium_risk_families": sorted(medium_risk_families),
            "high_risk_families": sorted(high_risk_families),
            "families_fallback_to_second_layer": sorted(families_fallback_to_second_layer),
            "robust_pruned_families": sorted(robust_pruned_families),
            "candidate_classes_generated": int(candidate_classes_generated),
            "heuristic_empty_candidate_classes": int(heuristic_empty_candidate_classes),
            "safe_empty_candidate_classes": int(safe_empty_candidate_classes),
            "ub_tightening_from_class": round(float(ub_tightening_from_class), 3),
            "robust_replay_trigger_count": int(robust_replay_trigger_count),
            "replay_trigger_count": int(robust_replay_trigger_count),
            "replay_reason_breakdown": dict(replay_reason_counter),
            "third_layer_new_family_suspicions": int(len(third_layer_suspected_families)),
            "third_layer_new_version_suspicions": int(third_layer_new_version_suspicions),
            "replay_confirmed_count": int(replay_confirmed_count),
            "replay_rejected_count": int(replay_rejected_count),
            "stage_totals_ms": {k: round(v, 3) for k, v in stage_totals.items()},
            "top_hot_versions": hot_records[:20],
            "version_traces": self.traces,
        }

    def finish(self) -> Optional[str]:
        if not self.enabled:
            return None

        total_elapsed_ms = int((time.perf_counter() - self.started_at) * 1000)
        report = self._aggregate(total_elapsed_ms)

        os.makedirs(self.output_dir, exist_ok=True)
        filename = f"{self.apk_name}.perf.json"
        path = os.path.join(self.output_dir, filename)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
        return path
