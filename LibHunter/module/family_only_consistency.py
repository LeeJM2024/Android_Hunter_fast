from __future__ import annotations

import json
from typing import Dict, List, Tuple


def _family_name_from_lib(lib_path: str) -> str:
    if "/" in lib_path:
        return lib_path.split("/", 1)[0]
    return lib_path.split("_", 1)[0] if "_" in lib_path else lib_path


def _version_rates(perf_report: dict) -> Dict[str, Dict[str, float]]:
    out: Dict[str, Dict[str, float]] = {}
    traces = perf_report.get("version_traces", []) if isinstance(perf_report, dict) else []
    for trace in traces:
        if not isinstance(trace, dict):
            continue
        lib = str(trace.get("lib", "") or "")
        if not lib:
            continue
        family = str(trace.get("family", "") or _family_name_from_lib(lib))
        if not family:
            continue
        try:
            rate = float(trace.get("final_rate", 0.0) or 0.0)
        except Exception:
            rate = 0.0
        out.setdefault(family, {})[lib] = rate
    return out


def compare_family_only_consistency(
    baseline_perf_report: dict,
    family_only_perf_report: dict,
    similarity_tolerance: float = 1e-9,
) -> Dict[str, object]:
    baseline_family_metrics = baseline_perf_report.get("family_metrics", {}) if isinstance(baseline_perf_report, dict) else {}
    family_only_metrics = family_only_perf_report.get("family_metrics", {}) if isinstance(family_only_perf_report, dict) else {}

    surviving_families = sorted(family_only_metrics.keys())
    baseline_rates = _version_rates(baseline_perf_report)
    family_only_rates = _version_rates(family_only_perf_report)

    issues: List[str] = []
    checked = 0
    for family in surviving_families:
        checked += 1
        b_info = baseline_family_metrics.get(family)
        f_info = family_only_metrics.get(family)
        if not isinstance(b_info, dict):
            issues.append(f"{family}: missing in baseline family_metrics")
            continue
        if not isinstance(f_info, dict):
            issues.append(f"{family}: missing in family_only family_metrics")
            continue

        for field in ("status", "unique_version", "verification_complete"):
            if b_info.get(field) != f_info.get(field):
                issues.append(
                    f"{family}: field mismatch {field}: baseline={b_info.get(field)!r}, family_only={f_info.get(field)!r}"
                )

        b_amb = sorted(set(b_info.get("ambiguous_versions", []) or []))
        f_amb = sorted(set(f_info.get("ambiguous_versions", []) or []))
        if b_amb != f_amb:
            issues.append(f"{family}: ambiguous_versions mismatch")

        b_hits = sorted(set(b_info.get("hit_versions", []) or []))
        f_hits = sorted(set(f_info.get("hit_versions", []) or []))
        if b_hits != f_hits:
            issues.append(f"{family}: hit_versions mismatch")

        compare_versions = sorted(set(b_hits) | set(f_hits))
        b_rates = baseline_rates.get(family, {})
        f_rates = family_only_rates.get(family, {})
        for version in compare_versions:
            if version not in b_rates or version not in f_rates:
                issues.append(f"{family}: missing similarity trace for {version}")
                continue
            if abs(float(b_rates[version]) - float(f_rates[version])) > similarity_tolerance:
                issues.append(
                    f"{family}: similarity mismatch for {version}: "
                    f"baseline={b_rates[version]:.12f}, family_only={f_rates[version]:.12f}"
                )

    return {
        "ok": len(issues) == 0,
        "checked_surviving_families": checked,
        "surviving_families": surviving_families,
        "issues": issues,
    }


def assert_family_only_consistency(
    baseline_perf_report: dict,
    family_only_perf_report: dict,
    similarity_tolerance: float = 1e-9,
) -> None:
    result = compare_family_only_consistency(
        baseline_perf_report=baseline_perf_report,
        family_only_perf_report=family_only_perf_report,
        similarity_tolerance=similarity_tolerance,
    )
    if result.get("ok", False):
        return
    message = "family_only consistency check failed:\n" + "\n".join(result.get("issues", []))
    raise AssertionError(message)


def load_perf_report(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

