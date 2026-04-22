from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set

from libloom_mode import is_assist_detect_mode


@dataclass
class ApkClassCandidateIndex:
    interface_by_desc: Dict[str, List[str]]
    normal_by_desc: Dict[str, List[str]]
    interface_descs: List[str]
    normal_descs: List[str]
    libloom_by_lib_class: Dict[str, List[str]] = field(default_factory=dict)
    package_to_classes: Dict[str, List[str]] = field(default_factory=dict)


@dataclass
class FamilyCandidateGraph:
    family: str
    version_order: List[str] = field(default_factory=list)
    version_classes: Dict[str, List[str]] = field(default_factory=dict)
    version_modules: Dict[str, List[str]] = field(default_factory=dict)
    node_class_name: Dict[str, str] = field(default_factory=dict)
    raw_candidates_by_node: Dict[str, List[str]] = field(default_factory=dict)
    ranked_candidates_by_node: Dict[str, List[str]] = field(default_factory=dict)
    strict_desc_candidates_by_node: Dict[str, List[str]] = field(default_factory=dict)
    strict_desc_count_by_node: Dict[str, int] = field(default_factory=dict)
    heuristic_empty_nodes: Set[str] = field(default_factory=set)
    safe_empty_nodes: Set[str] = field(default_factory=set)
    candidate_classes_generated: int = 0


@dataclass
class ThirdLayerVersionView:
    family: str
    version: str
    raw_candidates_by_lib_class: Dict[str, List[str]] = field(default_factory=dict)
    ranked_candidates_by_lib_class: Dict[str, List[str]] = field(default_factory=dict)
    strict_desc_candidates_by_lib_class: Dict[str, List[str]] = field(default_factory=dict)
    strict_desc_count_by_lib_class: Dict[str, int] = field(default_factory=dict)
    heuristic_empty_candidate_classes: Set[str] = field(default_factory=set)
    safe_empty_candidate_classes: Set[str] = field(default_factory=set)
    candidate_classes_generated: int = 0


def build_apk_class_candidate_index(
    apk_obj,
    libloom_candidate_classes: Optional[Dict[str, Sequence[str]]] = None,
) -> ApkClassCandidateIndex:
    allow_libloom_candidates = is_assist_detect_mode()
    cached = getattr(apk_obj, "_candidate_index_cache", None)
    if isinstance(cached, ApkClassCandidateIndex):
        if allow_libloom_candidates and libloom_candidate_classes:
            classes_dict = getattr(apk_obj, "classes_dict", {}) or {}
            attach_libloom_candidate_classes(cached, libloom_candidate_classes, classes_dict)
        return cached

    classes_dict = getattr(apk_obj, "classes_dict", {})
    if not isinstance(classes_dict, dict):
        classes_dict = {}

    interface_by_desc: Dict[str, List[str]] = {}
    normal_by_desc: Dict[str, List[str]] = {}
    package_to_classes: Dict[str, List[str]] = defaultdict(list)

    for class_name, class_info in classes_dict.items():
        package = ".".join(str(class_name).split(".")[:-1]) if "." in str(class_name) else str(class_name)
        package_to_classes[package].append(class_name)
        if not isinstance(class_info, (list, tuple)):
            continue
        if len(class_info) == 2:
            desc = str(class_info[1]) if len(class_info) > 1 else ""
            interface_by_desc.setdefault(desc, []).append(class_name)
        elif len(class_info) > 6:
            desc = str(class_info[6])
            normal_by_desc.setdefault(desc, []).append(class_name)

    index = ApkClassCandidateIndex(
        interface_by_desc=interface_by_desc,
        normal_by_desc=normal_by_desc,
        interface_descs=sorted(interface_by_desc.keys()),
        normal_descs=sorted(normal_by_desc.keys()),
        libloom_by_lib_class={},
        package_to_classes={k: list(v) for k, v in package_to_classes.items()},
    )
    if allow_libloom_candidates and libloom_candidate_classes:
        attach_libloom_candidate_classes(index, libloom_candidate_classes, classes_dict)
    setattr(apk_obj, "_candidate_index_cache", index)
    return index


def candidate_classes_for_pattern(index: ApkClassCandidateIndex, pattern, interface_mode: bool) -> List[str]:
    by_desc = index.interface_by_desc if interface_mode else index.normal_by_desc
    descs = index.interface_descs if interface_mode else index.normal_descs

    if pattern is None:
        out: List[str] = []
        for desc in descs:
            out.extend(by_desc.get(desc, []))
        return out

    out: List[str] = []
    for desc in descs:
        try:
            if not pattern.match(desc):
                continue
        except Exception:
            continue
        out.extend(by_desc.get(desc, []))
    return out


def all_candidate_classes(index: ApkClassCandidateIndex, interface_mode: bool) -> List[str]:
    by_desc = index.interface_by_desc if interface_mode else index.normal_by_desc
    descs = index.interface_descs if interface_mode else index.normal_descs
    out: List[str] = []
    for desc in descs:
        out.extend(by_desc.get(desc, []))
    return out


def attach_libloom_candidate_classes(
    index: ApkClassCandidateIndex,
    libloom_candidate_classes: Dict[str, Sequence[str]],
    apk_classes_dict: Dict[str, object],
) -> None:
    if not is_assist_detect_mode():
        index.libloom_by_lib_class = {}
        return
    out: Dict[str, List[str]] = {}
    if not isinstance(libloom_candidate_classes, dict):
        index.libloom_by_lib_class = out
        return

    apk_class_set = set(apk_classes_dict.keys())
    for lib_class, candidates in libloom_candidate_classes.items():
        if not isinstance(candidates, (list, tuple)):
            continue
        seen = set()
        normalized: List[str] = []
        for c in candidates:
            c_str = str(c)
            if c_str in seen:
                continue
            if c_str not in apk_class_set:
                continue
            seen.add(c_str)
            normalized.append(c_str)
        if normalized:
            out[str(lib_class)] = normalized
    index.libloom_by_lib_class = out


def candidate_classes_for_lib_class(index: ApkClassCandidateIndex, lib_class_name: str) -> List[str]:
    if not lib_class_name:
        return []
    return list(index.libloom_by_lib_class.get(lib_class_name, []))


def merge_candidates(*candidate_sets: Sequence[str]) -> List[str]:
    seen = set()
    out: List[str] = []
    for candidates in candidate_sets:
        for c in candidates:
            if c in seen:
                continue
            seen.add(c)
            out.append(c)
    return out


def _class_module_key(class_name: str) -> str:
    tokens = [t for t in str(class_name or "").split(".") if t]
    if len(tokens) <= 1:
        return str(class_name or "")
    return ".".join(tokens[:-1])


def _score_candidate(
    lib_class_name: str,
    lib_class_info,
    apk_class_name: str,
    apk_class_info,
    module_hint: str,
) -> float:
    score = 0.0
    if apk_class_name == lib_class_name:
        score += 1000.0

    lib_method_count = 0
    lib_field_count = 0
    if isinstance(lib_class_info, (list, tuple)):
        if len(lib_class_info) == 2:
            lib_method_count = len(lib_class_info[0]) if isinstance(lib_class_info[0], (list, tuple)) else 0
        elif len(lib_class_info) > 4 and isinstance(lib_class_info[4], dict):
            lib_method_count = len(lib_class_info[4])
            lib_field_count = len(lib_class_info[6]) if len(lib_class_info) > 6 and isinstance(lib_class_info[6], (list, tuple)) else 0

    apk_method_count = 0
    apk_field_count = 0
    if isinstance(apk_class_info, (list, tuple)):
        if len(apk_class_info) == 2:
            apk_method_count = len(apk_class_info[0]) if isinstance(apk_class_info[0], (list, tuple)) else 0
        elif len(apk_class_info) > 3 and isinstance(apk_class_info[3], dict):
            apk_method_count = len(apk_class_info[3])
            apk_field_count = len(apk_class_info[5]) if len(apk_class_info) > 5 and isinstance(apk_class_info[5], (list, tuple)) else 0

    score -= abs(apk_method_count - lib_method_count)
    score -= abs(apk_field_count - lib_field_count) * 0.5

    lib_short = str(lib_class_name).split(".")[-1]
    apk_short = str(apk_class_name).split(".")[-1]
    if lib_short == apk_short:
        score += 80.0
    elif lib_short and apk_short and (lib_short in apk_short or apk_short in lib_short):
        score += 20.0

    if module_hint:
        apk_tokens = [t for t in str(apk_class_name).split(".") if t]
        lib_tokens = [t for t in str(module_hint).split(".") if t]
        if apk_tokens and lib_tokens and apk_tokens[-2:-1] == lib_tokens[-1:]:
            score += 15.0

    return score


def _lib_class_digest(lib_class_info) -> str:
    if not isinstance(lib_class_info, (list, tuple)):
        return hashlib.sha1(str(lib_class_info).encode("utf-8")).hexdigest()
    if len(lib_class_info) == 2:
        payload = {
            "kind": "interface",
            "methods": tuple(sorted(str(x) for x in (lib_class_info[0] or []))),
            "desc": str(lib_class_info[1] if len(lib_class_info) > 1 else ""),
        }
    else:
        method_dict = lib_class_info[4] if len(lib_class_info) > 4 and isinstance(lib_class_info[4], dict) else {}
        method_sig = []
        for m_name, m_info in method_dict.items():
            opcodes = m_info[1] if len(m_info) > 1 and isinstance(m_info[1], (list, tuple)) else []
            strs = m_info[2] if len(m_info) > 2 and isinstance(m_info[2], (list, tuple)) else []
            method_sig.append(
                (
                    str(m_name),
                    int(m_info[3]) if len(m_info) > 3 else 0,
                    hashlib.sha1("|".join(str(x) for x in opcodes).encode("utf-8")).hexdigest(),
                    hashlib.sha1("|".join(str(x) for x in strs).encode("utf-8")).hexdigest(),
                    str(m_info[4]) if len(m_info) > 4 else "",
                )
            )
        payload = {
            "kind": "concrete",
            "class_weight": int(lib_class_info[2]) if len(lib_class_info) > 2 else 0,
            "methods": tuple(sorted(method_sig)),
            "class_patterns": tuple(sorted(str(x) for x in (lib_class_info[5] if len(lib_class_info) > 5 else []))),
            "field_sigs": tuple(sorted(str(x) for x in (lib_class_info[6] if len(lib_class_info) > 6 else []))),
            "desc": str(lib_class_info[7]) if len(lib_class_info) > 7 else "",
        }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()


def _score_and_rank_candidates(
    *,
    raw: List[str],
    lib_class_name: str,
    lib_class_info,
    apk_classes_dict: Dict[str, object],
    module_key: str,
    max_ranked_per_class: int,
) -> List[str]:
    scored = []
    for apk_class_name in raw:
        apk_class_info = apk_classes_dict.get(apk_class_name)
        if apk_class_info is None:
            continue
        score = _score_candidate(
            lib_class_name=lib_class_name,
            lib_class_info=lib_class_info,
            apk_class_name=apk_class_name,
            apk_class_info=apk_class_info,
            module_hint=module_key,
        )
        scored.append((score, apk_class_name))
    scored.sort(key=lambda x: (-x[0], x[1]))
    ranked = [name for _, name in scored[:max_ranked_per_class]]
    if not ranked:
        ranked = list(raw[:max_ranked_per_class])
    return ranked


def build_family_candidate_graph(
    index: ApkClassCandidateIndex,
    apk_obj,
    family: str,
    version_to_lib_obj: Dict[str, object],
    version_order: Sequence[str],
    *,
    enable_candidate_list: bool,
    enable_functional_module: bool,
    max_ranked_per_class: int = 24,
    max_raw_per_class: int = 128,
) -> FamilyCandidateGraph:
    graph = FamilyCandidateGraph(family=str(family), version_order=list(version_order or []))
    if not enable_candidate_list:
        return graph

    apk_classes_dict = getattr(apk_obj, "classes_dict", {}) or {}
    node_lib_class_name: Dict[str, str] = {}
    node_lib_class_info: Dict[str, object] = {}
    node_module_map: Dict[str, str] = {}

    for version in graph.version_order:
        lib_obj = version_to_lib_obj.get(version)
        if lib_obj is None:
            continue
        lib_classes_dict = getattr(lib_obj, "classes_dict", {}) or {}
        lib_second = getattr(lib_obj, "second_layer_summary", {}) or {}
        class_modules = dict(lib_second.get("class_modules", {}) or {})
        v_classes: List[str] = []
        v_modules: Set[str] = set()
        for lib_class_name, lib_class_info in lib_classes_dict.items():
            class_digest = _lib_class_digest(lib_class_info)
            node_key = f"{lib_class_name}#{class_digest}"
            if node_key not in node_lib_class_name:
                module_key = class_modules.get(lib_class_name, _class_module_key(lib_class_name))
                node_lib_class_name[node_key] = lib_class_name
                node_lib_class_info[node_key] = lib_class_info
                node_module_map[node_key] = module_key
            v_classes.append(lib_class_name)
            v_modules.add(node_module_map[node_key])
        graph.version_classes[version] = sorted(set(v_classes))
        graph.version_modules[version] = sorted(v_modules)

    for node_key, lib_class_info in node_lib_class_info.items():
        lib_class_name = node_lib_class_name[node_key]
        module_key = node_module_map[node_key]
        interface_mode = bool(isinstance(lib_class_info, (list, tuple)) and len(lib_class_info) == 2)
        pattern = lib_class_info[1] if interface_mode and len(lib_class_info) > 1 else (
            lib_class_info[7] if (not interface_mode and len(lib_class_info) > 7) else None
        )
        desc_candidates = candidate_classes_for_pattern(index, pattern, interface_mode=interface_mode)
        libloom_candidates = candidate_classes_for_lib_class(index, lib_class_name)
        raw = merge_candidates(desc_candidates, libloom_candidates)
        if len(raw) > max_raw_per_class:
            sampled: List[str] = []
            if lib_class_name in raw:
                sampled.append(lib_class_name)
            for head in (desc_candidates[:32], libloom_candidates[:32]):
                for c in head:
                    if c not in sampled:
                        sampled.append(c)
                    if len(sampled) >= max_raw_per_class:
                        break
                if len(sampled) >= max_raw_per_class:
                    break
            if len(sampled) < max_raw_per_class:
                for c in raw:
                    if c not in sampled:
                        sampled.append(c)
                    if len(sampled) >= max_raw_per_class:
                        break
            raw = sampled

        ranked = _score_and_rank_candidates(
            raw=raw,
            lib_class_name=lib_class_name,
            lib_class_info=lib_class_info,
            apk_classes_dict=apk_classes_dict,
            module_key=module_key,
            max_ranked_per_class=max_ranked_per_class,
        )

        graph.raw_candidates_by_node[node_key] = list(raw)
        graph.ranked_candidates_by_node[node_key] = list(ranked)
        graph.strict_desc_candidates_by_node[node_key] = list(desc_candidates[:max_raw_per_class])
        graph.strict_desc_count_by_node[node_key] = int(len(desc_candidates))
        graph.candidate_classes_generated += int(len(raw))
        if not raw:
            graph.heuristic_empty_nodes.add(node_key)
        if len(desc_candidates) == 0:
            graph.safe_empty_nodes.add(node_key)
    graph.node_class_name = node_lib_class_name
    return graph


def build_version_candidate_view(
    graph: Optional[FamilyCandidateGraph],
    lib_obj,
    version_rel_path: str,
) -> ThirdLayerVersionView:
    view = ThirdLayerVersionView(family=str(getattr(graph, "family", "") if graph else ""), version=str(version_rel_path or ""))
    if graph is None:
        return view

    lib_classes_dict = getattr(lib_obj, "classes_dict", {}) or {}
    lib_second = getattr(lib_obj, "second_layer_summary", {}) or {}
    class_modules = dict(lib_second.get("class_modules", {}) or {})

    candidate_generated = 0
    for lib_class_name, lib_class_info in lib_classes_dict.items():
        class_digest = _lib_class_digest(lib_class_info)
        node_key = f"{lib_class_name}#{class_digest}"
        raw = list(graph.raw_candidates_by_node.get(node_key, []))
        ranked = list(graph.ranked_candidates_by_node.get(node_key, []))
        strict_desc = list(graph.strict_desc_candidates_by_node.get(node_key, []))
        strict_desc_count = int(graph.strict_desc_count_by_node.get(node_key, len(strict_desc)))
        module_key = class_modules.get(lib_class_name, "")

        view.raw_candidates_by_lib_class[lib_class_name] = raw
        view.ranked_candidates_by_lib_class[lib_class_name] = ranked
        view.strict_desc_candidates_by_lib_class[lib_class_name] = strict_desc
        view.strict_desc_count_by_lib_class[lib_class_name] = strict_desc_count
        candidate_generated += len(raw)

        if node_key in graph.heuristic_empty_nodes:
            view.heuristic_empty_candidate_classes.add(lib_class_name)
        if node_key in graph.safe_empty_nodes:
            view.safe_empty_candidate_classes.add(lib_class_name)

    view.candidate_classes_generated = int(candidate_generated)
    return view
