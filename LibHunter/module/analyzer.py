# 执行分析的核心过程
import datetime
import copy
import logging
import os
import pickle
import random
import re
import signal
import shutil
import sys
import time
import traceback
import hashlib
import json
from collections import Counter
from multiprocessing import Pool
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

import Levenshtein
try:
    import networkx as nx
except Exception:  # pragma: no cover - optional dependency
    nx = None
from tqdm import tqdm

from apk import APK_PICKLE_SCHEMA_VERSION, APK_THIRD_LAYER_SCHEMA_VERSION, Apk
from candidate_index import (all_candidate_classes, build_apk_class_candidate_index,
                             candidate_classes_for_lib_class,
                             candidate_classes_for_pattern)
from coarse_filter import CoarseFilterConfig, CoarseFilterEngine, build_lib_groups
from detect_scheduler import (build_family_verification_plan,
                              build_family_risk_policy,
                              classify_ambiguity_by_family,
                              summarize_family_verification)
from lh_config import (class_similar, lib_similar, max_thread_num, method_similar, pickle_dir,
                    setup_logger)
from lib import LIB_PICKLE_SCHEMA_VERSION, LIB_THIRD_LAYER_SCHEMA_VERSION, ThirdLib
from libloom_bridge import LibloomBridge
from libloom_mode import get_libloom_mode, is_assist_detect_mode, is_family_only_mode
from perf import PerfSession, env_bool
from safe_bounds import (build_bound_state, is_safe_prunable,
                         build_class_upper_bounds, sum_upper_bounds,
                         read_static_block_upper_bound,
                         tighten_upper_bound_with_libloom)
from third_layer_risk import assess_family_risk
from tpl_cache_manager import (build_prewarm_manifest, coarse_index_dir,
                               libloom_index_dir, load_prewarm_manifest,
                               runtime_second_layer_status,
                               runtime_prewarm_status,
                               second_layer_config_hash,
                               second_layer_family_cache_path,
                               second_layer_layer_dirs,
                               second_layer_cache_root_dir,
                               ensure_second_layer_layer_dirs,
                               SECOND_LAYER_STATIC_SCHEMA_VERSION,
                               SECOND_LAYER_STATIC_ALGO_VERSION,
                               should_eager_prewarm_runtime,
                               write_prewarm_manifest)
abstract_method_weight =3


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except Exception:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, str(default)))
    except Exception:
        return default


LAYERED_DETECT_ENABLED = True
FAST_STAGE_ENABLED = True
PERF_ENABLED = False
SAFE_PRUNING_MODE = True
CANDIDATE_INDEX_ENABLED = True
LIBLOOM_MODE = "off"
LIBLOOM_ASSIST_DETECT = False
LIBLOOM_FAMILY_ONLY = False
LIBLOOM_ALLOW_UNSAFE_UB_TIGHTEN = False
LIBLOOM_NARROW_ENABLE = False

SECOND_LAYER_ENABLE = True
SECOND_LAYER_TRACE_ENABLE = False
SHARED_PREMATCH_ENABLE = True
SHARED_COARSEMATCH_ENABLE = True

THIRD_LAYER_ENABLE = True
SAD_CANDIDATE_LIST_ENABLE = False
SAFE_CLASS_UB_ENABLE = False
ROBUST_REPLAY_ENABLE = False
THIRD_LAYER_RISK_GATE_ENABLE = False
THIRD_LAYER_TRACE_ENABLE = False
THIRD_LAYER_HARD_FAMILY_ONLY = False
THIRD_LAYER_SEMANTIC_UB_ENABLE = True
THIRD_LAYER_SEMANTIC_UB_SLACK_LOW = 0.10
THIRD_LAYER_SEMANTIC_UB_SLACK_MEDIUM = 0.15
THIRD_LAYER_SEMANTIC_UB_SLACK_HIGH = 0.22
THIRD_LAYER_SEMANTIC_UB_MIN_KEEP_PER_FAMILY = 3

ANCHOR_MAX_CLASSES = 12
ANCHOR_TARGET_COVERAGE = 0.55
ANCHOR_MIN_HITS = 1
FAST_MIN_COARSE_ROBUST = 0.12
COARSE_MAX_APK_CLASS_CANDIDATES = 18


def _refresh_runtime_switches_from_env() -> None:
    """
    Refresh runtime switches from current process environment.

    Reason:
    analyzer is often imported once and reused by outer Python process.
    Without refresh, stage toggles (stage0/1/2/3) may stay frozen at first import.
    """
    global LAYERED_DETECT_ENABLED, FAST_STAGE_ENABLED
    global PERF_ENABLED, SAFE_PRUNING_MODE, CANDIDATE_INDEX_ENABLED
    global LIBLOOM_MODE, LIBLOOM_ASSIST_DETECT, LIBLOOM_FAMILY_ONLY
    global LIBLOOM_ALLOW_UNSAFE_UB_TIGHTEN, LIBLOOM_NARROW_ENABLE
    global SECOND_LAYER_ENABLE, SECOND_LAYER_TRACE_ENABLE
    global SHARED_PREMATCH_ENABLE, SHARED_COARSEMATCH_ENABLE
    global THIRD_LAYER_ENABLE, SAD_CANDIDATE_LIST_ENABLE
    global SAFE_CLASS_UB_ENABLE, ROBUST_REPLAY_ENABLE
    global THIRD_LAYER_RISK_GATE_ENABLE, THIRD_LAYER_TRACE_ENABLE, THIRD_LAYER_HARD_FAMILY_ONLY
    global THIRD_LAYER_SEMANTIC_UB_ENABLE
    global THIRD_LAYER_SEMANTIC_UB_SLACK_LOW, THIRD_LAYER_SEMANTIC_UB_SLACK_MEDIUM
    global THIRD_LAYER_SEMANTIC_UB_SLACK_HIGH, THIRD_LAYER_SEMANTIC_UB_MIN_KEEP_PER_FAMILY
    global ANCHOR_MAX_CLASSES, ANCHOR_TARGET_COVERAGE, ANCHOR_MIN_HITS
    global FAST_MIN_COARSE_ROBUST, COARSE_MAX_APK_CLASS_CANDIDATES

    LAYERED_DETECT_ENABLED = env_bool("LH_LAYERED_DETECT_ENABLE", True)
    FAST_STAGE_ENABLED = env_bool("LH_FAST_DETECT_ENABLE", True)
    PERF_ENABLED = env_bool("LH_PERF_ENABLE", False)
    SAFE_PRUNING_MODE = env_bool("LH_SAFE_PRUNING_MODE", True)
    CANDIDATE_INDEX_ENABLED = env_bool("LH_CANDIDATE_INDEX_ENABLE", True)

    LIBLOOM_MODE = get_libloom_mode()
    LIBLOOM_ASSIST_DETECT = is_assist_detect_mode()
    LIBLOOM_FAMILY_ONLY = is_family_only_mode()
    LIBLOOM_ALLOW_UNSAFE_UB_TIGHTEN = (
        env_bool("LH_LIBLOOM_ALLOW_UNSAFE_UB_TIGHTEN", False) and LIBLOOM_ASSIST_DETECT
    )
    LIBLOOM_NARROW_ENABLE = env_bool("LH_LIBLOOM_NARROW_ENABLE", False) and LIBLOOM_ASSIST_DETECT

    SECOND_LAYER_ENABLE = env_bool("LH_SECOND_LAYER_ENABLE", True)
    SECOND_LAYER_TRACE_ENABLE = env_bool("LH_SECOND_LAYER_TRACE_ENABLE", False) and SECOND_LAYER_ENABLE
    SHARED_PREMATCH_ENABLE = env_bool("LH_SHARED_PREMATCH_ENABLE", True) and SECOND_LAYER_ENABLE
    SHARED_COARSEMATCH_ENABLE = env_bool("LH_SHARED_COARSEMATCH_ENABLE", True) and SECOND_LAYER_ENABLE

    THIRD_LAYER_ENABLE = env_bool("LH_THIRD_LAYER_ENABLE", True)
    SAD_CANDIDATE_LIST_ENABLE = env_bool("LH_SAD_CANDIDATE_LIST_ENABLE", False) and THIRD_LAYER_ENABLE
    SAFE_CLASS_UB_ENABLE = env_bool("LH_SAFE_CLASS_UB_ENABLE", False) and THIRD_LAYER_ENABLE
    ROBUST_REPLAY_ENABLE = env_bool("LH_ROBUST_REPLAY_ENABLE", False) and THIRD_LAYER_ENABLE
    THIRD_LAYER_RISK_GATE_ENABLE = env_bool("LH_THIRD_LAYER_RISK_GATE_ENABLE", False) and THIRD_LAYER_ENABLE
    THIRD_LAYER_TRACE_ENABLE = env_bool("LH_THIRD_LAYER_TRACE_ENABLE", False) and THIRD_LAYER_ENABLE
    THIRD_LAYER_HARD_FAMILY_ONLY = env_bool("LH_THIRD_LAYER_HARD_FAMILY_ONLY", False) and THIRD_LAYER_ENABLE
    THIRD_LAYER_SEMANTIC_UB_ENABLE = env_bool("LH_THIRD_LAYER_SEMANTIC_UB_ENABLE", True) and THIRD_LAYER_ENABLE
    THIRD_LAYER_SEMANTIC_UB_SLACK_LOW = max(0.0, min(1.0, _env_float("LH_THIRD_LAYER_SEMANTIC_UB_SLACK_LOW", 0.10)))
    THIRD_LAYER_SEMANTIC_UB_SLACK_MEDIUM = max(
        0.0,
        min(1.0, _env_float("LH_THIRD_LAYER_SEMANTIC_UB_SLACK_MEDIUM", 0.15)),
    )
    THIRD_LAYER_SEMANTIC_UB_SLACK_HIGH = max(0.0, min(1.0, _env_float("LH_THIRD_LAYER_SEMANTIC_UB_SLACK_HIGH", 0.22)))
    THIRD_LAYER_SEMANTIC_UB_MIN_KEEP_PER_FAMILY = max(0, _env_int("LH_THIRD_LAYER_SEMANTIC_UB_MIN_KEEP_PER_FAMILY", 3))

    ANCHOR_MAX_CLASSES = max(1, _env_int("LH_ANCHOR_MAX_CLASSES", 12))
    ANCHOR_TARGET_COVERAGE = max(0.05, min(1.0, _env_float("LH_ANCHOR_TARGET_COVERAGE", 0.55)))
    ANCHOR_MIN_HITS = max(1, _env_int("LH_ANCHOR_MIN_HITS", 1))
    FAST_MIN_COARSE_ROBUST = max(0.0, min(1.0, _env_float("LH_FAST_MIN_COARSE_ROBUST", 0.12)))
    COARSE_MAX_APK_CLASS_CANDIDATES = max(1, _env_int("LH_COARSE_MAX_APK_CLASS_CANDIDATES", 18))


_refresh_runtime_switches_from_env()


def init_worker():
    """Legacy multiprocessing worker initializer.

    Keep SIGINT handling in parent process to avoid child workers stealing
    keyboard interrupts in local debugging sessions.
    """
    try:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
    except Exception:
        pass


# Get each opcode and its corresponding number (from 1 to 232).
def get_opcode_coding(path):
    opcode_dict = {}
    with open(path, "r", encoding="utf-8") as file:
        for line in file.readlines():
            line = line.strip("\n")
            if line != "":
                opcode = line[:line.find(":")]
                num = line[line.find(":") + 1:]
                opcode_dict[opcode] = num

    return opcode_dict


# Implement the library mapping file to which the subprocess build method belongs
def sub_method_map_decompile(lib_folder,
                             libs,
                             global_lib_info_dict):
    logger = setup_logger()
    if not os.path.exists(pickle_dir):
        os.mkdir(pickle_dir)

    for lib in libs:
        # 适配嵌套目录：将斜杠替换为下划线，避免 pickle 目录不存在报错
        flat_lib_name = lib.replace("/", "_").replace("\\", "_")
        lib_pickle_path = os.path.join(pickle_dir, flat_lib_name).replace(".dex", ".pkl")
        try:
            if os.path.exists(lib_pickle_path):
                with open(lib_pickle_path, 'rb') as file:
                    lib_obj = pickle.load(file)
            else:
                lib_obj = ThirdLib(lib_folder + "/" + lib, logger)
                pickle.dump(lib_obj, open(lib_pickle_path, 'wb'))
        except Exception as e:
            traceback_str = traceback.format_exc()  # Get stack frame string
            logger.error("Error in sub_method_map_decompile: %s\n%s", e, traceback_str)
            continue

        # Record library decompilation information object
        global_lib_info_dict[lib] = lib_obj


# 实现子进程提前反编译所有单个库
def sub_decompile_lib(lib_folder,
                      libs,
                      global_lib_info_dict):
    logger = setup_logger()
    for lib in libs:
        if lib not in global_lib_info_dict:
            lib_obj = ThirdLib(lib_folder + "/" + lib, logger)
        else:
            lib_obj = global_lib_info_dict[lib]

        global_lib_info_dict[lib] = lib_obj


def sub_find_loop_dependence_libs(args):
    """Legacy helper: detect libraries participating in dependency cycles.

    Accepted args forms:
    - (libs, dependence_map)
    - {"libs": [...], "dependence_map": {...}}
    """
    libs: List[str] = []
    dependence_map: Dict[str, Sequence[str]] = {}
    if isinstance(args, dict):
        libs = list(args.get("libs", []) or [])
        dependence_map = dict(args.get("dependence_map", {}) or {})
    elif isinstance(args, (list, tuple)) and len(args) >= 2:
        libs = list(args[0] or [])
        dependence_map = dict(args[1] or {})

    if not libs or not dependence_map:
        return []

    if nx is not None:
        graph = nx.DiGraph()
        graph.add_nodes_from(libs)
        for src, dsts in dependence_map.items():
            if src not in libs:
                continue
            for dst in (dsts or []):
                if dst in libs and dst != src:
                    graph.add_edge(src, dst)
        cycle_nodes: Set[str] = set()
        for comp in nx.strongly_connected_components(graph):
            if len(comp) > 1:
                cycle_nodes.update(comp)
        return sorted(cycle_nodes)

    # Fallback (without networkx): simple DFS back-edge detection.
    graph = {lib: set(dependence_map.get(lib, []) or []) for lib in libs}
    color: Dict[str, int] = {lib: 0 for lib in libs}  # 0=unseen,1=visiting,2=done
    cycle_nodes: Set[str] = set()

    def _dfs(node: str, stack: List[str]) -> None:
        color[node] = 1
        stack.append(node)
        for nxt in graph.get(node, set()):
            if nxt not in color or nxt == node:
                continue
            if color[nxt] == 0:
                _dfs(nxt, stack)
            elif color[nxt] == 1:
                idx = 0
                for i, s in enumerate(stack):
                    if s == nxt:
                        idx = i
                        break
                cycle_nodes.update(stack[idx:])
        stack.pop()
        color[node] = 2

    for lib in libs:
        if color.get(lib, 0) == 0:
            _dfs(lib, [])

    return sorted(cycle_nodes)


def monitor_progress(progress_queue, total_tasks: int, desc: str = "Progress"):
    """Legacy progress monitor for multiprocessing queue-based workflows."""
    if total_tasks <= 0:
        return

    done = 0
    with tqdm(total=total_tasks, desc=desc) as pbar:
        while done < total_tasks:
            item = progress_queue.get()
            if item is None:
                break
            step = int(item) if isinstance(item, int) else 1
            if step <= 0:
                step = 1
            done += step
            if done > total_tasks:
                step -= (done - total_tasks)
                done = total_tasks
            if step > 0:
                pbar.update(step)


# Filter the current app class through the Bloom filter and return a collection of classes that satisfy the filter criteria
def deal_bloom_filter(lib_class_name, lib_classes_dict, app_filter):
    if len(lib_classes_dict[lib_class_name]) == 2:  # Indicates that it is currently an interface or abstract classc
        lib_class_bloom_info = lib_classes_dict[lib_class_name][1]
    else:
        lib_class_bloom_info = lib_classes_dict[lib_class_name][3]

    satisfy_classes = set()
    satisfy_count = 0

    for index in lib_class_bloom_info:

        if index not in app_filter:  # Indicates that no class with this feature exists in the current app
            return set()

        # Get the set of all classes in the app that satisfy this condition
        count = lib_class_bloom_info[index]
        if satisfy_count == 0:
            satisfy_classes = app_filter[index][count - 1]
            satisfy_count += 1
        else:
            satisfy_classes = satisfy_classes & app_filter[index][count - 1]

    return satisfy_classes


def _match_counter(count_a: Counter, count_b: Counter):
    # Check if for every element in count_a,
    # the count is less than or equal to its count in count_b
    for element in count_a:
        if count_a[element] > count_b.get(element, 0):
            return False
    return True


def is_match(pattern, string):
    return bool(pattern.match(string))


def match_with_regex_new(strings, patterns):
    n = len(patterns)
    m = len(strings)

    adj_matrix = [[is_match(pattern, string) for string in strings] for pattern in patterns]

    matching = [-1] * m

    def dfs(u, visited):
        for v in range(m):
            if adj_matrix[u][v] and not visited[v]:
                visited[v] = True
                if matching[v] == -1 or dfs(matching[v], visited):
                    matching[v] = u
                    return True
        return False

    for u in range(n):
        visited = [False] * m
        dfs(u, visited)

    return all(match != -1 for match in matching)


def match_with_regex(lst1, patterns):
    """
    Check if elements of lst1 match at least one regex from lst2.
    """
    # used = [False] * len(patterns)
    for item1 in lst1:
        found = False
        for i, pattern in enumerate(patterns):
            if pattern.match(item1):
                # used[i] = True
                found = True
                break
        if not found:
            return False
    return True


def match_fields(lst1: list, lst2: list):
    """
    Check if all fields in the first list match at least one regex from the second list.
    """
    # 计算两个列表中每个元素的出现次数
    counts1 = Counter(lst1)
    counts2 = Counter(lst2)

    # 遍历 lst1 中每个元素的计数
    for item, count_in_lst1 in counts1.items():
        # 检查 lst2 中该元素的计数是否小于 lst1 中该元素的计数
        if counts2[item] < count_in_lst1:
            return False  # 如果 lst2 中某个元素的数量不足，则不包含
    return True  # 如果所有元素在 lst2 中的数量都足够，则包含


def _match_fuzzy_signature_interface(lib_class_dict, apk_classes_dict, candidate_classes: Optional[Sequence[str]] = None):
    satisfy_classes = set()

    lib_method_patterns = lib_class_dict[0]
    lib_class_desc_pattern = lib_class_dict[1]
    apk_class_iter = candidate_classes if candidate_classes is not None else apk_classes_dict.keys()
    for apk_class_name in apk_class_iter:
        apk_class_dict = apk_classes_dict[apk_class_name]
        if len(apk_class_dict) != 2:
            continue
        # apk_field_counter: Counter = apk_class_dict[4]
        apk_method_sigs = apk_class_dict[0]
        apk_class_desc = apk_class_dict[1]
        if not lib_class_desc_pattern.match(apk_class_desc):
            continue
        # the methods in apk should contain all the methods in lib
        if match_with_regex(apk_method_sigs, lib_method_patterns):
            # and _match_counter(apk_field_counter, lib_field_counter)):
            satisfy_classes.add(apk_class_name)
        else:
            pass

    return satisfy_classes


def _match_fuzzy_signature(lib_class_dict, apk_classes_dict):
    satisfy_classes = set()

    # lib_field_counter: Counter = lib_class_dict[5]
    lib_method_patterns = lib_class_dict[5]
    lib_field_patterns = lib_class_dict[6]
    lib_class_desc_pattern = lib_class_dict[7]
    for apk_class_name in apk_classes_dict:
        apk_class_dict = apk_classes_dict[apk_class_name]
        if len(apk_class_dict) == 2:
            continue
        # apk_field_counter: Counter = apk_class_dict[4]
        apk_method_sigs = apk_class_dict[4]
        apk_field_sigs = apk_class_dict[5]
        apk_class_desc = apk_class_dict[6]
        if not lib_class_desc_pattern.match(apk_class_desc):
            continue
        # the methods in apk should contain all the methods in lib
        if match_with_regex(apk_method_sigs, lib_method_patterns) and \
                match_fields(apk_field_sigs, lib_field_patterns):
            # and _match_counter(apk_field_counter, lib_field_counter)):
            satisfy_classes.add(apk_class_name)
        else:
            pass

    return satisfy_classes


def _match_fuzzy_signature_with_candidates(lib_class_dict, apk_classes_dict, candidate_classes: Optional[Sequence[str]] = None):
    satisfy_classes = set()

    lib_method_patterns = lib_class_dict[5]
    lib_field_patterns = lib_class_dict[6]
    lib_class_desc_pattern = lib_class_dict[7]

    apk_class_iter = candidate_classes if candidate_classes is not None else apk_classes_dict.keys()
    for apk_class_name in apk_class_iter:
        apk_class_dict = apk_classes_dict.get(apk_class_name)
        if not apk_class_dict or len(apk_class_dict) == 2:
            continue
        apk_method_sigs = apk_class_dict[4]
        apk_field_sigs = apk_class_dict[5]
        apk_class_desc = apk_class_dict[6]
        if not lib_class_desc_pattern.match(apk_class_desc):
            continue
        if match_with_regex(apk_method_sigs, lib_method_patterns) and match_fields(apk_field_sigs, lib_field_patterns):
            satisfy_classes.add(apk_class_name)

    return satisfy_classes


def _class_weight(lib_class_name: str, lib_classes_dict: dict) -> int:
    info = lib_classes_dict.get(lib_class_name, [])
    if len(info) == 2:
        return len(info[0]) * abstract_method_weight
    if len(info) > 2:
        return int(info[2])
    return 0


def _build_lib_anchor_summary(lib_obj: ThirdLib) -> dict:
    cached = getattr(lib_obj, "anchor_summary", None)
    if isinstance(cached, dict) and cached.get("classes"):
        return cached

    lib_classes_dict = lib_obj.classes_dict
    weighted = []
    total = 0
    for cls in lib_classes_dict:
        weight = _class_weight(cls, lib_classes_dict)
        if weight <= 0:
            continue
        weighted.append((cls, weight))
        total += weight

    weighted.sort(key=lambda x: x[1], reverse=True)
    anchors: List[str] = []
    covered = 0
    for cls, weight in weighted:
        anchors.append(cls)
        covered += weight
        if len(anchors) >= ANCHOR_MAX_CLASSES:
            break
        if total > 0 and (covered / float(total)) >= ANCHOR_TARGET_COVERAGE:
            break

    summary = {
        "classes": anchors,
        "anchor_weight": covered,
        "total_weight": total,
        "coverage": (covered / float(total)) if total > 0 else 0.0,
    }
    setattr(lib_obj, "anchor_summary", summary)
    return summary


def _calc_match_opcodes(lib_obj: ThirdLib, filter_result: dict) -> int:
    lib_classes_dict = lib_obj.classes_dict
    pre_match_opcodes = 0
    for lib_class in filter_result:
        pre_match_opcodes += _class_weight(lib_class, lib_classes_dict)
    return pre_match_opcodes


def _rank_apk_candidates_for_lib_class(
    lib_class: str,
    filter_set: Sequence[str],
    apk_classes_dict: dict,
    lib_classes_dict: dict,
    max_keep: int,
) -> List[str]:
    if len(filter_set) <= max_keep:
        return list(filter_set)

    lib_info = lib_classes_dict.get(lib_class, [])
    lib_method_num = len(lib_info[4]) if len(lib_info) > 4 and isinstance(lib_info[4], dict) else 0
    lib_weight = _class_weight(lib_class, lib_classes_dict)

    scored: List[tuple] = []
    for apk_class in filter_set:
        apk_info = apk_classes_dict.get(apk_class)
        if not apk_info or len(apk_info) <= 3:
            continue
        apk_method_num = len(apk_info[3]) if isinstance(apk_info[3], dict) else 0
        apk_weight = int(apk_info[2]) if len(apk_info) > 2 else 0
        name_bonus = 1000 if apk_class == lib_class else 0
        method_gap = abs(apk_method_num - lib_method_num)
        weight_gap = abs(apk_weight - lib_weight)
        score = name_bonus - method_gap - (weight_gap / 100.0)
        scored.append((score, apk_class))

    if not scored:
        return list(filter_set)[:max_keep]

    scored.sort(key=lambda x: (-x[0], x[1]))
    return [apk_class for _, apk_class in scored[:max_keep]]


def _pattern_to_text(value) -> str:
    try:
        if isinstance(value, re.Pattern):
            return str(value.pattern)
    except Exception:
        pass
    return str(value)


def _seq_digest(seq: Sequence[object]) -> str:
    try:
        payload = json.dumps(list(seq), ensure_ascii=False, sort_keys=False)
    except Exception:
        payload = "|".join(str(x) for x in seq)
    return hashlib.sha1(payload.encode("utf-8")).hexdigest()


def _lib_class_fingerprint(class_info: Sequence[object]) -> str:
    if not isinstance(class_info, (list, tuple)):
        return "invalid"
    if len(class_info) == 2:
        method_patterns = tuple(sorted(_pattern_to_text(p) for p in class_info[0]))
        desc_pat = _pattern_to_text(class_info[1])
        payload = {
            "type": "interface",
            "method_patterns": method_patterns,
            "desc": desc_pat,
        }
    else:
        method_dict = class_info[4] if len(class_info) > 4 and isinstance(class_info[4], dict) else {}
        methods = []
        for m_name in sorted(method_dict.keys()):
            m_info = method_dict.get(m_name, [])
            opcodes = m_info[1] if len(m_info) > 1 and isinstance(m_info[1], (list, tuple)) else []
            strings = m_info[2] if len(m_info) > 2 and isinstance(m_info[2], (list, tuple)) else []
            m_desc = _pattern_to_text(m_info[4]) if len(m_info) > 4 else ""
            second_desc = ""
            if len(m_info) > 6:
                second_desc = _pattern_to_text(m_info[-1])
            methods.append(
                (
                    m_name,
                    int(m_info[3]) if len(m_info) > 3 else 0,
                    m_desc,
                    second_desc,
                    _seq_digest(opcodes),
                    _seq_digest(strings),
                )
            )
        class_patterns = tuple(sorted(_pattern_to_text(p) for p in (class_info[5] if len(class_info) > 5 else [])))
        field_sigs = tuple(sorted(str(x) for x in (class_info[6] if len(class_info) > 6 else [])))
        desc_pat = _pattern_to_text(class_info[7] if len(class_info) > 7 else "")
        payload = {
            "type": "concrete",
            "class_weight": int(class_info[2]) if len(class_info) > 2 else 0,
            "methods": methods,
            "class_patterns": class_patterns,
            "field_sigs": field_sigs,
            "desc": desc_pat,
        }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()


def _filter_set_signature(filter_set: Sequence[str]) -> str:
    return hashlib.sha1("|".join(sorted(set(filter_set))).encode("utf-8")).hexdigest()


def _stage1_default_mode_used() -> bool:
    return bool(
        SECOND_LAYER_ENABLE
        and SHARED_PREMATCH_ENABLE
        and SHARED_COARSEMATCH_ENABLE
    )


def _resolve_third_layer_flags(third_layer_runtime: Optional[dict] = None) -> dict:
    runtime = third_layer_runtime or {}
    enable = bool(runtime.get("third_layer_enable", THIRD_LAYER_ENABLE))
    if not enable:
        return {
            "third_layer_enabled": False,
            "sad_candidate_list_enabled": False,
            "safe_class_ub_enabled": False,
            "robust_replay_enabled": False,
            "third_layer_risk_gate_enabled": False,
            "third_layer_aggressive_narrow_enabled": False,
            "third_layer_trace_enabled": False,
            "third_layer_hard_family_only_enabled": False,
            "replay_mode": str(runtime.get("replay_mode", "")),
        }
    return {
        "third_layer_enabled": True,
        "sad_candidate_list_enabled": bool(runtime.get("sad_candidate_list_enabled", SAD_CANDIDATE_LIST_ENABLE)),
        "safe_class_ub_enabled": bool(runtime.get("safe_class_ub_enabled", SAFE_CLASS_UB_ENABLE)),
        "robust_replay_enabled": bool(runtime.get("robust_replay_enabled", ROBUST_REPLAY_ENABLE)),
        "third_layer_risk_gate_enabled": bool(
            runtime.get("third_layer_risk_gate_enabled", THIRD_LAYER_RISK_GATE_ENABLE)
        ),
        "third_layer_aggressive_narrow_enabled": bool(
            runtime.get("third_layer_aggressive_narrow_enabled", False)
        ),
        "third_layer_trace_enabled": bool(runtime.get("third_layer_trace_enabled", THIRD_LAYER_TRACE_ENABLE)),
        "third_layer_hard_family_only_enabled": bool(
            runtime.get("third_layer_hard_family_only_enabled", THIRD_LAYER_HARD_FAMILY_ONLY)
        ),
        "replay_mode": str(runtime.get("replay_mode", "")),
    }


def _stable_json_hash(payload: Dict[str, object]) -> str:
    raw = json.dumps(payload or {}, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _second_layer_static_config_snapshot() -> dict:
    return {
        "second_layer_schema_version": int(SECOND_LAYER_STATIC_SCHEMA_VERSION),
        "second_layer_algorithm_version": str(SECOND_LAYER_STATIC_ALGO_VERSION),
        "lib_pickle_schema_version": int(LIB_PICKLE_SCHEMA_VERSION),
        "apk_pickle_schema_version": int(APK_PICKLE_SCHEMA_VERSION),
        "libloom_mode": str(LIBLOOM_MODE),
        "fingerprint_algo": "lib_class_fingerprint_v1",
        "pre_template_algo": "pre_template_static_v1",
        "coarse_template_algo": "coarse_template_static_v1",
        "ub_static_algo": "class_block_upper_bound_v1",
    }


def _family_tpl_signature(lib_dex_folder: str, versions: Sequence[str]) -> str:
    metas = []
    for rel_path in sorted(set(versions)):
        abs_path = os.path.join(lib_dex_folder, rel_path)
        if not os.path.exists(abs_path):
            continue
        try:
            st = os.stat(abs_path)
            metas.append(
                {
                    "path": rel_path,
                    "size": int(st.st_size),
                    "mtime_ns": int(st.st_mtime_ns),
                }
            )
        except Exception:
            continue
    raw = json.dumps(metas, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _module_key(class_name: str) -> str:
    name = str(class_name or "")
    if "." not in name:
        return name
    return name.rsplit(".", 1)[0]


def _build_module_weights(class_weights: Dict[str, int]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for class_name, weight in (class_weights or {}).items():
        module = _module_key(class_name)
        out[module] = int(out.get(module, 0)) + int(weight or 0)
    return out


def _write_pickle(path: str, payload: object) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        pickle.dump(payload, f)


def _read_pickle(path: str):
    with open(path, "rb") as f:
        return pickle.load(f)


def _build_family_second_layer_payloads(
    *,
    lib_dex_folder: str,
    family: str,
    version_order: Sequence[str],
    version_to_lib_obj: Dict[str, ThirdLib],
    config_hash_value: str,
) -> Dict[str, dict]:
    family_ctx = _new_family_second_layer_context(
        family=family,
        version_order=version_order,
        version_to_lib_obj=version_to_lib_obj,
    )
    version_class_fp = dict(family_ctx.get("version_class_fp", {}) or {})
    core_fps = set(family_ctx.get("core_fps", set()) or set())
    delta_fps_by_version = {
        str(v): set(vals or set())
        for v, vals in (family_ctx.get("delta_fps_by_version", {}) or {}).items()
    }
    delta_classes_count = dict(family_ctx.get("delta_classes_count", {}) or {})

    family_tpl_sig = _family_tpl_signature(lib_dex_folder, version_order)
    now_ms = int(time.time() * 1000)
    common_meta = {
        "schema_version": int(SECOND_LAYER_STATIC_SCHEMA_VERSION),
        "algorithm_version": str(SECOND_LAYER_STATIC_ALGO_VERSION),
        "config_hash": str(config_hash_value),
        "family": str(family),
        "version_order": list(version_order),
        "family_tpl_signature": str(family_tpl_sig),
        "created_at_ms": int(now_ms),
    }

    fp_weights: Dict[str, int] = {}
    fp_classes: Dict[str, Set[str]] = {}
    family_module_weights: Dict[str, int] = {}
    per_version_static: Dict[str, dict] = {}
    pre_templates: Dict[str, dict] = {}
    coarse_templates: Dict[str, dict] = {}
    ub_static_per_version: Dict[str, dict] = {}
    shared_core_classes: Set[str] = set()

    for rel_path in version_order:
        lib_obj = version_to_lib_obj.get(rel_path)
        if lib_obj is None:
            continue
        class_weights = dict((getattr(lib_obj, "second_layer_summary", {}) or {}).get("class_weights", {}) or {})
        class_modules = dict((getattr(lib_obj, "second_layer_summary", {}) or {}).get("class_modules", {}) or {})
        version_fp_map = dict(version_class_fp.get(rel_path, {}) or {})
        delta_fps = set(delta_fps_by_version.get(rel_path, set()) or set())
        delta_classes = sorted([cls for cls, fp in version_fp_map.items() if fp in delta_fps])
        module_weights = _build_module_weights(class_weights)
        for module, w in module_weights.items():
            family_module_weights[module] = int(family_module_weights.get(module, 0)) + int(w)
        for cls, fp in version_fp_map.items():
            fp_weights[fp] = int(fp_weights.get(fp, 0)) + int(class_weights.get(cls, 0))
            fp_classes.setdefault(fp, set()).add(cls)
            if fp in core_fps:
                shared_core_classes.add(cls)

        delta_modules = sorted(set(_module_key(c) for c in delta_classes))
        ordered_blocks = sorted(class_weights.items(), key=lambda x: (-int(x[1]), x[0]))
        block_weights = [int(w) for _, w in ordered_blocks]
        prefix_max = []
        running = 0
        for w in block_weights:
            running += int(w)
            prefix_max.append(int(running))
        suffix_max = [0] * len(block_weights)
        running = 0
        for idx in range(len(block_weights) - 1, -1, -1):
            running += int(block_weights[idx])
            suffix_max[idx] = int(running)

        per_version_static[rel_path] = {
            "lib_opcode_num": int(getattr(lib_obj, "lib_opcode_num", 0) or 0),
            "class_count": int(len(getattr(lib_obj, "classes_dict", {}) or {})),
            "class_weights": class_weights,
            "module_weights": module_weights,
            "class_modules": class_modules,
            "class_fingerprints": version_fp_map,
            "delta_classes": delta_classes,
            "delta_modules": delta_modules,
            "delta_classes_count": int(delta_classes_count.get(rel_path, len(delta_classes)) or 0),
        }

        pre_templates[rel_path] = {
            "class_signature_count": int(len(version_fp_map)),
            "class_fingerprints": version_fp_map,
        }
        coarse_templates[rel_path] = {
            "class_blocks": [{"class": cls, "max_contribution": int(w)} for cls, w in ordered_blocks],
            "total_upper_bound": int(sum(block_weights)),
        }
        ub_static_per_version[rel_path] = {
            "block_weights": block_weights,
            "prefix_max_sums": prefix_max,
            "suffix_max_sums": suffix_max,
            "total_upper_bound": int(sum(block_weights)),
        }

    shared_core_modules = sorted(set(_module_key(c) for c in shared_core_classes))
    ordered_anchor_classes = sorted(
        [(fp, int(w)) for fp, w in fp_weights.items()],
        key=lambda x: (-x[1], x[0]),
    )
    anchor_classes: List[str] = []
    for fp, _ in ordered_anchor_classes:
        for cls in sorted(fp_classes.get(fp, set())):
            if cls in anchor_classes:
                continue
            anchor_classes.append(cls)
            if len(anchor_classes) >= 24:
                break
        if len(anchor_classes) >= 24:
            break
    anchor_modules = [m for m, _ in sorted(family_module_weights.items(), key=lambda x: (-x[1], x[0]))[:12]]

    family_shared = {
        **common_meta,
        "shared_core_fps": sorted(core_fps),
        "shared_core_classes": sorted(shared_core_classes),
        "shared_core_modules": shared_core_modules,
        "shared_core_classes_count": int(len(core_fps)),
        "anchor_classes": anchor_classes,
        "anchor_modules": anchor_modules,
        "module_summary": {
            "module_weights": family_module_weights,
            "module_count": int(len(family_module_weights)),
        },
        "package_summary": {
            "top_modules": anchor_modules,
        },
    }
    version_static = {
        **common_meta,
        "per_version": per_version_static,
    }
    pre_templates_payload = {
        **common_meta,
        "per_version": pre_templates,
    }
    coarse_templates_payload = {
        **common_meta,
        "per_version": coarse_templates,
    }
    ub_static_payload = {
        **common_meta,
        "per_version": ub_static_per_version,
    }
    return {
        "family_shared": family_shared,
        "version_static": version_static,
        "pre_templates": pre_templates_payload,
        "coarse_templates": coarse_templates_payload,
        "ub_static": ub_static_payload,
    }


def _ensure_second_layer_static_assets(
    *,
    lib_dex_folder: str,
    lib_groups: Dict[str, List[str]],
    logger,
    allow_build: bool = True,
    force_rebuild: bool = False,
) -> dict:
    started = time.perf_counter()
    families = sorted(lib_groups.keys())
    rel_paths = [lib for versions in lib_groups.values() for lib in versions]
    snapshot = _second_layer_static_config_snapshot()
    config_hash_value = second_layer_config_hash(snapshot)
    layer_dirs = ensure_second_layer_layer_dirs(config_hash_value)

    if force_rebuild:
        try:
            shutil.rmtree(second_layer_cache_root_dir(), ignore_errors=True)
        except Exception:
            pass
        layer_dirs = ensure_second_layer_layer_dirs(config_hash_value)

    ready, status_details = runtime_second_layer_status(
        lib_dex_folder=lib_dex_folder,
        rel_paths=rel_paths,
        pickle_dir=pickle_dir,
        second_layer_schema_version=SECOND_LAYER_STATIC_SCHEMA_VERSION,
        second_layer_config_hash_value=config_hash_value,
    )

    layer_hits = {f"{layer}_cache_hit": 0 for layer in layer_dirs.keys()}
    layer_misses = {f"{layer}_cache_miss": 0 for layer in layer_dirs.keys()}
    loaded_assets: Dict[str, dict] = {}
    families_missing: Set[str] = set()

    def _load_family_layer(family: str, layer: str) -> Optional[dict]:
        path = second_layer_family_cache_path(config_hash_value, layer, family)
        if not os.path.exists(path):
            return None
        try:
            payload = _read_pickle(path)
        except Exception:
            return None
        if not isinstance(payload, dict):
            return None
        if int(payload.get("schema_version", 0) or 0) != int(SECOND_LAYER_STATIC_SCHEMA_VERSION):
            return None
        if str(payload.get("config_hash", "")) != str(config_hash_value):
            return None
        if str(payload.get("family", "")) != str(family):
            return None
        return payload

    if ready and not force_rebuild:
        for family in families:
            per_family = {}
            for layer in layer_dirs.keys():
                payload = _load_family_layer(family, layer)
                if payload is None:
                    layer_misses[f"{layer}_cache_miss"] += 1
                    families_missing.add(family)
                    continue
                per_family[layer] = payload
                layer_hits[f"{layer}_cache_hit"] += 1
            if len(per_family) == len(layer_dirs):
                loaded_assets[family] = per_family
    else:
        families_missing.update(families)
        for layer in layer_dirs.keys():
            layer_misses[f"{layer}_cache_miss"] = int(len(families))

    rebuild_count = 0
    if allow_build and (force_rebuild or len(families_missing) > 0):
        rebuild_targets = sorted(families_missing) if not force_rebuild else families
        for family in rebuild_targets:
            versions = sorted(set(lib_groups.get(family, []) or []))
            if len(versions) == 0:
                continue
            version_to_lib_obj: Dict[str, ThirdLib] = {}
            for rel_path in versions:
                rel_obj = _load_or_build_lib_obj(lib_dex_folder, rel_path, logger)
                if rel_obj is not None:
                    version_to_lib_obj[rel_path] = rel_obj
            if len(version_to_lib_obj) == 0:
                continue
            payloads = _build_family_second_layer_payloads(
                lib_dex_folder=lib_dex_folder,
                family=family,
                version_order=versions,
                version_to_lib_obj=version_to_lib_obj,
                config_hash_value=config_hash_value,
            )
            for layer, payload in payloads.items():
                cache_path = second_layer_family_cache_path(config_hash_value, layer, family)
                _write_pickle(cache_path, payload)
            rebuild_count += 1

        # reload rebuilt families
        for family in families:
            per_family = {}
            for layer in layer_dirs.keys():
                payload = _load_family_layer(family, layer)
                if payload is None:
                    continue
                per_family[layer] = payload
            if len(per_family) == len(layer_dirs):
                loaded_assets[family] = per_family

    family_file_count = {layer: 0 for layer in layer_dirs.keys()}
    layer_ready_flags = {}
    layer_meta = {}
    for layer, path in layer_dirs.items():
        count = 0
        if os.path.isdir(path):
            try:
                count = len([x for x in os.listdir(path) if x.endswith(".pkl")])
            except Exception:
                count = 0
        family_file_count[layer] = int(count)
        ready_flag = bool(count >= len(families) and len(families) > 0)
        layer_ready_flags[f"{layer}_ready"] = ready_flag
        layer_meta[layer] = {
            "path": os.path.abspath(path),
            "family_file_count": int(count),
            "expected_family_count": int(len(families)),
            "ready": bool(ready_flag),
        }

    status = {
        "schema_version": int(SECOND_LAYER_STATIC_SCHEMA_VERSION),
        "algorithm_version": str(SECOND_LAYER_STATIC_ALGO_VERSION),
        "config_snapshot": snapshot,
        "config_hash": str(config_hash_value),
        "base_dir": os.path.abspath(os.path.dirname(layer_dirs["family_shared"])),
        "layers": layer_meta,
    }
    return {
        "ready": bool(all(layer_ready_flags.values())) if len(families) > 0 else True,
        "status": status,
        "status_details": status_details,
        "assets": loaded_assets,
        "family_count": int(len(families)),
        "stage1_default_mode_used": bool(_stage1_default_mode_used()),
        "second_layer_family_shared_cache_hit": int(layer_hits["family_shared_cache_hit"]),
        "second_layer_family_shared_cache_miss": int(layer_misses["family_shared_cache_miss"]),
        "second_layer_version_static_cache_hit": int(layer_hits["version_static_cache_hit"]),
        "second_layer_version_static_cache_miss": int(layer_misses["version_static_cache_miss"]),
        "second_layer_pre_template_cache_hit": int(layer_hits["pre_templates_cache_hit"]),
        "second_layer_pre_template_cache_miss": int(layer_misses["pre_templates_cache_miss"]),
        "second_layer_coarse_template_cache_hit": int(layer_hits["coarse_templates_cache_hit"]),
        "second_layer_coarse_template_cache_miss": int(layer_misses["coarse_templates_cache_miss"]),
        "second_layer_ub_static_cache_hit": int(layer_hits["ub_static_cache_hit"]),
        "second_layer_ub_static_cache_miss": int(layer_misses["ub_static_cache_miss"]),
        "second_layer_cache_rebuild_count": int(rebuild_count),
        "second_layer_cache_load_elapsed_ms": int((time.perf_counter() - started) * 1000),
        **layer_ready_flags,
    }


def _merge_second_layer_manifest_fields(base_manifest: dict, second_layer_cache_report: dict) -> dict:
    manifest = dict(base_manifest or {})
    status = dict(second_layer_cache_report.get("status", {}) or {})
    manifest["second_layer_schema_version"] = int(status.get("schema_version", 0) or 0)
    manifest["second_layer_config_hash"] = str(status.get("config_hash", "") or "")
    manifest["family_shared_ready"] = bool(second_layer_cache_report.get("family_shared_ready", False))
    manifest["version_static_ready"] = bool(second_layer_cache_report.get("version_static_ready", False))
    manifest["pre_templates_ready"] = bool(second_layer_cache_report.get("pre_templates_ready", False))
    manifest["coarse_templates_ready"] = bool(second_layer_cache_report.get("coarse_templates_ready", False))
    manifest["ub_static_ready"] = bool(second_layer_cache_report.get("ub_static_ready", False))
    manifest["second_layer"] = {
        "schema_version": int(status.get("schema_version", 0) or 0),
        "algorithm_version": str(status.get("algorithm_version", "")),
        "config_hash": str(status.get("config_hash", "")),
        "base_dir": str(status.get("base_dir", "")),
        "config_snapshot": dict(status.get("config_snapshot", {}) or {}),
        "layers": dict(status.get("layers", {}) or {}),
    }
    return manifest


def _new_family_second_layer_context(
    family: str,
    version_order: Sequence[str],
    version_to_lib_obj: Dict[str, ThirdLib],
) -> dict:
    version_class_fp: Dict[str, Dict[str, str]] = {}
    freq: Counter = Counter()
    for version in version_order:
        lib_obj = version_to_lib_obj.get(version)
        if lib_obj is None:
            continue
        fp_map: Dict[str, str] = {}
        for class_name, class_info in (getattr(lib_obj, "classes_dict", {}) or {}).items():
            fp = _lib_class_fingerprint(class_info)
            fp_map[class_name] = fp
        version_class_fp[version] = fp_map
        freq.update(set(fp_map.values()))

    version_count = max(1, len(version_class_fp))
    core_fps = {fp for fp, cnt in freq.items() if cnt == version_count}
    delta_fps_by_version: Dict[str, set] = {}
    delta_classes_count: Dict[str, int] = {}
    for version, fp_map in version_class_fp.items():
        delta_fps = {fp for fp in fp_map.values() if fp not in core_fps}
        delta_fps_by_version[version] = delta_fps
        delta_classes_count[version] = int(sum(1 for fp in fp_map.values() if fp in delta_fps))

    return {
        "family": family,
        "version_class_fp": version_class_fp,
        "core_fps": core_fps,
        "delta_fps_by_version": delta_fps_by_version,
        "delta_classes_count": delta_classes_count,
        "shared_core_classes_count": int(len(core_fps)),
        "prematch_cache": {},
        "coarse_cache": {},
        "prematch_hits": 0,
        "prematch_misses": 0,
        "coarse_hits": 0,
        "coarse_misses": 0,
        "version_delta_only_count": 0,
        "safe_prune_coarse_block_upper_bound": 0,
        "shared_prematch_enabled": bool(SHARED_PREMATCH_ENABLE),
        "shared_coarsematch_enabled": bool(SHARED_COARSEMATCH_ENABLE),
        "shared_anchor_classes": [],
        "shared_anchor_modules": [],
        "module_summary": {},
        "version_static_summary": {},
        "ub_static_per_version": {},
    }


def _normalize_semantic_string(raw: str) -> str:
    text = str(raw or "").strip().lower()
    if not text:
        return ""
    text = re.sub(r"\d+", "#", text)
    parts = [p for p in re.findall(r"[a-z_#]+", text) if p and p != "#"]
    if not parts:
        return ""
    return ".".join(parts[:4])


def _descriptor_proto_categories(descriptor) -> Set[str]:
    raw = descriptor.pattern if hasattr(descriptor, "pattern") else str(descriptor or "")
    raw = raw.replace("^", "").replace("$", "")
    parts = re.findall(r"\{([^{}]+)\}", raw)
    if not parts and raw:
        parts = [raw]
    categories: Set[str] = set()
    for part in parts:
        token = str(part or "").strip().lower()
        if not token:
            continue
        if "synchronized" in token:
            categories.add("flag.synchronized")
            continue
        if "<init>" in token:
            categories.add("flag.init")
            continue
        if "ljava/lang/string" in token:
            categories.add("obj.string")
            continue
        if "ljava/lang/object" in token:
            categories.add("obj.object")
            continue
        if "ljava/" in token:
            categories.add("obj.java")
            continue
        if token.startswith("[") or "array" in token:
            categories.add("arr")
            continue
        if token in {"b", "s", "i", "j", "f", "d", "z", "c"}:
            categories.add(f"prim.{token}")
            continue
        if token == "v":
            categories.add("ret.void")
            continue
        if token == "x":
            categories.add("obj.unknown")
            continue
        categories.add(token[:24])
    return categories


def _build_apk_semantic_profile(apk_obj) -> dict:
    cached = getattr(apk_obj, "_semantic_ub_profile_cache", None)
    if isinstance(cached, dict) and cached:
        return cached

    opcode_bins: Set[str] = set()
    string_bins: Set[str] = set()
    proto_tokens: Set[str] = set()
    api_tokens: Set[str] = set(str(x) for x in (getattr(apk_obj, "external_api_tokens", set()) or set()) if x)
    method_count = 0

    for _, class_info in (getattr(apk_obj, "classes_dict", {}) or {}).items():
        if len(class_info) == 2:
            sigs = class_info[0] if isinstance(class_info[0], (list, tuple)) else []
            for sig in sigs:
                proto_tokens.update(_descriptor_proto_categories(sig))
            method_count += len(sigs)
            continue

        method_dict = class_info[3] if len(class_info) > 3 and isinstance(class_info[3], dict) else {}
        for method_info in method_dict.values():
            method_count += 1
            opcodes = method_info[1] if len(method_info) > 1 and isinstance(method_info[1], (list, tuple)) else []
            for op in opcodes:
                try:
                    opcode_bins.add(str(int(op) // 8))
                except Exception:
                    continue
            strings = method_info[2] if len(method_info) > 2 and isinstance(method_info[2], (list, tuple)) else []
            for s in strings:
                tok = _normalize_semantic_string(s)
                if tok:
                    string_bins.add(tok)
            if len(method_info) > 4:
                proto_tokens.update(_descriptor_proto_categories(method_info[4]))

    profile = {
        "opcode_bins": opcode_bins,
        "string_bins": string_bins,
        "proto_tokens": proto_tokens,
        "api_tokens": api_tokens,
        "method_count": int(method_count),
        "signal_token_count": int(len(opcode_bins) + len(string_bins) + len(proto_tokens) + len(api_tokens)),
    }
    setattr(apk_obj, "_semantic_ub_profile_cache", profile)
    return profile


def _build_lib_semantic_profile(lib_obj) -> dict:
    cached = getattr(lib_obj, "_semantic_ub_profile_cache", None)
    if isinstance(cached, dict) and cached:
        return cached

    opcode_bins: Set[str] = set()
    string_bins: Set[str] = set()
    proto_tokens: Set[str] = set()
    api_tokens: Set[str] = set(str(x) for x in (getattr(lib_obj, "external_api_tokens", set()) or set()) if x)
    method_count = 0

    for _, class_info in (getattr(lib_obj, "classes_dict", {}) or {}).items():
        if len(class_info) == 2:
            sigs = class_info[0] if isinstance(class_info[0], (list, tuple)) else []
            for sig in sigs:
                proto_tokens.update(_descriptor_proto_categories(sig))
            method_count += len(sigs)
            continue

        method_dict = class_info[4] if len(class_info) > 4 and isinstance(class_info[4], dict) else {}
        for method_info in method_dict.values():
            method_count += 1
            opcodes = method_info[1] if len(method_info) > 1 and isinstance(method_info[1], (list, tuple)) else []
            for op in opcodes:
                try:
                    opcode_bins.add(str(int(op) // 8))
                except Exception:
                    continue
            strings = method_info[2] if len(method_info) > 2 and isinstance(method_info[2], (list, tuple)) else []
            for s in strings:
                tok = _normalize_semantic_string(s)
                if tok:
                    string_bins.add(tok)
            if len(method_info) > 4:
                proto_tokens.update(_descriptor_proto_categories(method_info[4]))

    profile = {
        "opcode_bins": opcode_bins,
        "string_bins": string_bins,
        "proto_tokens": proto_tokens,
        "api_tokens": api_tokens,
        "method_count": int(method_count),
        "signal_token_count": int(len(opcode_bins) + len(string_bins) + len(proto_tokens) + len(api_tokens)),
    }
    setattr(lib_obj, "_semantic_ub_profile_cache", profile)
    return profile


def _containment_ratio(lib_tokens: Set[str], apk_tokens: Set[str]) -> float:
    if not lib_tokens:
        return 1.0
    return float(len(lib_tokens & apk_tokens)) / float(max(1, len(lib_tokens)))


def _semantic_ub_slack(risk_level: str) -> float:
    level = str(risk_level or "LOW_RISK").upper()
    if level == "HIGH_RISK":
        return float(THIRD_LAYER_SEMANTIC_UB_SLACK_HIGH)
    if level == "MEDIUM_RISK":
        return float(THIRD_LAYER_SEMANTIC_UB_SLACK_MEDIUM)
    return float(THIRD_LAYER_SEMANTIC_UB_SLACK_LOW)


def _semantic_upper_bound_for_version(
    *,
    apk_profile: dict,
    lib_profile: dict,
    coarse_score: float,
    coarse_robust: float,
    risk_level: str,
) -> tuple[float, dict]:
    op_ub = _containment_ratio(set(lib_profile.get("opcode_bins", set()) or set()), set(apk_profile.get("opcode_bins", set()) or set()))
    str_ub = _containment_ratio(set(lib_profile.get("string_bins", set()) or set()), set(apk_profile.get("string_bins", set()) or set()))
    api_ub = _containment_ratio(set(lib_profile.get("api_tokens", set()) or set()), set(apk_profile.get("api_tokens", set()) or set()))
    proto_ub = _containment_ratio(set(lib_profile.get("proto_tokens", set()) or set()), set(apk_profile.get("proto_tokens", set()) or set()))

    base = (0.50 * op_ub) + (0.20 * str_ub) + (0.20 * api_ub) + (0.10 * proto_ub)
    coarse_anchor = max(0.0, min(1.0, float(coarse_score or 0.0)), min(1.0, float(coarse_robust or 0.0)))
    ub = max(base, coarse_anchor)
    if int(lib_profile.get("signal_token_count", 0) or 0) < 8:
        ub = max(ub, 0.98)
    ub = min(1.0, ub + _semantic_ub_slack(risk_level))
    components = {
        "opcode_ub": float(op_ub),
        "string_ub": float(str_ub),
        "api_ub": float(api_ub),
        "proto_ub": float(proto_ub),
        "base_ub": float(base),
        "coarse_anchor": float(coarse_anchor),
        "risk_slack": float(_semantic_ub_slack(risk_level)),
    }
    return float(ub), components


def _build_semantic_ub_prune_trace(
    *,
    family: str,
    lib: str,
    ub: float,
    risk_level: str,
    gate_reason: str,
    heuristic_rank: int,
    heuristic_total: int,
    components: dict,
) -> dict:
    return {
        "lib": str(lib),
        "family": str(family),
        "phase": "ordered",
        "heuristic_order_rank": int(heuristic_rank),
        "heuristic_order_total": int(heuristic_total),
        "scheduler_mode": "safe_second_layer",
        "decision": "safe_prune_third_layer_semantic_ub",
        "hit": False,
        "safe_pruned": True,
        "early_stop_reason": "third_layer_semantic_upper_bound",
        "upper_bound_rate": float(ub),
        "third_layer_enabled": True,
        "third_layer_family_gate_enabled": True,
        "third_layer_family_gate_reason": str(gate_reason),
        "third_layer_family_risk": str(risk_level),
        "third_layer_semantic_ub": float(ub),
        "third_layer_semantic_components": dict(components or {}),
        "stage_ms": {"third_layer_semantic_ub_ms": 0.0},
        "total_ms": 0.0,
    }


# Processing to get the filter result set of each class in all classes of the apk, record it in the filter_result dictionary, and statistically filter the effect of the information
def pre_match(
    apk_obj,
    lib_obj,
    LOGGER,
    target_classes: Optional[Sequence[str]] = None,
    stats: Optional[dict] = None,
    libloom_candidate_classes: Optional[Dict[str, Sequence[str]]] = None,
    second_layer_ctx: Optional[dict] = None,
    version_rel_path: str = "",
    class_candidate_index=None,
    third_layer_view=None,
    third_layer_flags: Optional[dict] = None,
):
    lib_classes_dict = lib_obj.classes_dict
    apk_classes_dict = apk_obj.classes_dict
    app_filter = apk_obj.app_filter
    LOGGER.debug("app_filter: %s", app_filter)

    filter_result = {}
    classes_to_match: Sequence[str]
    if target_classes is None:
        classes_to_match = list(lib_classes_dict.keys())
    else:
        classes_to_match = [cls for cls in target_classes if cls in lib_classes_dict]
    all_classes_to_match = list(classes_to_match)

    version_fp_map = {}
    if second_layer_ctx and version_rel_path:
        version_fp_map = second_layer_ctx.get("version_class_fp", {}).get(version_rel_path, {}) or {}

    if stats is not None:
        stats["pre_classes_total"] = int(len(classes_to_match))
        stats["pre_classes_total_all"] = int(len(all_classes_to_match))
        stats["pre_delta_mode_active"] = False
        stats["pre_delta_classes_count"] = 0
        stats["shared_core_classes_count"] = int(second_layer_ctx.get("shared_core_classes_count", 0)) if second_layer_ctx else 0

    third_layer_flags = third_layer_flags or {}
    third_layer_candidate_on = bool(third_layer_flags.get("sad_candidate_list_enabled", False))
    third_layer_safe_class_ub = bool(third_layer_flags.get("safe_class_ub_enabled", False))
    third_layer_aggressive_narrow = bool(third_layer_flags.get("third_layer_aggressive_narrow_enabled", False))

    if class_candidate_index is None and CANDIDATE_INDEX_ENABLED:
        try:
            class_candidate_index = build_apk_class_candidate_index(
                apk_obj,
                libloom_candidate_classes=libloom_candidate_classes,
            )
        except Exception:
            class_candidate_index = None

    tl_ranked = (third_layer_view.ranked_candidates_by_lib_class if third_layer_view else {}) or {}
    tl_safe_empty = set((third_layer_view.safe_empty_candidate_classes if third_layer_view else set()) or set())
    tl_heuristic_empty = set((third_layer_view.heuristic_empty_candidate_classes if third_layer_view else set()) or set())
    if stats is not None and third_layer_candidate_on and third_layer_view is not None:
        stats["candidate_classes_generated"] = int(
            stats.get("candidate_classes_generated", 0)
        ) + int(getattr(third_layer_view, "candidate_classes_generated", 0))
        stats["heuristic_empty_candidate_classes"] = int(
            stats.get("heuristic_empty_candidate_classes", 0)
        ) + int(len(tl_heuristic_empty))
        stats["safe_empty_candidate_classes"] = int(
            stats.get("safe_empty_candidate_classes", 0)
        ) + int(len(tl_safe_empty))

    def _compute_satisfy_classes(lib_class_name: str) -> set:
        if len(lib_classes_dict[lib_class_name]) == 2:
            candidate_classes = None
            if class_candidate_index is not None:
                try:
                    desc_candidates = candidate_classes_for_pattern(
                        class_candidate_index,
                        lib_classes_dict[lib_class_name][1],
                        interface_mode=True,
                    )
                    libloom_candidates = candidate_classes_for_lib_class(class_candidate_index, lib_class_name)
                    if LIBLOOM_NARROW_ENABLE and libloom_candidates:
                        desc_set = set(desc_candidates)
                        overlap = [c for c in libloom_candidates if c in desc_set]
                        candidate_classes = overlap if overlap else (desc_candidates if desc_candidates else libloom_candidates)
                    else:
                        candidate_classes = desc_candidates
                    if third_layer_candidate_on:
                        ranked = list(tl_ranked.get(lib_class_name, []) or [])
                        if third_layer_aggressive_narrow and ranked:
                            desc_set = set(desc_candidates)
                            narrowed = [c for c in ranked if c in desc_set]
                            if not narrowed:
                                narrowed = list(ranked[: min(len(ranked), 12)])
                            candidate_classes = narrowed
                            if stats is not None and len(desc_candidates) > len(candidate_classes):
                                stats["third_layer_narrowed_candidates"] = int(
                                    stats.get("third_layer_narrowed_candidates", 0)
                                ) + int(len(desc_candidates) - len(candidate_classes))
                        if stats is not None and ranked:
                            stats["third_layer_ranked_candidates_seen"] = int(
                                stats.get("third_layer_ranked_candidates_seen", 0)
                            ) + len(ranked)
                except Exception:
                    candidate_classes = all_candidate_classes(class_candidate_index, interface_mode=True)
                if stats is not None:
                    stats["pre_candidate_classes_checked"] = int(stats.get("pre_candidate_classes_checked", 0)) + len(candidate_classes)
            return _match_fuzzy_signature_interface(
                lib_classes_dict[lib_class_name],
                apk_classes_dict,
                candidate_classes=candidate_classes,
            )

        candidate_classes = None
        if class_candidate_index is not None:
            try:
                desc_candidates = candidate_classes_for_pattern(
                    class_candidate_index,
                    lib_classes_dict[lib_class_name][7],
                    interface_mode=False,
                )
                libloom_candidates = candidate_classes_for_lib_class(class_candidate_index, lib_class_name)
                if LIBLOOM_NARROW_ENABLE and libloom_candidates:
                    desc_set = set(desc_candidates)
                    overlap = [c for c in libloom_candidates if c in desc_set]
                    candidate_classes = overlap if overlap else (desc_candidates if desc_candidates else libloom_candidates)
                else:
                    candidate_classes = desc_candidates
                if third_layer_candidate_on:
                    ranked = list(tl_ranked.get(lib_class_name, []) or [])
                    if third_layer_aggressive_narrow and ranked:
                        desc_set = set(desc_candidates)
                        narrowed = [c for c in ranked if c in desc_set]
                        if not narrowed:
                            narrowed = list(ranked[: min(len(ranked), 12)])
                        candidate_classes = narrowed
                        if stats is not None and len(desc_candidates) > len(candidate_classes):
                            stats["third_layer_narrowed_candidates"] = int(
                                stats.get("third_layer_narrowed_candidates", 0)
                            ) + int(len(desc_candidates) - len(candidate_classes))
                    if stats is not None and ranked:
                        stats["third_layer_ranked_candidates_seen"] = int(
                            stats.get("third_layer_ranked_candidates_seen", 0)
                        ) + len(ranked)
            except Exception:
                candidate_classes = all_candidate_classes(class_candidate_index, interface_mode=False)
            if stats is not None:
                stats["pre_candidate_classes_checked"] = int(stats.get("pre_candidate_classes_checked", 0)) + len(candidate_classes)
        return _match_fuzzy_signature_with_candidates(
            lib_classes_dict[lib_class_name],
            apk_classes_dict,
            candidate_classes=candidate_classes,
        )

    shared_prematch_on = bool(SHARED_PREMATCH_ENABLE and second_layer_ctx and second_layer_ctx.get("shared_prematch_enabled", False))
    prematch_cache = second_layer_ctx.get("prematch_cache", {}) if shared_prematch_on else {}

    for lib_class_name in classes_to_match:
        if stats is not None:
            stats["pre_classes_scanned"] = int(stats.get("pre_classes_scanned", 0)) + 1
        class_fp = version_fp_map.get(lib_class_name) if version_fp_map else _lib_class_fingerprint(lib_classes_dict[lib_class_name])
        satisfy_classes = set()
        if shared_prematch_on and class_fp in prematch_cache:
            cached = prematch_cache.get(class_fp, set())
            satisfy_classes = set(cached)
            second_layer_ctx["prematch_hits"] = int(second_layer_ctx.get("prematch_hits", 0)) + 1
            if stats is not None:
                stats["shared_prematch_hits"] = int(stats.get("shared_prematch_hits", 0)) + 1
        else:
            satisfy_classes = _compute_satisfy_classes(lib_class_name)
            if shared_prematch_on:
                prematch_cache[class_fp] = set(satisfy_classes)
                second_layer_ctx["prematch_misses"] = int(second_layer_ctx.get("prematch_misses", 0)) + 1
                if stats is not None:
                    stats["shared_prematch_misses"] = int(stats.get("shared_prematch_misses", 0)) + 1

        if len(satisfy_classes) > 0:
            filter_result[lib_class_name] = satisfy_classes
            if stats is not None:
                stats["pre_classes_matched"] = int(stats.get("pre_classes_matched", 0)) + 1
                stats["pre_apk_class_candidates"] = int(stats.get("pre_apk_class_candidates", 0)) + len(satisfy_classes)
        elif stats is not None and third_layer_safe_class_ub and lib_class_name in tl_safe_empty:
            stats["safe_empty_candidate_classes_confirmed"] = int(
                stats.get("safe_empty_candidate_classes_confirmed", 0)
            ) + 1

    return filter_result


# The use of inclusion to determine matches is to resist control flow randomization, insertion of invalid code, randomization of partial code positions, etc.
def match(apk_method_opcode_list, lib_method_opcode_list, opcode_dict):
    method_bloom_filter = {}
    for opcode in apk_method_opcode_list:
        method_bloom_filter[opcode_dict[opcode]] = 1

    # Then take the apk class and match it in the filter
    for opcode in lib_method_opcode_list:
        if opcode != "" and opcode_dict[opcode] not in method_bloom_filter:
            return False

    return True


def edit_distance_similarity(list1, list2):
    return 1 - Levenshtein.distance(list1, list2) / max(len(list1), len(list2))


def list_intersection(list1, list2):
    intersection = []
    temp_list2 = list2.copy()
    for item in list1:
        if item in temp_list2:
            intersection.append(item)
            temp_list2.remove(item)
    return intersection


def list_union(list1, list2):
    union = list1.copy()
    temp_list2 = list2.copy()
    for item in list1:
        if item in temp_list2:
            temp_list2.remove(item)
    union.extend(temp_list2)
    return union


def jaccard_similarity(list1 :list, list2:list):
    set1 = set(list1)
    set2 = set(list2)
    intersection = set1.intersection(set2)
    union = set1.union(set2)
    if len(union) == 0:
        return 1.0  # The empty set of identical sets returns a similarity of 1.
    similarity = len(intersection) / len(union)
    return similarity

def jaccard_similarity2(list1: list, list2: list):
    # Handle the special case where both lists are empty
    if not list1 and not list2:
        return 1.0

    # Count element occurrences in each list
    counter1 = Counter(list1)
    counter2 = Counter(list2)

    intersection_count = 0
    union_count = 0

    # Get all unique elements present in either list
    all_unique_elements = set(counter1.keys()) | set(counter2.keys())

    for element in all_unique_elements:
        count1 = counter1.get(element, 0)
        count2 = counter2.get(element, 0)

        # Intersection: sum of the minimum counts for each common element
        intersection_count += min(count1, count2)

        # Union: sum of the maximum counts for each element
        union_count += max(count1, count2)

    # If the union is empty (which should only happen if both lists were empty,
    # and we've already handled that, but as a safeguard)
    if union_count == 0:
        return 0.0
    else:
        return intersection_count / union_count


def calculate_intersection_ratio(list1: list, list2: list):
    # If list1 is empty, return 1.0 as per your requirement.
    if not list1:
        return 1.0

    # If list2 is empty, there are no elements to repeat, so the proportion is 0.
    if not list2:
        return 0.0

    # Count element occurrences in both lists
    counter1 = Counter(list1)
    counter2 = Counter(list2)

    repeated_count = 0

    # Iterate through elements in list1's counter to find overlaps with list2
    for element, count_in_list1 in counter1.items():
        count_in_list2 = counter2.get(element, 0)

        # The number of times this element from list2 can be "matched" by list1
        # is the minimum of its count in list2 and its count in list1.
        repeated_count += min(count_in_list2, count_in_list1)

    # The proportion is the total number of "repeated" elements divided by the total
    # number of elements in list2.
    return repeated_count / len(list1)


def calculate_intersection_ratio2(list1, list2):
    set1 = set(list1)
    set2 = set(list2)

    # Check if set1 is empty to avoid division by zero errors
    if len(set1) == 0:
        return 1

    intersection = set1.intersection(set2)

    ratio = len(intersection) / len(set1)

    return ratio


# Perform a coarse-grained match between an apk and a lib, get the coarse-grained similarity value, a list of all apk classes that have completed the match
def coarse_match(
    apk_obj,
    lib_obj,
    filter_result,
    LOGGER,
    stats: Optional[dict] = None,
    min_required_opcodes: Optional[float] = None,
    second_layer_ctx: Optional[dict] = None,
    version_rel_path: str = "",
    third_layer_view=None,
    third_layer_flags: Optional[dict] = None,
):
    lib_class_match_dict = {}
    lib_match_classes = set()
    abstract_lib_match_classes = set()
    abstract_apk_match_classes = set()

    lib_classes_dict = lib_obj.classes_dict
    apk_classes_dict = apk_obj.classes_dict
    if min_required_opcodes is None:
        min_required_opcodes = float(lib_obj.lib_opcode_num) * float(lib_similar)
    if second_layer_ctx and version_rel_path and stats is not None:
        try:
            stats["coarse_static_total_upper_bound"] = float(
                read_static_block_upper_bound(
                    {"per_version": second_layer_ctx.get("ub_static_per_version", {}) or {}},
                    version_rel_path,
                )
            )
        except Exception:
            stats["coarse_static_total_upper_bound"] = 0.0

    ordered_lib_classes = sorted(
        lib_classes_dict.keys(),
        key=lambda cls: _class_weight(cls, lib_classes_dict),
        reverse=True,
    )
    third_layer_flags = third_layer_flags or {}
    safe_class_ub_on = bool(third_layer_flags.get("safe_class_ub_enabled", False))
    tl_safe_empty = set(
        (third_layer_view.safe_empty_candidate_classes if third_layer_view is not None else set()) or set()
    )
    class_weights_map = {cls: float(_class_weight(cls, lib_classes_dict)) for cls in ordered_lib_classes}
    class_upper_map = build_class_upper_bounds(class_weights_map, tl_safe_empty if safe_class_ub_on else set())
    baseline_total_upper = float(sum_upper_bounds(class_weights_map))
    tightened_total_upper = float(sum_upper_bounds(class_upper_map))
    if stats is not None:
        stats["third_layer_safe_class_ub_enabled"] = bool(safe_class_ub_on)
        stats["third_layer_safe_zero_classes"] = int(len(tl_safe_empty)) if safe_class_ub_on else 0
        stats["ub_tightening_from_class"] = float(max(0.0, baseline_total_upper - tightened_total_upper))

    version_fp_map = {}
    if second_layer_ctx and version_rel_path:
        version_fp_map = second_layer_ctx.get("version_class_fp", {}).get(version_rel_path, {}) or {}
    shared_coarse_on = bool(
        SHARED_COARSEMATCH_ENABLE
        and second_layer_ctx
        and second_layer_ctx.get("shared_coarsematch_enabled", False)
    )
    coarse_cache = second_layer_ctx.get("coarse_cache", {}) if shared_coarse_on else {}
    remaining_possible = float(sum_upper_bounds(class_upper_map if safe_class_ub_on else class_weights_map))
    matched_possible = 0.0

    for lib_class in ordered_lib_classes:
        class_weight_in_lib = float(class_upper_map.get(lib_class, _class_weight(lib_class, lib_classes_dict)))
        remaining_possible -= class_weight_in_lib
        if stats is not None:
            stats["coarse_lib_classes_scanned"] = int(stats.get("coarse_lib_classes_scanned", 0)) + 1

        if safe_class_ub_on and class_weight_in_lib <= 0.0:
            if stats is not None:
                stats["safe_empty_candidate_classes_pruned"] = int(
                    stats.get("safe_empty_candidate_classes_pruned", 0)
                ) + 1
                stats["coarse_matched_opcodes"] = float(matched_possible)
                stats["coarse_remaining_upper_bound_opcodes"] = float(max(0.0, remaining_possible))
                stats["coarse_upper_bound_opcodes"] = float(max(0.0, matched_possible + remaining_possible))
            continue

        if (matched_possible + remaining_possible) < min_required_opcodes:
            if stats is not None:
                stats["coarse_early_stop_upper_bound"] = int(stats.get("coarse_early_stop_upper_bound", 0)) + 1
                if not stats.get("early_stop_reason"):
                    stats["early_stop_reason"] = "coarse_upper_bound"
            break

        if lib_class not in filter_result:
            continue

        class_fp = version_fp_map.get(lib_class) if version_fp_map else _lib_class_fingerprint(lib_classes_dict[lib_class])
        filter_sig = _filter_set_signature(list(filter_result.get(lib_class, [])))
        coarse_key = (class_fp, filter_sig)
        if shared_coarse_on and coarse_key in coarse_cache:
            cached = coarse_cache.get(coarse_key, {})
            if isinstance(cached, dict):
                if stats is not None:
                    stats["shared_coarse_hits"] = int(stats.get("shared_coarse_hits", 0)) + 1
                second_layer_ctx["coarse_hits"] = int(second_layer_ctx.get("coarse_hits", 0)) + 1
                if cached.get("abstract_matched", False):
                    abstract_lib_match_classes.add(lib_class)
                    matched_possible += class_weight_in_lib
                cached_class_match_dict = copy.deepcopy(cached.get("class_match_dict", {}))
                if cached_class_match_dict:
                    lib_match_classes.add(lib_class)
                    lib_class_match_dict[lib_class] = cached_class_match_dict
                    matched_possible += class_weight_in_lib
                if stats is not None:
                    stats["coarse_matched_opcodes"] = float(matched_possible)
                    stats["coarse_remaining_upper_bound_opcodes"] = float(max(0.0, remaining_possible))
                    stats["coarse_upper_bound_opcodes"] = float(max(0.0, matched_possible + remaining_possible))
                continue

        class_match_dict = {}
        filter_set = filter_result[lib_class]
        max_keep = len(filter_set) if SAFE_PRUNING_MODE else COARSE_MAX_APK_CLASS_CANDIDATES
        ranked_candidates = _rank_apk_candidates_for_lib_class(
            lib_class=lib_class,
            filter_set=list(filter_set),
            apk_classes_dict=apk_classes_dict,
            lib_classes_dict=lib_classes_dict,
            max_keep=max_keep,
        )
        if stats is not None:
            stats["coarse_apk_class_candidates_total"] = int(stats.get("coarse_apk_class_candidates_total", 0)) + len(filter_set)
            stats["coarse_apk_class_candidates_used"] = int(stats.get("coarse_apk_class_candidates_used", 0)) + len(ranked_candidates)

        if len(lib_classes_dict[lib_class]) == 2:
            for apk_class in ranked_candidates:
                if apk_class in abstract_apk_match_classes:
                    continue
                if apk_class not in apk_classes_dict or len(apk_classes_dict[apk_class]) > 2:
                    continue
                apk_method_sigs = apk_classes_dict[apk_class][0]
                lib_method_patterns = lib_classes_dict[lib_class][0]
                apk_class_method_num = len(apk_method_sigs)
                lib_class_method_num = len(lib_method_patterns)

                if apk_class_method_num > 0 and apk_class_method_num == lib_class_method_num and \
                        match_with_regex(apk_method_sigs, lib_method_patterns):
                    LOGGER.debug("match interface %s  ->  %s", lib_class, apk_class)
                    abstract_apk_match_classes.add(apk_class)
                    abstract_lib_match_classes.add(lib_class)
                    matched_possible += class_weight_in_lib
                    if shared_coarse_on:
                        coarse_cache[coarse_key] = {
                            "abstract_matched": True,
                            "class_match_dict": {},
                        }
                        second_layer_ctx["coarse_misses"] = int(second_layer_ctx.get("coarse_misses", 0)) + 1
                        if stats is not None:
                            stats["shared_coarse_misses"] = int(stats.get("shared_coarse_misses", 0)) + 1
                    break
            if shared_coarse_on and coarse_key not in coarse_cache:
                coarse_cache[coarse_key] = {
                    "abstract_matched": lib_class in abstract_lib_match_classes,
                    "class_match_dict": {},
                }
                second_layer_ctx["coarse_misses"] = int(second_layer_ctx.get("coarse_misses", 0)) + 1
                if stats is not None:
                    stats["shared_coarse_misses"] = int(stats.get("shared_coarse_misses", 0)) + 1
            continue

        qualified_class_name_match = False
        for apk_class in ranked_candidates:
            if apk_class not in apk_classes_dict:
                continue
            if len(apk_classes_dict[apk_class]) <= 3:
                continue
            if qualified_class_name_match:
                break

            if apk_class == lib_class:
                class_match_dict.clear()
                qualified_class_name_match = True

            methods_match_dict = {}
            methods_tomatch_dict = {}
            apk_class_methods_dict = apk_classes_dict[apk_class][3]
            lib_class_methods_dict = lib_classes_dict[lib_class][4]
            lib_match_methods = []

            class_weight = float(apk_classes_dict[apk_class][2]) if len(apk_classes_dict[apk_class]) > 2 else 1.0
            class_required = class_weight * float(class_similar)
            processed_method_weight = 0.0

            for apk_method, apk_method_info in apk_class_methods_dict.items():
                processed_method_weight += float(apk_method_info[3])
                max_method_sim = -1

                for lib_method, lib_method_info in lib_class_methods_dict.items():
                    if stats is not None:
                        stats["coarse_method_pairs"] = int(stats.get("coarse_method_pairs", 0)) + 1
                    if lib_method in lib_match_methods:
                        continue

                    lib_method_pattern = re.compile(lib_method_info[4])
                    apk_method_sig = apk_method_info[4]
                    if not lib_method_pattern.match(apk_method_sig):
                        second_pattern = lib_method_info[-1]
                        if type(second_pattern) is not re.Pattern or not second_pattern.match(apk_method_sig):
                            continue

                    if apk_method_info[0] == lib_method_info[0]:
                        if apk_method in methods_match_dict:
                            lib_match_methods.remove(methods_match_dict[apk_method])
                        methods_match_dict[apk_method] = lib_method
                        lib_match_methods.append(lib_method)
                        break

                    apk_method_opcodes: list = apk_method_info[1]
                    lib_method_opcodes: list = lib_method_info[1]
                    sim_op = jaccard_similarity2(apk_method_opcodes, lib_method_opcodes)

                    apk_method_strings: list = apk_method_info[2]
                    lib_method_strings: list = lib_method_info[2]
                    sim_str = jaccard_similarity2(apk_method_strings, lib_method_strings)
                    sim = (sim_op + sim_str) / 2

                    if sim >= method_similar:
                        if sim > max_method_sim:
                            if apk_method in methods_match_dict:
                                lib_match_methods.remove(methods_match_dict[apk_method])
                            methods_match_dict[apk_method] = lib_method
                            lib_match_methods.append(lib_method)
                            max_method_sim = sim
                    elif apk_method not in methods_match_dict:
                        overlap_op_sim = calculate_intersection_ratio(lib_method_opcodes, apk_method_opcodes)
                        overlap_str_sim = calculate_intersection_ratio(lib_method_strings, apk_method_strings)
                        overlap_sim = (overlap_op_sim + overlap_str_sim) / 2
                        if overlap_sim >= method_similar:
                            methods_tomatch_dict.setdefault(apk_method, []).append(lib_method)

                keys_to_remove = [m for m in methods_tomatch_dict if m in methods_match_dict]
                for key in keys_to_remove:
                    methods_tomatch_dict.pop(key, None)

                matched_or_pending = set(methods_match_dict.keys()) | set(methods_tomatch_dict.keys())
                current_weight = 0.0
                for method_name in matched_or_pending:
                    current_weight += float(apk_class_methods_dict[method_name][3])
                remaining_weight = max(0.0, class_weight - processed_method_weight)
                if (current_weight + remaining_weight) < class_required:
                    if stats is not None:
                        stats["coarse_early_stop_class_upper_bound"] = int(
                            stats.get("coarse_early_stop_class_upper_bound", 0)
                        ) + 1
                    break

            match_methods_weight = 0.0
            for apk_method in methods_match_dict.keys():
                match_methods_weight += float(apk_class_methods_dict[apk_method][3])
            for apk_method in methods_tomatch_dict.keys():
                match_methods_weight += float(apk_class_methods_dict[apk_method][3])

            class_sim = (match_methods_weight / class_weight) if class_weight > 0 else 0.0
            if class_sim >= class_similar:
                lib_match_classes.add(lib_class)
                class_match_dict[apk_class] = [methods_match_dict, methods_tomatch_dict]

        if len(class_match_dict) != 0:
            lib_class_match_dict[lib_class] = class_match_dict
            matched_possible += class_weight_in_lib
        if shared_coarse_on:
            coarse_cache[coarse_key] = {
                "abstract_matched": False,
                "class_match_dict": copy.deepcopy(class_match_dict),
            }
            second_layer_ctx["coarse_misses"] = int(second_layer_ctx.get("coarse_misses", 0)) + 1
            if stats is not None:
                stats["shared_coarse_misses"] = int(stats.get("shared_coarse_misses", 0)) + 1

        if stats is not None:
            stats["coarse_matched_opcodes"] = float(matched_possible)
            stats["coarse_remaining_upper_bound_opcodes"] = float(max(0.0, remaining_possible))
            stats["coarse_upper_bound_opcodes"] = float(max(0.0, matched_possible + remaining_possible))

    if stats is not None and "coarse_upper_bound_opcodes" not in stats:
        stats["coarse_matched_opcodes"] = float(matched_possible)
        stats["coarse_remaining_upper_bound_opcodes"] = float(max(0.0, remaining_possible))
        stats["coarse_upper_bound_opcodes"] = float(max(0.0, matched_possible + remaining_possible))

    return lib_match_classes, abstract_lib_match_classes, lib_class_match_dict


def check_method_invoke_times_and_length(method_name, lib_classes_dict):
    class_name = method_name[:method_name.rfind(".")]
    invoke_method_length_limits = [10000, 28, 16, 12, 10]
    # invoke_method_length_limits = [10000, 28, 16, 12, 10 ,10 ,10]
    if class_name not in lib_classes_dict.keys():
        return False
    # This class does not have a method that can be inlined.
    if len(lib_classes_dict[class_name]) < 5:
        return False

    # Handling the case where the method name is not in the dictionary
    if method_name not in lib_classes_dict[class_name][4].keys():
        return False
    # Indicates that the method has not been called
    if len(lib_classes_dict[class_name][4][method_name]) <= 5:
        return False
    invoke_time, invoke_method_length = lib_classes_dict[class_name][4][method_name][5]
    if invoke_time >= 5:
        return False
    else:
        # invoke_method_length = lib_classes_dict[class_name][4][method_name][3]
        return invoke_method_length <= invoke_method_length_limits[invoke_time - 1]


def check_method_access_flags(method_name, lib_classes_dict):
    class_name = method_name[:method_name.rfind(".")]
    if class_name not in lib_classes_dict.keys():
        return False
    if len(lib_classes_dict[class_name]) < 5:
        return False

    if method_name not in lib_classes_dict[class_name][4].keys():
        return False
    if len(lib_classes_dict[class_name][4][method_name]) < 5:
        return False
    # Locked on call, no inlining
    if "synchronized" in lib_classes_dict[class_name][4][method_name][4]:
        return False

    return True


def get_method_action(node, node_dict, method_action_dict, Lib_methods_string: dict, route_method_set, invoke_length,
                      lib_classes_dict, isInlined=False):
    method_name = node[:node.rfind("_")]
    node_num = int(node[node.rfind("_") + 1:])
    cur_action_seq: list = node_dict[node][0]
    callees = []
    # delete move-result in cur_action_seq
    if isInlined and node_num != 1 and len(cur_action_seq) > 0 and 10 <= cur_action_seq[0] <= 12:
        cur_action_seq = cur_action_seq[1:]

    if node.endswith("_1"):  # Indicates that the call entered a new method
        if method_name in method_action_dict:
            return method_action_dict[method_name]
        route_method_set.add(method_name)

    invoke_method_name = node_dict[node][1]
    cur_invoke_len = invoke_length

    doInline = False
    if invoke_method_name != [] and invoke_method_name not in route_method_set and invoke_method_name + "_1" in node_dict \
            and invoke_length <= 20 \
            and check_method_invoke_times_and_length(invoke_method_name, lib_classes_dict) \
            and check_method_access_flags(invoke_method_name, lib_classes_dict):
        callees.append(invoke_method_name)
        doInline = True
        invoke_length += 1
        seq,sub_callees = get_method_action(invoke_method_name + "_1", node_dict, method_action_dict, Lib_methods_string,
                                route_method_set,
                                invoke_length, lib_classes_dict)
        callees.extend(sub_callees)

        # Remove the "invoke-virtual" at the end of cur_action_seq
        cur_action_seq = cur_action_seq[:-1]
        # delete the return statement in callee
        if len(seq) > 0:
            seq_last_opcode: int = seq[-1]
            if 14 <= seq_last_opcode <= 17:
                seq = seq[:-1]

            cur_action_seq = cur_action_seq + seq

    next_node = method_name + "_" + str(node_num + 1)
    if next_node in node_dict:
        seq, sub_callees = get_method_action(next_node, node_dict, method_action_dict, Lib_methods_string, route_method_set,
                                cur_invoke_len,
                                lib_classes_dict, doInline)

        cur_action_seq = cur_action_seq + seq
        callees.extend(sub_callees)
    if doInline:
        Lib_methods_string[method_name] = Lib_methods_string[method_name] + Lib_methods_string[invoke_method_name]
    if node.endswith("_1"):
        # method_action_dict[method_name] = deal_opcode_deq(cur_action_seq)
        method_action_dict[method_name] = (cur_action_seq, callees)
        route_method_set.remove(method_name)

    return cur_action_seq, callees


def get_methods_action(method_list, lib_obj: ThirdLib, Lib_methods_string: dict):
    method_action_dict = {}
    lib_classes_dict = lib_obj.classes_dict
    for method in method_list:
        get_method_action(method + "_1", lib_obj.nodes_dict, method_action_dict, Lib_methods_string, set(), 0,
                          lib_classes_dict)

    return method_action_dict


# Fine-grained matching
def fine_match(
    apk_obj,
    lib_obj,
    lib_class_match_dict,
    LOGGER,
    stats: Optional[dict] = None,
    min_required_opcodes: Optional[float] = None,
    abstract_match_opcodes: float = 0.0,
):
    apk_classes_dict = apk_obj.classes_dict
    lib_classes_dict = lib_obj.classes_dict
    lib_pre_methods = set()
    if min_required_opcodes is None:
        min_required_opcodes = float(lib_obj.lib_opcode_num) * float(lib_similar)

    apk_methods_action = {}
    apk_methods_string = {}
    lib_mathods_string = {}
    for lib_class in lib_obj.classes_dict:
        if len(lib_classes_dict[lib_class]) == 2:
            continue
        for lib_method in lib_obj.classes_dict[lib_class][4]:
            lib_mathods_string[lib_method] = lib_classes_dict[lib_class][4][lib_method][2]

    for lib_class in lib_class_match_dict:
        for apk_class in lib_class_match_dict[lib_class]:
            # only to match the methods in the pass the overlap filter
            for apk_method in lib_class_match_dict[lib_class][apk_class][1].keys():
                apk_methods_action[apk_method] = apk_classes_dict[apk_class][3][apk_method][1]
                apk_methods_string[apk_method] = apk_classes_dict[apk_class][3][apk_method][2]
            for lib_methods in lib_class_match_dict[lib_class][apk_class][1].values():
                lib_pre_methods.update(set(list(lib_methods)))

    LOGGER.debug("Cross-Inlining...")
    lib_methods_action = get_methods_action(lib_pre_methods, lib_obj, lib_mathods_string)
    tp = fp = tn = fn = 0


    lib_class_match_result = {}
    finish_apk_classes = []
    lib_match_methods_map = {}
    ordered_lib_classes = sorted(
        lib_class_match_dict.keys(),
        key=lambda cls: _class_weight(cls, lib_classes_dict),
        reverse=True,
    )
    remaining_possible = float(sum(_class_weight(cls, lib_classes_dict) for cls in ordered_lib_classes))
    confirmed_possible = 0.0

    for lib_class in ordered_lib_classes:
        class_weight = float(_class_weight(lib_class, lib_classes_dict))
        remaining_possible -= class_weight
        lib_match_methods_map[lib_class] = {}
        max_match_class_opcodes = 0
        match_apk_class = ""
        if stats is not None:
            stats["fine_lib_classes_scanned"] = int(stats.get("fine_lib_classes_scanned", 0)) + 1
        # Filter one-to-many matches from apk class to lib class to one-to-one matches
        for apk_class in lib_class_match_dict[lib_class]:
            lib_match_methods_map[lib_class][apk_class] = set()

            if apk_class in finish_apk_classes:
                continue

            cur_match_class_opcodes = 0
            for apk_method, lib_method in lib_class_match_dict[lib_class][apk_class][0].items():
                cur_match_class_opcodes += lib_classes_dict[lib_class][4][lib_method][3]

            tomatch_upper_bound = 0.0
            for apk_method, lib_methods in lib_class_match_dict[lib_class][apk_class][1].items():
                max_weight = 0
                for lib_method in lib_methods:
                    try:
                        max_weight = max(max_weight, int(lib_classes_dict[lib_class][4][lib_method][3]))
                    except Exception:
                        continue
                tomatch_upper_bound += max_weight
            consumed_tomatch_bound = 0.0

            # For the apk method that tomatches in a coarse-grained match, find the single most matching lib method
            lib_match_methods = []
            for apk_method, lib_methods in lib_class_match_dict[lib_class][apk_class][1].items():
                apk_method_opcodes: list = apk_methods_action[apk_method]
                apk_mathod_strings: list = apk_methods_string[apk_method]
                LOGGER.debug("apk_method: %s", apk_method_opcodes)
                max_method_sim = -1
                max_method_name = None
                match_lib_method = " "
                match_lib_callees = []
                match_lib_method_opcodes = []
                TP = FP = TN = FN = 0
                for lib_method in lib_methods:
                    if stats is not None:
                        stats["fine_method_pairs"] = int(stats.get("fine_method_pairs", 0)) + 1
                    if lib_method in lib_match_methods:
                        continue
                    lib_method_opcodes, callees = lib_methods_action[lib_method]
                    lib_method_strings: list = lib_mathods_string[lib_method]
                    # lib_method_opcodes = lib_classes_dict[lib_class][4][lib_method][1]
                    # callees = []
                    # lib_method_strings: set = lib_classes_dict[lib_class][4][lib_method][2]
                    LOGGER.debug("lib_method: %s", lib_method_opcodes)
                    # if match(apk_method_opcodes, lib_method_opcodes, opcode_dict):
                    sim_opc = jaccard_similarity(apk_method_opcodes, lib_method_opcodes)
                    sim_str = jaccard_similarity(apk_mathod_strings, lib_method_strings)

                    # if (apk_method == lib_method):
                    #     print(f'{apk_method} {lib_method} {sim}')
                    sim = 0.5 * sim_opc + 0.5 * sim_str
                    if sim >= method_similar and sim > max_method_sim:
                        if match_lib_method == " ":
                            match_lib_method = lib_method
                            match_lib_callees = callees
                            match_lib_method_opcodes = lib_method_opcodes
                            lib_match_methods.append(match_lib_method)
                            max_method_sim = sim
                            max_method_name = lib_method
                        # Indicates that methods with previous matches have been stored in lib_match_methods
                        else:
                            lib_match_methods.remove(match_lib_method)
                            match_lib_method = lib_method
                            lib_match_methods.append(match_lib_method)
                            match_lib_callees = callees
                            max_method_sim = sim
                            max_method_name = lib_method

                if match_lib_method != " ":
                    # if(apk_method==match_lib_method):
                    #     print(f'{apk_method} <---> {match_lib_method} :{max_method_sim}')
                    #     print(f'{apk_method_opcodes}')
                    #     print(f'{match_lib_method_opcodes}')
                    lib_match_methods.append(match_lib_method)
                    lib_match_methods_map[lib_class][apk_class].add(
                        (apk_method, match_lib_method, tuple(match_lib_callees)))
                    cur_match_class_opcodes += lib_classes_dict[lib_class][4][match_lib_method][3]
                    for callee in match_lib_callees:
                        callee_class = callee[:callee.rfind(".")]
                        cur_match_class_opcodes += lib_classes_dict[callee_class][4][callee][3]
                local_upper = 0
                for lib_method in lib_methods:
                    try:
                        local_upper = max(local_upper, int(lib_classes_dict[lib_class][4][lib_method][3]))
                    except Exception:
                        continue
                consumed_tomatch_bound += local_upper
                if (cur_match_class_opcodes + max(0.0, tomatch_upper_bound - consumed_tomatch_bound)) <= max_match_class_opcodes:
                    if stats is not None:
                        stats["fine_early_stop_apk_class_upper_bound"] = int(
                            stats.get("fine_early_stop_apk_class_upper_bound", 0)
                        ) + 1
                    break

            if cur_match_class_opcodes > max_match_class_opcodes:
                max_match_class_opcodes = cur_match_class_opcodes
                match_apk_class = apk_class

        if match_apk_class == "":
            continue

        # if lib_class == match_apk_class:
        #     print(f"TP@ {lib_class} <---> {match_apk_class} :{max_match_class_opcodes}")
        # elif max_match_class_opcodes > 10:
        #     print(f"FP@ {lib_class} <---> {match_apk_class} :{max_match_class_opcodes}")

        match_info = [match_apk_class, max_match_class_opcodes]
        # print(f'{lib_class} <---> {match_apk_class} :{max_match_class_opcodes}')
        # print(lib_match_methods_map[lib_class][match_apk_class])
        lib_class_match_result[lib_class] = match_info
        finish_apk_classes.append(match_apk_class)
        confirmed_possible += float(max_match_class_opcodes)
        if stats is not None:
            stats["fine_confirmed_opcodes"] = float(confirmed_possible + float(abstract_match_opcodes))
            stats["fine_remaining_upper_bound_opcodes"] = float(max(0.0, remaining_possible))
            stats["fine_upper_bound_opcodes"] = float(
                max(0.0, confirmed_possible + float(abstract_match_opcodes) + remaining_possible)
            )
        if (confirmed_possible + float(abstract_match_opcodes) + remaining_possible) < float(min_required_opcodes):
            if stats is not None:
                stats["fine_early_stop_upper_bound"] = int(stats.get("fine_early_stop_upper_bound", 0)) + 1
                if not stats.get("early_stop_reason"):
                    stats["early_stop_reason"] = "fine_upper_bound"
            break
    if stats is not None and "fine_upper_bound_opcodes" not in stats:
        stats["fine_confirmed_opcodes"] = float(confirmed_possible + float(abstract_match_opcodes))
        stats["fine_remaining_upper_bound_opcodes"] = float(max(0.0, remaining_possible))
        stats["fine_upper_bound_opcodes"] = float(
            max(0.0, confirmed_possible + float(abstract_match_opcodes) + remaining_possible)
        )
    LOGGER.info(f'{lib_obj.lib_name} fp:{fp} fn:{fn} tp:{tp} tn:{tn}')
    return lib_class_match_result


def detect_with_trace(
    apk_obj,
    lib_obj,
    LOGGER,
    coarse_evidence: Optional[dict] = None,
    second_layer_ctx: Optional[dict] = None,
    version_rel_path: str = "",
    third_layer_runtime: Optional[dict] = None,
    third_layer_view=None,
):
    """
    Layered detection pipeline:
    fast detect(anchor) -> mid detect(pre/coarse) -> full detect(fine match).
    """
    started = time.perf_counter()
    third_layer_flags = _resolve_third_layer_flags(third_layer_runtime)
    trace: Dict[str, object] = {
        "lib": lib_obj.lib_name,
        "libloom_mode": LIBLOOM_MODE,
        "libloom_downstream_influence": False,
        "libloom_candidate_classes_used": 0,
        "libloom_pkg_candidates_used_in_detect": 0,
        "libloom_ub_tightening_used": 0.0,
        "libloom_family_only_strict": False,
        "decision": "unknown",
        "hit": False,
        "safe_pruned": False,
        "pre_match_rate": 0.0,
        "coarse_match_rate": 0.0,
        "final_rate": 0.0,
        "upper_bound_rate": 1.0,
        "stage_ms": {},
        "early_stop_reason": "",
        "ub_tightening_from_libloom": 0.0,
        "libloom_assisted_safe_prune": False,
        "second_layer_enabled": bool(SECOND_LAYER_ENABLE),
        "shared_prematch_enabled": bool(SHARED_PREMATCH_ENABLE and second_layer_ctx),
        "shared_coarsematch_enabled": bool(SHARED_COARSEMATCH_ENABLE and second_layer_ctx),
        "family_shared_pre_hits": 0,
        "family_shared_coarse_hits": 0,
        "version_delta_only": False,
        "version_delta_only_count": 0,
        "safe_prune_coarse_block_upper_bound": 0,
        "shared_core_classes_count": int(second_layer_ctx.get("shared_core_classes_count", 0)) if second_layer_ctx else 0,
        "delta_classes_count": int(second_layer_ctx.get("delta_classes_count", {}).get(version_rel_path, 0)) if second_layer_ctx else 0,
        "delta_modules_count": 0,
        "third_layer_enabled": bool(third_layer_flags.get("third_layer_enabled", False)),
        "sad_candidate_list_enabled": bool(third_layer_flags.get("sad_candidate_list_enabled", False)),
        "safe_class_ub_enabled": bool(third_layer_flags.get("safe_class_ub_enabled", False)),
        "robust_replay_enabled": bool(third_layer_flags.get("robust_replay_enabled", False)),
        "third_layer_risk_gate_enabled": bool(third_layer_flags.get("third_layer_risk_gate_enabled", False)),
        "third_layer_family_risk": str((third_layer_runtime or {}).get("third_layer_family_risk", "")),
        "third_layer_aggressive_narrow_enabled": bool(
            (third_layer_runtime or {}).get("third_layer_aggressive_narrow_enabled", False)
        ),
        "third_layer_trace_enabled": bool(third_layer_flags.get("third_layer_trace_enabled", False)),
        "third_layer_hard_family_only_enabled": bool(
            third_layer_flags.get("third_layer_hard_family_only_enabled", False)
        ),
        "third_layer_replay_mode": str(third_layer_flags.get("replay_mode", "")),
        "third_layer_family_gate_enabled": bool((third_layer_runtime or {}).get("third_layer_family_enabled", False)),
        "third_layer_family_gate_reason": str((third_layer_runtime or {}).get("third_layer_family_gate_reason", "")),
        "candidate_classes_generated": 0,
        "heuristic_empty_candidate_classes": 0,
        "safe_empty_candidate_classes": 0,
        "ub_tightening_from_class": 0.0,
        "third_layer_downstream_influence": False,
        "third_layer_suspected": False,
        "robust_replay_triggered": 0,
        "robust_replay_reason": "",
        "replay_confirmed": False,
        "replay_rejected": False,
    }
    result = {}
    stats: Dict[str, object] = {}

    def _finalize() -> tuple[dict, Dict[str, object]]:
        trace["total_ms"] = round((time.perf_counter() - started) * 1000, 3)
        trace.update(stats)

        if LIBLOOM_FAMILY_ONLY:
            trace["libloom_downstream_influence"] = False
            trace["libloom_candidate_classes_used"] = 0
            trace["libloom_pkg_candidates_used_in_detect"] = 0
            trace["libloom_ub_tightening_used"] = 0.0
        else:
            trace["libloom_downstream_influence"] = bool(
                trace.get("libloom_downstream_influence", False)
                or int(trace.get("libloom_candidate_classes_used", 0) or 0) > 0
                or int(trace.get("libloom_pkg_candidates_used_in_detect", 0) or 0) > 0
                or float(trace.get("libloom_ub_tightening_used", 0.0) or 0.0) > 0.0
            )

        trace["libloom_family_only_strict"] = bool(
            LIBLOOM_FAMILY_ONLY
            and not bool(trace.get("libloom_downstream_influence", False))
            and int(trace.get("libloom_candidate_classes_used", 0) or 0) == 0
            and int(trace.get("libloom_pkg_candidates_used_in_detect", 0) or 0) == 0
            and float(trace.get("libloom_ub_tightening_used", 0.0) or 0.0) == 0.0
        )
        if bool(trace.get("replay_confirmed", False)):
            trace["third_layer_status"] = "replay_confirmed"
        elif bool(trace.get("replay_rejected", False)):
            trace["third_layer_status"] = "replay_rejected"
        elif bool(trace.get("third_layer_suspected", False)):
            trace["third_layer_status"] = "third_layer_suspected"
        elif bool(trace.get("third_layer_enabled", False)):
            trace["third_layer_status"] = "baseline_confirmed"
        else:
            trace["third_layer_status"] = "third_layer_off"
        return result, trace

    if len(lib_obj.classes_dict) == 0:
        trace["decision"] = "empty_lib"
        return _finalize()

    lib_opcode_num = float(lib_obj.lib_opcode_num)
    lib_classes_dict = lib_obj.classes_dict
    min_required = lib_opcode_num * float(lib_similar)
    if lib_obj.interface_lib:
        min_required = lib_opcode_num
    required_rate = (min_required / lib_opcode_num) if lib_opcode_num > 0 else 1.0

    libloom_candidate_classes = {}
    libloom_candidate_packages = {}
    libloom_safe_signals = {}
    if LIBLOOM_ASSIST_DETECT and isinstance(coarse_evidence, dict):
        detect_evidence = coarse_evidence.get("detect_consumable_evidence", coarse_evidence) or {}
        if isinstance(detect_evidence, dict):
            libloom_candidate_classes = detect_evidence.get("libloom_candidate_classes", {}) or {}
            libloom_candidate_packages = detect_evidence.get("libloom_candidate_packages", {}) or {}
            libloom_safe_signals = detect_evidence.get(
                "safe_bound_signals",
                detect_evidence.get("libloom_safe_signals", {}),
            ) or {}
        trace["libloom_hint_classes"] = int(len(libloom_candidate_classes))
        trace["libloom_hint_ub_safe"] = bool(libloom_safe_signals.get("ub_safe", False))
        trace["libloom_candidate_classes_used"] = int(len(libloom_candidate_classes))
        trace["libloom_pkg_candidates_used_in_detect"] = int(len(libloom_candidate_packages))
        if int(trace["libloom_candidate_classes_used"]) > 0 or int(trace["libloom_pkg_candidates_used_in_detect"]) > 0:
            trace["libloom_downstream_influence"] = True
    else:
        trace["libloom_hint_classes"] = 0
        trace["libloom_hint_ub_safe"] = False

    effective_libloom_candidates = libloom_candidate_classes if LIBLOOM_ASSIST_DETECT else None
    class_candidate_index = None
    if CANDIDATE_INDEX_ENABLED:
        try:
            class_candidate_index = build_apk_class_candidate_index(
                apk_obj,
                libloom_candidate_classes=effective_libloom_candidates,
            )
        except Exception:
            class_candidate_index = None

    if third_layer_view is not None and bool(third_layer_flags.get("sad_candidate_list_enabled", False)):
        trace["candidate_classes_generated"] = int(getattr(third_layer_view, "candidate_classes_generated", 0) or 0)
        trace["heuristic_empty_candidate_classes"] = int(
            len(getattr(third_layer_view, "heuristic_empty_candidate_classes", set()) or set())
        )
        trace["safe_empty_candidate_classes"] = int(
            len(getattr(third_layer_view, "safe_empty_candidate_classes", set()) or set())
        )
        trace["third_layer_downstream_influence"] = bool(
            int(trace["safe_empty_candidate_classes"]) > 0
            or float(trace.get("ub_tightening_from_class", 0.0) or 0.0) > 0.0
        )

    fast_filter_result = None
    if LAYERED_DETECT_ENABLED and FAST_STAGE_ENABLED:
        fast_started = time.perf_counter()
        anchor_summary = _build_lib_anchor_summary(lib_obj)
        anchor_classes = anchor_summary.get("classes", [])
        if anchor_classes:
            fast_filter_result = pre_match(
                apk_obj,
                lib_obj,
                LOGGER,
                target_classes=anchor_classes,
                stats=stats,
                libloom_candidate_classes=effective_libloom_candidates,
                second_layer_ctx=second_layer_ctx,
                version_rel_path=version_rel_path,
                class_candidate_index=class_candidate_index,
                third_layer_view=third_layer_view,
                third_layer_flags=third_layer_flags,
            )
            anchor_matched_weight = float(_calc_match_opcodes(lib_obj, fast_filter_result))
            anchor_weight = float(anchor_summary.get("anchor_weight", 0))
            max_possible = anchor_matched_weight + max(0.0, lib_opcode_num - anchor_weight)
            anchor_hits = len(fast_filter_result or {})
            coarse_robust = float((coarse_evidence or {}).get("robust", 0.0))

            trace["anchor_total_classes"] = len(anchor_classes)
            trace["anchor_hit_classes"] = anchor_hits
            trace["anchor_match_rate"] = (anchor_matched_weight / lib_opcode_num) if lib_opcode_num > 0 else 0.0
            trace["anchor_upper_bound_rate"] = (max_possible / lib_opcode_num) if lib_opcode_num > 0 else 0.0
            trace["coarse_robust"] = coarse_robust

            if max_possible < min_required:
                trace["decision"] = "safe_prune_fast_upper_bound"
                trace["safe_pruned"] = True
                trace["early_stop_reason"] = "fast_upper_bound"
                trace["upper_bound_rate"] = trace["anchor_upper_bound_rate"]
            elif anchor_hits < ANCHOR_MIN_HITS and coarse_robust < FAST_MIN_COARSE_ROBUST:
                # Heuristic signal only; no final reject in safe mode.
                trace["heuristic_anchor_low_confidence"] = True
        trace["stage_ms"]["fast_detect_ms"] = round((time.perf_counter() - fast_started) * 1000, 3)

    if str(trace.get("decision", "")).startswith("safe_prune_fast"):
        return _finalize()

    pre_started = time.perf_counter()
    filter_result = pre_match(
        apk_obj,
        lib_obj,
        LOGGER,
        stats=stats,
        libloom_candidate_classes=effective_libloom_candidates,
        second_layer_ctx=second_layer_ctx,
        version_rel_path=version_rel_path,
        class_candidate_index=class_candidate_index,
        third_layer_view=third_layer_view,
        third_layer_flags=third_layer_flags,
    )
    trace["stage_ms"]["pre_match_ms"] = round((time.perf_counter() - pre_started) * 1000, 3)
    pre_match_opcodes = float(_calc_match_opcodes(lib_obj, filter_result))
    pre_match_rate = (pre_match_opcodes / lib_opcode_num) if lib_opcode_num > 0 else 0.0
    trace["pre_match_rate"] = pre_match_rate

    pre_bound = build_bound_state(
        matched_opcodes=pre_match_opcodes,
        remaining_upper_bound_opcodes=0.0,
        total_opcodes=lib_opcode_num,
    )
    pre_bound_tightened, pre_delta = tighten_upper_bound_with_libloom(
        pre_bound,
        libloom_safe_signals,
        allow_unsafe_hint=LIBLOOM_ALLOW_UNSAFE_UB_TIGHTEN,
    )
    if pre_delta > 0:
        trace["ub_tightening_from_libloom"] = float(trace.get("ub_tightening_from_libloom", 0.0)) + float(pre_delta)
        trace["libloom_ub_tightening_used"] = float(trace.get("libloom_ub_tightening_used", 0.0)) + float(pre_delta)
        trace["libloom_downstream_influence"] = True
        stats["ub_tightening_from_libloom"] = float(stats.get("ub_tightening_from_libloom", 0.0)) + float(pre_delta)
        pre_bound = pre_bound_tightened
    trace["upper_bound_rate"] = pre_bound.upper_bound_rate
    if is_safe_prunable(pre_bound, required_rate):
        trace["decision"] = "safe_prune_pre_upper_bound"
        trace["safe_pruned"] = True
        if pre_delta > 0:
            trace["libloom_assisted_safe_prune"] = True
        trace["early_stop_reason"] = "pre_match_threshold"
        return _finalize()
    if not SAFE_PRUNING_MODE and pre_match_rate < required_rate:
        trace["decision"] = "mid_reject_pre_match"
        trace["early_stop_reason"] = "pre_match_threshold"
        return _finalize()

    coarse_started = time.perf_counter()
    lib_match_classes, abstract_lib_match_classes, lib_class_match_dict = coarse_match(
        apk_obj,
        lib_obj,
        filter_result,
        LOGGER,
        stats=stats,
        min_required_opcodes=min_required,
        second_layer_ctx=second_layer_ctx,
        version_rel_path=version_rel_path,
        third_layer_view=third_layer_view,
        third_layer_flags=third_layer_flags,
    )
    trace["stage_ms"]["coarse_match_ms"] = round((time.perf_counter() - coarse_started) * 1000, 3)

    abstract_match_opcodes = 0.0
    for abstract_class in abstract_lib_match_classes:
        abstract_match_opcodes += float(len(lib_classes_dict[abstract_class][0]) * abstract_method_weight)

    lib_coarse_match_opcode_num = 0.0
    for lib_class in lib_match_classes:
        lib_coarse_match_opcode_num += float(lib_classes_dict[lib_class][2])
    lib_coarse_match_opcode_num += abstract_match_opcodes
    lib_coarse_match_rate = (lib_coarse_match_opcode_num / lib_opcode_num) if lib_opcode_num > 0 else 0.0
    trace["coarse_match_rate"] = lib_coarse_match_rate
    trace["ub_tightening_from_class"] = float(stats.get("ub_tightening_from_class", 0.0) or 0.0)
    if trace["ub_tightening_from_class"] > 0.0:
        trace["third_layer_downstream_influence"] = True

    coarse_upper = float(stats.get("coarse_upper_bound_opcodes", pre_match_opcodes))
    coarse_bound = build_bound_state(
        matched_opcodes=coarse_upper,
        remaining_upper_bound_opcodes=0.0,
        total_opcodes=lib_opcode_num,
    )
    coarse_bound_tightened, coarse_delta = tighten_upper_bound_with_libloom(
        coarse_bound,
        libloom_safe_signals,
        allow_unsafe_hint=LIBLOOM_ALLOW_UNSAFE_UB_TIGHTEN,
    )
    if coarse_delta > 0:
        trace["ub_tightening_from_libloom"] = float(trace.get("ub_tightening_from_libloom", 0.0)) + float(coarse_delta)
        trace["libloom_ub_tightening_used"] = float(trace.get("libloom_ub_tightening_used", 0.0)) + float(coarse_delta)
        trace["libloom_downstream_influence"] = True
        stats["ub_tightening_from_libloom"] = float(stats.get("ub_tightening_from_libloom", 0.0)) + float(coarse_delta)
        coarse_bound = coarse_bound_tightened
    trace["coarse_upper_bound_rate"] = coarse_bound.upper_bound_rate
    if is_safe_prunable(coarse_bound, required_rate):
        trace["decision"] = "safe_prune_coarse_upper_bound"
        trace["safe_pruned"] = True
        if coarse_delta > 0:
            trace["libloom_assisted_safe_prune"] = True
        trace["early_stop_reason"] = trace.get("early_stop_reason") or "coarse_upper_bound"
        trace["upper_bound_rate"] = coarse_bound.upper_bound_rate
        return _finalize()
    if not SAFE_PRUNING_MODE and lib_coarse_match_rate < required_rate:
        trace["decision"] = "mid_reject_coarse_match"
        trace["early_stop_reason"] = trace.get("early_stop_reason") or "coarse_threshold"
        return _finalize()

    fine_started = time.perf_counter()
    lib_class_match_result = fine_match(
        apk_obj,
        lib_obj,
        lib_class_match_dict,
        LOGGER,
        stats=stats,
        min_required_opcodes=min_required,
        abstract_match_opcodes=abstract_match_opcodes,
    )
    trace["stage_ms"]["fine_match_ms"] = round((time.perf_counter() - fine_started) * 1000, 3)

    final_match_opcodes = float(abstract_match_opcodes)
    for lib_class in lib_class_match_result:
        final_match_opcodes += float(lib_class_match_result[lib_class][1])

    final_rate = (final_match_opcodes / lib_opcode_num) if lib_opcode_num > 0 else 0.0
    trace["final_rate"] = final_rate
    min_lib_match = float(lib_similar)
    if lib_obj.interface_lib:
        min_lib_match = 1.0

    if final_rate >= min_lib_match:
        result[lib_obj.lib_name] = [final_match_opcodes, lib_opcode_num, final_rate]
        trace["decision"] = "full_hit"
        trace["hit"] = True
    else:
        fine_upper_rate = float(
            build_bound_state(
                matched_opcodes=float(stats.get("fine_upper_bound_opcodes", final_match_opcodes)),
                remaining_upper_bound_opcodes=0.0,
                total_opcodes=lib_opcode_num,
            ).upper_bound_rate
        )
        fine_bound, fine_delta = tighten_upper_bound_with_libloom(
            build_bound_state(
                matched_opcodes=float(stats.get("fine_upper_bound_opcodes", final_match_opcodes)),
                remaining_upper_bound_opcodes=0.0,
                total_opcodes=lib_opcode_num,
            ),
            libloom_safe_signals,
            allow_unsafe_hint=LIBLOOM_ALLOW_UNSAFE_UB_TIGHTEN,
        )
        if fine_delta > 0:
            trace["ub_tightening_from_libloom"] = float(trace.get("ub_tightening_from_libloom", 0.0)) + float(fine_delta)
            trace["libloom_ub_tightening_used"] = float(trace.get("libloom_ub_tightening_used", 0.0)) + float(fine_delta)
            trace["libloom_downstream_influence"] = True
            stats["ub_tightening_from_libloom"] = float(stats.get("ub_tightening_from_libloom", 0.0)) + float(fine_delta)
            fine_upper_rate = fine_bound.upper_bound_rate
        if "fine_early_stop_upper_bound" in stats and fine_upper_rate < required_rate:
            trace["decision"] = "safe_prune_fine_upper_bound"
            trace["safe_pruned"] = True
            if fine_delta > 0:
                trace["libloom_assisted_safe_prune"] = True
            trace["upper_bound_rate"] = fine_upper_rate
            trace["early_stop_reason"] = trace.get("early_stop_reason") or "fine_upper_bound"
        else:
            trace["decision"] = "full_reject_final_rate"

    if third_layer_flags.get("third_layer_enabled", False):
        if not bool(trace.get("hit", False)):
            heuristic_empty = int(trace.get("heuristic_empty_candidate_classes", 0) or 0)
            safe_empty = int(trace.get("safe_empty_candidate_classes", 0) or 0)
            if heuristic_empty > safe_empty and float(trace.get("pre_match_rate", 0.0) or 0.0) >= max(0.0, required_rate - 0.05):
                trace["third_layer_suspected"] = True

    if second_layer_ctx and SECOND_LAYER_ENABLE:
        trace["family_shared_pre_hits"] = int(stats.get("shared_prematch_hits", 0))
        trace["family_shared_coarse_hits"] = int(stats.get("shared_coarse_hits", 0))
        trace["safe_prune_coarse_block_upper_bound"] = 1 if int(stats.get("coarse_early_stop_block_upper_bound", 0) or 0) > 0 else 0
        trace["shared_core_classes_count"] = int(second_layer_ctx.get("shared_core_classes_count", 0))
        trace["delta_classes_count"] = int(second_layer_ctx.get("delta_classes_count", {}).get(version_rel_path, 0))
        trace["delta_modules_count"] = 0

    return _finalize()


def detect(
    apk_obj,
    lib_obj,
    LOGGER,
    coarse_evidence: Optional[dict] = None,
    second_layer_ctx: Optional[dict] = None,
    version_rel_path: str = "",
    third_layer_runtime: Optional[dict] = None,
    third_layer_view=None,
):
    result, _ = detect_with_trace(
        apk_obj,
        lib_obj,
        LOGGER,
        coarse_evidence=coarse_evidence,
        second_layer_ctx=second_layer_ctx,
        version_rel_path=version_rel_path,
        third_layer_runtime=third_layer_runtime,
        third_layer_view=third_layer_view,
    )
    return result
def _is_compatible_lib_obj(obj) -> bool:
    if obj is None:
        return False
    schema_version = int(getattr(obj, "schema_version", 0) or 0)
    if schema_version > 0 and schema_version < LIB_PICKLE_SCHEMA_VERSION:
        return False
    return isinstance(getattr(obj, "classes_dict", None), dict)


def _is_compatible_apk_obj(obj) -> bool:
    if obj is None:
        return False
    schema_version = int(getattr(obj, "schema_version", 0) or 0)
    if schema_version > 0 and schema_version < APK_PICKLE_SCHEMA_VERSION:
        return False
    return isinstance(getattr(obj, "classes_dict", None), dict)


def _ensure_second_layer_fields_lib(obj) -> None:
    if obj is None:
        return
    if not hasattr(obj, "second_layer_schema_version"):
        try:
            obj.second_layer_schema_version = 1
        except Exception:
            pass
    if not hasattr(obj, "second_layer_summary") or not isinstance(getattr(obj, "second_layer_summary", None), dict):
        try:
            class_weights = {}
            for class_name, class_info in (getattr(obj, "classes_dict", {}) or {}).items():
                if len(class_info) == 2:
                    class_weights[class_name] = int(len(class_info[0]) * abstract_method_weight)
                elif len(class_info) > 2:
                    class_weights[class_name] = int(class_info[2])
            obj.second_layer_summary = {
                "schema_version": int(getattr(obj, "second_layer_schema_version", 1)),
                "total_classes": int(len(getattr(obj, "classes_dict", {}) or {})),
                "class_weights": class_weights,
            }
        except Exception:
            obj.second_layer_summary = {}
    if not hasattr(obj, "second_layer_static_meta") or not isinstance(getattr(obj, "second_layer_static_meta", None), dict):
        try:
            obj.second_layer_static_meta = {
                "schema_version": int(getattr(obj, "second_layer_schema_version", 1)),
                "class_count": int(len(getattr(obj, "classes_dict", {}) or {})),
            }
        except Exception:
            obj.second_layer_static_meta = {}


def _ensure_second_layer_fields_apk(obj) -> None:
    if obj is None:
        return
    if not hasattr(obj, "second_layer_schema_version"):
        try:
            obj.second_layer_schema_version = 1
        except Exception:
            pass
    if not hasattr(obj, "second_layer_summary") or not isinstance(getattr(obj, "second_layer_summary", None), dict):
        try:
            class_weights = {}
            for class_name, class_info in (getattr(obj, "classes_dict", {}) or {}).items():
                if len(class_info) == 2:
                    class_weights[class_name] = int(len(class_info[0]) * abstract_method_weight)
                elif len(class_info) > 2:
                    class_weights[class_name] = int(class_info[2])
            obj.second_layer_summary = {
                "schema_version": int(getattr(obj, "second_layer_schema_version", 1)),
                "total_classes": int(len(getattr(obj, "classes_dict", {}) or {})),
                "class_weights": class_weights,
            }
        except Exception:
            obj.second_layer_summary = {}
    if not hasattr(obj, "second_layer_static_meta") or not isinstance(getattr(obj, "second_layer_static_meta", None), dict):
        try:
            obj.second_layer_static_meta = {
                "schema_version": int(getattr(obj, "second_layer_schema_version", 1)),
                "class_count": int(len(getattr(obj, "classes_dict", {}) or {})),
            }
        except Exception:
            obj.second_layer_static_meta = {}


def _ensure_third_layer_fields_lib(obj) -> None:
    if obj is None:
        return
    if not hasattr(obj, "third_layer_schema_version"):
        try:
            obj.third_layer_schema_version = int(LIB_THIRD_LAYER_SCHEMA_VERSION)
        except Exception:
            pass
    if not hasattr(obj, "third_layer_summary") or not isinstance(getattr(obj, "third_layer_summary", None), dict):
        try:
            second = getattr(obj, "second_layer_summary", {}) or {}
            obj.third_layer_summary = {
                "schema_version": int(getattr(obj, "third_layer_schema_version", LIB_THIRD_LAYER_SCHEMA_VERSION)),
                "class_proto_sketch": {},
                "sad_only": True,
                "family_shared": {
                    "shared_graph_ready": False,
                    "shared_node_count": int(len((second.get("class_weights", {}) or {}))),
                    "version_delta_ready": False,
                },
            }
        except Exception:
            obj.third_layer_summary = {}


def _ensure_third_layer_fields_apk(obj) -> None:
    if obj is None:
        return
    if not hasattr(obj, "third_layer_schema_version"):
        try:
            obj.third_layer_schema_version = int(APK_THIRD_LAYER_SCHEMA_VERSION)
        except Exception:
            pass
    if not hasattr(obj, "third_layer_summary") or not isinstance(getattr(obj, "third_layer_summary", None), dict):
        try:
            second = getattr(obj, "second_layer_summary", {}) or {}
            obj.third_layer_summary = {
                "schema_version": int(getattr(obj, "third_layer_schema_version", APK_THIRD_LAYER_SCHEMA_VERSION)),
                "class_proto_sketch": {},
                "sad_only": True,
                "family_graph_bridge": {
                    "schema_version": int(getattr(obj, "third_layer_schema_version", APK_THIRD_LAYER_SCHEMA_VERSION)),
                    "candidate_index_ready": True,
                },
            }
        except Exception:
            obj.third_layer_summary = {}


def _load_or_build_lib_obj(lib_dex_folder: str, lib: str, logger):
    # 扁平化 pickle 名称以支持嵌套目录结构
    flat_lib_name = lib.replace("/", "_").replace("\\", "_")
    lib_pickle_path = os.path.join(pickle_dir, flat_lib_name).replace(".dex", ".pkl")
    try:
        if os.path.exists(lib_pickle_path):
            with open(lib_pickle_path, 'rb') as file:
                lib_obj = pickle.load(file)
            if _is_compatible_lib_obj(lib_obj):
                _ensure_second_layer_fields_lib(lib_obj)
                _ensure_third_layer_fields_lib(lib_obj)
                return lib_obj
            logger.info("lib pickle schema outdated, rebuilding: %s", lib)
        lib_obj = ThirdLib(lib_dex_folder + "/" + lib, logger)
        _ensure_second_layer_fields_lib(lib_obj)
        _ensure_third_layer_fields_lib(lib_obj)
        try:
            pickle.dump(lib_obj, open(lib_pickle_path, 'wb'))
        except Exception as dump_err:
            logger.warning("Skip writing lib pickle %s: %s", lib_pickle_path, dump_err)
        return lib_obj
    except Exception as e:
        logger.error("Error loading/building lib %s: %s", lib, e)
        try:
            if os.path.exists(lib_pickle_path):
                os.remove(lib_pickle_path)
        except OSError:
            pass
        return None


def _build_lib_pickle_task(args):
    lib_dex_folder, lib = args
    logger = setup_logger()
    lib_obj = _load_or_build_lib_obj(lib_dex_folder, lib, logger)
    return lib, lib_obj is not None


def _build_all_tpl_pickles(lib_dex_folder: str, libs: Sequence[str], thread_num: int) -> dict:
    libs = list(libs or [])
    if not libs:
        return {
            "total": 0,
            "ok": 0,
            "failed": 0,
            "elapsed_ms": 0,
        }

    started = time.perf_counter()
    ok = 0
    failed = 0
    task_thread_num = min(max(1, int(thread_num)), len(libs))
    tasks = [(lib_dex_folder, lib) for lib in libs]
    with Pool(processes=task_thread_num, initializer=init_worker) as pool:
        for _, success in pool.imap_unordered(_build_lib_pickle_task, tasks):
            if success:
                ok += 1
            else:
                failed += 1

    return {
        "total": int(len(libs)),
        "ok": int(ok),
        "failed": int(failed),
        "elapsed_ms": int((time.perf_counter() - started) * 1000),
    }


def _runtime_tpl_cache_status(lib_dex_folder: str, libs: Sequence[str], logger) -> Tuple[bool, dict]:
    coarse_config = CoarseFilterConfig.from_env()
    bridge = LibloomBridge(logger=logger)
    require_coarse_index = bool(coarse_config.enabled)
    require_libloom_index = bool(bridge.enabled)
    libloom_meta_path = os.path.join(bridge.config.index_dir, "tpl_index.meta.json")

    ready, details = runtime_prewarm_status(
        lib_dex_folder=lib_dex_folder,
        rel_paths=libs,
        pickle_dir=pickle_dir,
        lib_schema_version=LIB_PICKLE_SCHEMA_VERSION,
        apk_schema_version=APK_PICKLE_SCHEMA_VERSION,
        require_coarse_index=require_coarse_index,
        coarse_index_path=os.path.join(coarse_index_dir(), "coarse_index.pkl"),
        require_libloom_index=require_libloom_index,
        libloom_index_path=bridge.config.index_dir,
        libloom_meta_path=libloom_meta_path,
    )
    details = dict(details or {})
    details["require_coarse_index"] = require_coarse_index
    details["require_libloom_index"] = require_libloom_index
    details["libloom_enabled"] = bool(bridge.enabled)
    details["libloom_mode"] = LIBLOOM_MODE
    details["coarse_index_dir"] = os.path.abspath(coarse_index_dir())
    details["libloom_index_dir"] = os.path.abspath(bridge.config.index_dir)
    details["pickle_dir"] = os.path.abspath(pickle_dir)
    try:
        second_layer_ready, second_layer_details = runtime_second_layer_status(
            lib_dex_folder=lib_dex_folder,
            rel_paths=libs,
            pickle_dir=pickle_dir,
            second_layer_schema_version=SECOND_LAYER_STATIC_SCHEMA_VERSION,
            second_layer_config_hash_value=second_layer_config_hash(_second_layer_static_config_snapshot()),
        )
    except Exception:
        second_layer_ready, second_layer_details = False, {"reasons": ["status_error"]}
    details["second_layer_ready"] = bool(second_layer_ready)
    details["second_layer_details"] = second_layer_details
    return bool(ready), details


def _prewarm_tpl_assets(
    lib_dex_folder: str,
    lib_groups: Dict[str, List[str]],
    thread_num: int,
    logger,
    force_rebuild: bool = False,
) -> dict:
    libs = [lib for versions in lib_groups.values() for lib in versions]
    libs = sorted(set(libs))

    if force_rebuild:
        old_manifest = load_prewarm_manifest()
        if old_manifest:
            logger.info("[libhunter] prewarm force rebuild: previous manifest ignored")
        try:
            shutil.rmtree(coarse_index_dir(), ignore_errors=True)
        except Exception:
            pass
        try:
            shutil.rmtree(libloom_index_dir(), ignore_errors=True)
        except Exception:
            pass
        try:
            shutil.rmtree(second_layer_cache_root_dir(), ignore_errors=True)
        except Exception:
            pass

    pickles_stats = _build_all_tpl_pickles(lib_dex_folder, libs, thread_num)

    coarse_engine, coarse_meta = _init_coarse_engine(
        lib_dex_folder,
        lib_groups,
        logger,
        prefer_cached_only=False,
    )

    bridge = LibloomBridge(logger=logger)
    libloom_ready = False
    libloom_metrics = {
        "enabled": bool(bridge.enabled),
        "index_ready": False,
        "error": "",
    }
    if bridge.enabled:
        libloom_ready, libloom_metrics = bridge.ensure_tpl_index(
            tpl_input_dir=lib_dex_folder,
            allow_build=True,
        )
    else:
        libloom_metrics["error"] = "disabled_or_missing_dependency"

    coarse_index_path = os.path.join(coarse_index_dir(), "coarse_index.pkl")
    coarse_snapshot = {}
    if coarse_engine is not None:
        try:
            coarse_snapshot = coarse_engine.config_snapshot()
        except Exception:
            coarse_snapshot = {}

    second_layer_cache_report = _ensure_second_layer_static_assets(
        lib_dex_folder=lib_dex_folder,
        lib_groups=lib_groups,
        logger=logger,
        allow_build=True,
        force_rebuild=force_rebuild,
    )
    second_layer_status = dict(second_layer_cache_report.get("status", {}) or {})
    second_layer_config_hash_value = str(second_layer_status.get("config_hash", "") or "")
    second_layer_layers = {
        "schema_version": int(second_layer_status.get("schema_version", 0) or 0),
        "algorithm_version": str(second_layer_status.get("algorithm_version", "")),
        "base_dir": str(second_layer_status.get("base_dir", "")),
        "layers": dict(second_layer_status.get("layers", {}) or {}),
        "config_snapshot": dict(second_layer_status.get("config_snapshot", {}) or {}),
        "config_hash": second_layer_config_hash_value,
        "family_shared_ready": bool(second_layer_cache_report.get("family_shared_ready", False)),
        "version_static_ready": bool(second_layer_cache_report.get("version_static_ready", False)),
        "pre_templates_ready": bool(second_layer_cache_report.get("pre_templates_ready", False)),
        "coarse_templates_ready": bool(second_layer_cache_report.get("coarse_templates_ready", False)),
        "ub_static_ready": bool(second_layer_cache_report.get("ub_static_ready", False)),
    }

    libloom_idx_dir = bridge.config.index_dir if bridge is not None else libloom_index_dir()
    libloom_meta_path = os.path.join(libloom_idx_dir, "tpl_index.meta.json")
    manifest_payload = build_prewarm_manifest(
        lib_dex_folder=lib_dex_folder,
        rel_paths=libs,
        pickle_dir=pickle_dir,
        coarse_index_path=coarse_index_path,
        coarse_config_snapshot=coarse_snapshot,
        lib_schema_version=LIB_PICKLE_SCHEMA_VERSION,
        apk_schema_version=APK_PICKLE_SCHEMA_VERSION,
        libloom_enabled=bool(bridge.enabled),
        libloom_mode=LIBLOOM_MODE,
        libloom_index_path=libloom_idx_dir,
        libloom_meta_path=libloom_meta_path,
        second_layer_schema_version=int(SECOND_LAYER_STATIC_SCHEMA_VERSION),
        second_layer_config_hash_value=second_layer_config_hash_value,
        second_layer_layers=second_layer_layers,
    )
    manifest_path = write_prewarm_manifest(manifest_payload)

    return {
        "tpl_libs": int(len(libs)),
        "pickles": pickles_stats,
        "coarse_index": coarse_meta,
        "libloom_index": {
            **libloom_metrics,
            "index_ready": bool(libloom_ready),
        },
        "second_layer_static": {
            **{k: v for k, v in second_layer_cache_report.items() if k != "assets"},
        },
        "manifest_path": manifest_path,
    }


_DETECT_APK_OBJ = None
_DETECT_LOGGER = None
_WORKER_FAMILY_SECOND_LAYER_CTX = {}
_WORKER_SECOND_LAYER_SEED = {}


def _init_detect_worker(apk_pickle_path: str, second_layer_seed_path: str = ""):
    global _DETECT_APK_OBJ, _DETECT_LOGGER, _WORKER_FAMILY_SECOND_LAYER_CTX, _WORKER_SECOND_LAYER_SEED
    _refresh_runtime_switches_from_env()
    _DETECT_LOGGER = setup_logger()
    with open(apk_pickle_path, 'rb') as file:
        _DETECT_APK_OBJ = pickle.load(file)
    _ensure_second_layer_fields_apk(_DETECT_APK_OBJ)
    _ensure_third_layer_fields_apk(_DETECT_APK_OBJ)
    _WORKER_FAMILY_SECOND_LAYER_CTX = {}
    _WORKER_SECOND_LAYER_SEED = {}
    if second_layer_seed_path and os.path.exists(second_layer_seed_path):
        try:
            with open(second_layer_seed_path, "rb") as sf:
                loaded_seed = pickle.load(sf)
            if isinstance(loaded_seed, dict):
                _WORKER_SECOND_LAYER_SEED = loaded_seed
        except Exception:
            _WORKER_SECOND_LAYER_SEED = {}
    if not _is_compatible_apk_obj(_DETECT_APK_OBJ):
        _DETECT_LOGGER.info("apk pickle schema is older than current schema; worker will continue with loaded object")


def _init_coarse_engine(
    lib_dex_folder: str,
    lib_groups: dict,
    logger,
    prefer_cached_only: bool = False,
) -> Tuple[Optional[CoarseFilterEngine], dict]:
    config = CoarseFilterConfig.from_env()
    if not config.enabled:
        return None, {
            "enabled": False,
            "index_cache_hit": False,
            "total_families": int(len(lib_groups)),
            "reused_families": 0,
            "rebuilt_families": 0,
            "elapsed_ms": 0,
            "index_path": os.path.abspath(os.path.join(coarse_index_dir(), "coarse_index.pkl")),
        }

    coarse_engine = CoarseFilterEngine(
        lib_dex_folder=lib_dex_folder,
        load_lib_obj=lambda rel_path: _load_or_build_lib_obj(lib_dex_folder, rel_path, logger),
        logger=logger,
        config=config,
        index_dir=coarse_index_dir(),
    )
    if prefer_cached_only and coarse_engine.load_cached_index():
        entries = (coarse_engine._index_data or {}).get("family_entries", {})  # noqa: SLF001
        stats = {
            "enabled": True,
            "total_families": int(len(entries)),
            "reused_families": int(len(entries)),
            "rebuilt_families": 0,
            "elapsed_ms": 0,
            "index_cache_hit": True,
            "index_path": os.path.abspath(coarse_engine.index_path),
            "index_dir": os.path.abspath(coarse_engine.index_dir),
            "load_mode": "cached_only",
        }
    else:
        stats = coarse_engine.ensure_index(lib_groups)
        stats["enabled"] = True
        stats["load_mode"] = "ensure_index"
    logger.info(
        "[libhunter] Coarse index ready: total=%d reused=%d rebuilt=%d elapsed=%dms cache_hit=%s mode=%s path=%s",
        stats.get("total_families", 0),
        stats.get("reused_families", 0),
        stats.get("rebuilt_families", 0),
        stats.get("elapsed_ms", 0),
        bool(stats.get("index_cache_hit", False)),
        str(stats.get("load_mode", "")),
        str(stats.get("index_path", "")),
    )
    return coarse_engine, stats


def _log_coarse_metrics(logger, metrics: dict):
    total_groups = metrics.get("coarse_total_groups", 0)
    candidate_groups = metrics.get("coarse_candidate_groups", 0)
    prune_ratio = metrics.get("coarse_prune_ratio", 0.0)
    elapsed_ms = metrics.get("coarse_elapsed_ms", 0)
    fallback_triggered = metrics.get("fallback_triggered", False)
    api_tokens_before = metrics.get("api_tokens_before", 0)
    api_tokens_after = metrics.get("api_tokens_after", 0)
    rerank_keep_count = metrics.get("rerank_keep_count", 0)
    libloom_mode = str(metrics.get("libloom_mode", "off"))
    tpl_prewarm_cache_ready = bool(metrics.get("tpl_prewarm_cache_ready", False))
    coarse_index_cache_hit = bool(metrics.get("coarse_index_cache_hit", False))
    coarse_index_load_mode = str(metrics.get("coarse_index_load_mode", ""))
    stage1_default_mode_used = bool(metrics.get("stage1_default_mode_used", False))
    second_layer_cache_load_elapsed_ms = int(metrics.get("second_layer_cache_load_elapsed_ms", 0) or 0)
    second_layer_cache_rebuild_count = int(metrics.get("second_layer_cache_rebuild_count", 0) or 0)
    string_quality = metrics.get("string_quality", {}) or {}
    adaptive_weights = metrics.get("adaptive_weights", {}) or {}

    # Also mirror coarse metrics to stdout so outer task logs can capture them.
    stdout_lines = [
        f"[libhunter] coarse_total_groups={total_groups}",
        f"[libhunter] coarse_candidate_groups={candidate_groups}",
        f"[libhunter] coarse_prune_ratio={prune_ratio:.4f}",
        f"[libhunter] coarse_elapsed_ms={elapsed_ms}",
        f"[libhunter] fallback_triggered={fallback_triggered}",
        f"[libhunter] api_tokens_before={api_tokens_before}",
        f"[libhunter] api_tokens_after={api_tokens_after}",
        f"[libhunter] rerank_keep_count={rerank_keep_count}",
        f"[libhunter] libloom_mode={libloom_mode}",
        f"[libhunter] tpl_prewarm_cache_ready={tpl_prewarm_cache_ready}",
        f"[libhunter] coarse_index_cache_hit={coarse_index_cache_hit}",
        f"[libhunter] coarse_index_load_mode={coarse_index_load_mode}",
        f"[libhunter] stage1_default_mode_used={stage1_default_mode_used}",
        f"[libhunter] second_layer_cache_load_elapsed_ms={second_layer_cache_load_elapsed_ms}",
        f"[libhunter] second_layer_cache_rebuild_count={second_layer_cache_rebuild_count}",
    ]

    logger.info("[libhunter] coarse_total_groups=%d", total_groups)
    logger.info("[libhunter] coarse_candidate_groups=%d", candidate_groups)
    logger.info("[libhunter] coarse_prune_ratio=%.4f", prune_ratio)
    logger.info("[libhunter] coarse_elapsed_ms=%d", elapsed_ms)
    logger.info("[libhunter] fallback_triggered=%s", fallback_triggered)
    logger.info("[libhunter] api_tokens_before=%d", api_tokens_before)
    logger.info("[libhunter] api_tokens_after=%d", api_tokens_after)
    logger.info("[libhunter] rerank_keep_count=%d", rerank_keep_count)
    logger.info("[libhunter] libloom_mode=%s", libloom_mode)
    logger.info("[libhunter] tpl_prewarm_cache_ready=%s", tpl_prewarm_cache_ready)
    logger.info("[libhunter] coarse_index_cache_hit=%s", coarse_index_cache_hit)
    logger.info("[libhunter] coarse_index_load_mode=%s", coarse_index_load_mode)
    logger.info("[libhunter] stage1_default_mode_used=%s", stage1_default_mode_used)
    logger.info("[libhunter] second_layer_cache_load_elapsed_ms=%d", second_layer_cache_load_elapsed_ms)
    logger.info("[libhunter] second_layer_cache_rebuild_count=%d", second_layer_cache_rebuild_count)
    if string_quality:
        stdout_lines.append(
            "[libhunter] string_quality=q_str="
            f"{float(string_quality.get('q_str', 0.0)):.4f} "
            f"low={bool(string_quality.get('is_low_quality', False))} "
            f"long_ratio={float(string_quality.get('long_ratio', 0.0)):.4f} "
            f"entropy_ratio={float(string_quality.get('high_entropy_ratio', 0.0)):.4f} "
            f"printable_ratio={float(string_quality.get('printable_ratio', 0.0)):.4f}"
        )
        logger.info(
            "[libhunter] string_quality=q_str=%.4f low=%s long_ratio=%.4f entropy_ratio=%.4f printable_ratio=%.4f",
            float(string_quality.get("q_str", 0.0)),
            bool(string_quality.get("is_low_quality", False)),
            float(string_quality.get("long_ratio", 0.0)),
            float(string_quality.get("high_entropy_ratio", 0.0)),
            float(string_quality.get("printable_ratio", 0.0)),
        )
    if adaptive_weights:
        stdout_lines.append(
            "[libhunter] adaptive_weights=w_str="
            f"{float(adaptive_weights.get('w_str', 0.0)):.4f} "
            f"w_api={float(adaptive_weights.get('w_api', 0.0)):.4f} "
            f"smooth={bool(adaptive_weights.get('smooth', False))}"
        )
        logger.info(
            "[libhunter] adaptive_weights=w_str=%.4f w_api=%.4f smooth=%s",
            float(adaptive_weights.get("w_str", 0.0)),
            float(adaptive_weights.get("w_api", 0.0)),
            bool(adaptive_weights.get("smooth", False)),
        )
    summary_line = (
        f"[libhunter] Coarse filter: {total_groups} -> {candidate_groups} groups "
        f"(pruned {prune_ratio * 100.0:.1f}%), {elapsed_ms}ms"
    )
    stdout_lines.append(summary_line)
    logger.info(
        "[libhunter] Coarse filter: %d -> %d groups (pruned %.1f%%), %dms",
        total_groups,
        candidate_groups,
        prune_ratio * 100.0,
        elapsed_ms,
    )

    for line in stdout_lines:
        print(line, flush=True)


def _detect_one_lib_task(args):
    global _WORKER_FAMILY_SECOND_LAYER_CTX, _WORKER_SECOND_LAYER_SEED
    if len(args) >= 5:
        lib_dex_folder, lib, phase, coarse_evidence, meta = args
    else:
        lib_dex_folder, lib, phase, coarse_evidence = args
        meta = {}
    logger = _DETECT_LOGGER if _DETECT_LOGGER is not None else setup_logger()
    if _DETECT_APK_OBJ is None:
        return None

    lib_obj = _load_or_build_lib_obj(lib_dex_folder, lib, logger)
    if lib_obj is None:
        return None

    family_name = ""
    if isinstance(meta, dict):
        family_name = str(meta.get("family", "") or "")

    second_layer_ctx = None
    if SECOND_LAYER_ENABLE and isinstance(meta, dict):
        family_all_versions = [str(x) for x in (meta.get("family_all_versions", []) or []) if x]
        family_second_layer_order = [
            str(x)
            for x in (
                meta.get("family_second_layer_order", [])
                or meta.get("family_heuristic_order", [])
                or family_all_versions
            )
            if x
        ]
        if family_name and len(family_all_versions) > 0:
            current_sig = (
                tuple(sorted(set(family_all_versions))),
                tuple(family_second_layer_order),
            )
            cached_ctx = _WORKER_FAMILY_SECOND_LAYER_CTX.get(family_name)
            if not cached_ctx or cached_ctx.get("_version_signature") != current_sig:
                cached_ctx = None
                seed_entry = _WORKER_SECOND_LAYER_SEED.get(family_name, {}) if isinstance(_WORKER_SECOND_LAYER_SEED, dict) else {}
                if isinstance(seed_entry, dict) and seed_entry:
                    raw_delta = seed_entry.get("delta_fps_by_version", {}) or {}
                    cached_ctx = {
                        "family": family_name,
                        "version_class_fp": dict(seed_entry.get("version_class_fp", {}) or {}),
                        "core_fps": set(seed_entry.get("core_fps", []) or []),
                        "delta_fps_by_version": {
                            str(v): set(vals or [])
                            for v, vals in raw_delta.items()
                        },
                        "delta_classes_count": dict(seed_entry.get("delta_classes_count", {}) or {}),
                        "shared_core_classes_count": int(seed_entry.get("shared_core_classes_count", 0) or 0),
                        "prematch_cache": {},
                        "coarse_cache": {},
                        "prematch_hits": 0,
                        "prematch_misses": 0,
                        "coarse_hits": 0,
                        "coarse_misses": 0,
                        "version_delta_only_count": 0,
                        "safe_prune_coarse_block_upper_bound": 0,
                        "shared_prematch_enabled": bool(SHARED_PREMATCH_ENABLE),
                        "shared_coarsematch_enabled": bool(SHARED_COARSEMATCH_ENABLE),
                        "shared_anchor_classes": list(seed_entry.get("shared_anchor_classes", []) or []),
                        "shared_anchor_modules": list(seed_entry.get("shared_anchor_modules", []) or []),
                        "module_summary": dict(seed_entry.get("module_summary", {}) or {}),
                        "version_static_summary": dict(seed_entry.get("version_static_summary", {}) or {}),
                        "ub_static_per_version": dict(seed_entry.get("ub_static_per_version", {}) or {}),
                    }
                if cached_ctx is None:
                    version_to_lib_obj: Dict[str, ThirdLib] = {lib: lib_obj}
                    cached_ctx = _new_family_second_layer_context(
                        family=family_name,
                        version_order=family_second_layer_order or [lib],
                        version_to_lib_obj=version_to_lib_obj,
                    )
                cached_ctx["_version_signature"] = current_sig
                _WORKER_FAMILY_SECOND_LAYER_CTX[family_name] = cached_ctx
            if lib not in (cached_ctx.get("version_class_fp", {}) or {}):
                fp_map: Dict[str, str] = {}
                for class_name, class_info in (getattr(lib_obj, "classes_dict", {}) or {}).items():
                    fp_map[class_name] = _lib_class_fingerprint(class_info)
                cached_ctx.setdefault("version_class_fp", {})[lib] = fp_map
                cached_ctx.setdefault("delta_fps_by_version", {})[lib] = set(fp_map.values())
                cached_ctx.setdefault("delta_classes_count", {})[lib] = int(len(fp_map))
            second_layer_ctx = cached_ctx

    third_runtime = {
        "third_layer_enable": bool(
            THIRD_LAYER_ENABLE
            and isinstance(meta, dict)
            and bool(meta.get("third_layer_family_enabled", False))
        ),
        "safe_class_ub_enabled": bool(
            SAFE_CLASS_UB_ENABLE
            and bool(meta.get("third_layer_family_enabled", False))
            and str(meta.get("third_layer_family_risk", "LOW_RISK")) == "LOW_RISK"
        ),
        "third_layer_risk_gate_enabled": bool(
            THIRD_LAYER_ENABLE and bool(meta.get("third_layer_risk_gate_enabled", False))
        ),
        "third_layer_family_risk": str((meta or {}).get("third_layer_family_risk", "")),
        "third_layer_aggressive_narrow_enabled": bool((meta or {}).get("third_layer_aggressive_narrow_enabled", False)),
        "third_layer_family_enabled": bool(isinstance(meta, dict) and meta.get("third_layer_family_enabled", False)),
        "third_layer_family_gate_reason": str((meta or {}).get("third_layer_family_gate_reason", "")),
    }

    try:
        result, trace = detect_with_trace(
            _DETECT_APK_OBJ,
            lib_obj,
            logger,
            coarse_evidence=coarse_evidence,
            second_layer_ctx=second_layer_ctx,
            version_rel_path=lib,
            third_layer_runtime=third_runtime,
        )
        third_flags = _resolve_third_layer_flags(third_runtime)
        if (
            third_flags.get("third_layer_enabled", False)
            and third_flags.get("robust_replay_enabled", False)
            and bool(trace.get("third_layer_downstream_influence", False))
        ):
            maybe_divergent = bool(trace.get("safe_pruned", False)) or bool(trace.get("third_layer_suspected", False))
            if not maybe_divergent:
                min_lib_match = float(lib_similar)
                if getattr(lib_obj, "interface_lib", False):
                    min_lib_match = 1.0
                try:
                    curr_final = float(trace.get("final_rate", 0.0) or 0.0)
                except Exception:
                    curr_final = 0.0
                maybe_divergent = (not bool(trace.get("hit", False))) and curr_final < (min_lib_match + 1e-9)
            if (
                not maybe_divergent
                and bool(third_runtime.get("third_layer_aggressive_narrow_enabled", False))
                and bool(trace.get("hit", False))
            ):
                min_lib_match = float(lib_similar)
                if getattr(lib_obj, "interface_lib", False):
                    min_lib_match = 1.0
                try:
                    curr_final = float(trace.get("final_rate", 0.0) or 0.0)
                except Exception:
                    curr_final = 0.0
                maybe_divergent = curr_final <= (min_lib_match + 0.03)
            if maybe_divergent:
                replay_result, replay_trace = detect_with_trace(
                    _DETECT_APK_OBJ,
                    lib_obj,
                    logger,
                    coarse_evidence=coarse_evidence,
                    second_layer_ctx=second_layer_ctx,
                    version_rel_path=lib,
                    third_layer_runtime={
                        "third_layer_enable": False,
                        "replay_mode": "robust_replay_baseline",
                    },
                )
                min_lib_match = float(lib_similar)
                if getattr(lib_obj, "interface_lib", False):
                    min_lib_match = 1.0
                curr_hit = bool(trace.get("hit", False))
                base_hit = bool(replay_trace.get("hit", False))
                curr_safe = bool(trace.get("safe_pruned", False))
                base_safe = bool(replay_trace.get("safe_pruned", False))
                try:
                    curr_rate = float(trace.get("final_rate", 0.0) or 0.0)
                except Exception:
                    curr_rate = 0.0
                try:
                    base_rate = float(replay_trace.get("final_rate", 0.0) or 0.0)
                except Exception:
                    base_rate = 0.0
                reasons = []
                if curr_hit != base_hit:
                    reasons.append("hit_state_changed")
                if curr_safe != base_safe:
                    reasons.append("safe_prune_state_changed")
                if (curr_rate >= min_lib_match) != (base_rate >= min_lib_match):
                    reasons.append("similarity_threshold_crossed")
                if reasons:
                    trace["robust_replay_triggered"] = 1
                    trace["robust_replay_reason"] = "|".join(reasons)
                    trace["robust_replay_decision"] = str(replay_trace.get("decision", ""))
                    trace["robust_replay_final_rate"] = float(replay_trace.get("final_rate", 0.0) or 0.0)
                    trace["hit"] = base_hit
                    trace["safe_pruned"] = base_safe
                    trace["decision"] = str(replay_trace.get("decision", trace.get("decision", "")))
                    trace["final_rate"] = base_rate
                    if replay_result:
                        result = replay_result
                        trace["replay_confirmed"] = True
                    else:
                        result = {}
                        trace["replay_rejected"] = True
    except Exception as e:
        logger.error("Error in detect lib %s: %s", lib, e)
        return None
    trace["phase"] = phase
    trace["lib"] = lib
    if isinstance(meta, dict):
        trace.update({
            key: value
            for key, value in meta.items()
            if key not in {"family_all_versions", "family_heuristic_order", "family_second_layer_order"}
        })
    return {
        "lib": lib,
        "phase": phase,
        "result": result if len(result) != 0 else {},
        "trace": trace,
    }



def prewarm_tpl_cache(lib_dex_folder: str, processes: Optional[int] = None, force_rebuild: bool = False) -> dict:
    """
    Offline prewarm entry:
    - build all TPL pickles
    - build coarse family retrieval index
    - build Libloom TPL index (if enabled)
    - build second-layer static assets (family/version/template/ub)
    - write manifest under data/libhunter_tpl_cache
    """
    _refresh_runtime_switches_from_env()
    logger = setup_logger()
    if not lib_dex_folder or not os.path.isdir(lib_dex_folder):
        raise RuntimeError(f"invalid lib_dex_folder: {lib_dex_folder}")

    thread_num = processes if processes is not None else max_thread_num
    thread_num = max(1, int(thread_num))
    lib_groups = build_lib_groups(lib_dex_folder)
    report = _prewarm_tpl_assets(
        lib_dex_folder=lib_dex_folder,
        lib_groups=lib_groups,
        thread_num=thread_num,
        logger=logger,
        force_rebuild=force_rebuild,
    )
    logger.info("[libhunter] tpl prewarm done: %s", report)
    print(f"[libhunter] tpl_prewarm_manifest={report.get('manifest_path', '')}", flush=True)
    return report


def _search_libs_in_app_multiprocess(lib_dex_folder=None,
                                     apk_folder=None,
                                     output_folder='outputs',
                                     processes=None):
    """
    稳定多进程模式：不使用 multiprocessing.Manager 共享大对象，
    以“文件缓存 + 子进程返回结果”替代，避免 BrokenPipe/EOFError。
    并引入两阶段启发式剪枝（Prematch 探针筛选 -> 全量版本比对）。
    """
    _refresh_runtime_switches_from_env()
    to_analysze_apks = os.listdir(apk_folder)
    print("num of apk to analyze: ", len(to_analysze_apks))
    LOGGER = setup_logger()

    thread_num = processes if processes is not None else max_thread_num
    thread_num = max(1, int(thread_num))
    LOGGER.info("Analyzing maximum number of cpu used: %d", thread_num)
    LOGGER.info("Multiprocess stable mode enabled (no Manager shared dict)")

    LOGGER.debug("Starting to extract all library information...")
    time_start = datetime.datetime.now()
    
    lib_groups = build_lib_groups(lib_dex_folder)
    libs_list = [lib for versions in lib_groups.values() for lib in versions]

    libs = list(libs_list)  # 用于兼容后面的代码
    random.shuffle(libs)

    prewarm_cache_ready, prewarm_details = _runtime_tpl_cache_status(lib_dex_folder, libs_list, LOGGER)
    prewarm_manifest_found = bool(prewarm_details.get("manifest_found", False))
    prewarm_missing_pickle_count = int(prewarm_details.get("missing_pickle_count", 0) or 0)
    prewarm_reasons = prewarm_details.get("reasons", []) or []

    if prewarm_cache_ready:
        LOGGER.info(
            "[libhunter] TPL prewarm cache hit (manifest=%s, missing_pickles=%d)",
            str(prewarm_details.get("manifest_path", "")),
            prewarm_missing_pickle_count,
        )
        print("[libhunter] tpl_prewarm_cache=hit", flush=True)
    else:
        LOGGER.info(
            "[libhunter] TPL prewarm cache miss (manifest_found=%s reasons=%s)",
            prewarm_manifest_found,
            ",".join(str(x) for x in prewarm_reasons),
        )
        print("[libhunter] tpl_prewarm_cache=miss", flush=True)
        if should_eager_prewarm_runtime():
            LOGGER.info("[libhunter] Runtime eager prewarm enabled, building all TPL pickles...")
            pickle_stats = _build_all_tpl_pickles(lib_dex_folder, libs, thread_num)
            LOGGER.info(
                "[libhunter] Runtime eager pickle prewarm: total=%d ok=%d failed=%d elapsed=%dms",
                pickle_stats.get("total", 0),
                pickle_stats.get("ok", 0),
                pickle_stats.get("failed", 0),
                pickle_stats.get("elapsed_ms", 0),
            )
        else:
            LOGGER.info("[libhunter] Runtime eager prewarm disabled, fallback to lazy build on demand.")

    print("TPL cache check complete ...")

    time_end = datetime.datetime.now()
    LOGGER.debug("All libraries extracted (multiprocess stable), time: %d", (time_end - time_start).seconds)

    if not os.path.exists(output_folder):
        os.makedirs(output_folder)

    all_libs_num = len(libs_list)
    LOGGER.info("The number of libraries analyzed this time is: %d", all_libs_num)

    coarse_engine = None
    coarse_index_stats = {}
    try:
        coarse_engine, coarse_index_stats = _init_coarse_engine(
            lib_dex_folder,
            lib_groups,
            LOGGER,
            prefer_cached_only=prewarm_cache_ready,
        )
    except Exception as e:
        LOGGER.error("[libhunter] coarse index initialization failed, fallback to full scan: %s", e)
        coarse_engine = None
        coarse_index_stats = {}

    second_layer_cache_runtime = {
        "stage1_default_mode_used": bool(_stage1_default_mode_used()),
        "second_layer_family_shared_cache_hit": 0,
        "second_layer_family_shared_cache_miss": 0,
        "second_layer_version_static_cache_hit": 0,
        "second_layer_version_static_cache_miss": 0,
        "second_layer_pre_template_cache_hit": 0,
        "second_layer_pre_template_cache_miss": 0,
        "second_layer_coarse_template_cache_hit": 0,
        "second_layer_coarse_template_cache_miss": 0,
        "second_layer_ub_static_cache_hit": 0,
        "second_layer_ub_static_cache_miss": 0,
        "second_layer_cache_load_elapsed_ms": 0,
        "second_layer_cache_rebuild_count": 0,
    }
    second_layer_static_assets: Dict[str, dict] = {}
    if SECOND_LAYER_ENABLE:
        try:
            second_layer_cache_runtime = _ensure_second_layer_static_assets(
                lib_dex_folder=lib_dex_folder,
                lib_groups=lib_groups,
                logger=LOGGER,
                allow_build=True,
                force_rebuild=False,
            )
            second_layer_static_assets = dict(second_layer_cache_runtime.get("assets", {}) or {})
            LOGGER.info(
                "[second-layer-cache] ready=%s families=%d rebuild=%d load_ms=%d",
                bool(second_layer_cache_runtime.get("ready", False)),
                int(second_layer_cache_runtime.get("family_count", 0)),
                int(second_layer_cache_runtime.get("second_layer_cache_rebuild_count", 0)),
                int(second_layer_cache_runtime.get("second_layer_cache_load_elapsed_ms", 0)),
            )
            try:
                current_manifest = load_prewarm_manifest()
                updated_manifest = _merge_second_layer_manifest_fields(current_manifest, second_layer_cache_runtime)
                if updated_manifest != current_manifest:
                    write_prewarm_manifest(updated_manifest)
            except Exception as manifest_err:
                LOGGER.debug("[second-layer-cache] skip runtime manifest update: %s", manifest_err)
        except Exception as e:
            LOGGER.warning("[second-layer-cache] runtime preload failed: %s", e)
            second_layer_static_assets = {}

    for apk in os.listdir(apk_folder):
        print("start analyzing: ", apk)
        LOGGER.info("Starting analysis: %s", apk)
        apk_time_start = datetime.datetime.now()

        apk_pickle_path = os.path.join(pickle_dir, apk).replace(".apk", ".pkl")
        try:
            if not os.path.exists(apk_pickle_path):
                apk_obj = Apk(apk_folder + "/" + apk, LOGGER)
                _ensure_second_layer_fields_apk(apk_obj)
                _ensure_third_layer_fields_apk(apk_obj)
                pickle.dump(apk_obj, open(apk_pickle_path, 'wb'))
            else:
                # 读取一次用于提前校验 pickle 是否可用
                with open(apk_pickle_path, 'rb') as file:
                    apk_obj = pickle.load(file)
                _ensure_second_layer_fields_apk(apk_obj)
                _ensure_third_layer_fields_apk(apk_obj)
                if not _is_compatible_apk_obj(apk_obj):
                    LOGGER.info("apk pickle schema outdated, rebuilding: %s", apk)
                    apk_obj = Apk(apk_folder + "/" + apk, LOGGER)
                    _ensure_second_layer_fields_apk(apk_obj)
                    _ensure_third_layer_fields_apk(apk_obj)
                    pickle.dump(apk_obj, open(apk_pickle_path, 'wb'))
        except Exception as e:
            LOGGER.error("Error in decompile apk: %s", e)
            continue
        apk_source_path = os.path.abspath(os.path.join(apk_folder, apk))
        try:
            setattr(apk_obj, "source_path", apk_source_path)
        except Exception:
            pass

        global_finished_jar_dict = {}
        perf_output_dir = os.environ.get("LH_PERF_DIR", os.path.join(output_folder, "perf"))
        perf_session = PerfSession(apk_name=apk, output_dir=perf_output_dir, enabled=PERF_ENABLED)
        family_outcomes = {}

        if len(libs_list) > 0:
            matched_groups = set(lib_groups.keys())
            coarse_metrics = {
                "coarse_total_groups": len(lib_groups),
                "coarse_candidate_groups": len(matched_groups),
                "coarse_prune_ratio": 0.0,
                "coarse_elapsed_ms": 0,
                "fallback_triggered": False,
                "libloom_mode": LIBLOOM_MODE,
                "libloom_family_only_strict": bool(LIBLOOM_FAMILY_ONLY),
                "libloom_downstream_influence": False,
            }
            if coarse_engine is not None:
                matched_groups, coarse_metrics = coarse_engine.select_candidate_groups(apk_obj, lib_groups)
            coarse_metrics["tpl_prewarm_cache_ready"] = bool(prewarm_cache_ready)
            coarse_metrics["tpl_prewarm_manifest_found"] = bool(prewarm_manifest_found)
            coarse_metrics["tpl_prewarm_missing_pickle_count"] = int(prewarm_missing_pickle_count)
            coarse_metrics["tpl_prewarm_reasons"] = list(prewarm_reasons)
            coarse_metrics["coarse_index_cache_hit"] = bool(coarse_index_stats.get("index_cache_hit", False))
            coarse_metrics["coarse_index_load_mode"] = str(coarse_index_stats.get("load_mode", ""))
            coarse_metrics["coarse_index_path"] = str(coarse_index_stats.get("index_path", ""))
            coarse_metrics["stage1_default_mode_used"] = bool(second_layer_cache_runtime.get("stage1_default_mode_used", _stage1_default_mode_used()))
            coarse_metrics["second_layer_family_shared_cache_hit"] = int(second_layer_cache_runtime.get("second_layer_family_shared_cache_hit", 0))
            coarse_metrics["second_layer_family_shared_cache_miss"] = int(second_layer_cache_runtime.get("second_layer_family_shared_cache_miss", 0))
            coarse_metrics["second_layer_version_static_cache_hit"] = int(second_layer_cache_runtime.get("second_layer_version_static_cache_hit", 0))
            coarse_metrics["second_layer_version_static_cache_miss"] = int(second_layer_cache_runtime.get("second_layer_version_static_cache_miss", 0))
            coarse_metrics["second_layer_pre_template_cache_hit"] = int(second_layer_cache_runtime.get("second_layer_pre_template_cache_hit", 0))
            coarse_metrics["second_layer_pre_template_cache_miss"] = int(second_layer_cache_runtime.get("second_layer_pre_template_cache_miss", 0))
            coarse_metrics["second_layer_coarse_template_cache_hit"] = int(second_layer_cache_runtime.get("second_layer_coarse_template_cache_hit", 0))
            coarse_metrics["second_layer_coarse_template_cache_miss"] = int(second_layer_cache_runtime.get("second_layer_coarse_template_cache_miss", 0))
            coarse_metrics["second_layer_ub_static_cache_hit"] = int(second_layer_cache_runtime.get("second_layer_ub_static_cache_hit", 0))
            coarse_metrics["second_layer_ub_static_cache_miss"] = int(second_layer_cache_runtime.get("second_layer_ub_static_cache_miss", 0))
            coarse_metrics["second_layer_cache_load_elapsed_ms"] = int(second_layer_cache_runtime.get("second_layer_cache_load_elapsed_ms", 0))
            coarse_metrics["second_layer_cache_rebuild_count"] = int(second_layer_cache_runtime.get("second_layer_cache_rebuild_count", 0))
            _log_coarse_metrics(LOGGER, coarse_metrics)
            perf_session.set_coarse_metrics(coarse_metrics)
            try:
                apk_obj.libloom_candidate_summary = {
                    "family_hits": int(coarse_metrics.get("libloom_family_hits", 0) or 0),
                    "pkg_candidates": int(coarse_metrics.get("libloom_pkg_candidates", 0) or 0),
                    "class_candidates": int(coarse_metrics.get("libloom_class_candidates", 0) or 0),
                    "bridge": coarse_metrics.get("libloom_bridge", {}) or {},
                }
            except Exception:
                pass

            family_evidence = coarse_metrics.get("family_evidence", {}) or {}
            family_outcomes = {}
            if SAFE_PRUNING_MODE:
                family_plans = {}
                family_trace_map: Dict[str, Dict[str, dict]] = {}
                for base_name in sorted(matched_groups):
                    verify_plan = build_family_verification_plan(base_name, lib_groups[base_name])
                    family_plans[base_name] = verify_plan
                    family_trace_map[base_name] = {}
                second_layer_seed_path = ""
                third_layer_family_gate = {}
                if SECOND_LAYER_ENABLE:
                    second_layer_seed = {}
                    for base_name, verify_plan in family_plans.items():
                        family_order = verify_plan.second_layer_order or verify_plan.heuristic_order or verify_plan.all_versions
                        seed_entry = None
                        family_static = second_layer_static_assets.get(base_name, {}) if isinstance(second_layer_static_assets, dict) else {}
                        if isinstance(family_static, dict) and family_static:
                            fs_payload = family_static.get("family_shared", {}) or {}
                            vs_payload = family_static.get("version_static", {}) or {}
                            core_fps = set(fs_payload.get("shared_core_fps", []) or [])
                            per_version = vs_payload.get("per_version", {}) if isinstance(vs_payload, dict) else {}
                            version_class_fp = {}
                            delta_fps_by_version = {}
                            delta_classes_count = {}
                            for rel_path in verify_plan.all_versions:
                                vinfo = per_version.get(rel_path, {}) if isinstance(per_version, dict) else {}
                                fp_map = dict(vinfo.get("class_fingerprints", {}) or {})
                                version_class_fp[rel_path] = fp_map
                                delta_fps = {fp for fp in fp_map.values() if fp not in core_fps}
                                delta_fps_by_version[rel_path] = list(delta_fps)
                                delta_classes_count[rel_path] = int(vinfo.get("delta_classes_count", len(delta_fps)) or len(delta_fps))
                            seed_entry = {
                                "version_class_fp": version_class_fp,
                                "core_fps": list(core_fps),
                                "delta_fps_by_version": delta_fps_by_version,
                                "delta_classes_count": delta_classes_count,
                                "shared_core_classes_count": int(fs_payload.get("shared_core_classes_count", len(core_fps)) or len(core_fps)),
                                "shared_anchor_classes": list(fs_payload.get("anchor_classes", []) or []),
                                "shared_anchor_modules": list(fs_payload.get("anchor_modules", []) or []),
                                "module_summary": dict((fs_payload.get("module_summary", {}) or {})),
                                "version_static_summary": {
                                    rel: {
                                        "lib_opcode_num": int((per_version.get(rel, {}) or {}).get("lib_opcode_num", 0) or 0),
                                        "delta_modules": list((per_version.get(rel, {}) or {}).get("delta_modules", []) or []),
                                    }
                                    for rel in verify_plan.all_versions
                                },
                                "ub_static_per_version": dict(((family_static.get("ub_static", {}) or {}).get("per_version", {}) or {})),
                            }
                        if seed_entry is None:
                            version_to_lib_obj: Dict[str, ThirdLib] = {}
                            for rel_path in family_order:
                                rel_obj = _load_or_build_lib_obj(lib_dex_folder, rel_path, LOGGER)
                                if rel_obj is not None:
                                    version_to_lib_obj[rel_path] = rel_obj
                            if len(version_to_lib_obj) == 0:
                                continue
                            family_ctx = _new_family_second_layer_context(
                                family=base_name,
                                version_order=family_order,
                                version_to_lib_obj=version_to_lib_obj,
                            )
                            seed_entry = {
                                "version_class_fp": dict(family_ctx.get("version_class_fp", {}) or {}),
                                "core_fps": list(family_ctx.get("core_fps", set()) or []),
                                "delta_fps_by_version": {
                                    str(v): list(vals or [])
                                    for v, vals in (family_ctx.get("delta_fps_by_version", {}) or {}).items()
                                },
                                "delta_classes_count": dict(family_ctx.get("delta_classes_count", {}) or {}),
                                "shared_core_classes_count": int(family_ctx.get("shared_core_classes_count", 0) or 0),
                            }
                        seed_entry["_version_signature"] = (
                            tuple(sorted(set(verify_plan.all_versions))),
                            tuple(family_order),
                        )
                        second_layer_seed[base_name] = seed_entry
                    if len(second_layer_seed) > 0:
                        second_layer_seed_path = os.path.join(
                            output_folder,
                            f".{apk}.second_layer_seed.pkl",
                        )
                        with open(second_layer_seed_path, "wb") as sf:
                            pickle.dump(second_layer_seed, sf)
                        LOGGER.info(
                            "[second-layer] seed built: families=%d path=%s",
                            len(second_layer_seed),
                            second_layer_seed_path,
                        )

                third_layer_flags_global = _resolve_third_layer_flags()
                third_layer_family_risk = {}
                third_layer_semantic_orders: Dict[str, List[str]] = {}
                third_layer_semantic_pruned: Dict[str, List[str]] = {}
                risk_gate_enabled = bool(third_layer_flags_global.get("third_layer_risk_gate_enabled", False))
                semantic_ub_active = bool(
                    third_layer_flags_global.get("third_layer_enabled", False) and THIRD_LAYER_SEMANTIC_UB_ENABLE
                )
                apk_semantic_profile = {}
                if semantic_ub_active:
                    try:
                        apk_semantic_profile = _build_apk_semantic_profile(apk_obj)
                    except Exception as e:
                        LOGGER.warning("[third-layer-ub] build apk semantic profile failed: %s", e)
                        apk_semantic_profile = {}
                        semantic_ub_active = False

                for base_name, verify_plan in family_plans.items():
                    family_order = verify_plan.second_layer_order or verify_plan.heuristic_order or verify_plan.all_versions
                    third_layer_semantic_orders[base_name] = list(family_order)

                    if not semantic_ub_active:
                        third_layer_family_gate[base_name] = {
                            "enabled": False,
                            "reason": "third_layer_semantic_ub_off",
                            "risk_level": "",
                            "aggressive_narrow": False,
                            "risk_gate_enabled": bool(risk_gate_enabled),
                        }
                        continue

                    evidence = family_evidence.get(base_name, {}) or {}
                    risk = assess_family_risk(
                        family=base_name,
                        version_count=len(verify_plan.all_versions),
                        total_nodes=max(1, len(family_order)),
                        heuristic_empty_nodes=0,
                        safe_empty_nodes=0,
                        candidate_classes_generated=0,
                        coarse_score=float(evidence.get("score", 0.0) or 0.0),
                        coarse_robust=float(evidence.get("robust", 0.0) or 0.0),
                    )
                    risk_level = str(risk.level if risk_gate_enabled else "LOW_RISK")
                    risk_policy = build_family_risk_policy(
                        base_name,
                        risk_level=risk_level,
                        risk_gate_enabled=risk_gate_enabled,
                    )
                    risk_reason = "|".join(risk.reasons) if risk.reasons else str(risk_policy.reason)
                    third_layer_family_risk[base_name] = {
                        "level": str(risk_policy.risk_level),
                        "score": float(risk.score),
                        "reasons": list(risk.reasons),
                        "metrics": dict(risk.metrics or {}),
                    }
                    third_layer_family_gate[base_name] = {
                        "enabled": bool(risk_policy.third_layer_enabled),
                        "reason": str(risk_reason if risk_reason else risk_policy.reason),
                        "risk_level": str(risk_policy.risk_level),
                        "aggressive_narrow": bool(risk_policy.aggressive_narrow),
                        "risk_gate_enabled": bool(risk_gate_enabled),
                    }

                    if not bool(risk_policy.third_layer_enabled):
                        continue

                    kept_versions: List[str] = []
                    ub_prune_candidates: List[Tuple[str, float, dict, int]] = []
                    ub_prune_detail: Dict[str, Tuple[float, dict, int]] = {}
                    total_ordered = int(len(family_order))
                    for idx, rel_path in enumerate(family_order):
                        rel_obj = _load_or_build_lib_obj(lib_dex_folder, rel_path, LOGGER)
                        if rel_obj is None:
                            kept_versions.append(rel_path)
                            continue
                        try:
                            lib_semantic_profile = _build_lib_semantic_profile(rel_obj)
                            ub, components = _semantic_upper_bound_for_version(
                                apk_profile=apk_semantic_profile,
                                lib_profile=lib_semantic_profile,
                                coarse_score=float(evidence.get("score", 0.0) or 0.0),
                                coarse_robust=float(evidence.get("robust", 0.0) or 0.0),
                                risk_level=str(risk_policy.risk_level),
                            )
                        except Exception:
                            ub, components = 1.0, {}
                        if float(ub) + 1e-9 < float(lib_similar):
                            candidate = (rel_path, float(ub), dict(components or {}), int(idx + 1))
                            ub_prune_candidates.append(candidate)
                            ub_prune_detail[rel_path] = (float(ub), dict(components or {}), int(idx + 1))
                        else:
                            kept_versions.append(rel_path)

                    min_keep = max(0, int(THIRD_LAYER_SEMANTIC_UB_MIN_KEEP_PER_FAMILY))
                    kept_set = set(kept_versions)
                    if len(kept_set) < min_keep and ub_prune_candidates:
                        recover_need = min(len(ub_prune_candidates), max(0, min_keep - len(kept_set)))
                        if recover_need > 0:
                            recover_candidates = sorted(
                                ub_prune_candidates,
                                key=lambda item: (float(item[1]), -int(item[3])),
                                reverse=True,
                            )
                            for rel_path, _, _, _ in recover_candidates[:recover_need]:
                                kept_set.add(rel_path)

                    final_kept_versions = [rel_path for rel_path in family_order if rel_path in kept_set]
                    pruned_versions = [rel_path for rel_path in family_order if rel_path not in kept_set]

                    for rel_path in pruned_versions:
                        ub_val, comp_val, rank_val = ub_prune_detail.get(rel_path, (1.0, {}, 0))
                        prune_trace = _build_semantic_ub_prune_trace(
                            family=base_name,
                            lib=rel_path,
                            ub=float(ub_val),
                            risk_level=str(risk_policy.risk_level),
                            gate_reason=str(risk_reason),
                            heuristic_rank=int(rank_val),
                            heuristic_total=total_ordered,
                            components=comp_val,
                        )
                        family_trace_map[base_name][rel_path] = prune_trace
                        perf_session.add_trace(prune_trace)

                    third_layer_semantic_orders[base_name] = list(final_kept_versions)
                    third_layer_semantic_pruned[base_name] = list(pruned_versions)
                    if pruned_versions:
                        LOGGER.info(
                            "[third-layer-ub] family=%s pruned=%d kept=%d min_keep=%d risk=%s",
                            base_name,
                            len(pruned_versions),
                            len(final_kept_versions),
                            int(min_keep),
                            str(risk_policy.risk_level),
                        )

                scheduler_metrics = {
                    "matched_groups": len(matched_groups),
                    "rep_tasks": 0,
                    "expand_tasks": 0,
                    "executed_tasks": 0,
                    "heuristic_ordered_versions": 0,
                    "second_layer_enabled": bool(SECOND_LAYER_ENABLE),
                    "shared_prematch_enabled": bool(SHARED_PREMATCH_ENABLE),
                    "shared_coarsematch_enabled": bool(SHARED_COARSEMATCH_ENABLE),
                    "family_shared_pre_hits": 0,
                    "family_shared_coarse_hits": 0,
                    "version_delta_only_count": 0,
                    "safe_prune_coarse_block_upper_bound": 0,
                    "shared_core_classes_count": 0,
                    "delta_classes_count": 0,
                    "delta_modules_count": 0,
                    "third_layer_enabled": bool(THIRD_LAYER_ENABLE),
                    "sad_candidate_list_enabled": bool(SAD_CANDIDATE_LIST_ENABLE and THIRD_LAYER_ENABLE),
                    "safe_class_ub_enabled": bool(SAFE_CLASS_UB_ENABLE and THIRD_LAYER_ENABLE),
                    "robust_replay_enabled": bool(ROBUST_REPLAY_ENABLE and THIRD_LAYER_ENABLE),
                    "third_layer_risk_gate_enabled": bool(
                        third_layer_flags_global.get("third_layer_risk_gate_enabled", False)
                    ),
                    "third_layer_hard_family_only_enabled": False,
                    "families_using_third_layer": sorted(
                        [
                            fam
                            for fam, meta_gate in third_layer_family_gate.items()
                            if bool((meta_gate or {}).get("enabled", False))
                        ]
                    ),
                    "families_skipped_by_hard_gate": sorted(
                        [
                            fam
                            for fam, meta_gate in third_layer_family_gate.items()
                            if not bool((meta_gate or {}).get("enabled", False))
                        ]
                    ),
                    "low_risk_families": sorted(
                        [
                            fam for fam, risk_meta in third_layer_family_risk.items()
                            if str((risk_meta or {}).get("level", "")) == "LOW_RISK"
                        ]
                    ),
                    "medium_risk_families": sorted(
                        [
                            fam for fam, risk_meta in third_layer_family_risk.items()
                            if str((risk_meta or {}).get("level", "")) == "MEDIUM_RISK"
                        ]
                    ),
                    "high_risk_families": sorted(
                        [
                            fam for fam, risk_meta in third_layer_family_risk.items()
                            if str((risk_meta or {}).get("level", "")) == "HIGH_RISK"
                        ]
                    ),
                    "families_fallback_to_second_layer": [],
                    "third_layer_semantic_ub_enabled": bool(semantic_ub_active),
                    "third_layer_semantic_ub_pruned_versions": int(
                        sum(len(v) for v in third_layer_semantic_pruned.values())
                    ),
                    "third_layer_semantic_ub_kept_versions": int(
                        sum(len(v) for v in third_layer_semantic_orders.values())
                    ),
                    "third_layer_semantic_ub_evaluated_versions": int(
                        sum(len(verify_plan.second_layer_order or verify_plan.heuristic_order or verify_plan.all_versions)
                            for verify_plan in family_plans.values())
                    ),
                    "robust_pruned_families": [],
                }

                verify_tasks = []
                for base_name, verify_plan in family_plans.items():
                    evidence = family_evidence.get(base_name, {})
                    family_ctx_order = verify_plan.second_layer_order if SECOND_LAYER_ENABLE else verify_plan.heuristic_order
                    family_order = list(third_layer_semantic_orders.get(base_name, family_ctx_order))
                    total_ordered = len(family_order)
                    for idx, lib in enumerate(family_order):
                        meta = {
                            "family": base_name,
                            "heuristic_order_rank": int(idx + 1),
                            "heuristic_order_total": int(total_ordered),
                            "cluster_key": verify_plan.cluster_by_version.get(lib, ""),
                            "scheduler_mode": "safe_second_layer" if SECOND_LAYER_ENABLE else "safe",
                        }
                        if SECOND_LAYER_ENABLE:
                            meta["family_all_versions"] = list(verify_plan.all_versions)
                            meta["family_heuristic_order"] = list(verify_plan.heuristic_order)
                            meta["family_second_layer_order"] = list(family_ctx_order)
                        gate_meta = third_layer_family_gate.get(base_name, {})
                        family_third_enabled = bool((gate_meta or {}).get("enabled", False))
                        meta["third_layer_family_enabled"] = bool(family_third_enabled)
                        meta["third_layer_family_gate_reason"] = str(
                            gate_meta.get("reason", "enabled" if family_third_enabled else "disabled")
                        )
                        meta["third_layer_risk_gate_enabled"] = bool(
                            gate_meta.get("risk_gate_enabled", third_layer_flags_global.get("third_layer_risk_gate_enabled", False))
                        )
                        meta["third_layer_family_risk"] = str(gate_meta.get("risk_level", ""))
                        meta["third_layer_aggressive_narrow_enabled"] = bool(gate_meta.get("aggressive_narrow", False))
                        verify_tasks.append(
                            (
                                lib_dex_folder,
                                lib,
                                "ordered",
                                evidence,
                                meta,
                            )
                        )
                scheduler_metrics["rep_tasks"] = len(verify_tasks)
                scheduler_metrics["heuristic_ordered_versions"] = len(verify_tasks)

                if len(verify_tasks) > 0:
                    LOGGER.info(
                        f"[+] 进入细筛组件族: {len(matched_groups)}，安全验证版本任务数: {len(verify_tasks)}"
                    )
                    chunk_size = max(1, int(len(verify_tasks) / max(1, thread_num * 8)))
                    with Pool(
                        processes=thread_num,
                        initializer=_init_detect_worker,
                        initargs=(apk_pickle_path, second_layer_seed_path),
                    ) as pool:
                        for payload in tqdm(
                            pool.imap_unordered(_detect_one_lib_task, verify_tasks, chunksize=chunk_size),
                            total=len(verify_tasks),
                            desc=f"Detect({'safe-2nd' if SECOND_LAYER_ENABLE else 'safe'}) {apk}",
                            colour='blue',
                        ):
                            if not payload:
                                continue
                            scheduler_metrics["executed_tasks"] += 1
                            trace = payload.get("trace") or {}
                            perf_session.add_trace(trace)
                            scheduler_metrics["family_shared_pre_hits"] += int(trace.get("family_shared_pre_hits", 0) or 0)
                            scheduler_metrics["family_shared_coarse_hits"] += int(trace.get("family_shared_coarse_hits", 0) or 0)
                            scheduler_metrics["version_delta_only_count"] += int(trace.get("version_delta_only_count", 0) or 0)
                            scheduler_metrics["safe_prune_coarse_block_upper_bound"] += int(
                                trace.get("safe_prune_coarse_block_upper_bound", 0) or 0
                            )
                            scheduler_metrics["shared_core_classes_count"] += int(trace.get("shared_core_classes_count", 0) or 0)
                            scheduler_metrics["delta_classes_count"] += int(trace.get("delta_classes_count", 0) or 0)
                            scheduler_metrics["delta_modules_count"] += int(trace.get("delta_modules_count", 0) or 0)
                            family_name = str(trace.get("family", ""))
                            if family_name in family_trace_map:
                                family_trace_map[family_name][payload.get("lib")] = trace
                            hit_result = payload.get("result") or {}
                            if hit_result:
                                global_finished_jar_dict.update(hit_result)

                fallback_missing_tasks = []
                for family_name, verify_plan in family_plans.items():
                    traced = set(family_trace_map.get(family_name, {}).keys())
                    family_order = verify_plan.second_layer_order if SECOND_LAYER_ENABLE else verify_plan.heuristic_order
                    for lib in verify_plan.all_versions:
                        if lib not in traced:
                            fallback_meta = {
                                "family": family_name,
                                "heuristic_order_rank": 0,
                                "heuristic_order_total": int(len(verify_plan.all_versions)),
                                "cluster_key": verify_plan.cluster_by_version.get(lib, ""),
                                "scheduler_mode": "safe_second_layer_fallback" if SECOND_LAYER_ENABLE else "safe_fallback",
                            }
                            if SECOND_LAYER_ENABLE:
                                fallback_meta["family_all_versions"] = list(verify_plan.all_versions)
                                fallback_meta["family_heuristic_order"] = list(verify_plan.heuristic_order)
                                fallback_meta["family_second_layer_order"] = list(family_order)
                            gate_meta = third_layer_family_gate.get(family_name, {})
                            fallback_meta["third_layer_family_enabled"] = bool((gate_meta or {}).get("enabled", False))
                            fallback_meta["third_layer_family_gate_reason"] = str(
                                gate_meta.get(
                                    "reason",
                                    "enabled" if bool((gate_meta or {}).get("enabled", False)) else "disabled",
                                )
                            )
                            fallback_meta["third_layer_risk_gate_enabled"] = bool(
                                gate_meta.get("risk_gate_enabled", third_layer_flags_global.get("third_layer_risk_gate_enabled", False))
                            )
                            fallback_meta["third_layer_family_risk"] = str(gate_meta.get("risk_level", ""))
                            fallback_meta["third_layer_aggressive_narrow_enabled"] = bool(
                                gate_meta.get("aggressive_narrow", False)
                            )
                            fallback_missing_tasks.append(
                                (
                                    lib_dex_folder,
                                    lib,
                                    "fallback_verify",
                                    family_evidence.get(family_name, {}),
                                    fallback_meta,
                                )
                            )

                if len(fallback_missing_tasks) > 0:
                    LOGGER.warning("[safe-verify] missing traces detected, replaying %d versions", len(fallback_missing_tasks))
                    with Pool(
                        processes=thread_num,
                        initializer=_init_detect_worker,
                        initargs=(apk_pickle_path, second_layer_seed_path),
                    ) as pool:
                        for payload in tqdm(
                            pool.imap_unordered(_detect_one_lib_task, fallback_missing_tasks),
                            total=len(fallback_missing_tasks),
                            desc=f"Detect(fallback) {apk}",
                            colour='blue',
                        ):
                            if not payload:
                                continue
                            scheduler_metrics["executed_tasks"] += 1
                            trace = payload.get("trace") or {}
                            perf_session.add_trace(trace)
                            scheduler_metrics["family_shared_pre_hits"] += int(trace.get("family_shared_pre_hits", 0) or 0)
                            scheduler_metrics["family_shared_coarse_hits"] += int(trace.get("family_shared_coarse_hits", 0) or 0)
                            scheduler_metrics["version_delta_only_count"] += int(trace.get("version_delta_only_count", 0) or 0)
                            scheduler_metrics["safe_prune_coarse_block_upper_bound"] += int(
                                trace.get("safe_prune_coarse_block_upper_bound", 0) or 0
                            )
                            scheduler_metrics["shared_core_classes_count"] += int(trace.get("shared_core_classes_count", 0) or 0)
                            scheduler_metrics["delta_classes_count"] += int(trace.get("delta_classes_count", 0) or 0)
                            scheduler_metrics["delta_modules_count"] += int(trace.get("delta_modules_count", 0) or 0)
                            family_name = str(trace.get("family", ""))
                            if family_name in family_trace_map:
                                family_trace_map[family_name][payload.get("lib")] = trace
                            hit_result = payload.get("result") or {}
                            if hit_result:
                                global_finished_jar_dict.update(hit_result)

                family_summaries = []
                for family_name, verify_plan in family_plans.items():
                    summary = summarize_family_verification(
                        family=family_name,
                        all_versions=verify_plan.all_versions,
                        version_traces=family_trace_map.get(family_name, {}),
                    )
                    family_summaries.append(summary)

                family_outcomes = classify_ambiguity_by_family(family_summaries)
                robust_pruned_families = []
                for family_name, info in family_outcomes.items():
                    version_traces = family_trace_map.get(family_name, {}) or {}
                    risk_meta = third_layer_family_gate.get(family_name, {}) or {}
                    if str(risk_meta.get("risk_level", "")) == "LOW_RISK":
                        if any(str((t or {}).get("decision", "")).startswith("safe_prune_") for t in version_traces.values()):
                            robust_pruned_families.append(family_name)
                    suspected_versions = sorted(
                        [v for v, t in version_traces.items() if bool((t or {}).get("third_layer_suspected", False))]
                    )
                    replay_confirmed_versions = sorted(
                        [v for v, t in version_traces.items() if bool((t or {}).get("replay_confirmed", False))]
                    )
                    replay_rejected_versions = sorted(
                        [v for v, t in version_traces.items() if bool((t or {}).get("replay_rejected", False))]
                    )
                    info["third_layer_suspected_versions"] = suspected_versions
                    info["replay_confirmed_versions"] = replay_confirmed_versions
                    info["replay_rejected_versions"] = replay_rejected_versions
                ambiguous_families = [f for f, info in family_outcomes.items() if info.get("status") == "ambiguous"]
                scheduler_metrics["family_local_total_versions"] = int(
                    sum(s.total_versions for s in family_summaries)
                )
                scheduler_metrics["family_local_verified_versions"] = int(
                    sum(s.verified_versions for s in family_summaries)
                )
                scheduler_metrics["safe_pruned_versions"] = int(
                    sum(s.safe_pruned_versions for s in family_summaries)
                )
                scheduler_metrics["family_local_executed_versions"] = int(
                    sum(s.executed_versions for s in family_summaries)
                )
                scheduler_metrics["family_local_unresolved_versions"] = int(
                    sum(len(s.unresolved_versions) for s in family_summaries)
                )
                scheduler_metrics["ambiguous_families"] = ambiguous_families
                scheduler_metrics["ambiguous_versions"] = int(
                    sum(len(info.get("ambiguous_versions", [])) for info in family_outcomes.values())
                )
                scheduler_metrics["robust_pruned_families"] = sorted(robust_pruned_families)
            else:
                # Legacy heuristic branch removed:
                # do not run representative versions first then partial expansion.
                # Non-safe mode now always verifies every version directly.
                direct_tasks = []
                for base_name in sorted(matched_groups):
                    evidence = family_evidence.get(base_name, {})
                    for lib in sorted(lib_groups[base_name]):
                        direct_tasks.append(
                            (
                                lib_dex_folder,
                                lib,
                                "direct",
                                evidence,
                                {"family": base_name, "scheduler_mode": "direct_full"},
                            )
                        )

                scheduler_metrics = {
                    "matched_groups": len(matched_groups),
                    "rep_tasks": len(direct_tasks),
                    "expand_tasks": 0,
                    "executed_tasks": 0,
                    "third_layer_enabled": bool(THIRD_LAYER_ENABLE),
                    "sad_candidate_list_enabled": bool(SAD_CANDIDATE_LIST_ENABLE and THIRD_LAYER_ENABLE),
                    "safe_class_ub_enabled": bool(SAFE_CLASS_UB_ENABLE and THIRD_LAYER_ENABLE),
                    "robust_replay_enabled": bool(ROBUST_REPLAY_ENABLE and THIRD_LAYER_ENABLE),
                    "third_layer_risk_gate_enabled": bool(THIRD_LAYER_RISK_GATE_ENABLE and THIRD_LAYER_ENABLE),
                    "third_layer_hard_family_only_enabled": False,
                    "families_using_third_layer": [],
                    "families_skipped_by_hard_gate": [],
                    "low_risk_families": [],
                    "medium_risk_families": [],
                    "high_risk_families": [],
                    "families_fallback_to_second_layer": [],
                    "robust_pruned_families": [],
                }

                if len(direct_tasks) > 0:
                    LOGGER.info(f"[+] 进入细筛组件族: {len(matched_groups)}，全版本任务数: {len(direct_tasks)}")
                    with Pool(
                        processes=thread_num,
                        initializer=_init_detect_worker,
                        initargs=(apk_pickle_path,),
                    ) as pool:
                        for payload in tqdm(
                            pool.imap_unordered(_detect_one_lib_task, direct_tasks),
                            total=len(direct_tasks),
                            desc=f"Detect(direct) {apk}",
                            colour='blue',
                        ):
                            if not payload:
                                continue
                            scheduler_metrics["executed_tasks"] += 1
                            perf_session.add_trace(payload.get("trace"))
                            hit_result = payload.get("result") or {}
                            if hit_result:
                                global_finished_jar_dict.update(hit_result)

            perf_session.set_scheduler_metrics(scheduler_metrics)
            perf_session.set_family_metrics(family_outcomes)

        LOGGER.info("-------------------------------------------------------------------")
        LOGGER.info("Detailed detection information for all libraries included is as follows:")
        for lib, infos in global_finished_jar_dict.items():
            LOGGER.info("%s  :  %f   %f   %f", lib, infos[0], infos[1], infos[2])
        LOGGER.info("-------------------------------------------------------------------")

        apk_time_end = datetime.datetime.now()
        apk_time = (apk_time_end - apk_time_start).seconds
        with open(output_folder + "/" + apk + ".txt", "w", encoding="utf-8") as result:
            for lib in sorted(global_finished_jar_dict.keys()):
                result.write("lib: " + lib + "\n")
                result.write("similarity: " + str(global_finished_jar_dict[lib][2]) + "\n\n")
            if family_outcomes:
                result.write("family_verification:\n")
                for family in sorted(family_outcomes.keys()):
                    info = family_outcomes[family] or {}
                    result.write("family: " + family + "\n")
                    result.write("status: " + str(info.get("status", "miss")) + "\n")
                    if info.get("unique_version"):
                        result.write("unique_version: " + str(info.get("unique_version")) + "\n")
                    ambiguous_versions = info.get("ambiguous_versions", []) or []
                    if ambiguous_versions:
                        result.write("ambiguous_versions: " + ",".join(ambiguous_versions) + "\n")
                    replay_confirmed_versions = info.get("replay_confirmed_versions", []) or []
                    replay_rejected_versions = info.get("replay_rejected_versions", []) or []
                    third_layer_suspected_versions = info.get("third_layer_suspected_versions", []) or []
                    if replay_confirmed_versions:
                        result.write("replay_confirmed_versions: " + ",".join(replay_confirmed_versions) + "\n")
                    if replay_rejected_versions:
                        result.write("replay_rejected_versions: " + ",".join(replay_rejected_versions) + "\n")
                    if third_layer_suspected_versions:
                        result.write("third_layer_suspected_versions: " + ",".join(third_layer_suspected_versions) + "\n")
                    result.write(
                        "verification_complete: "
                        + str(bool(info.get("verification_complete", False)))
                        + "\n"
                    )
                    result.write(
                        "verified_versions: "
                        + str(int(info.get("verified_versions", 0)))
                        + "/"
                        + str(int(info.get("total_versions", 0)))
                        + "\n\n"
                    )
            result.write("time: " + str(apk_time) + "s")

        perf_path = perf_session.finish()
        if perf_path:
            LOGGER.info("[libhunter] perf report saved: %s", perf_path)
            print(f"[libhunter] perf_report={perf_path}", flush=True)

        LOGGER.info("Current apk analysis time: %d (in seconds)", apk_time)


def search_libs_in_app(lib_dex_folder=None,
                       apk_folder=None,
                       output_folder='outputs',
                       processes=None):
    _refresh_runtime_switches_from_env()
    exec_mode = os.environ.get("LH_EXEC_MODE", "mp").lower()
    if exec_mode == "legacy":
        logger = setup_logger()
        logger.info("[libhunter] LH_EXEC_MODE=legacy is deprecated; fallback to multiprocess mode")
    return _search_libs_in_app_multiprocess(
        lib_dex_folder=lib_dex_folder,
        apk_folder=apk_folder,
        output_folder=output_folder,
        processes=processes,
    )


def search_lib_in_app(lib_dex_folder=None,
                      apk_folder=None,
                      output_folder='outputs',
                      processes=None):
    _refresh_runtime_switches_from_env()
    logger = setup_logger()

    if not lib_dex_folder or not os.path.isdir(lib_dex_folder):
        raise RuntimeError(f"invalid lib_dex_folder: {lib_dex_folder}")
    if not apk_folder or not os.path.isdir(apk_folder):
        raise RuntimeError(f"invalid apk_folder: {apk_folder}")

    os.makedirs(output_folder, exist_ok=True)

    dex_candidates = []
    for root, _, files in os.walk(lib_dex_folder):
        for name in files:
            if name.endswith('.dex'):
                dex_candidates.append(os.path.join(root, name))
    dex_candidates.sort()
    if not dex_candidates:
        raise RuntimeError(f"no .dex found in {lib_dex_folder}")

    # detect_one expects a single target library; keep previous behavior by using the first dex.
    lib_path = dex_candidates[0]
    if len(dex_candidates) > 1:
        logger.info(
            "detect_one got %d dex files, choose first: %s",
            len(dex_candidates),
            lib_path,
        )
    lib_obj = ThirdLib(lib_path, logger)

    apk_files = sorted([f for f in os.listdir(apk_folder) if f.endswith('.apk')])
    print("num of apk to analyze: ", len(apk_files))
    logger.info(
        "detect_one target=%s apks=%d",
        os.path.basename(lib_path),
        len(apk_files),
    )

    time_start = datetime.datetime.now()
    rows = []
    for apk in apk_files:
        logger.info("detect_one start: %s", apk)
        apk_pickle_path = os.path.join(pickle_dir, apk).replace('.apk', '.pkl')
        try:
            if os.path.exists(apk_pickle_path):
                with open(apk_pickle_path, 'rb') as f:
                    apk_obj = pickle.load(f)
                _ensure_second_layer_fields_apk(apk_obj)
                _ensure_third_layer_fields_apk(apk_obj)
                if not _is_compatible_apk_obj(apk_obj):
                    logger.info("apk pickle schema outdated, rebuilding: %s", apk)
                    apk_obj = Apk(os.path.join(apk_folder, apk), logger)
                    _ensure_second_layer_fields_apk(apk_obj)
                    _ensure_third_layer_fields_apk(apk_obj)
                    with open(apk_pickle_path, 'wb') as f:
                        pickle.dump(apk_obj, f)
            else:
                apk_obj = Apk(os.path.join(apk_folder, apk), logger)
                _ensure_second_layer_fields_apk(apk_obj)
                _ensure_third_layer_fields_apk(apk_obj)
                with open(apk_pickle_path, 'wb') as f:
                    pickle.dump(apk_obj, f)
        except Exception as e:
            logger.error("Error in decompile apk %s: %s", apk, e)
            continue

        result = detect(apk_obj, lib_obj, logger)
        if result:
            try:
                score = float(result[lib_obj.lib_name][2])
            except Exception:
                score = 0.0
            rows.append((apk, score))

    with open(os.path.join(output_folder, 'results.txt'), 'w', encoding='utf-8') as result_file:
        result_file.write("apk name library name similarity score\n")
        for apk, score in rows:
            result_file.write(f"{apk}   {lib_obj.lib_name}   {score}\n")

    time_end = datetime.datetime.now()
    logger.info("detect_one finished: hits=%d elapsed=%ds", len(rows), (time_end - time_start).seconds)
