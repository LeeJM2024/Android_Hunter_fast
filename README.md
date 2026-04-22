# LibHunter (当前四层默认版)

本文档对应你现在这版 `LibHunter`：默认就是四层流程，可直接跑，不需要先手动塞一大串环境变量。

## 1. 最简运行方式

在 `LibHunter` 目录下执行：

```bash
python3 LibHunter.py detect_all \
  -af /home/leejm/Android_hunter/inputs \
  -ld /home/leejm/Android_hunter/data/tpl_dex \
  -o /home/leejm/Android_hunter/outputs/lh_4layer \
  -p 4
```

## 2. 当前默认架构逻辑（四层）

### Layer 1: Family 检索与兜底召回
- 模块：`module/coarse_filter.py`
- 职责：从所有 family 中先筛出候选 family。
- 核心点：
  - 默认 `libloom_mode=family_only`（只用于 family 检索，不影响后续打分）。
  - family-only 下默认保持可剪枝（`LH_LIBLOOM_FAMILY_ONLY_KEEP_ALL` 默认关）。
  - 默认启用 guard 扩召回（不是 keep-all）：在 top-k 基础上做有上限补召回。
  - guard 默认参数：`LH_LIBLOOM_FAMILY_ONLY_GUARD_ENABLE=1`、`LH_LIBLOOM_FAMILY_ONLY_GUARD_MAX_EXTRA=12`、`LH_LIBLOOM_FAMILY_ONLY_GUARD_MIN_TOKEN_J=0.40`。
  - 若候选为空，`fallback_on_empty` 会回退到全量 family，避免漏召回。

### Layer 2: Family 特征预处理
- 模块：`module/analyzer.py` + `module/tpl_cache_manager.py`
- 职责：做 family/version 的静态缓存与共享特征准备。
- 核心点：
  - family shared（预匹配/粗匹配共享）
  - version static（版本差异静态信息）
  - pre/coarse template、UB static 等缓存
  - 默认启用 `SECOND_LAYER_ENABLE + SHARED_PREMATCH + SHARED_COARSEMATCH`

### Layer 3: Family 内 version 剪枝（Semantic UB）
- 模块：`module/analyzer.py` + `module/detect_scheduler.py`
- 职责：对每个 family 内的版本做“上界可证伪”剪枝。
- 核心点：
  - 默认启用第三层（`LH_THIRD_LAYER_ENABLE=1` 默认）
  - 默认使用 semantic UB 剪枝（`LH_THIRD_LAYER_SEMANTIC_UB_ENABLE=1`）
  - 只剪“上界必不可能达阈值”的版本，不改最终打分规则

### Layer 4: 核心检测与最终判定
- 模块：`module/analyzer.py`（`detect_with_trace` / `fine_match`）
- 职责：对保留下来的版本执行完整匹配并输出 `similarity`。
- 核心点：
  - 最终命中判定由第四层负责
  - 主阈值仍是 `LH_LIB_THRESHOLD`（默认 `0.85`）
  - 前三层只做召回和剪枝，不直接替代第四层最终结论

## 3. 关键默认值（已内置）

以下是你关心的“开箱即用”默认配置：

- `LH_PICKLE_DIR`：默认自动落到
  - 优先：`/home/leejm/Android_hunter/data/lib_pickles_cache`
  - 兜底：`/home/leejm/Android_hunter/LibHunter/data/lib_pickles_cache`
- `LH_LIBLOOM_MODE`：默认 `family_only`
- `LH_LIBLOOM_FAMILY_ONLY_KEEP_ALL`：默认关闭（仍保留空候选兜底）
- `LH_LIBLOOM_FAMILY_ONLY_GUARD_ENABLE`：默认开启
- `LH_LIBLOOM_FAMILY_ONLY_GUARD_MAX_EXTRA`：默认 `12`
- `LH_LIBLOOM_FAMILY_ONLY_GUARD_MIN_TOKEN_J`：默认 `0.40`
- `LH_SECOND_LAYER_ENABLE`：默认开启
- `LH_SHARED_PREMATCH_ENABLE`：默认开启
- `LH_SHARED_COARSEMATCH_ENABLE`：默认开启
- `LH_THIRD_LAYER_ENABLE`：默认开启
- `LH_THIRD_LAYER_SEMANTIC_UB_ENABLE`：默认开启（在第三层开启时生效）
- `LH_LIB_THRESHOLD`：默认 `0.85`

## 4. 环境变量怎么配，在哪配

LibHunter 本身不会自动读取项目根 `.env`。它读取的是当前 shell 里的环境变量。

### 方式 A: 临时覆盖（单次命令前缀）

```bash
LH_LIB_THRESHOLD=0.88 LH_PERF_ENABLE=1 python3 LibHunter.py detect_all ...
```

### 方式 B: 当前终端会话生效（export）

```bash
export LH_PERF_ENABLE=1
export LH_PERF_DIR=/home/leejm/Android_hunter/outputs/lh_perf
python3 LibHunter.py detect_all ...
```

### 方式 C: 永久生效（推荐写在 `~/.bashrc`）

```bash
echo 'export LH_PERF_ENABLE=1' >> ~/.bashrc
echo 'export LH_PERF_DIR=/home/leejm/Android_hunter/outputs/lh_perf' >> ~/.bashrc
source ~/.bashrc
```

## 5. 常用可调环境变量

### 结果判定
- `LH_LIB_THRESHOLD`：第四层最终命中阈值（默认 `0.85`）

### 第一层（family 检索）
- `LH_LIBLOOM_MODE`：`off | family_only | assist_detect`
- `LH_LIBLOOM_FAMILY_ONLY_KEEP_ALL`：family-only 下是否 keep-all 兜底
- `LH_LIBLOOM_FAMILY_ONLY_GUARD_ENABLE`：family-only 下是否启用 bounded guard 扩召回
- `LH_LIBLOOM_FAMILY_ONLY_GUARD_MAX_EXTRA`：最多额外补召回多少个 family
- `LH_LIBLOOM_FAMILY_ONLY_GUARD_MIN_TOKEN_J`：补召回时的最小 token Jaccard 阈值
- `LH_COARSE_FALLBACK_ON_EMPTY`：候选为空时是否回退全量 family

### 第二层
- `LH_SECOND_LAYER_ENABLE`
- `LH_SHARED_PREMATCH_ENABLE`
- `LH_SHARED_COARSEMATCH_ENABLE`
- `LH_SECOND_LAYER_CACHE_DIR`（自定义 second-layer 缓存目录）

### 第三层（version 剪枝）
- `LH_THIRD_LAYER_ENABLE`
- `LH_THIRD_LAYER_SEMANTIC_UB_ENABLE`
- `LH_THIRD_LAYER_SEMANTIC_UB_SLACK_LOW`
- `LH_THIRD_LAYER_SEMANTIC_UB_SLACK_MEDIUM`
- `LH_THIRD_LAYER_SEMANTIC_UB_SLACK_HIGH`
- `LH_THIRD_LAYER_SEMANTIC_UB_MIN_KEEP_PER_FAMILY`

### 性能与产物
- `LH_PICKLE_DIR`：pickle 缓存目录
- `LH_PERF_ENABLE`：是否输出 perf
- `LH_PERF_DIR`：perf 输出目录
- `LH_MAX_THREAD_NUM`：默认并行度上限

## 6. 如何确认当前确实在跑“四层”

看日志/性能输出里这些字段：

- `libloom_mode=family_only`
- `second_layer_enabled=true`
- `third_layer_enabled=true`
- `third_layer_semantic_ub_enabled=true`
- `full_detect_count`（第四层实际跑了多少版本）

如果你要做对比实验，只改对应环境变量即可，不需要改代码。
