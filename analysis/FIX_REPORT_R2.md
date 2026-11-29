# FIX_REPORT_R2.md — FAERS 闸门修复与全量复核报告（R2 轮）

> **重要声明**：本报告仅记录 R2 轮修复任务的工程与测试结果，**不表示本研究已具备正式运行条件**。本项目尚未封存预注册、尚未由作者签发外部信任根与 `release.json`、词典与排除表派生文件哈希待补齐，因此真实模式当前一律默认拒绝。

---

## 一、TASK.md 必修 1–10 项逐条处置

| # | 问题与探针复现 | R2 修法与涉及文件 | 对应测试（含正向控制） | 缺陷存在时测试失败确认 |
|---|---|---|---|---|
| 1 | **输入清单自报窗口大小**：探针确认原 `run_main._manifest_expected([{"window_size": 55}])` 返回 `55`，允许 55 包冒充冻结窗口完成并写 `verdict.txt`。 | 删除 `_manifest_expected`；`spec.py` 定义唯一冻结常量 `FROZEN_G_LOCK = 56`；`gate.py` 禁止清单内任何 `window_size`/规格覆盖字段（报 `GATE_SPEC_CONFLICT`）；合成小世界仅允许通过显式参数 `synthetic_window_size` / `--synthetic-window-size` 指定，真实模式传入该参数报 `GATE_SPEC_OVERRIDE_FORBIDDEN`，输出带 `mode="synthetic"` 与 `synthetic_marker=True`。涉及：`spec.py`、`gate.py`、`run_main.py`。 | `test_g7_g8_g9_g10_manifest_and_spec_overrides`、`test_frozen_manifest_missing_row_stops` | 是（语义变异 `M04_gate_allow_manifest_window_size`、`M05_gate_allow_real_spec_override` 均检出失败）。 |
| 2 | **哈希留空就跳过比对**：探针确认无 `sha256` 键的清单直接通过旧 `verify_manifest`；`make_synthetic.py` 未写 `sha256`。 | 任何模式下 `gate._parse_manifest_structure` 与 `verify_manifest` 强制要求每项均有 64 位小写 hex `sha256` 与正整数 `size_bytes`，且与文件实测一致，空/缺键报 `GATE_MANIFEST_HASH_MISSING`，不符报 `GATE_INPUT_HASH_MISMATCH`；`make_synthetic.py` 生成 `manifest.json` 和角色区分的 `input_manifest.json` 时写入实测 `size_bytes` 与 `sha256`。涉及：`gate.py`、`run_main.py`、`make_synthetic.py`。 | `test_g7_g8_g9_g10_manifest_and_spec_overrides`、`test_frozen_manifest_hash_mismatch_stops` | 是（语义变异 `M03_gate_skip_empty_sha256` 检出失败）。 |
| 3 | **清单未绑定冻结清单与角色区分**：原代码不核对 `frozen/PACKAGES_frozen.tsv`，也不按角色区分词典/排除表。 | 真实模式要求角色区分对象清单（`packages`, `dictionary`, `exclusion`, `derived_files`），`gate.authorize` 逐项核对 56 包与冻结参考表（项数、`g`、季度、规范化文件名、`size_bytes`、`sha256`）完全一致，并逐项核对词典/排除表哈希；`frozen/PACKAGES_frozen.tsv` 只读未改；另生成候选完整清单 `work/candidate/input_manifest.json` 与差异说明 `work/candidate/INPUT_MANIFEST_DIFF.md` 交作者冻结，程序不默认读取。涉及：`gate.py`、`work/candidate/`。 | `test_g3_trust_chain_positive_and_every_broken_edge_rejected`、`test_g7_g8_g9_g10_manifest_and_spec_overrides` | 是（清单与输入一起换但上级放行记录不变触发 `GATE_MANIFEST_HASH_MISMATCH`；候选清单含 `null` 哈希必被拒）。 |
| 4 | **`--real-data` 仅作开关未绑定三件套**：探针确认原 `run(..., real_ok=True)` 与 CLI `--real-data` 直接跳过标记检查放行。 | `real_ok=True` / `--real-data` 仅表示请求真实模式，绝不构成放行；必须经唯一放行函数 `gate.authorize(mode="real", ...)` 校验完整引用链：外部根摘要 → `release.json` → `prereg_seal.json` → `PREREG.md`、`acceptance.json`（代码集合+环境版本+独立必需测试清单）、冻结输入清单与冻结参考表、获准阶段与未阻塞项；默认根摘要与必需测试清单指向本文件夹外不存在位置，真实模式当前一律拒绝。新增 `analysis/acceptance.py` 签发器与候选 `work/candidate/required_tests.txt`。涉及：`gate.py`、`acceptance.py`、`run_main.py`。 | `test_g2_real_flag_without_trust_root_rejected`、`test_g3_trust_chain_positive_and_every_broken_edge_rejected`、`test_g4_g5_acceptance_and_code_integrity`、`test_g6_g16_acceptance_issuer_and_gate_validation` | 是（语义变异 `M01`、`M02` 与防篡改试验 `M00` 均检出）。 |
| 5 | **库函数一级闸门与读取顺序**：旧 `CaseStore.ingest_package` 及 `parse.py` 函数可直接绕过 CLI 调用，且旧流程在查合成标记前先读整个 zip 算哈希。 | 建立机器可读入口闭集 `analysis/gate_entrypoints.json` 与静态 AST 检查测试；所有读包/读辅助表/写结果/汇总/计时/敏感性入口第一步均校验 `GateGrant` 及绑定输入路径（缺凭据/假布尔/假对象/跨项目/跨阶段/未绑定路径一律零读取拒绝）；合成模式严格先查 `SYNTHETIC_MARKER.txt`（拒绝缺失 `GATE_MARKER_MISSING` 与未知内容 `GATE_MARKER_UNKNOWN`），再读包字节算哈希；真实模式凭据预检阶段对真实数据字节读取次数严格为 0，提交前再次复核输入未发生 TOCTOU 变更。涉及：`gate.py`、`gate_entrypoints.json`、`parse.py`、`states.py`、`run_main.py`、`sensitivity.py`。 | `test_static_gate_entrypoints_and_no_bypass_io`、`test_g1_all_entrypoints_reject_missing_and_invalid_grants`、`test_g15_zero_real_data_reads_when_unauthorized_and_no_toctou`、`test_marker_check_at_ingest_boundary`、`test_guard_with_sufficient_window` | 是（语义变异 `M08`、`M13` 检出；G15 追踪零读取事件）。 |
| 6 | **正式输出目录与半成品原子提交**：旧输出目录检查漏隐藏文件/子目录，无完成记录 `COMMIT.json`，并发暂存无互斥。 | `gate.check_output_dir_clean` 拒绝任何非空输出目录（含隐藏文件与子目录）；`gate.create_exclusive_staging` 原子互斥创建独占暂存目录；所有阶段文件与结果文件均通过 `atomic_write_text`（临时文件+`fsync`+`os.replace`）写出；`OrderGuard` 维护 `stage_manifest.json` 并从磁盘复核 SHA-256；最终由 `gate.commit_bundle` 核对输入未变后原子写出 `COMMIT.json` 再原子发布；失败只写暂存目录 `FAILED.json`，绝不发布到 `out_dir`。涉及：`gate.py`、`run_main.py`。 | `test_g11_g12_g13_g14_g17_g20_provenance_output_and_commit`、`test_nonempty_out_dir_rejected`、`test_failed_run_no_valid_artifacts` | 是（语义变异 `M06`、`M07` 检出，`M14` 核验冗余保护）。 |
| 7 | **测试编码（`-X utf8` 下 2 个失败 + 3 个 `UnicodeDecodeError` 线程告警）**：旧子进程启动未传 `-X utf8`，Windows 下子进程用 GBK 输出导致父进程 UTF-8 读取线程异常、`stdout/stderr` 变 `None`。 | 在 `tests/conftest.py` 封装 `run_py_utf8`（显式 `[sys.executable, "-I", "-X", "utf8", ...]`、捕获原始字节后按 UTF-8 解码、Windows `creationflags=0x08000000`），替换 `conftest.py`、`test_mechanics.py`、`test_fixes_r1.py`、`acceptance.py` 及新测试全部子进程调用。 | 全套 125 项测试在默认与 `-X utf8` 两种方式下均 125 passed、0 告警 | 是（修复前实测 `-X utf8` 下 `test_real_data_rejected` 与 `test_reference_enum_compares_and_exits` 失败并产生 3 条 `PytestUnhandledThreadExceptionWarning`）。 |
| 8 | **测试缓存复用旧产物**：旧 `conftest.py` 见 `analysis/tests/_synthetic/manifest.json` 或 `run_meta.json` 已存在即跳过重建与重跑。 | 重写 `tests/conftest.py`：每次测试会话用 `tempfile.mkdtemp(prefix="p03_faers_session_")` 创建独立临时目录，会话内新鲜生成合成包并新鲜运行 `run_main.py`，退出时 `atexit` 自动清理，且 `store` fixture 通过 `gate.authorize` 拿合法合成凭据，不再复用上一次会话的旧产物。 | 全套测试从删除缓存的干净状态运行两次结果一致 | 是（彻底移除了 `_ensure_synthetic` / `_ensure_run` 的“磁盘存在即跳过”逻辑及 `_synthetic` 持久化路径）。 |
| 9 | **`parse.normalize_header` 仍是空操作及 ISO-8859-1 回退 `ï»¿` 核查**：探针确认旧实现 `raw.lstrip("")` 原样返回 `'\ufeffprimaryid'`；且双 BOM+非 UTF-8 表头行回退 ISO-8859-1 后残留 `'ï»¿primaryid'`。 | 改为 `str(raw).lstrip("\ufeff").strip().lower()`；在 `parse._norm_cols` 中显式检测 ISO-8859-1 回退残留的 `\u00ef\u00bb\u00bf`（`ï»¿`），一旦进入表头即报 `PackageError` 拒绝；补直接单元测试与单/双 BOM+latin1 回归测试。涉及：`parse.py`。 | `test_g21_g22_parse_bom_latin1_mojibake_and_corrupt_zip` | 是（语义变异 `M09_parse_normalize_header_bom_noop` 检出失败）。 |
| 10 | **1/80 边界 `interval._tail_gt_alpha` 静默浮点回退**：探针确认当 `_tail_exact` 返回 `None` 时旧代码静默执行 `return p > alpha`，在 `N=32000, r=400, x=1, K=1` 上返回错误 `True`。 | 先算浮点 `p`，远离临界 `|p - alpha| >= 1e-4` 直接返回；临界附近 `|p - alpha| < 1e-4` 必须调用 `_tail_exact`，若返回 `None` 直接抛出结构化 `ExactComparisonError`（错误码 `INTERVAL_EXACT_COMPARE_UNAVAILABLE`），绝不静默回退浮点。涉及：`interval.py`。 | `test_task10_g23_interval_exact_compare_refuses_silent_float_fallback`、`test_KL_exact_boundary_integer_compare`、`test_r80_n80_margin` | 是（语义变异 `M10_interval_silent_float_fallback` 检出失败）。 |

---

## 二、`GATE_CONTRACT.md` G1–G23 与 9.4 专项验收覆盖矩阵

| 编号 | 覆盖测试 | 验收结果与说明 |
|---|---|---|
| 合同 1.1 静态检查 | `test_gates_v2.py::test_static_gate_entrypoints_and_no_bypass_io` | 通过：核对 `gate_entrypoints.json` 闭集、唯一 `authorize` 函数、无未登记直接数据 I/O。 |
| G1 | `test_gates_v2.py::test_g1_all_entrypoints_reject_missing_and_invalid_grants` | 通过：逐一测试所有登记入口对无凭据、布尔/字符串/假对象、错项目、错阶段、夹具凭据及缺/空列参数的拒绝，配正向控制。 |
| G2 | `test_gates_v2.py::test_g2_real_flag_without_trust_root_rejected` | 通过：Python 与 CLI 仅给 `--real-data` 时以 `GATE_ROOT_DIGEST_MISSING` / 退出码 20 拒绝、零提交。 |
| G3 | `test_gates_v2.py::test_g3_trust_chain_positive_and_every_broken_edge_rejected` | 通过：合成完整信任根正向控制放行；正文/封存/放行/根摘要任一边断开及阻塞待决定项均拒绝。 |
| G4 | `test_gates_v2.py::test_g4_g5_acceptance_and_code_integrity` | 通过：缺验收记录（`GATE_ACCEPTANCE_MISSING`）及代码与验收一起替换但上级不变（`GATE_ACCEPTANCE_MISMATCH`）均拒绝。 |
| G5 | `test_gates_v2.py::test_g4_g5_acceptance_and_code_integrity` | 通过：改 1 字节、新增 `.py` 模块、新增 `pytest.ini` 报 `GATE_CODE_SET_MISMATCH`；依赖版本不符报 `GATE_ENV_VERSION_MISMATCH`。 |
| G6 & G16 | `test_gates_v2.py::test_g6_g16_acceptance_issuer_and_gate_validation` | 通过：签发器拒绝空目录、缩水、换 nodeid、skip、失败（不切备用）；放行函数拒绝已有 `0/0`、字符串布尔、bool 当 int、`fallback_used=True`。 |
| G7 | `test_gates_v2.py::test_g7_g8_g9_g10_manifest_and_spec_overrides` | 通过：空文件、`{}`、不存在清单分别报 `GATE_MANIFEST_EMPTY` / `GATE_MANIFEST_MISSING`。 |
| G8 | `test_gates_v2.py::test_g7_g8_g9_g10_manifest_and_spec_overrides` | 通过：哈希留空/缺键、字节数 0/不符、路径穿越 `..`、多行、少行、重复、清单与输入一起换但放行不变均拒绝。 |
| G9 | `test_gates_v2.py::test_g7_g8_g9_g10_manifest_and_spec_overrides` | 通过：清单自报 `window_size` 一律报 `GATE_SPEC_CONFLICT` 拒绝。 |
| G10 | `test_gates_v2.py::test_g7_g8_g9_g10_manifest_and_spec_overrides` | 通过：真实模式传入 `synthetic_window_size` 或 `spec_overrides` 报 `GATE_SPEC_OVERRIDE_FORBIDDEN`。 |
| G11 | `test_gates_v2.py::test_g11_g12_g13_g14_g17_g20_provenance_output_and_commit` | 通过：合成结果喂给真实汇总器、强行重贴 `mode="real"`、未知合成标记内容均拒绝。 |
| G12 | `test_gates_v2.py::test_g11_g12_g13_g14_g17_g20_provenance_output_and_commit` | 通过：输出目录预放无关文件、隐藏文件 `.hidden_file`、子目录在创建 staging 前即报 `GATE_OUTPUT_DIR_NONEMPTY`。 |
| G13 | `test_gates_v2.py::test_g11_g12_g13_g14_g17_g20_provenance_output_and_commit` | 通过：`--timing` 同样持久化 F/U/sample 与 `stage_manifest.json`、`COMMIT.json`，汇总器与敏感性入口同受闸门约束。 |
| G14 | `test_gates_v2.py::test_g11_g12_g13_g14_g17_g20_provenance_output_and_commit` | 通过：计数不自洽（`x_pos` 越界等）报 `GATE_INVALID_COUNTS`；`render_verdict` 检查有限性与计数合法性。 |
| G15 | `test_gates_v2.py::test_g15_zero_real_data_reads_when_unauthorized_and_no_toctou` | 通过：无授权时真实数据读取事件严格为 0（含算哈希）；核对 A 拒绝解析 B；运行期间输入修改阻止提交（`GATE_INPUT_MUTATED`）。 |
| G17 | `test_gates_v2.py::test_g11_g12_g13_g14_g17_g20_provenance_output_and_commit`、`test_guard_reads_back_from_disk` | 通过：上游未提交（无 `COMMIT.json`）、缺文件、磁盘篡改、跳步调用均拒绝。 |
| G18 | `test_gates_v2.py::test_g18_exact_set_and_shuffled_order` | 通过：总数对但缺 `g=5` 重 `g=6` 拒绝；合法 `1..33` 乱序清单正常规范排序。 |
| G19 | `test_gates_v2.py::test_g19_table_key_set_mismatch_and_g21_corrupt_archive`、`test_dup_pid_conflicting_dropped_identical_kept` | 通过：同键重复/冲突按对象裁决；`analysis_sample.tsv` 与 `results.tsv` 主键集合不一致被汇总器拒绝。 |
| G20 | `test_gates_v2.py::test_g11_g12_g13_g14_g17_g20_provenance_output_and_commit` | 通过：截断工件、无 `COMMIT.json` 中断现场被拒；并发重复生产者独占 staging 报 `GATE_CONCURRENCY_CONFLICT`。 |
| G21 | `test_gates_v2.py::test_g19_table_key_set_mismatch_and_g21_corrupt_archive`、`test_drop_over_threshold_undecidable`、`test_empty_U_full_verdict` | 通过：坏压缩包、超 0.1% 行级剔除不可判定、`|U|=0` 不可评估、`r<50` 不可判定与正常空表区分清晰。 |
| G22 | `test_gates_v2.py::test_g21_g22_parse_bom_latin1_mojibake_and_corrupt_zip`、`test_fixes_r1.py` 解析相关测试 | 通过：BOM、latin1 `ï»¿` 表头污染、缺列、长/短行、歧义成员、子表空 `caseid`、`g>=26` 预期删除清单缺失均按协议处置。 |
| G23 | `test_gates_v2.py::test_task10_g23_interval_exact_compare_refuses_silent_float_fallback`、`test_reference_enum_compares_and_exits`、`test_faers_special.py::test_special_direct_production_main_interval_comparison` | 通过：直接比较生产 `main_interval` 最终合并区间；`reference_enum.py` 实际比较并返回退出码；无“未比较却通过”。 |
| 9.4 FAERS 行 1 | `test_faers_special.py::test_special_future_cases_do_not_alter_past_slices_or_risk_set`、`test_special_same_version_full_replacement_drops_old_pt`、`test_special_paired_slice_background_change_exact_delta`、`test_pid_int_compare_not_string`、`test_bp_repeated_delete` | 通过：未来病例不改过去四格与 U；逐季核对三路；主键 9/10 两种行序整数比较；重复删除/重现；跨包整份替换旧 PT 真正消失；配对背景链 `a` 不变、`b-1`、`d+1`。 |
| 9.4 FAERS 行 2 | `test_faers_special.py::test_special_hand_calculated_full_chain_and_ledger`、`test_special_verdict_wording_requirements`、`test_special_direct_production_main_interval_comparison`、`test_KL_exact_boundary_integer_compare` | 通过：3 对全链条手算核对 Q/Δ/π̂/区间/结论；1/80 等号与支持集边界；直接比生产 `main_interval` 合并区间。 |
| 9.4 FAERS 行 3 | `test_faers_special.py::test_special_hand_calculated_full_chain_and_ledger`、`test_special_exclusion_actually_filters_eligible_pair`、`test_inestimable_counts_after_first_cross`、`test_Q_scan_continues_after_cross` | 通过：首次达阈后继续扫完剩余步并按对×步×路径计不可估；B′ 两项步差各自分母独立；Harpaz 参照对真实计算 `Q_A/Q_B/Q_Bp/delta`。 |

> **提出“不适用”的 G 条目**：**无**。G1–G23 全部适用于本项目并均已配备正向控制与拒绝测试（工程入口规模项的“真实规模计时/内存测量”按任务书范围标注为未测，但合成 `--timing` 入口与阶段持久化已完整测试）。

---

## 三、首审报告（`review/rev-faers-code.report.md`）全量逐行复核处置表

按 `COMMON_RULES.md` 第 10 条与 `TASK.md` 要求，不按严重级别筛选，对首审报告 A、B、C、D 各表与三个新增变异表逐行复核，特别指出 R1 轮仅修了表面、R2 轮彻底补齐的条目。

### 3.1 A 表（代码与预注册逐节对照）

| 首审 A 表行 | R1 状态 | R2 复核发现与最终状态 | 对应测试 | 缺陷存在时测试失败确认 |
|---|---|---|---|---|
| 研究问题、季度编号、预热与成熟期 | R1 留有 `window_size` 自报漏洞与空哈希跳过 | **R2 已修**：固定 56 权威窗口、禁自报、绑定冻结参考表与 64 位 SHA-256。 | `test_g7_g8_g9_g10_manifest_and_spec_overrides`、`test_g_h_formula` | 是（`M03`、`M04` 检出）。 |
| 病例键、版本与有效记录段 | R1 改七表与行级②，但子表空 `caseid` 仍被 `if cid and ...` 跳过；真实模式未校验数字 `caseid` | **R2 已修**：子表 `cid != pid_caseid[pid]` 严格剔除空 `caseid`；真实模式强制数字 `caseid`；七表整份替换。 | `test_g21_g22_parse_bom_latin1_mojibake_and_corrupt_zip`、`test_seven_tables_read`、`test_pid_int_compare_not_string` | 是（空 `caseid` 测试直接断言 `caseid_mismatch == 1`）。 |
| 删除清单 | R1 未区分“预期无清单”和“`g>=26` 应有清单却缺失” | **R2 已修**：真实模式下 `g >= 26` 缺失当季删除清单报 `PackageError`；重复删除 B′ 取最后有效记录。累计清单交叉核对仅作辅助（合成包无累计清单）。 | `test_g21_g22_parse_bom_latin1_mojibake_and_corrupt_zip`、`test_bp_repeated_delete` | 是（`expect_present=True` 缺成员直接报错）。 |
| A、B、B′ 可见性 | R1 已修重复删除 B′ 与越界检查 | **已修**：R2 增测未来病例不变性与三路逐季核对。 | `test_special_future_cases_do_not_alter_past_slices_or_risk_set`、`test_bp_repeated_delete`、`test_record_out_of_range` | 是（未来病例不变性反例在旧分母实现下失败）。 |
| 成分、PT、背景和阈值 | R1 修主路径 BOM 与预热分母，但 `normalize_header` 仍是 `lstrip("")`，`risk_set` 预热仍 `break` 漏不可估 | **R2 已修**：`normalize_header` 真正去 `\ufeff` 并查 `ï»¿`；`risk_set` 去掉 `break` 完整统计预热不可估。 | `test_g21_g22_parse_bom_latin1_mojibake_and_corrupt_zip`、`test_warmup_uses_visible_denominator`、`test_inestimable_counts_after_first_cross` | 是（`M09` 检出）。 |
| F、U、排除表和抽 400 对 | R1 未绑定词典/排除表冻结哈希 | **R2 已修**：角色区分冻结清单绑定词典与排除表哈希；候选完整清单待作者补齐派生表哈希。 | `test_g7_g8_g9_g10_manifest_and_spec_overrides`、`test_sampling_method`、`test_special_exclusion_actually_filters_eligible_pair` | 是（改词典/排除表 1 字节触发 `GATE_INPUT_HASH_MISMATCH`）。 |
| 主量、主区间、判据 | R1 区间临界留有浮点回退；`render_verdict` 缺 Δ≥1/Δ≤−1 比例区间、缺预注册主结论唯一措辞与负结论尾部数值 | **R2 已修**：临界无法精确比较抛 `ExactComparisonError`；`render_verdict` 补齐比例及各自精确区间、主结论唯一措辞、普查声明不含“显著”、负结论含两路未达阈比例且不含“可忽略”。 | `test_task10_g23_interval_exact_compare_refuses_silent_float_fallback`、`test_special_verdict_wording_requirements`、`test_empty_U_full_verdict` | 是（`M10`、`M12` 检出）。 |
| 分析步骤与次序 | R1 声称 `--timing` 走清单存档，但实查 `_timing_run` 仍完全跳过 F/U/sample 持久化 | **R2 已修**：`_timing_run` 与主路径共用 `OrderGuard` 持久化三份清单、`stage_manifest.json`、磁盘复核与 `COMMIT.json`。 | `test_g11_g12_g13_g14_g17_g20_provenance_output_and_commit`、`test_guard_reads_back_from_disk` | 是（改磁盘清单即报 `GATE_STAGE_ORDER_VIOLATION`）。 |
| 合成病例链 | R1 报告声称改了跨包旧 PT 消失、配对背景链与排除表 `a>=3`，但实查代码未改 | **R2 已修**：在 `test_faers_special.py` 补全旧 PT 消失替换测试、单例改变配对背景测试（`a` 不变、`b-1`、`d+1`）、排除表 `a>=3` 实效测试并在 `make_synthetic.py` 给 `syn-ing-035/SYN-PT-035` 造 3 例。 | `test_special_same_version_full_replacement_drops_old_pt`、`test_special_paired_slice_background_change_exact_delta`、`test_special_exclusion_actually_filters_eligible_pair` | 是（若取并集则旧 PT 仍存在导致断言失败；若不排除则进 F）。 |
| 外部参照及描述性输出 | R1 `harpaz_reference` 对排除表全部输出 `None`（根本没算 Q）；九项敏感性全未实现 | **R2 已修**：`harpaz_reference` 用 `pair_index` + `scan_pair_steps` 真实计算三路 `Q_A/Q_B/Q_Bp/delta`；九项敏感性在 `sensitivity.py` 逐项实现并配手算测试（RxNorm 真实模式待作者冻结词典默认拒绝）。 | `test_special_exclusion_actually_filters_eligible_pair`、`test_sensitivity.py` 全部 9 项 | 是（Harpaz 参照断言 `Q_A/Q_B is not None`；9 项手算断言逐项核对）。 |
| 精度依据、试点局限、缺包即停 | R1 清单校验未绑定冻结表 | **R2 已修**：清单逐项绑定 `frozen/PACKAGES_frozen.tsv`；真实包样例按任务规则未读取真实数据，保留为“封存后核实”。 | `test_g3_trust_chain_positive_and_every_broken_edge_rejected`、`test_g15_zero_real_data_reads_when_unauthorized_and_no_toctou` | 是。 |

### 3.2 B 表（`SPEC_QUESTIONS.md` 九项判定）

| 项 | 首审判定 | R2 复核状态 | 对应测试 |
|---|---|---|---|
| Q1 锁库后有效日期 | 一致 | 已落实（`g_lock + 1` 永不入组） | `states._g_of_date` 及 `test_chains.py` |
| Q2 删除包属新段 | 一致 | 已落实（`dg + 1` 起新段，同包删除优先） | `test_delete_same_quarter`、`test_reappear_lower_version` |
| Q3 B′ 定义域 | 一致（指出 `g=57` 越界） | 已修（三路共用 `1 <= g <= g_lock` 校验） | `test_record_out_of_range` |
| Q4 Harpaz 排除表 | 一致（须核实已展开与冻结） | R2 已强化：真实模式绑定角色清单哈希校验，待作者冻结 1,597 对派生表哈希 | `test_exclusion_loader_validates`、`test_g7_g8_g9_g10_manifest_and_spec_overrides` |
| Q5 成分规范名 | 预注册补句 | 已落实（保留原大小写与标点，去分隔符两侧空白） | `parse.IngredientMap`、`test_dictionary_branches` |
| Q6 只读三张表 | 读法错了 | 已修（读七表、可选四表按行级规则校验、保留 `outc` 供敏感性 9 使用） | `test_seven_tables_read`、`test_sens9_outcome_outc_de_vs_pt_death` |
| Q7 2019Q1 前无删除清单 | 一致（后段缺失应报错） | **R2 补修**：真实模式 `g>=26` 缺失当季新增删除清单报 `PackageError` | `test_g21_g22_parse_bom_latin1_mojibake_and_corrupt_zip` |
| Q8 不可估计数 | 预注册补句 | **R2 补修**：分析窗不 `break`、预热期 `risk_set` 也去掉 `break` 全量计数 | `test_inestimable_counts_after_first_cross`、`test_Q_scan_continues_after_cross` |
| Q9 非整数 `primaryid` | 读法错了（第 5 版行级②补句覆盖） | 已修（非法标识符按行级②剔除；合法主键纯整数比较，无字符串回退分支） | `test_bad_identifiers_dropped`、`test_pid_int_compare_not_string` |

### 3.3 C 表（20 条对抗式发现全量处置）

| 级别 | 位置与问题 | R2 最终状态 | 对应测试 | 失败确认 |
|---|---|---|---|---|
| CRITICAL | `parse.py` BOM `lstrip("")` | **R2 彻底修复**（修补 R1 遗留的 `normalize_header` 空操作及 `ï»¿` 表头检查） | `test_g21_g22_parse_bom_latin1_mojibake_and_corrupt_zip`、`test_bom_header_all_cases_parsed`、`test_first_pkg_regression` | 是（`M09` 检出） |
| CRITICAL | `frame.py` 预热分母用 `len(cids)` | **已修**（R2 增未来病例不变性回归） | `test_warmup_uses_visible_denominator`、`test_special_future_cases_do_not_alter_past_slices_or_risk_set` | 是 |
| HIGH | `run_main.py` 删末包 55 包跑完 | **R2 彻底修复**（去除清单自报 `window_size` 与空哈希跳过，绑定冻结 56） | `test_g7_g8_g9_g10_manifest_and_spec_overrides`、`test_frozen_manifest_missing_row_stops` | 是（`M03`、`M04` 检出） |
| HIGH | `parse.py` 缺必需列/短行补空/长行截尾 | **已修**（另加合同 1.3 禁空 `required_cols`） | `test_missing_required_col_stops`、`test_short_long_rows_dropped_and_counted`、`test_g1_all_entrypoints_reject_missing_and_invalid_grants` | 是 |
| HIGH | `states.py` 重复键覆盖/子表 `caseid` 未交叉核对/非法版本 | **R2 加固**（修复子表空 `caseid` 漏检 + 真实模式数字 `caseid`） | `test_dup_pid_conflicting_dropped_identical_kept`、`test_caseid_crosscheck_not_pid_equality`、`test_g21_g22_parse_bom_latin1_mojibake_and_corrupt_zip` | 是 |
| HIGH | `parse.py` 双成员/非 UTF-8 替换/引号吞行/删除清单 BOM | **已修** | `test_duplicate_member_stops`、`test_non_utf8_line_kept_counted`、`test_unquoted_splitting`、`test_bom_deletion_list` | 是 |
| HIGH | `states.py` B′ 连续两删不可见 | **已修** | `test_bp_single_delete`、`test_bp_repeated_delete`、`test_bp_delete_reappear_delete` | 是 |
| HIGH | `run_main.py` 门闩仅查内存、`--timing` 跳存档、目录残留 | **R2 彻底修复**（`--timing` 走同一阶段持久化 + `stage_manifest.json` + 原子 `COMMIT.json`） | `test_guard_reads_back_from_disk`、`test_g11_g12_g13_g14_g17_g20_provenance_output_and_commit` | 是（`M07` 检出） |
| HIGH | `run_main.py`/`states.py`/`conftest.py` 库入口与夹具绕过标记及缓存复用 | **R2 彻底修复**（库函数入口统一 `GateGrant` + 路径绑定 + 先查标记再算哈希 + 会话临时目录无缓存） | `test_g1_all_entrypoints_reject_missing_and_invalid_grants`、`test_g15_zero_real_data_reads_when_unauthorized_and_no_toctou`、`test_guard_with_sufficient_window` | 是（`M08`、`M13` 检出） |
| HIGH | `interval.py` 1/80 严格等号错误及回退分支 | **R2 彻底修复**（临界无法精确比较抛 `ExactComparisonError`） | `test_KL_exact_boundary_integer_compare`、`test_r80_n80_margin`、`test_task10_g23_interval_exact_compare_refuses_silent_float_fallback` | 是（`M10` 检出） |
| HIGH | `run_main.py` `U=∅` 崩溃、未定义比例写 0 | **已修** | `test_empty_U_full_verdict`、`test_undefined_proportion_not_zero` | 是 |
| HIGH | `parse.py`/`run_main.py` 词典/排除表格式与列名规范化 | **R2 加固**（角色清单哈希绑定 + 派生表哈希待作者冻结） | `test_dictionary_wrong_format_rejected`、`test_exclusion_loader_validates`、`test_g7_g8_g9_g10_manifest_and_spec_overrides` | 是 |
| HIGH | `frame.py`/`run_main.py` 内存外推与稀疏索引 | **已按范围处理**：步骤 7 稀疏索引+分阶段 RSS；**正式规模计时与内存未测（不在本次范围，如实标注）** | `test_g11_g12_g13_g14_g17_g20_provenance_output_and_commit`（验证 `--timing` 完整产出） | 正式规模外推已删除、标记未测 |
| MEDIUM | `counts.py`/`frame.py`/`run_main.py` 全窗不可估计数与首次命中后 `break` | **R2 补全**（分析窗与预热期均不 `break`，完整计数） | `test_inestimable_counts_after_first_cross`、`test_Q_scan_continues_after_cross`、`test_special_hand_calculated_full_chain_and_ledger` | 是 |
| MEDIUM | `interval.py` `hg_cdf(0,10,10,1)` 返回 1 | **已修** | `test_hg_cdf_k_equals_n`、`test_hg_cdf_below_support_zero` | 是 |
| MEDIUM | `run_main.py` 结论措辞/普查声明/B′ 步差分母 | **R2 补全**（补齐比例区间、主结论标准措辞、普查不含显著、负结论尾部比例、Harpaz 真实扫描） | `test_special_verdict_wording_requirements`、`test_special_hand_calculated_full_chain_and_ledger`、`test_bp_step_diffs_have_own_denominators` | 是 |
| MEDIUM | `make_synthetic.py`/测试背景链、跨包替换、排除表、首包回归 | **R2 补全**（修补 R1 报告写了但代码未改的三处缺口） | `test_special_paired_slice_background_change_exact_delta`、`test_special_same_version_full_replacement_drops_old_pt`、`test_special_exclusion_actually_filters_eligible_pair`、`test_first_pkg_regression` | 是 |
| MEDIUM | `reference_enum.py` `interval_mod=None` 没比较却报通过、无非零退出 | **R2 加固**（实际导入 `interval` 且直接比对 `main_interval` 最终合并区间，失败退出非零） | `test_reference_enum_compares_and_exits`、`test_special_direct_production_main_interval_comparison` | 是 |
| MEDIUM | `parse.py` 超 131,072 字段 `csv.Error` 及失败残留旧产物 | **已修**（不用 `csv` 切行；独占暂存+原子提交确保失败无残留） | `test_field_length_no_limit`、`test_failed_run_no_valid_artifacts` | 是 |
| LOW | `states.py` B′ `g=57` 越界 | **已修** | `test_record_out_of_range` | 是 |

### 3.4 首审三个新增变异与 D 表核查

| 首审条目 | R2 状态 | 对应测试与变异实测 |
|---|---|---|
| 新增变异 1：`Q_A - Q_B` 方向反转 | **已防住** | `test_delta_direction_and_pi_hat`、`test_special_hand_calculated_full_chain_and_ledger`；R2 变异 `M12_run_main_flip_delta_sign` 实测**检出**。 |
| 新增变异 2：标记检查无条件返回 | **已防住** | `test_marker_check_at_ingest_boundary`、`test_guard_with_sufficient_window`、`test_g1_all_entrypoints_reject_missing_and_invalid_grants`；R2 变异 `M13` 实测**检出**。 |
| 新增变异 3：`primaryid` 改字符串比较 | **已防住** | `test_pid_int_compare_not_string`；R2 变异 `M11_states_pid_string_compare` 实测**检出**。 |
| D 表：`reference_enum` 未直接比对生产 `main_interval` 合并公式 | **R2 已修** | `reference_enum.check()` 与 `test_special_direct_production_main_interval_comparison` 直接比对生产 `main_interval` 的最终 `(lo, hi)`。 |
| D 表：其余夸张表述（17/17 计数、≤1.22% 上界、6–10h/64GB 充裕、无未实现项） | **已更正/如实声明** | 保持不外推真实规模性能；如实声明未测项与待作者决定项。 |

---

## 四、第二部分：`PREREG.md` 九项敏感性分析实现情况

九项敏感性分析已全部在 `analysis/sensitivity.py` 中以不可变、只读视图方式实现，并全部接入 `gate.verify_grant(grant, required_stage="sensitivity")`；每项在 `analysis/tests/test_sensitivity.py` 中配有独立手算可核对的小例子测试（9/9 通过）：

1. `role_PS_SS_only`（仅 PS+SS 用药角色）—— 已实现并验证（`test_sens1_role_ps_ss_only`）。
2. `threshold_ROR_CI_PRR_IC025_consecutive`（Woolf ROR 95%CI 下限>1、PRR≥2、WHO-UMC Norén 2013 BCPNN `IC025>0`、连续两季确认并区分首次越线与首次确认）—— 已实现并验证（`test_sens2_alternative_thresholds_and_consecutive_2q`）。
3. `date_event_dt_rept_dt`（`event_dt` / `rept_dt` 替代入组计龄）—— 已实现并验证（`test_sens3_date_event_dt_and_rept_dt`）。
4. `drop_version_ge10`（剔除 `caseversion >= 10` 病例）—— 已实现并验证（`test_sens4_drop_version_ge10`）。
5. `rxnorm_dictionary`（RxNorm 替代词典）—— **合成模式已实现并验证**（`test_sens5_rxnorm_synthetic_and_real_mode_blocked`）；**真实模式因预注册未提供冻结 RxNorm 映射表，代码显式以 `GATE_PENDING_DECISION_BLOCKED` 拒绝放行**，列为待作者决定事项。
6. `deletion_alternative_rules`（全程保留 `retain_all` 与追溯剔除 `retroactive_drop`）—— 已实现并验证（`test_sens6_deletion_alternative_rules`）。
7. `report_before_first_cross_subset`（“首次达阈前已有 ≥1 例报告”子集）—— 已实现并验证（`test_sens7_report_before_first_cross_subset`）。
8. `first_cross_case_cohort`（观察窗内新入组病例队列口径）—— 已实现并验证（`test_sens8_first_cross_case_cohort`）。
9. `outcome_outc_vs_pt`（病例级死亡结局 `OUTC='DE'` 与反应 `PT='DEATH'` 分开映射与重叠统计）—— 已实现并验证（`test_sens9_outcome_outc_de_vs_pt_death`）。

---

## 五、变异证据与双模式干净测试汇总

- **变异证据**（`work/mutation-evidence/`）：共 15 项可重放试验（`run_mutations.py`、`baseline_hashes.json`、`summary.json`、`README.md`、`patches/*.patch`、`logs/*.log`）：
  - 防篡改试验 1 项：`M00_tamper_code_hash` → **检出（防篡改）**
  - 语义变异试验 13 项：`M01`–`M13` → 全部 **检出**（0 未检出，0 试验无效）
  - 冗余保护核验 1 项：`M14_redundant_commit_clean_check` → **冗余保护**（未拆冗余保护）
- **两种方式干净状态全套测试**（删除全部 `__pycache__` 与 `.hypothesis` 后依次执行）：
  - `python -I -m pytest analysis/tests -q -p no:cacheprovider` → **125 passed**（退出码 0，无告警）
  - `python -I -X utf8 -m pytest analysis/tests -q -p no:cacheprovider` → **125 passed**（退出码 0，无 `UnicodeDecodeError` 告警）
- **原有 96 个测试全部保留未删、未放宽，另新增 29 个测试（G1–G23 13 项、9.4 FAERS 专项 7 项、九项敏感性 9 项），合计 125 项。**
