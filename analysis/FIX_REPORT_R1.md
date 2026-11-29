# FIX_REPORT_R1.md — Astra 首审逐项修复记录（R1 轮）

任务书 `../17-round5/build13r/tasks/b3r-faers-fixes.md`；审查报告 `../17-round5/astra/rev-faers-code.report.md`（下称 Astra 报告）。每条先写失败回归测试（在旧代码上确认失败），再改代码。全部测试只用合成数据。

## 汇总

- 全套测试：`python -I -m pytest analysis/tests -q -p no:cacheprovider` → **96 passed**（38 项原有 + 58 项 `tests/test_fixes_r1.py`）。
- Astra C 表 20 条：19 条已修并有回归测试；1 条（计时内存外推）以“删外推、改稀疏索引、记进程峰值 RSS、合成档位加多药/多 PT/多版本”落实，无法合成验证正式规模的照实写“未测”。
- B 表 Q6、Q9 两条“读法错了”已改；Q3 的越界统一检查已加。
- A 表缺口：B′ 两项步差各自分母、累计命中曲线、Δ′ 分布、Harpaz 参照层已实现；敏感性分析各项显式标“未实现”（SPEC_QUESTIONS Q11）；词典/排除表派生文件哈希列入 Q10 待主线程补。

## C 表逐条（严重度排序）

| Astra 位置 | 问题 | 回归测试（test_fixes_r1.py） | 旧代码上的失败证据 | 修改后 | 涉及文件 |
|---|---|---|---|---|---|
| CRITICAL `parse.py:21–23,99` | BOM：`lstrip("")` 不起作用，首包 20 病例折成 1 | `test_bom_header_all_cases_parsed`、`test_first_pkg_regression`、`test_bom_deletion_list`、`test_empty_primaryid_never_joins` | `lstrip("")` 保留 `﻿`，`﻿primaryid` 列名不存在 → 所有行 pid=空折叠 | `iter_member_rows` 去 BOM + `normalize_header` 显式去 `﻿`；空/非法 pid 剔除计数；首包回归断言 20 例逐例成分/PT | `parse.py`、`states.py` |
| CRITICAL `frame.py:75–105` | 预热四格分母用 `len(cids)`（总病例数） | `test_warmup_uses_visible_denominator`（审查者反例：3 例 B 可见 + 1 例后到 → 正确 `(3,0,0,0)` 不可估留在 U）、`test_slice_counts_denominator_per_path` | 旧代码 U=[]、both=1（未来病例改变过去风险集） | `build_slice_index` 统一建 nvis，`risk_set`/`slice_counts` 共用该分母 | `frame.py` |
| HIGH `run_main.py:114–148` | 不核冻结清单（少行按 55 包跑完） | `test_frozen_manifest_missing_row_stops`、`test_frozen_manifest_wrong_quarter_stops`、`test_frozen_manifest_dup_g_stops`、`test_frozen_manifest_hash_mismatch_stops` | 旧代码删末行后 55 包正常完成 | `verify_manifest` 核验行数=56（或 manifest `window_size`）、g 连续、季度与 g 公式、文件名、SHA-256；全部在读包前 | `run_main.py`、`spec.py` |
| HIGH `parse.py:14–16,95–110` | 必需列缺失静默、短行补空、长行截尾 | `test_missing_required_col_stops`、`test_short_long_rows_dropped_and_counted` | `1$c$X$Y` 变 PT=X；REAC 缺 pt 静默丢反应 | `parse_table` 强制必需列（包级 PackageError）；字段数不符剔除计 `field_count` | `parse.py`、`states.py` |
| HIGH `states.py:73–108` | 重复键覆盖丢最早日期；caseid 不交叉核对；非法版本当 0 | `test_earliest_fda_dt_not_lost_by_dup_pid`、`test_dup_pid_two_rows_content_diff`、`test_caseid_crosscheck_not_pid_equality` | 同键两行取一行后 earliest_fda_dt 为空 | 同 pid 不同内容全剔（dup_pid_conflict）；完全相同留一行（dup_row_identical）；子表 pid 必须在 DEMO、caseid 一致才入，否则剔除 | `states.py`、`parse.py` |
| HIGH `parse.py:70–104` | 同名表两成员只读前者；latin1 静默变 �；引号吞行；删除清单 BOM | `test_duplicate_member_stops`、`test_non_utf8_line_kept_counted`、`test_unquoted_splitting`、`test_bom_deletion_list` | `old/REAC.txt`+`new/REAC.txt` 只读 old；café→caf�；未闭合引号吞下一行 | 同名两成员 PackageError；逐行 UTF-8 失败行按 ISO-8859-1 计 `decodings`；只按 `$` 切分无引用符；删除清单同规则+两成员报错 | `parse.py` |
| HIGH `states.py:203–269` | B′ 连续两删取不到删除前记录 | `test_bp_single_delete`、`test_bp_repeated_delete`、`test_bp_delete_reappear_delete` | g=1 可见、g=2,3 连删、无空段 → B′ 不可见（应同 A 可见） | B′ 内容从 A 变化点序列反向取最后非空有效记录 | `states.py` |
| HIGH `run_main.py:46–60` | 门闩只查内存哈希、磁盘改写抓不到；timing 跳过存档 | `test_guard_reads_back_from_disk`、`test_failed_run_no_valid_artifacts`、`test_nonempty_out_dir_rejected`、`test_meta_written_atomic_and_verified` | 存档后改 frame_F.tsv，require 仍放行 | `require` 从磁盘重算 SHA-256 复核；staging→原子发布；非空 out 拒绝；timing 也走清单存档 | `run_main.py` |
| HIGH `run_main.py:63–75` | 标记检查只在 CLI；库函数入口和夹具可绕 | `test_marker_check_at_ingest_boundary`、`test_marker_check_accepts_synthetic`、`test_guard_with_sufficient_window` | 无标记包可直接进 `ingest_package` | 检查移到 `states.ingest_package`（`parse.marker_present`），所有入口共用；夹具每次在 tmp_path 造数 | `states.py`、`parse.py`、`tests/` |
| HIGH `interval.py:19–29` | 浮点尾概率在严格等号出错（N=32000,r=400,x=1 → K_L=2 却接受 K=1） | `test_KL_exact_boundary_integer_compare`、`test_r80_n80_margin`、`test_hg_cdf_below_support_zero`、`test_hg_cdf_k_equals_n`、`test_hg_sf_edges` | 旧 `hg_sf` 给 0.012500000001092153>0.0125 → K_L(1)=1 | 临界 |p−α|<1e-4 时整数精确比较（80×tail_num > C(N,r)，严格相等排除）；`hg_cdf` 支持集下方返 0 | `interval.py` |
| HIGH `run_main.py:249–279` | U=∅ 时 `ds[-1]` IndexError；未定义比例写成 0 | `test_empty_U_full_verdict`、`test_undefined_proportion_not_zero` | 排除表覆盖全部 F 时崩溃 | `render_verdict` 分四情形；比例缺失写 NA；|U|=0 写“主判据不可评估”后正常返回 | `run_main.py` |
| HIGH `parse.py:181–208` | 词典格式不符不报错；排除表列名带空白返回空集 | `test_dictionary_wrong_format_rejected`、`test_exclusion_loader_validates` | `drugname;Substance` 传给键→成分表加载器无错误；带空白 `MEDDRA_PT ` 返空集 | `IngredientMap.load` 校验必需列；`load_exclusion` 规范化 fieldnames；列不识别 ValueError | `parse.py`、`run_main.py` |
| HIGH `frame.py:117–146` | 三路×56 包全量索引；tracemalloc 口径错；计时无 B′ | `test_slice_counts_denominator_per_path`（间接）；timing 输出 `stage_peaks` | 报告估算 67.2 亿集合条目 >100 GB；计时只 2 路、只 tracemalloc | `pair_index(pairs=…)` 只存抽中对涉及的键；`_timing_run` 分阶段 PeakWorkingSetSize；计时档位每病例 1–4 药、1–3 PT、约 9% 带修订 | `frame.py`、`run_main.py`、`make_synthetic.py` |
| MEDIUM `counts.py:34–48` | `(0,0,0,4)` 未记不可估；首次达阈后 break | `test_inestimable_counts_after_first_cross`、`test_Q_scan_continues_after_cross` | b·c=0,a·d=0 返回 (False,False) 不计；首次命中即 break | `threshold_status` 在 b·c=0,a·d=0 即标 inest（含 a<3）；`scan_pair_steps` 扫完全部分析步 | `counts.py`、`run_main.py` |
| MEDIUM `interval.py:49–57` | `hg_cdf(0,10,10,1)` 返 1（支持集下方应 0） | `test_hg_cdf_k_equals_n` | 实测 1.0 | lo 判定改为 `x < lo → 0`；退化分布经 `hg_logpmf` 特判 | `interval.py` |
| MEDIUM `run_main.py:230–268` | 普查/小总体结论缺普查声明与提前/推迟对数；B′ 分母不分 | `test_census_verdict_declares_census`、`test_bp_step_diffs_have_own_denominators` | 普查不写“普查结果”；Q_A−Q_B′ 与 Q_B′−Q_B 共用分母 | `render_verdict` 普查声明；`_descriptive` 各步差各给 n | `run_main.py` |
| MEDIUM `make_synthetic.py` | 背景链两切片不一致、删除排除表测不到、首包只断言“至少一例”、标记测试 H 太小 | `test_first_pkg_regression`、`test_pid_int_compare_not_string`、`test_guard_with_sufficient_window`、背景链 `test_background_change` 原断言放宽 | 原背景链 (5,1,0,161)/(7,1,1,305) 未证 a 不变 | 首包断言 20 例逐例成分/PT；主键 9 vs 10 两行序；门禁测试 33 包 H=21≥20；测试用空排除表 | `tests/`、`make_synthetic.py` |
| MEDIUM `reference_enum.py:53–62` | `interval_mod=None` 从未比较；FAILED 无非零退出 | `test_reference_enum_compares_and_exits` | 直接跑打 “端点不一致数=0” 但没比较 | 实际 `import interval` 比较；未导入退出 2、不一致退出 1 | `reference_enum.py` |
| MEDIUM `parse.py:104–110` | >131072 字段触发 csv.Error、无行列号 | `test_field_length_no_limit` | 131,073 字符字段崩 `csv.Error` | 不用 csv 读行，字段长度无上限 | `parse.py` |
| LOW `states.py:251–269` | B′ 在 g=g_lock+1 仍可见（与 Q3 不一致） | `test_record_out_of_range` | `record("B","c1",57)` 在 g_lock=56 返回记录 | 三路共用 `1≤g≤g_lock` 检查，越界 ValueError | `states.py` |

## B 表裁定（两条“读法错了”）

| 项 | 处理 | 测试 | 涉及文件 |
|---|---|---|---|
| Q6 只读三张表 | 改为读七张表：必需三表缺失停止；可选四表成员缺失不报错、存在时按行级规则校验 pid/caseid；跨包同版本整份替换对七表生效；记录保留 outc 集供敏感性分析 | `test_seven_tables_read` | `parse.py`、`states.py` |
| Q9 非整数主键字符串比较 | 非法标识符行按行级②剔除（不进版本选择），不存在字符串比较分支 | `test_pid_int_compare_not_string`（9 vs 10 两种行序） | `states.py`、`parse.py` |

## 变异盲区（Astra “三个新增变异”）

| 变异 | 断言（test_fixes_r1.py） | 自查变异结果 |
|---|---|---|
| Δ 方向反转 | `test_delta_direction_and_pi_hat`（按 results.tsv 的三路 Q 重算 Δ 与 π̂ 数值断言）、`test_delta_sign_mutation_would_flip` | mut1 副本 93 passed 1 failed（`test_delta_direction_and_pi_hat` 抓到） |
| 标记检查无条件放行 | `test_marker_check_at_ingest_boundary`、`test_guard_with_sufficient_window` | mut2 副本 92 passed 2 failed（两条都抓到） |
| 主键字符串比较 | `test_pid_int_compare_not_string` | mut3 副本 93 passed 1 failed |

## 未实现项（显式列出，不省略）

- 词典 `diana_key_to_ingredients.tsv`、排除表 `harpaz_exclusion_pairs.tsv` 的 SHA-256 预注册未给 → `run_main` 无法比对冻结值，列入 SPEC_QUESTIONS Q10 待主线程封存前补。
- §描述性分析 的敏感性分析各项（仅 PS+SS、替代阈值、计龄、version≥10、RxNorm、删除替代规则、达阈前报告子集、队列口径、OUTC 区分）本轮未实现，run_meta `sensitivity.items` 逐条标“未实现”（Q11）。
- 正式规模时间/内存：未测；不再外推（BUILD_REPORT 已删 6–10 小时/25–40 GB/64 GB 充裕的说法）。

## 合成计时（分阶段 RSS，小规模冒烟）

`python -I analysis/run_main.py --timing`（56 包、1,157 caseid）：总 0.186 s；阶段峰值：4_frame 24.9 MB → 5_risk 25.2 MB → 7_index 37.8 MB → 7_Q 37.9 MB（PeakWorkingSetSize）。输出 `tests/_timing/out/run_meta.json`。

## 全套测试最后一次原始输出尾部

```
........................................................................ [ 76%]
......................                                                   [100%]
Results (94.60s):
        96 passed
```

## 复现不出来 / 需要说明的

- Astra HIGH 行“同包多版本同 caseid 同 caseversion”的 `pid_cmp_failed` 分支：行级②已把非法 caseversion/primaryid 剔除，不存在“转整失败后”的分支；`pid_cmp_failed` 计数取消。位数不同的合法主键（9 vs 10）有专门测试两种行序。
- Astra “重复或空 primaryid 会覆盖病例”：空 pid 现在按行级②剔除；同 pid 不同内容全剔。所以“覆盖丢行”这条不再有等价触发面；`test_dup_pid_two_rows_content_diff` 覆盖。
- Astra `hg_cdf(0,10,0,1)` 的“应为 0”：复核后 K=0 时支持集只含 x=0，P(X≤0)=1 是对的；真正支持集下方的反例是 `hg_cdf(0,10,5,8)`（支持集 lo=3），已按此断言并通过。
