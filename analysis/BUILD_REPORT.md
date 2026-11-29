# BUILD_REPORT.md — FAERS 重放分析代码（第 5 版预注册，合成数据；R1 修复轮）

本轮按 Astra 首审报告（`../17-round5/astra/rev-faers-code.report.md`）修复；逐项对应关系见 `FIX_REPORT_R1.md`（修改前的失败证据、测试名、改动文件）。本报告只写当前状态，不重列每一项的修法。

## 完成度

代码**已按首审意见修改并重新验证**。全套测试 **96 项通过**（38 项原测试 + 58 项 R1 回归测试），命令 `python -I -m pytest analysis/tests -q -p no:cacheprovider`。三处 Astra 报告点名的变异（Δ 方向反转、合成标记检查无条件放行、primaryid 字符串比较）已在本机临时目录的自查副本上各跑全套测试，三处都被至少一条测试抓到（见 FIX_REPORT_R1.md 自查变异节）。

合成病例链断言：原 19 条链测试连同新增的 BOM 首包回归、位数不同主键两种行序、背景配对切片、跨包整份替换断言共 94 项全部通过。`reference_enum.py` 实际比较生产端点（6 组 (N,r) 的 K_L/K_U 与穷举一致，不一致数 0），运行退出码 0。

## 与原 BUILD_REPORT 的更正（对应 Astra D 表）

| 原说法 | Astra 判定 | 现状 |
|---|---|---|
| “17/17 条合成病例链断言全过” | 不成立（计数与覆盖不符） | 改为 96 项全过的可核对口径：test_chains 19 项 + test_mutations 8 项 + test_mechanics 11 项 + test_fixes_r1 58 项。背景链已改为只改一例的配对切片、跨包替换让旧 PT 真正消失、排除对造到 a≥3、合成首包回归断言逐例成分与 PT。 |
| “π≤0 时下限>0 最高 ≤1.22%” | 不成立（1.221814%） | 已更正为“最高 1.221814%（可写约 1.22%）”。覆盖率最低 97.542540% 不变。 |
| “计时 492,178 病例、约 207 s、3.0 GB” | 存档字段成立，规模与峰值口径不成立 | 旧计时的病例数里含 BOM 折叠造成的 -8,947 例误差，且 tracemalloc 只覆盖 ingest 之后的分配。本轮 `--timing` 改记分阶段进程峰值 RSS（Windows PeakWorkingSetSize），合成档位已改为每病例 1–4 药、1–3 PT、约 9% 带后续修订版本，并含 B′ 路径。新计时输出见 `tests/_timing/out/run_meta.json`（小规模冒烟，非规模基准）。 |
| “正式规模约 6–10 小时、25–40 GB，64 GB 充裕” | 无法核实 | 删去外推结论：未在真实规模实测，只写“未测”。步骤 7 已改为只保留抽中对涉及键的稀疏索引（不再同时保存三路×56 包全量索引）。 |
| “规格没有未实现的条目” | 不成立 | 更正：§描述性分析 的敏感性分析项本轮未实现，已在 run_meta 的 `sensitivity.items` 逐条标“未实现”并列入 SPEC_QUESTIONS.md Q11；词典/排除表两个派生文件的 SHA-256 预注册未给，列入 Q10 待主线程封存前补。 |

## 当前实现的概要

- **parse.py**：全部行级处置集中在 `iter_member_rows`/`parse_table`（去 BOM、逐行 UTF-8→ISO-8859-1 回退计数、只按 `$` 切分、字段长度无上限、引号不作引用符）；七表统一读取（必需三表缺失/缺列/列名重复/同名两成员 → PackageError 停止；可选四表成员缺失不报错）；DEMO/DRUG/REAC 剔除率 >0.1% 由 `CaseStore.drop_rate_exceeded` 判定，主判据记“不可判定（行级异常超限）”。
- **states.py**：合成标记检查在 `ingest_package` 边界（库函数入口共用）；行级②按包、表、原因计 `row_drops`；同包同 caseid 取版本最高、并列取 primaryid 整数最大（非法行已在此前剔除）；B′ 从 A 变化点序列反向取最后非空有效记录；三路查询统一 1≤g≤g_lock。
- **frame.py**：`build_slice_index`/`pair_index` 共用；`risk_set` 预热期用同一 `slice_counts`（分母为该切片可见病例数）；`pair_index(pairs=…)` 为步骤 7 的稀疏索引。
- **counts.py**：`threshold_status` 在 `b*c=0 and a*d=0` 即标 `inestimable`（含 a<3）。
- **interval.py**：`hg_cdf` 支持集下方返回 0；尾概率在 |p−α|<1e-4 时升级整数精确比较（α=1/80 等价 `80×tail_num > C(N,r)`，严格相等排除）。
- **run_main.py**：`verify_manifest` 按冻结窗口核验 g=1..56、季度、g 公式、文件名与 SHA-256（测试小世界经 manifest 的 `window_size` 声明自己的窗口）；输出目录非空拒绝；`OrderGuard.require` 从磁盘读回复核哈希；`staging/` 写齐后原子发布为 `out/`；`scan_pair_steps` 首次达阈后继续扫描；`render_verdict` 四种情形（|U|=0、r<50 普查、可判定普查、抽样）分写，未定义比例写缺失；步骤 9 输出累计命中曲线、Δ′ 分布、两项 B′ 步差各自分母、Harpaz 参照层、敏感性分析未实现清单。

## 正式规模的时间与内存

**未测。** 合成计时只覆盖小档位（56 包、约 1,157 个 caseid、非计时规模的冒烟），分阶段 RSS 见 `tests/_timing/out/run_meta.json`；不再外推正式规模的小时数或 GB 数。已知内存优化点：步骤 7 用稀疏索引只保留抽中对的键；raw 记录只存输出用得到的字段。

## 声明：读过的非 analysis/ 文件

- `PREREG.md`（规格，必读）；`../18-faers-materials/packages/PACKAGES.tsv` 与 `REPORT.md`（文件层核验记录：文件名、季度、字节数、SHA-256、各表行数、表头、删除清单标志——只用作冻结清单与表结构依据，未读任何包成员内容）；`../18-faers-materials/mapping/` 的 `REPORT.md` 与 `DOWNLOADS.tsv`（词典/排除表来源与哈希记录）。
- **没有**打开、解压或读取 `../18-faers-materials/packages/` 下任何真实 zip 的成员内容；**没有**运行 `--real-data`；**没有**联网取 FAERS 数据；所有测试、冒烟与计时只用合成包。
