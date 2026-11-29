# 登记后、首次正式运行前的运行说明与偏离记录（p03，2026-11-27）

- **封存版本**：第 6 版预注册，`prereg_seal.json` 记 2026-11-27 01:17 PST 冻结；正文 `PREREG.md` SHA-256 `4ae1a368cd61c75fb4047ca20f88f6f07ccbc822f577e602275786aa2af6815e`（封存副本 `sealed/PREREG_v6_4ae1a368cd61.md`）。正文未改动。`prereg_seal.json` 本身 SHA-256 `81822620cd9944f73c90c979426dc3cdd05ff3a0cb7261d0494d6ac2006e471e`。
- **OSF 登记**：`uqsh6`（2026-11-27 11:45:12 UTC 提交），保密至 2030-11-24，已生效。
- **本说明写于**：登记之后、任何真实模式运行之前（2026-11-27 12:5x PST）。截至写作时，没有用 `--real-data` 在真实 FAERS 包上运行任何阶段，没有计算任何药物–事件对的信号、Q、Delta、抽样框 F、风险集 U 或分析样本。真实包只做过文件层检查（大小、SHA-256、表头、行数，见 `18-faers-materials/packages/REPORT.md`）。

## 一、登记后深审与修复

登记后先做只读深审加合成全链演练（`17-round5/next-phase/dr_p03.report.md`），报 2 CRITICAL、2 HIGH、4 MEDIUM、1 LOW。代码目录 `D:/agy-iso/p03-faers` 做了三轮修复，**只修影响结果正确性、提前接触结果、跑不通三类**：

| 轮次 | 内容 | 依据 |
|---|---|---|
| 第 1 轮（agy） | 闸门能读回执的 `prereg_body_sha256`；新增放行记录 `seal_errata` 勘误机制（回执清单摘要誊写差 1 位，见第二节第 3 条）；DiAna 词典引号解析不再漏成分；外部参照层按 135 个药物–事件对计数（含该成分且含该事件任一 PT 的不同病例去重，主线程按推荐代定） | `work/postreg-fix1/DONE_FIX.md` |
| 复审（Astra） | 9 项中 4 修好、4 部分、1 按约定停下；新问题 3 HIGH、5 MEDIUM | `next-phase/rev_p03_fix.out.txt` |
| 第 2 轮（agy） | 矛盾的 Harpaz 标签、引号成分键不一致、计时质量超限状态与汇总消费 | `work/postreg-fix2/` |
| 第 3 轮（swe-2） | `gate.py` 新增 2A-0 段：真实 `full` 且清单排除表摘要等于封存值时，缺任一 Harpaz 映射表即在读输入前报 `GATE_INPUT_MISSING`（原会按 1,597 个成分–PT 输出而非 135 个药物–事件对） | `work/postreg-fix3/` |
| 第 3 轮复审（Astra）后主线程收尾 | 2A-0 加文件存在检查（路径非空但文件不存在时不再先读完研究文件）；测试监视器覆盖季度包目录、词典与排除表；`KNOWN_LIMITATIONS.md` 空表条件按各表自身是否为空 | `work/postreg-fix3/review3/审查报告.md`；改前备份 `work/postreg-fix3/backup-pre-mainfix/` |

已有测试文件一字节未改。主线程在独立副本中两种编码各 184 passed，副本内重生清单与项目内逐字节一致。

## 二、偏离与处理

| 编号 | 事项 | 处理 | 对结果的可能影响 |
|---|---|---|---|
| 1 | **必需测试清单由 166 项变为 184 项。** 封存回执登记的清单 `trust-roots/p03-faers/p03_faers_required_tests.txt`（166 项，SHA-256 `b6b79a39…`）对应修复前代码。 | 原清单保留不动。登记后清单 `required_tests_postreg3.txt`（184 项）由 `work/candidate/required_tests.txt` 复制，该文件与 `pytest --collect-only` 的 nodeid 和测试源码 AST 摘要逐条相等；Hive 上重生成清单与它逐字节一致。验收按新清单签发。 | 无；新清单是原清单的超集。 |
| 2 | **代码文件哈希与封存回执不同。** 与回执逐文件比对：改动 6 个（`gate.py`、`gate_entrypoints.json`、`parse.py`、`run_main.py`、`sensitivity.py`、`KNOWN_LIMITATIONS.md`），新增 5 个（`tests/test_postreg_fix1.py`、`test_postreg_fix2.py`、`test_postreg_fix3.py` 与两份测试输出记录），无删除。 | 验收器在同一代码上运行全部 184 项后签发，放行记录绑定验收记录摘要。修复前代码备份在各轮 `work/postreg-fix*/backup-*` 目录。 | 修复只影响闸门、词典解析与外部参照层的计数口径，后两项按预注册已写明的口径改正；不改主判据、门槛、抽样与区间规则。 |
| 3 | **回执登记的输入清单摘要第 51 位誊写错误。** 回执 `frozen_input_manifest_sha256` 为 `…bbbaaae8…`，磁盘实测 `…bbbbaae8…`。清单文件修改时间 11-26 19:29 早于封存 11-27 01:17，判为誊写错，文件未变。 | 回执不改。放行记录 `seal_errata` 写 1 项勘误（`registered`=回执值，`corrected`=磁盘实测值，依据为深审报告第三节），放行仍绑定磁盘实测清单。 | 无。 |
| 4 | **运行平台由本机 Windows 改为 UC Davis Hive（Linux，Slurm）。** 深审估计内存随唯一病例数线性增长，本机放不下。 | 在 Hive 上新建 Python 3.12.10（uv 安装）+ numpy 2.3.5 + pytest 9.1.1，与封存环境版本一致；代码 66 个文件传输后逐个 SHA-256 一致；两种编码各 184 passed；合成数据全链演练（验收 → 放行 → `full` → 独立验包）通过。**验收与放行在 Hive 同一环境签发**，信任根放在 Hive 工作根下与代码目录、输出目录分开的 `trust-roots/p03-faers/`，签发产物与日志事后连同哈希复制回本机 `D:/论文/work/trust-roots/p03-faers/hive/`。证据：`D:/agy-iso/p03-faers/work/run-prep/hive/DONE_HIVE_BENCH.md`。 | 无；同一代码、同版本解释器与依赖。 |
| 5 | **一条旧测试硬编码本机夹具路径。** `test_postreg_fix1.py` 第 184 条读 `D:\论文\work\directions\18-faers-backfill\{prereg_seal.json,PREREG.md}`。 | 不改代码与测试。在 Hive 代码副本根目录建同名（含反斜杠的单一路径片段）符号链接，指向字节原样的回执与正文；验收须在代码目录内运行。 | 无。 |
| 6 | **RUN_PLAN 步骤 5 称“预注册要求计时运行”，不成立。** `PREREG.md` 第 6 版全文没有计时要求。 | 只跑 `full`，不跑 `timing`。放行模板的 `approved_stages` 原样含 `timing`，不使用。 | 无。 |
| 7 | **作业资源与抢占。** Hive 合成规模阶梯（10 万、30 万、100 万、300 万例，sacct 已核）：峰值内存约 1.0 GiB + 12.5 GiB/百万病例，`full` 用时约 48 分钟/百万病例。真实包 DEMO 共 20,957,628 行，每行 DEMO 对应 DRUG 4.11、REAC 3.23 行，约为合成数据（2.5、2）的 1.5 倍。按 2,096 万例上界和 1.5 倍行数估峰值约 400 GiB、用时约 25 小时。publicgrp 的 high 分区每作业上限 128 GB，只能用 low 分区（可被抢占）。 | 正式作业 `--account=publicgrp --partition=low --mem=700G --time=3-00:00:00 --no-requeue`。被抢占、超内存、超时或节点故障（Slurm 状态 PREEMPTED、OUT_OF_MEMORY、TIMEOUT、NODE_FAIL）且输出目录没有 `COMMIT.json` 时，属于运行设施失败，不是研究结果：输出目录内的 `.staging` 等残留**不读、直接删除**，可提高 `--mem` 或 `--time` 后用同一命令重提，每次重提记入运行记录，最多 3 次，仍不成功停下报告作者。是否重提只看 Slurm 状态和有无 `COMMIT.json`，不看任何中间产物。 | 无；重提不改代码、输入与参数。 |
| 8 | **D 类已知限制未修**：重绑勘误、勘误明细不比对、旧九件包、测试固定路径、RxNorm 措辞等。 | 写入 `analysis/KNOWN_LIMITATIONS.md`。正常单人单次运行中不发生。 | 无。 |

## 三、正式运行

按 `D:/agy-iso/p03-faers/work/run-prep/RUN_PLAN.md` 步骤 1–4 执行，路径换成 Hive 上的对应位置：

1. 真实包与映射表字节原样传到 Hive，56 个包对 `frozen/PACKAGES_frozen.tsv` 逐个核 SHA-256（在计算节点上算，只算哈希）。
2. 短作业：固定 184 项清单 → 签验收 → 签放行（含 `seal_errata`）。主线程逐项核对放行记录的四个摘要、勘误项与根摘要后，才提交第 3 步。
3. 长作业：`run_main.py --real-data --stage full`。
4. 运行者先用 `peek_status.py` 只看状态、错误码和验包结论。

- 闸门拒绝（退出码 20–23，未读研究数据）可修正后重试，每次重试记入运行记录。
- 走到行级异常超限等情形时，主管道按预注册写两件式不可判定终态并带 `COMMIT.json` 退出，这本身就是登记结果，不重跑。
- 验收与放行由主线程代签：封存回执 `known_gaps_at_seal` 写明“release.json、acceptance.json 在 OSF 登记后、真实运行前由作者/验收脚本生成”；用户 2026-11-27 05:24 PST 指示“结果回来直接接着做……你自己持续推进”。
