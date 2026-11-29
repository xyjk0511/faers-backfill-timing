# SPEC_QUESTIONS_CODE：代码侧敏感性分析未定口径清单

本文件记录在 `PREREG.md`（不修改预注册正文）中尚未写定、但代码实现必须选定具体数值公式的敏感性分析口径。全部数值参数已作为具名冻结常量集中定义在 `analysis/spec.py`，并在 `work/candidate/release.template.json` 的 `pending_author_decisions` 中登记阻塞（`sensitivity_2_3_7_unspecified_definitions`），在作者将这些口径正式写入 `PREREG.md` 并于 `release.json` 解除阻塞之前，真实模式禁止运行这三项敏感性分析。

---

## C1. 敏感性第 2 项（替代阈值：ROR 95%CI 下限、PRR、IC025）

- **对应 `PREREG.md` 行号**：第 124 行（“连续两季确认、ROR 95%CI 下限、PRR、IC025 等替代阈值全部只进描述性敏感性分析，进敏感性分析时区分‘首次越线步’与‘首次可确认步’”）与第 184 行（“阈值敏感性（ROR≥2 / PRR≥2 / IC025>0 / 连续两季确认）”）。
- **为何预注册未写定**：正文仅给出了指标名称与阈值方向（`ROR 95%CI 下限 > 1`、`PRR ≥ 2`、`IC025 > 0`），未规定：
  1. ROR 95%CI 采用 Woolf 对数正态近似还是精确/Haldane-Anscombe 校正，以及零格与最低例数 `a ≥ 3` 约束；
  2. PRR 在 `c = 0` 零格情形是否计为达阈，以及是否同样要求 `a ≥ 3`；
  3. IC025 采用哪一版 BCPNN 先验偏移与下限近似系数，以及是否要求 `a ≥ 3`。
- **代码当前采用公式与 `spec.py` 具名冻结常量**：
  - 共同最低例数：`SENS2_MIN_A = 3`（四格 `a < 3` 一律判未达阈）。
  - **ROR 95%CI 下限 > 1**（Woolf 近似）：
    - 常量：`SENS2_WOOLF_Z95 = 1.959963984540054`、`SENS2_WOOLF_REQUIRE_POSITIVE_CELLS = True`。
    - 条件：`a >= SENS2_MIN_A` 且 `b > 0, c > 0, d > 0`（任一零格均判未达阈）。
    - 公式：$\exp\!\left(\ln\frac{ad}{bc} - 1.959963984540054\sqrt{\frac{1}{a}+\frac{1}{b}+\frac{1}{c}+\frac{1}{d}}\right) > 1$。
  - **PRR ≥ 2**：
    - 常量：`SENS2_PRR_THRESHOLD = 2`、`SENS2_PRR_REQUIRE_POSITIVE_C = True`。
    - 条件：`a >= SENS2_MIN_A` 且 `c > 0, a+b > 0, c+d > 0`。
    - 公式（整数等价）：$a(c+d) \ge 2 c (a+b)$。
  - **IC025 > 0**（WHO-UMC BCPNN 缩减近似，Norén et al. 2013）：
    - 常量：`SENS2_IC_PRIOR_OFFSET = 0.5`、`SENS2_IC025_COEF_SQRT = 3.3`、`SENS2_IC025_COEF_POW15 = 2.0`。
    - 条件：`a >= SENS2_MIN_A` 且 $n = a+b+c+d > 0$。
    - 公式：$E = \frac{(a+b)(a+c)}{n}$，$\mathrm{IC} = \log_2\frac{a+0.5}{E+0.5}$，$\mathrm{IC}_{025} = \mathrm{IC} - 3.3(a+0.5)^{-0.5} - 2.0(a+0.5)^{-1.5} > 0$。

---

## C2. 敏感性第 3 项（替代计龄日期：`event_dt` / `rept_dt`）

- **对应 `PREREG.md` 行号**：第 184 行（“计龄方式（`init_fda_dt` vs `event_dt` vs `rept_dt`）”）。
- **为何预注册未写定**：正文未说明当锁库终态记录中的 `event_dt` 或 `rept_dt` 缺失或为非法日期（如非 8 位有效公历日）时，是回退到主分析的 `entry_g`，还是剔除该病例/改用其他兜底日期。
- **代码当前采用口径与 `spec.py` 具名冻结常量**：
  - 常量：`SENS3_INVALID_DATE_FALLBACK_TO_ENTRY_G = True`。
  - 行为：当锁库终态记录的 `event_dt`（或 `rept_dt`）为有效 8 位公历日时，按 `_g_of_date(cand)` 计算路径 B 入组包号；无效或缺失时回退至主分析 `entry_g`。
  - 备选口径（待作者确认）：若设为 `False`，替代日期缺失/无效的病例在替代计龄分析中不入组路径 B（或改由作者在预注册指定兜底链）。

---

## C3. 敏感性第 7 项（“首次达阈前已有 ≥1 例报告”子集分母口径）

- **对应 `PREREG.md` 行号**：第 184 行（`“首次达阈前已有 ≥1 例报告”子集`）。
- **为何预注册未写定**：正文未明确对于路径 A 和路径 B 在整个分析窗（$t=1..H$）**均从未达阈**（$Q_A = Q_B = H+1$）的对，是否应当纳入“首次达阈前已有报告”子集的分母。
- **代码当前默认口径与 `spec.py` 具名冻结常量**：
  - 常量：`SENS7_REQUIRE_AT_LEAST_ONE_PATH_CROSS = True`（默认口径，与正文“首次达阈前”字面一致）。
  - 默认行为：**只纳入至少一路达阈的对**（$\min(Q_A, Q_B) \le H$），再检查在包号 $g \in [1, W + \min(Q_A, Q_B) - 1]$ 上路径 A 或路径 B 是否至少有 1 例该对报告；从未达阈的对不进入该子集分母。
  - 原备选口径（记录备查）：若 `SENS7_REQUIRE_AT_LEAST_ONE_PATH_CROSS = False`，则将从未达阈对的截止包号取为 $W + H + 1$，使整窗有 ≥1 例报告但从未达阈的对也进入分母（此旧口径已停用，若作者倾向备选须在预注册正文明确写定）。
