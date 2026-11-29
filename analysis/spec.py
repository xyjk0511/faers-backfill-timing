"""PREREG.md 第 5 版草稿的全部常量。每个常量注明对应章节。

只用常量，不读任何真实数据文件。g_lock 与 H 由输入的包清单按 §编号与分析窗 的公式算出，不写死。
"""

# ---- §编号与分析窗 ---------------------------------------------------------
FROZEN_G_LOCK = 56  # 附录 A 冻结的 56 个季度包（2012Q4–2026Q3），真实模式唯一权威
W = 8               # 预热期包数（g=1..8，2012Q4–2014Q3）
M = 4               # 成熟期包数（分析窗之后 4 个季度包）
BASE_YEAR = 2012    # g 公式基准年：g = 1 + 4*(年-2012) + (季度号-4)
FIRST_QUARTER = (2012, 4)   # g=1 对应 2012Q4
H_MIN = 20          # 最低分析窗要求 H>=20（相当于至少 5 年）
ANALYSIS_G_OFFSET = 8       # 分析步 t 对应 g = 8 + t（即 W）

# ---- §目标对清单与抽样 ------------------------------------------------------
SAMPLE_MAX = 400    # r = min(400, |U|)；第 5 版把抽样上限从 200 提到 400
SEED_SAMPLE = 20261123      # 抽样种子：numpy.random.default_rng(20261123).choice
R_MIN = 50          # r<50 时不做成功判定（此时必为普查）
ALPHA1 = 0.0125     # 主区间四个单侧界各用 0.0125，并集界合计 0.05；
                    # 描述性区间“定义同主区间条”（§分析步骤 9），也用 0.0125

# ---- 成分整簇重抽（描述性敏感性分析） --------------------------------------
CLUSTER_RESAMPLE_N = 2000   # 重抽次数
SEED_CLUSTER = 20261124     # numpy.random.default_rng(20261124)
M_R_MIN = 20        # 簇数 m_r<20 时不报告该区间

# ---- §四格表与达阈规则 ------------------------------------------------------
A_MIN = 3           # 达阈要求 a>=3；抽样框 F 要求任一步任一路径 a>=3
ROR_NUM = 2         # a*d >= ROR_NUM*b*c（b*c>0 情形）

# ---- 数据期参数（按 PACKAGES.tsv 实测；早期包无 prod_ai） -------------------
DELETION_LIST_FIRST_G = 26  # 删除清单自 2019Q1 起随包提供（2019Q1 = g=26）

# ---- 表头规范化（§数据与双路径定义 / 任务书） --------------------------------
# 读包时表头先去 UTF-8 BOM、去首尾空白、统一小写，再按列名取字段，不按位置取。
TABLE_DELIMITER = "$"      # PACKAGES.tsv 实测：DEMO/DRUG/REAC 均为 $ 分隔


def g_of(year: int, quarter: int) -> int:
    """§编号与分析窗：g = 1 + 4*(年-2012) + (季度号-4)。"""
    return 1 + 4 * (year - BASE_YEAR) + (quarter - FIRST_QUARTER[1])


def quarter_of(g: int):
    """由 g 反推 (年, 季度号)。g=1 -> (2012, 4)。"""
    n = g - 1 + 4 * (FIRST_QUARTER[0] - BASE_YEAR) + FIRST_QUARTER[1]
    year = BASE_YEAR + n // 4
    q = n % 4
    if q == 0:
        year -= 1
        q = 4
    return (year, q)


def quarter_end_date(g: int):
    """包 g 所覆盖季度的最后一天 (datetime.date)。"""
    import datetime
    y, q = quarter_of(g)
    last_month = q * 3
    if last_month == 12:
        return datetime.date(y, 12, 31)
    return datetime.date(y, last_month + 1, 1) - datetime.timedelta(days=1)


def quarters_manifest(last_year: int, last_quarter: int):
    """按输入的最新季度生成完整包清单 [(g, year, quarter, segment)]。

    segment: 'warmup'(g<=8) / 'analysis'(9..8+H) / 'maturity'(其余)。
    g_lock 与 H 由此清单推出：g_lock = len；H = g_lock - 8 - 4。
    """
    g_lock = g_of(last_year, last_quarter)
    H = g_lock - W - M
    if H < 0:
        raise ValueError("包清单太短，连预热期都不足")
    rows = []
    for g in range(1, g_lock + 1):
        y, q = quarter_of(g)
        seg = "warmup" if g <= W else ("analysis" if g <= W + H else "maturity")
        rows.append({"g": g, "year": y, "quarter": q, "segment": seg})
    return rows, g_lock, H


def segments(g_lock: int):
    """由 g_lock 返回 (H, warmup_gs, analysis_ts_and_gs, maturity_gs)。"""
    H = g_lock - W - M
    warmup = list(range(1, W + 1))
    analysis = [(t, W + t) for t in range(1, H + 1)]
    maturity = list(range(W + H + 1, g_lock + 1))
    return H, warmup, analysis, maturity


# ---- 描述性敏感性分析具名常量（PREREG.md 未写定细节的代码侧冻结值，见 SPEC_QUESTIONS_CODE.md）----
# 敏感性第 2 项（PREREG.md:124, 184）：替代阈值公式与零格/最低例数口径（待作者写进预注册前阻塞真实模式）
SENS2_MIN_A = 3                              # 替代阈值最低例数要求 a >= 3
SENS2_WOOLF_Z95 = 1.959963984540054          # Woolf 对数正态近似 95%CI 下限 z_{0.975}
SENS2_WOOLF_REQUIRE_POSITIVE_CELLS = True    # Woolf 近似要求 b>0, c>0, d>0（零格不达阈）
SENS2_PRR_THRESHOLD = 2                      # PRR >= 2
SENS2_PRR_REQUIRE_POSITIVE_C = True          # PRR 要求 c>0 且 a+b>0, c+d>0（零格不达阈）
SENS2_IC_PRIOR_OFFSET = 0.5                  # BCPNN Norén 2013 近似先验偏移 (a+0.5)/(E+0.5)
SENS2_IC025_COEF_SQRT = 3.3                  # IC025 近似系数 -3.3*(a+0.5)^(-0.5)
SENS2_IC025_COEF_POW15 = 2.0                 # IC025 近似系数 -2.0*(a+0.5)^(-1.5)

# 敏感性第 3 项（PREREG.md:184）：替代计龄日期（event_dt / rept_dt）无效时的兜底口径（待作者写进预注册）
SENS3_INVALID_DATE_FALLBACK_TO_ENTRY_G = True

# 敏感性第 4 项（PREREG.md:184）：整例剔除在任一版本达到 caseversion >= 10 的病例
SENS4_DROP_MIN_CASEVERSION = 10

# 敏感性第 7 项（PREREG.md:184）：“首次达阈前已有 >=1 例报告”子集分母口径（待作者写进预注册）
# 默认 True：只纳入至少一路达阈的对（min(Q_A, Q_B) <= H）；原口径（含从未达阈的对）作为备选记录于 SPEC_QUESTIONS_CODE.md
SENS7_REQUIRE_AT_LEAST_ONE_PATH_CROSS = True
