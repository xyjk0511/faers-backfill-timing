"""主区间（精确超几何界加并集界）与描述性区间。

只用标准库 math；超几何尾概率用 math.comb 的对数空间精确求和（对中小规模精确；
N 很大时用与 logsumexp 等价的递推求和，精度由 reference_enum.py 的穷举核对保证）。

定义（§目标对清单与抽样 的主区间条）：
  N = |U|，r = min(400, N)，x = 样本里某类（z=+1 或 z=-1）的对数。
  X ~ Hypergeom(N, K, r)。
  K_L(x) = 满足 x <= K <= N-(r-x) 且 P(X >= x) > ALPHA1 的最小 K
  K_U(x) = 满足 x <= K <= N-(r-x) 且 P(X <= x) > ALPHA1 的最大 K
  主区间 = [ (K_L(x+) - K_U(x-))/N , (K_U(x+) - K_L(x-))/N ]
  r = N（普查）时 K_L = K_U = x，区间退化为确切值。
"""
import math

from spec import ALPHA1


def _log_choose(n, k):
    if k < 0 or k > n:
        return float("-inf")
    return math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)


def hg_logpmf(x, N, K, r):
    """P(X = x)，X ~ Hypergeom(总体 N，类别 K，抽 r)。x 不在支持集返回 -inf。"""
    if x < 0 or x > r or x > K or (r - x) > (N - K):
        return float("-inf")
    if K == 0 or N == K or N == r:
        # 退化情形：分布集中在唯一点
        if K == 0:
            return 0.0 if x == 0 else float("-inf")
        if N == K:
            return 0.0 if x == r else float("-inf")
        # N == r：全取，X 恒为 K
        return 0.0 if x == K else float("-inf")
    return _log_choose(K, x) + _log_choose(N - K, r - x) - _log_choose(N, r)


def _logsumexp(vals):
    m = max(vals)
    if m == float("-inf"):
        return m
    return m + math.log(sum(math.exp(v - m) for v in vals))


def hg_sf(x, N, K, r):
    """P(X > x) = P(X >= x+1)。"""
    if x < 0:
        return 1.0
    if x >= r or x >= K:
        return 0.0
    hi = min(K, r)
    return math.exp(_logsumexp([hg_logpmf(i, N, K, r) for i in range(x + 1, hi + 1)]))


def hg_cdf(x, N, K, r):
    """P(X <= x)。x 在支持集下方时 P=0。"""
    if x < 0:
        return 0.0
    lo = max(0, r - (N - K))
    if x < lo:
        return 0.0
    hi = min(x, K, r)
    if hi < lo:
        return 0.0
    if lo > hi:
        return 0.0
    return math.exp(_logsumexp([hg_logpmf(i, N, K, r) for i in range(lo, hi + 1)]))


def _tail_exact(kind, x, N, K, r):
    """临界处整数精确比较：返回 tail*C(N,r)（整数，math.comb 逐项求和）。
    求和项数超过 _EXACT_MAX_TERMS 时返回 None（交给浮点比较，并记
    _tail_near_calls 供审计；浮点比较在 1e-4 余量内一律升级精确）。"""
    den = math.comb(N, r)
    if kind == "sf":                    # P(X >= x) = sum_{i=x..hi} pmf
        lo_i, hi_i = x, min(K, r)
    else:                               # P(X <= x) = sum_{i=lo..x}
        lo_i, hi_i = max(0, r - (N - K)), min(x, K, r)
    if hi_i < lo_i:
        return 0
    n_terms = hi_i - lo_i + 1
    if n_terms > _EXACT_MAX_TERMS:
        return None
    if n_terms == 1:
        return math.comb(K, lo_i) * math.comb(N - K, r - lo_i)
    return sum(math.comb(K, i) * math.comb(N - K, r - i)
               for i in range(lo_i, hi_i + 1))


_EXACT_MAX_TERMS = 2001       # 临界精确求和的项数上限（浮点余量内才走精确）
_FLOAT_MARGIN = 1e-4          # |浮点尾概率-alpha| 小于此值即升级整数精确比较


class ExactComparisonError(RuntimeError):
    """临界附近无法执行整数精确比较时抛出的结构化错误（禁止静默回退浮点）。"""

    def __init__(self, message: str):
        self.code = "INTERVAL_EXACT_COMPARE_UNAVAILABLE"
        super().__init__(f"[{self.code}] {message}")


def _tail_gt_alpha(kind, x, N, K, r, alpha):
    """判定 P(尾) > alpha（严格大于）。先用浮点；|p-alpha|<1e-4 时改用
    整数精确比较 tail_num * alpha_den > C(N,r) * alpha_num（严格相等排除）。
    若临界附近无法做精确比较（_tail_exact 返回 None），明确报错，不得静默
    回退为浮点比较。"""
    if kind == "sf":
        p = hg_sf(x - 1, N, K, r)       # P(X >= x) = sf(x-1)
    else:
        p = hg_cdf(x, N, K, r)          # P(X <= x)
    if abs(p - alpha) >= _FLOAT_MARGIN:
        return p > alpha
    # 临界附近：必须使用整数精确比较，不可静默回退浮点
    num = _tail_exact("sf" if kind == "sf" else "cdf", x, N, K, r)
    if num is None:
        raise ExactComparisonError(
            f"临界附近无法精确比较 (kind={kind}, x={x}, N={N}, K={K}, r={r}, "
            f"alpha={alpha}, max_terms={_EXACT_MAX_TERMS})；拒绝静默浮点回退"
        )
    from fractions import Fraction
    fr = Fraction(alpha).limit_denominator(10 ** 9)
    # num/den > fr  <=>  num*fr.denominator > den*fr.numerator
    return num * fr.denominator > math.comb(N, r) * fr.numerator


def bound_tables(N, r, alpha=ALPHA1):
    """返回 (KL, KU)，长度为 r+1 的 list。
    尾概率对 K 单调，二分查找；临界处用整数精确比较（严格 >）。"""
    KL = [0] * (r + 1)
    KU = [0] * (r + 1)
    for x in range(r + 1):
        lo, hi = x, N - (r - x)
        # K_L：P(X >= x | K) 随 K 递增，找最小 K 使 P(X >= x) > alpha
        a, b = lo, hi
        while a < b:
            m = (a + b) // 2
            if _tail_gt_alpha("sf", x, N, m, r, alpha):
                b = m
            else:
                a = m + 1
        KL[x] = a
        # K_U：P(X <= x | K) 随 K 递减，找最大 K 使 P(X <= x) > alpha
        a, b = lo, hi
        while a < b:
            m = (a + b + 1) // 2
            if _tail_gt_alpha("cdf", x, N, m, r, alpha):
                a = m
            else:
                b = m - 1
        KU[x] = a
    return KL, KU


def main_interval(N, r, x_pos, x_neg, alpha=ALPHA1):
    """主区间（§主区间条）。返回 (lo, hi, KL, KU)。"""
    if r >= N:                      # 普查：区间退化为确切值
        pi = (x_pos - x_neg) / N if N else 0.0
        return pi, pi, None, None
    KL, KU = bound_tables(N, r, alpha)
    lo = (KL[x_pos] - KU[x_neg]) / N
    hi = (KU[x_pos] - KL[x_neg]) / N
    return lo, hi, KL, KU


def descriptive_interval(N, r, x, alpha):
    """描述性区间 [K_L(x)/N, K_U(x)/N]（§分析步骤 9：Δ>=1、Δ<=-1 比例各用两个
    单侧界 alpha，合计 2*alpha 的水平）。普查退化为确切值。"""
    if r >= N:
        v = x / N if N else 0.0
        return v, v
    KL, KU = bound_tables(N, r, alpha)
    return KL[x] / N, KU[x] / N
