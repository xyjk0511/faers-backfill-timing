"""用小总体穷举核对主区间的覆盖率和端点（独立实现，不导入 interval.py）。

与 scripts/exact_coverage_enumeration_v5.py 同思路，但全部用标准库 math.comb
精确有理数计算（小总体），不依赖 numpy/scipy，也不导入 interval.py——区间
端点按定义直接对每个 (K,x) 暴力枚举（不用二分），与 interval.py 的二分实现
互相独立。

用法：python -I reference_enum.py
输出：每个 (N, r) 的最坏覆盖率、π_U<=0 时“下限>0”的最高概率、端点与
interval.py 不一致的条目数。
"""
import math
from fractions import Fraction

ALPHA1_NUM, ALPHA1_DEN = 1, 80          # 0.0125 精确分数


def C(n, k):
    return math.comb(n, k) if 0 <= k <= n else 0


def pmf(x, N, K, r):
    return Fraction(C(K, x) * C(N - K, r - x), C(N, r))


def sf(x, N, K, r):
    """P(X >= x+1)。"""
    return sum(pmf(i, N, K, r) for i in range(x + 1, min(K, r) + 1))


def cdf(x, N, K, r):
    """P(X <= x)。"""
    return sum(pmf(i, N, K, r) for i in range(max(0, r - (N - K)), min(x, K, r) + 1))


def KL_enum(x, N, r):
    """暴力定义：满足 x <= K <= N-(r-x) 且 P(X >= x) > 0.0125 的最小 K。"""
    thr = Fraction(ALPHA1_NUM, ALPHA1_DEN)
    for K in range(x, N - (r - x) + 1):
        if sf(x - 1, N, K, r) > thr:
            return K
    return N - (r - x)            # 定义域末端恒满足（P(X>=x)=1 于 K 最大时未必，保守返回上端）


def KU_enum(x, N, r):
    thr = Fraction(ALPHA1_NUM, ALPHA1_DEN)
    for K in range(N - (r - x), x - 1, -1):
        if cdf(x, N, K, r) > thr:
            return K
    return x


def check(N, r, interval_mod=None):
    """枚举全部 (K+, K-)。返回 (worst_cov, worst_fp, n_pops, mismatches)。
    当传入 interval_mod 时，同时比较边际端点 (KL, KU) 与生产 main_interval
    的最终合并区间 (lo, hi)（合同 9.4 FAERS 专项要求）。"""
    KLt = [KL_enum(x, N, r) for x in range(r + 1)]
    KUt = [KU_enum(x, N, r) for x in range(r + 1)]
    mism = 0
    if interval_mod is not None:
        KL2, KU2 = interval_mod.bound_tables(N, r)
        for x in range(r + 1):
            if KL2[x] != KLt[x] or KU2[x] != KUt[x]:
                mism += 1
        # 直接比较生产代码 main_interval 的最终合并区间（覆盖边界与非对称内部点）
        sample_pts = {
            (0, 0), (r, 0), (0, r),
            (min(1, r), 0), (0, min(1, r)),
            (r // 2, 0), (0, r // 2),
            (r // 3, r // 4), (r // 4, r // 3),
            (r // 2, r - r // 2),
        }
        for xp, xn in sorted(sample_pts):
            if xp + xn > r:
                continue
            if r >= N:
                exp_lo = float(Fraction(xp - xn, N)) if N else 0.0
                exp_hi = exp_lo
            else:
                exp_lo = float(Fraction(KLt[xp] - KUt[xn], N))
                exp_hi = float(Fraction(KUt[xp] - KLt[xn], N))
            got_lo, got_hi, _, _ = interval_mod.main_interval(N, r, xp, xn)
            if abs(got_lo - exp_lo) > 1e-14 or abs(got_hi - exp_hi) > 1e-14:
                mism += 1
    worst_cov, worst_fp, n = Fraction(1), Fraction(0), 0
    for Kp in range(N + 1):
        px = [pmf(x, N, Kp, r) for x in range(r + 1)]
        for Kn in range(N - Kp + 1):
            pi = Fraction(Kp - Kn, N)
            cov = fp = Fraction(0)
            for xp in range(r + 1):
                if px[xp] == 0:
                    continue
                m = r - xp
                pn = [pmf(xn, N - Kp, Kn, m) for xn in range(m + 1)]
                for xn in range(m + 1):
                    if pn[xn] == 0:
                        continue
                    lo = Fraction(KLt[xp] - KUt[xn], N)
                    hi = Fraction(KUt[xp] - KLt[xn], N)
                    w = px[xp] * pn[xn]
                    if lo <= pi <= hi:
                        cov += w
                    if lo > 0:
                        fp += w
            worst_cov = min(worst_cov, cov)
            if pi <= 0:
                worst_fp = max(worst_fp, fp)
            n += 1
    return worst_cov, worst_fp, n, mism


def main():
    import os
    import sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    ok = True
    compared = False
    try:
        import interval as _interval_mod
    except Exception:
        _interval_mod = None
    for N, r in [(55, 50), (60, 50), (80, 50), (120, 60), (33, 33), (20, 20)]:
        cov, fp, n, mism = check(N, r, _interval_mod)
        if _interval_mod is not None:
            compared = True
        cmp_note = "" if compared else "（interval.py 未导入：未比较）"
        line = (f"N={N} r={r} pops={n} 最低覆盖率={float(cov):.5f} "
                f"π≤0时下限>0最高={float(fp):.5f} "
                f"interval.py端点不一致数={mism}{cmp_note}")
        print(line, flush=True)
        if float(cov) < 0.95 or float(fp) > 0.025 or mism:
            ok = False
    if not compared:
        print("FAILED: interval.py 未能导入，生产端点未比较")
        sys.exit(2)
    print("ALL_OK" if ok else "FAILED")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
