"""抽样框 F、风险集 U、抽样（§目标总体、§目标对清单与抽样）。

F = 不在 Harpaz 排除表里、且在分析窗任一步 t=1..H 上路径 A 的 a>=3 或路径 B
    的 a>=3 的全部成分-PT 对（只数支持数 a，不判阈）。
U = F 中两条路径在全部预热包（g=1..8）上都未曾达阈的对。
抽样：U 按（成分规范名, 规范化 PT 文本）字典序升序取下标 0..|U|-1；
    |U|>400 时用 numpy.random.default_rng(20261123).choice(len(U), size=400,
    replace=False) 取下标（PREREG 写定的实现方式）；|U|<=400 全取。

本模块的抽样函数只依赖 numpy（预注册写定的 RNG 调用：
numpy.random.default_rng(20261123).choice(N, size=400, replace=False)）。
"""
from spec import (A_MIN, SAMPLE_MAX, SEED_SAMPLE, W, ANALYSIS_G_OFFSET)

from counts import abcd, threshold_status


def support_a(store, cids, path, g):
    """切片内每个（成分, PT）的支持数 a：{pair: a}。只数 a>=1 的对。"""
    sup = {}
    for cid in cids:
        rec = store.record(path, cid, g)
        if rec is None:
            continue
        for ing in rec.ingredients:
            for pt in rec.pts:
                key = (ing, pt)
                sup[key] = sup.get(key, 0) + 1
    return sup


def build_frame(store, cids, H, exclusion):
    """建抽样框 F：对分析窗每一步 t（g=8+t）两路各数 a，取并集 a>=3 的对。

    返回 (F, counts3, per_path)，counts3 = {'both','A_only','B_only'} 计数，
    per_path[pair] = ('A','B','AB') 标记哪些路径曾达支持数。"""
    a_seen = {}
    b_seen = {}
    for t in range(1, H + 1):
        g = ANALYSIS_G_OFFSET + t
        for key, v in support_a(store, cids, "A", g).items():
            if v >= A_MIN:
                a_seen[key] = True
        for key, v in support_a(store, cids, "B", g).items():
            if v >= A_MIN:
                b_seen[key] = True
    F = set()
    counts3 = {"both": 0, "A_only": 0, "B_only": 0}
    per_path = {}
    for key in set(a_seen) | set(b_seen):
        if key in exclusion:
            continue
        in_a, in_b = key in a_seen, key in b_seen
        F.add(key)
        per_path[key] = "AB" if in_a and in_b else ("A" if in_a else "B")
        if in_a and in_b:
            counts3["both"] += 1
        elif in_a:
            counts3["A_only"] += 1
        else:
            counts3["B_only"] += 1
    return F, counts3, per_path


def build_slice_index(store, cids, gs, paths):
    """对给定 (path, g) 组合建倒排索引与可见数：
    idx[(path,g)] = ({成分:{cid}}, {PT:{cid}})，nvis[(path,g)] = 切片内可见
    病例数（分母背景 = 该切片可见的全部病例，不是总 caseid 数）。
    预热期和正式分析共用这一个构造函数。"""
    idx = {}
    nvis = {}
    for path in paths:
        for g in gs:
            ing2c, pt2c = {}, {}
            n = 0
            for cid in cids:
                rec = store.record(path, cid, g)
                if rec is None:
                    continue
                n += 1
                for ing in rec.ingredients:
                    ing2c.setdefault(ing, set()).add(cid)
                for pt in rec.pts:
                    pt2c.setdefault(pt, set()).add(cid)
            idx[(path, g)] = (ing2c, pt2c)
            nvis[(path, g)] = n
    return idx, nvis


def risk_set(store, cids, F):
    """风险集 U：F 中两路在全部预热包（g=1..8）上都未曾达阈的对。

    返回 (U, excl) ，excl = {'A_only','B_only','both'} 三类排除计数。
    预热期四格表用该步该路径的可见病例数作分母（与正式分析同一
    slice_counts）；预热期不可估按 A、B 两路另计（不并入分析窗次数）。"""
    U = []
    excl = {"A_only": 0, "B_only": 0, "both": 0}
    warm = list(range(1, W + 1))
    idx, nvis = build_slice_index(store, cids, warm, ("A", "B"))
    inest = {"A": 0, "B": 0}
    for pair in sorted(F):
        hit = {"A": False, "B": False}
        for path in ("A", "B"):
            for g in warm:
                counts = slice_counts(idx, nvis, path, g, pair)
                crossed, ine = threshold_status(counts)
                if ine:
                    inest[path] += 1
                if crossed:
                    hit[path] = True
        if not hit["A"] and not hit["B"]:
            U.append(pair)
        elif hit["A"] and hit["B"]:
            excl["both"] += 1
        elif hit["A"]:
            excl["A_only"] += 1
        else:
            excl["B_only"] += 1
    risk_set.last_inestimable = inest   # 预热期不可估（A/B 两路，另计）
    return U, excl


def pair_index(store, cids, g_lock, paths=("A", "B"), pairs=None):
    """对全部 (path, g) 切片建倒排索引。
    pairs=None：完整 {成分:{cid}}、{PT:{cid}}（建 F / 预热共用）。
    pairs=集合：只保留这些对涉及的成分键和 PT 键（步骤 7 省内存：
    每切片只存抽中对涉及的键），nvis 仍数全部可见病例。"""
    idx = {}
    nvis = {}
    want_ing = {p[0] for p in pairs} if pairs is not None else None
    want_pt = {p[1] for p in pairs} if pairs is not None else None
    for path in paths:
        for g in range(1, g_lock + 1):
            ing2c, pt2c = {}, {}
            n = 0
            for cid in cids:
                rec = store.record(path, cid, g)
                if rec is None:
                    continue
                n += 1
                for ing in rec.ingredients:
                    if want_ing is None or ing in want_ing:
                        ing2c.setdefault(ing, set()).add(cid)
                for pt in rec.pts:
                    if want_pt is None or pt in want_pt:
                        pt2c.setdefault(pt, set()).add(cid)
            idx[(path, g)] = (ing2c, pt2c)
            nvis[(path, g)] = n
    return idx, nvis


def slice_counts(idx, nvis, path, g, pair):
    """由倒排索引取一个对在一个切片上的 a/b/c/d/n。
    d 与 n 的分母 = 该路径该切片可见病例数（nvis），预热与分析共用。"""
    ing, pt = pair
    ing2c, pt2c = idx[(path, g)]
    with_ing = ing2c.get(ing, ())
    with_pt = pt2c.get(pt, ())
    a = len(set(with_ing) & set(with_pt))
    return {"a": a,
            "b": len(with_ing) - a,
            "c": len(with_pt) - a,
            "d": nvis[(path, g)] - len(with_ing) - len(with_pt) + a,
            "n": nvis[(path, g)]}


def draw_sample(U, np_module=None):
    """§抽样：U 排序后取下标；|U|>400 用 numpy default_rng(20261123).choice
    (len(U), 400, replace=False)；否则全取。返回 (sample_pairs, r)。"""
    ordered = sorted(U)   # （成分规范名, PT）字典序升序；成分为 str 规范名
    N = len(ordered)
    r = min(SAMPLE_MAX, N)
    if N <= SAMPLE_MAX:
        idx = list(range(N))
    else:
        np = np_module
        if np is None:
            import numpy as np
        idx = np.random.default_rng(SEED_SAMPLE).choice(N, size=SAMPLE_MAX,
                                                        replace=False)
        idx = sorted(int(i) for i in idx)
    return [ordered[i] for i in idx], r
