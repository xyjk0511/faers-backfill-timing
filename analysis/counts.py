"""四格表 a/b/c/d 与分段零格达阈规则（§四格表与达阈规则）。

切片 S = 某路径在某全局包 g 上的累计可见集（一个 caseid 一条记录）。
  a = S 内病例 DRUG 成分集合含 g 且 REAC 集合含 p 的不同 caseid 数
  b = 含 g 不含 p；c = 含 p 不含 g；d = 其余
一个 caseid 对一个对在一个切片只落一格；用药角色全部计入（主分析）。

达阈（终点名 "ROR>=2（零格按预定规则）"）：
  a >= 3 且（(b*c>0 且 a*d >= 2*b*c) 或 (b*c=0 且 a*d>0)）
  b*c=0 且 a*d=0 -> "不可估"，按未达阈处理并单独计数。
  a<3 一律未达阈。
"""
from spec import A_MIN, ROR_NUM


def abcd(records, ingredient, pt):
    """records: 可迭代 CaseRecord（每条含 .ingredients/.pts）。
    返回 dict(a,b,c,d,n)。n = 切片内病例总数（分母背景）。"""
    a = b = c = d = 0
    for rec in records:
        has_g = ingredient in rec.ingredients
        has_p = pt in rec.pts
        if has_g and has_p:
            a += 1
        elif has_g:
            b += 1
        elif has_p:
            c += 1
        else:
            d += 1
    return {"a": a, "b": b, "c": c, "d": d, "n": a + b + c + d}


def threshold_status(counts, count_inestimable=True):
    """返回 (crossed: bool, inestimable: bool)。
    inestimable=True 表示 b*c=0 且 a*d=0 的"不可估"情形。
    按第 5 版不可估计数口径：只要 b*c=0 且 a*d=0 就计一次，**包括 a<3**；
    a<3 一律未达阈。
    count_inestimable=False 时只判 crossed、不标不可估（达阈判定本身
    不受不可估标记影响）。"""
    a, b, c, d = counts["a"], counts["b"], counts["c"], counts["d"]
    bc = b * c
    ad = a * d
    inest = count_inestimable and (bc == 0 and ad == 0)
    if a < A_MIN:
        return False, inest
    if bc > 0:
        return (ad >= ROR_NUM * bc), False
    # b*c == 0
    if ad > 0:
        return True, False
    return False, inest


def first_cross_step(store, cid_set, path, pair, steps):
    """对给定的可见集查询函数，返回首次达阈步（未达阈返回 None）。

    store: CaseStore；cid_set: 切片候选 caseid 列表；path: 'A'/'B'；
    pair: (ingredient, pt)；steps: 要检查的步（g 列表，按升序）。
    """
    ing, pt = pair
    inestimable_seen = 0
    for g in steps:
        counts = abcd(
            (rec for rec in (store.record(path, cid, g) for cid in cid_set)
             if rec is not None),
            ing, pt)
        crossed, inest = threshold_status(counts)
        if inest:
            inestimable_seen += 1
        if crossed:
            return g, inestimable_seen
    return None, inestimable_seen
