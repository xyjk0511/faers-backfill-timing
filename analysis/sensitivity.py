"""PREREG.md §描述性分析 九项敏感性分析实现（受保护入口，接入统一闸门）。

九项清单（对应 SPEC_QUESTIONS.md Q11）：
1. role_PS_SS_only                         : 仅 PS+SS 用药角色
2. threshold_ROR_CI_PRR_IC025_consecutive  : ROR 95%CI 下限>1 / PRR>=2 / IC025>0 / 连续两季确认
3. date_event_dt_rept_dt                   : 替代入组日期（event_dt / rept_dt）
4. drop_version_ge10                       : 剔除 caseversion >= 10 病例
5. rxnorm_dictionary                       : RxNorm 替代词典（合成已实现；真实模式待作者提供冻结词典后放行）
6. deletion_alternative_rules              : 删除处理替代规则（全程保留 / 追溯剔除）
7. report_before_first_cross_subset        : “首次达阈前已有 >=1 例报告”子集
8. first_cross_case_cohort                 : 观察窗内新入组病例队列口径
9. outcome_outc_vs_pt                      : 死亡结局 OUTC='DE' 与反应 PT='DEATH' 分开映射

严格不可变性：所有敏感性分析绝不原地修改传入的 CaseStore。
"""
from contextlib import contextmanager
import csv
import io
import math

from counts import threshold_status
from gate import GateError, sha256_bytes, verify_grant
from parse import is_valid_date
from spec import (
    A_MIN,
    FROZEN_G_LOCK,
    H_MIN,
    SENS2_IC025_COEF_POW15,
    SENS2_IC025_COEF_SQRT,
    SENS2_IC_PRIOR_OFFSET,
    SENS2_MIN_A,
    SENS2_PRR_REQUIRE_POSITIVE_C,
    SENS2_PRR_THRESHOLD,
    SENS2_WOOLF_REQUIRE_POSITIVE_CELLS,
    SENS2_WOOLF_Z95,
    SENS3_INVALID_DATE_FALLBACK_TO_ENTRY_G,
    SENS4_DROP_MIN_CASEVERSION,
    SENS7_REQUIRE_AT_LEAST_ONE_PATH_CROSS,
    W,
    segments,
)
from states import CaseStore

# 主管道运行敏感性步骤时登记的当前运行上下文（id(grant) -> dict），
# 真实模式下独立调用 run_sensitivity 不接受调用者自传病例库/样本/H（HIGH 10）。
_PIPELINE_SENS_CONTEXTS: dict = {}
_ACTIVE_PIPELINE_RUNS: dict = {}

ALL_SENSITIVITY_ITEMS = (
    "role_PS_SS_only",
    "threshold_ROR_CI_PRR_IC025_consecutive",
    "date_event_dt_rept_dt",
    "drop_version_ge10",
    "rxnorm_dictionary",
    "deletion_alternative_rules",
    "report_before_first_cross_subset",
    "first_cross_case_cohort",
    "outcome_outc_vs_pt",
)

IMPLEMENTED_ITEMS = frozenset(ALL_SENSITIVITY_ITEMS)
# RxNorm 词典文件尚未由作者在预注册中冻结哈希；真实模式进入该敏感性项前必须拒绝
PENDING_AUTHOR_DECISION_ITEMS = frozenset({"rxnorm_dictionary"})


def sensitivity_status_summary(blocked_items=None, block_reasons=None) -> dict:
    """供 run_meta.json 与 sensitivity.json 报告九项敏感性分析的真实实现与阻塞状态。"""
    eff_blocked = (
        sorted(PENDING_AUTHOR_DECISION_ITEMS)
        if blocked_items is None
        else sorted(set(blocked_items))
    )
    eff_blocked_set = set(eff_blocked)
    reasons = block_reasons or {}
    items = {}
    for k in ALL_SENSITIVITY_ITEMS:
        if k in eff_blocked_set:
            if k in reasons and reasons[k]:
                items[k] = f"合成已实现（真实模式阻塞：{reasons[k]}）"
            elif k == "rxnorm_dictionary":
                items[k] = "合成已实现（真实模式待作者提供冻结 RxNorm 词典并决定后放行）"
            else:
                items[k] = "合成已实现（真实模式待作者决定并解除阻塞后放行）"
        else:
            items[k] = "已实现（纯描述性，不进主判据）"
    return {
        "status": "implemented",
        "implemented_count": len(IMPLEMENTED_ITEMS),
        "total_count": len(ALL_SENSITIVITY_ITEMS),
        "items": items,
        "pending_author_decisions": list(eff_blocked),
        "real_mode_blocked_items": list(eff_blocked),
    }


def _abcd_custom(records, has_drug_fn, has_event_fn):
    a = b = c = d = 0
    for rec in records:
        hg = has_drug_fn(rec)
        hp = has_event_fn(rec)
        if hg and hp:
            a += 1
        elif hg:
            b += 1
        elif hp:
            c += 1
        else:
            d += 1
    return {"a": a, "b": b, "c": c, "d": d, "n": a + b + c + d}


def _summarize_deltas(pair_qs: dict, H: int) -> dict:
    rows = {}
    x_pos = x_neg = 0
    for pair, qm in sorted(pair_qs.items()):
        qa = qm["A"]
        qb = qm["B"]
        delta = min(qa, H + 1) - min(qb, H + 1)
        if delta >= 1:
            x_pos += 1
        elif delta <= -1:
            x_neg += 1
        rows[pair] = {**qm, "delta": delta}
    r = len(rows)
    return {
        "r": r,
        "x_pos": x_pos,
        "x_neg": x_neg,
        "pi_hat": (x_pos - x_neg) / r if r else None,
        "pairs": rows,
    }


def _slice_pair_counts(recs, pairs_list, target_ings, target_pts, pair_set,
                       ing_attr="ingredients", event_pred=None):
    """单遍扫描一个切片 recs，为全部目标 pairs 同时产出严格等价的四格表字典。"""
    n = len(recs)
    if event_pred is not None:
        ev_total = 0
        ing_cnt = {}
        ing_ev = {}
        for rec in recs:
            has_ev = bool(event_pred(rec))
            if has_ev:
                ev_total += 1
            ings = getattr(rec, ing_attr)
            if ings:
                for ing in ings:
                    if ing in target_ings:
                        ing_cnt[ing] = ing_cnt.get(ing, 0) + 1
                        if has_ev:
                            ing_ev[ing] = ing_ev.get(ing, 0) + 1
        out = {}
        for pair in pairs_list:
            ing = pair[0]
            a = ing_ev.get(ing, 0)
            b = ing_cnt.get(ing, 0) - a
            c = ev_total - a
            d = n - a - b - c
            out[pair] = {"a": a, "b": b, "c": c, "d": d, "n": n}
        return out

    ing_cnt = {}
    pt_cnt = {}
    pair_cnt = {}
    for rec in recs:
        ings = getattr(rec, ing_attr)
        pts = rec.pts
        hit_ings = [i for i in ings if i in target_ings] if ings else ()
        hit_pts = [p for p in pts if p in target_pts] if pts else ()
        for i in hit_ings:
            ing_cnt[i] = ing_cnt.get(i, 0) + 1
        for p in hit_pts:
            pt_cnt[p] = pt_cnt.get(p, 0) + 1
        if hit_ings and hit_pts:
            for i in hit_ings:
                for p in hit_pts:
                    pr = (i, p)
                    if pr in pair_set:
                        pair_cnt[pr] = pair_cnt.get(pr, 0) + 1
    out = {}
    for pair in pairs_list:
        ing, pt = pair
        a = pair_cnt.get(pair, 0)
        b = ing_cnt.get(ing, 0) - a
        c = pt_cnt.get(pt, 0) - a
        d = n - a - b - c
        out[pair] = {"a": a, "b": b, "c": c, "d": d, "n": n}
    return out


def _scan_with_record_fn(record_fn, cids, pairs, H: int,
                         *, paths=("A", "B", "Bp"),
                         ing_attr="ingredients",
                         event_pred=None,
                         threshold_fn=None) -> dict:
    """通用只读扫描器，按 (path, t) 单遍聚合计算全部目标对的三路首次达阈步。"""
    thr_fn = threshold_fn or (lambda cnt: threshold_status(cnt)[0])
    pairs_list = sorted(pairs)
    if not pairs_list:
        return _summarize_deltas({}, H)
    pair_set = set(pairs_list)
    target_ings = {p[0] for p in pairs_list}
    target_pts = {p[1] for p in pairs_list}
    q_hits = {pair: {path: None for path in paths} for pair in pairs_list}
    for path in paths:
        for t in range(1, H + 1):
            g = W + t
            recs = [
                r for r in (record_fn(path, cid, g) for cid in cids)
                if r is not None
            ]
            cnt_map = _slice_pair_counts(
                recs, pairs_list, target_ings, target_pts, pair_set,
                ing_attr=ing_attr, event_pred=event_pred,
            )
            for pair in pairs_list:
                if q_hits[pair][path] is None and thr_fn(cnt_map[pair]):
                    q_hits[pair][path] = t
    out = {
        pair: {
            path: (q_hits[pair][path] if q_hits[pair][path] is not None else H + 1)
            for path in paths
        }
        for pair in pairs_list
    }
    return _summarize_deltas(out, H)


# ---- 1. 仅 PS+SS 用药角色 ---------------------------------------------------
def _sens_role_ps_ss_only(store, cids, pairs, H):
    # 与主管道 require_sensitivity_1 一致的核验：本项依赖 DRUG.role_cod 解析
    # PS/SS 成分集合；摄取时未要求该列（缺列仍放行）的库，独立调用必须明确
    # 报错，不得返回空角色集合的误导结果。
    hdr = getattr(store, "drug_header_cols", None)
    if hdr is not None:
        missing_gs = sorted(g for g, cols in hdr.items()
                            if "role_cod" not in cols)
        if missing_gs:
            raise GateError(
                "GATE_SPEC_CONFLICT", "sensitivity.role_PS_SS_only.drug_role_cod",
                expected="DRUG 表头含 role_cod",
                actual={"missing_role_cod_gs": missing_gs},
            )
    return _scan_with_record_fn(
        store.record, cids, pairs, H, ing_attr="ps_ss_ingredients"
    )


# ---- 2. 替代阈值：ROR 95%CI 下限>1 / PRR>=2 / IC025>0 / 连续两季确认 --------
def ror_ci95_lower_gt1(counts: dict) -> bool:
    """Woolf 对数正态近似 95%CI 下限 > 1（常量冻结于 spec.SENS2_*）。"""
    a, b, c, d = counts["a"], counts["b"], counts["c"], counts["d"]
    if a < SENS2_MIN_A:
        return False
    if SENS2_WOOLF_REQUIRE_POSITIVE_CELLS and (b <= 0 or c <= 0 or d <= 0):
        return False
    if b <= 0 or c <= 0 or d <= 0:
        return False
    log_ror = math.log((a * d) / (b * c))
    se = math.sqrt(1.0 / a + 1.0 / b + 1.0 / c + 1.0 / d)
    return math.exp(log_ror - SENS2_WOOLF_Z95 * se) > 1.0


def prr_ge2(counts: dict) -> bool:
    """PRR >= 2（常量冻结于 spec.SENS2_*，整数等价 a*(c+d) >= 2*c*(a+b)）。"""
    a, b, c, d = counts["a"], counts["b"], counts["c"], counts["d"]
    if a < SENS2_MIN_A or (a + b) <= 0 or (c + d) <= 0:
        return False
    if SENS2_PRR_REQUIRE_POSITIVE_C and c <= 0:
        return False
    if c <= 0:
        return False
    return a * (c + d) >= SENS2_PRR_THRESHOLD * c * (a + b)


def ic025_gt0(counts: dict) -> bool:
    """WHO-UMC BCPNN 信息成分下限 IC025 > 0（Norén et al. 2013 近似，常量冻结于 spec.SENS2_*）：
    E = (a+b)*(a+c)/n, IC = log2((a+offset)/(E+offset)),
    IC025 = IC - c1*(a+offset)^(-0.5) - c2*(a+offset)^(-1.5)。"""
    a, b, c, d = counts["a"], counts["b"], counts["c"], counts["d"]
    n = a + b + c + d
    if a < SENS2_MIN_A or n <= 0:
        return False
    expected = ((a + b) * (a + c)) / n
    a_adj = a + SENS2_IC_PRIOR_OFFSET
    ic = math.log2(a_adj / (expected + SENS2_IC_PRIOR_OFFSET))
    ic025 = (
        ic
        - SENS2_IC025_COEF_SQRT * (a_adj ** -0.5)
        - SENS2_IC025_COEF_POW15 * (a_adj ** -1.5)
    )
    return ic025 > 0.0


def _sens_thresholds(store, cids, pairs, H):
    res = {
        "ror_ci95_lower_gt1": _scan_with_record_fn(
            store.record, cids, pairs, H, threshold_fn=ror_ci95_lower_gt1
        ),
        "prr_ge2": _scan_with_record_fn(
            store.record, cids, pairs, H, threshold_fn=prr_ge2
        ),
        "ic025_gt0": _scan_with_record_fn(
            store.record, cids, pairs, H, threshold_fn=ic025_gt0
        ),
    }
    # 连续两季确认：区分首次越线步 Q_cross 与首次可确认步 Q_confirm（PREREG:124）
    pairs_list = sorted(pairs)
    pair_set = set(pairs_list)
    target_ings = {p[0] for p in pairs_list}
    target_pts = {p[1] for p in pairs_list}
    q_cross = {pair: {path: None for path in ("A", "B", "Bp")} for pair in pairs_list}
    q_confirm = {pair: {path: None for path in ("A", "B", "Bp")} for pair in pairs_list}
    if pairs_list:
        for path in ("A", "B", "Bp"):
            prev_hit = {pair: False for pair in pairs_list}
            for t in range(1, H + 1):
                g = W + t
                recs = [
                    r for r in (store.record(path, cid, g) for cid in cids)
                    if r is not None
                ]
                cnt_map = _slice_pair_counts(
                    recs, pairs_list, target_ings, target_pts, pair_set,
                )
                for pair in pairs_list:
                    hit = threshold_status(cnt_map[pair])[0]
                    if hit and q_cross[pair][path] is None:
                        q_cross[pair][path] = t
                    if hit and prev_hit[pair] and q_confirm[pair][path] is None:
                        q_confirm[pair][path] = t
                    prev_hit[pair] = hit
    consec_cross = {
        pair: {
            path: (q_cross[pair][path] if q_cross[pair][path] is not None else H + 1)
            for path in ("A", "B", "Bp")
        }
        for pair in pairs_list
    }
    consec_confirm = {
        pair: {
            path: (q_confirm[pair][path] if q_confirm[pair][path] is not None else H + 1)
            for path in ("A", "B", "Bp")
        }
        for pair in pairs_list
    }
    res["consecutive_2q_first_cross"] = _summarize_deltas(consec_cross, H)
    res["consecutive_2q_first_confirm"] = _summarize_deltas(consec_confirm, H)
    return res


# ---- 3. 替代计龄日期（event_dt / rept_dt） ----------------------------------
def _sens_date_alt(store, cids, pairs, H, date_field="event_dt"):
    if date_field not in ("event_dt", "rept_dt"):
        raise GateError(
            "GATE_SPEC_CONFLICT", "sensitivity.date_field",
            expected=["event_dt", "rept_dt"], actual=date_field
        )
    alt_entry = {}
    for cid in cids:
        ent = store.timeline.get(cid)
        if not ent or ent["lock"] is None:
            alt_entry[cid] = None
            continue
        lock = ent["lock"]
        cand = getattr(lock, date_field, "")
        if is_valid_date(cand):
            alt_entry[cid] = store._g_of_date(cand)
        elif SENS3_INVALID_DATE_FALLBACK_TO_ENTRY_G:
            alt_entry[cid] = ent["entry_g"]
        else:
            alt_entry[cid] = None

    def rec_fn(path, cid, g):
        if path != "B":
            return store.record(path, cid, g)
        ent = store.timeline.get(cid)
        eg = alt_entry.get(cid)
        if not ent or ent["lock"] is None or eg is None:
            return None
        return ent["lock"] if eg <= g else None

    return _scan_with_record_fn(rec_fn, cids, pairs, H)


# ---- 4. 剔除 caseversion >= 10 病例（整例剔除：任一版本 >=10 即从所有切片移除，HIGH 11） ----
def _sens_drop_version_ge10(store, cids, pairs, H):
    excluded_cids = set()
    for cid in cids:
        slot = store.raw.get(cid)
        if not slot:
            continue
        if any(r.caseversion >= SENS4_DROP_MIN_CASEVERSION
               for r in slot["recs"].values()):
            excluded_cids.add(cid)

    def rec_fn(path, cid, g):
        if cid in excluded_cids:
            return None
        rec = store.record(path, cid, g)
        if rec is None or rec.caseversion >= SENS4_DROP_MIN_CASEVERSION:
            return None
        return rec

    return _scan_with_record_fn(rec_fn, cids, pairs, H)


# ---- 5. RxNorm 替代词典（同时映射已映射成分与 DiAna 未识别的原始药名，HIGH 12） ----
def _sens_rxnorm_dictionary(store, cids, pairs, H, ingredient_remap=None):
    """ingredient_remap: dict[ingredient_or_raw_drug_key, iterable[new_ingredient]]。
    同时查找 DiAna 已映射成分 rec.ingredients 与原始规范化药名 rec.raw_drug_keys，
    确保 DiAna 未识别但替代词典可识别的药名也能进入计数（不修改原 store）。"""
    if not isinstance(ingredient_remap, dict):
        raise GateError(
            "GATE_SPEC_CONFLICT", "sensitivity.ingredient_remap",
            expected="dict mapping ingredient/raw_drug_key -> iterable of RxNorm ingredients",
            actual=type(ingredient_remap).__name__,
        )

    class _MappedView:
        __slots__ = ("ingredients", "pts")

        def __init__(self, ings, pts):
            self.ingredients = ings
            self.pts = pts

    def rec_fn(path, cid, g):
        rec = store.record(path, cid, g)
        if rec is None:
            return None
        mapped = set()
        for ing in rec.ingredients:
            vals = ingredient_remap.get(ing)
            if vals:
                mapped.update(vals)
        for rk in getattr(rec, "raw_drug_keys", ()):
            vals = ingredient_remap.get(rk)
            if vals:
                mapped.update(vals)
        return _MappedView(frozenset(mapped), rec.pts)

    return _scan_with_record_fn(rec_fn, cids, pairs, H)


# ---- 6. 删除处理替代规则：全程保留 / 追溯剔除 ------------------------------
def _sens_deletion_alt(store, cids, pairs, H):
    g_lock = store.g_lock
    ever_deleted = set()
    for _g, ids in store.del_members.items():
        ever_deleted.update(ids)

    # 规则 6a：全程保留（忽略所有删除清单，全历史取最高版本、同版本取最大包号）
    def retain_a(cid, g):
        slot = store.raw.get(cid)
        if not slot:
            return None
        best, best_g = None, -1
        for rg, win in slot["recs"].items():
            if rg > g:
                continue
            if (best is None or win.caseversion > best.caseversion
                    or (win.caseversion == best.caseversion and rg > best_g)):
                best, best_g = win, rg
        return best

    retain_lock = {}
    retain_entry = {}
    for cid in cids:
        lk = retain_a(cid, g_lock)
        retain_lock[cid] = lk
        if lk is None:
            retain_entry[cid] = None
        elif is_valid_date(lk.init_fda_dt):
            retain_entry[cid] = store._g_of_date(lk.init_fda_dt)
        elif store.raw[cid]["earliest_fda_dt"]:
            retain_entry[cid] = store._g_of_date(store.raw[cid]["earliest_fda_dt"])
        else:
            first_g = min(store.raw[cid]["recs"].keys()) if store.raw[cid]["recs"] else None
            retain_entry[cid] = first_g

    def rec_retain(path, cid, g):
        if path == "A":
            return retain_a(cid, g)
        if path == "B":
            lk, eg = retain_lock.get(cid), retain_entry.get(cid)
            return lk if (lk is not None and eg is not None and eg <= g) else None
        if path == "Bp":
            a_r = retain_a(cid, g)
            return retain_lock.get(cid) if a_r is not None else None
        raise ValueError(path)

    # 规则 6b：追溯剔除（出现在任一删除清单的病例从全部切片整例剔除）
    def rec_retro(path, cid, g):
        if cid in ever_deleted:
            return None
        return store.record(path, cid, g)

    return {
        "retain_all": _scan_with_record_fn(rec_retain, cids, pairs, H),
        "retroactive_drop": _scan_with_record_fn(rec_retro, cids, pairs, H),
    }


# ---- 7. “首次达阈前已有 >=1 例报告”子集 -------------------------------------
def _sens_report_before_first_cross(store, cids, pairs, H):
    base = _scan_with_record_fn(store.record, cids, pairs, H)
    candidates = {}
    for pair, qm in base["pairs"].items():
        q_min = min(qm["A"], qm["B"])
        # 默认口径（spec.SENS7_REQUIRE_AT_LEAST_ONE_PATH_CROSS=True）：
        # 只纳入至少一路在分析窗内达阈的对（min(Q_A, Q_B) <= H），从未达阈的对不进分母。
        if SENS7_REQUIRE_AT_LEAST_ONE_PATH_CROSS and q_min > H:
            continue
        stop_g = (W + q_min) if q_min <= H else (W + H + 1)
        candidates[pair] = (qm, stop_g)
    if not candidates:
        return _summarize_deltas({}, H)

    max_stop = max(sg for _qm, sg in candidates.values())
    cand_ings = {p[0] for p in candidates}
    cand_pts = {p[1] for p in candidates}
    first_seen_g = {}
    for g in range(1, max_stop):
        for path in ("A", "B"):
            for cid in cids:
                r = store.record(path, cid, g)
                if r is None or not r.ingredients or not r.pts:
                    continue
                h_ings = [i for i in r.ingredients if i in cand_ings]
                if not h_ings:
                    continue
                h_pts = [p for p in r.pts if p in cand_pts]
                if not h_pts:
                    continue
                for i in h_ings:
                    for p in h_pts:
                        pr = (i, p)
                        if pr in candidates and pr not in first_seen_g:
                            first_seen_g[pr] = g
    eligible = {
        pair: qm
        for pair, (qm, stop_g) in candidates.items()
        if first_seen_g.get(pair, stop_g) < stop_g
    }
    return _summarize_deltas(eligible, H)


# ---- 8. 观察窗内首次达阈病例队列口径（三路均按病例首次实际公开包号 W < first_a_g <= W + H 判定） ----
def _sens_first_cross_case_cohort(store, cids, pairs, H):
    # 按病例首次实际公开的包号 W < first_a_g <= W + H 统一判定窗内新入组队列（A / B / B' 一致；
    # 预热期 <= W 已公开的旧例及成熟期 > W + H 才首次公开的病例均排除）
    cohort = set()
    for cid in cids:
        ent = store.timeline.get(cid)
        if not ent:
            continue
        first_a_g = next(
            (s for s, r in zip(ent["a_starts"], ent["a_recs"]) if r is not None),
            None,
        )
        if first_a_g is not None and W < first_a_g <= W + H:
            cohort.add(cid)

    def rec_cohort(path, cid, g):
        if cid not in cohort:
            return None
        return store.record(path, cid, g)

    return _scan_with_record_fn(rec_cohort, cids, pairs, H)


# ---- 9. 死亡结局 OUTC='DE' 与反应 PT='DEATH' 分开映射 -----------------------
def _sens_outcome_outc_vs_pt(store, cids, ingredients, H):
    pairs_outc = [(ing, "OUTC:DE") for ing in sorted(set(ingredients))]
    pairs_pt = [(ing, "DEATH") for ing in sorted(set(ingredients))]

    outc_res = _scan_with_record_fn(
        store.record, cids, pairs_outc, H,
        event_pred=lambda rec: "DE" in rec.outc,
    )
    pt_res = _scan_with_record_fn(
        store.record, cids, pairs_pt, H,
        event_pred=lambda rec: "DEATH" in rec.pts,
    )
    # 统计锁库终态中两类死亡病例的区分计数
    only_outc = only_pt = both = 0
    for cid in cids:
        rec = store.record("B", cid, store.g_lock)
        if rec is None:
            continue
        has_o = "DE" in rec.outc
        has_p = "DEATH" in rec.pts
        if has_o and has_p:
            both += 1
        elif has_o:
            only_outc += 1
        elif has_p:
            only_pt += 1
    return {
        "outc_DE": outc_res,
        "pt_DEATH": pt_res,
        "case_overlap_at_lock": {
            "only_outc_DE": only_outc,
            "only_pt_DEATH": only_pt,
            "both": both,
        },
    }


def _jsonify_sens(obj):
    """递归将敏感性结果中的 (ingredient, pt) 元组键转为 'ingredient|pt' 字符串，供 JSON 序列化。"""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            sk = f"{k[0]}|{k[1]}" if isinstance(k, tuple) else str(k)
            out[sk] = _jsonify_sens(v)
        return out
    if isinstance(obj, (list, tuple)):
        return [_jsonify_sens(x) for x in obj]
    return obj


def _expected_pipeline_h(grant) -> tuple:
    """由本次运行冻结规格（真实模式固定 FROZEN_G_LOCK，合成非夹具模式取 window_size）推出唯一 (g_lock, H)。"""
    expected_g_lock = (
        FROZEN_G_LOCK if grant.mode == "real" else grant.window_size
    )
    if type(expected_g_lock) is not int or expected_g_lock <= 0:
        raise GateError(
            "GATE_SPEC_OVERRIDE_FORBIDDEN", "sensitivity.window_size",
            expected="positive int window_size", actual=expected_g_lock,
        )
    expected_h, _warm, _ana, _mat = segments(expected_g_lock)
    if expected_h < H_MIN:
        raise GateError(
            "GATE_SPEC_OVERRIDE_FORBIDDEN", "sensitivity.H_min",
            expected=f">={H_MIN}", actual=expected_h,
        )
    return expected_g_lock, expected_h


def _verify_pipeline_registration(grant, store, cids_tup, sample_tup, H: int,
                                  pipeline_guard):
    """核对登记的 H、store、cids、sample 精确等于本次运行冻结规格及主管道实际运行对象。"""
    expected_g_lock, expected_h = _expected_pipeline_h(grant)
    if type(H) is not int or H != expected_h:
        raise GateError(
            "GATE_SPEC_OVERRIDE_FORBIDDEN", "sensitivity.context_H",
            expected=expected_h, actual=H,
        )
    if (not isinstance(store, CaseStore)
            or not getattr(store, "_final", False)
            or store.g_lock != expected_g_lock):
        raise GateError(
            "GATE_SPEC_OVERRIDE_FORBIDDEN", "sensitivity.context_store",
            expected=f"finalized CaseStore(g_lock={expected_g_lock})",
            actual=getattr(store, "g_lock", None),
        )
    bound_pkgs = {
        info["g"]: info["sha256"]
        for info in grant.bound_inputs.values()
        if info.get("role") == "package"
    }
    bound_dicts = [
        info["sha256"]
        for info in grant.bound_inputs.values()
        if info.get("role") == "dictionary"
    ]
    ingested = getattr(store, "_ingested_packages", None)
    dict_sha = getattr(getattr(store, "imap", None), "_dict_sha256", None)
    if (not isinstance(ingested, dict)
            or set(ingested.keys()) != set(range(1, expected_g_lock + 1))
            or ingested != bound_pkgs
            or len(bound_dicts) != 1
            or dict_sha != bound_dicts[0]):
        raise GateError(
            "GATE_SPEC_OVERRIDE_FORBIDDEN", "sensitivity.context_store_provenance",
            expected="CaseStore ingested from all grant-bound packages and dictionary",
            actual={"ingested_count": len(ingested) if isinstance(ingested, dict) else None},
        )
    store_cids = tuple(store.caseids())
    if len(cids_tup) != len(store_cids) or set(cids_tup) != set(store_cids):
        raise GateError(
            "GATE_SPEC_OVERRIDE_FORBIDDEN", "sensitivity.context_cids",
            expected=len(store_cids), actual=len(cids_tup),
        )
    active = _ACTIVE_PIPELINE_RUNS.get(id(grant))
    if (active is None
            or pipeline_guard is None
            or pipeline_guard is not active.get("guard")
            or store is not active.get("store")
            or cids_tup != active.get("cids")
            or sample_tup != active.get("sample")
            or H != active.get("H")):
        raise GateError(
            "GATE_SPEC_OVERRIDE_FORBIDDEN", "sensitivity.context_pipeline_origin",
            expected="active run_main pipeline store/cids/sample/H",
            actual="external or mismatched caller registration",
        )
    pipeline_guard.require("frame_F.tsv", "risk_set_U.tsv", "analysis_sample.tsv")
    _s_buf = io.StringIO()
    _s_w = csv.writer(_s_buf, delimiter="\t", lineterminator="\n")
    _s_w.writerow(["ingredient", "pt"])
    for i, p in sample_tup:
        _s_w.writerow([i, p])
    s_text = _s_buf.getvalue()
    if sha256_bytes(s_text.encode("utf-8")) != pipeline_guard.hashes.get("analysis_sample.tsv"):
        raise GateError(
            "GATE_SPEC_OVERRIDE_FORBIDDEN", "sensitivity.context_sample_sha256",
            expected=pipeline_guard.hashes.get("analysis_sample.tsv"),
            actual="mismatch",
        )


@contextmanager
def pipeline_sensitivity_context(grant, store, cids, sample, H: int, *,
                                 _pipeline_guard=None):
    """仅由主管道 run_main 步骤 9b 登记当前运行的病例库、样本与 H 上下文。"""
    verify_grant(grant, required_stage="sensitivity", allow_fixture=False)
    cids_tup = tuple(cids)
    sample_tup = tuple(sample)
    _verify_pipeline_registration(
        grant, store, cids_tup, sample_tup, H, _pipeline_guard
    )
    key = id(grant)
    _PIPELINE_SENS_CONTEXTS[key] = {
        "store": store,
        "cids": cids_tup,
        "pairs": sample_tup,
        "H": H,
    }
    try:
        yield
    finally:
        _PIPELINE_SENS_CONTEXTS.pop(key, None)


def _require_pipeline_context(grant, store, cids, H: int, *, pairs=None,
                              check_pairs: bool = True):
    """正式凭据或非夹具凭据下，只接受主管道本次运行登记的 store/cids/sample/H。"""
    if grant.mode != "real" and getattr(grant, "fixture_only", False):
        return
    _expected_g_lock, expected_h = _expected_pipeline_h(grant)
    if type(H) is not int or H != expected_h:
        raise GateError(
            "GATE_SPEC_OVERRIDE_FORBIDDEN", "sensitivity.H_mismatch",
            expected=expected_h, actual=H,
        )
    ctx = _PIPELINE_SENS_CONTEXTS.get(id(grant))
    if ctx is None:
        raise GateError(
            "GATE_SPEC_OVERRIDE_FORBIDDEN", "sensitivity.caller_inputs_forbidden",
            expected="pipeline-owned store/sample/H from run_main",
            actual="standalone caller-supplied inputs",
        )
    if store is not ctx["store"] or H != ctx["H"] or tuple(cids) != ctx["cids"]:
        raise GateError(
            "GATE_SPEC_OVERRIDE_FORBIDDEN", "sensitivity.context_mismatch",
            expected="pipeline-owned store/cids/H",
            actual={"H": H, "n_cids": len(cids)},
        )
    if check_pairs and tuple(pairs) != ctx["pairs"]:
        raise GateError(
            "GATE_SPEC_OVERRIDE_FORBIDDEN", "sensitivity.pairs_mismatch",
            expected="pipeline-owned analysis sample pairs",
            actual=len(pairs),
        )


def run_sensitivity(item_name: str, store, cids, H: int, *, grant=None,
                    pairs=(), **kwargs):
    """受保护敏感性分析统一入口：第一步校验凭据，按项分派执行。

    正式凭据与非夹具凭据下不接受调用者从独立入口自传病例库/清单/目标对/H，
    仅允许由主管道注册的当次运行上下文进入（HIGH 10）。"""
    allow_fix = bool(grant is not None and getattr(grant, "mode", None) == "synthetic")
    verify_grant(grant, required_stage="sensitivity", allow_fixture=allow_fix)
    if item_name not in ALL_SENSITIVITY_ITEMS:
        raise GateError(
            "GATE_SPEC_CONFLICT", "sensitivity.item_name",
            expected=list(ALL_SENSITIVITY_ITEMS), actual=item_name,
        )
    # 细粒度项级阻塞（例如 release.json 阻塞 sensitivity:<item_name>）
    item_stage_key = f"sensitivity:{item_name}"
    if item_stage_key in getattr(grant, "blocked_stages", {}):
        err_code, item_info = grant.blocked_stages[item_stage_key]
        raise GateError(
            err_code, f"sensitivity.blocked:{item_name}",
            expected="resolved=True", actual=item_info,
        )
    if grant.mode == "real" and item_name in PENDING_AUTHOR_DECISION_ITEMS:
        raise GateError(
            "GATE_PENDING_DECISION_BLOCKED", f"sensitivity.{item_name}",
            expected="author decision & frozen RxNorm dictionary",
            actual="pending_author_decision",
        )
    _require_pipeline_context(
        grant, store, cids, H, pairs=pairs,
        check_pairs=(item_name != "outcome_outc_vs_pt"),
    )
    if item_name == "role_PS_SS_only":
        return _sens_role_ps_ss_only(store, cids, pairs, H)
    if item_name == "threshold_ROR_CI_PRR_IC025_consecutive":
        return _sens_thresholds(store, cids, pairs, H)
    if item_name == "date_event_dt_rept_dt":
        return _sens_date_alt(store, cids, pairs, H,
                              date_field=kwargs.get("date_field", "event_dt"))
    if item_name == "drop_version_ge10":
        return _sens_drop_version_ge10(store, cids, pairs, H)
    if item_name == "rxnorm_dictionary":
        return _sens_rxnorm_dictionary(
            store, cids, pairs, H,
            ingredient_remap=kwargs.get("ingredient_remap"),
        )
    if item_name == "deletion_alternative_rules":
        return _sens_deletion_alt(store, cids, pairs, H)
    if item_name == "report_before_first_cross_subset":
        return _sens_report_before_first_cross(store, cids, pairs, H)
    if item_name == "first_cross_case_cohort":
        return _sens_first_cross_case_cohort(store, cids, pairs, H)
    if item_name == "outcome_outc_vs_pt":
        return _sens_outcome_outc_vs_pt(
            store, cids, kwargs.get("ingredients", []), H
        )
    raise GateError("GATE_SPEC_CONFLICT", "sensitivity.dispatch", actual=item_name)


def _pending_block_entry(grant, item_name: str, *, rxnorm_remap=None):
    """检查某敏感性项在真实模式下是否因待作者决定而被阻塞；若是返回记录字典，否则返回 None。"""
    if grant.mode != "real":
        return None
    blocked = getattr(grant, "blocked_stages", {}) or {}
    item_key = f"sensitivity:{item_name}"
    if item_key in blocked:
        err_code, item_info = blocked[item_key]
        if err_code == "GATE_PENDING_DECISION_BLOCKED":
            return {
                "status": "blocked_pending_author_decision",
                "decision_id": item_info.get("id") if isinstance(item_info, dict) else None,
                "reason": (
                    item_info.get("description")
                    if isinstance(item_info, dict) and item_info.get("description")
                    else "待作者决定并解除阻塞后放行"
                ),
            }
    if item_name in PENDING_AUTHOR_DECISION_ITEMS and (
        item_name != "rxnorm_dictionary" or rxnorm_remap is None
    ):
        return {
            "status": "blocked_pending_author_decision",
            "reason": "待作者提供冻结 RxNorm 替代词典并批准后放行",
        }
    return None


def run_all_for_pipeline(store, cids, sample, H: int, *, grant,
                         rxnorm_remap=None) -> dict:
    """主管道步骤 9b：使用本次运行由 run_main 登记的病例库、抽样清单与 H 依次执行九项敏感性分析。

    不自行登记上下文：外部以正式凭据或非夹具凭据直接传入分析对象一律拒绝。
    待作者决定项仅阻塞对应敏感性项并标记为 blocked_pending_author_decision，其余项照常计算。"""
    verify_grant(grant, required_stage="sensitivity", allow_fixture=False)
    sample_tup = tuple(sample)
    cids_tup = tuple(cids)
    _require_pipeline_context(grant, store, cids_tup, H, pairs=sample_tup, check_pairs=True)
    ingredients = sorted({p[0] for p in sample_tup})

    results = {}
    computed_items = []
    blocked_items = []
    block_reasons = {}

    def _run_or_block(item_name: str, compute_fn):
        blk = _pending_block_entry(grant, item_name, rxnorm_remap=rxnorm_remap)
        if blk is not None:
            results[item_name] = blk
            blocked_items.append(item_name)
            if isinstance(blk, dict) and blk.get("reason"):
                block_reasons[item_name] = blk["reason"]
            return
        results[item_name] = compute_fn()
        computed_items.append(item_name)

    _run_or_block(
        "role_PS_SS_only",
        lambda: run_sensitivity(
            "role_PS_SS_only", store, cids_tup, H, grant=grant, pairs=sample_tup
        ),
    )
    _run_or_block(
        "threshold_ROR_CI_PRR_IC025_consecutive",
        lambda: run_sensitivity(
            "threshold_ROR_CI_PRR_IC025_consecutive",
            store, cids_tup, H, grant=grant, pairs=sample_tup,
        ),
    )
    _run_or_block(
        "date_event_dt_rept_dt",
        lambda: {
            "event_dt": run_sensitivity(
                "date_event_dt_rept_dt", store, cids_tup, H,
                grant=grant, pairs=sample_tup, date_field="event_dt",
            ),
            "rept_dt": run_sensitivity(
                "date_event_dt_rept_dt", store, cids_tup, H,
                grant=grant, pairs=sample_tup, date_field="rept_dt",
            ),
        },
    )
    _run_or_block(
        "drop_version_ge10",
        lambda: run_sensitivity(
            "drop_version_ge10", store, cids_tup, H, grant=grant, pairs=sample_tup
        ),
    )
    _run_or_block(
        "rxnorm_dictionary",
        lambda: run_sensitivity(
            "rxnorm_dictionary", store, cids_tup, H,
            grant=grant, pairs=sample_tup,
            ingredient_remap=(
                rxnorm_remap
                if rxnorm_remap is not None
                else {ing: (ing,) for ing in ingredients}
            ),
        ),
    )
    _run_or_block(
        "deletion_alternative_rules",
        lambda: run_sensitivity(
            "deletion_alternative_rules",
            store, cids_tup, H, grant=grant, pairs=sample_tup,
        ),
    )
    _run_or_block(
        "report_before_first_cross_subset",
        lambda: run_sensitivity(
            "report_before_first_cross_subset",
            store, cids_tup, H, grant=grant, pairs=sample_tup,
        ),
    )
    _run_or_block(
        "first_cross_case_cohort",
        lambda: run_sensitivity(
            "first_cross_case_cohort",
            store, cids_tup, H, grant=grant, pairs=sample_tup,
        ),
    )
    _run_or_block(
        "outcome_outc_vs_pt",
        lambda: run_sensitivity(
            "outcome_outc_vs_pt", store, cids_tup, H,
            grant=grant, ingredients=ingredients,
        ),
    )

    blocked_sorted = sorted(blocked_items)
    return {
        "schema_version": 2,
        "mode": grant.mode,
        "run_id": grant.run_id,
        "H": H,
        "r": len(sample_tup),
        "computed_items": sorted(computed_items),
        "blocked_items": blocked_sorted,
        "summary": sensitivity_status_summary(
            blocked_items=blocked_sorted, block_reasons=block_reasons
        ),
        "results": _jsonify_sens(results),
    }
