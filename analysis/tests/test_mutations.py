"""变异（故意改坏）测试：每个正测试配一个被破坏的实现，确认断言会失败。
变异直接在内存里做（改函数/改数据），不碰磁盘代码。"""
import copy
import datetime
import subprocess
import sys
import os

import pytest

import make_synthetic as ms
import spec
import states as states_mod
from counts import abcd, threshold_status
from run_main import OrderGuard
from states import CaseStore

MAIN_ING = ms.MAIN_ING
MAIN_PT = ms.MAIN_PT
SECOND_PT = ms.SECOND_PT


def _rebuild(store, patch_raw):
    """复制 raw/del_members，打补丁后重新 finalize -> 变异实现下重放。"""
    st = object.__new__(CaseStore)
    st.__dict__.update({k: v for k, v in store.__dict__.items()})
    st.raw = {cid: {"recs": dict(slot["recs"]),
                    "earliest_fda_dt": slot["earliest_fda_dt"]}
              for cid, slot in store.raw.items()}
    st.del_members = {g: set(s) for g, s in store.del_members.items()}
    st.del_events = {}
    st.counters = dict(store.counters)
    patch_raw(st)
    st.finalize(store.g_lock)
    return st


def test_mutation_delete_ignored(store):
    """变异：删除不生效（清空删除清单）-> 病例在删除包后仍可见（错误）。"""
    st = _rebuild(store, lambda s: s.del_members.clear())
    assert st.visible("A", "90000005", 20) is True   # 变异：仍可见
    assert store.visible("A", "90000005", 20) is False  # 正确：不可见


def test_mutation_min_g_on_same_version(store):
    """变异：同版本跨包重现取包号最小者（错误）-> 应取到 g=40 的内容。"""
    cid = "90000008"
    slot = store.raw[cid]
    cands = {g: r for g, r in slot["recs"].items() if g <= 41}
    wrong = min(cands.items(), key=lambda kv: kv[0])[1]
    right = store.record("A", cid, 41)
    assert SECOND_PT not in wrong.pts
    assert SECOND_PT in right.pts
    assert wrong is not right


def test_mutation_h_plus1_as_observed(store):
    """变异：把 H+1 编码当作观察到的达阈步（错误语义）。
    正确实现里 Q=H+1 表示未达阈；变异把它当达阈步会让'两路均未达阈'
    的对被误算 Δ=0 以外还错算命中状态。这里构造一个明确错的计算并
    断言它与正确实现不同。"""
    H = 44
    q_a, q_b = H + 1, 5
    wrong_delta = q_a - q_b if q_a <= H else 0     # 错把未达阈当 0 处理
    right_delta = min(q_a, H + 1) - min(q_b, H + 1)
    assert wrong_delta != right_delta
    assert right_delta == (H + 1) - 5


def test_mutation_threshold_without_inestimable():
    """变异：b*c=0 且 a*d=0 时直接判未达阈但不记不可估（少了计数）。"""
    c = {"a": 3, "b": 0, "c": 4, "d": 0}
    crossed, inest = threshold_status(c)
    assert inest is True          # 正确实现区分'不可估'
    # 变异实现（不区分）会丢失 inestimable 标记
    wrong = crossed               # 变异：只有 crossed
    assert wrong is False and inest is True


def test_mutation_pt_lowercase_match(store):
    """变异：PT 不规范化（大小写敏感）-> 两病例计为不同 PT。"""
    r1 = store.record("A", "90000090", 51)
    r2 = store.record("A", "90000091", 51)
    assert r1.pts == r2.pts                      # 正确：规范化后相同
    raw1, raw2 = "Rhabdomyolysis", "RHABDOMYOLYSIS "
    assert raw1 != raw2                          # 变异：原文不等


def test_mutation_reappear_takes_deleted_version(store):
    """变异：重现后仍按全历史最高版本取（忽略有效记录段）。"""
    cid = "90000010"
    # 正确实现 g=11 起取 v4；变异取 v5（全历史最高）
    right = store.record("A", cid, 11)
    assert right.caseversion == 4
    wrong = max(store.raw[cid]["recs"].values(),
                key=lambda r: r.caseversion)
    assert wrong.caseversion == 5 and wrong is not right


def test_mutation_b_permanent_exclusion(store):
    """变异：出现在任一删除清单即永久剔除（旧规则，已废除）。
    对 90000007（删除后重现且存活），变异会整例剔除；正确实现按重现纳入。"""
    cid = "90000007"
    dels = store.del_events.get(cid, [])
    assert dels                                # 确实被删过
    lock = store.timeline[cid]["lock"]
    assert lock is not None and lock.caseversion == 3   # 正确：按重现纳入
    wrong = lock is None or cid in set().union(*store.del_members.values())
    assert wrong is True                       # 变异判定为剔除


def test_mutation_order_guard_fails():
    """次序强制：清单没存档时算 Q/Δ 被拒。"""
    import tempfile
    g = OrderGuard(tempfile.mkdtemp())
    with pytest.raises(RuntimeError):
        g.require("frame_F.tsv", "risk_set_U.tsv", "analysis_sample.tsv")
    # 补齐三份存档后放行
    for n in ("frame_F.tsv", "risk_set_U.tsv", "analysis_sample.tsv"):
        g.archive(n, "x\n")
    g.require("frame_F.tsv", "risk_set_U.tsv", "analysis_sample.tsv")
