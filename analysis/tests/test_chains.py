"""§代码检验 各条合成病例链的断言测试。每条链一个测试；
变异（故意改坏）版本在 test_mutations.py。"""
import os

import pytest

import make_synthetic as ms
from counts import abcd, threshold_status
from states import CaseStore

MAIN_ING = ms.MAIN_ING
MAIN_PT = ms.MAIN_PT
SECOND_PT = ms.SECOND_PT


def pts_of(rec):
    return rec.pts if rec else None


def test_no_revision_identical(store):
    """无修订且首报当包公开：三路在所有 g 上内容一致。"""
    for g in range(1, 57):
        ra = store.record("A", "90000001", g)
        rb = store.record("B", "90000001", g)
        rbp = store.record("Bp", "90000001", g)
        assert (ra is not None) == (rb is not None) == (rbp is not None)
        if ra is not None:
            assert ra.ingredients == rb.ingredients == rbp.ingredients
            assert ra.pts == rb.pts == rbp.pts


def test_delayed_publication(store):
    """延迟公开：B 在 g=9 可见、A/B' 在 g=9 不可见、g=10 起三者可见。"""
    assert not store.visible("A", "90000002", 9)
    assert not store.visible("Bp", "90000002", 9)
    assert store.visible("B", "90000002", 9)
    for g in range(10, 57):
        for p in ("A", "B", "Bp"):
            assert store.visible(p, "90000002", g), (p, g)


def test_pt_added_at_revision(store):
    """修订步新增 PT（g_rev=12）：A 在 g=11 无 SECOND_PT、g=12 起有；
    B 自入组步 g=9 起就有；B' 自 g=9 起按终态内容。"""
    for g in range(9, 12):
        assert SECOND_PT not in store.record("A", "90000003", g).pts
    for g in range(12, 57):
        assert SECOND_PT in store.record("A", "90000003", g).pts
    for g in range(9, 57):
        assert SECOND_PT in store.record("B", "90000003", g).pts
        assert SECOND_PT in store.record("Bp", "90000003", g).pts
    assert not store.visible("B", "90000003", 8)     # B 不是全期可见


def test_drug_removed(store):
    """移除药物：A 自 g=13 起不含 MAIN_ING；B 始终不含。"""
    for g in range(9, 13):
        assert MAIN_ING in store.record("A", "90000004", g).ingredients
    for g in range(13, 57):
        assert MAIN_ING not in store.record("A", "90000004", g).ingredients
    for g in range(9, 57):
        assert MAIN_ING not in store.record("B", "90000004", g).ingredients


def test_deleted(store):
    """删除：A g=14..19 可见、g=20 起不可见；B 整例剔除；B' 取删除前内容。"""
    for g in range(14, 20):
        assert store.visible("A", "90000005", g)
    for g in range(20, 57):
        assert not store.visible("A", "90000005", g)
    for g in range(1, 57):
        assert not store.visible("B", "90000005", g)
    # B'：时点随 A；内容取删除前最后有效记录
    for g in range(14, 20):
        r = store.record("Bp", "90000005", g)
        assert r is not None and MAIN_PT in r.pts
    for g in range(20, 57):
        assert not store.visible("Bp", "90000005", g)


def test_delete_same_quarter(store):
    """同季新增又删除：删除优先，A 全程不可见。"""
    for g in range(1, 57):
        assert not store.visible("A", "90000006", g)
        assert not store.visible("B", "90000006", g)
        assert not store.visible("Bp", "90000006", g)
    assert store.counters["del_and_demo_same_pkg"] >= 1


def test_delete_reappear(store):
    """删除后重现：A g=15..21 可见、g=22..24 不可见、g=25 起可见（v3）。"""
    for g in range(15, 22):
        assert store.visible("A", "90000007", g)
    for g in range(22, 25):
        assert not store.visible("A", "90000007", g)
    for g in range(25, 57):
        r = store.record("A", "90000007", g)
        assert r is not None and r.caseversion == 3
        assert SECOND_PT in r.pts
    # B：锁库终态为重现版本，入组按终态 init_fda_dt（g=15 季内）-> g=15 起可见
    for g in range(1, 15):
        assert not store.visible("B", "90000007", g)
    for g in range(15, 57):
        r = store.record("B", "90000007", g)
        assert r is not None and r.caseversion == 3
    # B' 时点随 A
    for g in range(22, 25):
        assert not store.visible("Bp", "90000007", g)


def test_same_version_two_packages(store):
    """同版本跨包重现：g=41 起取包号最大者（g=41）整份记录。"""
    r40 = store.record("A", "90000008", 40)
    r41 = store.record("A", "90000008", 41)
    assert r40 is not None and SECOND_PT not in r40.pts
    assert r41 is not None and SECOND_PT in r41.pts and r41.g == 41
    rb = store.record("B", "90000008", 56)
    assert rb is not None and rb.g == 41 and SECOND_PT in rb.pts


def test_background_change(store):
    """背景变化：v2 修订去掉 MAIN_ING -> 该病例从 b 格移到 d 格；
    切片四格的变化方向按预期（其他病例也可能变，所以断言方向+幅度合理）。"""
    cid = "90000009"
    for g in range(9, 16):
        assert MAIN_ING in store.record("A", cid, g).ingredients
    for g in range(16, 57):
        assert MAIN_ING not in store.record("A", cid, g).ingredients
    # 用切片四格验证：固定同一批“该病例可见”的切片，只考察该病例自身
    # 从 b 到 d 的移动；再在全切片上验证方向（b 减少或不变、d 增加或不变）
    cids = list(store.caseids())
    pair = (MAIN_ING, MAIN_PT)
    def counts_at(g):
        return abcd((r for r in (store.record("A", c, g) for c in cids)
                     if r is not None), *pair)
    c9, c16 = counts_at(9), counts_at(16)
    assert c16["b"] <= c9["b"]          # 90000009 移出 b；无其他病例进 b 时严格 -1
    assert c16["d"] > c9["d"]           # 它进入 d，且切片病例总数只增不减


def test_reappear_lower_version(store):
    """删除后以更低版本重现：g=11 起 A 取 v4（无 MAIN_PT）；B 同取 v4；
    B' 在 g=10 不可见。"""
    cid = "90000010"
    assert store.record("A", cid, 9).caseversion == 5
    for g in range(10, 11):
        assert not store.visible("A", cid, g)
        assert not store.visible("Bp", cid, g)
    for g in range(11, 57):
        r = store.record("A", cid, g)
        assert r is not None and r.caseversion == 4
        assert MAIN_PT not in r.pts
    rb = store.record("B", cid, 56)
    assert rb is not None and rb.caseversion == 4 and MAIN_PT not in rb.pts


def test_date_fallback_fda_dt(store):
    """日期兜底①：init_fda_dt 空、最早 fda_dt 在 g=11 -> B 自 g=11 可见。"""
    cid = "90000011"
    for g in range(1, 11):
        assert not store.visible("B", cid, g)
    for g in range(11, 57):
        assert store.visible("B", cid, g)
    assert not store.visible("A", cid, 12)
    assert store.visible("A", cid, 13)


def test_date_fallback_first_seen(store):
    """日期兜底②：无有效日期 -> B 入组包 = A 首见包 g=9。"""
    cid = "90000012"
    assert not store.visible("B", cid, 8)
    for g in range(9, 57):
        assert store.visible("B", cid, g)
    assert store.counters["no_valid_date"] >= 1


def test_warmup_b_only(store):
    """预热期可见 + 仅 B 预热期达阈：三病例 B 自 g=2、A 自 g=10 可见；
    对 (syn-ing-002,SYN-PT-003) 预热期 B 达阈、A 未达阈 -> 不进 U。"""
    for i in range(3):
        cid = f"9000002{i}"
        assert not store.visible("A", cid, 9)
        assert store.visible("A", cid, 10)
        assert store.visible("B", cid, 2)
    # 预热期 g=8 切片：B 达阈（a=3,b=0,c=0,d>0）、A 未达阈
    cids = list(store.caseids())
    pair = ("syn-ing-002", "SYN-PT-003")
    recs_b = [store.record("B", c, 8) for c in cids]
    recs_b = [r for r in recs_b if r is not None]
    cb = abcd(recs_b, *pair)
    crossed_b, _ = threshold_status(cb)
    recs_a = [r for r in (store.record("A", c, 8) for c in cids) if r]
    ca = abcd(recs_a, *pair)
    crossed_a, _ = threshold_status(ca)
    assert crossed_b and not crossed_a
    assert cb["a"] == 3


def test_warmup_slices_differ(store):
    """风险集筛选前提：预热期（g=1..8）内 A、B 切片确实不同——
    syn-ing-002 对的三病例在 B 的 g=2 已可见、在 A 的 g=2 不可见。"""
    for i in range(3):
        cid = f"9000002{i}"
        assert store.visible("B", cid, 2)
        assert not store.visible("A", cid, 2)


def test_nodate_deleted_first_pkg(store):
    """无日期且首包即删：A g=30,31 不可见、g=32 起可见；B 入组包=32。"""
    cid = "90000030"
    for g in (30, 31):
        assert not store.visible("A", cid, g)
    for g in range(32, 57):
        assert store.visible("A", cid, g)
    for g in range(1, 32):
        assert not store.visible("B", cid, g)
    for g in range(32, 57):
        assert store.visible("B", cid, g)


def test_same_pkg_multi_pid(store):
    """同包同 caseid 同版本多 primaryid：取 pid 整数最大者，其余弃用并计数。"""
    r = store.record("A", "90000095", 45)
    assert r is not None and r.primaryid == "90000952"
    assert SECOND_PT in r.pts
    assert store.counters["dup_rows_dropped"] >= 1


def test_pt_normalization(store):
    """'Rhabdomyolysis' 与 'RHABDOMYOLYSIS ' 计为同一 PT。"""
    r1 = store.record("A", "90000090", 51)
    r2 = store.record("A", "90000091", 51)
    assert r1.pts == r2.pts == {"RHABDOMYOLYSIS"}


def test_zero_cells_function():
    """零格两情形（函数层）：{a:3,b:0,c:4,d:0}->不可估按未达阈；
    {a:3,b:0,c:4,d:5}->达阈。"""
    c1 = {"a": 3, "b": 0, "c": 4, "d": 0}
    crossed1, inest1 = threshold_status(c1)
    assert not crossed1 and inest1
    c2 = {"a": 3, "b": 0, "c": 4, "d": 5}
    crossed2, inest2 = threshold_status(c2)
    assert crossed2 and not inest2
    # 补充边界：a<3 一律未达阈；b*c>0 时 a*d>=2*b*c 才达阈
    assert threshold_status({"a": 2, "b": 1, "c": 1, "d": 99})[0] is False
    assert threshold_status({"a": 3, "b": 3, "c": 3, "d": 6})[0] is True
    assert threshold_status({"a": 3, "b": 3, "c": 3, "d": 5})[0] is False


def test_dictionary_branches(store):
    """词典分支：prod_ai 优先、NA 键、未映射键、复方键。"""
    r = store.record("A", "90000100", 52)
    assert "syn-ing-005" in r.ingredients          # prod_ai 命中，drugname 未映射仍算命中
    assert store.counters["na_key"] >= 1
    assert store.counters["unmapped"] >= 1
    r_combo = store.record("A", "90000103", 52)
    assert r_combo.ingredients == {"syn-ing-020", "syn-ing-021"}
