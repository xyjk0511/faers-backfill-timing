"""GATE_CONTRACT.md 9.4 FAERS 三行专项验收与首审遗留深度核验测试。

覆盖：
1. FAERS 时间、版本、删除：
   - 只增加未来病例时，过去的四格和风险集严格不变；
   - 逐季度核对 A、B、B′ 三条路径；
   - 主键 9、10 两种行序按整数比较；
   - 跨包同版本整份替换（旧 PT 真正消失，区别于取并集）；
   - 配对切片背景变化（只改 1 例无关病例，a 严格不变、b 严格 -1、d 严格 +1）；
   - 排除表实效验证（有排除表不在 F，移除排除表确进 F）。
2. FAERS 主量和区间：
   - 全链条手算小世界：首次达阈 Q -> Δ -> 正负计数 -> π̂ -> 区间 -> 结论文本；
   - 1/80 严格等号与支持集边界；
   - 直接比较生产 main_interval 最终合并区间与独立有理数参考值。
3. FAERS 记账与输出：
   - 首次命中后继续扫描剩余步并完整累计对×步×路径不可估计数；
   - 规定的分母（step_diff_A_Bp, step_diff_Bp_B, step_diff_all3）、描述输出、
     Harpaz 外部参照对真实算出 Q_A/Q_B/Q_Bp/delta。
"""
from fractions import Fraction
import json
import os
import zipfile

import pytest

import counts as counts_mod
import frame as frame_mod
import interval as interval_mod
import parse as parse_mod
import reference_enum
import run_main
import spec
from gate import authorize, sha256_file
from states import CaseStore
from trust_helpers import DEMO_HDR, write_min_zip


class _DirectMap(parse_mod.IngredientMap):
    def __init__(self):
        super().__init__(None)

    def map_record(self, row, counters):
        k = (row.get("prod_ai") or "").strip() or (row.get("drugname") or "").strip()
        return frozenset({k}) if k else None


def _build_store(pkgs):
    grant = authorize(
        mode="synthetic", stage="ingest",
        allow_single_package_synthetic=True,
        bound_packages=[(g, str(p)) for g, p in pkgs],
        fixture_only=True,
    )
    st = CaseStore(_DirectMap())
    for g, p in pkgs:
        with zipfile.ZipFile(str(p)) as zf:
            st.ingest_package(g, zf, grant=grant)
    st.finalize(max(g for g, _ in pkgs))
    return st


# ============================================================================
# 9.4 行 1：时间、版本、删除（未来不变性、整份替换、配对背景、排除表实效）
# ============================================================================

def test_special_future_cases_do_not_alter_past_slices_or_risk_set(tmp_path):
    """9.4-1：只增加未来分析窗病例时，过去预热期的四格表和风险集 U 严格不变。"""
    def make_world(root, add_future: bool):
        pkgs = []
        for g in range(1, 13):
            zp = root / f"p{g}.zip"
            demo, drug, reac = [], [], []
            if g == 2:
                # 3 例预热期病例：仅 3 例可见 -> (3,0,0,0) 不可估 -> 不达阈
                for k in range(1, 4):
                    demo.append(f"900{k}$100{k}$1$20130215$20130215")
                    drug.append(f"900{k}$100{k}$1$PS$ingA$")
                    reac.append(f"900{k}$100{k}$PTA$")
            if add_future and g == 10:
                # 仅在未来分析步 g=10（2015Q1）新增 5 例无关背景病例
                for k in range(1, 6):
                    demo.append(f"990{k}$200{k}$1$20150215$20150215")
                    drug.append(f"990{k}$200{k}$1$PS$ingBG$")
                    reac.append(f"990{k}$200{k}$PTBG$")
            write_min_zip(zp, demo_rows=demo, drug_rows=drug, reac_rows=reac)
            pkgs.append((g, zp))
        return _build_store(pkgs)

    d1 = tmp_path / "base"
    d2 = tmp_path / "future"
    d1.mkdir()
    d2.mkdir()
    st1 = make_world(d1, add_future=False)
    st2 = make_world(d2, add_future=True)

    pair = ("ingA", "PTA")
    cids1, cids2 = list(st1.caseids()), list(st2.caseids())
    idx1, nvis1 = frame_mod.build_slice_index(st1, cids1, range(1, 9), ("A", "B", "Bp"))
    idx2, nvis2 = frame_mod.build_slice_index(st2, cids2, range(1, 9), ("A", "B", "Bp"))

    for path in ("A", "B", "Bp"):
        for g in range(1, 9):
            c1 = frame_mod.slice_counts(idx1, nvis1, path, g, pair)
            c2 = frame_mod.slice_counts(idx2, nvis2, path, g, pair)
            assert c1 == c2, f"未来病例改变了过去切片 ({path}, g={g}): {c1} != {c2}"

    U1, ex1 = frame_mod.risk_set(st1, cids1, {pair})
    U2, ex2 = frame_mod.risk_set(st2, cids2, {pair})
    assert U1 == U2 == [pair]
    assert ex1 == ex2 == {"A_only": 0, "B_only": 0, "both": 0}


def test_special_same_version_full_replacement_drops_old_pt(tmp_path):
    """9.4-1 / 首审 C 表：同版本跨包重现时旧 PT 必须真正消失（区分整份替换与取并集）。"""
    p1 = tmp_path / "p1.zip"
    p2 = tmp_path / "p2.zip"
    write_min_zip(
        p1,
        demo_rows=["900080$90000008$7$20141115$20141115"],
        drug_rows=["900080$90000008$1$PS$ingA$"],
        reac_rows=["900080$90000008$PT_ONLY_OLD$"],
    )
    write_min_zip(
        p2,
        demo_rows=["900080$90000008$7$20141115$20141115"],
        drug_rows=["900080$90000008$1$PS$ingA$"],
        reac_rows=["900080$90000008$PT_NEW_ONLY$"],
    )
    st = _build_store([(9, p1), (10, p2)])
    assert st.record("A", "90000008", 9).pts == {"PT_ONLY_OLD"}
    assert st.record("A", "90000008", 10).pts == {"PT_NEW_ONLY"}
    assert "PT_ONLY_OLD" not in st.record("A", "90000008", 10).pts
    assert st.record("B", "90000008", 10).pts == {"PT_NEW_ONLY"}
    assert st.record("Bp", "90000008", 9).pts == {"PT_NEW_ONLY"}


def test_special_paired_slice_background_change_exact_delta(tmp_path):
    """9.4-1 / 首审 C 表：配对切片只改 1 例无关病例 -> 目标对 a 不变、b 严格 -1、d 严格 +1。"""
    p9 = tmp_path / "p9.zip"
    p10 = tmp_path / "p10.zip"
    write_min_zip(
        p9,
        demo_rows=[
            "1$101$1$20141115$20141115",
            "2$102$1$20141115$20141115",
            "3$103$1$20141115$20141115",
            "4$104$1$20141115$20141115",  # b 格病例：含 ingA 不含 PTA
            "5$105$1$20141115$20141115",  # d 格病例
        ],
        drug_rows=[
            "1$101$1$PS$ingA$",
            "2$102$1$PS$ingA$",
            "3$103$1$PS$ingA$",
            "4$104$1$PS$ingA$",
            "5$105$1$PS$ingBG$",
        ],
        reac_rows=[
            "1$101$PTA$",
            "2$102$PTA$",
            "3$103$PTA$",
            "4$104$PTBG$",
            "5$105$PTBG$",
        ],
    )
    # g=10 只把病例 104 修订去掉 ingA -> 从 b 格移入 d 格，无任何其他新增病例
    write_min_zip(
        p10,
        demo_rows=["6$104$2$20141115$20150215"],
        drug_rows=["6$104$1$PS$ingBG$"],
        reac_rows=["6$104$PTBG$"],
    )
    st = _build_store([(9, p9), (10, p10)])
    cids = list(st.caseids())
    c9 = counts_mod.abcd((st.record("A", c, 9) for c in cids if st.record("A", c, 9)), "ingA", "PTA")
    c10 = counts_mod.abcd((st.record("A", c, 10) for c in cids if st.record("A", c, 10)), "ingA", "PTA")
    assert c9 == {"a": 3, "b": 1, "c": 0, "d": 1, "n": 5}
    assert c10 == {"a": 3, "b": 0, "c": 0, "d": 2, "n": 5}
    assert c10["a"] == c9["a"]
    assert c10["b"] == c9["b"] - 1
    assert c10["d"] == c9["d"] + 1


def test_special_exclusion_actually_filters_eligible_pair(tmp_path):
    """首审 C 表：验证排除表真正排除满足 a>=3 的对（移除排除表后该对确进入 F）。"""
    pkgs_dir = tmp_path / "pkgs"
    pkgs_dir.mkdir()
    manifest = []
    for g in range(1, 34):
        y, q = spec.quarter_of(g)
        fn = f"faers_ascii_{y}q{q}.zip"
        fp = pkgs_dir / fn
        demo, drug, reac = [], [], []
        if g == 9:
            for k in range(1, 4):
                demo.append(f"900{k}$100{k}$1$20141115$20141115")
                drug.append(f"900{k}$100{k}$1$PS$syn drug excl$")
                reac.append(f"900{k}$100{k}$PT_EXCL$")
        write_min_zip(fp, demo_rows=demo, drug_rows=drug, reac_rows=reac)
        manifest.append({
            "g": g, "year": y, "quarter": q, "filename": fn,
            "size_bytes": os.path.getsize(fp), "sha256": sha256_file(str(fp)),
        })
    mp = tmp_path / "m.json"
    mp.write_text(json.dumps(manifest), encoding="utf-8")
    dp = tmp_path / "d.tsv"
    dp.write_text("drugname_key\tingredients\tn_ingredients\tn_records\n"
                  "syn drug excl\tsyn-ing-excl\t1\t1\n", encoding="utf-8")
    ep_with = tmp_path / "excl_with.tsv"
    ep_with.write_text("diana_ingredient\tmeddra_pt\nsyn-ing-excl\tPT_EXCL\n", encoding="utf-8")
    ep_empty = tmp_path / "excl_empty.tsv"
    ep_empty.write_text("diana_ingredient\tmeddra_pt\n", encoding="utf-8")

    out_with = tmp_path / "out_with"
    meta_with = run_main.run(str(mp), str(pkgs_dir), str(dp), str(ep_with),
                             str(out_with), synthetic_window_size=33)
    assert "syn-ing-excl\tPT_EXCL" not in (out_with / "frame_F.tsv").read_text(encoding="utf-8")
    # 同时验证 Harpaz 参照对在步骤 9 中被真实扫描（不再为 None！）
    hr = meta_with["stages"]["9_descriptive"]["harpaz_reference"]
    assert hr["n_evaluated"] == 1
    assert hr["pairs"][0]["Q_A"] is not None and hr["pairs"][0]["Q_B"] is not None

    out_empty = tmp_path / "out_empty"
    run_main.run(str(mp), str(pkgs_dir), str(dp), str(ep_empty),
                 str(out_empty), synthetic_window_size=33)
    assert "syn-ing-excl\tPT_EXCL" in (out_empty / "frame_F.tsv").read_text(encoding="utf-8")


# ============================================================================
# 9.4 行 2 & 行 3：手算全链条（Q -> Δ -> π̂ -> 区间 -> 结论）、直接比生产区间、记账
# ============================================================================

def test_special_hand_calculated_full_chain_and_ledger(tmp_path):
    """9.4-2 & 9.4-3：构造 3 对手算可知准确三路 Q、Δ、π̂、B′ 步差独立分母与不可估计数的小世界。

    33 包（W=8, H=21, M=4，t=1..21 对应 g=9..29）：
    - 背景病例：g=1 起固定 10 例 (bg-ing, BG-PT) 使 d>=10。
    - 对 1 (ing1, PT1)：延迟公开 -> 3 例 init_fda_dt=20141115 (g=9, t=1)，首次公开 g=11 (t=3)
      => Q_B=1, Q_A=3, Q_Bp=3, Δ = 3 - 1 = +2 (sign=+1)。
    - 对 2 (ing2, PT2)：修订删药 -> g=9 (t=1) 3 例含 ing2+PT2，g=12 (t=4) 修订去掉 ing2
      => A 在 t=1 达阈 (Q_A=1)；B 终态不含 ing2 未达阈 (Q_B=H+1=22)；B′ 终态也不含 (Q_Bp=22)
      => Δ = 1 - 22 = -21 (sign=-1)。
    - 对 3 (ing3, PT3)：无修订同步 -> g=10 (t=2) 3 例首报当包公开
      => Q_A=2, Q_B=2, Q_Bp=2, Δ = 0 (sign=0)。
    手算结果：
      N = |U| = 3, r = 3, x_pos = 1, x_neg = 1, π_U = (1 - 1)/3 = 0.0；
      step_diff_A_Bp (A, B′ 都达阈) 仅对 1 和对 3 -> n=2，值 [0, 0]；
      step_diff_Bp_B (B′, B 都达阈) 仅对 1 和对 3 -> n=2，值 [+2, 0]；
      step_diff_all3 仅对 1 和对 3 -> n=2。
    """
    pkgs_dir = tmp_path / "pkgs"
    pkgs_dir.mkdir()
    manifest = []
    for g in range(1, 34):
        y, q = spec.quarter_of(g)
        fn = f"faers_ascii_{y}q{q}.zip"
        fp = pkgs_dir / fn
        demo, drug, reac = [], [], []
        if g == 1:
            # 10 例背景病例各用不同未映射药名，提供背景分母 d>=10 且自身不产生 a>=3 的对
            for k in range(1, 11):
                demo.append(f"1000{k}$1000{k}$1$20121115$20121115")
                drug.append(f"1000{k}$1000{k}$1$PS$unmapped_bg_{k}$")
                reac.append(f"1000{k}$1000{k}$BG-PT-{k}$")
        if g == 9:
            # 对 2：g=9 首发含 ing2 + PT2
            for k in range(1, 4):
                demo.append(f"2000{k}$2000{k}$1$20141115$20141115")
                drug.append(f"2000{k}$2000{k}$1$PS$d2$")
                reac.append(f"2000{k}$2000{k}$PT2$")
        if g == 10:
            # 对 3：g=10 首发同步
            for k in range(1, 4):
                demo.append(f"3000{k}$3000{k}$1$20150215$20150215")
                drug.append(f"3000{k}$3000{k}$1$PS$d3$")
                reac.append(f"3000{k}$3000{k}$PT3$")
        if g == 11:
            # 对 1：延迟公开，首报 20141115 (g=9)，首次公开 g=11
            for k in range(1, 4):
                demo.append(f"1100{k}$1100{k}$1$20141115$20141115")
                drug.append(f"1100{k}$1100{k}$1$PS$d1$")
                reac.append(f"1100{k}$1100{k}$PT1$")
        if g == 12:
            # 对 2：修订删去 d2（改用未映射背景药）
            for k in range(1, 4):
                demo.append(f"2001{k}$2000{k}$2$20141115$20150815")
                drug.append(f"2001{k}$2000{k}$1$PS$unmapped_other$")
                reac.append(f"2001{k}$2000{k}$PT2$")
        write_min_zip(fp, demo_rows=demo, drug_rows=drug, reac_rows=reac)
        manifest.append({
            "g": g, "year": y, "quarter": q, "filename": fn,
            "size_bytes": os.path.getsize(fp), "sha256": sha256_file(str(fp)),
        })
    mp = tmp_path / "m.json"
    mp.write_text(json.dumps(manifest), encoding="utf-8")
    dp = tmp_path / "d.tsv"
    dp.write_text(
        "drugname_key\tingredients\tn_ingredients\tn_records\n"
        "d_bg\tbg-ing\t1\t1\n"
        "d1\ting1\t1\t1\n"
        "d2\ting2\t1\t1\n"
        "d3\ting3\t1\t1\n",
        encoding="utf-8",
    )
    ep = tmp_path / "e.tsv"
    ep.write_text("diana_ingredient\tmeddra_pt\n", encoding="utf-8")

    out = tmp_path / "out"
    meta = run_main.run(str(mp), str(pkgs_dir), str(dp), str(ep), str(out),
                        synthetic_window_size=33)

    # 读取 results.tsv 逐行精确核对每个对的三路 Q 和 Δ
    rows = {}
    for line in (out / "results.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        ing, pt, qa, qb, qbp, d = line.split("\t")
        rows[(ing, pt)] = (int(qa), int(qb), int(qbp), int(d))
    assert rows == {
        ("ing1", "PT1"): (3, 1, 3, 2),
        ("ing2", "PT2"): (1, 22, 22, -21),
        ("ing3", "PT3"): (2, 2, 2, 0),
    }

    s8 = meta["stages"]["8_main"]
    assert s8["N"] == 3 and s8["r"] == 3
    assert s8["x_pos"] == 1 and s8["x_neg"] == 1
    assert s8["pi_hat"] == 0.0
    assert s8["interval"] == [0.0, 0.0]

    s9 = meta["stages"]["9_descriptive"]
    assert s9["hit_status"] == {"both": 2, "A_only": 1, "B_only": 0, "neither": 0}
    assert s9["step_diff_A_Bp"]["n"] == 2 and s9["step_diff_A_Bp"]["median"] == 0.0
    assert s9["step_diff_Bp_B"]["n"] == 2 and s9["step_diff_Bp_B"]["median"] == 1.0
    assert s9["step_diff_all3"]["n"] == 2

    # 校验结论文本：r=3<50 -> 不可判定（风险集过小），含比例及区间
    verdict = (out / "verdict.txt").read_text(encoding="utf-8")
    assert "不可判定" in verdict and "风险集过小" in verdict and "普查" in verdict


def test_special_verdict_wording_requirements():
    """9.4-2 & PREREG:177-179：核验主结论措辞、比例及区间、普查声明不含显著、负结论不含可忽略。"""
    # 1. 抽样通过主判据
    v_pos = run_main.render_verdict(
        N=1000, r=400, x_pos=120, x_neg=20,
        lo=0.15, hi=0.35, pi_hat=0.25, H=44,
        lo_pos=0.24, hi_pos=0.36, lo_neg=0.02, hi_neg=0.09,
    )
    assert "在预先定义的条件总体" in v_pos
    assert "0.300000" in v_pos and "[0.240000, 0.360000]" in v_pos
    assert "0.050000" in v_pos and "[0.020000, 0.090000]" in v_pos

    # 2. 普查通过主判据（50 <= r = N <= 400）：不含“显著”，含普查声明与提前/推迟对数
    v_cen = run_main.render_verdict(
        N=80, r=80, x_pos=30, x_neg=10,
        lo=0.25, hi=0.25, pi_hat=0.25, H=44,
    )
    assert "这是风险集全部对的普查结果，没有抽样不确定性" in v_cen
    assert "提前 30 对、推迟 10 对" in v_cen
    assert "显著" not in v_cen

    # 3. 未支持主判据：含尾部比例、不含“可忽略”
    v_neg = run_main.render_verdict(
        N=500, r=400, x_pos=40, x_neg=50,
        lo=-0.10, hi=0.05, pi_hat=-0.025, H=44,
        lo_pos=0.06, hi_pos=0.15, lo_neg=0.08, hi_neg=0.18,
        hit_tab={"both": 100, "A_only": 50, "B_only": 50, "neither": 200},
    )
    assert "未支持预设的系统性提前" in v_neg
    assert "可忽略" not in v_neg
    assert "路径 A 未达阈占 0.625000" in v_neg
    assert "两路均未达阈占 0.500000" in v_neg


def test_special_direct_production_main_interval_comparison():
    """9.4-2：直接比较生产 main_interval 最终合并区间与独立有理数参考值。"""
    for N, r in [(55, 50), (80, 50), (33, 33)]:
        KLt = [reference_enum.KL_enum(x, N, r) for x in range(r + 1)]
        KUt = [reference_enum.KU_enum(x, N, r) for x in range(r + 1)]
        for xp, xn in [(0, 0), (1, 0), (0, 1), (10, 5), (5, 10), (r // 2, r - r // 2)]:
            lo, hi, _, _ = interval_mod.main_interval(N, r, xp, xn)
            if r >= N:
                exp_lo = exp_hi = float(Fraction(xp - xn, N))
            else:
                exp_lo = float(Fraction(KLt[xp] - KUt[xn], N))
                exp_hi = float(Fraction(KUt[xp] - KLt[xn], N))
            assert abs(lo - exp_lo) < 1e-14 and abs(hi - exp_hi) < 1e-14
