"""PREREG.md 九项敏感性分析的手算小例子验证测试（全部纯合成数据）。"""
import zipfile

import pytest

import parse as parse_mod
import sensitivity
from gate import GateError, authorize
from states import CaseStore
from trust_helpers import write_min_zip

FULL_DEMO_HDR = "primaryid$caseid$caseversion$event_dt$init_fda_dt$fda_dt$rept_dt"


class _SimpleMap(parse_mod.IngredientMap):
    def __init__(self):
        super().__init__(None)

    def map_record(self, row, counters):
        k = (row.get("prod_ai") or "").strip() or (row.get("drugname") or "").strip()
        return frozenset({k}) if k else None


def _write_rich_zip(path, *, demo_rows=(), drug_rows=(), reac_rows=(),
                    outc_rows=(), deleted=()):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("SYNTHETIC_MARKER.txt", "synthetic\n")
        z.writestr("ascii/demo.txt", FULL_DEMO_HDR + "\n" +
                   "\n".join(demo_rows) + ("\n" if demo_rows else ""))
        z.writestr("ascii/drug.txt",
                   "primaryid$caseid$drug_seq$role_cod$drugname$prod_ai\n" +
                   "\n".join(drug_rows) + ("\n" if drug_rows else ""))
        z.writestr("ascii/reac.txt", "primaryid$caseid$pt\n" +
                   "\n".join(reac_rows) + ("\n" if reac_rows else ""))
        if outc_rows:
            z.writestr("ascii/outc.txt", "primaryid$caseid$outc_cod\n" +
                       "\n".join(outc_rows) + "\n")
        if deleted:
            z.writestr("deleted/DELETE.txt", "caseid\n" + "\n".join(deleted) + "\n")


def _ingest_rich(pkgs):
    grant = authorize(
        mode="synthetic", stage="full",
        allow_single_package_synthetic=True,
        bound_packages=[(g, str(p)) for g, p in pkgs],
        fixture_only=True,
    )
    st = CaseStore(_SimpleMap())
    for g, p in pkgs:
        with zipfile.ZipFile(str(p)) as zf:
            st.ingest_package(g, zf, grant=grant)
    st.finalize(max(g for g, _ in pkgs))
    return st, grant


def _bg_cases(n=10, g=1):
    demo, drug, reac = [], [], []
    for k in range(1, n + 1):
        demo.append(f"500{g:02d}{k:02d}$500{g:02d}{k:02d}$1$20121115$20121115$20121115$20121115")
        drug.append(f"500{g:02d}{k:02d}$500{g:02d}{k:02d}$1$PS$bg_{k}$")
        reac.append(f"500{g:02d}{k:02d}$500{g:02d}{k:02d}$BGPT_{k}")
    return demo, drug, reac


def test_sens1_role_ps_ss_only(tmp_path):
    """敏感性 1：仅 PS+SS 角色。3 例中 2 例 PS、1 例 C -> 全部角色 a=3 达阈，仅 PS+SS a=2 不达阈。"""
    p1 = tmp_path / "p1.zip"
    p9 = tmp_path / "p9.zip"
    p12 = tmp_path / "p12.zip"
    d1, dr1, r1 = _bg_cases(10, 1)
    _write_rich_zip(p1, demo_rows=d1, drug_rows=dr1, reac_rows=r1)
    _write_rich_zip(
        p9,
        demo_rows=[
            "1$101$1$20141115$20141115$20141115$20141115",
            "2$102$1$20141115$20141115$20141115$20141115",
            "3$103$1$20141115$20141115$20141115$20141115",
        ],
        drug_rows=[
            "1$101$1$PS$ing1$",
            "2$102$1$SS$ing1$",
            "3$103$1$C$ing1$",   # 合并用药 C，不属于 PS+SS
        ],
        reac_rows=["1$101$PT1", "2$102$PT1", "3$103$PT1"],
    )
    _write_rich_zip(p12)
    st, grant = _ingest_rich([(1, p1), (9, p9), (12, p12)])
    res = sensitivity.run_sensitivity(
        "role_PS_SS_only", st, list(st.caseids()), H=4,
        grant=grant, pairs=[("ing1", "PT1")],
    )
    # 仅 PS+SS 时只有 2 例 -> 未达阈 Q=H+1=5
    assert res["pairs"][("ing1", "PT1")]["A"] == 5
    assert res["pairs"][("ing1", "PT1")]["B"] == 5


def test_sens2_alternative_thresholds_and_consecutive_2q(tmp_path):
    """敏感性 2：手算 ROR 95%CI 下限、PRR>=2、IC025>0 与连续两季确认（区分首次越线与首次确认）。"""
    # 手算验证单格函数：a=10, b=2, c=2, d=100 -> ROR=250, PRR=42.5, IC>0 全达阈
    strong = {"a": 10, "b": 2, "c": 2, "d": 100}
    weak = {"a": 3, "b": 10, "c": 10, "d": 20}   # ROR=0.6, PRR<2, IC<0 全不达阈
    assert sensitivity.ror_ci95_lower_gt1(strong) is True
    assert sensitivity.prr_ge2(strong) is True
    assert sensitivity.ic025_gt0(strong) is True
    assert sensitivity.ror_ci95_lower_gt1(weak) is False
    assert sensitivity.prr_ge2(weak) is False
    assert sensitivity.ic025_gt0(weak) is False

    # 连续两季确认：g=9 (t=1) 达阈、g=10 (t=2) 删去 1 例降到 a=2 失阈、g=11 (t=3) 恢复、g=12 (t=4) 保持
    # 手算：首次越线 Q_cross=1；首次连续两季确认 Q_confirm=4（t=3,4 连续两步达阈）！
    p1 = tmp_path / "p1.zip"
    p9 = tmp_path / "p9.zip"
    p10 = tmp_path / "p10.zip"
    p11 = tmp_path / "p11.zip"
    p12 = tmp_path / "p12.zip"
    d1, dr1, r1 = _bg_cases(10, 1)
    _write_rich_zip(p1, demo_rows=d1, drug_rows=dr1, reac_rows=r1)
    _write_rich_zip(
        p9,
        demo_rows=[f"{k}$10{k}$1$20141115$20141115$20141115$20141115" for k in (1, 2, 3)],
        drug_rows=[f"{k}$10{k}$1$PS$ing1$" for k in (1, 2, 3)],
        reac_rows=[f"{k}$10{k}$PT1" for k in (1, 2, 3)],
    )
    _write_rich_zip(p10, deleted=["103"])   # t=2 降到 a=2，打断连续性
    _write_rich_zip(
        p11,
        demo_rows=["4$104$1$20150515$20150515$20150515$20150515"],
        drug_rows=["4$104$1$PS$ing1$"],
        reac_rows=["4$104$PT1"],
    )
    _write_rich_zip(p12)
    st, grant = _ingest_rich([(1, p1), (9, p9), (10, p10), (11, p11), (12, p12)])
    res = sensitivity.run_sensitivity(
        "threshold_ROR_CI_PRR_IC025_consecutive", st, list(st.caseids()), H=4,
        grant=grant, pairs=[("ing1", "PT1")],
    )
    assert res["consecutive_2q_first_cross"]["pairs"][("ing1", "PT1")]["A"] == 1
    assert res["consecutive_2q_first_confirm"]["pairs"][("ing1", "PT1")]["A"] == 4


def test_sens3_date_event_dt_and_rept_dt(tmp_path):
    """敏感性 3：event_dt 落在 g=9 (t=1)，init_fda_dt 与 rept_dt 落在 g=11 (t=3)。
    手算：按 event_dt 计龄 Q_B=1 (Δ=+2)；按 rept_dt 计龄 Q_B=3 (Δ=0)。"""
    p1 = tmp_path / "p1.zip"
    p11 = tmp_path / "p11.zip"
    p12 = tmp_path / "p12.zip"
    d1, dr1, r1 = _bg_cases(10, 1)
    _write_rich_zip(p1, demo_rows=d1, drug_rows=dr1, reac_rows=r1)
    _write_rich_zip(
        p11,
        demo_rows=[f"{k}$10{k}$1$20141115$20150515$20150515$20150515" for k in (1, 2, 3)],
        drug_rows=[f"{k}$10{k}$1$PS$ing1$" for k in (1, 2, 3)],
        reac_rows=[f"{k}$10{k}$PT1" for k in (1, 2, 3)],
    )
    _write_rich_zip(p12)
    st, grant = _ingest_rich([(1, p1), (11, p11), (12, p12)])
    r_ev = sensitivity.run_sensitivity(
        "date_event_dt_rept_dt", st, list(st.caseids()), H=4,
        grant=grant, pairs=[("ing1", "PT1")], date_field="event_dt",
    )
    r_rp = sensitivity.run_sensitivity(
        "date_event_dt_rept_dt", st, list(st.caseids()), H=4,
        grant=grant, pairs=[("ing1", "PT1")], date_field="rept_dt",
    )
    assert r_ev["pairs"][("ing1", "PT1")]["B"] == 1 and r_ev["pairs"][("ing1", "PT1")]["delta"] == 2
    assert r_rp["pairs"][("ing1", "PT1")]["B"] == 3 and r_rp["pairs"][("ing1", "PT1")]["delta"] == 0


def test_sens4_drop_version_ge10(tmp_path):
    """敏感性 4：剔除 version>=10 病例。3 例中有 1 例 version=10 -> 剔除后仅剩 2 例不达阈。"""
    p1 = tmp_path / "p1.zip"
    p9 = tmp_path / "p9.zip"
    p12 = tmp_path / "p12.zip"
    d1, dr1, r1 = _bg_cases(10, 1)
    _write_rich_zip(p1, demo_rows=d1, drug_rows=dr1, reac_rows=r1)
    _write_rich_zip(
        p9,
        demo_rows=[
            "1$101$1$20141115$20141115$20141115$20141115",
            "2$102$9$20141115$20141115$20141115$20141115",
            "3$103$10$20141115$20141115$20141115$20141115",
        ],
        drug_rows=["1$101$1$PS$ing1$", "2$102$1$PS$ing1$", "3$103$1$PS$ing1$"],
        reac_rows=["1$101$PT1", "2$102$PT1", "3$103$PT1"],
    )
    _write_rich_zip(p12)
    st, grant = _ingest_rich([(1, p1), (9, p9), (12, p12)])
    res = sensitivity.run_sensitivity(
        "drop_version_ge10", st, list(st.caseids()), H=4,
        grant=grant, pairs=[("ing1", "PT1")],
    )
    assert res["pairs"][("ing1", "PT1")]["A"] == 5 and res["pairs"][("ing1", "PT1")]["B"] == 5


def test_sens5_rxnorm_synthetic_and_real_mode_blocked(tmp_path):
    """敏感性 5：RxNorm 替代词典合并两个子成分后达阈；真实模式因待作者提供冻结词典而拒绝。"""
    p1 = tmp_path / "p1.zip"
    p9 = tmp_path / "p9.zip"
    p12 = tmp_path / "p12.zip"
    d1, dr1, r1 = _bg_cases(10, 1)
    _write_rich_zip(p1, demo_rows=d1, drug_rows=dr1, reac_rows=r1)
    _write_rich_zip(
        p9,
        demo_rows=[f"{k}$10{k}$1$20141115$20141115$20141115$20141115" for k in (1, 2, 3)],
        drug_rows=["1$101$1$PS$salt_a$", "2$102$1$PS$salt_a$", "3$103$1$PS$salt_b$"],
        reac_rows=["1$101$PT1", "2$102$PT1", "3$103$PT1"],
    )
    _write_rich_zip(p12)
    st, grant = _ingest_rich([(1, p1), (9, p9), (12, p12)])
    # 合并 salt_a 和 salt_b 到 rx_base -> a=3 在 t=1 达阈
    res = sensitivity.run_sensitivity(
        "rxnorm_dictionary", st, list(st.caseids()), H=4,
        grant=grant, pairs=[("rx_base", "PT1")],
        ingredient_remap={"salt_a": ["rx_base"], "salt_b": ["rx_base"]},
    )
    assert res["pairs"][("rx_base", "PT1")]["A"] == 1
    assert res["pairs"][("rx_base", "PT1")]["B"] == 1

    # 真实模式凭据调用 rxnorm_dictionary -> 必须因待作者提供冻结词典而被拒绝
    from trust_helpers import build_synthetic_real_trust_root
    env = build_synthetic_real_trust_root(
        tmp_path / "rx_real",
        approved_stages=["ingest", "frame", "risk_set", "sample", "estimate",
                         "descriptive", "sensitivity", "full"],
    )
    real_grant = authorize(
        mode="real", stage="sensitivity",
        manifest_path=str(env["manifest_path"]),
        packages_dir=str(env["pkgs_dir"]),
        dictionary_path=str(env["dict_path"]),
        exclusion_path=str(env["excl_path"]),
        **env["trust_kwargs"],
    )
    with pytest.raises(GateError) as e_rx:
        sensitivity.run_sensitivity(
            "rxnorm_dictionary", st, list(st.caseids()), H=4,
            grant=real_grant, pairs=[("rx_base", "PT1")],
            ingredient_remap={"salt_a": ["rx_base"]},
        )
    assert e_rx.value.code == "GATE_PENDING_DECISION_BLOCKED"


def test_sens6_deletion_alternative_rules(tmp_path):
    """敏感性 6：g=9 3例，g=10 删除 1 例，g=11 该例重现。
    手算：全程保留 -> A/B 均在 t=1 达阈；追溯剔除 -> 删去曾被删病例剩 2 例 -> A/B 均不达阈 (Q=5)。"""
    p1 = tmp_path / "p1.zip"
    p9 = tmp_path / "p9.zip"
    p10 = tmp_path / "p10.zip"
    p11 = tmp_path / "p11.zip"
    p12 = tmp_path / "p12.zip"
    d1, dr1, r1 = _bg_cases(10, 1)
    _write_rich_zip(p1, demo_rows=d1, drug_rows=dr1, reac_rows=r1)
    _write_rich_zip(
        p9,
        demo_rows=[f"{k}$10{k}$1$20141115$20141115$20141115$20141115" for k in (1, 2, 3)],
        drug_rows=[f"{k}$10{k}$1$PS$ing1$" for k in (1, 2, 3)],
        reac_rows=[f"{k}$10{k}$PT1" for k in (1, 2, 3)],
    )
    _write_rich_zip(p10, deleted=["103"])
    _write_rich_zip(
        p11,
        demo_rows=["31$103$2$20141115$20141115$20150515$20150515"],
        drug_rows=["31$103$1$PS$ing1$"],
        reac_rows=["31$103$PT1"],
    )
    _write_rich_zip(p12)
    st, grant = _ingest_rich([(1, p1), (9, p9), (10, p10), (11, p11), (12, p12)])
    res = sensitivity.run_sensitivity(
        "deletion_alternative_rules", st, list(st.caseids()), H=4,
        grant=grant, pairs=[("ing1", "PT1")],
    )
    assert res["retain_all"]["pairs"][("ing1", "PT1")]["A"] == 1
    assert res["retain_all"]["pairs"][("ing1", "PT1")]["B"] == 1
    assert res["retroactive_drop"]["pairs"][("ing1", "PT1")]["A"] == 5
    assert res["retroactive_drop"]["pairs"][("ing1", "PT1")]["B"] == 5


def test_sens7_report_before_first_cross_subset(tmp_path):
    """敏感性 7：对 1 在 g=5 有 1 例先行报告、g=10 凑齐 3 例达阈 -> 入子集；
    对 2 在 g=10 一次性出现 3 例、此前 0 例 -> 不入子集。"""
    p1 = tmp_path / "p1.zip"
    p5 = tmp_path / "p5.zip"
    p10 = tmp_path / "p10.zip"
    p12 = tmp_path / "p12.zip"
    d1, dr1, r1 = _bg_cases(10, 1)
    _write_rich_zip(p1, demo_rows=d1, drug_rows=dr1, reac_rows=r1)
    _write_rich_zip(
        p5,
        demo_rows=["1$101$1$20131115$20131115$20131115$20131115"],
        drug_rows=["1$101$1$PS$ing1$"],
        reac_rows=["1$101$PT1"],
    )
    _write_rich_zip(
        p10,
        demo_rows=[
            "2$102$1$20150215$20150215$20150215$20150215",
            "3$103$1$20150215$20150215$20150215$20150215",
            "11$201$1$20150215$20150215$20150215$20150215",
            "12$202$1$20150215$20150215$20150215$20150215",
            "13$203$1$20150215$20150215$20150215$20150215",
        ],
        drug_rows=[
            "2$102$1$PS$ing1$", "3$103$1$PS$ing1$",
            "11$201$1$PS$ing2$", "12$202$1$PS$ing2$", "13$203$1$PS$ing2$",
        ],
        reac_rows=[
            "2$102$PT1", "3$103$PT1",
            "11$201$PT2", "12$202$PT2", "13$203$PT2",
        ],
    )
    _write_rich_zip(p12)
    st, grant = _ingest_rich([(1, p1), (5, p5), (10, p10), (12, p12)])
    res = sensitivity.run_sensitivity(
        "report_before_first_cross_subset", st, list(st.caseids()), H=4,
        grant=grant, pairs=[("ing1", "PT1"), ("ing2", "PT2")],
    )
    assert list(res["pairs"].keys()) == [("ing1", "PT1")]
    assert res["r"] == 1


def test_sens8_first_cross_case_cohort(tmp_path):
    """敏感性 8：观察窗内病例队列排除预热期旧存量病例。
    对 1 有 1 例来自 g=5（预热存量）+ 2 例来自 g=9 -> 排除旧存量后分析窗仅 2 例不达阈；
    对 2 全部 3 例来自 g=9（含 10 例 g=9 背景提供 d）-> 分析窗队列仍在 t=1 达阈。"""
    p5 = tmp_path / "p5.zip"
    p9 = tmp_path / "p9.zip"
    p12 = tmp_path / "p12.zip"
    _write_rich_zip(
        p5,
        demo_rows=["1$101$1$20131115$20131115$20131115$20131115"],
        drug_rows=["1$101$1$PS$ing1$"],
        reac_rows=["1$101$PT1"],
    )
    bg_d, bg_dr, bg_r = [], [], []
    for k in range(1, 11):
        bg_d.append(f"600{k}$600{k}$1$20141115$20141115$20141115$20141115")
        bg_dr.append(f"600{k}$600{k}$1$PS$bg_{k}$")
        bg_r.append(f"600{k}$600{k}$BGPT_{k}")
    _write_rich_zip(
        p9,
        demo_rows=bg_d + [
            "2$102$1$20141115$20141115$20141115$20141115",
            "3$103$1$20141115$20141115$20141115$20141115",
            "11$201$1$20141115$20141115$20141115$20141115",
            "12$202$1$20141115$20141115$20141115$20141115",
            "13$203$1$20141115$20141115$20141115$20141115",
        ],
        drug_rows=bg_dr + [
            "2$102$1$PS$ing1$", "3$103$1$PS$ing1$",
            "11$201$1$PS$ing2$", "12$202$1$PS$ing2$", "13$203$1$PS$ing2$",
        ],
        reac_rows=bg_r + [
            "2$102$PT1", "3$103$PT1",
            "11$201$PT2", "12$202$PT2", "13$203$PT2",
        ],
    )
    _write_rich_zip(p12)
    st, grant = _ingest_rich([(5, p5), (9, p9), (12, p12)])
    res = sensitivity.run_sensitivity(
        "first_cross_case_cohort", st, list(st.caseids()), H=4,
        grant=grant, pairs=[("ing1", "PT1"), ("ing2", "PT2")],
    )
    assert res["pairs"][("ing1", "PT1")]["A"] == 5   # 仅剩 2 例，未达阈
    assert res["pairs"][("ing2", "PT2")]["A"] == 1   # 3 例均为分析窗新例，达阈


def test_sens9_outcome_outc_de_vs_pt_death(tmp_path):
    """敏感性 9：区分病例级 OUTC='DE' 与反应 PT='DEATH'。
    3 例有 OUTC='DE' 但 PT='HEADACHE' -> outc_DE 达阈 (Q=1)，pt_DEATH 未达阈 (Q=5)！"""
    p1 = tmp_path / "p1.zip"
    p9 = tmp_path / "p9.zip"
    p12 = tmp_path / "p12.zip"
    d1, dr1, r1 = _bg_cases(10, 1)
    _write_rich_zip(p1, demo_rows=d1, drug_rows=dr1, reac_rows=r1)
    _write_rich_zip(
        p9,
        demo_rows=[f"{k}$10{k}$1$20141115$20141115$20141115$20141115" for k in (1, 2, 3)],
        drug_rows=[f"{k}$10{k}$1$PS$ing1$" for k in (1, 2, 3)],
        reac_rows=[f"{k}$10{k}$HEADACHE" for k in (1, 2, 3)],
        outc_rows=[f"{k}$10{k}$DE" for k in (1, 2, 3)],
    )
    _write_rich_zip(p12)
    st, grant = _ingest_rich([(1, p1), (9, p9), (12, p12)])
    res = sensitivity.run_sensitivity(
        "outcome_outc_vs_pt", st, list(st.caseids()), H=4,
        grant=grant, ingredients=["ing1"],
    )
    assert res["outc_DE"]["pairs"][("ing1", "OUTC:DE")]["A"] == 1
    assert res["pt_DEATH"]["pairs"][("ing1", "DEATH")]["A"] == 5
    assert res["case_overlap_at_lock"] == {"only_outc_DE": 3, "only_pt_DEATH": 0, "both": 0}
