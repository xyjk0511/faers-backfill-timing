# -*- coding: utf-8 -*-
"""p03-faers 收尾返工第 2 次回归测试（对应 TASK_FINAL2.md 要修清单 1–4 条）。

严格按先红后绿（TDD）流程：先在现代码上确认全部 4 条复现失败（RED），再实施最小修复并验证转绿（GREEN）。
"""
import json
import os
import sys
import zipfile
from pathlib import Path

import pytest

ANALYSIS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROJECT_ROOT = os.path.dirname(ANALYSIS_DIR)
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import acceptance
import gate
import parse as parse_mod
import run_main
import sensitivity
import spec
from gate import GateError, authorize
from states import CaseStore
from trust_helpers import (
    DRUG_HDR,
    REAC_HDR,
    build_synthetic_real_trust_root,
)

FULL_DEMO_HDR = "primaryid$caseid$caseversion$event_dt$init_fda_dt$fda_dt$rept_dt"


def _write_rich(path, *, demo=(), drug=(), reac=()):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("SYNTHETIC_MARKER.txt", "synthetic\n")
        z.writestr(
            "ascii/demo.txt",
            FULL_DEMO_HDR + "\n" + "\n".join(demo) + ("\n" if demo else ""),
        )
        z.writestr(
            "ascii/drug.txt",
            DRUG_HDR + "\n" + "\n".join(drug) + ("\n" if drug else ""),
        )
        z.writestr(
            "ascii/reac.txt",
            REAC_HDR + "\n" + "\n".join(reac) + ("\n" if reac else ""),
        )


class _KnownMap(parse_mod.IngredientMap):
    def __init__(self, known):
        super().__init__(None)
        self._known = known

    def map_record(self, row, counters):
        k = parse_mod.normalize_drug_key(
            row.get("prod_ai") or row.get("drugname") or ""
        )
        return frozenset(self._known[k]) if k in self._known else None


# ---- 1. 敏感性第 8 项缺分析窗上界（W < first_a_g <= W + H） ----

def test_final2_1_sens8_excludes_maturity_first_public_and_keeps_window_end(tmp_path):
    """W=8、H=44（分析窗 g=9..52，成熟期 g=53..56）：
    - 10 个背景病例在第 9 包公开，3 个目标病例首次在第 53 包（成熟期）公开、首报日期属于第 5 包
      -> 应排除出窗内新入组队列，预期三路 Q=45、Δ=0；
    - 窗内对照：首次公开移至第 52 包（分析窗末包）-> 仍按窗内计入，A=44、B=1、Bp=44、Δ=43。"""
    assert spec.W == 8
    H = 44
    g_lock = spec.W + H + spec.M  # 56

    bg_d = [
        f"700{k}$700{k}$1$20141115$20141115$20141115$20141115"
        for k in range(1, 11)
    ]
    bg_dr = [f"700{k}$700{k}$1$PS$bg_{k}$" for k in range(1, 11)]
    bg_r = [f"700{k}$700{k}$BGPT_{k}$" for k in range(1, 11)]

    # 1a: 首次公开在第 53 包（成熟期），首报日期 20131115 属于第 5 包（2013Q4）
    m_dir = tmp_path / "maturity_53"
    m_dir.mkdir()
    p9_m = m_dir / "p9.zip"
    p53_m = m_dir / "p53.zip"
    p56_m = m_dir / "p56.zip"
    _write_rich(p9_m, demo=bg_d, drug=bg_dr, reac=bg_r)
    _write_rich(
        p53_m,
        demo=[
            f"{k}$80{k}$1$20131115$20131115$20251115$20251115"
            for k in (1, 2, 3)
        ],
        drug=[f"{k}$80{k}$1$PS$ing1$" for k in (1, 2, 3)],
        reac=[f"{k}$80{k}$PT1$" for k in (1, 2, 3)],
    )
    _write_rich(p56_m)

    grant_m = authorize(
        mode="synthetic",
        stage="full",
        allow_single_package_synthetic=True,
        bound_packages=[(9, str(p9_m)), (53, str(p53_m)), (56, str(p56_m))],
        fixture_only=True,
    )
    st_m = CaseStore(_KnownMap({"ing1": ["ing1"]}))
    for g, p in ((9, p9_m), (53, p53_m), (56, p56_m)):
        with zipfile.ZipFile(str(p)) as zf:
            st_m.ingest_package(g, zf, grant=grant_m)
    st_m.finalize(g_lock)

    res_m = sensitivity.run_sensitivity(
        "first_cross_case_cohort",
        st_m,
        list(st_m.caseids()),
        H=H,
        grant=grant_m,
        pairs=[("ing1", "PT1")],
    )
    pm = res_m["pairs"][("ing1", "PT1")]
    assert pm["A"] == 45
    assert pm["B"] == 45, f"成熟期（第 53 包）首次公开病例不应纳入窗内队列，实际: {pm}"
    assert pm["Bp"] == 45
    assert pm["delta"] == 0

    # 1b: 窗内对照——首次公开在第 52 包（W + H = 52，分析窗上界端点）
    w_dir = tmp_path / "window_52"
    w_dir.mkdir()
    p9_w = w_dir / "p9.zip"
    p52_w = w_dir / "p52.zip"
    p56_w = w_dir / "p56.zip"
    _write_rich(p9_w, demo=bg_d, drug=bg_dr, reac=bg_r)
    _write_rich(
        p52_w,
        demo=[
            f"{k}$80{k}$1$20131115$20131115$20250815$20250815"
            for k in (1, 2, 3)
        ],
        drug=[f"{k}$80{k}$1$PS$ing1$" for k in (1, 2, 3)],
        reac=[f"{k}$80{k}$PT1$" for k in (1, 2, 3)],
    )
    _write_rich(p56_w)

    grant_w = authorize(
        mode="synthetic",
        stage="full",
        allow_single_package_synthetic=True,
        bound_packages=[(9, str(p9_w)), (52, str(p52_w)), (56, str(p56_w))],
        fixture_only=True,
    )
    st_w = CaseStore(_KnownMap({"ing1": ["ing1"]}))
    for g, p in ((9, p9_w), (52, p52_w), (56, p56_w)):
        with zipfile.ZipFile(str(p)) as zf:
            st_w.ingest_package(g, zf, grant=grant_w)
    st_w.finalize(g_lock)

    res_w = sensitivity.run_sensitivity(
        "first_cross_case_cohort",
        st_w,
        list(st_w.caseids()),
        H=H,
        grant=grant_w,
        pairs=[("ing1", "PT1")],
    )
    pw = res_w["pairs"][("ing1", "PT1")]
    assert pw["A"] == 44
    assert pw["B"] == 1
    assert pw["Bp"] == 44
    assert pw["delta"] == 43


# ---- 2. 敏感性上下文可登记另一个 H（必须拒绝并抛 GATE_SPEC_OVERRIDE_FORBIDDEN） ----

def test_final2_2_pipeline_sensitivity_context_rejects_overridden_h(tmp_path):
    """合法敏感性凭据、同一批 56 个合成 ZIP 解析的病例库、相同目标对，登记 H=20（正式 H=44）
    -> 必须抛出 GATE_SPEC_OVERRIDE_FORBIDDEN；外部自行登记其他对象同样拒绝；主管道正式 H=44 正常运行。"""
    env = build_synthetic_real_trust_root(tmp_path / "f2_ctx")

    # 正向基线：主管道以正式 H=44 正常完成运行与提交
    out_ok = tmp_path / "out_f2_ok"
    meta_ok = run_main.run(
        str(env["manifest_path"]),
        str(env["pkgs_dir"]),
        str(env["dict_path"]),
        str(env["excl_path"]),
        str(out_ok),
        real_ok=True,
        stage="full",
        **env["trust_kwargs"],
    )
    assert (out_ok / "COMMIT.json").is_file()
    assert meta_ok["stages"]["1_manifest"]["H"] == 44

    # 构造触发输入：从同一批 56 个合成 ZIP 正常解析的病例库 + 合法 sensitivity 凭据 + 相同目标对
    ingest_grant = authorize(
        mode="real",
        stage="ingest",
        manifest_path=str(env["manifest_path"]),
        packages_dir=str(env["pkgs_dir"]),
        dictionary_path=str(env["dict_path"]),
        exclusion_path=str(env["excl_path"]),
        **env["trust_kwargs"],
    )
    real_sens_grant = authorize(
        mode="real",
        stage="sensitivity",
        manifest_path=str(env["manifest_path"]),
        packages_dir=str(env["pkgs_dir"]),
        dictionary_path=str(env["dict_path"]),
        exclusion_path=str(env["excl_path"]),
        **env["trust_kwargs"],
    )
    man = json.loads(env["manifest_path"].read_text(encoding="utf-8"))
    pkg_rows = run_main.verify_manifest(
        man, str(env["pkgs_dir"]), grant=ingest_grant
    )
    imap = parse_mod.IngredientMap(str(env["dict_path"]), grant=ingest_grant)
    store = CaseStore(imap)
    for m, fp, _sha in pkg_rows:
        with zipfile.ZipFile(fp) as zf:
            store.ingest_package(m["g"], zf, grant=ingest_grant)
    store.finalize(len(pkg_rows))
    cids = list(store.caseids())
    same_sample = [("syn-ing-001", "SYN-PT-001")]

    # 触发输入：登记 H=20（正式规格 H=44）-> 必须在登记时抛 GATE_SPEC_OVERRIDE_FORBIDDEN
    with pytest.raises(GateError) as exc_h20:
        with sensitivity.pipeline_sensitivity_context(
            real_sens_grant, store, cids, same_sample, H=20
        ):
            sensitivity.run_all_for_pipeline(
                store, cids, same_sample, H=20, grant=real_sens_grant
            )
    assert exc_h20.value.code == "GATE_SPEC_OVERRIDE_FORBIDDEN"

    # 变体核对：传入非主管道病例库或篡改样本对（即使 H=44）同样抛 GATE_SPEC_OVERRIDE_FORBIDDEN
    empty_store = CaseStore(parse_mod.IngredientMap())
    empty_store.finalize(56)
    with pytest.raises(GateError) as exc_bad_store:
        with sensitivity.pipeline_sensitivity_context(
            real_sens_grant, empty_store, [], same_sample, H=44
        ):
            pass
    assert exc_bad_store.value.code == "GATE_SPEC_OVERRIDE_FORBIDDEN"

    with pytest.raises(GateError) as exc_bad_sample:
        with sensitivity.pipeline_sensitivity_context(
            real_sens_grant, store, cids, [("other-ing", "OTHER-PT")], H=44
        ):
            pass
    assert exc_bad_sample.value.code == "GATE_SPEC_OVERRIDE_FORBIDDEN"


# ---- 3. 阻塞摘要漏项（real_mode_blocked_items / pending_author_decisions 与 blocked_items 一致） ----

def test_final2_3_blocked_summary_matches_blocked_items(tmp_path):
    """保留 release.template.json 全部待决定项时，run_meta.json 与 sensitivity.json 中的
    blocked_items、real_mode_blocked_items、pending_author_decisions 必须完全一致，均只列出第 5 项（RxNorm）。"""
    tpl_path = Path(PROJECT_ROOT) / "work" / "candidate" / "release.template.json"
    tpl = json.loads(tpl_path.read_text(encoding="utf-8"))

    env = build_synthetic_real_trust_root(
        tmp_path / "f3_blk",
        approved_stages=tpl["approved_stages"],
        pending_author_decisions=tpl["pending_author_decisions"],
    )
    out = tmp_path / "out_f3_blk"
    run_main.run(
        str(env["manifest_path"]),
        str(env["pkgs_dir"]),
        str(env["dict_path"]),
        str(env["excl_path"]),
        str(out),
        real_ok=True,
        stage="full",
        **env["trust_kwargs"],
    )
    meta = json.loads((out / "run_meta.json").read_text(encoding="utf-8"))
    sens_json = json.loads((out / "sensitivity.json").read_text(encoding="utf-8"))

    # 2026-11-26 作者决定：敏感性第 2、3、7 项已解决（release.template.json
    # sensitivity_2_3_7 resolved），完整运行只阻塞 RxNorm（第 5 项）。
    expected_blocked = sorted([
        "rxnorm_dictionary",
    ])

    # sensitivity.json 核对
    assert sens_json["blocked_items"] == expected_blocked
    assert sens_json["summary"]["real_mode_blocked_items"] == expected_blocked
    assert sens_json["summary"]["pending_author_decisions"] == expected_blocked

    # run_meta.json 核对
    sens_meta = meta["stages"]["9_descriptive"]["sensitivity"]
    assert sens_meta["blocked_items"] == expected_blocked
    assert sens_meta["real_mode_blocked_items"] == expected_blocked
    assert sens_meta["pending_author_decisions"] == expected_blocked


# ---- 4. 候选必需测试清单与实际收集测试集合精确相等 ----

def test_final2_4_candidate_required_tests_matches_collected(tmp_path):
    """work/candidate/required_tests.txt 必须与 acceptance 正式入口实际收集的测试集合及 AST 摘要精确相等。"""
    cand_path = Path(PROJECT_ROOT) / "work" / "candidate" / "required_tests.txt"
    assert cand_path.is_file()

    collected_path = tmp_path / "collected_required_tests.txt"
    collected_nids = acceptance.write_candidate_required_tests(
        os.path.join(ANALYSIS_DIR, "tests"),
        ANALYSIS_DIR,
        str(collected_path),
    )

    cand_nids, cand_ast_map, _cand_sha = gate.load_required_tests_with_ast(
        str(cand_path)
    )
    coll_nids, coll_ast_map, _coll_sha = gate.load_required_tests_with_ast(
        str(collected_path)
    )

    assert cand_nids == coll_nids, {
        "missing_in_candidate": sorted(set(coll_nids) - set(cand_nids)),
        "extra_in_candidate": sorted(set(cand_nids) - set(coll_nids)),
    }
    assert len(cand_nids) == len(collected_nids)
    assert cand_ast_map == coll_ast_map
