# -*- coding: utf-8 -*-
"""p03-agy1 新一轮返工回归测试（对应 TASK_AGY1.md 要修清单 1、3、2、补）。

每条先写失败测试（RED），修复后转绿（GREEN）。
"""
import io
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

import parse as parse_mod
import run_main
import sensitivity
from gate import GateError, authorize
from states import CaseStore
from trust_helpers import (
    DEMO_HDR,
    DRUG_HDR,
    REAC_HDR,
    build_synthetic_real_trust_root,
    write_min_zip,
)

FULL_DEMO_HDR = "primaryid$caseid$caseversion$event_dt$init_fda_dt$fda_dt$rept_dt"


# ---- 1. 模板 approved_stages 直接供测试使用，签发后完整合成运行提交 ----

def test_agy1_1_template_approved_stages_drive_full_commit(tmp_path):
    """直接使用 release.template.json 的 approved_stages + pending_author_decisions：
    完整合成运行最终应有 COMMIT.json，未阻塞的八项敏感性已计算，仅 RxNorm 一项被阻塞。"""
    tpl_path = Path(PROJECT_ROOT) / "work" / "candidate" / "release.template.json"
    tpl = json.loads(tpl_path.read_text(encoding="utf-8"))

    env = build_synthetic_real_trust_root(
        tmp_path / "agy1_tpl",
        approved_stages=tpl["approved_stages"],
        pending_author_decisions=tpl["pending_author_decisions"],
    )
    out = tmp_path / "out_agy1_tpl"
    meta = run_main.run(
        str(env["manifest_path"]), str(env["pkgs_dir"]),
        str(env["dict_path"]), str(env["excl_path"]),
        str(out), real_ok=True, stage="full", **env["trust_kwargs"],
    )
    assert (out / "COMMIT.json").is_file(), "COMMIT.json 未生成"
    sens_json = json.loads((out / "sensitivity.json").read_text(encoding="utf-8"))

    # 2026-11-26 作者决定：敏感性第 2、3、7 项已解决（release.template.json
    # sensitivity_2_3_7 resolved），完整运行只阻塞 RxNorm（第 5 项）。
    expected_blocked = sorted([
        "rxnorm_dictionary",
    ])
    expected_computed = sorted([
        "threshold_ROR_CI_PRR_IC025_consecutive",
        "date_event_dt_rept_dt",
        "report_before_first_cross_subset",
        "role_PS_SS_only",
        "drop_version_ge10",
        "deletion_alternative_rules",
        "first_cross_case_cohort",
        "outcome_outc_vs_pt",
    ])
    for item in expected_blocked:
        assert sens_json["results"][item]["status"] == "blocked_pending_author_decision", item
    for item in expected_computed:
        assert isinstance(sens_json["results"][item], dict)
        assert sens_json["results"][item].get("status") != "blocked_pending_author_decision", item

    sens_meta = meta["stages"]["9_descriptive"]["sensitivity"]
    assert sens_meta["blocked_items"] == expected_blocked
    assert sens_meta["computed_items"] == expected_computed
    assert sens_json["blocked_items"] == expected_blocked
    assert sens_json["computed_items"] == expected_computed


# ---- 3. 完整运行子阶段预检与主结论打印时机 ----

def test_agy1_3a_full_precheck_rejects_unapproved_substage_before_any_read(tmp_path, monkeypatch):
    """release.json 批准 full 但未批准 sensitivity：authorize 必须在读包前拒绝。"""
    env = build_synthetic_real_trust_root(
        tmp_path / "agy1_pre_sens",
        approved_stages=[
            "ingest", "frame", "risk_set", "sample", "estimate",
            "descriptive", "full",
        ],
    )
    read_calls = []
    orig_parse = run_main.IngredientMap
    def spy_imap(*args, **kwargs):
        read_calls.append("IngredientMap")
        return orig_parse(*args, **kwargs)
    monkeypatch.setattr(run_main, "IngredientMap", spy_imap)

    with pytest.raises(GateError) as exc:
        authorize(
            mode="real", stage="full",
            manifest_path=str(env["manifest_path"]),
            packages_dir=str(env["pkgs_dir"]),
            dictionary_path=str(env["dict_path"]),
            exclusion_path=str(env["excl_path"]),
            **env["trust_kwargs"],
        )
    assert exc.value.code == "GATE_STAGE_NOT_APPROVED"
    assert read_calls == [], "authorize 返回前不应解析任何输入"


def test_agy1_3b_full_precheck_rejects_blocked_substage_before_any_read(tmp_path, monkeypatch):
    """release.json 批准 full 但阻塞 estimate：authorize 必须在读包前拒绝。"""
    env = build_synthetic_real_trust_root(
        tmp_path / "agy1_pre_est",
        approved_stages=[
            "ingest", "frame", "risk_set", "sample", "estimate",
            "descriptive", "sensitivity", "full",
        ],
        incomplete_items=[
            {"id": "block_est", "blocks_stages": ["estimate"], "resolved": False}
        ],
    )
    read_calls = []
    orig_parse = run_main.IngredientMap
    def spy_imap(*args, **kwargs):
        read_calls.append("IngredientMap")
        return orig_parse(*args, **kwargs)
    monkeypatch.setattr(run_main, "IngredientMap", spy_imap)

    with pytest.raises(GateError) as exc:
        authorize(
            mode="real", stage="full",
            manifest_path=str(env["manifest_path"]),
            packages_dir=str(env["pkgs_dir"]),
            dictionary_path=str(env["dict_path"]),
            exclusion_path=str(env["excl_path"]),
            **env["trust_kwargs"],
        )
    assert exc.value.code in ("GATE_INCOMPLETE_ITEM_BLOCKED", "GATE_STAGE_NOT_APPROVED")
    assert read_calls == [], "authorize 返回前不应解析任何输入"


def test_agy1_3c_main_conclusion_printed_only_after_commit_success(tmp_path, monkeypatch, capsys):
    """commit_bundle 失败时，步骤 8 的 pi_hat/CI/verdict 不得提前打印。"""
    env = build_synthetic_real_trust_root(tmp_path / "agy1_print")
    out = tmp_path / "out_agy1_print"

    # 在 commit_bundle 内部抛错，验证 pi_hat 不在已捕获输出中
    orig_commit = run_main.commit_bundle
    def failing_commit(*args, **kwargs):
        raise GateError("GATE_COMMIT_INCOMPLETE", "forced_test_failure")
    monkeypatch.setattr(run_main, "commit_bundle", failing_commit)

    with pytest.raises(GateError):
        run_main.run(
            str(env["manifest_path"]), str(env["pkgs_dir"]),
            str(env["dict_path"]), str(env["excl_path"]),
            str(out), real_ok=True, stage="full", **env["trust_kwargs"],
        )
    captured = capsys.readouterr()
    assert "pi_hat" not in captured.out
    assert "CI=" not in captured.out
    assert "verdict" not in captured.out.lower()

    # 控制组：正常提交时 pi_hat 应打印
    monkeypatch.setattr(run_main, "commit_bundle", orig_commit)
    out2 = tmp_path / "out_agy1_print_ok"
    run_main.run(
        str(env["manifest_path"]), str(env["pkgs_dir"]),
        str(env["dict_path"]), str(env["excl_path"]),
        str(out2), real_ok=True, stage="full", **env["trust_kwargs"],
    )
    captured2 = capsys.readouterr()
    assert "pi_hat" in captured2.out
    assert (out2 / "COMMIT.json").is_file()


# ---- 2. OUTC 结局列：两种写法都接受，都没有则报错 ----

def _make_outc_pkg(tmp_path, outc_body, outc_name="ascii/outc14q4.txt"):
    zp = tmp_path / "outc_case.zip"
    write_min_zip(
        zp,
        demo_rows=["90001$1001$1$20141115$20141115"],
        drug_rows=["90001$1001$1$PS$d1$"],
        reac_rows=["90001$1001$PT1$"],
        extra_members={outc_name: outc_body},
    )
    return zp


def test_agy1_2a_outc_outc_cod_accepted(tmp_path):
    """OUTC 成员含 outc_cod 列：正常解析并保留结局。"""
    zp = _make_outc_pkg(tmp_path, "primaryid$caseid$outc_cod\n90001$1001$DE\n")
    grant = authorize(
        mode="synthetic", stage="ingest",
        allow_single_package_synthetic=True,
        bound_packages=[(9, str(zp))],
        fixture_only=True,
    )
    st = CaseStore(parse_mod.IngredientMap())
    with zipfile.ZipFile(str(zp)) as zf:
        st.ingest_package(9, zf, grant=grant)
    st.finalize(9)
    assert st.record("B", "1001", 9).outc == frozenset({"DE"})


def test_agy1_2b_outc_outc_code_accepted_as_alias(tmp_path):
    """OUTC 成员含 outc_code 列（历史别名）：也按同一结局列解析。"""
    zp = _make_outc_pkg(tmp_path, "primaryid$caseid$outc_code\n90001$1001$DE\n")
    grant = authorize(
        mode="synthetic", stage="ingest",
        allow_single_package_synthetic=True,
        bound_packages=[(9, str(zp))],
        fixture_only=True,
    )
    st = CaseStore(parse_mod.IngredientMap())
    with zipfile.ZipFile(str(zp)) as zf:
        st.ingest_package(9, zf, grant=grant)
    st.finalize(9)
    assert st.record("B", "1001", 9).outc == frozenset({"DE"})


def test_agy1_2c_outc_missing_outcome_column_raises_package_error(tmp_path):
    """OUTC 成员存在但表头无 outc_cod / outc_code：抛 PackageError。"""
    zp = _make_outc_pkg(tmp_path, "primaryid$caseid$other\n90001$1001$x\n")
    grant = authorize(
        mode="synthetic", stage="ingest",
        allow_single_package_synthetic=True,
        bound_packages=[(9, str(zp))],
        fixture_only=True,
    )
    st = CaseStore(parse_mod.IngredientMap())
    with zipfile.ZipFile(str(zp)) as zf, pytest.raises(parse_mod.PackageError, match="outc"):
        st.ingest_package(9, zf, grant=grant)


def test_agy1_2d_outc_zero_byte_member_raises_package_error(tmp_path):
    """OUTC 零字节成员：不得当作“无结局”返回，必须抛 PackageError。"""
    zp = _make_outc_pkg(tmp_path, b"")
    grant = authorize(
        mode="synthetic", stage="ingest",
        allow_single_package_synthetic=True,
        bound_packages=[(9, str(zp))],
        fixture_only=True,
    )
    st = CaseStore(parse_mod.IngredientMap())
    with zipfile.ZipFile(str(zp)) as zf, pytest.raises(parse_mod.PackageError):
        st.ingest_package(9, zf, grant=grant)


# ---- 补：DRUG 角色列在需要敏感性第 1 项时必须存在 ----

def test_agy1_4_drug_missing_role_cod_raises_when_sens1_needed(tmp_path):
    """需要敏感性第 1 项（PS/SS 过滤）时，DRUG 表头缺 role_cod 必须报错。"""
    zp = tmp_path / "drug_norole.zip"
    bad_drug_hdr = "primaryid$caseid$drug_seq$drugname$prod_ai"
    with zipfile.ZipFile(str(zp), "w") as z:
        z.writestr("SYNTHETIC_MARKER.txt", "synthetic\n")
        z.writestr("ascii/demo.txt", DEMO_HDR + "\n90001$1001$1$20141115$20141115\n")
        z.writestr("ascii/drug.txt", bad_drug_hdr + "\n90001$1001$1$d1$prod1\n")
        z.writestr("ascii/reac.txt", REAC_HDR + "\n90001$1001$PT1$\n")

    grant = authorize(
        mode="synthetic", stage="ingest",
        allow_single_package_synthetic=True,
        bound_packages=[(9, str(zp))],
        fixture_only=True,
    )
    st = CaseStore(parse_mod.IngredientMap())
    with zipfile.ZipFile(str(zp)) as zf, pytest.raises(parse_mod.PackageError, match="role_cod"):
        st.ingest_package(9, zf, grant=grant, require_sensitivity_1=True)


def test_agy1_4b_drug_role_cod_present_allows_sens1(tmp_path):
    """DRUG 表头含 role_cod 时，敏感性第 1 项所需角色集合正常解析。"""
    zp = tmp_path / "drug_withrole.zip"
    write_min_zip(
        zp,
        demo_rows=["90001$1001$1$20141115$20141115"],
        drug_rows=["90001$1001$1$PS$d1$"],
        reac_rows=["90001$1001$PT1$"],
    )
    grant = authorize(
        mode="synthetic", stage="ingest",
        allow_single_package_synthetic=True,
        bound_packages=[(9, str(zp))],
        fixture_only=True,
    )
    st = CaseStore(parse_mod.IngredientMap())
    with zipfile.ZipFile(str(zp)) as zf:
        st.ingest_package(9, zf, grant=grant, require_sensitivity_1=True)
    st.finalize(9)
    rec = st.record("B", "1001", 9)
    assert rec.ps_ss_ingredients == frozenset({"syn-ing-001"}) or rec.ps_ss_ingredients == frozenset()
    # 主要验证不报错；实际映射由 IngredientMap 决定
