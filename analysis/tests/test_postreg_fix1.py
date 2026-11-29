# -*- coding: utf-8 -*-
"""登记后、首次真实运行前深审修复（postreg-fix1）回归测试。

覆盖 work/postreg-fix1/DEEPREVIEW.md 第一节条目 1–8：
1. CRITICAL-1: prereg_seal.json 支持 prereg_body_sha256、双字段一致性及 --prereg 显式要求
2. CRITICAL-2: release.json seal_errata 勘误机制正反测试
3. HIGH-A1: DiAna 派生词典用 csv.reader(..., delimiter="\\t") 解析含引号药名
4. HIGH-A2: Harpaz 外部参照层按药物-事件对与病例去重口径计算，产出 harpaz_reference.tsv
5. MEDIUM-B: timing 零读取、零归档、固定退出码预检
6. MEDIUM-C: 阶段入口仅支持 full 与 timing，其他在读包前拒绝；--stage timing 唯一解释
7. MEDIUM-C: summarize_committed_bundle 接受合法两件式“不可判定”终态
8. MEDIUM-A: 机器字段区分 primary_decidable/undecidable 与 early_terminated 且三处一致

注：条目 9（LOW，RxNorm 状态）与已有 4 个旧测试文件（5 个测试函数）直接冲突，按任务禁止条款已停止。
"""
import builtins
import csv
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

ANALYSIS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROJECT_ROOT = os.path.dirname(ANALYSIS_DIR)
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import gate
import parse as parse_mod
import run_main
import spec
from conftest import run_py_utf8
from gate import GateError, authorize, sha256_file, verify_committed_bundle
from trust_helpers import (
    build_synthetic_real_trust_root,
    write_min_zip,
)

PROJECT_BACKFILL_DIR = Path(r"D:\论文\work\directions\18-faers-backfill")
REAL_SEAL_SRC = PROJECT_BACKFILL_DIR / "prereg_seal.json"
REAL_PREREG_V6_SRC = PROJECT_BACKFILL_DIR / "PREREG.md"


def _resign_release(env, rel_obj):
    env["release_path"].write_text(
        json.dumps(rel_obj, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    env["root_digest_path"].write_text(
        sha256_file(str(env["release_path"])) + "\n", encoding="utf-8"
    )


def _cli_trust_args(env, *, include_prereg=True):
    flag = {
        "root_digest_path": "--root-digest",
        "release_path": "--release",
        "prereg_seal_path": "--prereg-seal",
        "prereg_path": "--prereg",
        "acceptance_path": "--acceptance",
        "required_tests_path": "--required-tests",
        "frozen_packages_tsv_path": "--frozen-packages-tsv",
        "code_root": "--code-root",
    }
    argv = []
    for k, v in env["trust_kwargs"].items():
        if not include_prereg and k == "prereg_path":
            continue
        if v is not None:
            argv += [flag[k], str(v)]
    return argv


def _build_33_pkg_world(tmp_path, *, extra_by_g=None, dict_rows=(),
                        excl_rows=(), bad_demo_g1=False):
    """构造 33 包（W=8, H=21, M=4）合成小世界，便于精确手算。"""
    pkgs_dir = tmp_path / "pkgs"
    pkgs_dir.mkdir(parents=True, exist_ok=True)
    extra_by_g = extra_by_g or {}
    manifest = []
    for g in range(1, 34):
        y, q = spec.quarter_of(g)
        fn = f"faers_ascii_{y}q{q}.zip"
        fp = pkgs_dir / fn
        demo, drug, reac = [], [], []
        if g == 1:
            if bad_demo_g1:
                demo.append("100001$10001$1$20121115$20121115")
                demo.append("bad_only_two_cols$10002")
                drug.append("100001$10001$1$PS$bg_drug_1$")
                reac.append("100001$10001$BG_PT_1$")
            else:
                for k in range(1, 11):
                    demo.append(f"700{k:03d}$700{k:03d}$1$20121115$20121115")
                    drug.append(f"700{k:03d}$700{k:03d}$1$PS$bg_unmapped_{k}$")
                    reac.append(f"700{k:03d}$700{k:03d}$BG_PT_{k}$")
        if g in extra_by_g:
            ed, edr, er = extra_by_g[g]
            demo.extend(ed)
            drug.extend(edr)
            reac.extend(er)
        write_min_zip(
            fp,
            demo_rows=demo,
            drug_rows=drug,
            reac_rows=reac,
            include_del_member=(g >= spec.DELETION_LIST_FIRST_G),
        )
        manifest.append({
            "g": g, "year": y, "quarter": q, "filename": fn,
            "size_bytes": os.path.getsize(fp),
            "sha256": sha256_file(str(fp)),
        })
    mp = tmp_path / "manifest.json"
    mp.write_text(json.dumps(manifest, indent=1), encoding="utf-8")

    dp = tmp_path / "dictionary.tsv"
    with open(dp, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, delimiter="\t", lineterminator="\n")
        w.writerow(["drugname_key", "ingredients", "n_ingredients", "n_records"])
        for row in dict_rows:
            w.writerow(row)

    ep = tmp_path / "exclusion.tsv"
    with open(ep, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, delimiter="\t", lineterminator="\n")
        w.writerow(["diana_ingredient", "meddra_pt"])
        for row in excl_rows:
            w.writerow(row)

    return mp, pkgs_dir, dp, ep


# ============================================================================
# 1. CRITICAL-1：封存回执 prereg_body_sha256、双字段一致与 --prereg 显式要求
# ============================================================================

def test_critical1_prereg_body_sha256_and_dual_field_consistency(tmp_path):
    """回执支持 prereg_body_sha256（含原样项目第 6 版回执与正文），双字段不一致必拒。"""
    # 1a: 使用原样项目回执与第 6 版正文副本作为验收样例
    assert REAL_SEAL_SRC.is_file(), f"缺少项目封存回执: {REAL_SEAL_SRC}"
    assert REAL_PREREG_V6_SRC.is_file(), f"缺少第 6 版正文: {REAL_PREREG_V6_SRC}"

    env = build_synthetic_real_trust_root(tmp_path / "c1_real_seal")
    shutil.copyfile(REAL_SEAL_SRC, env["seal_path"])
    shutil.copyfile(REAL_PREREG_V6_SRC, env["prereg_path"])
    seal_obj = json.loads(env["seal_path"].read_text(encoding="utf-8"))
    rel_obj = json.loads(env["release_path"].read_text(encoding="utf-8"))
    rel_obj["prereg_seal_sha256"] = sha256_file(str(env["seal_path"]))
    # 为合成测试集里的临时清单与临时冻结 TSV 提供合法勘误以匹配原样项目回执
    rel_obj["seal_errata"] = [
        {
            "field": "frozen_input_manifest_sha256",
            "registered": seal_obj["frozen_inputs"]["frozen_input_manifest_sha256"],
            "corrected": sha256_file(str(env["manifest_path"])),
            "basis": "合成回归测试临时输入清单",
        },
        {
            "field": "frozen_packages_tsv_sha256",
            "registered": seal_obj["frozen_inputs"]["frozen_packages_tsv_sha256"],
            "corrected": sha256_file(str(env["frozen_tsv"])),
            "basis": "合成回归测试临时冻结包表",
        },
    ]
    _resign_release(env, rel_obj)

    grant = authorize(
        mode="real", stage="full",
        manifest_path=str(env["manifest_path"]),
        packages_dir=str(env["pkgs_dir"]),
        dictionary_path=str(env["dict_path"]),
        exclusion_path=str(env["excl_path"]),
        **env["trust_kwargs"],
    )
    assert grant.mode == "real"
    assert grant.provenance["prereg_sha256"] == seal_obj["prereg_body_sha256"]

    # 1b: prereg_sha256 与 prereg_body_sha256 同时存在且相等 -> 放行
    env_both_ok = build_synthetic_real_trust_root(tmp_path / "c1_both_ok")
    pr_sha = sha256_file(str(env_both_ok["prereg_path"]))
    s_ok = json.loads(env_both_ok["seal_path"].read_text(encoding="utf-8"))
    s_ok["prereg_sha256"] = pr_sha
    s_ok["prereg_body_sha256"] = pr_sha
    env_both_ok["seal_path"].write_text(
        json.dumps(s_ok, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    r_ok = json.loads(env_both_ok["release_path"].read_text(encoding="utf-8"))
    r_ok["prereg_seal_sha256"] = sha256_file(str(env_both_ok["seal_path"]))
    _resign_release(env_both_ok, r_ok)
    g_ok = authorize(
        mode="real", stage="ingest",
        manifest_path=str(env_both_ok["manifest_path"]),
        packages_dir=str(env_both_ok["pkgs_dir"]),
        dictionary_path=str(env_both_ok["dict_path"]),
        exclusion_path=str(env_both_ok["excl_path"]),
        **env_both_ok["trust_kwargs"],
    )
    assert g_ok.mode == "real"

    # 1c: prereg_sha256 与 prereg_body_sha256 同时存在但不一致 -> 拒绝
    env_both_bad = build_synthetic_real_trust_root(tmp_path / "c1_both_bad")
    pr_sha_b = sha256_file(str(env_both_bad["prereg_path"]))
    s_bad = json.loads(env_both_bad["seal_path"].read_text(encoding="utf-8"))
    s_bad["prereg_sha256"] = pr_sha_b
    s_bad["prereg_body_sha256"] = "0" * 64
    env_both_bad["seal_path"].write_text(
        json.dumps(s_bad, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    r_bad = json.loads(env_both_bad["release_path"].read_text(encoding="utf-8"))
    r_bad["prereg_seal_sha256"] = sha256_file(str(env_both_bad["seal_path"]))
    _resign_release(env_both_bad, r_bad)
    with pytest.raises(GateError) as exc_bad:
        authorize(
            mode="real", stage="ingest",
            manifest_path=str(env_both_bad["manifest_path"]),
            packages_dir=str(env_both_bad["pkgs_dir"]),
            dictionary_path=str(env_both_bad["dict_path"]),
            exclusion_path=str(env_both_bad["excl_path"]),
            **env_both_bad["trust_kwargs"],
        )
    assert exc_bad.value.code == "GATE_PREREG_MISMATCH"


def test_critical1_cli_requires_explicit_prereg_no_silent_v5_fallback(tmp_path):
    """CLI 真实模式省略 --prereg 时必须报错，不得静默读取代码目录里的旧第 5 版 PREREG.md。"""
    v5_prereg = Path(PROJECT_ROOT) / "PREREG.md"
    assert v5_prereg.is_file()
    v5_sha = sha256_file(str(v5_prereg))

    env = build_synthetic_real_trust_root(tmp_path / "c1_cli_noprereg")
    # 故意让回执绑定代码目录旧第 5 版哈希：如果 CLI 静默回退到旧稿则会放行成功！
    s_v5 = json.loads(env["seal_path"].read_text(encoding="utf-8"))
    s_v5["prereg_sha256"] = v5_sha
    env["seal_path"].write_text(
        json.dumps(s_v5, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    r_v5 = json.loads(env["release_path"].read_text(encoding="utf-8"))
    r_v5["prereg_seal_sha256"] = sha256_file(str(env["seal_path"]))
    _resign_release(env, r_v5)

    out_dir = tmp_path / "out_no_prereg"
    res = run_py_utf8([
        os.path.join(ANALYSIS_DIR, "run_main.py"),
        "--manifest", str(env["manifest_path"]),
        "--packages", str(env["pkgs_dir"]),
        "--dictionary", str(env["dict_path"]),
        "--exclusion", str(env["excl_path"]),
        "--out", str(out_dir),
        "--real-data",
        *_cli_trust_args(env, include_prereg=False),
    ])
    assert res.returncode == 20, f"stdout={res.stdout}\nstderr={res.stderr}"
    assert "GATE_PREREG_MISSING" in res.stderr
    assert not out_dir.exists()


# ============================================================================
# 2. CRITICAL-2：清单哈希誊写错误与 release.json seal_errata 勘误机制
# ============================================================================

def _flip_hex_char(h: str, idx: int = 50) -> str:
    ch = h[idx]
    repl = "a" if ch != "a" else "b"
    return h[:idx] + repl + h[idx + 1:]


def test_critical2_seal_errata_positive_and_negative_cases(tmp_path):
    """seal_errata 正反测试：正确勘误放行；无勘误/corrected不符/registered不符/未登记字段全拒。"""
    # 准备基础环境：回执登记 frozen_inputs.frozen_input_manifest_sha256，但第 51 位差 1 个字符
    def _make_typo_env(name: str, *, include_in_seal=True):
        env = build_synthetic_real_trust_root(tmp_path / name)
        actual_m_sha = sha256_file(str(env["manifest_path"]))
        typo_m_sha = _flip_hex_char(actual_m_sha, 50)
        s_obj = json.loads(env["seal_path"].read_text(encoding="utf-8"))
        if include_in_seal:
            s_obj["frozen_inputs"] = {
                "frozen_input_manifest_sha256": typo_m_sha,
                "frozen_packages_tsv_sha256": sha256_file(str(env["frozen_tsv"])),
            }
        env["seal_path"].write_text(
            json.dumps(s_obj, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        r_obj = json.loads(env["release_path"].read_text(encoding="utf-8"))
        r_obj["prereg_seal_sha256"] = sha256_file(str(env["seal_path"]))
        _resign_release(env, r_obj)
        return env, typo_m_sha, actual_m_sha

    # 2a: 无勘误项时，回执清单哈希与磁盘实测差 1 位 -> 必须拒绝
    env_no_err, typo_sha, actual_sha = _make_typo_env("c2_no_errata")
    with pytest.raises(GateError) as e_no:
        authorize(
            mode="real", stage="ingest",
            manifest_path=str(env_no_err["manifest_path"]),
            packages_dir=str(env_no_err["pkgs_dir"]),
            dictionary_path=str(env_no_err["dict_path"]),
            exclusion_path=str(env_no_err["excl_path"]),
            **env_no_err["trust_kwargs"],
        )
    assert e_no.value.code == "GATE_MANIFEST_HASH_MISMATCH"

    # 2b: 勘误正确（registered == 回执原值，corrected == 磁盘实测）-> 放行
    env_ok, typo_ok, actual_ok = _make_typo_env("c2_ok")
    r_ok = json.loads(env_ok["release_path"].read_text(encoding="utf-8"))
    r_ok["seal_errata"] = [{
        "field": "frozen_input_manifest_sha256",
        "registered": typo_ok,
        "corrected": actual_ok,
        "basis": "清单文件修改时间早于封存时间，第 51 位为誊写错误",
    }]
    _resign_release(env_ok, r_ok)
    g_ok = authorize(
        mode="real", stage="ingest",
        manifest_path=str(env_ok["manifest_path"]),
        packages_dir=str(env_ok["pkgs_dir"]),
        dictionary_path=str(env_ok["dict_path"]),
        exclusion_path=str(env_ok["excl_path"]),
        **env_ok["trust_kwargs"],
    )
    assert g_ok.mode == "real"
    assert g_ok.provenance["manifest_sha256"] == actual_ok

    # 2c: corrected 不等于磁盘实测 -> 拒绝
    env_bad_corr, typo_c, actual_c = _make_typo_env("c2_bad_corrected")
    r_c = json.loads(env_bad_corr["release_path"].read_text(encoding="utf-8"))
    r_c["seal_errata"] = [{
        "field": "frozen_input_manifest_sha256",
        "registered": typo_c,
        "corrected": _flip_hex_char(actual_c, 0),
        "basis": "错误更正值",
    }]
    _resign_release(env_bad_corr, r_c)
    with pytest.raises(GateError) as e_corr:
        authorize(
            mode="real", stage="ingest",
            manifest_path=str(env_bad_corr["manifest_path"]),
            packages_dir=str(env_bad_corr["pkgs_dir"]),
            dictionary_path=str(env_bad_corr["dict_path"]),
            exclusion_path=str(env_bad_corr["excl_path"]),
            **env_bad_corr["trust_kwargs"],
        )
    assert e_corr.value.code == "GATE_MANIFEST_HASH_MISMATCH"

    # 2d: registered 不等于回执原值 -> 拒绝
    env_bad_reg, typo_r, actual_r = _make_typo_env("c2_bad_registered")
    r_r = json.loads(env_bad_reg["release_path"].read_text(encoding="utf-8"))
    r_r["seal_errata"] = [{
        "field": "frozen_input_manifest_sha256",
        "registered": _flip_hex_char(typo_r, 0),
        "corrected": actual_r,
        "basis": "登记原值不匹配",
    }]
    _resign_release(env_bad_reg, r_r)
    with pytest.raises(GateError) as e_reg:
        authorize(
            mode="real", stage="ingest",
            manifest_path=str(env_bad_reg["manifest_path"]),
            packages_dir=str(env_bad_reg["pkgs_dir"]),
            dictionary_path=str(env_bad_reg["dict_path"]),
            exclusion_path=str(env_bad_reg["excl_path"]),
            **env_bad_reg["trust_kwargs"],
        )
    assert e_reg.value.code == "GATE_SEAL_ERRATA_MISMATCH"

    # 2e: 勘误了未在回执里登记的字段 -> 拒绝
    env_unreg, _typo_u, actual_u = _make_typo_env("c2_unreg_field", include_in_seal=False)
    r_u = json.loads(env_unreg["release_path"].read_text(encoding="utf-8"))
    r_u["seal_errata"] = [{
        "field": "frozen_input_manifest_sha256",
        "registered": _flip_hex_char(actual_u, 50),
        "corrected": actual_u,
        "basis": "回执未登记该字段",
    }]
    _resign_release(env_unreg, r_u)
    with pytest.raises(GateError) as e_unreg:
        authorize(
            mode="real", stage="ingest",
            manifest_path=str(env_unreg["manifest_path"]),
            packages_dir=str(env_unreg["pkgs_dir"]),
            dictionary_path=str(env_unreg["dict_path"]),
            exclusion_path=str(env_unreg["excl_path"]),
            **env_unreg["trust_kwargs"],
        )
    assert e_unreg.value.code == "GATE_SEAL_ERRATA_INVALID"

    # 2f: 勘误未知字段名 -> 拒绝
    env_unk, typo_k, actual_k = _make_typo_env("c2_unknown_field")
    r_k = json.loads(env_unk["release_path"].read_text(encoding="utf-8"))
    r_k["seal_errata"] = [{
        "field": "made_up_field_sha256",
        "registered": typo_k,
        "corrected": actual_k,
        "basis": "未知字段",
    }]
    _resign_release(env_unk, r_k)
    with pytest.raises(GateError) as e_unk:
        authorize(
            mode="real", stage="ingest",
            manifest_path=str(env_unk["manifest_path"]),
            packages_dir=str(env_unk["pkgs_dir"]),
            dictionary_path=str(env_unk["dict_path"]),
            exclusion_path=str(env_unk["excl_path"]),
            **env_unk["trust_kwargs"],
        )
    assert e_unk.value.code == "GATE_SEAL_ERRATA_INVALID"


# ============================================================================
# 3. HIGH-A1：DiAna 派生词典引号转义（agent "q" -> frame_F.tsv，F=U=r=2）
# ============================================================================

def test_high_a1_diana_quoted_drugname_end_to_end_to_frame_f(tmp_path):
    """build_diana_products.py 用 csv.writer 写出的含引号药名 agent "q" 须正确映射到 frame_F.tsv（F=U=r=2）。"""
    g9_demo, g9_drug, g9_reac = [], [], []
    # 3 个病例：含引号药名 agent "q" + PT_Q
    for k in range(1, 4):
        g9_demo.append(f"9100{k}$9100{k}$1$20141115$20141115")
        g9_drug.append(f'9100{k}$9100{k}$1$PS$agent "q"$')
        g9_reac.append(f"9100{k}$9100{k}$PT_Q$")
    # 3 个病例：普通药名 plain drug + PT_P
    for k in range(4, 7):
        g9_demo.append(f"9100{k}$9100{k}$1$20141115$20141115")
        g9_drug.append(f"9100{k}$9100{k}$1$PS$plain drug$")
        g9_reac.append(f"9100{k}$9100{k}$PT_P$")

    mp, pkgs_dir, dp, ep = _build_33_pkg_world(
        tmp_path / "a1",
        extra_by_g={9: (g9_demo, g9_drug, g9_reac)},
        dict_rows=[
            ('agent "q"', "ing-q", 1, 1),
            ("plain drug", "ing-p", 1, 1),
        ],
    )
    # 确认写入端确实按 csv.writer 规则对 agent "q" 加了引号转义
    raw_dict_text = dp.read_text(encoding="utf-8")
    assert '"agent ""q"""\ting-q\t1\t1' in raw_dict_text

    out = tmp_path / "out_a1"
    meta = run_main.run(
        str(mp), str(pkgs_dir), str(dp), str(ep), str(out),
        synthetic_window_size=33,
    )
    frame_text = (out / "frame_F.tsv").read_text(encoding="utf-8")
    assert "ing-q\tPT_Q\tAB" in frame_text
    assert "ing-p\tPT_P\tAB" in frame_text
    assert meta["stages"]["4_frame"]["F_size"] == 2
    assert meta["stages"]["5_risk_set"]["U_size"] == 2
    assert meta["stages"]["6_sample"]["r"] == 2


# ============================================================================
# 4. HIGH-A2：外部参照层按药物-事件对与病例去重计算，排除表逻辑不变
# ============================================================================

def test_high_a2_harpaz_reference_drug_event_case_dedup(tmp_path):
    """外部参照层按药物-事件对计算（同病例多 PT 去重不相加），输出表带原药名、事件名和标签；排除表逻辑不变。"""
    # g=9:
    # - DrugAlpha (ing_alpha) + Liver injury (HEPATITIS, JAUNDICE):
    #   Case 1: ing_alpha + HEPATITIS + JAUNDICE (双 PT 同例，必须只计 1 例!)
    #   Case 2: ing_alpha + HEPATITIS
    #   -> t=1 (g=9) A 路只有 2 例 (a=2 < 3，未达阈！若按 PT 相加会误算成 3 例达阈)
    # - DrugBeta (ing_beta) + Liver injury (HEPATITIS, JAUNDICE):
    #   Case 4 & 5: 各含 ing_beta + HEPATITIS + JAUNDICE -> 仅 2 例 (a=2 < 3，全程不达阈)
    # - DrugGamma (ing_gamma) + Renal failure (AKI):
    #   Case 6, 7, 8: ing_gamma + AKI -> 在排除表中，绝不能进入主分析 frame_F.tsv!
    # - 非参照对 (ing_main, MAIN_PT):
    #   Case 9, 10, 11: 进入主分析 frame_F.tsv
    # g=10:
    # - Case 3: ing_alpha + JAUNDICE，但 init_fda_dt=20141115 (g=9) -> B 路在 t=1 即达阈 (Q_B=1)，A/Bp 在 t=2 达阈 (Q_A=2, Q_Bp=2, Δ=+1)!
    #   同时单一 PT (HEPATITIS 仅 2 例、JAUNDICE 仅 2 例) 在全窗均不达阈！
    g9_demo = [
        "8001$8001$1$20141115$20141115",
        "8002$8002$1$20141115$20141115",
        "8004$8004$1$20141115$20141115",
        "8005$8005$1$20141115$20141115",
        "8006$8006$1$20141115$20141115",
        "8007$8007$1$20141115$20141115",
        "8008$8008$1$20141115$20141115",
        "8009$8009$1$20141115$20141115",
        "8010$8010$1$20141115$20141115",
        "8011$8011$1$20141115$20141115",
    ]
    g9_drug = [
        "8001$8001$1$PS$drug alpha$",
        "8002$8002$1$PS$drug alpha$",
        "8004$8004$1$PS$drug beta$",
        "8005$8005$1$PS$drug beta$",
        "8006$8006$1$PS$drug gamma$",
        "8007$8007$1$PS$drug gamma$",
        "8008$8008$1$PS$drug gamma$",
        "8009$8009$1$PS$drug main$",
        "8010$8010$1$PS$drug main$",
        "8011$8011$1$PS$drug main$",
    ]
    g9_reac = [
        "8001$8001$HEPATITIS$",
        "8001$8001$JAUNDICE$",
        "8002$8002$HEPATITIS$",
        "8004$8004$HEPATITIS$",
        "8004$8004$JAUNDICE$",
        "8005$8005$HEPATITIS$",
        "8005$8005$JAUNDICE$",
        "8006$8006$AKI$",
        "8007$8007$AKI$",
        "8008$8008$AKI$",
        "8009$8009$MAIN_PT$",
        "8010$8010$MAIN_PT$",
        "8011$8011$MAIN_PT$",
    ]
    g10_demo = ["8003$8003$1$20141115$20150215"]
    g10_drug = ["8003$8003$1$PS$drug alpha$"]
    g10_reac = ["8003$8003$JAUNDICE$"]

    work = tmp_path / "a2"
    mp, pkgs_dir, dp, ep = _build_33_pkg_world(
        work,
        extra_by_g={
            9: (g9_demo, g9_drug, g9_reac),
            10: (g10_demo, g10_drug, g10_reac),
        },
        dict_rows=[
            ("drug alpha", "ing_alpha", 1, 1),
            ("drug beta", "ing_beta", 1, 1),
            ("drug gamma", "ing_gamma", 1, 1),
            ("drug main", "ing_main", 1, 1),
        ],
        excl_rows=[
            ("ing_alpha", "HEPATITIS"),
            ("ing_alpha", "JAUNDICE"),
            ("ing_beta", "HEPATITIS"),
            ("ing_beta", "JAUNDICE"),
            ("ing_gamma", "AKI"),
        ],
    )
    hp_path = work / "harpaz_pairs_mapped.tsv"
    with open(hp_path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, delimiter="\t", lineterminator="\n")
        w.writerow([
            "drug_concept_name", "diana_ingredients", "event_concept_name",
            "label", "closest_candidates_if_unmapped", "unmapped_reason",
        ])
        w.writerow(["DrugAlpha", "ing_alpha", "Liver Injury", "positive", "", ""])
        w.writerow(["DrugBeta", "ing_beta", "Liver Injury", "negative", "", ""])
        w.writerow(["DrugGamma", "ing_gamma", "Renal failure", "positive", "", ""])
        w.writerow(["Ursodeoxycholate", "UNMAPPED", "Liver Injury", "positive", "ursodeoxycholic acid", "key maps to NA"])

    he_path = work / "harpaz_event_to_pt.tsv"
    with open(he_path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, delimiter="\t", lineterminator="\n")
        w.writerow(["event_concept_name", "meddra_pt"])
        # 故意测试大小写差异：Reference Standard 写 "Liver Injury"，Event Definitions 写 "Liver injury"
        w.writerow(["Liver injury", "HEPATITIS"])
        w.writerow(["Liver injury", "JAUNDICE"])
        w.writerow(["Renal failure", "AKI"])

    out = tmp_path / "out_a2"
    meta = run_main.run(
        str(mp), str(pkgs_dir), str(dp), str(ep), str(out),
        synthetic_window_size=33,
        harpaz_pairs_path=str(hp_path),
        harpaz_events_path=str(he_path),
    )
    # 1. 排除表逻辑不变：(ing_gamma, AKI) 被排除出 frame_F.tsv，(ing_main, MAIN_PT) 入框
    frame_txt = (out / "frame_F.tsv").read_text(encoding="utf-8")
    assert "ing_gamma\tAKI" not in frame_txt
    assert "ing_main\tMAIN_PT" in frame_txt

    # 2. run_meta.json 与 harpaz_reference.tsv 均按 3 个已映射药物-事件对描述
    hr = meta["stages"]["9_descriptive"]["harpaz_reference"]
    assert hr["level"] == "drug_event_pair"
    assert hr["n_pairs_in_exclusion"] == 5
    assert hr["n_reference_pairs_total"] == 4
    assert hr["n_unmapped_reference_pairs"] == 1
    assert hr["n_evaluated"] == 3

    ref_tsv = out / "harpaz_reference.tsv"
    assert ref_tsv.is_file()
    with open(ref_tsv, "r", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    assert len(rows) == 3
    by_key = {(r["drug_concept_name"], r["event_concept_name"]): r for r in rows}

    r_alpha = by_key[("DrugAlpha", "Liver Injury")]
    assert r_alpha["label"] == "positive"
    assert int(r_alpha["Q_A"]) == 2
    assert int(r_alpha["Q_B"]) == 1
    assert int(r_alpha["Q_Bp"]) == 2
    assert int(r_alpha["delta"]) == 1

    r_beta = by_key[("DrugBeta", "Liver Injury")]
    assert r_beta["label"] == "negative"
    assert int(r_beta["Q_A"]) == 22
    assert int(r_beta["Q_B"]) == 22
    assert int(r_beta["delta"]) == 0

    r_gamma = by_key[("DrugGamma", "Renal failure")]
    assert r_gamma["label"] == "positive"
    assert int(r_gamma["Q_A"]) == 1
    assert int(r_gamma["Q_B"]) == 1

    # 3. 独立验包通过且 COMMIT.json 包含 harpaz_reference.tsv
    crec = verify_committed_bundle(str(out), expected_mode="synthetic")
    assert "harpaz_reference.tsv" in crec["artifacts"]

    # 4. 库函数入口 load_harpaz_reference 缺凭据必须拒绝
    with pytest.raises(GateError) as e_no_g:
        run_main.load_harpaz_reference(str(hp_path), str(he_path), grant=None)
    assert e_no_g.value.code == "GATE_MISSING_GRANT"

    # 5. 真实模式交叉核验：参照对展开集合与冻结排除表不一致时拒绝
    env_r = build_synthetic_real_trust_root(tmp_path / "a2_real_mismatch")
    with pytest.raises(GateError) as e_mm:
        authorize(
            mode="real", stage="full",
            manifest_path=str(env_r["manifest_path"]),
            packages_dir=str(env_r["pkgs_dir"]),
            dictionary_path=str(env_r["dict_path"]),
            exclusion_path=str(env_r["excl_path"]),
            harpaz_pairs_path=str(hp_path),
            harpaz_events_path=str(he_path),
            **env_r["trust_kwargs"],
        )
    assert e_mm.value.code == "GATE_SPEC_CONFLICT"


# ============================================================================
# 5. MEDIUM-B：timing 在读取任何输入字节前核对必经阶段与阻塞状态
# ============================================================================

def test_medium_b_timing_precheck_zero_read_zero_archive_and_exit_code(tmp_path, monkeypatch):
    """timing 必经阶段（如 estimate）未批准或被阻塞时：零输入读取、零归档、CLI 退出码 20。"""
    # 5a: 批准 timing 但未批准 estimate -> authorize/run 读包前拒绝
    env_unapp = build_synthetic_real_trust_root(
        tmp_path / "mb_unapp",
        approved_stages=["ingest", "frame", "risk_set", "sample", "timing"],
    )
    data_markers = (str(env_unapp["pkgs_dir"]), "dict", "excl", "input_manifest")
    read_paths = []
    orig_open = builtins.open

    def spy_open(file, *args, **kwargs):
        mode = args[0] if args else kwargs.get("mode", "r")
        if isinstance(file, (str, os.PathLike)) and "b" in mode:
            fp = str(file)
            if any(k in fp for k in data_markers):
                read_paths.append(fp)
        return orig_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", spy_open)
    out_unapp = tmp_path / "out_mb_unapp"
    with pytest.raises(GateError) as e1:
        run_main.run(
            str(env_unapp["manifest_path"]), str(env_unapp["pkgs_dir"]),
            str(env_unapp["dict_path"]), str(env_unapp["excl_path"]),
            str(out_unapp), real_ok=True, timing=True, **env_unapp["trust_kwargs"],
        )
    assert e1.value.code == "GATE_STAGE_NOT_APPROVED"
    assert read_paths == [], f"timing 预检失败前不应读取输入字节: {read_paths}"
    assert not out_unapp.exists()
    assert not (tmp_path / "out_mb_unapp.staging").exists()

    # 5b: 批准 timing 和 estimate，但 estimate 被阻塞 -> 同样零读取、零归档
    monkeypatch.undo()
    env_blk = build_synthetic_real_trust_root(
        tmp_path / "mb_blk",
        approved_stages=["ingest", "frame", "risk_set", "sample", "estimate", "timing"],
        incomplete_items=[{"id": "blk_est", "blocks_stages": ["estimate"], "resolved": False}],
    )
    data_markers_b = (str(env_blk["pkgs_dir"]), "dict", "excl", "input_manifest")
    read_paths_b = []

    def spy_open_b(file, *args, **kwargs):
        mode = args[0] if args else kwargs.get("mode", "r")
        if isinstance(file, (str, os.PathLike)) and "b" in mode:
            fp = str(file)
            if any(k in fp for k in data_markers_b):
                read_paths_b.append(fp)
        return orig_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", spy_open_b)
    out_blk = tmp_path / "out_mb_blk"
    with pytest.raises(GateError) as e2:
        run_main.run(
            str(env_blk["manifest_path"]), str(env_blk["pkgs_dir"]),
            str(env_blk["dict_path"]), str(env_blk["excl_path"]),
            str(out_blk), real_ok=True, timing=True, **env_blk["trust_kwargs"],
        )
    assert e2.value.code == "GATE_INCOMPLETE_ITEM_BLOCKED"
    assert read_paths_b == [], f"timing 阻塞预检失败前不应读取输入字节: {read_paths_b}"
    assert not out_blk.exists()
    assert not (tmp_path / "out_mb_blk.staging").exists()

    # 5c: CLI 子进程验证退出码 20 与零归档
    monkeypatch.undo()
    out_cli = tmp_path / "out_mb_cli"
    res = run_py_utf8([
        os.path.join(ANALYSIS_DIR, "run_main.py"),
        "--manifest", str(env_unapp["manifest_path"]),
        "--packages", str(env_unapp["pkgs_dir"]),
        "--dictionary", str(env_unapp["dict_path"]),
        "--exclusion", str(env_unapp["excl_path"]),
        "--out", str(out_cli),
        "--real-data", "--timing",
        *_cli_trust_args(env_unapp),
    ])
    assert res.returncode == 20, f"stderr={res.stderr}"
    assert "GATE_STAGE_NOT_APPROVED" in res.stderr
    assert not out_cli.exists()
    assert not (tmp_path / "out_mb_cli.staging").exists()


# ============================================================================
# 6. MEDIUM-C（阶段入口）：只支持 full 和 timing，读包前拒收其余组合；--stage timing 唯一解释
# ============================================================================

def test_medium_c_stage_entrypoints_reject_unsupported_before_read_and_single_timing_meaning(
    tmp_path, monkeypatch
):
    """不支持的阶段在读包前拒绝并给出可用命令；--stage timing 只有计时一种解释。"""
    mp, pkgs_dir, dp, ep = _build_33_pkg_world(
        tmp_path / "mc_stage",
        dict_rows=[("d1", "ing1", 1, 1)],
    )
    orig_open = builtins.open

    # 6a: 7 个中间阶段 + 矛盾组合 (stage='full', timing=True) 均在读包前拒绝
    bad_combos = [
        ("ingest", False), ("frame", False), ("risk_set", False),
        ("sample", False), ("estimate", False), ("descriptive", False),
        ("sensitivity", False), ("full", True),
    ]
    for stg, tm in bad_combos:
        reads = []

        def spy_open(file, *args, _reads=reads, **kwargs):
            mode = args[0] if args else kwargs.get("mode", "r")
            if isinstance(file, (str, os.PathLike)) and "b" in mode:
                fp = str(file)
                if str(pkgs_dir) in fp or "manifest.json" in fp:
                    _reads.append(fp)
            return orig_open(file, *args, **kwargs)

        monkeypatch.setattr(builtins, "open", spy_open)
        out_bad = tmp_path / f"out_bad_{stg}_{int(tm)}"
        with pytest.raises(GateError) as exc:
            run_main.run(
                str(mp), str(pkgs_dir), str(dp), str(ep), str(out_bad),
                stage=stg, timing=tm, synthetic_window_size=33,
            )
        monkeypatch.undo()
        assert exc.value.code == "GATE_WRONG_STAGE", (stg, tm, exc.value.code)
        assert "full" in str(exc.value) and "--timing" in str(exc.value)
        assert reads == [], f"拒绝前不应读取输入: {(stg, tm, reads)}"
        assert not out_bad.exists()
        assert not Path(str(out_bad) + ".staging").exists()

    # 6b: CLI --stage ingest 返回 20 且写明可用命令
    out_cli_bad = tmp_path / "out_cli_ingest"
    r_bad = run_py_utf8([
        os.path.join(ANALYSIS_DIR, "run_main.py"),
        "--manifest", str(mp), "--packages", str(pkgs_dir),
        "--dictionary", str(dp), "--exclusion", str(ep),
        "--out", str(out_cli_bad),
        "--stage", "ingest", "--synthetic-window-size", "33",
    ])
    assert r_bad.returncode == 20, r_bad.stderr
    assert "GATE_WRONG_STAGE" in r_bad.stderr
    assert "full" in r_bad.stderr and "--timing" in r_bad.stderr
    assert not out_cli_bad.exists()

    # 6c: 仅传 --stage timing（不加 --timing）也只走计时分支，不走主分析
    out_stage_timing = tmp_path / "out_stage_timing_only"
    r_tm = run_py_utf8([
        os.path.join(ANALYSIS_DIR, "run_main.py"),
        "--manifest", str(mp), "--packages", str(pkgs_dir),
        "--dictionary", str(dp), "--exclusion", str(ep),
        "--out", str(out_stage_timing),
        "--stage", "timing", "--synthetic-window-size", "33",
    ])
    assert r_tm.returncode == 0, f"stderr={r_tm.stderr}\nstdout={r_tm.stdout}"
    crec = verify_committed_bundle(str(out_stage_timing), expected_mode="synthetic")
    assert crec["stage"] == "timing"
    assert set(crec["artifacts"].keys()) == set(gate.TIMING_STAGE_ARTIFACTS)
    assert not (out_stage_timing / "results.tsv").exists()


# ============================================================================
# 7. MEDIUM-C（汇总器）：支持合法两件式“不可判定”终态
# ============================================================================

def test_medium_c_summarizer_accepts_legal_two_file_undecidable_bundle(tmp_path):
    """第 1 包 DEMO 2 行中 1 行字段错 -> 提交两件式不可判定终态，汇总器返回不可判定原因而不报 GATE_BUNDLE_CORRUPT。"""
    mp, pkgs_dir, dp, ep = _build_33_pkg_world(
        tmp_path / "mc_sum",
        bad_demo_g1=True,
        dict_rows=[("bg_drug_1", "bg_ing_1", 1, 1)],
    )
    out = tmp_path / "out_undec_2file"
    meta = run_main.run(
        str(mp), str(pkgs_dir), str(dp), str(ep), str(out),
        synthetic_window_size=33,
    )
    crec = verify_committed_bundle(str(out), expected_mode="synthetic")
    assert set(crec["artifacts"].keys()) == {"run_meta.json", "verdict.txt"}
    assert crec["undecidable"] is True

    grant_desc = authorize(
        mode="synthetic", stage="descriptive",
        manifest_path=str(mp), packages_dir=str(pkgs_dir),
        dictionary_path=str(dp), exclusion_path=str(ep),
        synthetic_window_size=33,
    )
    summary = run_main.summarize_committed_bundle(str(out), grant=grant_desc)
    assert crec["early_terminated"] is True
    assert summary["run_id"] == meta["run_id"]
    assert summary["undecidable"] is True
    assert summary["early_terminated"] is True
    assert summary["primary_decidable"] is False
    assert "行级异常超限" in summary["undecidable_reason"]
    assert "不可判定" in summary["verdict"]

    # 负对照：若破坏两件式包（如删除 verdict.txt）仍报 GATE_BUNDLE_CORRUPT
    broken = tmp_path / "out_undec_broken"
    shutil.copytree(out, broken)
    (broken / "verdict.txt").unlink()
    with pytest.raises(GateError) as e_brk:
        run_main.summarize_committed_bundle(str(broken), grant=grant_desc)
    assert e_brk.value.code == "GATE_BUNDLE_CORRUPT"


# ============================================================================
# 8. MEDIUM-A（机器字段）：区分主判据可判定性与提前终止，三处一致
# ============================================================================

def test_medium_a_machine_fields_undecidable_vs_early_terminated_consistent(tmp_path):
    """r<50 等不可判定时 undecidable=true、early_terminated=false；文本、run_meta.json、COMMIT.json 一致。"""
    # 8a: r=1 (<50) 完整运行 -> 全部产物齐全，但主判据不可判定
    g9_demo = [f"9200{k}$9200{k}$1$20141115$20141115" for k in range(1, 4)]
    g9_drug = [f"9200{k}$9200{k}$1$PS$drug_one$" for k in range(1, 4)]
    g9_reac = [f"9200{k}$9200{k}$PT_ONE$" for k in range(1, 4)]
    mp1, pkgs1, dp1, ep1 = _build_33_pkg_world(
        tmp_path / "ma_r1",
        extra_by_g={9: (g9_demo, g9_drug, g9_reac)},
        dict_rows=[("drug_one", "ing_one", 1, 1)],
    )
    out_r1 = tmp_path / "out_ma_r1"
    run_main.run(
        str(mp1), str(pkgs1), str(dp1), str(ep1), str(out_r1),
        synthetic_window_size=33,
    )
    verdict_r1 = (out_r1 / "verdict.txt").read_text(encoding="utf-8")
    meta_r1 = json.loads((out_r1 / "run_meta.json").read_text(encoding="utf-8"))
    commit_r1 = json.loads((out_r1 / "COMMIT.json").read_text(encoding="utf-8"))

    assert "主判据不可判定（风险集过小）" in verdict_r1
    assert meta_r1["undecidable"] is True
    assert meta_r1["primary_decidable"] is False
    assert meta_r1["early_terminated"] is False
    assert meta_r1["undecidable_reason"]
    assert commit_r1["undecidable"] is True
    assert commit_r1["primary_decidable"] is False
    assert commit_r1["early_terminated"] is False
    assert set(commit_r1["artifacts"].keys()) == set(gate.FULL_STAGE_ARTIFACTS)

    grant1 = authorize(
        mode="synthetic", stage="descriptive",
        manifest_path=str(mp1), packages_dir=str(pkgs1),
        dictionary_path=str(dp1), exclusion_path=str(ep1),
        synthetic_window_size=33,
    )
    sum_r1 = run_main.summarize_committed_bundle(str(out_r1), grant=grant1)
    assert sum_r1["undecidable"] is True
    assert sum_r1["primary_decidable"] is False
    assert sum_r1["early_terminated"] is False
    assert sum_r1["r"] == 1

    # 8b: r=50 (>=50) 完整运行 -> 主判据可判定（undecidable=false, primary_decidable=true, early_terminated=false）
    g9_demo50, g9_drug50, g9_reac50 = [], [], []
    dict50 = []
    cid_base = 50000
    for i in range(50):
        dict50.append((f"d50_{i}", f"ing50_{i}", 1, 1))
        for k in range(3):
            cid = cid_base + i * 10 + k
            g9_demo50.append(f"{cid}${cid}$1$20141115$20141115")
            g9_drug50.append(f"{cid}${cid}$1$PS$d50_{i}$")
            g9_reac50.append(f"{cid}${cid}$PT50_{i}$")
    mp50, pkgs50, dp50, ep50 = _build_33_pkg_world(
        tmp_path / "ma_r50",
        extra_by_g={9: (g9_demo50, g9_drug50, g9_reac50)},
        dict_rows=dict50,
    )
    out_r50 = tmp_path / "out_ma_r50"
    run_main.run(
        str(mp50), str(pkgs50), str(dp50), str(ep50), str(out_r50),
        synthetic_window_size=33,
    )
    verdict_r50 = (out_r50 / "verdict.txt").read_text(encoding="utf-8")
    meta_r50 = json.loads((out_r50 / "run_meta.json").read_text(encoding="utf-8"))
    commit_r50 = json.loads((out_r50 / "COMMIT.json").read_text(encoding="utf-8"))

    assert "不可判定" not in verdict_r50
    assert meta_r50["stages"]["6_sample"]["r"] == 50
    assert meta_r50["undecidable"] is False
    assert meta_r50["primary_decidable"] is True
    assert meta_r50["early_terminated"] is False
    assert commit_r50["undecidable"] is False
    assert commit_r50["primary_decidable"] is True
    assert commit_r50["early_terminated"] is False
