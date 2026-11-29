# -*- coding: utf-8 -*-
"""p03-faers 收尾返工回归测试（对应 TASK_FINAL.md 要修清单 1–7 条）。

严格按先红后绿（TDD）流程：先在现代码上确认全部 7 条失败，再实施最小修复并验证转绿。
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

import parse as parse_mod
import run_main
import sensitivity
from gate import GateError, authorize, sha256_file
from states import CaseStore
from trust_helpers import (
    DRUG_HDR,
    REAC_HDR,
    build_synthetic_real_trust_root,
    write_min_zip,
)

FULL_DEMO_HDR = "primaryid$caseid$caseversion$event_dt$init_fda_dt$fda_dt$rept_dt"


def _resign_release(env, rel_obj):
    env["release_path"].write_text(
        json.dumps(rel_obj, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    env["root_digest_path"].write_text(
        sha256_file(str(env["release_path"])) + "\n", encoding="utf-8"
    )


def _resign_manifest(env, man_obj):
    env["manifest_path"].write_text(
        json.dumps(man_obj, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    rel_obj = json.loads(env["release_path"].read_text(encoding="utf-8"))
    rel_obj["frozen_input_manifest_sha256"] = sha256_file(str(env["manifest_path"]))
    _resign_release(env, rel_obj)


# ---- 1. 计时入口越过被阻塞的估计步（新问题表第 1 条） ----

def test_final_1_timing_stops_before_q_when_estimate_blocked(tmp_path, monkeypatch):
    """放行记录阻塞 estimate 时，计时入口必须在计算首次达阈步数 Q 之前停止。"""
    env = build_synthetic_real_trust_root(
        tmp_path / "f1_blocked",
        approved_stages=["ingest", "frame", "risk_set", "sample", "estimate", "timing"],
        incomplete_items=[{"id": "block_est_timing", "blocks_stages": ["estimate"], "resolved": False}],
    )
    scan_calls = []
    idx_calls = []
    orig_scan = run_main.scan_pair_steps
    orig_idx = run_main.pair_index

    def spy_scan(*args, **kwargs):
        scan_calls.append((args, kwargs))
        return orig_scan(*args, **kwargs)

    def spy_idx(*args, **kwargs):
        idx_calls.append((args, kwargs))
        return orig_idx(*args, **kwargs)

    monkeypatch.setattr(run_main, "scan_pair_steps", spy_scan)
    monkeypatch.setattr(run_main, "pair_index", spy_idx)

    out_dir = tmp_path / "out_f1_blocked"
    with pytest.raises(GateError) as exc:
        run_main.run(
            str(env["manifest_path"]), str(env["pkgs_dir"]),
            str(env["dict_path"]), str(env["excl_path"]),
            str(out_dir), real_ok=True, timing=True, **env["trust_kwargs"],
        )
    assert exc.value.code == "GATE_INCOMPLETE_ITEM_BLOCKED"
    assert scan_calls == [], f"estimate 被阻塞时计时入口不应进入 scan_pair_steps: {len(scan_calls)}"
    assert idx_calls == [], f"estimate 被阻塞时计时入口不应进入 pair_index: {len(idx_calls)}"
    assert not (out_dir / "COMMIT.json").exists()

    # 未批准 estimate 时同样在算 Q 前拒绝
    env_unapproved = build_synthetic_real_trust_root(
        tmp_path / "f1_unapproved",
        approved_stages=["ingest", "frame", "risk_set", "sample", "timing"],
    )
    out_un = tmp_path / "out_f1_unapproved"
    with pytest.raises(GateError) as exc2:
        run_main.run(
            str(env_unapproved["manifest_path"]), str(env_unapproved["pkgs_dir"]),
            str(env_unapproved["dict_path"]), str(env_unapproved["excl_path"]),
            str(out_un), real_ok=True, timing=True, **env_unapproved["trust_kwargs"],
        )
    assert exc2.value.code == "GATE_STAGE_NOT_APPROVED"
    assert scan_calls == []
    assert idx_calls == []

    # 正向控制：批准且未阻塞 estimate 时计时入口正常完成提交
    monkeypatch.undo()
    env_ok = build_synthetic_real_trust_root(
        tmp_path / "f1_ok",
        approved_stages=["ingest", "frame", "risk_set", "sample", "estimate", "timing"],
    )
    out_ok = tmp_path / "out_f1_ok"
    meta_ok = run_main.run(
        str(env_ok["manifest_path"]), str(env_ok["pkgs_dir"]),
        str(env_ok["dict_path"]), str(env_ok["excl_path"]),
        str(out_ok), real_ok=True, timing=True, **env_ok["trust_kwargs"],
    )
    assert (out_ok / "COMMIT.json").is_file()
    assert "timing" in meta_ok


# ---- 2. 排除表空事件名凑数（新问题表第 2 条） ----

def test_final_2_exclusion_empty_pt_or_ingredient_rejected(tmp_path):
    """排除表含空事件名或空成分名时，闸门不将其计入唯一对数，且正式加载时拒绝。"""
    # 2a: 声明 2 对，实际为 one/PT-1 与 two/空事件名 -> 闸门拒绝
    env = build_synthetic_real_trust_root(tmp_path / "f2a")
    env["excl_path"].write_text(
        "diana_ingredient\tmeddra_pt\none\tPT-1\ntwo\t\n",
        encoding="utf-8",
    )
    man = json.loads(env["manifest_path"].read_text(encoding="utf-8"))
    man["exclusion"]["size_bytes"] = os.path.getsize(env["excl_path"])
    man["exclusion"]["sha256"] = sha256_file(str(env["excl_path"]))
    man["exclusion"]["expected_unique_pairs"] = 2
    _resign_manifest(env, man)
    with pytest.raises(GateError) as exc:
        authorize(
            mode="real", stage="ingest",
            manifest_path=str(env["manifest_path"]),
            packages_dir=str(env["pkgs_dir"]),
            dictionary_path=str(env["dict_path"]),
            exclusion_path=str(env["excl_path"]),
            **env["trust_kwargs"],
        )
    assert exc.value.code == "GATE_MANIFEST_INVALID"

    # 2b: 即使 expected_unique_pairs=1，正式加载 load_exclusion 遇到空事件名/空成分名行也必须拒绝
    man["exclusion"]["expected_unique_pairs"] = 1
    _resign_manifest(env, man)
    grant = authorize(
        mode="real", stage="ingest",
        manifest_path=str(env["manifest_path"]),
        packages_dir=str(env["pkgs_dir"]),
        dictionary_path=str(env["dict_path"]),
        exclusion_path=str(env["excl_path"]),
        **env["trust_kwargs"],
    )
    with pytest.raises(GateError) as exc_load:
        run_main.load_exclusion(str(env["excl_path"]), grant=grant)
    assert exc_load.value.code == "GATE_MANIFEST_INVALID"

    # 2c: 空成分名行同样拒绝
    env_empty_ing = build_synthetic_real_trust_root(tmp_path / "f2c")
    env_empty_ing["excl_path"].write_text(
        "diana_ingredient\tmeddra_pt\none\tPT-1\n\tPT-2\n",
        encoding="utf-8",
    )
    man_c = json.loads(env_empty_ing["manifest_path"].read_text(encoding="utf-8"))
    man_c["exclusion"]["size_bytes"] = os.path.getsize(env_empty_ing["excl_path"])
    man_c["exclusion"]["sha256"] = sha256_file(str(env_empty_ing["excl_path"]))
    man_c["exclusion"]["expected_unique_pairs"] = 1
    _resign_manifest(env_empty_ing, man_c)
    grant_c = authorize(
        mode="real", stage="ingest",
        manifest_path=str(env_empty_ing["manifest_path"]),
        packages_dir=str(env_empty_ing["pkgs_dir"]),
        dictionary_path=str(env_empty_ing["dict_path"]),
        exclusion_path=str(env_empty_ing["excl_path"]),
        **env_empty_ing["trust_kwargs"],
    )
    with pytest.raises(GateError) as exc_ing:
        run_main.load_exclusion(str(env_empty_ing["excl_path"]), grant=grant_c)
    assert exc_ing.value.code == "GATE_MANIFEST_INVALID"


# ---- 3. 显式预期身份替换凭据身份 & 同信任根 descriptive 汇总 full 包（第 7 条） ----

def test_final_3_expected_run_id_must_match_grant_and_same_root_desc_works(tmp_path):
    """传入 expected_run_id 不得替换凭据 run_id；同一信任根的 descriptive 凭据可正常汇总 full 包。"""
    env_a = build_synthetic_real_trust_root(tmp_path / "f3_a")
    out_a = tmp_path / "out_f3_a"
    meta_a = run_main.run(
        str(env_a["manifest_path"]), str(env_a["pkgs_dir"]),
        str(env_a["dict_path"]), str(env_a["excl_path"]),
        str(out_a), real_ok=True, stage="full", **env_a["trust_kwargs"],
    )
    run_id_a = meta_a["run_id"]

    # 构造不同信任根 B
    env_b = build_synthetic_real_trust_root(tmp_path / "f3_b")
    env_b["prereg_path"].write_text("# Distinct Prereg B for final 3\n", encoding="utf-8")
    seal_b = json.loads(env_b["seal_path"].read_text(encoding="utf-8"))
    seal_b["prereg_sha256"] = sha256_file(str(env_b["prereg_path"]))
    env_b["seal_path"].write_text(json.dumps(seal_b, indent=1, sort_keys=True), encoding="utf-8")
    rel_b = json.loads(env_b["release_path"].read_text(encoding="utf-8"))
    rel_b["prereg_seal_sha256"] = sha256_file(str(env_b["seal_path"]))
    _resign_release(env_b, rel_b)

    grant_b = authorize(
        mode="real", stage="descriptive",
        manifest_path=str(env_b["manifest_path"]),
        packages_dir=str(env_b["pkgs_dir"]),
        dictionary_path=str(env_b["dict_path"]),
        exclusion_path=str(env_b["excl_path"]),
        **env_b["trust_kwargs"],
    )
    # 持有 B 凭据 + 传入 A 的 expected_run_id -> 必须拒绝串用
    with pytest.raises(GateError) as exc_cross:
        run_main.summarize_committed_bundle(
            str(out_a), grant=grant_b, expected_run_id=run_id_a
        )
    assert exc_cross.value.code == "GATE_PROVENANCE_CONFLICT"

    # 同一信任根 A 另领 descriptive 凭据 -> 正常汇总 A 的 full 包（默认与显式传 run_id_a 均通过）
    grant_a_desc = authorize(
        mode="real", stage="descriptive",
        manifest_path=str(env_a["manifest_path"]),
        packages_dir=str(env_a["pkgs_dir"]),
        dictionary_path=str(env_a["dict_path"]),
        exclusion_path=str(env_a["excl_path"]),
        **env_a["trust_kwargs"],
    )
    summary_default = run_main.summarize_committed_bundle(str(out_a), grant=grant_a_desc)
    assert summary_default["run_id"] == run_id_a
    assert summary_default["r"] == meta_a["stages"]["8_main"]["r"]

    summary_explicit = run_main.summarize_committed_bundle(
        str(out_a), grant=grant_a_desc, expected_run_id=run_id_a
    )
    assert summary_explicit["run_id"] == run_id_a


# ---- 4. 批量敏感性入口接受外部指定的分析对象（第 10 条 HIGH） ----

def test_final_4_batch_sensitivity_rejects_external_objects(tmp_path):
    """正式凭据下批量入口 run_all_for_pipeline 与单项入口一样拒绝外部传入的 store/sample/H。"""
    env = build_synthetic_real_trust_root(tmp_path / "f4")
    real_sens_grant = authorize(
        mode="real", stage="sensitivity",
        manifest_path=str(env["manifest_path"]),
        packages_dir=str(env["pkgs_dir"]),
        dictionary_path=str(env["dict_path"]),
        exclusion_path=str(env["excl_path"]),
        **env["trust_kwargs"],
    )
    fake_store = CaseStore(parse_mod.IngredientMap())
    fake_store.finalize(12)

    with pytest.raises(GateError) as exc_batch:
        sensitivity.run_all_for_pipeline(
            fake_store, [], [("bogus", "BOGUS")], H=1, grant=real_sens_grant
        )
    assert exc_batch.value.code == "GATE_SPEC_OVERRIDE_FORBIDDEN"

    # 非夹具合成凭据同样不能绕过上下文检查
    zp = tmp_path / "syn_p9.zip"
    write_min_zip(zp)
    syn_non_fixture_grant = authorize(
        mode="synthetic", stage="sensitivity",
        allow_single_package_synthetic=True,
        bound_packages=[(9, str(zp))],
        fixture_only=False,
    )
    with pytest.raises(GateError) as exc_syn_single:
        sensitivity.run_sensitivity(
            "role_PS_SS_only", fake_store, [], H=1,
            grant=syn_non_fixture_grant, pairs=[("bogus", "BOGUS")],
        )
    assert exc_syn_single.value.code == "GATE_SPEC_OVERRIDE_FORBIDDEN"

    with pytest.raises(GateError) as exc_syn_batch:
        sensitivity.run_all_for_pipeline(
            fake_store, [], [("bogus", "BOGUS")], H=1, grant=syn_non_fixture_grant
        )
    assert exc_syn_batch.value.code == "GATE_SPEC_OVERRIDE_FORBIDDEN"


# ---- 5. 阻塞项被列为已计算（第 10 条 MEDIUM） ----

def test_final_5_blocked_items_not_in_computed_items(tmp_path):
    """run_meta.json 的 computed_items 只列真正算出结果的项，阻塞项单列为 blocked_items。"""
    env = build_synthetic_real_trust_root(tmp_path / "f5")
    out = tmp_path / "out_f5"
    run_main.run(
        str(env["manifest_path"]), str(env["pkgs_dir"]),
        str(env["dict_path"]), str(env["excl_path"]),
        str(out), real_ok=True, stage="full", **env["trust_kwargs"],
    )
    meta = json.loads((out / "run_meta.json").read_text(encoding="utf-8"))
    sens_json = json.loads((out / "sensitivity.json").read_text(encoding="utf-8"))

    assert sens_json["results"]["rxnorm_dictionary"]["status"] == "blocked_pending_author_decision"
    sens_meta = meta["stages"]["9_descriptive"]["sensitivity"]
    assert "rxnorm_dictionary" not in sens_meta["computed_items"]
    assert len(sens_meta["computed_items"]) == 8
    assert sens_meta.get("blocked_items") == ["rxnorm_dictionary"]
    assert sens_json.get("computed_items") == sens_meta["computed_items"]
    assert sens_json.get("blocked_items") == sens_meta["blocked_items"]


# ---- 6. 敏感性第 8 项 B 路按首次公开包号而非回排日期（第 13 条） ----

def _write_rich(path, *, demo=(), drug=(), reac=()):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("SYNTHETIC_MARKER.txt", "synthetic\n")
        z.writestr("ascii/demo.txt", FULL_DEMO_HDR + "\n" + "\n".join(demo) + ("\n" if demo else ""))
        z.writestr("ascii/drug.txt", DRUG_HDR + "\n" + "\n".join(drug) + ("\n" if drug else ""))
        z.writestr("ascii/reac.txt", REAC_HDR + "\n" + "\n".join(reac) + ("\n" if reac else ""))


class _KnownMap(parse_mod.IngredientMap):
    def __init__(self, known):
        super().__init__(None)
        self._known = known

    def map_record(self, row, counters):
        k = parse_mod.normalize_drug_key(row.get("prod_ai") or row.get("drugname") or "")
        return frozenset(self._known[k]) if k in self._known else None


def test_final_6_sens8_path_b_uses_first_public_package(tmp_path):
    """3 个目标病例首次在第 9 包公开、首报日期回排到第 5 包，另 10 个窗内背景病例，H=4 -> 三路均在第 1 步达阈。"""
    bg_d = [f"700{k}$700{k}$1$20141115$20141115$20141115$20141115" for k in range(1, 11)]
    bg_dr = [f"700{k}$700{k}$1$PS$bg_{k}$" for k in range(1, 11)]
    bg_r = [f"700{k}$700{k}$BGPT_{k}$" for k in range(1, 11)]

    p9 = tmp_path / "p9.zip"
    _write_rich(
        p9,
        demo=bg_d + [
            f"{k}$80{k}$1$20131115$20131115$20141115$20141115" for k in (1, 2, 3)
        ],
        drug=bg_dr + [f"{k}$80{k}$1$PS$ing1$" for k in (1, 2, 3)],
        reac=bg_r + [f"{k}$80{k}$PT1$" for k in (1, 2, 3)],
    )
    p12 = tmp_path / "p12.zip"
    _write_rich(p12)

    grant = authorize(
        mode="synthetic", stage="full",
        allow_single_package_synthetic=True,
        bound_packages=[(9, str(p9)), (12, str(p12))],
        fixture_only=True,
    )
    st = CaseStore(_KnownMap({"ing1": ["ing1"]}))
    for g, p in ((9, p9), (12, p12)):
        with zipfile.ZipFile(str(p)) as zf:
            st.ingest_package(g, zf, grant=grant)
    st.finalize(12)

    res = sensitivity.run_sensitivity(
        "first_cross_case_cohort", st, list(st.caseids()), H=4,
        grant=grant, pairs=[("ing1", "PT1")],
    )
    pair_res = res["pairs"][("ing1", "PT1")]
    assert pair_res["A"] == 1
    assert pair_res["B"] == 1, f"B 路应按首次实际公开包号判定为第 1 步达阈，实际: {pair_res}"
    assert pair_res["Bp"] == 1
    assert pair_res["delta"] == 0


# ---- 7. 模板待决定项只阻塞第 2、3、7、5 项，不阻塞整个敏感性阶段（第 15 条） ----

def test_final_7_template_pending_decisions_block_only_5(tmp_path):
    """载入 release.template.json 的待决定项后，仅阻塞第 5 项（RxNorm），其余 8 项照常计算并提交（第 2、3、7 项已于 2026-11-26 由作者决定）。"""
    tpl_path = Path(PROJECT_ROOT) / "work" / "candidate" / "release.template.json"
    tpl = json.loads(tpl_path.read_text(encoding="utf-8"))

    env = build_synthetic_real_trust_root(
        tmp_path / "f7",
        approved_stages=tpl["approved_stages"],
        pending_author_decisions=tpl["pending_author_decisions"],
    )
    out = tmp_path / "out_f7"
    meta = run_main.run(
        str(env["manifest_path"]), str(env["pkgs_dir"]),
        str(env["dict_path"]), str(env["excl_path"]),
        str(out), real_ok=True, stage="full", **env["trust_kwargs"],
    )
    assert (out / "COMMIT.json").is_file()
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

    # 提交包可由同一信任根的 descriptive 凭据正常汇总
    grant_desc = authorize(
        mode="real", stage="descriptive",
        manifest_path=str(env["manifest_path"]),
        packages_dir=str(env["pkgs_dir"]),
        dictionary_path=str(env["dict_path"]),
        exclusion_path=str(env["excl_path"]),
        **env["trust_kwargs"],
    )
    summary = run_main.summarize_committed_bundle(str(out), grant=grant_desc)
    assert summary["run_id"] == meta["run_id"]
