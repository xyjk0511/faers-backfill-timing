# -*- coding: utf-8 -*-
"""登记后第 2 轮修复（postreg-fix2）回归测试。

覆盖 work/postreg-fix2/TASK_FIX2.md 本轮修复项：
1. 条目 1（HIGH／A）：Harpaz 参照表矛盾标签/重复键/非法标签拒绝（authorize、load_harpaz_reference、
   verify_committed_bundle），以及冻结参照映射表绑定、独立摘要进 run_id/input_fingerprint
   与 summarize_committed_bundle 逐项核验（参照键、成分、标签、事件分组）。
3. 条目 3（MEDIUM／C）：含引号（及含制表符）成分名在写入与汇总解析为同一个键，普通键逐字节不变。
4. 条目 4（MEDIUM／A）：计时遇质量超限时 run_meta.json 与 COMMIT.json 的 primary_decidable
   均为 null 且一致；主分析汇总器拒绝消费计时包（不论两件式还是五件式）。

注：条目 2（HIGH／A，`full` 阶段省略两张 Harpaz 映射表时拒绝运行并移除回退）与已有 10 个测试文件
中的 20+ 项既有测试直接冲突（包括真模式 CLI `test_agy2_3b`、十余项真模式 `run_main.run(..., stage="full")`、
`test_critical1` 与显式断言回退结果的 `test_special_exclusion_actually_filters_eligible_pair`），
按“已有测试文件一个字节都不改”规则已停止并在 DONE_FIX2.md 第三节列出完整冲突证据。
"""
import csv
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

ANALYSIS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import gate
import run_main
import spec
from gate import GateError, authorize, sha256_file, verify_committed_bundle
from trust_helpers import build_synthetic_real_trust_root, write_min_zip


def _write_tsv(path: Path, rows):
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, delimiter="\t", lineterminator="\n")
        w.writerows(rows)


def _resign_release(env, rel_obj):
    env["release_path"].write_text(
        json.dumps(rel_obj, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    env["root_digest_path"].write_text(
        sha256_file(str(env["release_path"])) + "\n", encoding="utf-8"
    )


def _refresh_commit_artifact(bundle_dir: Path, filename: str):
    fp = bundle_dir / filename
    cm_p = bundle_dir / "COMMIT.json"
    cm = json.loads(cm_p.read_text(encoding="utf-8"))
    cm["artifacts"][filename]["size_bytes"] = os.path.getsize(fp)
    cm["artifacts"][filename]["sha256"] = sha256_file(str(fp))
    cm_p.write_text(
        json.dumps(cm, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def _build_33_world(tmp_path: Path, *, extra_by_g=None, dict_rows=(),
                    excl_rows=(), bad_demo_g1=False):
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
    _write_tsv(dp, [("drugname_key", "ingredients", "n_ingredients", "n_records"), *dict_rows])

    ep = tmp_path / "exclusion.tsv"
    _write_tsv(ep, [("diana_ingredient", "meddra_pt"), *excl_rows])
    return mp, pkgs_dir, dp, ep


def _attach_harpaz_to_real_env(env, *, pairs_rows, events_rows, excl_rows,
                               bind_in_manifest=True):
    """在合成真实模式信任根中写入一致的排除表与 Harpaz 参照映射表，并重签清单/放行记录。"""
    ctrl_dir = env["manifest_path"].parent
    _write_tsv(env["excl_path"], [("diana_ingredient", "meddra_pt"), *excl_rows])
    hp = ctrl_dir / "harpaz_pairs_mapped.tsv"
    he = ctrl_dir / "harpaz_event_to_pt.tsv"
    _write_tsv(
        hp,
        [("drug_concept_name", "diana_ingredients", "event_concept_name", "label"), *pairs_rows],
    )
    _write_tsv(he, [("event_concept_name", "meddra_pt"), *events_rows])

    man = json.loads(env["manifest_path"].read_text(encoding="utf-8"))
    man["exclusion"]["size_bytes"] = os.path.getsize(env["excl_path"])
    man["exclusion"]["sha256"] = sha256_file(str(env["excl_path"]))
    if bind_in_manifest:
        man["harpaz_pairs_mapped"] = {
            "filename": hp.name,
            "size_bytes": os.path.getsize(hp),
            "sha256": sha256_file(str(hp)),
        }
        man["harpaz_event_to_pt"] = {
            "filename": he.name,
            "size_bytes": os.path.getsize(he),
            "sha256": sha256_file(str(he)),
        }
    env["manifest_path"].write_text(
        json.dumps(man, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    rel = json.loads(env["release_path"].read_text(encoding="utf-8"))
    rel["frozen_input_manifest_sha256"] = sha256_file(str(env["manifest_path"]))
    _resign_release(env, rel)
    return hp, he


# ============================================================================
# 1a. 条目 1（HIGH／A）：Harpaz 参照矛盾标签、重复键、非法标签拒绝（读端 + 验包）
# ============================================================================

def test_fix2_1a_harpaz_conflicting_and_duplicate_labels_rejected(tmp_path):
    """同一药物-事件键同时出现 positive/negative 时必须在读取时拒绝，不能写入参照表、不能通过验包。"""
    g9_demo = [f"8100{k}$8100{k}$1$20141115$20141115" for k in range(1, 4)]
    g9_drug = [f"8100{k}$8100{k}$1$PS$plain drug$" for k in range(1, 4)]
    g9_reac = [f"8100{k}$8100{k}$MAIN_PT$" for k in range(1, 4)]
    work = tmp_path / "w1a"
    mp, pkgs, dp, ep = _build_33_world(
        work,
        extra_by_g={9: (g9_demo, g9_drug, g9_reac)},
        dict_rows=[("plain drug", "ing_main", 1, 1)],
        excl_rows=[("ref_ing", "PT1"), ("ref_ing", "PT2"), ("ref_ing2", "PT1"), ("ref_ing2", "PT2")],
    )
    he = work / "harpaz_event_to_pt.tsv"
    _write_tsv(he, [("event_concept_name", "meddra_pt"), ("EventE", "PT1"), ("EventE", "PT2")])

    # 负对照 1：同一 (drug, event) 键同时有 positive 和 negative（展开排除集合仍相同）
    hp_conflict = work / "harpaz_pairs_conflict.tsv"
    _write_tsv(hp_conflict, [
        ("drug_concept_name", "diana_ingredients", "event_concept_name", "label"),
        ("DrugA", "ref_ing", "EventE", "positive"),
        ("DrugA", "ref_ing", "EventE", "negative"),
        ("DrugB", "ref_ing2", "EventE", "negative"),
    ])
    out_conflict = tmp_path / "out_conflict"
    with pytest.raises(GateError) as e_run:
        run_main.run(
            str(mp), str(pkgs), str(dp), str(ep), str(out_conflict),
            synthetic_window_size=33,
            harpaz_pairs_path=str(hp_conflict),
            harpaz_events_path=str(he),
        )
    assert e_run.value.code == "GATE_SPEC_CONFLICT"
    assert "conflicting_label" in e_run.value.check
    assert not out_conflict.exists()

    # 库函数直接读取也必须拒绝矛盾标签
    g_aux = authorize(
        mode="synthetic", stage="ingest",
        allow_single_package_synthetic=True,
        bound_aux_files={
            "harpaz_pairs_mapped": str(hp_conflict),
            "harpaz_event_to_pt": str(he),
        },
        fixture_only=True,
    )
    with pytest.raises(GateError) as e_load:
        run_main.load_harpaz_reference(str(hp_conflict), str(he), grant=g_aux)
    assert e_load.value.code == "GATE_SPEC_CONFLICT"
    assert "conflicting_label" in e_load.value.check

    # 负对照 2：大小写/空白规范化后的重复同标签键也必须拒绝
    hp_dup = work / "harpaz_pairs_dup.tsv"
    _write_tsv(hp_dup, [
        ("drug_concept_name", "diana_ingredients", "event_concept_name", "label"),
        ("DrugA", "ref_ing", "EventE", "positive"),
        ("  druga ", "ref_ing", "evente", "positive"),
        ("DrugB", "ref_ing2", "EventE", "negative"),
    ])
    with pytest.raises(GateError) as e_dup:
        authorize(
            mode="synthetic", stage="full",
            manifest_path=str(mp), packages_dir=str(pkgs),
            dictionary_path=str(dp), exclusion_path=str(ep),
            synthetic_window_size=33,
            harpaz_pairs_path=str(hp_dup),
            harpaz_events_path=str(he),
        )
    assert e_dup.value.code == "GATE_MANIFEST_INVALID"
    assert "duplicate_pair" in e_dup.value.check

    # 负对照 3：非法标签必须拒绝
    hp_badlbl = work / "harpaz_pairs_badlbl.tsv"
    _write_tsv(hp_badlbl, [
        ("drug_concept_name", "diana_ingredients", "event_concept_name", "label"),
        ("DrugA", "ref_ing", "EventE", "maybe"),
        ("DrugB", "ref_ing2", "EventE", "negative"),
    ])
    with pytest.raises(GateError) as e_lbl:
        authorize(
            mode="synthetic", stage="full",
            manifest_path=str(mp), packages_dir=str(pkgs),
            dictionary_path=str(dp), exclusion_path=str(ep),
            synthetic_window_size=33,
            harpaz_pairs_path=str(hp_badlbl),
            harpaz_events_path=str(he),
        )
    assert e_lbl.value.code == "GATE_MANIFEST_INVALID"
    assert "invalid_label" in e_lbl.value.check

    # 正例：无冲突的 2 个唯一药物-事件对顺利提交并通过验包与汇总
    hp_ok = work / "harpaz_pairs_ok.tsv"
    _write_tsv(hp_ok, [
        ("drug_concept_name", "diana_ingredients", "event_concept_name", "label"),
        ("DrugA", "ref_ing", "EventE", "positive"),
        ("DrugB", "ref_ing2", "EventE", "negative"),
    ])
    out_ok = tmp_path / "out_ok"
    meta_ok = run_main.run(
        str(mp), str(pkgs), str(dp), str(ep), str(out_ok),
        synthetic_window_size=33,
        harpaz_pairs_path=str(hp_ok),
        harpaz_events_path=str(he),
    )
    crec = verify_committed_bundle(str(out_ok), expected_mode="synthetic")
    assert len(crec["artifacts"]) == len(gate.FULL_STAGE_ARTIFACTS)
    assert meta_ok["stages"]["9_descriptive"]["harpaz_reference"]["n_evaluated"] == 2
    assert "harpaz_pairs_mapped_sha256" in meta_ok["input_fingerprint"]
    assert "harpaz_event_to_pt_sha256" in meta_ok["input_fingerprint"]

    # 负对照 4：即使人为往 harpaz_reference.tsv 塞入矛盾标签并重写 COMMIT.json，验包也必须拒绝
    tampered = tmp_path / "out_tampered_conflict"
    shutil.copytree(out_ok, tampered)
    ref_p = tampered / "harpaz_reference.tsv"
    with open(ref_p, "r", encoding="utf-8", newline="") as f:
        rows = list(csv.reader(f, delimiter="\t"))
    rows.append(["DrugA", "ref_ing", "EventE", "negative", "2", "22", "22", "22", "0"])
    _write_tsv(ref_p, rows)
    _refresh_commit_artifact(tampered, "harpaz_reference.tsv")
    with pytest.raises(GateError) as e_ver:
        verify_committed_bundle(str(tampered), expected_mode="synthetic")
    assert e_ver.value.code == "GATE_BUNDLE_CORRUPT"
    assert "conflicting_label" in e_ver.value.check


# ============================================================================
# 1b. 条目 1 缺口（复审第 4 项）：参照键、标签、事件分组与冻结映射表逐项校验
# ============================================================================

def test_fix2_1b_harpaz_frozen_mapping_binding_and_itemwise_verification(tmp_path):
    """参照键、标签和事件分组须与冻结参照映射表绑定并逐项校验，摘要进入 run_id 与 input_fingerprint。"""
    excl_rows = [("syn-ing-excl", "SYN-PT-1"), ("syn-ing-excl", "SYN-PT-2")]
    pairs_pos = [("SynDrugRef", "syn-ing-excl", "SynEvent", "positive")]
    events_grp = [("SynEvent", "SYN-PT-1"), ("SynEvent", "SYN-PT-2")]

    # 正例：真实模式信任根在清单中冻结两张参照映射表 -> 运行、验包、逐项汇总全部通过
    env = build_synthetic_real_trust_root(tmp_path / "r1b_ok")
    hp, he = _attach_harpaz_to_real_env(
        env, pairs_rows=pairs_pos, events_rows=events_grp, excl_rows=excl_rows,
        bind_in_manifest=True,
    )
    out = tmp_path / "out_r1b_ok"
    meta = run_main.run(
        str(env["manifest_path"]), str(env["pkgs_dir"]),
        str(env["dict_path"]), str(env["excl_path"]),
        str(out), real_ok=True, stage="full",
        harpaz_pairs_path=str(hp), harpaz_events_path=str(he),
        **env["trust_kwargs"],
    )
    crec = verify_committed_bundle(str(out), expected_mode="real")
    hp_sha = sha256_file(str(hp))
    he_sha = sha256_file(str(he))
    assert crec["provenance"]["harpaz_pairs_mapped_sha256"] == hp_sha
    assert crec["provenance"]["harpaz_event_to_pt_sha256"] == he_sha
    assert meta["input_fingerprint"]["harpaz_pairs_mapped_sha256"] == hp_sha
    assert meta["input_fingerprint"]["harpaz_event_to_pt_sha256"] == he_sha

    desc_grant = authorize(
        mode="real", stage="descriptive",
        manifest_path=str(env["manifest_path"]),
        packages_dir=str(env["pkgs_dir"]),
        dictionary_path=str(env["dict_path"]),
        exclusion_path=str(env["excl_path"]),
        harpaz_pairs_path=str(hp),
        harpaz_events_path=str(he),
        **env["trust_kwargs"],
    )
    assert desc_grant.run_id == meta["run_id"]
    summary = run_main.summarize_committed_bundle(str(out), grant=desc_grant)
    assert summary["run_id"] == meta["run_id"]
    assert summary["stage"] == "full"

    # 负对照 1：保持展开排除集合完全不变，仅把标签从 positive 改成 negative -> 冻结哈希核验拒绝
    hp_flipped = tmp_path / "harpaz_pairs_mapped.tsv"
    _write_tsv(hp_flipped, [
        ("drug_concept_name", "diana_ingredients", "event_concept_name", "label"),
        ("SynDrugRef", "syn-ing-excl", "SynEvent", "negative"),
    ])
    with pytest.raises(GateError) as e_flip:
        authorize(
            mode="real", stage="full",
            manifest_path=str(env["manifest_path"]),
            packages_dir=str(env["pkgs_dir"]),
            dictionary_path=str(env["dict_path"]),
            exclusion_path=str(env["excl_path"]),
            harpaz_pairs_path=str(hp_flipped),
            harpaz_events_path=str(he),
            **env["trust_kwargs"],
        )
    assert e_flip.value.code in ("GATE_INPUT_HASH_MISMATCH", "GATE_INPUT_SIZE_MISMATCH")

    # 负对照 2：保持展开排除集合完全不变，但拆分事件分组（SynEvent -> SynEv1 + SynEv2）-> 冻结哈希核验拒绝
    hp_split = tmp_path / "split_dir" / "harpaz_pairs_mapped.tsv"
    he_split = tmp_path / "split_dir" / "harpaz_event_to_pt.tsv"
    hp_split.parent.mkdir(parents=True, exist_ok=True)
    _write_tsv(hp_split, [
        ("drug_concept_name", "diana_ingredients", "event_concept_name", "label"),
        ("SynDrugRef", "syn-ing-excl", "SynEv1", "positive"),
        ("SynDrugRef", "syn-ing-excl", "SynEv2", "positive"),
    ])
    _write_tsv(he_split, [
        ("event_concept_name", "meddra_pt"),
        ("SynEv1", "SYN-PT-1"),
        ("SynEv2", "SYN-PT-2"),
    ])
    with pytest.raises(GateError) as e_grp:
        authorize(
            mode="real", stage="full",
            manifest_path=str(env["manifest_path"]),
            packages_dir=str(env["pkgs_dir"]),
            dictionary_path=str(env["dict_path"]),
            exclusion_path=str(env["excl_path"]),
            harpaz_pairs_path=str(hp_split),
            harpaz_events_path=str(he_split),
            **env["trust_kwargs"],
        )
    assert e_grp.value.code in ("GATE_INPUT_HASH_MISMATCH", "GATE_INPUT_SIZE_MISMATCH")

    # 负对照 3：即使清单未列两张映射表，仅修改标签也必须产生不同的正式 run_id
    env_unpinned = build_synthetic_real_trust_root(tmp_path / "r1b_unpinned")
    hp_u1, he_u = _attach_harpaz_to_real_env(
        env_unpinned, pairs_rows=pairs_pos, events_rows=events_grp, excl_rows=excl_rows,
        bind_in_manifest=False,
    )
    hp_u2 = tmp_path / "r1b_unpinned" / "harpaz_pairs_neg.tsv"
    _write_tsv(hp_u2, [
        ("drug_concept_name", "diana_ingredients", "event_concept_name", "label"),
        ("SynDrugRef", "syn-ing-excl", "SynEvent", "negative"),
    ])
    g_u1 = authorize(
        mode="real", stage="full",
        manifest_path=str(env_unpinned["manifest_path"]),
        packages_dir=str(env_unpinned["pkgs_dir"]),
        dictionary_path=str(env_unpinned["dict_path"]),
        exclusion_path=str(env_unpinned["excl_path"]),
        harpaz_pairs_path=str(hp_u1),
        harpaz_events_path=str(he_u),
        **env_unpinned["trust_kwargs"],
    )
    g_u2 = authorize(
        mode="real", stage="full",
        manifest_path=str(env_unpinned["manifest_path"]),
        packages_dir=str(env_unpinned["pkgs_dir"]),
        dictionary_path=str(env_unpinned["dict_path"]),
        exclusion_path=str(env_unpinned["excl_path"]),
        harpaz_pairs_path=str(hp_u2),
        harpaz_events_path=str(he_u),
        **env_unpinned["trust_kwargs"],
    )
    assert g_u1.run_id != g_u2.run_id

    # 负对照 4：结果包内 harpaz_reference.tsv 与 run_meta.json 同步把标签改成 negative 并重算 COMMIT 哈希
    # -> summarize_committed_bundle 逐项比对冻结参照映射表必须拒绝
    for field_name, mutate_row, mutate_meta in [
        (
            "label",
            lambda r: r.__setitem__(3, "negative"),
            lambda p: p.__setitem__("label", "negative"),
        ),
        (
            "n_pts",
            lambda r: r.__setitem__(4, "1"),
            lambda p: p.__setitem__("n_pts", 1),
        ),
        (
            "event_concept_name",
            lambda r: r.__setitem__(2, "WrongEvent"),
            lambda p: p.__setitem__("event_concept_name", "WrongEvent"),
        ),
    ]:
        bad_dir = tmp_path / f"out_r1b_tamper_{field_name}"
        shutil.copytree(out, bad_dir)
        ref_p = bad_dir / "harpaz_reference.tsv"
        with open(ref_p, "r", encoding="utf-8", newline="") as f:
            rows = list(csv.reader(f, delimiter="\t"))
        mutate_row(rows[1])
        _write_tsv(ref_p, rows)
        rm_p = bad_dir / "run_meta.json"
        rm = json.loads(rm_p.read_text(encoding="utf-8"))
        mutate_meta(rm["stages"]["9_descriptive"]["harpaz_reference"]["pairs"][0])
        rm_p.write_text(
            json.dumps(rm, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        _refresh_commit_artifact(bad_dir, "harpaz_reference.tsv")
        _refresh_commit_artifact(bad_dir, "run_meta.json")
        with pytest.raises(GateError) as e_item:
            run_main.summarize_committed_bundle(str(bad_dir), grant=desc_grant)
        assert e_item.value.code == "GATE_SPEC_CONFLICT", (field_name, e_item.value)
        assert "harpaz_reference" in e_item.value.check


# ============================================================================
# 3. 条目 3（MEDIUM／C）：含引号成分名在写入与汇总解析为同一个键
# ============================================================================

def test_fix2_3_quoted_ingredient_and_ordinary_keys_consistency(tmp_path):
    """含引号药名映射到含引号成分 compound "a" 时，运行、验包与官方汇总必须一致解析为同一个键。"""
    n_quoted = 'agent "q"'
    n_plain = "plain drug"
    n_tab = "drug with tab"
    g9_demo, g9_drug, g9_reac = [], [], []
    for k in range(1, 4):
        g9_demo.append(f"8310{k}$8310{k}$1$20141115$20141115")
        g9_drug.append(f"8310{k}$8310{k}$1$PS${n_quoted}$")
        g9_reac.append(f"8310{k}$8310{k}$PT_Q$")
    for k in range(4, 7):
        g9_demo.append(f"8310{k}$8310{k}$1$20141115$20141115")
        g9_drug.append(f"8310{k}$8310{k}$1$PS${n_plain}$")
        g9_reac.append(f"8310{k}$8310{k}$PT_P$")
    for k in range(7, 10):
        g9_demo.append(f"8310{k}$8310{k}$1$20141115$20141115")
        g9_drug.append(f"8310{k}$8310{k}$1$PS${n_tab}$")
        g9_reac.append(f"8310{k}$8310{k}$PT_T$")

    work = tmp_path / "w3"
    mp, pkgs, dp, ep = _build_33_world(
        work,
        extra_by_g={9: (g9_demo, g9_drug, g9_reac)},
        dict_rows=[
            (n_quoted, 'compound "a"', 1, 1),
            (n_plain, "plain-ing", 1, 1),
            (n_tab, "alpha\tbeta", 1, 1),
        ],
    )
    out = tmp_path / "out_quoted"
    meta = run_main.run(
        str(mp), str(pkgs), str(dp), str(ep), str(out),
        synthetic_window_size=33,
    )
    assert meta["stages"]["6_sample"]["r"] == 3
    crec = verify_committed_bundle(str(out), expected_mode="synthetic")
    assert len(crec["artifacts"]) == len(gate.FULL_STAGE_ARTIFACTS)

    # 正例：官方汇总必须成功解析 3 个对（含 compound "a" 与 alpha\tbeta），不再报 sample_vs_results_key_set
    desc_grant = authorize(
        mode="synthetic", stage="descriptive",
        manifest_path=str(mp), packages_dir=str(pkgs),
        dictionary_path=str(dp), exclusion_path=str(ep),
        synthetic_window_size=33,
    )
    summary = run_main.summarize_committed_bundle(str(out), grant=desc_grant)
    assert summary["r"] == 3

    # 普通键行保持裸 TSV 写法（不额外加引号）
    sample_raw = (out / "analysis_sample.tsv").read_text(encoding="utf-8")
    assert "\nplain-ing\tPT_P\n" in sample_raw
    results_raw = (out / "results.tsv").read_text(encoding="utf-8")
    assert "\nplain-ing\tPT_P\t" in results_raw

    # 负对照：篡改 results.tsv 中含引号成分的主键并刷新 COMMIT.json -> 汇总器仍报 GATE_INVALID_COUNTS
    tampered = tmp_path / "out_quoted_bad"
    shutil.copytree(out, tampered)
    res_p = tampered / "results.tsv"
    res_p.write_text(
        res_p.read_text(encoding="utf-8").replace('""a""', '""b""'),
        encoding="utf-8",
    )
    _refresh_commit_artifact(tampered, "results.tsv")
    with pytest.raises(GateError) as e_bad:
        run_main.summarize_committed_bundle(str(tampered), grant=desc_grant)
    assert e_bad.value.code == "GATE_INVALID_COUNTS"
    assert e_bad.value.check == "sample_vs_results_key_set"


# ============================================================================
# 4. 条目 4（MEDIUM／A）：计时遇质量超限 primary_decidable 一致且主分析汇总拒绝计时包
# ============================================================================

def test_fix2_4_timing_quality_over_limit_primary_decidable_and_summarizer_reject(tmp_path):
    """计时遇质量超限时 run_meta 与 COMMIT 的 primary_decidable 均为 null；主分析汇总拒绝两件式与五件式计时包。"""
    # 1. 质量超限世界（bad_demo_g1=True）
    work_bad = tmp_path / "w4_bad"
    mp_b, pkgs_b, dp_b, ep_b = _build_33_world(
        work_bad,
        bad_demo_g1=True,
        dict_rows=[("bg_drug_1", "bg_ing_1", 1, 1)],
    )
    desc_grant_bad = authorize(
        mode="synthetic", stage="descriptive",
        manifest_path=str(mp_b), packages_dir=str(pkgs_b),
        dictionary_path=str(dp_b), exclusion_path=str(ep_b),
        synthetic_window_size=33,
    )

    # 1a: stage="timing" 与 timing=True 两种写法均产出 primary_decidable=None 的两件式计时包
    for label, kw in [("stage_timing", {"stage": "timing"}), ("flag_timing", {"timing": True})]:
        out_tm = tmp_path / f"out_tm_early_{label}"
        meta_tm = run_main.run(
            str(mp_b), str(pkgs_b), str(dp_b), str(ep_b), str(out_tm),
            synthetic_window_size=33, **kw,
        )
        commit_tm = verify_committed_bundle(str(out_tm), expected_mode="synthetic")
        assert set(commit_tm["artifacts"].keys()) == set(gate.UNDECIDABLE_EARLY_ARTIFACTS)
        assert meta_tm["stage"] == "timing"
        assert commit_tm["stage"] == "timing"
        assert meta_tm["early_terminated"] is True
        assert commit_tm["early_terminated"] is True
        assert meta_tm["undecidable"] is True
        assert commit_tm["undecidable"] is True
        assert meta_tm["primary_decidable"] is None
        assert commit_tm["primary_decidable"] is None

        # 负对照：主分析汇总器必须拒绝两件式计时包
        with pytest.raises(GateError) as e_sum_tm2:
            run_main.summarize_committed_bundle(str(out_tm), grant=desc_grant_bad)
        assert e_sum_tm2.value.code == "GATE_WRONG_STAGE"

    # 负对照：若篡改 run_meta.json 使 primary_decidable=False（与 COMMIT.json 的 null 矛盾）-> 验包拒绝
    out_mismatch = tmp_path / "out_tm_mismatch"
    shutil.copytree(tmp_path / "out_tm_early_stage_timing", out_mismatch)
    rm_p = out_mismatch / "run_meta.json"
    rm = json.loads(rm_p.read_text(encoding="utf-8"))
    rm["primary_decidable"] = False
    rm_p.write_text(
        json.dumps(rm, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    _refresh_commit_artifact(out_mismatch, "run_meta.json")
    with pytest.raises(GateError) as e_mm:
        verify_committed_bundle(str(out_mismatch), expected_mode="synthetic")
    assert e_mm.value.code == "GATE_BUNDLE_CORRUPT"

    # 2. 正例对比：正常五件式计时包同样 primary_decidable=None，且主分析汇总器同样拒绝
    work_ok = tmp_path / "w4_ok"
    mp_ok, pkgs_ok, dp_ok, ep_ok = _build_33_world(
        work_ok,
        dict_rows=[("bg_drug_1", "bg_ing_1", 1, 1)],
    )
    out_tm5 = tmp_path / "out_tm_5file"
    meta_tm5 = run_main.run(
        str(mp_ok), str(pkgs_ok), str(dp_ok), str(ep_ok), str(out_tm5),
        timing=True, synthetic_window_size=33,
    )
    commit_tm5 = verify_committed_bundle(str(out_tm5), expected_mode="synthetic")
    assert set(commit_tm5["artifacts"].keys()) == set(gate.TIMING_STAGE_ARTIFACTS)
    assert meta_tm5["primary_decidable"] is None
    assert commit_tm5["primary_decidable"] is None
    desc_grant_ok = authorize(
        mode="synthetic", stage="descriptive",
        manifest_path=str(mp_ok), packages_dir=str(pkgs_ok),
        dictionary_path=str(dp_ok), exclusion_path=str(ep_ok),
        synthetic_window_size=33,
    )
    with pytest.raises(GateError) as e_sum_tm5:
        run_main.summarize_committed_bundle(str(out_tm5), grant=desc_grant_ok)
    assert e_sum_tm5.value.code == "GATE_WRONG_STAGE"

    # 3. 正例：full 阶段质量超限两件式终态 primary_decidable 均为 False，且主分析汇总器正常接受
    out_full_early = tmp_path / "out_full_early"
    meta_fe = run_main.run(
        str(mp_b), str(pkgs_b), str(dp_b), str(ep_b), str(out_full_early),
        stage="full", synthetic_window_size=33,
    )
    commit_fe = verify_committed_bundle(str(out_full_early), expected_mode="synthetic")
    assert meta_fe["primary_decidable"] is False
    assert commit_fe["primary_decidable"] is False
    summary_fe = run_main.summarize_committed_bundle(str(out_full_early), grant=desc_grant_bad)
    assert summary_fe["stage"] == "full"
    assert summary_fe["undecidable"] is True
    assert summary_fe["primary_decidable"] is False
    assert summary_fe["early_terminated"] is True
