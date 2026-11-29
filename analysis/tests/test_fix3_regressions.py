# -*- coding: utf-8 -*-
"""p03-faers 第 3 轮修复回归测试（对应 TASK_FIX3.md 1–18 项及 rev2-faers-gates.report.md 反例）。

先在现代码上运行确认失败（RED），再实施修复并全部转绿（GREEN）。
"""
import json
import math
import os
import shutil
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
import interval as interval_mod
import parse as parse_mod
import reference_enum
import run_main
import sensitivity
import spec
from gate import GateError, authorize, commit_bundle, sha256_file, verify_committed_bundle
from states import CaseStore
from trust_helpers import (
    DEMO_HDR,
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


# ---- CRITICAL 1: 阶段限制跟随实际计算，full 不是通配 ----

def test_fix3_1_stage_restriction_follows_actual_computation(tmp_path):
    """CRITICAL 1: 仅批准 ingest 且阻塞 estimate，或批准 full 但阻塞 estimate，
    主管道走到被阻塞/未批准步必须停止，绝不写 results.tsv / verdict.txt / COMMIT.json。"""
    # 1a: 只批准 ingest 并阻塞 estimate
    env1 = build_synthetic_real_trust_root(
        tmp_path / "c1a",
        approved_stages=["ingest"],
        incomplete_items=[{"id": "block_est", "blocks_stages": ["estimate"], "resolved": False}],
    )
    out1 = tmp_path / "out_c1a"
    with pytest.raises(GateError) as e1:
        run_main.run(
            str(env1["manifest_path"]), str(env1["pkgs_dir"]),
            str(env1["dict_path"]), str(env1["excl_path"]),
            str(out1), real_ok=True, stage="ingest", **env1["trust_kwargs"],
        )
    assert e1.value.code in ("GATE_STAGE_NOT_APPROVED", "GATE_WRONG_STAGE", "GATE_INCOMPLETE_ITEM_BLOCKED")
    assert not (out1 / "results.tsv").exists()
    assert not (out1 / "verdict.txt").exists()
    assert not (out1 / "COMMIT.json").exists()

    # 1b: 批准 full 但阻塞 estimate（full 不是通配）
    env2 = build_synthetic_real_trust_root(
        tmp_path / "c1b",
        approved_stages=["ingest", "frame", "risk_set", "sample", "estimate", "descriptive", "sensitivity", "full"],
        incomplete_items=[{"id": "block_est_full", "blocks_stages": ["estimate"], "resolved": False}],
    )
    out2 = tmp_path / "out_c1b"
    with pytest.raises(GateError) as e2:
        run_main.run(
            str(env2["manifest_path"]), str(env2["pkgs_dir"]),
            str(env2["dict_path"]), str(env2["excl_path"]),
            str(out2), real_ok=True, stage="full", **env2["trust_kwargs"],
        )
    assert e2.value.code == "GATE_INCOMPLETE_ITEM_BLOCKED"
    assert not (out2 / "results.tsv").exists()
    assert not (out2 / "verdict.txt").exists()
    assert not (out2 / "COMMIT.json").exists()


# ---- HIGH 2: derived_files 存在性/哈希核对、排除表唯一对数核对、filename=null RxNorm 不挡主分析 ----

def test_fix3_2_derived_files_exclusion_count_and_null_rxnorm(tmp_path):
    """HIGH 2: derived_files 必须核对存在/大小/SHA256；exclusion 核对 expected_unique_pairs；
    filename=null 的待决定 RxNorm 不挡主分析。"""
    # 2a: derived_files 声明不存在文件但给合法正字节数与 64 位哈希 -> 必须拒绝
    env_a = build_synthetic_real_trust_root(tmp_path / "h2a")
    man_a = json.loads(env_a["manifest_path"].read_text(encoding="utf-8"))
    man_a["derived_files"] = [{
        "role": "extra_derived",
        "filename": "nonexistent_derived.tsv",
        "size_bytes": 123,
        "sha256": "a" * 64,
    }]
    _resign_manifest(env_a, man_a)
    with pytest.raises(GateError) as ea:
        authorize(
            mode="real", stage="ingest",
            manifest_path=str(env_a["manifest_path"]),
            packages_dir=str(env_a["pkgs_dir"]),
            dictionary_path=str(env_a["dict_path"]),
            exclusion_path=str(env_a["excl_path"]),
            **env_a["trust_kwargs"],
        )
    assert ea.value.code == "GATE_INPUT_MISSING"

    # 2b: exclusion 声明 expected_unique_pairs=1597，实际只有 1 对 -> 必须拒绝
    env_b = build_synthetic_real_trust_root(tmp_path / "h2b")
    man_b = json.loads(env_b["manifest_path"].read_text(encoding="utf-8"))
    man_b["exclusion"]["expected_unique_pairs"] = 1597
    _resign_manifest(env_b, man_b)
    with pytest.raises(GateError) as eb:
        authorize(
            mode="real", stage="ingest",
            manifest_path=str(env_b["manifest_path"]),
            packages_dir=str(env_b["pkgs_dir"]),
            dictionary_path=str(env_b["dict_path"]),
            exclusion_path=str(env_b["excl_path"]),
            **env_b["trust_kwargs"],
        )
    assert eb.value.code == "GATE_MANIFEST_INVALID"

    # 2c: derived_files 含 filename=None 的待决定 RxNorm -> 不挡主分析(estimate)，仅挡 rxnorm_dictionary
    env_c = build_synthetic_real_trust_root(tmp_path / "h2c")
    man_c = json.loads(env_c["manifest_path"].read_text(encoding="utf-8"))
    man_c["derived_files"] = [{
        "role": "sensitivity_rxnorm_dictionary",
        "filename": None,
        "size_bytes": None,
        "sha256": None,
        "status": "PENDING_AUTHOR_DECISION",
    }]
    _resign_manifest(env_c, man_c)
    grant_c = authorize(
        mode="real", stage="estimate",
        manifest_path=str(env_c["manifest_path"]),
        packages_dir=str(env_c["pkgs_dir"]),
        dictionary_path=str(env_c["dict_path"]),
        exclusion_path=str(env_c["excl_path"]),
        **env_c["trust_kwargs"],
    )
    assert grant_c.mode == "real"


# ---- HIGH 3: 验收绑定已加载代码、纳入 _shared 子目录、returncode==0、同名测试源码摘要 ----

def test_fix3_3_acceptance_code_root_subdirs_returncode_and_ast_hash(tmp_path):
    """HIGH 3: 错目录拒绝、_shared/stats.py 纳入集合、returncode=1 拒绝、同名空断言拒签。"""
    # 3a: code_root 指向只含 model.py 的另一临时目录 -> 必须拒绝（未包含当前进程已加载的受控模块）
    fake_code = tmp_path / "fake_code"
    fake_code.mkdir()
    (fake_code / "model.py").write_text("X = 1\n", encoding="utf-8")
    env_a = build_synthetic_real_trust_root(tmp_path / "h3a")
    acc_a = json.loads(env_a["acc_path"].read_text(encoding="utf-8"))
    acc_a["code_files"] = {"model.py": sha256_file(str(fake_code / "model.py"))}
    env_a["acc_path"].write_text(json.dumps(acc_a, indent=1, sort_keys=True), encoding="utf-8")
    rel_a = json.loads(env_a["release_path"].read_text(encoding="utf-8"))
    rel_a["acceptance_sha256"] = sha256_file(str(env_a["acc_path"]))
    _resign_release(env_a, rel_a)
    tk_a = dict(env_a["trust_kwargs"], code_root=str(fake_code))
    with pytest.raises(GateError) as ea:
        authorize(
            mode="real", stage="ingest",
            manifest_path=str(env_a["manifest_path"]),
            packages_dir=str(env_a["pkgs_dir"]),
            dictionary_path=str(env_a["dict_path"]),
            exclusion_path=str(env_a["excl_path"]),
            **tk_a,
        )
    assert ea.value.code == "GATE_CODE_SET_MISMATCH"

    # 3b: 新增可导入子目录 _shared/stats.py 必须被 collect_code_files 纳入
    sub_code = tmp_path / "sub_code"
    sub_code.mkdir()
    (sub_code / "a.py").write_text("A = 1\n", encoding="utf-8")
    (sub_code / "_shared").mkdir()
    (sub_code / "_shared" / "stats.py").write_text("B = 2\n", encoding="utf-8")
    collected = gate.collect_code_files(str(sub_code))
    assert "_shared/stats.py" in collected, collected

    # 3c: 验收记录 passed=True 但 returncode=1 -> 必须拒绝
    env_c = build_synthetic_real_trust_root(tmp_path / "h3c")
    acc_c = json.loads(env_c["acc_path"].read_text(encoding="utf-8"))
    acc_c["returncode"] = 1
    env_c["acc_path"].write_text(json.dumps(acc_c, indent=1, sort_keys=True), encoding="utf-8")
    rel_c = json.loads(env_c["release_path"].read_text(encoding="utf-8"))
    rel_c["acceptance_sha256"] = sha256_file(str(env_c["acc_path"]))
    _resign_release(env_c, rel_c)
    with pytest.raises(GateError) as ec:
        authorize(
            mode="real", stage="ingest",
            manifest_path=str(env_c["manifest_path"]),
            packages_dir=str(env_c["pkgs_dir"]),
            dictionary_path=str(env_c["dict_path"]),
            exclusion_path=str(env_c["excl_path"]),
            **env_c["trust_kwargs"],
        )
    assert ec.value.code == "GATE_ACCEPTANCE_INVALID"

    # 3d: 同名测试内容被换成 assert True -> 签发器必须拒签
    mini_proj = tmp_path / "mini_ast" / "analysis"
    tdir = mini_proj / "tests"
    tdir.mkdir(parents=True)
    tf = tdir / "test_demo.py"
    tf.write_text("def test_real_behavior():\n    assert 2 + 2 == 5\n", encoding="utf-8")
    req_f = tmp_path / "mini_ast" / "req.txt"
    ast_sha = gate.compute_nodeid_ast_sha256(str(mini_proj), "analysis/tests/test_demo.py::test_real_behavior")
    req_f.write_text(f"analysis/tests/test_demo.py::test_real_behavior\t{ast_sha}\n", encoding="utf-8")
    # 替换测试体为 assert True（路径和函数名不变）
    tf.write_text("def test_real_behavior():\n    assert True\n", encoding="utf-8")
    out_acc = tmp_path / "mini_ast" / "acc.json"
    with pytest.raises(GateError) as ed:
        acceptance.issue_acceptance(
            required_tests_path=str(req_f),
            test_dir=str(tdir),
            code_root=str(mini_proj),
            out_path=str(out_acc),
        )
    assert ed.value.code == "GATE_REQUIRED_TESTS_MISMATCH"
    assert not out_acc.exists()


# ---- HIGH 4: 真实模式拒绝 strict_numeric_caseid=False ----

def test_fix3_4_real_mode_rejects_strict_numeric_caseid_override(tmp_path):
    """HIGH 4: 真实凭据下传 strict_numeric_caseid=False 必须抛出 GATE_SPEC_OVERRIDE_FORBIDDEN。"""
    env = build_synthetic_real_trust_root(tmp_path / "h4")
    grant = authorize(
        mode="real", stage="ingest",
        manifest_path=str(env["manifest_path"]),
        packages_dir=str(env["pkgs_dir"]),
        dictionary_path=str(env["dict_path"]),
        exclusion_path=str(env["excl_path"]),
        **env["trust_kwargs"],
    )
    pkg1 = env["pkgs_dir"] / "faers_ascii_2012q4.zip"
    imap = parse_mod.IngredientMap(str(env["dict_path"]), grant=grant)
    st = CaseStore(imap)
    with zipfile.ZipFile(str(pkg1)) as zf, pytest.raises(GateError) as e4:
        st.ingest_package(1, zf, grant=grant, strict_numeric_caseid=False)
    assert e4.value.code == "GATE_SPEC_OVERRIDE_FORBIDDEN"


# ---- HIGH 5: 读取顺序、合成标记精确匹配、单包先查标记、内存字节防 TOCTOU ----

def test_fix3_5_read_order_exact_marker_and_in_memory_snapshot(tmp_path, monkeypatch):
    """HIGH 5: 全部输入哈希核对完前不解压任何 ZIP 成员；synthetic-UNKNOWN 拒绝；
    单包先查标记再算哈希；授权后修改磁盘文件，读表仍按授权时内存字节解析。"""
    # 5a: 全部输入（含末尾排除表）哈希核对完之前，不得解压任何 ZIP 成员（包括 SYNTHETIC_MARKER.txt）
    env = build_synthetic_real_trust_root(tmp_path / "h5a")
    # 破坏末尾排除表哈希（保持大小不变）
    orig_excl = env["excl_path"].read_bytes()
    env["excl_path"].write_bytes(orig_excl[:-1] + (b"X" if orig_excl[-1:] != b"X" else b"Y"))
    member_reads = []
    orig_read = zipfile.ZipFile.read
    orig_open = zipfile.ZipFile.open

    def spy_read(self, name, *args, **kwargs):
        member_reads.append(("read", name))
        return orig_read(self, name, *args, **kwargs)

    def spy_open(self, name, *args, **kwargs):
        member_reads.append(("open", name))
        return orig_open(self, name, *args, **kwargs)

    monkeypatch.setattr(zipfile.ZipFile, "read", spy_read)
    monkeypatch.setattr(zipfile.ZipFile, "open", spy_open)
    with pytest.raises(GateError) as e5a:
        authorize(
            mode="real", stage="ingest",
            manifest_path=str(env["manifest_path"]),
            packages_dir=str(env["pkgs_dir"]),
            dictionary_path=str(env["dict_path"]),
            exclusion_path=str(env["excl_path"]),
            **env["trust_kwargs"],
        )
    monkeypatch.undo()
    assert e5a.value.code == "GATE_INPUT_HASH_MISMATCH"
    assert member_reads == [], f"全部输入哈希核对完前不应解压任何 ZIP 成员: {member_reads}"

    # 5b: 合成标记精确匹配：synthetic-UNKNOWN 必须判为 unknown 并拒收
    z_unk = tmp_path / "unk.zip"
    write_min_zip(z_unk, marker_text="synthetic-UNKNOWN\n")
    assert gate.inspect_synthetic_marker(str(z_unk)) == "unknown"

    # 5c: 单包合成夹具路径先查标记再算哈希
    z_nomk = tmp_path / "nomk.zip"
    write_min_zip(z_nomk, marker_text=None)
    sha_calls = []
    orig_sha = gate.sha256_file
    monkeypatch.setattr(gate, "sha256_file", lambda p: (sha_calls.append(p), orig_sha(p))[1])
    with pytest.raises(GateError) as e5c:
        authorize(
            mode="synthetic", stage="ingest",
            allow_single_package_synthetic=True,
            bound_packages=[(9, str(z_nomk))],
            fixture_only=True,
        )
    monkeypatch.undo()
    assert e5c.value.code == "GATE_MARKER_MISSING"
    assert str(z_nomk) not in sha_calls

    # 5d: 授权后同一路径内容变化，读表必须按授权时的内存字节解析，不得读到新病例
    z_mut = tmp_path / "mut.zip"
    write_min_zip(z_mut, demo_rows=["90001$1001$1$20141115$20141115"],
                  drug_rows=["90001$1001$1$PS$d1$"],
                  reac_rows=["90001$1001$PT1$"])
    grant_m = authorize(
        mode="synthetic", stage="ingest",
        allow_single_package_synthetic=True,
        bound_packages=[(9, str(z_mut))],
        fixture_only=True,
    )
    # 授权后替换磁盘包为另一个病例 2002
    write_min_zip(z_mut, demo_rows=["90002$2002$1$20141115$20141115"],
                  drug_rows=["90002$2002$1$PS$d1$"],
                  reac_rows=["90002$2002$PT1$"])
    st = CaseStore(parse_mod.IngredientMap())
    with zipfile.ZipFile(str(z_mut)) as zf:
        st.ingest_package(9, zf, grant=grant_m)
    st.finalize(9)
    assert "1001" in st.caseids() and "2002" not in st.caseids(), list(st.caseids())


# ---- HIGH 6: 失败的 .staging 暂存包不可消费 ----

def test_fix3_6_staging_bundle_rejected_by_consumer(tmp_path):
    """HIGH 6: 即使 .staging 目录里已有完整 COMMIT.json，消费者与汇总器也必须拒绝。"""
    env = build_synthetic_real_trust_root(tmp_path / "h6")
    out = tmp_path / "out_h6"
    run_main.run(
        str(env["manifest_path"]), str(env["pkgs_dir"]),
        str(env["dict_path"]), str(env["excl_path"]),
        str(out), real_ok=True, stage="full", **env["trust_kwargs"],
    )
    stg = tmp_path / "crashed.staging"
    shutil.copytree(out, stg)
    with pytest.raises(GateError) as e6:
        verify_committed_bundle(str(stg), expected_mode="real")
    assert e6.value.code == "GATE_BUNDLE_UNCOMMITTED"


# ---- HIGH 7: 结果包绑定 run_id，且写入端文件集合由阶段规格决定 ----

def test_fix3_7_bundle_run_id_binding_and_stage_artifact_set(tmp_path):
    """HIGH 7: 用运行 B 凭据汇总运行 A 的包必须拒绝；commit_bundle 拒绝调用者自选 unrelated.txt。"""
    env_a = build_synthetic_real_trust_root(tmp_path / "h7_a")
    out_a = tmp_path / "out_a"
    run_main.run(
        str(env_a["manifest_path"]), str(env_a["pkgs_dir"]),
        str(env_a["dict_path"]), str(env_a["excl_path"]),
        str(out_a), real_ok=True, stage="full", **env_a["trust_kwargs"],
    )
    # 构造不同正文/根的运行 B
    env_b = build_synthetic_real_trust_root(tmp_path / "h7_b")
    env_b["prereg_path"].write_text("# Different prereg B\n", encoding="utf-8")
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
    with pytest.raises(GateError) as e7a:
        run_main.summarize_committed_bundle(str(out_a), grant=grant_b)
    assert e7a.value.code == "GATE_PROVENANCE_CONFLICT"

    # 7b: commit_bundle 拒绝调用者自选只有 unrelated.txt 的目录
    grant_full = authorize(
        mode="real", stage="full",
        manifest_path=str(env_b["manifest_path"]),
        packages_dir=str(env_b["pkgs_dir"]),
        dictionary_path=str(env_b["dict_path"]),
        exclusion_path=str(env_b["excl_path"]),
        **env_b["trust_kwargs"],
    )
    bad_out = tmp_path / "out_unrelated"
    stg = gate.create_exclusive_staging(str(bad_out))
    (Path(stg) / "unrelated.txt").write_text("junk", encoding="utf-8")
    with pytest.raises(GateError) as e7b:
        commit_bundle(stg, str(bad_out), grant_full, ["unrelated.txt"])
    assert e7b.value.code == "GATE_COMMIT_INCOMPLETE"


# ---- HIGH 8: 结果包业务校验（缺命中分类键、pi_hat=NaN 拒绝） ----

def test_fix3_8_bundle_missing_hit_key_and_nan_pi_hat_rejected(tmp_path):
    """HIGH 8: 删除 hit_status 必需键或把 pi_hat 改为 NaN，汇总器必须拒绝。"""
    env = build_synthetic_real_trust_root(tmp_path / "h8")
    out = tmp_path / "out_h8"
    run_main.run(
        str(env["manifest_path"]), str(env["pkgs_dir"]),
        str(env["dict_path"]), str(env["excl_path"]),
        str(out), real_ok=True, stage="full", **env["trust_kwargs"],
    )
    grant = authorize(
        mode="real", stage="full",
        manifest_path=str(env["manifest_path"]),
        packages_dir=str(env["pkgs_dir"]),
        dictionary_path=str(env["dict_path"]),
        exclusion_path=str(env["excl_path"]),
        **env["trust_kwargs"],
    )

    for case_name, mutate in [
        ("missing_key", lambda m: m["stages"]["9_descriptive"]["hit_status"].pop("neither", None)),
        ("nan_pi_hat", lambda m: m["stages"]["8_main"].__setitem__("pi_hat", float("nan"))),
    ]:
        bad_dir = tmp_path / f"bad_{case_name}"
        shutil.copytree(out, bad_dir)
        meta = json.loads((bad_dir / "run_meta.json").read_text(encoding="utf-8"))
        mutate(meta)
        (bad_dir / "run_meta.json").write_text(json.dumps(meta, allow_nan=True), encoding="utf-8")
        cm = json.loads((bad_dir / "COMMIT.json").read_text(encoding="utf-8"))
        cm["artifacts"]["run_meta.json"]["size_bytes"] = os.path.getsize(bad_dir / "run_meta.json")
        cm["artifacts"]["run_meta.json"]["sha256"] = sha256_file(str(bad_dir / "run_meta.json"))
        (bad_dir / "COMMIT.json").write_text(json.dumps(cm, indent=1, sort_keys=True), encoding="utf-8")
        with pytest.raises(GateError) as e8:
            run_main.summarize_committed_bundle(str(bad_dir), grant=grant)
        assert e8.value.code == "GATE_INVALID_COUNTS", (case_name, e8.value.code)


# ---- HIGH 9: 可选成员 OUTC 歧义必须报错停止 ----

def test_fix3_9_optional_outc_ambiguity_raises_package_error(tmp_path):
    """HIGH 9: 同包两个 OUTC 候选成员必须抛 PackageError，不得吞掉变空集。"""
    zp = tmp_path / "amb_outc.zip"
    write_min_zip(
        zp,
        demo_rows=["90001$1001$1$20141115$20141115"],
        drug_rows=["90001$1001$1$PS$d1$"],
        reac_rows=["90001$1001$PT1$"],
        extra_members={
            "ascii/outc14q4.txt": "primaryid$caseid$outc_cod\n90001$1001$DE\n",
            "ascii/outc14q4_dup.txt": "primaryid$caseid$outc_cod\n90001$1001$HO\n",
        },
    )
    grant = authorize(
        mode="synthetic", stage="ingest",
        allow_single_package_synthetic=True,
        bound_packages=[(9, str(zp))],
        fixture_only=True,
    )
    st = CaseStore(parse_mod.IngredientMap())
    with zipfile.ZipFile(str(zp)) as zf, pytest.raises(parse_mod.PackageError):
        st.ingest_package(9, zf, grant=grant)


# ---- HIGH 10: 九项敏感性接入主管道 & 真实独立入口拒收调用者输入 ----

def test_fix3_10_pipeline_runs_sensitivities_and_real_rejects_caller_inputs(tmp_path):
    """HIGH 10: 主管道写出 sensitivity.json 含实际计算结果；真实凭据下独立入口拒收自传 store/H/pairs。"""
    env = build_synthetic_real_trust_root(tmp_path / "h10")
    out = tmp_path / "out_h10"
    run_main.run(
        str(env["manifest_path"]), str(env["pkgs_dir"]),
        str(env["dict_path"]), str(env["excl_path"]),
        str(out), real_ok=True, stage="full", **env["trust_kwargs"],
    )
    sens_path = out / "sensitivity.json"
    assert sens_path.is_file(), "主管道未写出 sensitivity.json"
    sens_data = json.loads(sens_path.read_text(encoding="utf-8"))
    assert "results" in sens_data and "role_PS_SS_only" in sens_data["results"]
    assert "r" in sens_data["results"]["role_PS_SS_only"]

    # 真实凭据下独立调用 run_sensitivity 传任意 store / H=1 / 自定义对 -> 必须拒绝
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
    with pytest.raises(GateError) as e10:
        sensitivity.run_sensitivity(
            "role_PS_SS_only", fake_store, [], H=1,
            grant=real_sens_grant, pairs=[("bogus", "BOGUS")],
        )
    assert e10.value.code == "GATE_SPEC_OVERRIDE_FORBIDDEN"


# ---- HIGH 11, 12, 13, 15(sens7): 敏感性 4 / 5 / 8 / 7 边界修复 ----

def _write_rich(path, *, demo=(), drug=(), reac=(), deleted=()):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("SYNTHETIC_MARKER.txt", "synthetic\n")
        z.writestr("ascii/demo.txt", FULL_DEMO_HDR + "\n" + "\n".join(demo) + ("\n" if demo else ""))
        z.writestr("ascii/drug.txt", DRUG_HDR + "\n" + "\n".join(drug) + ("\n" if drug else ""))
        z.writestr("ascii/reac.txt", REAC_HDR + "\n" + "\n".join(reac) + ("\n" if reac else ""))
        if deleted:
            z.writestr("deleted/DELETE.txt", "caseid\n" + "\n".join(deleted) + "\n")


class _DictOnlyKnown(parse_mod.IngredientMap):
    def __init__(self, known):
        super().__init__(None)
        self._known = known

    def map_record(self, row, counters):
        k = parse_mod.normalize_drug_key(row.get("prod_ai") or row.get("drugname") or "")
        return frozenset(self._known[k]) if k in self._known else None


def _ingest_pkgs(pkgs, imap):
    grant = authorize(
        mode="synthetic", stage="full",
        allow_single_package_synthetic=True,
        bound_packages=[(g, str(p)) for g, p in pkgs],
        fixture_only=True,
    )
    st = CaseStore(imap)
    for g, p in pkgs:
        with zipfile.ZipFile(str(p)) as zf:
            st.ingest_package(g, zf, grant=grant)
    st.finalize(max(g for g, _ in pkgs))
    return st, grant


def test_fix3_11_12_13_15_sensitivity_semantics(tmp_path):
    """HIGH 11/12/13 & item 15(sens7):
    - 11 (sens4): 先 version 1 后升至 10 -> 整例剔除，A/B 均返回 5；
    - 12 (sens5): DiAna 未识别的原始药名经替代词典映到 RX -> 第 1 步达阈；
    - 13 (sens8): g=5 可见、g=7 删除、g=9 重现不计入分析窗新例；
    - 15 (sens7): 从未达阈的对不进“首次达阈前已有报告”分母。"""
    bg_d = [f"500{k}$500{k}$1$20121115$20121115$20121115$20121115" for k in range(1, 11)]
    bg_dr = [f"500{k}$500{k}$1$PS$bg_{k}$" for k in range(1, 11)]
    bg_r = [f"500{k}$500{k}$BGPT_{k}$" for k in range(1, 11)]

    # --- 11 (sens4): case 103 在 g=9 是 version 1，g=11 升至 version 10 ---
    p1 = tmp_path / "s4_1.zip"; _write_rich(p1, demo=bg_d, drug=bg_dr, reac=bg_r)
    p9 = tmp_path / "s4_9.zip"
    _write_rich(
        p9,
        demo=[f"{k}$10{k}$1$20141115$20141115$20141115$20141115" for k in (1, 2, 3)],
        drug=[f"{k}$10{k}$1$PS$ing1$" for k in (1, 2, 3)],
        reac=[f"{k}$10{k}$PT1$" for k in (1, 2, 3)],
    )
    p11 = tmp_path / "s4_11.zip"
    _write_rich(
        p11,
        demo=["30$103$10$20141115$20141115$20150515$20150515"],
        drug=["30$103$1$PS$ing1$"],
        reac=["30$103$PT1$"],
    )
    p12 = tmp_path / "s4_12.zip"; _write_rich(p12)
    st4, g4 = _ingest_pkgs([(1, p1), (9, p9), (11, p11), (12, p12)], _DictOnlyKnown({"ing1": ["ing1"]}))
    r4 = sensitivity.run_sensitivity("drop_version_ge10", st4, list(st4.caseids()), H=4, grant=g4, pairs=[("ing1", "PT1")])
    assert r4["pairs"][("ing1", "PT1")]["A"] == 5 and r4["pairs"][("ing1", "PT1")]["B"] == 5

    # --- 12 (sens5): 3 例原始药名 "unmapped_raw_x" DiAna 未识别，替代词典映到 "RX" ---
    q1 = tmp_path / "s5_1.zip"; _write_rich(q1, demo=bg_d, drug=bg_dr, reac=bg_r)
    q9 = tmp_path / "s5_9.zip"
    _write_rich(
        q9,
        demo=[f"{k}$20{k}$1$20141115$20141115$20141115$20141115" for k in (1, 2, 3)],
        drug=[f"{k}$20{k}$1$PS$unmapped_raw_x$" for k in (1, 2, 3)],
        reac=[f"{k}$20{k}$PT1$" for k in (1, 2, 3)],
    )
    q12 = tmp_path / "s5_12.zip"; _write_rich(q12)
    st5, g5 = _ingest_pkgs([(1, q1), (9, q9), (12, q12)], _DictOnlyKnown({}))
    r5 = sensitivity.run_sensitivity(
        "rxnorm_dictionary", st5, list(st5.caseids()), H=4,
        grant=g5, pairs=[("RX", "PT1")],
        ingredient_remap={"unmapped_raw_x": ["RX"]},
    )
    assert r5["pairs"][("RX", "PT1")]["A"] == 1 and r5["pairs"][("RX", "PT1")]["B"] == 1

    # --- 13 (sens8): case 301 在 g=5 可见、g=7 删除、g=9 重现；另 2 例在 g=9 新入组 ---
    c5 = tmp_path / "s8_5.zip"
    _write_rich(
        c5,
        demo=["1$301$1$20131115$20131115$20131115$20131115"],
        drug=["1$301$1$PS$ing1$"],
        reac=["1$301$PT1$"],
    )
    c7 = tmp_path / "s8_7.zip"; _write_rich(c7, deleted=["301"])
    bg9_d = [f"600{k}$600{k}$1$20141115$20141115$20141115$20141115" for k in range(1, 11)]
    bg9_dr = [f"600{k}$600{k}$1$PS$bg_{k}$" for k in range(1, 11)]
    bg9_r = [f"600{k}$600{k}$BGPT_{k}$" for k in range(1, 11)]
    c9 = tmp_path / "s8_9.zip"
    _write_rich(
        c9,
        demo=bg9_d + [
            "11$301$2$20131115$20131115$20141115$20141115",
            "2$302$1$20141115$20141115$20141115$20141115",
            "3$303$1$20141115$20141115$20141115$20141115",
        ],
        drug=bg9_dr + ["11$301$1$PS$ing1$", "2$302$1$PS$ing1$", "3$303$1$PS$ing1$"],
        reac=bg9_r + ["11$301$PT1$", "2$302$PT1$", "3$303$PT1$"],
    )
    c12 = tmp_path / "s8_12.zip"; _write_rich(c12)
    st8, g8 = _ingest_pkgs([(5, c5), (7, c7), (9, c9), (12, c12)], _DictOnlyKnown({"ing1": ["ing1"]}))
    r8 = sensitivity.run_sensitivity("first_cross_case_cohort", st8, list(st8.caseids()), H=4, grant=g8, pairs=[("ing1", "PT1")])
    assert r8["pairs"][("ing1", "PT1")]["A"] == 5, f"g=5旧例重现不应算新例: {r8}"

    # --- 15 (sens7): 只有 1 例、A/B 整窗均未达阈的对不得进入“首次达阈前已有报告”分母 ---
    s7_1 = tmp_path / "s7_1.zip"; _write_rich(s7_1, demo=bg_d, drug=bg_dr, reac=bg_r)
    s7_5 = tmp_path / "s7_5.zip"
    _write_rich(
        s7_5,
        demo=["1$401$1$20131115$20131115$20131115$20131115"],
        drug=["1$401$1$PS$ing1$"],
        reac=["1$401$PT1$"],
    )
    s7_12 = tmp_path / "s7_12.zip"; _write_rich(s7_12)
    st7, g7 = _ingest_pkgs([(1, s7_1), (5, s7_5), (12, s7_12)], _DictOnlyKnown({"ing1": ["ing1"]}))
    r7 = sensitivity.run_sensitivity("report_before_first_cross_subset", st7, list(st7.caseids()), H=4, grant=g7, pairs=[("ing1", "PT1")])
    assert r7["r"] == 0 and r7["pairs"] == {}, f"从未达阈的对不应进分母: {r7}"


# ---- HIGH 14: 9.4 完整账本 step_ledger.tsv (3 对 × 21 步 × 3 路径 = 189 格) ----

def test_fix3_14_full_step_ledger_189_cells(tmp_path):
    """HIGH 14: 3 对 × 21 步 × 3 路径 = 189 格逐格核对，且不可估总数等于账本计数。"""
    pkgs_dir = tmp_path / "pkgs"
    pkgs_dir.mkdir()
    manifest = []
    for g in range(1, 34):
        y, q = spec.quarter_of(g)
        fn = f"faers_ascii_{y}q{q}.zip"
        fp = pkgs_dir / fn
        demo, drug, reac = [], [], []
        if g == 1:
            for k in range(1, 11):
                demo.append(f"1000{k}$1000{k}$1$20121115$20121115")
                drug.append(f"1000{k}$1000{k}$1$PS$unmapped_bg_{k}$")
                reac.append(f"1000{k}$1000{k}$BG-PT-{k}$")
        if g == 9:
            for k in range(1, 4):
                demo.append(f"2000{k}$2000{k}$1$20141115$20141115")
                drug.append(f"2000{k}$2000{k}$1$PS$d2$")
                reac.append(f"2000{k}$2000{k}$PT2$")
        if g == 10:
            for k in range(1, 4):
                demo.append(f"3000{k}$3000{k}$1$20150215$20150215")
                drug.append(f"3000{k}$3000{k}$1$PS$d3$")
                reac.append(f"3000{k}$3000{k}$PT3$")
        if g == 11:
            for k in range(1, 4):
                demo.append(f"1100{k}$1100{k}$1$20141115$20141115")
                drug.append(f"1100{k}$1100{k}$1$PS$d1$")
                reac.append(f"1100{k}$1100{k}$PT1$")
        if g == 12:
            for k in range(1, 4):
                demo.append(f"2001{k}$2000{k}$2$20141115$20150815")
                drug.append(f"2001{k}$2000{k}$1$PS$unmapped_other$")
                reac.append(f"2001{k}$2000{k}$PT2$")
        write_min_zip(fp, demo_rows=demo, drug_rows=drug, reac_rows=reac)
        manifest.append({
            "g": g, "year": y, "quarter": q, "filename": fn,
            "size_bytes": os.path.getsize(fp), "sha256": sha256_file(str(fp)),
        })
    mp = tmp_path / "m.json"; mp.write_text(json.dumps(manifest), encoding="utf-8")
    dp = tmp_path / "d.tsv"
    dp.write_text(
        "drugname_key\tingredients\tn_ingredients\tn_records\n"
        "d1\ting1\t1\t1\nd2\ting2\t1\t1\nd3\ting3\t1\t1\n",
        encoding="utf-8",
    )
    ep = tmp_path / "e.tsv"; ep.write_text("diana_ingredient\tmeddra_pt\n", encoding="utf-8")
    out = tmp_path / "out"
    meta = run_main.run(str(mp), str(pkgs_dir), str(dp), str(ep), str(out), synthetic_window_size=33)

    ledger_path = out / "step_ledger.tsv"
    assert ledger_path.is_file(), "缺少 9.4 完整账本 step_ledger.tsv"
    lines = ledger_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) - 1 == 189, f"期望 189 格，实际 {len(lines) - 1}"
    inest_by_path = {"A": 0, "B": 0, "Bp": 0}
    cells = {}
    for ln in lines[1:]:
        ing, pt, t_s, g_s, path, a_s, b_s, c_s, d_s, n_s, status = ln.split("\t")
        assert status in ("crossed", "not_crossed", "inestimable")
        cells[(ing, pt, int(t_s), path)] = status
        if status == "inestimable":
            inest_by_path[path] += 1
    assert len(cells) == 189
    assert inest_by_path == meta["stages"]["7_Q"]["inestimable_events"]
    assert inest_by_path == {"A": 21, "B": 22, "Bp": 24}
    # 逐格验证几个关键点
    assert cells[("ing1", "PT1", 1, "B")] == "crossed"
    assert cells[("ing1", "PT1", 1, "A")] == "inestimable"
    assert cells[("ing1", "PT1", 3, "A")] == "crossed"
    assert cells[("ing2", "PT2", 1, "A")] == "crossed"
    assert cells[("ing2", "PT2", 4, "A")] == "inestimable"
    assert cells[("ing2", "PT2", 1, "B")] == "inestimable"


# ---- 条目 15、16、18: 常量/文档/模板 + reference_enum 断言 + 空 spec_overrides={} ----

def test_fix3_15_16_18_constants_doc_template_ref_enum_and_empty_overrides(tmp_path):
    """条目 15/16/18: spec 冻结常量、SPEC_QUESTIONS_CODE.md、release.template.json、
    reference_enum 捕获错误生产区间、真实模式 spec_overrides={} 拒绝。"""
    # 15: 常量 + 文档 + 模板
    for const_name in (
        "SENS2_MIN_A", "SENS2_WOOLF_Z95", "SENS2_IC_PRIOR_OFFSET",
        "SENS2_IC025_COEF_SQRT", "SENS2_IC025_COEF_POW15",
        "SENS3_INVALID_DATE_FALLBACK_TO_ENTRY_G",
        "SENS7_REQUIRE_AT_LEAST_ONE_PATH_CROSS",
    ):
        assert hasattr(spec, const_name), const_name
    assert os.path.isfile(os.path.join(ANALYSIS_DIR, "SPEC_QUESTIONS_CODE.md"))
    tpl_path = os.path.join(PROJECT_ROOT, "work", "candidate", "release.template.json")
    assert os.path.isfile(tpl_path)
    tpl = json.loads(Path(tpl_path).read_text(encoding="utf-8"))
    pending_ids = [item.get("id") for item in tpl.get("pending_author_decisions", [])]
    assert any("sensitivity" in str(pid) for pid in pending_ids), pending_ids

    # 16: reference_enum.check 必须捕获 bound_tables 正确但 main_interval 错误的生产实现
    class _BrokenMainInterval:
        bound_tables = staticmethod(interval_mod.bound_tables)

        @staticmethod
        def main_interval(N, r, xp, xn):
            lo, hi, kl, ku = interval_mod.main_interval(N, r, xp, xn)
            return lo + 0.25, hi, kl, ku

    _cov, _fp, _n, mism = reference_enum.check(20, 10, _BrokenMainInterval)
    assert mism > 0

    # 18: 真实模式显式传 spec_overrides={} 也必须拒绝
    env = build_synthetic_real_trust_root(tmp_path / "h18")
    with pytest.raises(GateError) as e18:
        authorize(
            mode="real", stage="ingest",
            manifest_path=str(env["manifest_path"]),
            packages_dir=str(env["pkgs_dir"]),
            dictionary_path=str(env["dict_path"]),
            exclusion_path=str(env["excl_path"]),
            spec_overrides={},
            **env["trust_kwargs"],
        )
    assert e18.value.code == "GATE_SPEC_OVERRIDE_FORBIDDEN"
