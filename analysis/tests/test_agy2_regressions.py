# -*- coding: utf-8 -*-
"""p03-agy2 返工回归测试（对应本轮任务书要修清单 1-5）。

每条先在现行代码上确认失败（RED），修复后转绿（GREEN）。
"""
import builtins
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

import gate as gate_mod
import parse as parse_mod
import run_main
import sensitivity
import states as states_mod
from gate import GateError, authorize
from states import CaseStore
from trust_helpers import (
    DEMO_HDR,
    DRUG_HDR,
    REAC_HDR,
    build_synthetic_real_trust_root,
    write_min_zip,
)


# ---- 1. OUTC 同时含 outc_cod 与 outc_code：歧义列名必须明确拒绝 ----

def _make_outc_pkg(tmp_path, outc_body, outc_name="ascii/outc14q4.txt"):
    zp = tmp_path / "outc_ambiguous.zip"
    write_min_zip(
        zp,
        demo_rows=["90001$1001$1$20141115$20141115"],
        drug_rows=["90001$1001$1$PS$d1$"],
        reac_rows=["90001$1001$PT1$"],
        extra_members={outc_name: outc_body},
    )
    return zp


def test_agy2_1_outc_ambiguous_dual_columns_raises_package_error(tmp_path):
    """表头同时有 outc_cod 和 outc_code：列名有歧义，抛 PackageError。"""
    zp = _make_outc_pkg(
        tmp_path, "primaryid$caseid$outc_cod$outc_code\n90001$1001$DE$DE\n")
    grant = authorize(
        mode="synthetic", stage="ingest",
        allow_single_package_synthetic=True,
        bound_packages=[(9, str(zp))],
        fixture_only=True,
    )
    st = CaseStore(parse_mod.IngredientMap())
    with zipfile.ZipFile(str(zp)) as zf, \
            pytest.raises(parse_mod.PackageError, match="outc_cod|outc_code|歧义|ambig"):
        st.ingest_package(9, zf, grant=grant)


# ---- 2. 独立调用敏感性第 1 项：DRUG 缺 role_cod 的库必须明确报错 ----

def _make_drug_pkg_no_role(path, pid):
    bad_drug_hdr = "primaryid$caseid$drug_seq$drugname$prod_ai"
    with zipfile.ZipFile(str(path), "w") as z:
        z.writestr("SYNTHETIC_MARKER.txt", "synthetic\n")
        z.writestr("ascii/demo.txt",
                   "primaryid$caseid$caseversion$init_fda_dt$fda_dt\n"
                   f"{pid}$1001$1$20141115$20141115\n")
        z.writestr("ascii/drug.txt",
                   bad_drug_hdr + f"\n{pid}$1001$1$d1$prod1\n")
        z.writestr("ascii/reac.txt",
                   f"primaryid$caseid$pt\n{pid}$1001$PT1\n")


def test_agy2_2_standalone_sens1_missing_role_cod_raises(tmp_path):
    """以默认参数摄取缺 role_cod 的 DRUG，再独立调用 run_sensitivity("role_PS_SS_only")：
    必须明确报错，不得静默返回空角色集合的结果。"""
    # W=8, H=20 -> 需要 g_lock >= W+H+1 = 29；用 30 个包覆盖整个分析窗
    pkgs = []
    for g in range(1, 31):
        zp = tmp_path / f"drug_norole_{g}.zip"
        _make_drug_pkg_no_role(zp, 90000 + g)
        pkgs.append((g, zp))
    grant = authorize(
        mode="synthetic", stage="full",
        allow_single_package_synthetic=True,
        bound_packages=[(g, str(p)) for g, p in pkgs],
        fixture_only=True,
    )
    st = CaseStore(parse_mod.IngredientMap())
    for g, zp in pkgs:
        with zipfile.ZipFile(str(zp)) as zf:
            st.ingest_package(g, zf, grant=grant)   # 默认 require_sensitivity_1=False
    st.finalize(30)
    with pytest.raises((parse_mod.PackageError, GateError),
                       match="role_cod|role"):
        sensitivity.run_sensitivity(
            "role_PS_SS_only", st, list(st.caseids()), H=20,
            grant=grant, pairs=[("ing1", "PT1")],
        )


# ---- 3. 提交成功后标准输出断开：不得写 FAILED.json，运行保持成功 ----

def test_agy2_3_stdout_broken_pipe_after_commit_keeps_success(tmp_path, monkeypatch):
    """commit_bundle 已成功返回后 print 抛 BrokenPipeError：不得进入失败处理。"""
    env = build_synthetic_real_trust_root(tmp_path / "agy2_bp")
    out = tmp_path / "out_agy2_bp"

    orig_print = builtins.print
    orig_commit = run_main.commit_bundle
    committed = {"done": False}

    def wrapped_commit(*args, **kwargs):
        res = orig_commit(*args, **kwargs)
        committed["done"] = True
        return res

    def selective_print(*a, **k):
        if committed["done"]:
            raise BrokenPipeError(32, "stdout closed")
        return orig_print(*a, **k)

    monkeypatch.setattr(run_main, "commit_bundle", wrapped_commit)
    monkeypatch.setattr(builtins, "print", selective_print)
    meta = run_main.run(
        str(env["manifest_path"]), str(env["pkgs_dir"]),
        str(env["dict_path"]), str(env["excl_path"]),
        str(out), real_ok=True, stage="full", **env["trust_kwargs"],
    )
    assert (out / "COMMIT.json").is_file(), "COMMIT.json 未生成"
    staging = str(out) + ".staging"
    if os.path.isdir(staging):
        assert not os.path.isfile(os.path.join(staging, "FAILED.json")), \
            "提交成功后打印失败不得生成 FAILED.json"


# ---- 4. “主判据不可判定”提示移到提交成功之后 ----

def test_agy2_4_undecidable_prompt_printed_only_after_commit(tmp_path, monkeypatch):
    """行级异常超限 -> 不可判定：提示必须在 commit_bundle 成功之后才打印。

    复审触发场景：第 9 包 DRUG 行剔除超限 -> 走 _run_inner 早退分支，
    commit_bundle(undecidable=True) 才提交。无论哪条分支，提示都不得
    在提交成功前出现。本测试用相对顺序验证：记录“不可判定”print 与
    commit_bundle 各自调用的先后顺序。"""
    env = build_synthetic_real_trust_root(tmp_path / "agy2_und")
    out = tmp_path / "out_agy2_und"

    orig_print = builtins.print
    orig_commit = run_main.commit_bundle
    order = []

    def wrapped_commit(*args, **kwargs):
        order.append("commit")
        return orig_commit(*args, **kwargs)

    def spy_print(*a, **k):
        if a and isinstance(a[0], str) and "不可判定" in a[0]:
            order.append("undecidable_print")
        return orig_print(*a, **k)

    monkeypatch.setattr(run_main, "commit_bundle", wrapped_commit)
    monkeypatch.setattr(builtins, "print", spy_print)

    # 走超限分支：monkeypatch CaseStore.drop_rate_exceeded 返回非空，
    # 触发 _run_inner 步骤 3 后早退 + _publish_meta(undecidable=True) +
    # commit_bundle(undecidable=True) 的路径。
    monkeypatch.setattr(
        CaseStore, "drop_rate_exceeded",
        lambda self: [(9, "drug", 100, 127)],
    )
    run_main.run(
        str(env["manifest_path"]), str(env["pkgs_dir"]),
        str(env["dict_path"]), str(env["excl_path"]),
        str(out), real_ok=True, stage="full", **env["trust_kwargs"],
    )
    assert (out / "COMMIT.json").is_file(), "COMMIT.json 未生成"
    assert "undecidable_print" in order, "不可判定提示未打印"
    assert "commit" in order, "commit_bundle 未被调用"
    assert order.index("undecidable_print") > order.index("commit"), (
        f"不可判定提示必须在 commit 之后打印，实际顺序: {order}")


# ---- 5. 零读取测试监视闸门实际读取函数 ----

def _make_precheck_env(tmp_path, name, **kw):
    return build_synthetic_real_trust_root(tmp_path / name, **kw)


def test_agy2_5a_precheck_zero_read_monitors_gate_file_reads(tmp_path, monkeypatch):
    """未批准子阶段时 authorize 必须零读取：监视内置 open，对照探针须被检出。"""
    env = _make_precheck_env(
        tmp_path, "agy2_pre_5a",
        approved_stages=[
            "ingest", "frame", "risk_set", "sample", "estimate",
            "descriptive", "full",
        ],
    )
    # 只统计数据输入（季度包 zip、清单、词典、排除表）的二进制读取，
    # 放行凭据（release.json / 根摘要 / acceptance / required_tests 等）属零数据预检，
    # 本身允许读取。
    data_dirs = (str(env["pkgs_dir"]), "dict", "excl", "input_manifest")
    read_paths = []
    orig_open = builtins.open

    def spy_open(file, *args, **kwargs):
        mode = args[0] if args else kwargs.get("mode", "r")
        if isinstance(file, (str, os.PathLike)) and "b" in mode:
            fp = str(file)
            if any(k in fp for k in data_dirs):
                read_paths.append(fp)
        return orig_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", spy_open)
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
    assert read_paths == [], (
        f"authorize 被拒前不应读取输入文件字节，已读: {read_paths}")


def test_agy2_5b_precheck_zero_read_probe_reading_3_bytes_fails(tmp_path, monkeypatch):
    """对照探针：用闸门自己的读取函数读 3 字节合成包，监视必须能检出。"""
    env = _make_precheck_env(tmp_path, "agy2_pre_5b")
    pkg_path = str(env["pkgs_dir"] / "faers_ascii_2014q4.zip")
    if not os.path.isfile(pkg_path):
        # 任取一个已生成的合成包
        cand = sorted(env["pkgs_dir"].glob("*.zip"))
        assert cand, "合成包目录为空"
        pkg_path = str(cand[0])

    read_paths = []
    orig_open = builtins.open

    def spy_open(file, *args, **kwargs):
        mode = args[0] if args else kwargs.get("mode", "r")
        if isinstance(file, (str, os.PathLike)) and "b" in mode:
            fp = str(file)
            if fp == pkg_path:
                read_paths.append(fp)
        return orig_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", spy_open)
    # 对照探针：闸门实际读文件走 builtins.open；用它读 3 字节合成包字节，
    # spy 必须能检出（若检出说明监视生效，本测试通过）。
    with open(pkg_path, "rb") as f:
        probe = f.read(3)
    assert len(probe) == 3
    assert read_paths == [pkg_path], (
        f"监视 open 必须检出闸门对包文件的读取，实际: {read_paths}")


# ---- 3b. 提交成功后下游关闭标准输出：子进程退出码必须为 0（主线程补，2026-11-26） ----

_SUBPROC_3B = r'''
import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1]); sys.path.insert(0, sys.argv[2])
import run_main
from trust_helpers import build_synthetic_real_trust_root
tmp = Path(sys.argv[3])
env = build_synthetic_real_trust_root(tmp / "root")
orig_commit = run_main.commit_bundle
def wrapped(*a, **k):
    r = orig_commit(*a, **k)
    sys.stdout.flush()
    os.close(1)  # 模拟下游在提交后关闭管道读端
    return r
run_main.commit_bundle = wrapped
flag = {"root_digest_path": "--root-digest", "release_path": "--release",
        "prereg_seal_path": "--prereg-seal", "prereg_path": "--prereg",
        "acceptance_path": "--acceptance",
        "required_tests_path": "--required-tests",
        "frozen_packages_tsv_path": "--frozen-packages-tsv",
        "code_root": "--code-root"}
argv = ["run_main", "--manifest", str(env["manifest_path"]),
        "--packages", str(env["pkgs_dir"]),
        "--dictionary", str(env["dict_path"]),
        "--exclusion", str(env["excl_path"]),
        "--out", str(tmp / "out"), "--real-data", "--stage", "full"]
for k, v in env["trust_kwargs"].items():
    if v is not None:
        argv += [flag[k], str(v)]
sys.argv = argv
run_main.main()  # 走命令行入口；标准输出是管道（非控制台）
'''


def test_agy2_3b_subprocess_exit_zero_when_stdout_closed_after_commit(tmp_path):
    """命令行入口、标准输出为管道且不带 -X utf8：中文输出不得崩溃；
    提交成功后下游关闭管道，退出码仍为 0。"""
    import subprocess
    tests_dir = os.path.dirname(os.path.abspath(__file__))
    p = subprocess.run(
        [sys.executable, "-I", "-c", _SUBPROC_3B, ANALYSIS_DIR, tests_dir,
         str(tmp_path)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600,
    )
    out = tmp_path / "out"
    assert (out / "COMMIT.json").is_file(), p.stderr.decode("utf-8", "replace")
    assert not os.path.isfile(str(out) + ".staging/FAILED.json")
    assert p.returncode == 0, (
        f"提交成功后标准输出断开，退出码应为 0，实际 {p.returncode}；"
        f"stderr: {p.stderr.decode('utf-8', 'replace')[-800:]}")
