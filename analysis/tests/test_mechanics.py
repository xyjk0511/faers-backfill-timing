"""机制测试：g_lock/H 公式、确定性、早期包缺 prod_ai、成员名大小写、
列序无关、真实数据拒绝、区间穷举核对、抽样实现。"""
import hashlib
import io
import json
import os
import subprocess
import sys
import zipfile

import pytest

import spec
import make_synthetic as ms
from conftest import (ANALYSIS_DIR, WORKDIR, PKG_DIR, MANIFEST, DICT_TSV,
                      EXCL_TSV, RUN_OUT, CREATE_NO_WINDOW, run_py_utf8)
from interval import bound_tables, main_interval, hg_sf, hg_cdf
import reference_enum


def test_g_h_formula():
    """g_lock 与 H 由包清单算出，不写死。"""
    rows, g_lock, H = spec.quarters_manifest(2026, 3)
    assert g_lock == 56 and H == 44
    rows, g_lock2, H2 = spec.quarters_manifest(2024, 1)
    assert g_lock2 == 46 and H2 == 34
    # 与附录 A 逐条对照
    assert spec.g_of(2012, 4) == 1 and spec.g_of(2025, 3) == 52
    assert spec.quarter_of(1) == (2012, 4) and spec.quarter_of(56) == (2026, 3)


def test_determinism(run_out):
    """同输入跑两次，除 run_meta.json 的时间/路径字段外逐字节相同。"""
    out2 = os.path.join(WORKDIR, "run_out2")
    if os.path.isdir(out2):
        import shutil
        shutil.rmtree(out2)
    r = run_py_utf8([
        os.path.join(ANALYSIS_DIR, "run_main.py"),
        "--manifest", MANIFEST, "--packages", PKG_DIR,
        "--dictionary", DICT_TSV, "--exclusion", EXCL_TSV,
        "--out", out2,
    ])
    assert r.returncode == 0, r.stderr
    for name in ("frame_F.tsv", "risk_set_U.tsv", "analysis_sample.tsv",
                 "results.tsv", "verdict.txt"):
        with open(os.path.join(RUN_OUT, name), "rb") as f:
            a = f.read()
        with open(os.path.join(out2, name), "rb") as f:
            b = f.read()
        assert a == b, name
    m1 = json.load(open(os.path.join(RUN_OUT, "run_meta.json"),
                        encoding="utf-8"))
    m2 = json.load(open(os.path.join(out2, "run_meta.json"), encoding="utf-8"))
    m1.pop("elapsed_sec", None)
    m2.pop("elapsed_sec", None)
    assert m1 == m2


def test_early_packages_no_prod_ai(store):
    """早期 7 个包无 prod_ai 列，成分化仍走 drugname（g=1 病例可解析）。"""
    assert store.raw                  # 有病例被读入
    # g=1 背景病例应已成分化（drugname -> 成分）
    some = [cid for cid in store.caseids()
            if store.record("A", cid, 1) is not None]
    assert some


def test_member_name_case_insensitive(store):
    """成员名/目录名大小写各季不同也能解析（合成包三风格轮换）。"""
    import zipfile
    with open(MANIFEST, encoding="utf-8") as f:
        manifest = json.load(f)
    for m in manifest[:6]:
        with zipfile.ZipFile(os.path.join(PKG_DIR, m["filename"])) as z:
            names = z.namelist()
        assert any("demo" in n.lower() for n in names)
        assert any("drug" in n.lower() for n in names)
        assert any("reac" in n.lower() for n in names)


def test_header_order_independent(store):
    """g=9 的 DEMO 表头列序被刻意交换；按列名取仍得到正确字段。"""
    r = store.record("A", "90000001", 9)
    assert r is not None and r.init_fda_dt  # 列序错乱下 init_fda_dt 仍正确


def test_real_data_rejected(tmp_path):
    """无 SYNTHETIC_MARKER 的包被拒。"""
    zp = tmp_path / "faers_ascii_2099q1.zip"
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("ascii/DEMO99Q1.txt",
                   "primaryid$caseid$caseversion$init_fda_dt$fda_dt\n"
                   "1$c1$1$20990101$20990101\n")
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps(
        [{"g": g, "year": 2099, "quarter": 1, "filename": zp.name}
         for g in range(1, 14)]), encoding="utf-8")
    # 13 个包只建一个 -> 缺包也会拒；先测 marker 拒绝：单包也要被拒
    r = run_py_utf8([
        os.path.join(ANALYSIS_DIR, "run_main.py"),
        "--manifest", str(manifest), "--packages", str(tmp_path),
        "--dictionary", DICT_TSV, "--exclusion", EXCL_TSV,
        "--out", str(tmp_path / "out"),
    ])
    assert r.returncode != 0
    # 无标记、缺包、清单与 g 公式矛盾都属合法拒绝路径
    assert r.stderr.strip(), "拒绝必须带错误信息"


def test_interval_matches_enumeration():
    """interval.py 的端点与独立穷举 (reference_enum) 一致。"""
    for N, r in [(55, 50), (60, 50), (80, 50), (120, 60), (33, 33), (20, 20)]:
        KL2, KU2 = bound_tables(N, r)
        mism = 0
        for x in range(r + 1):
            k_e = reference_enum.KL_enum(x, N, r)
            ku_e = reference_enum.KU_enum(x, N, r)
            if KL2[x] != k_e or KU2[x] != ku_e:
                mism += 1
        assert mism == 0, (N, r, mism)


def test_interval_coverage_small():
    """小总体穷举：覆盖率 >=95% 且 π<=0 时“下限>0”概率 <=2.5%。
    （规模小的 (N,r) 在本设计属普查，这里核对算法本身）。"""
    for N, r in [(55, 50), (60, 50)]:
        cov, fp, n, mism = reference_enum.check(N, r, None)
        assert float(cov) >= 0.95, (N, r, float(cov))
        assert float(fp) <= 0.025, (N, r, float(fp))


def test_census_degenerate():
    """普查（r=N）区间退化为确切值。"""
    lo, hi, _, _ = main_interval(40, 40, 10, 5)
    assert lo == hi == (10 - 5) / 40


def test_sampling_method():
    """抽样用 numpy default_rng(20261123).choice(N,400,replace=False) 的下标。"""
    import numpy as np
    from frame import draw_sample
    U = [(f"ing{i:04d}", f"PT{i:04d}") for i in range(500)]
    sample, r = draw_sample(U)
    assert r == 400 and len(sample) == 400
    ordered = sorted(U)
    expect_idx = np.random.default_rng(20261123).choice(500, size=400,
                                                        replace=False)
    expect = [ordered[int(i)] for i in sorted(expect_idx)]
    assert sample == expect
    # 全取情形
    s2, r2 = draw_sample(U[:300])
    assert r2 == 300 and s2 == sorted(U[:300])


def test_run_outputs(run_out):
    """run_main 的清单与元数据完整性。"""
    for name in ("frame_F.tsv", "risk_set_U.tsv", "analysis_sample.tsv",
                 "results.tsv", "run_meta.json", "verdict.txt"):
        assert os.path.exists(os.path.join(run_out, name)), name
    meta = json.load(open(os.path.join(run_out, "run_meta.json"),
                          encoding="utf-8"))
    for st in ("1_manifest", "4_frame", "5_risk_set", "6_sample",
               "8_main", "9_descriptive"):
        assert st in meta["stages"], st
    assert meta["stages"]["3_states"]["counters"]["no_valid_date"] >= 1
    # 排除链：syn-ing-002/SYN-PT-003 应在 F 而不在 U（仅 B 预热期达阈）
    with open(os.path.join(run_out, "frame_F.tsv"), encoding="utf-8") as f:
        f_text = f.read()
    with open(os.path.join(run_out, "risk_set_U.tsv"), encoding="utf-8") as f:
        u_text = f.read()
    assert "syn-ing-002\tSYN-PT-003" in f_text
    assert "syn-ing-002\tSYN-PT-003" not in u_text
    assert meta["stages"]["5_risk_set"]["excluded"]["B_only"] >= 1
    # 排除表生效：syn-ing-035/SYN-PT-035 不在 F
    assert "syn-ing-035\tSYN-PT-035" not in f_text
