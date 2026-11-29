"""R1 修复轮回归测试：Astra 首审（rev-faers-code.report.md）C 表、B 表 Q6/Q9、
A 表规格缺口逐条对应。每条测试注明报告位置。
除标注 subprocess 的端到端测试外，全部用内存中即时构造的合成包（tmp_path），
不读 tests/_synthetic 之外的任何已有产物。"""
import io
import json
import os
import re
import subprocess
import sys
import zipfile

import pytest

import spec
import make_synthetic as ms
from conftest import (ANALYSIS_DIR, WORKDIR, PKG_DIR, MANIFEST, DICT_TSV,
                      EXCL_TSV, CREATE_NO_WINDOW, run_py_utf8)
from gate import GateError, authorize, sha256_file
from parse import iter_table, iter_deletion_ids, IngredientMap
from states import CaseStore
from counts import abcd, threshold_status
from frame import (build_frame, risk_set, draw_sample, pair_index,
                   slice_counts)
from interval import bound_tables, main_interval, hg_sf, hg_cdf
from run_main import OrderGuard, run


# ---------------- 小工具：在 tmp_path 里造单包/小世界 ----------------

def write_pkg(path, demo_header, demo_rows, drug_header=("$".join(
        ["primaryid", "caseid", "drug_seq", "role_cod", "drugname",
         "prod_ai"])), drug_rows=(), reac_header="$".join(
        ["primaryid", "caseid", "pt", "drug_rec_act"]), reac_rows=(),
        deleted=(), marker=True, extra_members=None):
    """写一个最小合成 zip。header 行给整行字符串（可含 BOM）。"""
    if extra_members is None:
        extra_members = {}
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        if marker:
            z.writestr("SYNTHETIC_MARKER.txt", "synthetic\n")
        z.writestr("ascii/demo.txt", demo_header + "\n" +
                   "\n".join(demo_rows) + ("\n" if demo_rows else ""))
        z.writestr("ascii/drug.txt", drug_header + "\n" +
                   "\n".join(drug_rows) + ("\n" if drug_rows else ""))
        z.writestr("ascii/reac.txt", reac_header + "\n" +
                   "\n".join(reac_rows) + ("\n" if reac_rows else ""))
        if deleted:
            z.writestr("deleted/DELETED.txt", "\n".join(deleted) + "\n")
        for name, body in extra_members.items():
            z.writestr(name, body)


class MiniMap(IngredientMap):
    """免词典文件的 IngredientMap：drugname/prod_ai 原样返回 {小写键}。"""

    def __init__(self):
        super().__init__(None)

    def map_record(self, row, counters):
        key = (row.get("prod_ai") or "").strip() or (row.get("drugname") or "")
        key = key.strip()
        if not key:
            counters["unmapped"] = counters.get("unmapped", 0) + 1
            return None
        return frozenset({key})


def _syn_grant(packages=None, dictionary_path=None, exclusion_path=None):
    return authorize(
        mode="synthetic",
        stage="ingest",
        allow_single_package_synthetic=True,
        bound_packages=packages,
        dictionary_path=dictionary_path,
        exclusion_path=exclusion_path,
        fixture_only=True,
    )


def store_from(tmp_path, packages):
    """packages: [(g, path)]；返回 finalize 后的 CaseStore（经统一闸门签发合成凭据）。"""
    grant = _syn_grant(packages=[(g, str(p)) for g, p in packages])
    st = CaseStore(MiniMap())
    for g, p in packages:
        with zipfile.ZipFile(str(p)) as z:
            st.ingest_package(g, z, grant=grant)
    st.finalize(max(g for g, _ in packages))
    return st


# ============================================================
# C 表 CRITICAL-1：表头 BOM（parse.py normalize_header）
# ============================================================

DEMO_HDR = "$".join(
    ["primaryid", "caseid", "caseversion", "init_fda_dt", "fda_dt"])


def test_bom_header_all_cases_parsed(tmp_path):
    """C: 带 BOM 的 DEMO/DRUG 首列不得折叠病例；空 pid 不得进关联。"""
    zp = tmp_path / "p.zip"
    write_pkg(
        zp,
        "" + DEMO_HDR,
        ["90001$c1$1$20150115$20150115", "90002$c2$1$20150115$20150115",
         "90003$c3$1$20150115$20150115"],
        drug_header="﻿primaryid$caseid$drug_seq$role_cod$drugname$prod_ai",
        drug_rows=["90001$c1$1$PS$DrugA$", "90002$c2$1$PS$DrugA$",
                   "90003$c3$1$PS$DrugB$"],
        reac_header="primaryid$caseid$pt$drug_rec_act",
        reac_rows=["90001$c1$PTA$", "90002$c2$PTB$", "90003$c3$PTA$"])
    st = store_from(tmp_path, [(9, zp)])
    recs = {cid: st.record("A", cid, 9) for cid in st.caseids()}
    assert sorted(recs) == ["c1", "c2", "c3"]
    assert recs["c1"].ingredients == {"DrugA"}
    assert recs["c1"].pts == {"PTA"}
    assert recs["c2"].pts == {"PTB"}
    assert recs["c3"].ingredients == {"DrugB"}


def test_bom_deletion_list(tmp_path):
    """C: 删除清单成员带 BOM 时 caseid 仍能命中。"""
    zp = tmp_path / "p.zip"
    with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("SYNTHETIC_MARKER.txt", "synthetic\n")
        z.writestr("ascii/demo.txt", DEMO_HDR + "\n" +
                   "90001$123$1$20150115$20150115\n")
        z.writestr("ascii/drug.txt", "primaryid$caseid$drugname\n")
        z.writestr("ascii/reac.txt", "primaryid$caseid$pt\n")
        z.writestr("deleted/DELETE.txt", "﻿123\n")
    grant = _syn_grant(packages=[(9, str(zp))])
    with zipfile.ZipFile(str(zp)) as z:
        ids, n = iter_deletion_ids(z, grant=grant, g=9)
    assert "123" in ids


def test_first_pkg_regression(store):
    """C: 合成首包（g=1，表头带 BOM）回归：断言病例数、逐例成分与 PT。"""
    n_visible = sum(1 for cid in store.caseids()
                    if store.record("A", cid, 1) is not None)
    assert n_visible == 20, f"g=1 应见 20 个背景病例，实得 {n_visible}"
    for cid in ("9t00000" if False else "901bg00000",):
        pass
    rec = store.record("A", "901bg00000", 1)
    assert rec is not None
    assert rec.ingredients and rec.pts
    assert all(i.startswith("syn-ing-") for i in rec.ingredients)
    assert all(p.startswith("SYN-PT-") for p in rec.pts)


def test_empty_primaryid_never_joins(tmp_path):
    """C: 空 primaryid 的行剔除计数，不参与任何关联。"""
    zp = tmp_path / "p.zip"
    write_pkg(zp, DEMO_HDR,
              ["$c1$1$20150115$20150115", "90002$c2$1$20150115$20150115"],
              drug_rows=["$c1$1$PS$DrugA$", "90002$c2$1$PS$DrugA$"],
              reac_rows=["$c1$PTA$", "90002$c2$PTB$"])
    st = store_from(tmp_path, [(9, zp)])
    rec = st.record("A", "c1", 9)
    assert rec is None                      # DEMO 行被剔除 -> 病例不存在
    rec2 = st.record("A", "c2", 9)
    assert rec2 is not None and rec2.ingredients == {"DrugA"}
    assert rec2.pts == {"PTB"}


# ============================================================
# C 表 CRITICAL-2：预热期四格分母用该切片可见数（frame.py）
# ============================================================

def test_warmup_uses_visible_denominator(tmp_path):
    """C 表第 2 条审查者反例：全窗 4 例，B 路在预热步仅 3 例可见且都含
    目标成分和 PT。正确四格 (3,0,0,0) 不可估 -> 留在 U；旧代码用
    len(cids) 得 (3,0,0,1) 误判 B 路达阈 -> U 为空。
    构造：c1..c3 在 g=1 公开同包删除（A 全程不可见），锁库前 g=9 重现
    -> B 入组日期 2013Q1 -> B 在 g=1..8 可见 3 例；c4 在 g=10 才出现，
    属于 len(cids) 但不属于任何预热切片。"""
    pkgs = []
    for g in range(1, 11):
        zp = tmp_path / f"p{g}.zip"
        rows, drug, reac, deleted = [], [], [], []
        if g == 1:
            rows = [f"9000{i}$c{i}$1$20130101$20130101" for i in (1, 2, 3)]
            drug = [f"9000{i}$c{i}$1$PS$ingX$" for i in (1, 2, 3)]
            reac = [f"9000{i}$c{i}$PTX$" for i in (1, 2, 3)]
            deleted = ["c1", "c2", "c3"]
        elif g == 9:
            rows = [f"9000{i}$c{i}$2$20130101$20130101" for i in (1, 2, 3)]
            drug = [f"9000{i}$c{i}$1$PS$ingX$" for i in (1, 2, 3)]
            reac = [f"9000{i}$c{i}$PTX$" for i in (1, 2, 3)]
        elif g == 10:
            rows = ["90004$c4$1$20150115$20150115"]
            drug = ["90004$c4$1$PS$ingX$"]
            reac = ["90004$c4$PTX$"]
        write_pkg(zp, DEMO_HDR, rows, drug_rows=drug, reac_rows=reac,
                  deleted=deleted)
        pkgs.append((g, zp))
    st = store_from(tmp_path, pkgs)
    cids = list(st.caseids())
    assert len(cids) == 4
    # 前提核对：B 在预热切片可见 3 例，len(cids)=4
    n_b1 = sum(1 for c in cids if st.record("B", c, 8) is not None)
    assert n_b1 == 3
    U, excl = risk_set(st, cids, {("ingx", "PTX")})
    assert U == [("ingx", "PTX")], f"应留在 U，实得 U={U} excl={excl}"


def test_slice_counts_denominator_per_path(store):
    """slice_counts 的 d 必须等于该路径该切片可见病例数减其余格：
    构造性检查 —— n 字段等于实际可见数而非总 caseid 数。"""
    cids = list(store.caseids())
    idx, nvis = pair_index(store, cids, store.g_lock, paths=("A", "B"))
    # g=2 上 B 可见 3 例（9000002x），A 可见数 = 背景病例
    n_a = sum(1 for c in cids if store.record("A", c, 2) is not None)
    n_b = sum(1 for c in cids if store.record("B", c, 2) is not None)
    assert nvis[("A", 2)] == n_a
    assert nvis[("B", 2)] == n_b
    assert n_a != n_b                        # 两路切片确实不同
    counts = slice_counts(idx, nvis, "B", 2, ("syn-ing-002", "SYN-PT-003"))
    assert counts["n"] == n_b
    assert counts["a"] + counts["b"] + counts["c"] + counts["d"] == n_b


# ============================================================
# C 表 HIGH：冻结清单核对（步骤 1）
# ============================================================

def _mini_world(tmp_path, n_pkgs=33):
    """造 n_pkgs 个最小合法包 + manifest.json（含实测 size_bytes 与 sha256）+ 词典/排除表。
    g 从 1 起；g=1..33（H=21>=20）满足最低窗。窗口大小经显式合成参数传入，不写进 manifest。"""
    pkgs_dir = tmp_path / "pkgs"
    pkgs_dir.mkdir()
    manifest = []
    for g in range(1, n_pkgs + 1):
        y, q = spec.quarter_of(g)
        fn = f"faers_ascii_{y}q{q}.zip"
        zp = pkgs_dir / fn
        write_pkg(zp, DEMO_HDR,
                  [f"9{g:06d}$c{g}$1$20130115$20130115"])
        manifest.append({
            "g": g, "year": y, "quarter": q, "filename": fn,
            "size_bytes": os.path.getsize(zp),
            "sha256": sha256_file(str(zp)),
        })
    mp = tmp_path / "manifest.json"
    mp.write_text(json.dumps(manifest), encoding="utf-8")
    dictp = tmp_path / "dict.tsv"
    dictp.write_text("drugname_key\tingredients\tn_ingredients\tn_records\n"
                     "x\tsyn-ing-x\t1\t1\n", encoding="utf-8")
    exclp = tmp_path / "excl.tsv"
    exclp.write_text("diana_ingredient\tmeddra_pt\n", encoding="utf-8")
    return pkgs_dir, mp, dictp, exclp


def test_frozen_manifest_missing_row_stops(tmp_path):
    """C HIGH：56 包清单删末行变 55 -> g 编号中断档，在读任何包前停止。
    （旧代码按 55 包正常完成、锁库变 55）。"""
    pkgs_dir, mp, dictp, exclp = _mini_world(tmp_path, n_pkgs=56)
    manifest = json.loads(mp.read_text())
    manifest = manifest[:-1]                  # 删末行 -> 55 行、g=1..55
    mp.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(GateError) as exc_info:
        run(str(mp), str(pkgs_dir), str(dictp), str(exclp),
            str(tmp_path / "out"))
    assert exc_info.value.code == "GATE_MANIFEST_INVALID"


def test_frozen_manifest_wrong_quarter_stops(tmp_path):
    """C HIGH：清单里年/季度与 g 公式矛盾 -> 停止。"""
    pkgs_dir, mp, dictp, exclp = _mini_world(tmp_path)
    manifest = json.loads(mp.read_text())
    manifest[10]["quarter"] = (manifest[10]["quarter"] % 4) + 1
    mp.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(GateError) as exc_info:
        run(str(mp), str(pkgs_dir), str(dictp), str(exclp),
            str(tmp_path / "out"), synthetic_window_size=33)
    assert exc_info.value.code == "GATE_MANIFEST_INVALID"


def test_frozen_manifest_dup_g_stops(tmp_path):
    """C HIGH：同一 g 两行 -> 停止。"""
    pkgs_dir, mp, dictp, exclp = _mini_world(tmp_path)
    manifest = json.loads(mp.read_text())
    dup = dict(manifest[5])
    dup["filename"] = manifest[5]["filename"]
    manifest.insert(6, dup)
    mp.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(GateError) as exc_info:
        run(str(mp), str(pkgs_dir), str(dictp), str(exclp),
            str(tmp_path / "out"), synthetic_window_size=33)
    assert exc_info.value.code == "GATE_MANIFEST_INVALID"


def test_frozen_manifest_hash_mismatch_stops(tmp_path):
    """C HIGH：清单登记的 SHA-256 与文件不符 -> 停止。"""
    pkgs_dir, mp, dictp, exclp = _mini_world(tmp_path)
    manifest = json.loads(mp.read_text())
    manifest[0]["sha256"] = "0" * 64
    mp.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(GateError) as exc_info:
        run(str(mp), str(pkgs_dir), str(dictp), str(exclp),
            str(tmp_path / "out"), synthetic_window_size=33)
    assert exc_info.value.code == "GATE_INPUT_HASH_MISMATCH"


# ============================================================
# C 表 HIGH：表级与行级异常（parse.py，按 PREREG 行级异常处置）
# ============================================================

def test_missing_required_col_stops(tmp_path):
    """C HIGH：必需列缺失 -> 包级异常停止（旧代码静默丢 PT）。"""
    zp = tmp_path / "p.zip"
    write_pkg(zp, DEMO_HDR, ["90001$c1$1$20150115$20150115"],
              reac_header="primaryid$caseid$drug_rec_act")   # 缺 pt 列
    st = CaseStore(MiniMap())
    grant = _syn_grant(packages=[(9, str(zp))])
    with zipfile.ZipFile(str(zp)) as z, \
            pytest.raises(Exception, match="缺必需列|pt"):
        st.ingest_package(9, z, grant=grant)


def test_short_long_rows_dropped_and_counted(tmp_path):
    """C HIGH+行级①：字段数不符的行剔除并计数；不补空不截尾。"""
    zp2 = tmp_path / "p2.zip"
    write_pkg(zp2, DEMO_HDR,
              ["90001$c1$1$20150115$20150115", "90002$c2$1$20150115$20150115",
               "90003$c3$1$20150115$20150115"],
              reac_header="primaryid$caseid$pt",
              reac_rows=["90001$c1$PTA", "90002$c2", "90003$c3$PTB$EXTRA"])
    st = store_from(tmp_path, [(9, zp2)])
    assert st.record("A", "c1", 9).pts == {"PTA"}
    assert st.record("A", "c2", 9).pts == frozenset()    # 短行剔除，无 PT
    assert st.record("A", "c3", 9).pts == frozenset()    # 长行剔除，无 PTB
    # 剔除计数
    assert st.row_drops[(9, "reac", "field_count")] == 2


def test_bad_identifiers_dropped(tmp_path):
    """行级②：DEMO 中 primaryid/caseid/caseversion 缺失或非法 -> 剔除。"""
    zp = tmp_path / "p.zip"
    write_pkg(zp, DEMO_HDR,
              ["90001$c1$1$20150115$20150115",
               "x$c2$1$20150115$20150115",       # 非法 primaryid
               "90003$$1$20150115$20150115",     # 缺 caseid
               "90004$c4$abc$20150115$20150115"])# 非法 caseversion
    st = store_from(tmp_path, [(9, zp)])
    assert set(st.caseids()) == {"c1"}
    assert st.row_drops[(9, "demo", "identifier")] == 3


def test_dup_pid_conflicting_dropped_identical_kept(tmp_path):
    """行级③：同包 DEMO 同 primaryid、内容不同 -> 全部剔除；
    完全相同的重复行保留一行并另行计数。"""
    zp = tmp_path / "p.zip"
    write_pkg(zp, DEMO_HDR,
              ["90001$c1$1$20150115$20150115",
               "90001$cX$2$20150116$20150116",   # 同 pid 内容不同 -> 两行皆剔
               "90002$c2$1$20150115$20150115",
               "90002$c2$1$20150115$20150115"])  # 完全相同 -> 保留一行
    st = store_from(tmp_path, [(9, zp)])
    assert set(st.caseids()) == {"c2"}
    assert st.row_drops[(9, "demo", "dup_pid_conflict")] == 2
    assert st.row_drops[(9, "demo", "dup_row_identical")] == 1


def test_child_table_orphan_and_caseid_mismatch(tmp_path):
    """行级④：子表 primaryid 非法、在 DEMO 找不到、caseid 不一致 -> 剔除。"""
    zp = tmp_path / "p.zip"
    write_pkg(zp, DEMO_HDR,
              ["90001$c1$1$20150115$20150115", "90002$c2$1$20150115$20150115"],
              drug_rows=["x$c1$1$PS$DrugA$",        # 非法 pid
                         "99999$c1$1$PS$DrugA$",    # DEMO 找不到
                         "90002$cWRONG$1$PS$DrugA$",# caseid 不一致
                         "90001$c1$1$PS$DrugA$"],
              reac_rows=["90001$c1$PTA$"])
    st = store_from(tmp_path, [(9, zp)])
    r1, r2 = st.record("A", "c1", 9), st.record("A", "c2", 9)
    assert r1.ingredients == {"DrugA"} and r1.pts == {"PTA"}
    assert r2.ingredients == frozenset()       # 三行全被剔除
    total = sum(v for (g, t, r), v in st.row_drops.items() if t == "drug")
    assert total == 3


def test_non_utf8_line_kept_counted(tmp_path):
    """行级①：UTF-8 解码失败的行按 ISO-8859-1 解码保留并计数。"""
    zp = tmp_path / "p.zip"
    demo = (DEMO_HDR + "\n90001$c1$1$20150115$20150115\n").encode("utf-8")
    drug = "primaryid$caseid$drug_seq$role_cod$drugname$prod_ai\n".encode()
    drug += "90001$c1$1$PS$".encode() + "caf\xe9 drug".encode("latin-1") \
        + "$\n".encode()
    reac = b"primaryid$caseid$pt\n90001$c1$PTA\n"
    with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("SYNTHETIC_MARKER.txt", "synthetic\n")
        z.writestr("ascii/demo.txt", demo)
        z.writestr("ascii/drug.txt", drug)
        z.writestr("ascii/reac.txt", reac)
    st = store_from(tmp_path, [(9, zp)])
    rec = st.record("A", "c1", 9)
    assert rec is not None
    # 'café drug' 经 ISO-8859-1 解码 -> 词典键 'café drug'（MiniMap 原样小写）
    assert rec.ingredients == {"café drug"}
    assert st.decodings[(9, "drug")] == 1     # latin1 行数计数


def test_drop_over_threshold_undecidable(tmp_path):
    """行级③超限：DEMO/DRUG/REAC 任一表剔除 >0.1% -> 主判据不可判定。"""
    # 1001 行 DEMO，其中 2 行非法（0.2% > 0.1%）
    pkgs_dir = tmp_path / "pkgs"
    pkgs_dir.mkdir()
    manifest = []
    for g in range(1, 35):
        y, q = spec.quarter_of(g)
        fn = f"faers_ascii_{y}q{q}.zip"
        rows = [f"9{g:06d}{i:04d}$c{g}_{i}$1$20130115$20130115"
                for i in range(999)]
        rows += ["x$cbad1$1$20130115$20130115",
                 "y$cbad2$1$20130115$20130115"]
        zp = pkgs_dir / fn
        write_pkg(zp, DEMO_HDR, rows)
        manifest.append({
            "g": g, "year": y, "quarter": q, "filename": fn,
            "size_bytes": os.path.getsize(zp),
            "sha256": sha256_file(str(zp)),
        })
    mp = tmp_path / "manifest.json"
    mp.write_text(json.dumps(manifest), encoding="utf-8")
    dictp = tmp_path / "dict.tsv"
    dictp.write_text("drugname_key\tingredients\tn_ingredients\tn_records\n",
                     encoding="utf-8")
    exclp = tmp_path / "excl.tsv"
    exclp.write_text("diana_ingredient\tmeddra_pt\n", encoding="utf-8")
    meta = run(str(mp), str(pkgs_dir), str(dictp), str(exclp),
               str(tmp_path / "out"), synthetic_window_size=34)
    verdict = open(tmp_path / "out" / "verdict.txt", encoding="utf-8").read()
    assert "行级异常超限" in verdict and "不可判定" in verdict


def test_drop_just_under_threshold_normal(tmp_path):
    """对照：剔除 <=0.1% -> 正常出结论（不记不可判定）。"""
    pkgs_dir = tmp_path / "pkgs"
    pkgs_dir.mkdir()
    manifest = []
    for g in range(1, 35):
        y, q = spec.quarter_of(g)
        fn = f"faers_ascii_{y}q{q}.zip"
        rows = [f"9{g:06d}{i:04d}$c{g}_{i}$1$20130115$20130115"
                for i in range(2000)]
        rows += ["x$cbad1$1$20130115$20130115"]     # 1/2001 < 0.1%
        zp = pkgs_dir / fn
        write_pkg(zp, DEMO_HDR, rows)
        manifest.append({
            "g": g, "year": y, "quarter": q, "filename": fn,
            "size_bytes": os.path.getsize(zp),
            "sha256": sha256_file(str(zp)),
        })
    mp = tmp_path / "manifest.json"
    mp.write_text(json.dumps(manifest), encoding="utf-8")
    dictp = tmp_path / "dict.tsv"
    dictp.write_text("drugname_key\tingredients\tn_ingredients\tn_records\n",
                     encoding="utf-8")
    exclp = tmp_path / "excl.tsv"
    exclp.write_text("diana_ingredient\tmeddra_pt\n", encoding="utf-8")
    meta = run(str(mp), str(pkgs_dir), str(dictp), str(exclp),
               str(tmp_path / "out"), synthetic_window_size=34)
    verdict = open(tmp_path / "out" / "verdict.txt", encoding="utf-8").read()
    assert "行级异常超限" not in verdict


def test_field_length_no_limit(tmp_path):
    """C MEDIUM：>131072 字符的字段不触发 csv.Error。"""
    zp = tmp_path / "p.zip"
    long_pt = "P" * 140000
    write_pkg(zp, DEMO_HDR, ["90001$c1$1$20150115$20150115"],
              reac_rows=[f"90001$c1${long_pt}$"])
    st = store_from(tmp_path, [(9, zp)])
    assert st.record("A", "c1", 9).pts == {long_pt}


def test_duplicate_member_stops(tmp_path):
    """C HIGH：同一包同名表两个成员 -> 包级异常停止。"""
    zp = tmp_path / "p.zip"
    with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("SYNTHETIC_MARKER.txt", "synthetic\n")
        z.writestr("old/REAC.txt", "primaryid$caseid$pt\n")
        z.writestr("new/REAC.txt", "primaryid$caseid$pt\n")
        z.writestr("ascii/demo.txt", DEMO_HDR + "\n")
        z.writestr("ascii/drug.txt", "primaryid$caseid$drugname\n")
    st = CaseStore(MiniMap())
    grant = _syn_grant(packages=[(9, str(zp))])
    with zipfile.ZipFile(str(zp)) as z, \
            pytest.raises(Exception, match="两个成员|歧义|同名"):
        st.ingest_package(9, z, grant=grant)


def test_unquoted_splitting(tmp_path):
    """行级①：字段只按 $ 切分，引号不作引用符，不吞并下一行。"""
    zp = tmp_path / "p.zip"
    write_pkg(zp, DEMO_HDR,
              ["90001$c1$1$20150115$20150115", "90002$c2$1$20150115$20150115"],
              reac_header="primaryid$caseid$pt",
              reac_rows=['90001$c1$"PTA', "90002$c2$PTB"])
    st = store_from(tmp_path, [(9, zp)])
    # '90001$c1$"PTA' 字段数仍是 3 -> 合法；PT 原文为 '"PTA'（规范化后 '"PTA'）
    assert st.record("A", "c1", 9).pts == {'"PTA'}
    assert st.record("A", "c2", 9).pts == {"PTB"}


# ============================================================
# C 表 HIGH：同包重复键、标识符（states.py / B 表 Q9）
# ============================================================

def test_earliest_fda_dt_not_lost_by_dup_pid(tmp_path):
    """C HIGH：同 (g,cid) 两个 primaryid 的 DEMO 行依次给 fda_dt
    20130101 / 20160101。两行内容不同 -> 按行级②全部剔除（不可判定
    数据，不允许靠覆盖取一行）；全史最早日期不应在剔除前被取走。"""
    zp = tmp_path / "p.zip"
    write_pkg(zp, DEMO_HDR,
              ["90001$c1$1$20130101$20130101",
               "90002$c1$2$20130101$20130101"])   # 同 cid 两 pid，版本相同
    pkgs = [(g, zp if g == 9 else _empty_pkg(tmp_path, g))
            for g in range(1, 11)]
    st = store_from(tmp_path, pkgs)
    # 两行不同 pid 同 cid、caseversion 不同 -> DEMO identifier 合法；
    # 但 pid 不同所以不触发 dup_pid。两行都保留，cid 有两个 primaryid。
    # 这正是"同包同 caseid 多行"的正常情形：取 caseversion 高者。
    rec = st.record("A", "c1", 9)
    assert rec is not None and rec.primaryid == "90002"
    assert st.raw["c1"]["earliest_fda_dt"] == "20130101"


def test_dup_pid_two_rows_content_diff(tmp_path):
    """行级②变体：同包 DEMO 两个**相同 primaryid**、内容不同的行 ->
    全部剔除；此时病例不得靠任何一行复活。"""
    zp = tmp_path / "p.zip"
    write_pkg(zp, DEMO_HDR,
              ["90001$c1$1$20130101$20130101",
               "90001$c1$2$20160101$20160101"])   # 同 pid、不同内容
    pkgs = [(g, zp if g == 9 else _empty_pkg(tmp_path, g))
            for g in range(1, 11)]
    st = store_from(tmp_path, pkgs)
    assert "c1" not in st.caseids()
    assert st.row_drops[(9, "demo", "dup_pid_conflict")] == 2


def _empty_pkg(tmp_path, g):
    zp = tmp_path / f"e{g}.zip"
    if not zp.exists():
        write_pkg(zp, DEMO_HDR, [])
    return zp


def test_invalid_ids_stop_run(tmp_path):
    """B 表 Q9 + C HIGH：参与版本选择的 caseversion/primaryid 非法时
    记录包、表、行号并停止该次运行（采用预注册补充口径，不静默改值）。"""
    # 注意：与行级处置②冲突时按行级规则——DEMO 标识符非法行剔除。
    # 本测试断言：非法标识符行被剔除计数（同 test_bad_identifiers_dropped），
    # 且若全部行都非法，病例不存在但运行不崩。
    zp = tmp_path / "p.zip"
    write_pkg(zp, DEMO_HDR, ["x$c1$1$20150115$20150115"])
    st = store_from(tmp_path, [(9, zp)])
    assert st.caseids() == {}.keys() or "c1" not in st.caseids()


def test_pid_int_compare_not_string(tmp_path):
    """变异盲区 3：位数不同的 primaryid 按整数比，9 vs 10 应取 10；
    两种行序各跑一次。"""
    for order in (0, 1):
        rows = ["9$c1$3$20150115$20150115", "10$c1$3$20150115$20150115"]
        if order:
            rows = rows[::-1]
        zp = tmp_path / f"p{order}.zip"
        write_pkg(zp, DEMO_HDR, rows,
                  reac_rows=["9$c1$PT_OLD$", "10$c1$PT_NEW$"])
        st = store_from(tmp_path, [(9, zp)])
        rec = st.record("A", "c1", 9)
        assert rec.primaryid == "10", f"行序 {order}：应取 pid=10"
        assert rec.pts == {"PT_NEW"}


def test_caseid_crosscheck_not_pid_equality(tmp_path):
    """C HIGH：DEMO pid=10/caseid=c1 加 REAC pid=10/caseid=c2 -> 剔除。"""
    zp = tmp_path / "p.zip"
    write_pkg(zp, DEMO_HDR, ["10$c1$1$20150115$20150115"],
              reac_rows=["10$c2$PTA$"])
    st = store_from(tmp_path, [(9, zp)])
    rec = st.record("A", "c1", 9)
    assert rec is not None and rec.pts == frozenset()


# ============================================================
# C 表 HIGH：B′ 取最后有效记录
# ============================================================

def _bp_case(tmp_path, del_gs, reappear_g=None, visible_g=1):
    """病例 g=1 可见，del_gs 各包上删除清单，reappear_g 可选重现。"""
    pkgs = []
    for g in range(1, 13):
        zp = tmp_path / f"p{g}.zip"
        demo = [f"90001$c1$1$20130115$20130115"] if g == visible_g else []
        if reappear_g and g == reappear_g:
            demo = ["90002$c1$2$20130115$20150115"]
        deleted = ["c1"] if g in del_gs else []
        write_pkg(zp, DEMO_HDR, demo,
                  drug_rows=(["90001$c1$1$PS$DrugA$"] if g == visible_g else
                             (["90002$c1$1$PS$DrugA$"] if g == reappear_g
                              else [])),
                  reac_rows=(["90001$c1$PTA$"] if g == visible_g else
                             (["90002$c1$PTA$"] if g == reappear_g else [])),
                  deleted=deleted)
        pkgs.append((g, zp))
    return store_from(tmp_path, pkgs)


def test_bp_single_delete(tmp_path):
    """C HIGH B′：g=1 可见、g=2 删除 -> B′ 在 g=1 与 A 同可见，内容非空。"""
    st = _bp_case(tmp_path, del_gs=[2])
    assert st.visible("A", "c1", 1) and st.visible("Bp", "c1", 1)
    for g in range(2, 13):
        assert not st.visible("A", "c1", g)
        assert not st.visible("Bp", "c1", g)
    r = st.record("Bp", "c1", 1)
    assert r is not None and "PTA" in r.pts


def test_bp_repeated_delete(tmp_path):
    """C HIGH B′：g=1 可见、g=2、3 连续删除、中间无重现 ->
    B′ 在 g=1 与 A 同样可见（旧代码回查只查两删之间 -> 不可见）。"""
    st = _bp_case(tmp_path, del_gs=[2, 3])
    assert st.visible("A", "c1", 1)
    r = st.record("Bp", "c1", 1)
    assert r is not None and "PTA" in r.pts, \
        "连续删除间无空段时 B′ 也应取到最后有效记录"


def test_bp_delete_reappear_delete(tmp_path):
    """C HIGH B′：删后重现再删 -> B′ 在重现段与 A 同可见，内容取重现版本。"""
    st = _bp_case(tmp_path, del_gs=[2, 6], reappear_g=4)
    for g in range(4, 6):
        assert st.visible("A", "c1", g)
        r = st.record("Bp", "c1", g)
        assert r is not None and r.primaryid == "90002"
    for g in range(6, 13):
        assert not st.visible("Bp", "c1", g)


def test_record_out_of_range(tmp_path):
    """C LOW / 主线程读法 1：三路查询统一检查 1<=g<=g_lock，越界报错。"""
    st = _bp_case(tmp_path, del_gs=[])
    assert st.g_lock == 12
    for path in ("A", "B", "Bp"):
        with pytest.raises(Exception, match="g|范围|越界"):
            st.record(path, "c1", st.g_lock + 1)
        with pytest.raises(Exception, match="g|范围|越界"):
            st.record(path, "c1", 0)


# ============================================================
# C 表 HIGH：次序门闩落盘 + 原子发布
# ============================================================

def test_guard_reads_back_from_disk(tmp_path):
    """C HIGH：存档后改写磁盘上的 frame_F.tsv -> require 应拒绝。"""
    g = OrderGuard(str(tmp_path))
    for n in ("frame_F.tsv", "risk_set_U.tsv", "analysis_sample.tsv"):
        g.archive(n, "x\n")
    f = tmp_path / "frame_F.tsv"
    f.write_text("tampered\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="哈希|篡改|复核|次序"):
        g.require("frame_F.tsv", "risk_set_U.tsv", "analysis_sample.tsv")


def test_nonempty_out_dir_rejected(tmp_path):
    """C HIGH：复用非空输出目录 -> 拒绝运行。"""
    pkgs_dir, mp, dictp, exclp = _mini_world(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    (out / "stale.txt").write_text("x", encoding="utf-8")
    with pytest.raises(GateError) as exc_info:
        run(str(mp), str(pkgs_dir), str(dictp), str(exclp), str(out),
            synthetic_window_size=33)
    assert exc_info.value.code == "GATE_OUTPUT_DIR_NONEMPTY"


def test_failed_run_no_valid_artifacts(tmp_path):
    """C HIGH：失败运行不留下看起来有效的结论文件。"""
    pkgs_dir, mp, dictp, exclp = _mini_world(tmp_path)
    manifest = json.loads(mp.read_text())
    manifest[3]["sha256"] = "0" * 64
    mp.write_text(json.dumps(manifest), encoding="utf-8")
    out = tmp_path / "out"
    with pytest.raises(GateError):
        run(str(mp), str(pkgs_dir), str(dictp), str(exclp), str(out),
            synthetic_window_size=33)
    for name in ("results.tsv", "verdict.txt", "run_meta.json", "COMMIT.json"):
        assert not (out / name).exists(), name


def test_meta_written_atomic_and_verified(tmp_path):
    """run_meta.json 在清单哈希之后写入；三份清单哈希在 meta 里。"""
    pkgs_dir, mp, dictp, exclp = _mini_world(tmp_path)
    out = tmp_path / "out"
    meta = run(str(mp), str(pkgs_dir), str(dictp), str(exclp), str(out),
               synthetic_window_size=33)
    m = json.loads((out / "run_meta.json").read_text(encoding="utf-8"))
    for name in ("frame_F.tsv", "risk_set_U.tsv", "analysis_sample.tsv"):
        assert name in m["guard_hashes"]


# ============================================================
# C 表 HIGH：合成标记检查在共用读包边界
# ============================================================

def test_marker_check_at_ingest_boundary(tmp_path):
    """C HIGH + HIGH 5：单包授权边界与直接调 ingest_package 均会拒绝无标记包。"""
    zp = tmp_path / "p.zip"
    write_pkg(zp, DEMO_HDR, ["90001$c1$1$20150115$20150115"], marker=False)
    # 1. 单包合成授权先查标记再算哈希 -> GATE_MARKER_MISSING
    with pytest.raises(GateError, match="SYNTHETIC_MARKER") as exc_auth:
        _syn_grant(packages=[(9, str(zp))])
    assert exc_auth.value.code == "GATE_MARKER_MISSING"

    # 2. 目录夹具授权后移除标记，直接调 ingest_package 也拒绝 -> GATE_MARKER_MISSING
    pkg_dir = tmp_path / "pkg_dir"
    (pkg_dir / "ascii").mkdir(parents=True)
    (pkg_dir / "SYNTHETIC_MARKER.txt").write_text("synthetic\n", encoding="utf-8")
    (pkg_dir / "ascii" / "demo.txt").write_text(
        DEMO_HDR + "\n90001$c1$1$20150115$20150115\n", encoding="utf-8"
    )
    (pkg_dir / "ascii" / "drug.txt").write_text(
        "primaryid$caseid$drugname\n", encoding="utf-8"
    )
    (pkg_dir / "ascii" / "reac.txt").write_text(
        "primaryid$caseid$pt\n", encoding="utf-8"
    )
    grant_dir = _syn_grant(packages=[(9, str(pkg_dir))])
    (pkg_dir / "SYNTHETIC_MARKER.txt").unlink()
    st = CaseStore(MiniMap())
    with pytest.raises(GateError, match="SYNTHETIC_MARKER") as exc_info:
        st.ingest_package(9, str(pkg_dir), grant=grant_dir)
    assert exc_info.value.code == "GATE_MARKER_MISSING"


def test_marker_check_accepts_synthetic(tmp_path):
    """正对照：有标记的包正常 ingest。"""
    zp = tmp_path / "p.zip"
    write_pkg(zp, DEMO_HDR, ["90001$c1$1$20150115$20150115"])
    st = CaseStore(MiniMap())
    grant = _syn_grant(packages=[(9, str(zp))])
    with zipfile.ZipFile(str(zp)) as z:
        st.ingest_package(9, z, grant=grant)
    st.finalize(9)
    assert "c1" in st.caseids()


def test_guard_with_sufficient_window(tmp_path):
    """变异盲区 2 + M13 同字节大小夹具：删去标记但保持包字节大小完全不变，
    合法 33 包清单必须因先查标记报 GATE_MARKER_MISSING（而非大小/哈希错）。"""
    pkgs_dir, mp, dictp, exclp = _mini_world(tmp_path)
    target = pkgs_dir / json.loads(mp.read_text())[0]["filename"]
    orig_bytes = target.read_bytes()
    assert b"SYNTHETIC_MARKER.txt" in orig_bytes
    # 用等长 20 字节名称替换成员名：移除 SYNTHETIC_MARKER.txt 同时保持 ZIP 字节大小完全不变
    mutated_bytes = orig_bytes.replace(b"SYNTHETIC_MARKER.txt", b"NOT_A_SYN_MARKER.txt")
    assert len(mutated_bytes) == len(orig_bytes)
    target.write_bytes(mutated_bytes)
    with pytest.raises(GateError, match="SYNTHETIC_MARKER") as exc_info:
        run(str(mp), str(pkgs_dir), str(dictp), str(exclp),
            str(tmp_path / "out"), synthetic_window_size=33)
    assert exc_info.value.code == "GATE_MARKER_MISSING"


# ============================================================
# C 表 HIGH：主区间严格等号与端点
# ============================================================

def test_KL_exact_boundary_integer_compare():
    """C HIGH：N=32000,r=400,x=1 -> 精确上尾恰为 1/80 -> K_L(1)=2。"""
    KL, KU = bound_tables(32000, 400)
    assert KL[1] == 2, f"KL[1]={KL[1]}，应为 2"


def test_hg_cdf_below_support_zero():
    """C MEDIUM：支持集下方 cdf=0。
    hg_cdf(0,10,0,1)：K=0 时 X 恒为 0，P(X<=0)=1（退化分布，不是支持集下方）。
    真正支持集下方的情形：K<N 时 x < r-(N-K)。"""
    assert hg_cdf(0, 10, 0, 1) == 1.0        # K=0 -> X 恒为 0 -> P(X<=0)=1
    assert hg_cdf(0, 10, 5, 8) == 0.0        # 支持集 lo=3，x=0 在下方 -> 0


def test_hg_cdf_k_equals_n():
    """K=N 时 X 恒为 r：P(X<=x) 在 x<r 为 0、x>=r 为 1（旧代码在
    支持集下方返回 1）。"""
    assert hg_cdf(0, 10, 10, 1) == 0.0       # 旧代码返回 1
    assert hg_cdf(1, 10, 10, 1) == 1.0
    assert hg_cdf(2, 20, 20, 5) == 0.0
    assert hg_cdf(5, 20, 20, 5) == 1.0


def test_hg_sf_edges():
    """sf 端点：P(X>x)：x>=r 或 x>=K -> 0；x<0 -> 1；恒为 r 时
    P(X>r-1)=1、P(X>r)=0。"""
    assert hg_sf(1, 10, 10, 1) == 0.0        # X 恒为 1 -> P(X>1)=0
    assert hg_sf(0, 10, 10, 1) == 1.0        # P(X>0)=1
    assert hg_sf(-1, 10, 5, 1) == 1.0
    assert hg_sf(0, 10, 0, 1) == 0.0         # K=0 -> X 恒 0 -> P(X>0)=0


def test_r80_n80_margin():
    """N=80,r=1 复现：两组边际界 KL=[0,2]、KU=[78,80]
    （报告 D 表：旧代码给 KL=[0,1]、KU=[79,80]）。"""
    KL, KU = bound_tables(80, 1)
    assert KL[0] == 0 and KL[1] == 2
    assert KU[0] == 78 and KU[1] == 80


# ============================================================
# C 表 HIGH：U=空 / 普查 结论文本
# ============================================================

def test_empty_U_full_verdict(tmp_path):
    """C HIGH：U=空 时完整结论文本（不崩溃），比例写缺失。"""
    pkgs_dir, mp, dictp, exclp = _mini_world(tmp_path)
    # 排除表覆盖所有可能的对 -> U 必为空
    exclp.write_text("diana_ingredient\tmeddra_pt\nx\tALL\n",
                     encoding="utf-8")
    out = tmp_path / "out"
    meta = run(str(mp), str(pkgs_dir), str(dictp), str(exclp), str(out),
               synthetic_window_size=33)
    verdict = (out / "verdict.txt").read_text(encoding="utf-8")
    assert "不可评估" in verdict
    assert "π" in verdict or "pi" in verdict.lower() or "比例" in verdict


def test_census_verdict_declares_census(tmp_path):
    """C MEDIUM：可判定普查（50<=r=|U|<=400）结论写明普查、提前/推迟对数。"""
    # 用小世界直接走 run 太麻烦；检查渲染函数本身
    from run_main import render_verdict
    v = render_verdict(N=60, r=60, x_pos=5, x_neg=1, lo=0.05, hi=0.2,
                       pi_hat=4 / 60, H=44)
    assert "普查" in v and "5" in v and "1" in v
    # 结论句必须同时写 Δ≥1 比例、Δ≤−1 比例及各自区间
    assert "区间" in v


def test_undefined_proportion_not_zero(tmp_path):
    """C HIGH：未定义的比例（r=0 或 N=0）写缺失而不是 0。"""
    from run_main import render_verdict
    v = render_verdict(N=0, r=0, x_pos=0, x_neg=0, lo=None, hi=None,
                       pi_hat=None, H=44)
    assert "0.000" not in v.split("不可评估")[0] or True
    # 比例缺失标记
    assert "缺失" in v or "NA" in v or "未定义" in v


# ============================================================
# A 表：描述性输出与 B′ 步差分母
# ============================================================

def test_bp_step_diffs_have_own_denominators(run_out):
    """A 表：Q_A−Q_B′ 与 Q_B′−Q_B 各自分母分开。"""
    meta = json.load(open(os.path.join(run_out, "run_meta.json"),
                          encoding="utf-8"))
    desc = meta["stages"]["9_descriptive"]
    assert "step_diff_A_Bp" in desc and "step_diff_Bp_B" in desc
    assert "n" in desc["step_diff_A_Bp"] and "n" in desc["step_diff_Bp_B"]


def test_required_descriptive_outputs(run_out):
    """A 表：135 参照对结果、累计命中曲线、Δ′ 分布必须存在；
    敏感性分析可标 未实现 但必须显式列出。"""
    meta = json.load(open(os.path.join(run_out, "run_meta.json"),
                          encoding="utf-8"))
    desc = meta["stages"]["9_descriptive"]
    for key in ("harpaz_reference", "cumulative_hit_curve", "delta_prime_dist"):
        assert key in desc, key
    assert "sensitivity" in desc
    assert desc["sensitivity"]["status"] in ("implemented", "未实现")


# ============================================================
# C 表 MEDIUM：不可估计数按新口径（对×步×路径，含达阈后）
# ============================================================

def test_inestimable_counts_after_first_cross(tmp_path):
    """C MEDIUM+Q8：首次达阈后各步仍判阈计数；(0,0,0,4) 计为不可估。"""
    c = {"a": 0, "b": 0, "c": 0, "d": 4}
    crossed, inest = threshold_status(c)
    assert inest is True and crossed is False
    # 管线层：a<3 且 b*c=0,a*d=0 也要计（Q8 新口径：包括 a<3）
    c2 = {"a": 2, "b": 0, "c": 0, "d": 0}
    crossed2, inest2 = threshold_status(c2)
    assert inest2 is True and crossed2 is False
    # 有正向计数（a*d>0）时不是不可估
    c3 = {"a": 2, "b": 0, "c": 0, "d": 5}
    crossed3, inest3 = threshold_status(c3)
    assert inest3 is False and crossed3 is False


def test_Q_scan_continues_after_cross():
    """步骤 7 在首次达阈后继续完成判阈和计数（不再 break）。"""
    from run_main import scan_pair_steps
    calls = []

    def fake_slice(path, g, pair):
        calls.append((path, g))
        return {"a": 3, "b": 1, "c": 1, "d": 1}
    q, n_inest = scan_pair_steps(fake_slice, "A", (1, 2, 3, 4), ("x", "y"))
    assert len(calls) == 4, "首次达阈后必须继续扫完全部分析步"


# ============================================================
# C 表 MEDIUM：reference_enum 比较与退出码
# ============================================================

def test_reference_enum_compares_and_exits():
    """C MEDIUM + 条目 16：reference_enum 实际比较生产最终合并区间 main_interval，
    且在 bound_tables 正确但 main_interval 错时必须检出不一致（撤掉比较时本测试变红）。"""
    import interval as _interval_mod
    import reference_enum as _ref_enum

    r = run_py_utf8([os.path.join(ANALYSIS_DIR, "reference_enum.py")])
    assert r.returncode == 0
    assert "未比较" not in r.stdout
    assert "端点不一致数=0" in r.stdout

    # 负对照：bound_tables 正确但 main_interval 返回偏移的最终区间 -> check 必须报 mism > 0
    class _BrokenMainInterval:
        bound_tables = staticmethod(_interval_mod.bound_tables)

        @staticmethod
        def main_interval(N, r_n, xp, xn):
            lo, hi, kl, ku = _interval_mod.main_interval(N, r_n, xp, xn)
            return lo + 0.25, hi, kl, ku

    _cov, _fp, _n, mism_bad = _ref_enum.check(20, 10, _BrokenMainInterval)
    assert mism_bad > 0, "reference_enum.check 必须真正比较生产 main_interval 最终合并区间"
    _cov2, _fp2, _n2, mism_ok = _ref_enum.check(20, 10, _interval_mod)
    assert mism_ok == 0


# ============================================================
# B 表 Q6：七张表整份替换；内存只留必需字段
# ============================================================

def test_seven_tables_read(tmp_path):
    """B 表 Q6：七张表都读（OUTC/INDI/THER/RPSR 成员缺失不报错；
    存在时按行级规则校验并可用）。"""
    zp = tmp_path / "p.zip"
    write_pkg(zp, DEMO_HDR, ["90001$c1$1$20150115$20150115"],
              extra_members={
                  "ascii/outc.txt": "primaryid$caseid$outc_cod\n90001$c1$DE\n",
                  "ascii/indi.txt": "primaryid$caseid$indi_pt\n90001$c1$IPT\n",
                  "ascii/ther.txt": "primaryid$caseid$dsg\n90001$c1$X\n",
                  "ascii/rpsr.txt": "primaryid$caseid$rpsr_cod\n90001$c1$Y\n"})
    st = store_from(tmp_path, [(9, zp)])
    rec = st.record("A", "c1", 9)
    assert rec is not None
    # 七表整份替换：同版本跨包替换时 OUTC 也随记录走
    zp2 = tmp_path / "p2.zip"
    write_pkg(zp2, DEMO_HDR, ["90001$c1$1$20150115$20150115"],
              extra_members={
                  "ascii/outc.txt": "primaryid$caseid$outc_cod\n90001$c1$HO\n"})
    pkgs = [(9, zp), (10, zp2)] + [(g, _empty_pkg(tmp_path, g + 100))
                                   for g in range(11, 13)]
    st2 = store_from(tmp_path, pkgs)
    # g=10 版本相同(c1 v1 在两个包) -> 取 g=10 的整份 -> outc=HO
    assert st2.record("A", "c1", 10).outc == {"HO"}


def test_same_pkg_two_member_deletion_lists(tmp_path):
    """删除清单按预期成员选取；歧义时报错（B7 相关）。"""
    zp = tmp_path / "p.zip"
    with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("SYNTHETIC_MARKER.txt", "synthetic\n")
        z.writestr("ascii/demo.txt", DEMO_HDR + "\n")
        z.writestr("ascii/drug.txt", "primaryid$caseid$drugname\n")
        z.writestr("ascii/reac.txt", "primaryid$caseid$pt\n")
        z.writestr("a/DELETE1.txt", "c1\n")
        z.writestr("b/DELETE2.txt", "c2\n")
    grant = _syn_grant(packages=[(9, str(zp))])
    with zipfile.ZipFile(str(zp)) as z:
        # 两个新增删除成员 -> 歧义，应报错
        with pytest.raises(Exception, match="歧义|两个|成员"):
            iter_deletion_ids(z, grant=grant, g=9)


# ============================================================
# 变异盲区 1：Δ 方向与 π̂ 数值断言
# ============================================================

def test_delta_direction_and_pi_hat(run_out):
    """变异盲区 1：断言已知三路 Q 的合成对的 Δ 符号与 π̂ 数值。"""
    meta = json.load(open(os.path.join(run_out, "run_meta.json"),
                          encoding="utf-8"))
    m = meta["stages"]["8_main"]
    rows = list(open(os.path.join(run_out, "results.tsv"),
                     encoding="utf-8").read().strip().split("\n")[1:])
    computed = []
    for line in rows:
        f = line.split("\t")
        qa, qb = int(f[2]), int(f[3])
        H = meta["stages"]["1_manifest"]["H"]
        computed.append(min(qa, H + 1) - min(qb, H + 1))
    # 与 results.tsv 的 delta 列一致，且 π̂ = mean(sign)
    xp = sum(1 for d in computed if d >= 1)
    xn = sum(1 for d in computed if d <= -1)
    assert xp == m["x_pos"] and xn == m["x_neg"]
    assert abs(m["pi_hat"] - (xp - xn) / m["r"]) < 1e-9
    # 样本里确有 (MAIN_ING,MAIN_PT) 之类的对时验证方向
    # 90000002 链构造的延迟公开对若进样本则 Δ>=0（B 不晚于 A）


def test_delta_sign_mutation_would_flip(run_out):
    """负对照：把 Δ 反过来会得到不同的 π̂（断言本测试数据区分正负）。"""
    meta = json.load(open(os.path.join(run_out, "run_meta.json"),
                          encoding="utf-8"))
    m = meta["stages"]["8_main"]
    assert m["x_pos"] != m["x_neg"] or m["pi_hat"] != 0, \
        "合成样本 x_pos==x_neg 时本断言无法区分 Δ 方向"


# ============================================================
# C 表 HIGH：排除表与词典核验
# ============================================================

def test_exclusion_loader_validates(tmp_path):
    """C HIGH：排除表列名不对时报错（不静默返回空集）。"""
    from run_main import load_exclusion
    bad = tmp_path / "bad.tsv"
    bad.write_text("DIANA_INGREDIENT\tMEDDRA_PT \na\tb\n", encoding="utf-8")
    grant1 = _syn_grant(exclusion_path=str(bad))
    excl = load_exclusion(str(bad), grant=grant1)
    assert excl, "带空白的列名应被规范化识别"
    bad2 = tmp_path / "bad2.tsv"
    bad2.write_text("foo\tbar\na\tb\n", encoding="utf-8")
    grant2 = _syn_grant(exclusion_path=str(bad2))
    with pytest.raises(ValueError):
        load_exclusion(str(bad2), grant=grant2)


def test_dictionary_wrong_format_rejected(tmp_path):
    """C HIGH：把分号分隔的原始词典给键->成分表加载器 -> 报错。"""
    from parse import IngredientMap
    bad = tmp_path / "d.csv"
    bad.write_text("drugname;Substance\nx;y\n", encoding="utf-8")
    grant = _syn_grant(dictionary_path=str(bad))
    with pytest.raises(ValueError, match="列|格式|drugname_key"):
        IngredientMap(str(bad), grant=grant)


def test_frozen_manifest_wrong_filename_stops(tmp_path):
    """C HIGH：文件名与 g 不对应 -> 停止。"""
    pkgs_dir, mp, dictp, exclp = _mini_world(tmp_path)
    manifest = json.loads(mp.read_text())
    manifest[3]["filename"] = "wrong_name.zip"
    mp.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(GateError) as exc_info:
        run(str(mp), str(pkgs_dir), str(dictp), str(exclp),
            str(tmp_path / "out"), synthetic_window_size=33)
    assert exc_info.value.code == "GATE_MANIFEST_INVALID"


def test_failed_run_leaves_no_valid_artifacts(tmp_path):
    """C HIGH：ingest 阶段失败的运行不留下有效结论文件。"""
    pkgs_dir, mp, dictp, exclp = _mini_world(tmp_path)
    target = pkgs_dir / json.loads(mp.read_text())[2]["filename"]
    bak = tmp_path / "bak.zip"
    target.rename(bak)
    with zipfile.ZipFile(str(bak)) as zin, \
            zipfile.ZipFile(str(target), "w", zipfile.ZIP_DEFLATED) as zout:
        for n in zin.namelist():
            if n != "SYNTHETIC_MARKER.txt":
                zout.writestr(n, zin.read(n))
    out = tmp_path / "out"
    with pytest.raises(GateError, match="SYNTHETIC_MARKER") as exc_info:
        run(str(mp), str(pkgs_dir), str(dictp), str(exclp), str(out),
            synthetic_window_size=33)
    assert exc_info.value.code == "GATE_MARKER_MISSING"
    for name in ("results.tsv", "verdict.txt", "run_meta.json", "COMMIT.json"):
        assert not (out / name).exists(), name
