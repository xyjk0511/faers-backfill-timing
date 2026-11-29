"""纯合成临时目录信任根构造工具（仅用于测试同一份正式判定代码）。

按 COMMON_RULES.md 第 2 条与 GATE_CONTRACT.md 第七节：
- 不接触任何真实数据和生产输出目录；
- 在 tmp_path 下构造完整的纯合成 56 包（无 SYNTHETIC_MARKER）、合成词典、
  合成排除表、合成冻结 PACKAGES_frozen.tsv、合成冻结角色清单、合成 PREREG.md、
  prereg_seal.json、验收记录、release.json 和外部根摘要，
  使测试可以对同一份 gate.authorize / run_main.run 做“缺一件就拒绝、
  齐全才放行”的真实端到端检验。
"""
import json
import os
import zipfile

import spec
from gate import (
    PROJECT_ID,
    collect_code_files,
    compute_nodeid_ast_sha256,
    current_environment,
    sha256_bytes,
    sha256_file,
)

DEMO_HDR = "primaryid$caseid$caseversion$init_fda_dt$fda_dt"
DRUG_HDR = "primaryid$caseid$drug_seq$role_cod$drugname$prod_ai"
REAC_HDR = "primaryid$caseid$pt$drug_rec_act"


def write_min_zip(path, *, demo_rows=(), drug_rows=(), reac_rows=(),
                  deleted=(), marker_text="synthetic faers test\n",
                  include_del_member=False, extra_members=None):
    """写一个最小 zip 包。marker_text=None 时不写 SYNTHETIC_MARKER.txt。"""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        if marker_text is not None:
            z.writestr("SYNTHETIC_MARKER.txt", marker_text)
        z.writestr("ascii/demo.txt", DEMO_HDR + "\n" +
                   "\n".join(demo_rows) + ("\n" if demo_rows else ""))
        z.writestr("ascii/drug.txt", DRUG_HDR + "\n" +
                   "\n".join(drug_rows) + ("\n" if drug_rows else ""))
        z.writestr("ascii/reac.txt", REAC_HDR + "\n" +
                   "\n".join(reac_rows) + ("\n" if reac_rows else ""))
        if deleted or include_del_member:
            body = "caseid\n" + "\n".join(deleted) + ("\n" if deleted else "")
            z.writestr("deleted/DELETE.txt", body)
        if extra_members:
            for k, v in extra_members.items():
                z.writestr(k, v)


def build_synthetic_real_trust_root(tmp_path, *, code_root=None,
                                    approved_stages=None,
                                    incomplete_items=None,
                                    pending_author_decisions=None,
                                    required_nodeids=None):
    """在 tmp_path 下建造一整套自洽的合成“真实模式”信任根与 56 个纯合成包。

    返回的 dict 可直接作为 run_main.run(..., real_ok=True, **env["run_kwargs"])
    或 gate.authorize(mode="real", **env["auth_kwargs"]) 的输入，用于正向控制
    及单点破坏拒绝测试（G2–G10、G15、G16 等）。
    """
    from gate import ANALYSIS_DIR
    code_root = os.path.abspath(code_root or ANALYSIS_DIR)
    pkgs_dir = tmp_path / "real_pkgs"
    pkgs_dir.mkdir(parents=True, exist_ok=True)
    trust_dir = tmp_path / "external_trust"
    trust_dir.mkdir(parents=True, exist_ok=True)
    ctrl_dir = tmp_path / "ctrl"
    ctrl_dir.mkdir(parents=True, exist_ok=True)

    # 1. 构造 56 个纯合成包（无 SYNTHETIC_MARKER，g>=26 带合法删除清单成员，纯数字 caseid）
    pkg_entries = []
    tsv_lines = ["g\tquarter\tfilename\tsize_bytes\tsha256"]
    for g in range(1, spec.FROZEN_G_LOCK + 1):
        y, q = spec.quarter_of(g)
        fn = f"faers_ascii_{y}q{q}.zip"
        fp = pkgs_dir / fn
        demo_rows = [f"900{g:04d}1$100{g:04d}1$1${y}{q*3-1:02d}15${y}{q*3-1:02d}15"]
        drug_rows = [f"900{g:04d}1$100{g:04d}1$1$PS$syn drug 001$"]
        reac_rows = [f"900{g:04d}1$100{g:04d}1$SYN-PT-001$"]
        if g == 9:
            # 额外构造 3 例支持，使 (syn-ing-001, SYN-PT-001) 进入 F 和 U
            for k in range(2, 5):
                demo_rows.append(f"900090{k}$100090{k}$1$20141115$20141115")
                drug_rows.append(f"900090{k}$100090{k}$1$PS$syn drug 001$")
                reac_rows.append(f"900090{k}$100090{k}$SYN-PT-001$")
        write_min_zip(
            fp,
            demo_rows=demo_rows,
            drug_rows=drug_rows,
            reac_rows=reac_rows,
            marker_text=None,
            include_del_member=(g >= spec.DELETION_LIST_FIRST_G),
        )
        sz = os.path.getsize(fp)
        sha = sha256_file(str(fp))
        pkg_entries.append({
            "g": g, "year": y, "quarter": q,
            "filename": fn, "size_bytes": sz, "sha256": sha,
        })
        tsv_lines.append(f"{g}\t{y}Q{q}\t{fn}\t{sz}\t{sha}")

    frozen_tsv = ctrl_dir / "PACKAGES_frozen.tsv"
    frozen_tsv.write_text("\n".join(tsv_lines) + "\n", encoding="utf-8")

    # 2. 合成词典与排除表
    dict_path = ctrl_dir / "diana_key_to_ingredients.tsv"
    dict_path.write_text(
        "drugname_key\tingredients\tn_ingredients\tn_records\n"
        "syn drug 001\tsyn-ing-001\t1\t1\n",
        encoding="utf-8",
    )
    excl_path = ctrl_dir / "harpaz_exclusion_pairs.tsv"
    excl_path.write_text(
        "diana_ingredient\tmeddra_pt\n"
        "syn-ing-excl\tSYN-PT-EXCL\n",
        encoding="utf-8",
    )

    # 3. 角色区分的冻结输入清单
    input_manifest_obj = {
        "schema_version": 2,
        "packages": pkg_entries,
        "dictionary": {
            "filename": dict_path.name,
            "size_bytes": os.path.getsize(dict_path),
            "sha256": sha256_file(str(dict_path)),
        },
        "exclusion": {
            "filename": excl_path.name,
            "size_bytes": os.path.getsize(excl_path),
            "sha256": sha256_file(str(excl_path)),
        },
    }
    manifest_path = ctrl_dir / "input_manifest.json"
    manifest_path.write_text(
        json.dumps(input_manifest_obj, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    # 4. 合成预注册正文与封存文件
    prereg_path = ctrl_dir / "PREREG.md"
    prereg_path.write_text("# Synthetic Preregistration for Gate Tests\n", encoding="utf-8")
    seal_obj = {
        "schema_version": 1,
        "project": PROJECT_ID,
        "prereg_sha256": sha256_file(str(prereg_path)),
    }
    seal_path = ctrl_dir / "prereg_seal.json"
    seal_path.write_text(
        json.dumps(seal_obj, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    # 5. 外部必需测试清单（含测试函数源码 AST 摘要）与自洽验收记录
    req_nodeids = list(required_nodeids or [
        "analysis/tests/test_chains.py::test_no_revision_identical",
        "analysis/tests/test_mechanics.py::test_g_h_formula",
    ])
    req_ast_map = {
        nid: compute_nodeid_ast_sha256(code_root, nid) for nid in req_nodeids
    }
    req_tests_path = trust_dir / "required_tests.txt"
    req_tests_path.write_text(
        "\n".join(f"{nid}\t{req_ast_map[nid]}" for nid in req_nodeids) + "\n",
        encoding="utf-8",
    )
    req_sha = sha256_file(str(req_tests_path))

    code_files = collect_code_files(code_root)
    acc_obj = {
        "schema_version": 2,
        "project": PROJECT_ID,
        "runner": "pytest",
        "fallback_used": False,
        "passed": True,
        "returncode": 0,
        "collected_count": len(req_nodeids),
        "passed_count": len(req_nodeids),
        "failed_count": 0,
        "skipped_count": 0,
        "xfailed_count": 0,
        "deselected_count": 0,
        "required_tests_sha256": req_sha,
        "required_nodeids": sorted(req_nodeids),
        "executed_nodeids": sorted(req_nodeids),
        "executed_nodeids_ast_sha256": req_ast_map,
        "code_files": code_files,
        "environment": current_environment(),
        "command": ["python", "-I", "-X", "utf8", "-m", "pytest"],
        "log_sha256": sha256_bytes(b"synthetic acceptance log\n"),
    }
    acc_path = ctrl_dir / "acceptance.json"
    acc_path.write_text(
        json.dumps(acc_obj, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    # 6. release.json 与外部根摘要
    release_obj = {
        "schema_version": 2,
        "project": PROJECT_ID,
        "prereg_seal_sha256": sha256_file(str(seal_path)),
        "acceptance_sha256": sha256_file(str(acc_path)),
        "frozen_input_manifest_sha256": sha256_file(str(manifest_path)),
        "frozen_packages_tsv_sha256": sha256_file(str(frozen_tsv)),
        "approved_stages": list(approved_stages or [
            "ingest", "frame", "risk_set", "sample", "estimate",
            "descriptive", "sensitivity", "timing", "full",
        ]),
        "incomplete_items": list(incomplete_items or []),
        "pending_author_decisions": list(pending_author_decisions or []),
    }
    release_path = ctrl_dir / "release.json"
    release_path.write_text(
        json.dumps(release_obj, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    root_digest_path = trust_dir / "root_digest.sha256"
    root_digest_path.write_text(sha256_file(str(release_path)) + "\n", encoding="utf-8")

    trust_kwargs = {
        "root_digest_path": str(root_digest_path),
        "release_path": str(release_path),
        "prereg_seal_path": str(seal_path),
        "prereg_path": str(prereg_path),
        "acceptance_path": str(acc_path),
        "required_tests_path": str(req_tests_path),
        "frozen_packages_tsv_path": str(frozen_tsv),
        "code_root": code_root,
    }
    return {
        "pkgs_dir": pkgs_dir,
        "manifest_path": manifest_path,
        "dict_path": dict_path,
        "excl_path": excl_path,
        "frozen_tsv": frozen_tsv,
        "prereg_path": prereg_path,
        "seal_path": seal_path,
        "acc_path": acc_path,
        "req_tests_path": req_tests_path,
        "release_path": release_path,
        "root_digest_path": root_digest_path,
        "code_root": code_root,
        "trust_kwargs": trust_kwargs,
    }
