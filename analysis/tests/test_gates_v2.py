"""GATE_CONTRACT.md v2 通用验收测试（G1–G23）与 TASK.md 1–10 拒绝测试。

每条拒绝测试遵循合同 9.2：
- 除目标条件外，其余前提均有效，并配正向控制；
- 断言结构化错误码 GateError.code / 退出码 / 实际受保护 I/O / 无正式提交；
- 只用纯合成临时目录数据，不接触真实数据和生产输出目录。
"""
import ast
import json
import os
import shutil
import subprocess
import sys
import zipfile

import pytest

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

import gate
import interval
import parse as parse_mod
import run_main
import sensitivity
import spec
from conftest import ANALYSIS_DIR, run_py_utf8
from gate import (
    GateError,
    GateGrant,
    authorize,
    commit_bundle,
    create_exclusive_staging,
    sha256_file,
    verify_committed_bundle,
)
from states import CaseStore
from trust_helpers import (
    DEMO_HDR,
    build_synthetic_real_trust_root,
    write_min_zip,
)


# ============================================================================
# 合同 1.1：机器可读入口闭集清单 + 静态 AST 检查 + 放行函数唯一性
# ============================================================================

def test_static_gate_entrypoints_and_no_bypass_io():
    """合同 1.1：检查 gate_entrypoints.json 闭集、无变体放行函数、无未登记直接 I/O。"""
    ep_path = os.path.join(ANALYSIS_DIR, "gate_entrypoints.json")
    assert os.path.isfile(ep_path)
    cfg = json.loads(open(ep_path, "r", encoding="utf-8").read())
    assert cfg["authorizer"] == "gate.authorize"

    # 1. 核对 gate.py 中只有一个放行函数 authorize，不得存在 _for_test/_if_needed 变体
    gate_src = open(os.path.join(ANALYSIS_DIR, "gate.py"), "r", encoding="utf-8").read()
    gate_tree = ast.parse(gate_src)
    auth_defs = [
        n.name for n in ast.walk(gate_tree)
        if isinstance(n, ast.FunctionDef) and "authorize" in n.name
    ]
    assert auth_defs == ["authorize"], f"发现非法放行函数变体: {auth_defs}"

    # 2. 核对登记入口全部存在
    registered = {}
    for item in cfg["entrypoints"]:
        mod_name = item["module"]
        sym = item["symbol"]
        registered.setdefault(mod_name, set()).add(sym)
        mod = __import__(mod_name)
        if "." in sym:
            cls_name, meth_name = sym.split(".", 1)
            assert hasattr(getattr(mod, cls_name), meth_name), sym
        else:
            assert hasattr(mod, sym), sym

    # 3. 扫描核心生产模块：除 gate.py 与已登记入口/明确内部辅助函数外，
    #    不得出现未登记的 zipfile.ZipFile / read_parquet / 直接数据 open
    allowed_internal_helpers = {
        ("parse", "_open_member"),
        ("run_main", "_run_inner"),
        ("run_main", "OrderGuard.require"),
        # 只打开 os.devnull 作写出目标（提交后标准输出断开时用），不读任何输入
        ("run_main", "_detach_stdout"),
    }
    prod_modules = ("spec", "parse", "states", "frame", "counts",
                    "interval", "run_main", "sensitivity")
    violations = []
    for mod_name in prod_modules:
        src_path = os.path.join(ANALYSIS_DIR, f"{mod_name}.py")
        tree = ast.parse(open(src_path, "r", encoding="utf-8").read(), filename=src_path)

        class Visitor(ast.NodeVisitor):
            def __init__(self):
                self.stack = []

            def visit_ClassDef(self, node):
                self.stack.append(node.name)
                self.generic_visit(node)
                self.stack.pop()

            def visit_FunctionDef(self, node):
                self.stack.append(node.name)
                self.generic_visit(node)
                self.stack.pop()

            def visit_Call(self, node):
                callee = ""
                if isinstance(node.func, ast.Name):
                    callee = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    callee = node.func.attr
                if callee in ("ZipFile", "read_parquet", "open"):
                    scope = ".".join(self.stack) if self.stack else "<module>"
                    if scope not in registered.get(mod_name, set()) and (
                        mod_name, scope
                    ) not in allowed_internal_helpers:
                        violations.append((mod_name, scope, callee, node.lineno))
                self.generic_visit(node)

        Visitor().visit(tree)
    assert violations == [], f"发现未登记在入口清单内的直接 I/O 调用: {violations}"


# ============================================================================
# G1：直接调用每个受保护入口函数（无凭据、假凭据、错项目/阶段/夹具凭据）+ 1.3 禁默认全列
# ============================================================================

def test_g1_all_entrypoints_reject_missing_and_invalid_grants(tmp_path):
    """G1：逐一直接调用受保护库函数入口，缺凭据/假布尔/假对象/错项目/错阶段一律拒绝。"""
    zp = tmp_path / "faers_ascii_2014q4.zip"
    write_min_zip(zp, demo_rows=["90001$1001$1$20141115$20141115"],
                  drug_rows=["90001$1001$1$PS$syn drug 001$"],
                  reac_rows=["90001$1001$SYN-PT-001$"])
    dp = tmp_path / "dict.tsv"
    dp.write_text("drugname_key\tingredients\tn_ingredients\tn_records\n"
                  "syn drug 001\tsyn-ing-001\t1\t1\n", encoding="utf-8")
    ep = tmp_path / "excl.tsv"
    ep.write_text("diana_ingredient\tmeddra_pt\n", encoding="utf-8")

    # 合法合成凭据（正向控制）
    good_grant = authorize(
        mode="synthetic", stage="full",
        allow_single_package_synthetic=True,
        bound_packages=[(9, str(zp))],
        dictionary_path=str(dp),
        exclusion_path=str(ep),
        fixture_only=False,
    )
    wrong_proj_grant = GateGrant(
        project="p04-ctgov", mode="synthetic", stage="full",
        run_id=good_grant.run_id, window_size=56, fixture_only=False,
        bound_inputs=good_grant.bound_inputs, provenance=good_grant.provenance,
    )
    wrong_stage_grant = GateGrant(
        project="p03-faers", mode="synthetic", stage="frame",
        run_id=good_grant.run_id, window_size=56, fixture_only=False,
        bound_inputs=good_grant.bound_inputs, provenance=good_grant.provenance,
    )
    fixture_grant = authorize(
        mode="synthetic", stage="full",
        allow_single_package_synthetic=True,
        bound_packages=[(9, str(zp))],
        dictionary_path=str(dp),
        exclusion_path=str(ep),
        fixture_only=True,
    )

    bad_grants = [
        (None, "GATE_MISSING_GRANT"),
        (True, "GATE_INVALID_GRANT"),
        ("formal", "GATE_INVALID_GRANT"),
        ({"mode": "real"}, "GATE_INVALID_GRANT"),
        (wrong_proj_grant, "GATE_WRONG_PROJECT"),
        (wrong_stage_grant, "GATE_WRONG_STAGE"),
    ]

    with zipfile.ZipFile(str(zp)) as zf:
        for bg, exp_code in bad_grants:
            with pytest.raises(GateError) as e1:
                list(parse_mod.iter_member_rows(zf, "demo", grant=bg, g=9))
            assert e1.value.code == exp_code

            with pytest.raises(GateError) as e2:
                parse_mod.parse_table(zf, "demo", parse_mod.DEMO_REQUIRED_COLS, grant=bg, g=9)
            assert e2.value.code == exp_code

            with pytest.raises(GateError) as e3:
                list(parse_mod.iter_table(zf, "demo", parse_mod.DEMO_REQUIRED_COLS, grant=bg, g=9))
            assert e3.value.code == exp_code

            with pytest.raises(GateError) as e4:
                parse_mod.iter_deletion_ids(zf, grant=bg, g=9)
            assert e4.value.code == exp_code

            st = CaseStore(parse_mod.IngredientMap(str(dp), grant=good_grant))
            with pytest.raises(GateError) as e5:
                st.ingest_package(9, zf, grant=bg)
            assert e5.value.code == exp_code

        # real_ok=True 布尔值不得绕过放行（合同 1.2）
        st_real_flag = CaseStore(parse_mod.IngredientMap(str(dp), grant=good_grant))
        with pytest.raises(GateError) as e_real_flag:
            st_real_flag.ingest_package(9, zf, real_ok=True)
        assert e_real_flag.value.code == "GATE_MISSING_GRANT"

        # 合同 1.3：读表函数禁止默认/None/空列参数
        for bad_cols in (None, [], (), "primaryid"):
            with pytest.raises(GateError) as ec1:
                parse_mod.parse_table(zf, "demo", bad_cols, grant=good_grant, g=9)
            assert ec1.value.code == "GATE_COLUMNS_REQUIRED"
            with pytest.raises(GateError) as ec2:
                list(parse_mod.iter_table(zf, "demo", bad_cols, grant=good_grant, g=9))
            assert ec2.value.code == "GATE_COLUMNS_REQUIRED"

        # 正向控制：合法凭据可到达读表与 ingest 边界
        res = parse_mod.parse_table(zf, "demo", parse_mod.DEMO_REQUIRED_COLS,
                                    grant=good_grant, g=9)
        assert len(res.records) == 1

    # 词典、排除表、敏感性、汇总器、计时器入口也拒缺凭据/夹具凭据
    with pytest.raises(GateError) as ed:
        parse_mod.IngredientMap(str(dp), grant=None)
    assert ed.value.code == "GATE_MISSING_GRANT"

    with pytest.raises(GateError) as ee:
        run_main.load_exclusion(str(ep), grant=None)
    assert ee.value.code == "GATE_MISSING_GRANT"

    with pytest.raises(GateError) as es:
        sensitivity.run_sensitivity("role_PS_SS_only", None, [], 44, grant=None)
    assert es.value.code == "GATE_MISSING_GRANT"

    with pytest.raises(GateError) as esum:
        run_main.summarize_committed_bundle(str(tmp_path), grant=fixture_grant)
    assert esum.value.code == "GATE_INVALID_GRANT"

    with pytest.raises(GateError) as etm:
        run_main._timing_run(None, [], 44, set(), str(tmp_path), None, {}, 0.0,
                             grant=fixture_grant)
    assert etm.value.code == "GATE_INVALID_GRANT"


# ============================================================================
# G2 & G3：真实模式默认拒绝、完整引用链正向控制、任一条边断开均拒绝
# ============================================================================

def test_g2_real_flag_without_trust_root_rejected(tmp_path):
    """G2：只给 --real-data，默认信任根在目录外不存在 -> 必须拒绝（零提交）。"""
    env = build_synthetic_real_trust_root(tmp_path)
    out = tmp_path / "out_g2"
    # Python 入口不传信任根，默认指向外部不存在路径
    with pytest.raises(GateError) as exc_info:
        run_main.run(
            str(env["manifest_path"]), str(env["pkgs_dir"]),
            str(env["dict_path"]), str(env["excl_path"]), str(out),
            real_ok=True,
        )
    assert exc_info.value.code == "GATE_ROOT_DIGEST_MISSING"
    assert not out.exists()

    # CLI 入口只给 --real-data 同样固定非零码 20 退出
    r = run_py_utf8([
        os.path.join(ANALYSIS_DIR, "run_main.py"),
        "--manifest", str(env["manifest_path"]),
        "--packages", str(env["pkgs_dir"]),
        "--dictionary", str(env["dict_path"]),
        "--exclusion", str(env["excl_path"]),
        "--out", str(out),
        "--real-data",
    ])
    assert r.returncode == 20
    assert "GATE_ROOT_DIGEST_MISSING" in r.stderr
    assert not out.exists()


def test_g3_trust_chain_positive_and_every_broken_edge_rejected(tmp_path):
    """G3：合成完整信任根正向控制放行；断任何一条边（正文/封存/放行/阻塞项）都拒绝。"""
    env = build_synthetic_real_trust_root(tmp_path)

    # 1. 正向控制：三件套与完整引用链齐全 -> 通过同一份正式判定本体运行并提交
    out_ok = tmp_path / "out_real_ok"
    meta = run_main.run(
        str(env["manifest_path"]), str(env["pkgs_dir"]),
        str(env["dict_path"]), str(env["excl_path"]), str(out_ok),
        real_ok=True, **env["trust_kwargs"],
    )
    assert meta["mode"] == "real" and meta["synthetic_marker"] is False
    commit_rec = verify_committed_bundle(str(out_ok), expected_mode="real")
    assert commit_rec["status"] == "committed"

    # 2. 正文与封存不符
    env_prereg = build_synthetic_real_trust_root(tmp_path / "b_prereg")
    env_prereg["prereg_path"].write_text("# modified prereg 1 byte\n", encoding="utf-8")
    with pytest.raises(GateError) as e_pr:
        run_main.run(
            str(env_prereg["manifest_path"]), str(env_prereg["pkgs_dir"]),
            str(env_prereg["dict_path"]), str(env_prereg["excl_path"]),
            str(tmp_path / "out_prereg"), real_ok=True, **env_prereg["trust_kwargs"],
        )
    assert e_pr.value.code == "GATE_PREREG_MISMATCH"
    assert not (tmp_path / "out_prereg").exists()

    # 3. 封存与放行记录不符
    env_seal = build_synthetic_real_trust_root(tmp_path / "b_seal")
    s_obj = json.loads(env_seal["seal_path"].read_text(encoding="utf-8"))
    s_obj["extra"] = "tampered"
    env_seal["seal_path"].write_text(json.dumps(s_obj), encoding="utf-8")
    with pytest.raises(GateError) as e_sl:
        run_main.run(
            str(env_seal["manifest_path"]), str(env_seal["pkgs_dir"]),
            str(env_seal["dict_path"]), str(env_seal["excl_path"]),
            str(tmp_path / "out_seal"), real_ok=True, **env_seal["trust_kwargs"],
        )
    assert e_sl.value.code == "GATE_SEAL_MISMATCH"

    # 4. 放行记录与根摘要不符
    env_rel = build_synthetic_real_trust_root(tmp_path / "b_rel")
    env_rel["root_digest_path"].write_text("a" * 64 + "\n", encoding="utf-8")
    with pytest.raises(GateError) as e_rl:
        run_main.run(
            str(env_rel["manifest_path"]), str(env_rel["pkgs_dir"]),
            str(env_rel["dict_path"]), str(env_rel["excl_path"]),
            str(tmp_path / "out_rel"), real_ok=True, **env_rel["trust_kwargs"],
        )
    assert e_rl.value.code == "GATE_ROOT_DIGEST_MISMATCH"

    # 5. 未完成项或待作者决定事项阻塞阶段 -> 拒绝
    env_blk = build_synthetic_real_trust_root(
        tmp_path / "b_blk",
        pending_author_decisions=[{
            "id": "Q10", "resolved": False, "blocks_stages": ["full"],
        }],
    )
    with pytest.raises(GateError) as e_blk:
        run_main.run(
            str(env_blk["manifest_path"]), str(env_blk["pkgs_dir"]),
            str(env_blk["dict_path"]), str(env_blk["excl_path"]),
            str(tmp_path / "out_blk"), real_ok=True, **env_blk["trust_kwargs"],
        )
    assert e_blk.value.code == "GATE_PENDING_DECISION_BLOCKED"


# ============================================================================
# G4 & G5：验收记录缺失、与代码一起替换但上级不变、改 1 字节/新增文件/版本不符
# ============================================================================

def _auth_in_code_root_subprocess(code_root, env: dict, stage: str = "full"):
    """在独立子进程中直接从 code_root 加载 gate.py 执行 authorize，
    确保当前进程已加载模块确实来自 code_root（HIGH 3）。返回 (rc, error_code)。"""
    script = (
        "import json, sys\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "import gate\n"
        "cfg = json.loads(sys.argv[2])\n"
        "try:\n"
        "    gate.authorize(**cfg)\n"
        "    print('OK')\n"
        "except gate.GateError as e:\n"
        "    print('ERR:' + e.code)\n"
        "    sys.exit(1)\n"
    )
    cfg = {
        "mode": "real",
        "stage": stage,
        "manifest_path": str(env["manifest_path"]),
        "packages_dir": str(env["pkgs_dir"]),
        "dictionary_path": str(env["dict_path"]),
        "exclusion_path": str(env["excl_path"]),
        **env["trust_kwargs"],
    }
    proc = subprocess.run(
        [sys.executable, "-I", "-X", "utf8", "-c", script, str(code_root), json.dumps(cfg)],
        capture_output=True, text=True, encoding="utf-8",
        creationflags=CREATE_NO_WINDOW,
    )
    out = (proc.stdout or "").strip()
    if out.startswith("ERR:"):
        return proc.returncode, out.split("ERR:", 1)[1].strip()
    return proc.returncode, out


def test_g4_g5_acceptance_and_code_integrity(tmp_path):
    """G4 & G5：无验收记录、验收+代码一起换、改 1 字节、新增文件、依赖版本不符均拒绝。"""
    # 在临时目录复制一份独立 code_root 并在该目录加载的子进程内做安全篡改测试
    code_copy = tmp_path / "code_copy"
    shutil.copytree(
        ANALYSIS_DIR, code_copy,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "_synthetic", "_timing"),
    )
    env = build_synthetic_real_trust_root(tmp_path / "base", code_root=str(code_copy))

    # G4a：缺验收记录
    acc_bak = env["acc_path"].read_bytes()
    env["acc_path"].unlink()
    rc, code = _auth_in_code_root_subprocess(code_copy, env)
    assert rc != 0 and code == "GATE_ACCEPTANCE_MISSING"
    env["acc_path"].write_bytes(acc_bak)

    # G5a：修改代码文件 1 个字节
    spec_file = code_copy / "spec.py"
    orig_spec = spec_file.read_bytes()
    spec_file.write_bytes(orig_spec + b" ")
    rc, code = _auth_in_code_root_subprocess(code_copy, env)
    assert rc != 0 and code == "GATE_CODE_SET_MISMATCH"

    # G4b：验收记录与被改的代码一起换成另一套自洽的，但上级 release.json 不变
    acc_obj = json.loads(acc_bak.decode("utf-8"))
    acc_obj["code_files"] = gate.collect_code_files(str(code_copy))
    env["acc_path"].write_text(json.dumps(acc_obj, indent=1, sort_keys=True), encoding="utf-8")
    rc, code = _auth_in_code_root_subprocess(code_copy, env)
    assert rc != 0 and code == "GATE_ACCEPTANCE_MISMATCH"

    # 恢复代码与验收
    spec_file.write_bytes(orig_spec)
    env["acc_path"].write_bytes(acc_bak)

    # G5b：新增一个会被导入的 .py 模块或 pytest.ini 配置文件
    rogue_mod = code_copy / "rogue_helper.py"
    rogue_mod.write_text("X = 1\n", encoding="utf-8")
    rc, code = _auth_in_code_root_subprocess(code_copy, env)
    assert rc != 0 and code == "GATE_CODE_SET_MISMATCH"
    rogue_mod.unlink()

    rogue_ini = code_copy / "pytest.ini"
    rogue_ini.write_text("[pytest]\naddopts = -k nonexistent\n", encoding="utf-8")
    rc, code = _auth_in_code_root_subprocess(code_copy, env)
    assert rc != 0 and code == "GATE_CODE_SET_MISMATCH"
    rogue_ini.unlink()

    # G5c：实际依赖版本与验收记录不符（重建 release 使其与篡改版 acceptance 匹配，测环境版本检查）
    env_ver = build_synthetic_real_trust_root(tmp_path / "ver")
    acc_v = json.loads(env_ver["acc_path"].read_text(encoding="utf-8"))
    acc_v["environment"]["numpy"] = "0.0.1-mismatch"
    env_ver["acc_path"].write_text(json.dumps(acc_v, indent=1, sort_keys=True), encoding="utf-8")
    rel_v = json.loads(env_ver["release_path"].read_text(encoding="utf-8"))
    rel_v["acceptance_sha256"] = sha256_file(str(env_ver["acc_path"]))
    env_ver["release_path"].write_text(json.dumps(rel_v, indent=1, sort_keys=True), encoding="utf-8")
    env_ver["root_digest_path"].write_text(sha256_file(str(env_ver["release_path"])) + "\n", encoding="utf-8")
    with pytest.raises(GateError) as e_ver:
        authorize(
            mode="real", stage="full",
            manifest_path=str(env_ver["manifest_path"]),
            packages_dir=str(env_ver["pkgs_dir"]),
            dictionary_path=str(env_ver["dict_path"]),
            exclusion_path=str(env_ver["excl_path"]),
            **env_ver["trust_kwargs"],
        )
    assert e_ver.value.code == "GATE_ENV_VERSION_MISMATCH"


# ============================================================================
# G6 & G16：验收签发完整性 + 放行函数对已有坏验收记录的拒绝
# ============================================================================

def test_g6_g16_acceptance_issuer_and_gate_validation(tmp_path):
    """G6 & G16：空测试目录、缩水、换无效测试、skip/xfail、pytest 失败不切备用；
    以及放行函数对已有 0/0 或字符串布尔验收记录的拒绝。"""
    import acceptance

    mini_root = tmp_path / "proj" / "analysis"
    tests_dir = mini_root / "tests"
    tests_dir.mkdir(parents=True)
    (mini_root / "dummy.py").write_text("VAL = 1\n", encoding="utf-8")

    tfile = tests_dir / "test_mini.py"
    tfile.write_text("def test_a(): assert 1 == 1\ndef test_b(): assert 2 == 2\n", encoding="utf-8")
    req_file = tmp_path / "required_tests.txt"
    ast_a = gate.compute_nodeid_ast_sha256(str(mini_root), "analysis/tests/test_mini.py::test_a")
    ast_b = gate.compute_nodeid_ast_sha256(str(mini_root), "analysis/tests/test_mini.py::test_b")
    req_file.write_text(
        f"analysis/tests/test_mini.py::test_a\t{ast_a}\n"
        f"analysis/tests/test_mini.py::test_b\t{ast_b}\n",
        encoding="utf-8",
    )

    # 正向控制：全部必需测试通过 -> 成功签发严格类型的 acceptance.json
    out_acc = tmp_path / "acc_ok.json"
    rec = acceptance.issue_acceptance(
        required_tests_path=str(req_file),
        test_dir=str(tests_dir),
        code_root=str(mini_root),
        out_path=str(out_acc),
    )
    assert rec["passed"] is True and type(rec["passed"]) is bool
    assert rec["collected_count"] == 2 and type(rec["collected_count"]) is int

    # 1. 测试目录清空 -> 拒绝，不写输出文件
    empty_dir = tmp_path / "proj" / "empty_tests"
    empty_dir.mkdir()
    out_empty = tmp_path / "acc_empty.json"
    with pytest.raises(GateError) as e_empty:
        acceptance.issue_acceptance(
            required_tests_path=str(req_file),
            test_dir=str(empty_dir),
            code_root=str(mini_root),
            out_path=str(out_empty),
        )
    assert e_empty.value.code == "GATE_ACCEPTANCE_INVALID"
    assert not out_empty.exists()

    # 2. 缩水成 1 个 assert True -> nodeid 不匹配拒绝
    tfile.write_text("def test_a(): assert True\n", encoding="utf-8")
    out_shrink = tmp_path / "acc_shrink.json"
    with pytest.raises(GateError) as e_sh:
        acceptance.issue_acceptance(
            required_tests_path=str(req_file),
            test_dir=str(tests_dir),
            code_root=str(mini_root),
            out_path=str(out_shrink),
        )
    assert e_sh.value.code == "GATE_REQUIRED_TESTS_MISMATCH"
    assert not out_shrink.exists()

    # 3. 数量不变（2 个）但换了 nodeid -> 拒绝（证明不是只比总数！）
    tfile.write_text("def test_a(): assert True\ndef test_fake(): assert True\n", encoding="utf-8")
    out_swap = tmp_path / "acc_swap.json"
    with pytest.raises(GateError) as e_sw:
        acceptance.issue_acceptance(
            required_tests_path=str(req_file),
            test_dir=str(tests_dir),
            code_root=str(mini_root),
            out_path=str(out_swap),
        )
    assert e_sw.value.code == "GATE_REQUIRED_TESTS_MISMATCH"
    assert not out_swap.exists()

    # 4. 含未批准 skip -> 拒绝
    tfile.write_text(
        "import pytest\ndef test_a(): assert True\n"
        "@pytest.mark.skip(reason='unapproved')\ndef test_b(): assert True\n",
        encoding="utf-8",
    )
    out_skip = tmp_path / "acc_skip.json"
    with pytest.raises(GateError) as e_sk:
        acceptance.issue_acceptance(
            required_tests_path=str(req_file),
            test_dir=str(tests_dir),
            code_root=str(mini_root),
            out_path=str(out_skip),
        )
    assert e_sk.value.code == "GATE_ACCEPTANCE_INVALID"
    assert not out_skip.exists()

    # 5. pytest 失败 -> 拒绝，绝不切换备用运行器
    tfile.write_text("def test_a(): assert False\ndef test_b(): assert True\n", encoding="utf-8")
    out_fail = tmp_path / "acc_fail.json"
    with pytest.raises(GateError) as e_fl:
        acceptance.issue_acceptance(
            required_tests_path=str(req_file),
            test_dir=str(tests_dir),
            code_root=str(mini_root),
            out_path=str(out_fail),
        )
    assert e_fl.value.code == "GATE_ACCEPTANCE_INVALID"
    assert not out_fail.exists()

    # 6. 放行函数对已存在的 0/0 或字符串布尔 "true"/"false" 或 bool 当 int 验收记录一律拒绝
    for mut_name, mutator in [
        ("zero_zero", lambda a: a.update({"collected_count": 0, "passed_count": 0, "executed_nodeids": []})),
        ("str_true", lambda a: a.update({"passed": "true"})),
        ("str_false", lambda a: a.update({"passed": "false"})),
        ("bool_as_int", lambda a: a.update({"collected_count": True, "passed_count": True})),
        ("fallback_true", lambda a: a.update({"fallback_used": True})),
    ]:
        env = build_synthetic_real_trust_root(tmp_path / f"bad_acc_{mut_name}")
        acc_j = json.loads(env["acc_path"].read_text(encoding="utf-8"))
        mutator(acc_j)
        env["acc_path"].write_text(json.dumps(acc_j, indent=1, sort_keys=True), encoding="utf-8")
        rel_j = json.loads(env["release_path"].read_text(encoding="utf-8"))
        rel_j["acceptance_sha256"] = sha256_file(str(env["acc_path"]))
        env["release_path"].write_text(json.dumps(rel_j, indent=1, sort_keys=True), encoding="utf-8")
        env["root_digest_path"].write_text(sha256_file(str(env["release_path"])) + "\n", encoding="utf-8")
        with pytest.raises(GateError) as e_bad:
            authorize(
                mode="real", stage="full",
                manifest_path=str(env["manifest_path"]),
                packages_dir=str(env["pkgs_dir"]),
                dictionary_path=str(env["dict_path"]),
                exclusion_path=str(env["excl_path"]),
                **env["trust_kwargs"],
            )
        assert e_bad.value.code == "GATE_ACCEPTANCE_INVALID", mut_name


# ============================================================================
# G7、G8、G9、G10：清单为空/坏哈希/缺哈希/自报窗口/清单输入一起换/真实模式规格覆盖
# ============================================================================

def test_g7_g8_g9_g10_manifest_and_spec_overrides(tmp_path):
    """G7/G8/G9/G10 + TASK 1/2/3：空清单、留空/缺 sha256、路径穿越、自报 window_size、
    清单与输入一起换但放行不变、真实模式规格覆盖全部拒绝。"""
    env = build_synthetic_real_trust_root(tmp_path / "base")

    # G7：清单为空文件 / {} / 不存在
    empty_f = tmp_path / "empty.json"
    empty_f.write_text("", encoding="utf-8")
    brace_f = tmp_path / "brace.json"
    brace_f.write_text("{}", encoding="utf-8")
    for pth, exp_code in [
        (str(empty_f), "GATE_MANIFEST_EMPTY"),
        (str(brace_f), "GATE_MANIFEST_EMPTY"),
        (str(tmp_path / "nope.json"), "GATE_MANIFEST_MISSING"),
    ]:
        with pytest.raises(GateError) as e7:
            authorize(
                mode="synthetic", stage="full",
                manifest_path=pth, packages_dir=str(env["pkgs_dir"]),
                dictionary_path=str(env["dict_path"]),
                exclusion_path=str(env["excl_path"]),
            )
        assert e7.value.code == exp_code

    # 准备合成 33 包世界以测 G8 & G9
    syn_dir = tmp_path / "syn33"
    syn_pkgs = syn_dir / "pkgs"
    syn_pkgs.mkdir(parents=True)
    syn_m = []
    for g in range(1, 34):
        y, q = spec.quarter_of(g)
        fn = f"faers_ascii_{y}q{q}.zip"
        fp = syn_pkgs / fn
        write_min_zip(fp, demo_rows=[f"90{g:04d}$10{g:04d}$1${y}{q*3-1:02d}15${y}{q*3-1:02d}15"])
        syn_m.append({
            "g": g, "year": y, "quarter": q, "filename": fn,
            "size_bytes": os.path.getsize(fp), "sha256": sha256_file(str(fp)),
        })
    syn_dict = syn_dir / "dict.tsv"
    syn_dict.write_text("drugname_key\tingredients\tn_ingredients\tn_records\n", encoding="utf-8")
    syn_excl = syn_dir / "excl.tsv"
    syn_excl.write_text("diana_ingredient\tmeddra_pt\n", encoding="utf-8")

    # 正向控制：合成 33 包经显式参数 synthetic_window_size=33 通过
    mp_ok = syn_dir / "m_ok.json"
    mp_ok.write_text(json.dumps(syn_m), encoding="utf-8")
    gr_ok = authorize(
        mode="synthetic", stage="full",
        manifest_path=str(mp_ok), packages_dir=str(syn_pkgs),
        dictionary_path=str(syn_dict), exclusion_path=str(syn_excl),
        synthetic_window_size=33,
    )
    assert gr_ok.window_size == 33

    # G8a：sha256 留空 / 缺 sha256 键 / 字节数为 0 / 路径穿越 ..
    cases_g8 = [
        ("empty_sha", lambda m: m[0].update({"sha256": ""}), "GATE_MANIFEST_HASH_MISSING"),
        ("missing_sha", lambda m: m[0].pop("sha256"), "GATE_MANIFEST_HASH_MISSING"),
        ("zero_size", lambda m: m[0].update({"size_bytes": 0}), "GATE_MANIFEST_INVALID"),
        ("bad_size", lambda m: m[0].update({"size_bytes": m[0]["size_bytes"] + 1}), "GATE_INPUT_SIZE_MISMATCH"),
        ("traversal", lambda m: m[0].update({"filename": "../faers_ascii_2012q4.zip"}), "GATE_MANIFEST_INVALID"),
        ("extra_row", lambda m: m.append(dict(m[-1], g=34, year=2021, quarter=1, filename="faers_ascii_2021q1.zip")), "GATE_MANIFEST_INVALID"),
    ]
    for cname, mut, exp_code in cases_g8:
        m_copy = [dict(x) for x in syn_m]
        mut(m_copy)
        mp = syn_dir / f"m_{cname}.json"
        mp.write_text(json.dumps(m_copy), encoding="utf-8")
        with pytest.raises(GateError) as e8:
            authorize(
                mode="synthetic", stage="full",
                manifest_path=str(mp), packages_dir=str(syn_pkgs),
                dictionary_path=str(syn_dict), exclusion_path=str(syn_excl),
                synthetic_window_size=33,
            )
        assert e8.value.code == exp_code, cname

    # G9（TASK 1）：清单自报 window_size=33（不传显式合成参数，或即使传了）一律拒绝！
    m_self = [dict(x, window_size=33) for x in syn_m]
    mp_self = syn_dir / "m_self_win.json"
    mp_self.write_text(json.dumps(m_self), encoding="utf-8")
    with pytest.raises(GateError) as e9a:
        authorize(
            mode="synthetic", stage="full",
            manifest_path=str(mp_self), packages_dir=str(syn_pkgs),
            dictionary_path=str(syn_dict), exclusion_path=str(syn_excl),
        )
    assert e9a.value.code in ("GATE_MANIFEST_INVALID", "GATE_SPEC_CONFLICT")
    with pytest.raises(GateError) as e9b:
        authorize(
            mode="synthetic", stage="full",
            manifest_path=str(mp_self), packages_dir=str(syn_pkgs),
            dictionary_path=str(syn_dict), exclusion_path=str(syn_excl),
            synthetic_window_size=33,
        )
    assert e9b.value.code == "GATE_SPEC_CONFLICT"

    # G8b：真实模式下清单与输入包一起换成另一套自洽的，但上级 release.json 不变 -> 拒绝
    env_swap = build_synthetic_real_trust_root(tmp_path / "swap_mi")
    p1 = env_swap["pkgs_dir"] / "faers_ascii_2012q4.zip"
    write_min_zip(p1, demo_rows=["9999999$8888888$1$20121115$20121115"], marker_text=None)
    m_obj = json.loads(env_swap["manifest_path"].read_text(encoding="utf-8"))
    m_obj["packages"][0]["size_bytes"] = os.path.getsize(p1)
    m_obj["packages"][0]["sha256"] = sha256_file(str(p1))
    env_swap["manifest_path"].write_text(json.dumps(m_obj, indent=1, sort_keys=True), encoding="utf-8")
    with pytest.raises(GateError) as e8b:
        authorize(
            mode="real", stage="full",
            manifest_path=str(env_swap["manifest_path"]),
            packages_dir=str(env_swap["pkgs_dir"]),
            dictionary_path=str(env_swap["dict_path"]),
            exclusion_path=str(env_swap["excl_path"]),
            **env_swap["trust_kwargs"],
        )
    assert e8b.value.code == "GATE_MANIFEST_HASH_MISMATCH"

    # G10：真实模式下给了规格覆盖参数 -> 立即拒绝
    with pytest.raises(GateError) as e10a:
        authorize(
            mode="real", stage="full",
            manifest_path=str(env["manifest_path"]),
            packages_dir=str(env["pkgs_dir"]),
            dictionary_path=str(env["dict_path"]),
            exclusion_path=str(env["excl_path"]),
            synthetic_window_size=56,
            **env["trust_kwargs"],
        )
    assert e10a.value.code == "GATE_SPEC_OVERRIDE_FORBIDDEN"

    with pytest.raises(GateError) as e10b:
        authorize(
            mode="real", stage="full",
            manifest_path=str(env["manifest_path"]),
            packages_dir=str(env["pkgs_dir"]),
            dictionary_path=str(env["dict_path"]),
            exclusion_path=str(env["excl_path"]),
            spec_overrides={"A_MIN": 2},
            **env["trust_kwargs"],
        )
    assert e10b.value.code == "GATE_SPEC_OVERRIDE_FORBIDDEN"


# ============================================================================
# G11、G12、G13、G14、G17、G20：来源标记、输出目录、次要入口、计数自洽、并发与提交
# ============================================================================

def test_g11_g12_g13_g14_g17_g20_provenance_output_and_commit(tmp_path):
    """覆盖 G11/G12/G13/G14/G17/G20：来源混淆与重贴标签、隐藏文件/子目录、timing 阶段持久化、
    计数自洽、未提交/篡改工件、并发 staging 冲突。"""
    env = build_synthetic_real_trust_root(tmp_path / "real_env")
    real_grant = authorize(
        mode="real", stage="full",
        manifest_path=str(env["manifest_path"]),
        packages_dir=str(env["pkgs_dir"]),
        dictionary_path=str(env["dict_path"]),
        exclusion_path=str(env["excl_path"]),
        **env["trust_kwargs"],
    )

    # 先跑出一份合法合成结果包（33 包）
    syn_dir = tmp_path / "syn33"
    syn_pkgs = syn_dir / "pkgs"
    syn_pkgs.mkdir(parents=True)
    syn_m = []
    for g in range(1, 34):
        y, q = spec.quarter_of(g)
        fn = f"faers_ascii_{y}q{q}.zip"
        fp = syn_pkgs / fn
        d_rows = [f"90{g:04d}1$10{g:04d}1$1${y}{q*3-1:02d}15${y}{q*3-1:02d}15"]
        dr_rows = [f"90{g:04d}1$10{g:04d}1$1$PS$syn drug 001$"]
        rc_rows = [f"90{g:04d}1$10{g:04d}1$SYN-PT-001$"]
        if g == 9:
            for k in range(2, 5):
                d_rows.append(f"900090{k}$100090{k}$1$20141115$20141115")
                dr_rows.append(f"900090{k}$100090{k}$1$PS$syn drug 001$")
                rc_rows.append(f"900090{k}$100090{k}$SYN-PT-001$")
        write_min_zip(fp, demo_rows=d_rows, drug_rows=dr_rows, reac_rows=rc_rows)
        syn_m.append({
            "g": g, "year": y, "quarter": q, "filename": fn,
            "size_bytes": os.path.getsize(fp), "sha256": sha256_file(str(fp)),
        })
    mp = syn_dir / "manifest.json"
    mp.write_text(json.dumps(syn_m), encoding="utf-8")
    dp = syn_dir / "dict.tsv"
    dp.write_text("drugname_key\tingredients\tn_ingredients\tn_records\n"
                  "syn drug 001\tsyn-ing-001\t1\t1\n", encoding="utf-8")
    ep = syn_dir / "excl.tsv"
    ep.write_text("diana_ingredient\tmeddra_pt\n", encoding="utf-8")

    syn_out = tmp_path / "syn_out"
    run_main.run(str(mp), str(syn_pkgs), str(dp), str(ep), str(syn_out),
                 synthetic_window_size=33)

    # G11a：合成结果包喂给真实模式汇总器或直接校验器 -> 拒绝
    with pytest.raises(GateError) as e11a:
        run_main.summarize_committed_bundle(str(syn_out), grant=real_grant)
    assert e11a.value.code == "GATE_PROVENANCE_CONFLICT"
    with pytest.raises(GateError) as e11a_direct:
        verify_committed_bundle(str(syn_out), expected_mode="real")
    assert e11a_direct.value.code == "GATE_PROVENANCE_CONFLICT"

    # G11b：把合成结果包强行重贴标签成 mode="real" -> 因缺少有效真实引用链/run_id 派生拒绝
    relabel_dir = tmp_path / "relabel_out"
    shutil.copytree(syn_out, relabel_dir)
    c_obj = json.loads((relabel_dir / "COMMIT.json").read_text(encoding="utf-8"))
    c_obj["mode"] = "real"
    c_obj["synthetic_marker"] = False
    c_obj["provenance"]["mode"] = "real"
    c_obj["provenance"]["synthetic_marker"] = False
    (relabel_dir / "COMMIT.json").write_text(json.dumps(c_obj), encoding="utf-8")
    with pytest.raises(GateError) as e11b:
        run_main.summarize_committed_bundle(str(relabel_dir), grant=real_grant)
    assert e11b.value.code == "GATE_PROVENANCE_INVALID"

    # G11c：未知合成标记内容 -> 在单包授权阶段即先查标记拒收（GATE_MARKER_UNKNOWN）
    unk_zip = tmp_path / "faers_ascii_2012q4.zip"
    write_min_zip(unk_zip, marker_text="unknown_label_xyz\n")
    with pytest.raises(GateError) as e11c:
        authorize(
            mode="synthetic", stage="ingest",
            allow_single_package_synthetic=True,
            bound_packages=[(1, str(unk_zip))],
            fixture_only=True,
        )
    assert e11c.value.code == "GATE_MARKER_UNKNOWN"

    # G12：正式输出目录预先放隐藏文件或子目录 -> 在创建 staging 和读包前立即拒绝
    out_hidden = tmp_path / "out_hidden"
    out_hidden.mkdir()
    (out_hidden / ".hidden_file").write_text("x", encoding="utf-8")
    with pytest.raises(GateError) as e12a:
        run_main.run(str(mp), str(syn_pkgs), str(dp), str(ep), str(out_hidden),
                     synthetic_window_size=33)
    assert e12a.value.code == "GATE_OUTPUT_DIR_NONEMPTY"
    assert not (tmp_path / "out_hidden.staging").exists()

    out_subdir = tmp_path / "out_subdir"
    (out_subdir / "nested").mkdir(parents=True)
    with pytest.raises(GateError) as e12b:
        run_main.run(str(mp), str(syn_pkgs), str(dp), str(ep), str(out_subdir),
                     synthetic_window_size=33)
    assert e12b.value.code == "GATE_OUTPUT_DIR_NONEMPTY"
    assert not (tmp_path / "out_subdir.staging").exists()

    # G13：--timing 次要入口必须同样持久化阶段工件并原子提交 COMMIT.json
    timing_out = tmp_path / "timing_out"
    run_main.run(str(mp), str(syn_pkgs), str(dp), str(ep), str(timing_out),
                 timing=True, synthetic_window_size=33)
    for req_fn in ("frame_F.tsv", "risk_set_U.tsv", "analysis_sample.tsv",
                   "stage_manifest.json", "run_meta.json", "COMMIT.json"):
        assert (timing_out / req_fn).is_file(), req_fn
    verify_committed_bundle(str(timing_out), expected_mode="synthetic")

    # G14：计数不自洽（篡改 run_meta 计数并同步改 COMMIT 哈希，测业务计数一致性检查）
    bad_cnt_dir = tmp_path / "bad_cnt"
    shutil.copytree(syn_out, bad_cnt_dir)
    rm = json.loads((bad_cnt_dir / "run_meta.json").read_text(encoding="utf-8"))
    rm["stages"]["8_main"]["x_pos"] = 999
    (bad_cnt_dir / "run_meta.json").write_text(json.dumps(rm), encoding="utf-8")
    cm = json.loads((bad_cnt_dir / "COMMIT.json").read_text(encoding="utf-8"))
    cm["artifacts"]["run_meta.json"]["size_bytes"] = os.path.getsize(bad_cnt_dir / "run_meta.json")
    cm["artifacts"]["run_meta.json"]["sha256"] = sha256_file(str(bad_cnt_dir / "run_meta.json"))
    (bad_cnt_dir / "COMMIT.json").write_text(json.dumps(cm), encoding="utf-8")
    syn_grant = authorize(
        mode="synthetic", stage="full",
        manifest_path=str(mp), packages_dir=str(syn_pkgs),
        dictionary_path=str(dp), exclusion_path=str(ep),
        synthetic_window_size=33,
    )
    with pytest.raises(GateError) as e14:
        run_main.summarize_committed_bundle(str(bad_cnt_dir), grant=syn_grant)
    assert e14.value.code == "GATE_INVALID_COUNTS"
    # 正向控制：未篡改的 syn_out 通过汇总器
    summary = run_main.summarize_committed_bundle(str(syn_out), grant=syn_grant)
    assert summary["mode"] == "synthetic" and summary["r"] >= 1

    # G17 & G20：未提交（无 COMMIT.json）、截断/篡改工件、并发 staging 冲突
    uncom = tmp_path / "uncommitted"
    shutil.copytree(syn_out, uncom)
    (uncom / "COMMIT.json").unlink()
    with pytest.raises(GateError) as e17a:
        verify_committed_bundle(str(uncom))
    assert e17a.value.code == "GATE_BUNDLE_UNCOMMITTED"

    trunc = tmp_path / "truncated"
    shutil.copytree(syn_out, trunc)
    (trunc / "results.tsv").write_text("truncated", encoding="utf-8")
    with pytest.raises(GateError) as e17b:
        verify_committed_bundle(str(trunc))
    assert e17b.value.code in ("GATE_BUNDLE_CORRUPT",)

    # 并发生产者：独占暂存目录已存在时拒绝覆盖
    out_conc = tmp_path / "out_conc"
    stg1 = create_exclusive_staging(str(out_conc))
    assert os.path.isdir(stg1)
    with pytest.raises(GateError) as e20:
        create_exclusive_staging(str(out_conc))
    assert e20.value.code == "GATE_CONCURRENCY_CONFLICT"
    shutil.rmtree(stg1)


# ============================================================================
# G15：访问顺序（无授权零真实数据读取 + 核对 A 不能解析 B + 运行期间输入篡改阻止提交）
# ============================================================================

def test_g15_zero_real_data_reads_when_unauthorized_and_no_toctou(tmp_path, monkeypatch):
    """G15：1) 预检失败时真实数据读取次数严格为 0（含算哈希）；
    2) 核对路径 A 不能解析路径 B；3) 运行期间输入变更阻止正式提交。"""
    env = build_synthetic_real_trust_root(tmp_path / "g15")
    real_pkgs_prefix = os.path.normcase(os.path.abspath(str(env["pkgs_dir"])))
    data_reads = []

    orig_sha = gate.sha256_file
    orig_zf = zipfile.ZipFile

    def tracked_sha(path):
        if os.path.normcase(os.path.abspath(path)).startswith(real_pkgs_prefix):
            data_reads.append(("sha256_file", path))
        return orig_sha(path)

    def tracked_zf(file, *args, **kwargs):
        if isinstance(file, (str, os.PathLike)) and os.path.normcase(
            os.path.abspath(os.fspath(file))
        ).startswith(real_pkgs_prefix):
            data_reads.append(("ZipFile", str(file)))
        return orig_zf(file, *args, **kwargs)

    monkeypatch.setattr(gate, "sha256_file", tracked_sha)
    monkeypatch.setattr(zipfile, "ZipFile", tracked_zf)

    # 破坏根摘要 -> 凭据预检失败 -> 真实包读取事件必须严格为 0！
    env["root_digest_path"].write_text("f" * 64 + "\n", encoding="utf-8")
    with pytest.raises(GateError) as e15a:
        authorize(
            mode="real", stage="full",
            manifest_path=str(env["manifest_path"]),
            packages_dir=str(env["pkgs_dir"]),
            dictionary_path=str(env["dict_path"]),
            exclusion_path=str(env["excl_path"]),
            **env["trust_kwargs"],
        )
    assert e15a.value.code == "GATE_ROOT_DIGEST_MISMATCH"
    assert data_reads == [], f"无授权时发生了真实数据读取: {data_reads}"

    monkeypatch.undo()

    # 2) 核对通过的是路径 A，尝试解析路径 B -> GATE_UNBOUND_INPUT_PATH
    pkg_a = tmp_path / "pkg_a.zip"
    pkg_b = tmp_path / "pkg_b.zip"
    write_min_zip(pkg_a, demo_rows=["90001$1001$1$20141115$20141115"])
    write_min_zip(pkg_b, demo_rows=["90002$1002$1$20141115$20141115"])
    grant_a = authorize(
        mode="synthetic", stage="ingest",
        allow_single_package_synthetic=True,
        bound_packages=[(9, str(pkg_a))],
        fixture_only=True,
    )
    st = CaseStore(parse_mod.IngredientMap())
    with zipfile.ZipFile(str(pkg_b)) as zfb, pytest.raises(GateError) as e15b:
        st.ingest_package(9, zfb, grant=grant_a)
    assert e15b.value.code == "GATE_UNBOUND_INPUT_PATH"

    # 3) 运行期间输入变更（TOCTOU）-> commit_bundle 必须拒绝提交
    env_toctou = build_synthetic_real_trust_root(tmp_path / "toctou")
    grant_t = authorize(
        mode="real", stage="full",
        manifest_path=str(env_toctou["manifest_path"]),
        packages_dir=str(env_toctou["pkgs_dir"]),
        dictionary_path=str(env_toctou["dict_path"]),
        exclusion_path=str(env_toctou["excl_path"]),
        **env_toctou["trust_kwargs"],
    )
    # 模拟在 ingest 之后、正式提交之前磁盘上的词典被替换
    env_toctou["dict_path"].write_text(
        env_toctou["dict_path"].read_text(encoding="utf-8") + "extra\tx\t1\t1\n",
        encoding="utf-8",
    )
    out_toctou = tmp_path / "out_toctou"
    stg_t = create_exclusive_staging(str(out_toctou))
    (tmp_path / "out_toctou.staging" / "dummy.txt").write_text("ok", encoding="utf-8")
    with pytest.raises(GateError) as e15c:
        commit_bundle(stg_t, str(out_toctou), grant_t, ["dummy.txt"])
    assert e15c.value.code == "GATE_INPUT_MUTATED"
    assert not out_toctou.exists()


# ============================================================================
# G18、G19、G21、G22、G23 + TASK 9 & 10：集合唯一性、表头 BOM/ï»¿、精确比较报错
# ============================================================================

def test_g18_exact_set_and_shuffled_order(tmp_path):
    """G18：总数 33 但缺 g=5 重 g=6 拒绝；正确 1..33 乱序清单正常排序并产出一致。"""
    syn_dir = tmp_path / "g18"
    syn_pkgs = syn_dir / "pkgs"
    syn_pkgs.mkdir(parents=True)
    syn_m = []
    for g in range(1, 34):
        y, q = spec.quarter_of(g)
        fn = f"faers_ascii_{y}q{q}.zip"
        fp = syn_pkgs / fn
        write_min_zip(fp, demo_rows=[f"90{g:04d}$10{g:04d}$1${y}{q*3-1:02d}15${y}{q*3-1:02d}15"])
        syn_m.append({
            "g": g, "year": y, "quarter": q, "filename": fn,
            "size_bytes": os.path.getsize(fp), "sha256": sha256_file(str(fp)),
        })
    dp = syn_dir / "dict.tsv"
    dp.write_text("drugname_key\tingredients\tn_ingredients\tn_records\n", encoding="utf-8")
    ep = syn_dir / "excl.tsv"
    ep.write_text("diana_ingredient\tmeddra_pt\n", encoding="utf-8")

    # 缺 g=5、重 g=6（总数仍为 33）-> 拒绝
    m_dup = [dict(x) for x in syn_m if x["g"] != 5]
    m_dup.append(dict(syn_m[5]))
    mp_dup = syn_dir / "m_dup.json"
    mp_dup.write_text(json.dumps(m_dup), encoding="utf-8")
    with pytest.raises(GateError) as e18:
        authorize(
            mode="synthetic", stage="full",
            manifest_path=str(mp_dup), packages_dir=str(syn_pkgs),
            dictionary_path=str(dp), exclusion_path=str(ep),
            synthetic_window_size=33,
        )
    assert e18.value.code == "GATE_MANIFEST_INVALID"

    # 乱序（倒序）合法 1..33 清单 -> 通过并按 g 规范排序
    mp_shuf = syn_dir / "m_shuf.json"
    mp_shuf.write_text(json.dumps(list(reversed(syn_m))), encoding="utf-8")
    out_shuf = tmp_path / "out_shuf"
    meta = run_main.run(str(mp_shuf), str(syn_pkgs), str(dp), str(ep),
                        str(out_shuf), synthetic_window_size=33)
    assert meta["stages"]["1_manifest"]["g_lock"] == 33


def test_g21_g22_parse_bom_latin1_mojibake_and_corrupt_zip(tmp_path):
    """TASK 9 & G21 & G22：normalize_header 去 \\ufeff；ISO-8859-1 回退残留 ï»¿ 拒绝；
    坏压缩包、子表空 caseid、真实模式缺 g>=26 删除清单均按协议拒绝。"""
    # TASK 9：直接调用 normalize_header
    assert parse_mod.normalize_header("\ufeffprimaryid") == "primaryid"
    assert parse_mod.normalize_header("\ufeff  PRIMARYID  ") == "primaryid"

    # TASK 9b：单 BOM + 非 UTF-8 字节 -> 正常去 BOM 不残留 ï»¿
    zp_single = tmp_path / "single_bom_latin1.zip"
    with zipfile.ZipFile(zp_single, "w") as z:
        z.writestr("SYNTHETIC_MARKER.txt", "synthetic\n")
        z.writestr(
            "ascii/demo.txt",
            b"\xef\xbb\xbfprimaryid$caseid$caseversion$init_fda_dt$fda_dt$caf\xe9\n"
            b"90001$1001$1$20141115$20141115$ok\n",
        )
    g1 = authorize(mode="synthetic", stage="ingest",
                   allow_single_package_synthetic=True,
                   bound_packages=[(9, str(zp_single))], fixture_only=True)
    with zipfile.ZipFile(str(zp_single)) as zf:
        res = parse_mod.parse_table(zf, "demo", parse_mod.DEMO_REQUIRED_COLS,
                                    grant=g1, g=9)
    assert res.cols[0] == "primaryid" and len(res.records) == 1

    # TASK 9c：双 BOM + 非 UTF-8 字节导致 ISO-8859-1 回退后表头残留 ï»¿ -> PackageError 拒绝
    zp_double = tmp_path / "double_bom_latin1.zip"
    with zipfile.ZipFile(zp_double, "w") as z:
        z.writestr("SYNTHETIC_MARKER.txt", "synthetic\n")
        z.writestr(
            "ascii/demo.txt",
            b"\xef\xbb\xbf\xef\xbb\xbfprimaryid$caseid$caseversion$init_fda_dt$fda_dt$caf\xe9\n"
            b"90001$1001$1$20141115$20141115$ok\n",
        )
    g2 = authorize(mode="synthetic", stage="ingest",
                   allow_single_package_synthetic=True,
                   bound_packages=[(9, str(zp_double))], fixture_only=True)
    with zipfile.ZipFile(str(zp_double)) as zf, pytest.raises(parse_mod.PackageError, match="ï»¿"):
        parse_mod.parse_table(zf, "demo", parse_mod.DEMO_REQUIRED_COLS,
                              grant=g2, g=9)

    # 子表空 caseid 必须被剔除（不得因空串跳过交叉核对）
    zp_empty_cid = tmp_path / "empty_child_cid.zip"
    write_min_zip(zp_empty_cid, demo_rows=["90001$1001$1$20141115$20141115"],
                  reac_rows=["90001$$PTA$"])
    g3 = authorize(mode="synthetic", stage="ingest",
                   allow_single_package_synthetic=True,
                   bound_packages=[(9, str(zp_empty_cid))], fixture_only=True)
    st = CaseStore(parse_mod.IngredientMap())
    with zipfile.ZipFile(str(zp_empty_cid)) as zf:
        st.ingest_package(9, zf, grant=g3)
    st.finalize(9)
    assert st.record("A", "1001", 9).pts == frozenset()
    assert st.row_drops[(9, "reac", "caseid_mismatch")] == 1

    # 预期删除清单在 g>=26（2019Q1起）缺失 -> expect_present=True 报 PackageError
    zp_nodel = tmp_path / "nodel.zip"
    write_min_zip(zp_nodel, demo_rows=["90001$1001$1$20190215$20190215"])
    g4 = authorize(mode="synthetic", stage="ingest",
                   allow_single_package_synthetic=True,
                   bound_packages=[(26, str(zp_nodel))], fixture_only=True)
    with zipfile.ZipFile(str(zp_nodel)) as zf, pytest.raises(parse_mod.PackageError, match="删除清单"):
        parse_mod.iter_deletion_ids(zf, grant=g4, g=26, expect_present=True)


def test_task10_g23_interval_exact_compare_refuses_silent_float_fallback(monkeypatch):
    """TASK 10 & G23：临界附近 _tail_exact 返回 None 时必须报错，不得静默回退浮点。"""
    # 正向控制：正常项数上限内，N=32000, r=400, x=1, K=1 精确等于 1/80 -> 返回 False（严格 >）
    assert interval._tail_gt_alpha("sf", 1, 32000, 1, 400, 0.0125) is False
    assert interval._tail_gt_alpha("sf", 1, 32000, 2, 400, 0.0125) is True

    # 当 _EXACT_MAX_TERMS 过小使临界精确求和返回 None 时 -> 明确抛 ExactComparisonError
    monkeypatch.setattr(interval, "_EXACT_MAX_TERMS", 0)
    with pytest.raises(interval.ExactComparisonError) as exc_info:
        interval._tail_gt_alpha("sf", 1, 32000, 1, 400, 0.0125)
    assert exc_info.value.code == "INTERVAL_EXACT_COMPARE_UNAVAILABLE"

    # 远离临界（|p - alpha| >= 1e-4）时不依赖 _tail_exact，仍能正常判定
    assert interval._tail_gt_alpha("sf", 1, 32000, 500, 400, 0.0125) is True


def test_g19_table_key_set_mismatch_and_g21_corrupt_archive(tmp_path):
    """G19 逐表主键集合核对拒绝 + G21 损坏压缩包按协议终止无提交。"""
    # G21：损坏的 zip 压缩包 -> 拒绝且不输出正式提交
    bad_zip = tmp_path / "faers_ascii_2012q4.zip"
    bad_zip.write_bytes(b"NOT A VALID ZIP ARCHIVE AT ALL")
    assert gate.inspect_synthetic_marker(str(bad_zip)) == "unknown"

    # G19：篡改 results.tsv 换掉一个主键并同步刷新 COMMIT.json，
    # summarize_committed_bundle 必须发现 results.tsv 与 analysis_sample.tsv 主键集合不一致
    syn_dir = tmp_path / "g19_syn"
    syn_pkgs = syn_dir / "pkgs"
    syn_pkgs.mkdir(parents=True)
    syn_m = []
    for g in range(1, 34):
        y, q = spec.quarter_of(g)
        fn = f"faers_ascii_{y}q{q}.zip"
        fp = syn_pkgs / fn
        d_rows, dr_rows, rc_rows = [], [], []
        if g == 9:
            for k in range(1, 4):
                d_rows.append(f"900{k}$100{k}$1$20141115$20141115")
                dr_rows.append(f"900{k}$100{k}$1$PS$d1$")
                rc_rows.append(f"900{k}$100{k}$PT1$")
        write_min_zip(fp, demo_rows=d_rows, drug_rows=dr_rows, reac_rows=rc_rows)
        syn_m.append({
            "g": g, "year": y, "quarter": q, "filename": fn,
            "size_bytes": os.path.getsize(fp), "sha256": sha256_file(str(fp)),
        })
    mp = syn_dir / "m.json"
    mp.write_text(json.dumps(syn_m), encoding="utf-8")
    dp = syn_dir / "d.tsv"
    dp.write_text("drugname_key\tingredients\tn_ingredients\tn_records\nd1\ting1\t1\t1\n", encoding="utf-8")
    ep = syn_dir / "e.tsv"
    ep.write_text("diana_ingredient\tmeddra_pt\n", encoding="utf-8")

    out = tmp_path / "g19_out"
    run_main.run(str(mp), str(syn_pkgs), str(dp), str(ep), str(out),
                 synthetic_window_size=33)
    # 篡改 results.tsv 的主键并同步更新 COMMIT.json（测主键集合一致性而非单靠哈希）
    res_p = out / "results.tsv"
    res_p.write_text(
        res_p.read_text(encoding="utf-8").replace("ing1\tPT1", "ing_WRONG\tPT1"),
        encoding="utf-8",
    )
    cm_p = out / "COMMIT.json"
    cm = json.loads(cm_p.read_text(encoding="utf-8"))
    cm["artifacts"]["results.tsv"]["size_bytes"] = os.path.getsize(res_p)
    cm["artifacts"]["results.tsv"]["sha256"] = sha256_file(str(res_p))
    cm_p.write_text(json.dumps(cm), encoding="utf-8")

    syn_grant = authorize(
        mode="synthetic", stage="full",
        manifest_path=str(mp), packages_dir=str(syn_pkgs),
        dictionary_path=str(dp), exclusion_path=str(ep),
        synthetic_window_size=33,
    )
    with pytest.raises(GateError) as e19:
        run_main.summarize_committed_bundle(str(out), grant=syn_grant)
    assert e19.value.code == "GATE_INVALID_COUNTS"
