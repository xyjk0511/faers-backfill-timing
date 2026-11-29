"""独立验收记录签发脚本（GATE_CONTRACT.md 第二节、第八节、G6、G16）。

要求：
- 对照独立冻结的必需测试清单（完整 nodeid 集合，位于修复目录之外，默认指向不存在位置）。
- 用 python -I -X utf8 启动独立子进程执行 pytest，通过内存插件收集精确的
  collected/passed/failed/skipped/xfailed/deselected 与完整 executed_nodeids。
- 测试目录为空、0 个测试、收集错误、通过数 < 收集数、存在未批准 skip/xfail/deselect、
  nodeid 缺失/重复/不匹配，一律以非零码退出且不写验收记录。
- pytest 失败或异常后，绝不切换备用运行器。
- 所有布尔字段写严格 JSON 布尔值，所有计数字段写严格非布尔整数。
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from gate import (
    ANALYSIS_DIR,
    DEFAULT_REQUIRED_TESTS_PATH,
    PROJECT_ID,
    GateError,
    atomic_write_text,
    collect_code_files,
    compute_nodeid_ast_sha256,
    current_environment,
    exit_code_for,
    load_required_tests_with_ast,
    sha256_bytes,
    verify_required_tests_ast,
)

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

_PYTEST_DRIVER_CODE = r"""
import json, sys, pytest

report_path = sys.argv[1]
pytest_args = sys.argv[2:]

class Recorder:
    def __init__(self):
        self.collected = []
        self.collection_errors = []
        self.deselected = []
        self.outcomes = {}

    def pytest_collection_modifyitems(self, session, config, items):
        self.collected = [it.nodeid for it in items]

    def pytest_collectreport(self, report):
        if report.failed:
            self.collection_errors.append(report.nodeid)

    def pytest_deselected(self, items):
        self.deselected.extend(it.nodeid for it in items)

    def pytest_runtest_logreport(self, report):
        if report.when == "call":
            if getattr(report, "wasxfail", None) is not None:
                self.outcomes[report.nodeid] = "xfailed"
            else:
                self.outcomes[report.nodeid] = report.outcome
        elif report.when == "setup" and report.outcome in ("failed", "skipped"):
            if getattr(report, "wasxfail", None) is not None:
                self.outcomes[report.nodeid] = "xfailed"
            else:
                self.outcomes[report.nodeid] = report.outcome
        elif report.when == "teardown" and report.outcome == "failed":
            self.outcomes[report.nodeid] = "failed"

rec = Recorder()
rc = pytest.main(pytest_args, plugins=[rec])
payload = {
    "returncode": int(rc),
    "collected": rec.collected,
    "collection_errors": rec.collection_errors,
    "deselected": rec.deselected,
    "outcomes": rec.outcomes,
}
with open(report_path, "w", encoding="utf-8") as f:
    json.dump(payload, f, ensure_ascii=False, indent=1, sort_keys=True)
sys.exit(int(rc))
"""


def issue_acceptance(
    *,
    required_tests_path: str,
    test_dir: str,
    code_root: str,
    out_path: str,
    log_out: str = None,
    extra_pytest_args: list = None,
) -> dict:
    """运行真实 pytest 并核对独立必需测试清单与测试源码摘要，全部通过后才原子签发验收记录。"""
    req_nodeids, req_ast_map, req_sha = load_required_tests_with_ast(required_tests_path)
    test_dir_abs = os.path.abspath(test_dir)
    if not os.path.isdir(test_dir_abs):
        raise GateError(
            "GATE_ACCEPTANCE_INVALID", "test_dir_exists",
            expected="existing test directory", actual=test_dir_abs
        )

    code_files = collect_code_files(code_root)
    env_info = current_environment()

    with tempfile.TemporaryDirectory(prefix="p03_acc_") as td:
        rep_path = os.path.join(td, "pytest_report.json")
        # 始终使用相对当前工作目录（code_root 的父目录）的标准 nodeid 形态
        run_cwd = os.path.dirname(os.path.abspath(code_root))
        rel_test_dir = os.path.relpath(test_dir_abs, run_cwd).replace("\\", "/")
        pytest_args = [rel_test_dir, "-q", "-p", "no:cacheprovider"]
        if extra_pytest_args:
            pytest_args.extend(extra_pytest_args)

        cmd = [
            sys.executable, "-I", "-X", "utf8",
            "-c", _PYTEST_DRIVER_CODE, rep_path, *pytest_args
        ]
        proc = subprocess.run(
            cmd,
            cwd=run_cwd,
            capture_output=True,
            creationflags=CREATE_NO_WINDOW,
        )
        stdout_text = proc.stdout.decode("utf-8", errors="replace")
        stderr_text = proc.stderr.decode("utf-8", errors="replace")
        combined_log = (stdout_text + "\n" + stderr_text).encode("utf-8")
        log_sha = sha256_bytes(combined_log)
        if log_out:
            atomic_write_text(log_out, combined_log.decode("utf-8"))

        if not os.path.isfile(rep_path):
            raise GateError(
                "GATE_ACCEPTANCE_INVALID", "pytest_report_generated",
                expected="pytest report JSON", actual=f"rc={proc.returncode}",
                detail="pytest 异常终止，绝不切换备用运行器"
            )
        rep = json.loads(open(rep_path, "r", encoding="utf-8").read())

    collected = rep.get("collected", [])
    coll_errors = rep.get("collection_errors", [])
    deselected = rep.get("deselected", [])
    outcomes = rep.get("outcomes", {})

    if proc.returncode != 0 or rep.get("returncode") != 0:
        raise GateError(
            "GATE_ACCEPTANCE_INVALID", "pytest_returncode",
            expected=0, actual=proc.returncode,
            detail="pytest 未通过，不签发验收记录，绝不切换备用运行器"
        )
    if coll_errors:
        raise GateError(
            "GATE_ACCEPTANCE_INVALID", "pytest_collection_errors",
            expected=0, actual=len(coll_errors)
        )
    if not collected:
        raise GateError(
            "GATE_ACCEPTANCE_INVALID", "pytest_collected_nonempty",
            expected=">0", actual=0
        )
    if deselected:
        raise GateError(
            "GATE_ACCEPTANCE_INVALID", "pytest_deselected",
            expected=0, actual=len(deselected)
        )

    passed_count = sum(1 for v in outcomes.values() if v == "passed")
    failed_count = sum(1 for v in outcomes.values() if v == "failed")
    skipped_count = sum(1 for v in outcomes.values() if v == "skipped")
    xfailed_count = sum(1 for v in outcomes.values() if v == "xfailed")
    executed_nodeids = sorted(outcomes.keys())

    if len(collected) != len(set(collected)):
        raise GateError(
            "GATE_REQUIRED_TESTS_MISMATCH", "collected_unique",
            expected="unique nodeids", actual=len(collected)
        )
    if passed_count != len(collected) or failed_count or skipped_count or xfailed_count:
        raise GateError(
            "GATE_ACCEPTANCE_INVALID", "pytest_all_passed",
            expected={"passed": len(collected), "failed": 0, "skipped": 0, "xfailed": 0},
            actual={"passed": passed_count, "failed": failed_count,
                    "skipped": skipped_count, "xfailed": xfailed_count}
        )
    if set(executed_nodeids) != set(req_nodeids):
        missing = sorted(set(req_nodeids) - set(executed_nodeids))
        extra = sorted(set(executed_nodeids) - set(req_nodeids))
        raise GateError(
            "GATE_REQUIRED_TESTS_MISMATCH", "executed_vs_required_nodeids",
            expected=f"{len(req_nodeids)} required nodeids",
            actual={"missing": missing[:5], "extra": extra[:5]}
        )

    # 核对每个必需测试的函数源码规范化 AST SHA-256（同名测试被换成 assert True 即拒签）
    actual_ast_map = verify_required_tests_ast(code_root, req_ast_map)

    record = {
        "schema_version": 2,
        "project": PROJECT_ID,
        "runner": "pytest",
        "fallback_used": False,
        "passed": True,
        "returncode": 0,
        "collected_count": int(len(collected)),
        "passed_count": int(passed_count),
        "failed_count": int(failed_count),
        "skipped_count": int(skipped_count),
        "xfailed_count": int(xfailed_count),
        "deselected_count": int(len(deselected)),
        "required_tests_sha256": req_sha,
        "required_nodeids": sorted(req_nodeids),
        "executed_nodeids": executed_nodeids,
        "executed_nodeids_ast_sha256": actual_ast_map,
        "code_files": code_files,
        "environment": env_info,
        "command": ["python", "-I", "-X", "utf8", "-m", "pytest", *pytest_args],
        "log_sha256": log_sha,
    }
    atomic_write_text(
        out_path,
        json.dumps(record, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
    )
    return record


def write_candidate_required_tests(test_dir: str, code_root: str, out_path: str) -> list:
    """收集全部 pytest nodeid 并附加测试函数源码规范化 AST SHA-256，写出候选必需清单。"""
    test_dir_abs = os.path.abspath(test_dir)
    run_cwd = os.path.dirname(os.path.abspath(code_root))
    rel_test_dir = os.path.relpath(test_dir_abs, run_cwd).replace("\\", "/")
    with tempfile.TemporaryDirectory(prefix="p03_col_") as td:
        rep_path = os.path.join(td, "collect_report.json")
        cmd = [
            sys.executable, "-I", "-X", "utf8",
            "-c", _PYTEST_DRIVER_CODE, rep_path,
            rel_test_dir, "--collect-only", "-q", "-p", "no:cacheprovider",
        ]
        proc = subprocess.run(
            cmd, cwd=run_cwd, capture_output=True, creationflags=CREATE_NO_WINDOW
        )
        if proc.returncode != 0 or not os.path.isfile(rep_path):
            raise GateError(
                "GATE_ACCEPTANCE_INVALID", "collect_candidate_tests",
                expected=0, actual=proc.returncode,
                detail=proc.stderr.decode("utf-8", errors="replace")[:300],
            )
        rep = json.loads(open(rep_path, "r", encoding="utf-8").read())
    nodeids = sorted(set(rep.get("collected", [])))
    lines = []
    for nid in nodeids:
        ast_sha = compute_nodeid_ast_sha256(code_root, nid)
        lines.append(f"{nid}\t{ast_sha}")
    atomic_write_text(out_path, "\n".join(lines) + "\n")
    return nodeids


def main():
    ap = argparse.ArgumentParser(description="签发 p03-faers 验收记录")
    ap.add_argument("--required-tests", default=DEFAULT_REQUIRED_TESTS_PATH)
    ap.add_argument("--test-dir", default=os.path.join(ANALYSIS_DIR, "tests"))
    ap.add_argument("--code-root", default=ANALYSIS_DIR)
    ap.add_argument("--out", default=None)
    ap.add_argument("--log-out", default=None)
    ap.add_argument("--write-candidate-list", default=None,
                    help="生成含测试源码 AST 摘要的候选 required_tests.txt")
    args = ap.parse_args()
    try:
        if args.write_candidate_list:
            nids = write_candidate_required_tests(
                args.test_dir, args.code_root, args.write_candidate_list
            )
            print(
                f"[acceptance] WROTE {len(nids)} nodeids with AST digests -> {args.write_candidate_list}",
                flush=True,
            )
            return
        if not args.out:
            raise GateError(
                "GATE_ACCEPTANCE_INVALID", "cli.out",
                expected="--out path", actual=None,
            )
        rec = issue_acceptance(
            required_tests_path=args.required_tests,
            test_dir=args.test_dir,
            code_root=args.code_root,
            out_path=args.out,
            log_out=args.log_out,
        )
        print(
            f"[acceptance] PASSED {rec['passed_count']}/{rec['collected_count']} -> {args.out}",
            flush=True,
        )
    except GateError as e:
        print(str(e), file=sys.stderr, flush=True)
        sys.exit(exit_code_for(e))
    except Exception as e:
        print(f"[GATE_ACCEPTANCE_ERROR] {e}", file=sys.stderr, flush=True)
        sys.exit(24)


if __name__ == "__main__":
    main()
