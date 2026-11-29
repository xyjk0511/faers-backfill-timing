"""统一闸门与放行判定本体（GATE_CONTRACT.md v2）。

设计原则：
- 唯一放行函数：authorize(...)，不设 _for_test / _if_needed 变体。
- 不依赖 Python 私有类或随机 token 防伪造；信任根位于修复目录之外，
  放行函数验证完整引用链：
    根摘要 -> release.json -> (prereg_seal.json -> PREREG.md,
                              acceptance.json -> 代码集合/环境版本/必需测试集,
                              冻结输入清单 -> frozen/PACKAGES_frozen.tsv 与输入角色哈希)
- 读取顺序严格三段：
    1) 凭据预检只读控制文件；失败时真实数据字节读取次数严格为 0。
    2) 预检通过后核对输入完整性（合成模式先查合成标记再读字节算哈希；
       真实模式逐项核对 56 包、词典、排除表及派生文件，并确认无合成标记）。
    3) 分析消费的必须是已绑定的同一对象；提交前再次复核输入未发生变更。
- 多文件结果通过独占暂存目录 + 原子改名 + 完成记录 COMMIT.json 提交。
"""
import ast
import csv
from dataclasses import dataclass, field
import hashlib
import io
import json
import os
import platform
import re
import sys
import zipfile

from spec import FROZEN_G_LOCK, H_MIN, M, W, quarter_of

PROJECT_ID = "p03-faers"
ANALYSIS_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(ANALYSIS_DIR)

# 默认信任根路径指向本文件夹之外不存在的位置，因此真实模式默认一律拒绝。
DEFAULT_ROOT_DIGEST_PATH = os.path.abspath(
    os.path.join(PROJECT_ROOT, "..", "_unsealed_external_trust_root",
                 "p03_faers_root_digest.sha256")
)
DEFAULT_REQUIRED_TESTS_PATH = os.path.abspath(
    os.path.join(PROJECT_ROOT, "..", "_unsealed_external_trust_root",
                 "p03_faers_required_tests.txt")
)
DEFAULT_RELEASE_PATH = os.path.join(PROJECT_ROOT, "release.json")
DEFAULT_PREREG_SEAL_PATH = os.path.join(PROJECT_ROOT, "prereg_seal.json")
DEFAULT_PREREG_PATH = os.path.abspath(
    os.path.join(PROJECT_ROOT, "..", "_unsealed_external_trust_root",
                 "p03_faers_prereg_explicit_required.md")
)
DEFAULT_ACCEPTANCE_PATH = os.path.join(PROJECT_ROOT, "acceptance.json")
DEFAULT_FROZEN_PACKAGES_TSV = os.path.join(
    PROJECT_ROOT, "frozen", "PACKAGES_frozen.tsv"
)

SYNTHETIC_MARKER_NAME = "SYNTHETIC_MARKER.txt"
# 精确匹配已登记的合成标记文本，严禁前缀匹配（防 synthetic-UNKNOWN 蒙混过关）
KNOWN_SYNTHETIC_MARKERS = frozenset({
    "synthetic",
    "synthetic faers test",
    "synthetic faers package; not real data",
})
VALID_MODES = frozenset({"real", "synthetic"})
VALID_STAGES = frozenset({
    "ingest", "frame", "risk_set", "sample", "estimate",
    "descriptive", "sensitivity", "timing", "full",
})
# 各阶段权威产物集合（写入端与消费端共用，调用者不得自选如 unrelated.txt）
FULL_STAGE_ARTIFACTS = frozenset({
    "frame_F.tsv", "risk_set_U.tsv", "analysis_sample.tsv",
    "stage_manifest.json", "results.tsv", "step_ledger.tsv",
    "harpaz_reference.tsv", "sensitivity.json", "run_meta.json",
    "verdict.txt",
})
UNDECIDABLE_EARLY_ARTIFACTS = frozenset({"run_meta.json", "verdict.txt"})
TIMING_STAGE_ARTIFACTS = frozenset({
    "frame_F.tsv", "risk_set_U.tsv", "analysis_sample.tsv",
    "stage_manifest.json", "run_meta.json",
})
STAGE_REQUIRED_ARTIFACTS = {
    "full": FULL_STAGE_ARTIFACTS,
    "timing": TIMING_STAGE_ARTIFACTS,
}
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_QUARTER_RE = re.compile(r"^(\d{4})Q([1-4])$")

# 关键配置文件名：若出现在 code_root 内，必须纳入 code_files 集合核验
_CONFIG_FILENAMES = frozenset({
    "pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini",
    "gate_entrypoints.json",
})
# 仅排除缓存与非代码产物目录，保留如 _shared/ 等可导入子目录
_EXCLUDED_CODE_DIRS = frozenset({
    "__pycache__", ".pytest_cache", ".git", ".hypothesis",
    "_synthetic", "_timing",
})
# 授权阶段整块读入并核验过的输入字节缓存（id(grant) -> {norm_path: bytes}），防 TOCTOU
_GRANT_INPUT_BYTES: dict = {}

# 第 6 版预注册与封存派生表对应的 Harpaz 外部参照映射表冻结摘要
# （仅当真实模式排除表命中封存排除表 e04de573... 时作为独立冻结基线启用）
SEALED_HARPAZ_EXCLUSION_SHA256 = (
    "e04de573712c77d110e33091192ef8c56875252fc2b0622db656bf2210f4f0c2"
)
SEALED_HARPAZ_REFERENCE_SPECS = {
    "harpaz_pairs_mapped": {
        "filename": "harpaz_pairs_mapped.tsv",
        "size_bytes": 8019,
        "sha256": "bb001d3f0f1460a7ab46a0e511f0675b46f35fede61509505a8b503fc6ea09b6",
    },
    "harpaz_event_to_pt": {
        "filename": "harpaz_event_to_pt.tsv",
        "size_bytes": 20234,
        "sha256": "a1acfbed63d7ef960d068bd7184446eb35d403e42c35704ccbbfcdd13eaaba36",
    },
}


class GateError(RuntimeError):
    """结构化闸门异常：带固定错误码、检查项、期望值与实际值。"""

    def __init__(self, code: str, check: str, expected=None, actual=None,
                 detail: str = ""):
        self.code = str(code)
        self.check = str(check)
        self.expected = expected
        self.actual = actual
        self.detail = str(detail)
        msg = f"[{self.code}] {self.check}: expected={expected!r}, actual={actual!r}"
        if self.detail:
            msg += f" ({self.detail})"
        super().__init__(msg)


def exit_code_for(exc: BaseException) -> int:
    """将闸门/完整性异常映射为固定的非零命令行退出码。"""
    if isinstance(exc, GateError):
        c = exc.code
        if c.startswith(("GATE_ROOT_", "GATE_RELEASE_", "GATE_SEAL_",
                         "GATE_PREREG_", "GATE_ACCEPTANCE_", "GATE_CODE_",
                         "GATE_ENV_", "GATE_REQUIRED_TESTS_", "GATE_MISSING_GRANT",
                         "GATE_INVALID_GRANT", "GATE_WRONG_", "GATE_STAGE_",
                         "GATE_INCOMPLETE_", "GATE_PENDING_")):
            return 20
        if c.startswith(("GATE_MANIFEST_", "GATE_INPUT_", "GATE_UNBOUND_",
                         "GATE_MARKER_", "GATE_PROVENANCE_")):
            return 21
        if c.startswith(("GATE_SPEC_", "GATE_MODE_", "GATE_COLUMNS_",
                         "GATE_INVALID_COUNTS")):
            return 22
        if c.startswith(("GATE_OUTPUT_", "GATE_COMMIT_", "GATE_BUNDLE_",
                         "GATE_CONCURRENCY_")):
            return 23
        return 20
    return 24


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _canonical_json(obj) -> bytes:
    return json.dumps(
        obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _norm_path(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def _is_strict_int(val) -> bool:
    return type(val) is int


def _is_strict_bool(val) -> bool:
    return type(val) is bool


def _is_valid_sha256(val) -> bool:
    return isinstance(val, str) and bool(_HEX64_RE.match(val))


def _validate_safe_filename(fn: str, check_name: str) -> str:
    if not isinstance(fn, str) or not fn.strip():
        raise GateError(
            "GATE_MANIFEST_INVALID", check_name,
            expected="non-empty relative filename", actual=fn
        )
    if fn != fn.strip():
        raise GateError(
            "GATE_MANIFEST_INVALID", check_name,
            expected="filename without leading/trailing whitespace", actual=fn
        )
    if os.path.isabs(fn) or "/" in fn or "\\" in fn or ".." in fn or ":" in fn:
        raise GateError(
            "GATE_MANIFEST_INVALID", check_name,
            expected="safe single-segment filename without path traversal",
            actual=fn
        )
    return fn


def collect_code_files(code_root: str = ANALYSIS_DIR) -> dict:
    """收集代码根目录下的全部执行文件、测试文件与配置文件的精确 SHA-256 集合。

    包含可导入子目录（如 _shared/stats.py），仅跳过缓存/产物目录。
    """
    root = os.path.abspath(code_root)
    if not os.path.isdir(root):
        raise GateError(
            "GATE_CODE_SET_MISMATCH", "code_root_exists",
            expected="existing directory", actual=root
        )
    files = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in _EXCLUDED_CODE_DIRS
        )
        for fn in sorted(filenames):
            if fn.endswith((".pyc", ".pyo")):
                continue
            if fn.endswith(".py") or fn.lower() in _CONFIG_FILENAMES:
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, root).replace("\\", "/")
                files[rel] = sha256_file(full)
    return files


def _verify_loaded_modules_in_code_root(code_root: str, actual_files: dict):
    """核对当前进程已加载的本项目受控模块与入口清单模块全部位于 code_root 内（防参数指向另一目录）。"""
    root_norm = _norm_path(code_root)
    root_prefix = root_norm + os.sep
    # 1. 本闸门模块自身所在文件必须位于 code_root 内
    gate_file = os.path.abspath(__file__)
    gate_norm = _norm_path(gate_file)
    if not (gate_norm.startswith(root_prefix) and os.path.relpath(gate_file, code_root).replace("\\", "/") in actual_files):
        raise GateError(
            "GATE_CODE_SET_MISMATCH", "code_root_vs_loaded_gate",
            expected=os.path.dirname(gate_file), actual=os.path.abspath(code_root),
            detail="验收核对的 code_root 必须包含当前进程实际加载的受控代码",
        )
    # 2. 枚举入口清单 + 核心模块中当前进程已加载的模块，核对其 __file__ 均在 code_root 内且被纳入集合
    ep_path = os.path.join(ANALYSIS_DIR, "gate_entrypoints.json")
    watched = {"gate", "spec", "parse", "states", "counts", "frame",
               "interval", "run_main", "sensitivity", "acceptance",
               "reference_enum"}
    if os.path.isfile(ep_path):
        try:
            ep_obj = json.loads(open(ep_path, "r", encoding="utf-8").read())
            for item in ep_obj.get("entrypoints", []):
                mname = item.get("module")
                if isinstance(mname, str) and mname:
                    watched.add(mname)
        except Exception:
            pass
    for mod_name in sorted(watched):
        mod = sys.modules.get(mod_name)
        if mod is None:
            continue
        mf = getattr(mod, "__file__", None)
        if not mf:
            continue
        mf_abs = os.path.abspath(mf)
        mf_norm = _norm_path(mf_abs)
        if not mf_norm.startswith(root_prefix):
            raise GateError(
                "GATE_CODE_SET_MISMATCH", f"loaded_module_outside_code_root:{mod_name}",
                expected=os.path.abspath(code_root), actual=mf_abs,
            )
        rel = os.path.relpath(mf_abs, code_root).replace("\\", "/")
        if rel not in actual_files:
            raise GateError(
                "GATE_CODE_SET_MISMATCH", f"loaded_module_missing_in_code_set:{mod_name}",
                expected=rel, actual="missing",
            )


def compute_nodeid_ast_sha256(code_root: str, nodeid: str) -> str:
    """计算单个必需测试 nodeid 函数源码的规范化 AST SHA-256（防同名空断言替换）。"""
    parts = nodeid.split("::")
    if len(parts) < 2:
        raise GateError(
            "GATE_REQUIRED_TESTS_MISMATCH", "required_test_nodeid_format",
            expected="path/to/test.py::test_name", actual=nodeid,
        )
    rel_file = parts[0].replace("\\", "/")
    root_abs = os.path.abspath(code_root)
    # 兼容 nodeid 以 analysis/tests/... 或 tests/... 开头
    candidates = [
        os.path.join(root_abs, rel_file),
        os.path.join(os.path.dirname(root_abs), rel_file),
    ]
    if rel_file.startswith("analysis/"):
        candidates.insert(0, os.path.join(root_abs, rel_file[len("analysis/"):]))
    full_path = next((p for p in candidates if os.path.isfile(p)), None)
    if full_path is None:
        raise GateError(
            "GATE_REQUIRED_TESTS_MISMATCH", f"required_test_file:{nodeid}",
            expected="existing test file", actual=rel_file,
        )
    try:
        src = open(full_path, "r", encoding="utf-8-sig").read()
        tree = ast.parse(src, filename=rel_file)
    except Exception as e:
        raise GateError(
            "GATE_REQUIRED_TESTS_MISMATCH", f"required_test_ast_parse:{nodeid}",
            expected="valid Python AST", actual=str(e),
        ) from e

    chain = [p.split("[", 1)[0] for p in parts[1:]]
    body = tree.body
    target_node = None
    for idx, sym in enumerate(chain):
        is_last = (idx == len(chain) - 1)
        matched = None
        for node in body:
            if is_last and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == sym:
                matched = node
                break
            if (not is_last) and isinstance(node, ast.ClassDef) and node.name == sym:
                matched = node
                break
        if matched is None:
            raise GateError(
                "GATE_REQUIRED_TESTS_MISMATCH", f"required_test_symbol:{nodeid}",
                expected=sym, actual="not found",
            )
        if is_last:
            target_node = matched
        else:
            body = matched.body
    canonical = ast.dump(target_node, annotate_fields=True, include_attributes=False)
    return sha256_bytes(canonical.encode("utf-8"))


def verify_required_tests_ast(code_root: str, req_ast_map: dict) -> dict:
    """核对 code_root 中每个必需测试函数源码的规范化 AST SHA-256 与冻结清单一致。"""
    actual_map = {}
    for nid, want_sha in sorted(req_ast_map.items()):
        got_sha = compute_nodeid_ast_sha256(code_root, nid)
        if got_sha != want_sha:
            raise GateError(
                "GATE_REQUIRED_TESTS_MISMATCH", f"required_test_ast_sha256:{nid}",
                expected=want_sha, actual=got_sha,
                detail="测试函数源码 AST 摘要与冻结必需清单不符（疑似同名替换为空断言）",
            )
        actual_map[nid] = got_sha
    return actual_map


def current_environment() -> dict:
    """获取当前实际解释器与关键依赖的实际版本（不用锁文件哈希代替）。"""
    env = {"python_version": platform.python_version()}
    for mod_name in ("numpy", "pytest"):
        try:
            mod = __import__(mod_name)
            env[mod_name] = str(getattr(mod, "__version__", "unknown"))
        except Exception:
            env[mod_name] = None
    return env


def load_required_tests_with_ast(path: str) -> tuple:
    """读取独立冻结的必需测试清单（每行 `<nodeid>\\t<ast_sha256>`），返回 (ordered_list, ast_map, sha256)。"""
    if not path or not os.path.isfile(path):
        raise GateError(
            "GATE_REQUIRED_TESTS_MISSING", "required_tests_file_exists",
            expected="existing required_tests file", actual=path
        )
    raw = open(path, "rb").read()
    digest = sha256_bytes(raw)
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        raise GateError(
            "GATE_REQUIRED_TESTS_INVALID", "required_tests_utf8",
            expected="valid UTF-8", actual=str(e)
        ) from e
    nodeids = []
    ast_map = {}
    seen = set()
    for ln, line in enumerate(text.splitlines(), start=1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split("\t") if "\t" in s else s.split()
        if len(parts) != 2 or "::" not in parts[0] or not _is_valid_sha256(parts[1].lower()):
            raise GateError(
                "GATE_REQUIRED_TESTS_INVALID", f"required_tests_format:line_{ln}",
                expected="<nodeid>\\t<64-hex ast_sha256>", actual=s,
            )
        nid, ast_sha = parts[0].strip(), parts[1].strip().lower()
        if nid in seen:
            raise GateError(
                "GATE_REQUIRED_TESTS_INVALID", "required_tests_unique",
                expected="unique nodeids", actual=nid
            )
        seen.add(nid)
        nodeids.append(nid)
        ast_map[nid] = ast_sha
    if not nodeids:
        raise GateError(
            "GATE_REQUIRED_TESTS_MISSING", "required_tests_nonempty",
            expected=">=1 required test nodeid", actual=0
        )
    return nodeids, ast_map, digest


def load_required_tests(path: str) -> tuple:
    """读取独立冻结的必需测试清单，返回 (ordered_list, sha256)。"""
    nodeids, _ast_map, digest = load_required_tests_with_ast(path)
    return nodeids, digest


def load_frozen_packages_tsv(path: str) -> tuple:
    """读取冻结的季度包元数据表，返回 (rows_list, sha256)。"""
    if not path or not os.path.isfile(path):
        raise GateError(
            "GATE_SPEC_CONFLICT", "frozen_packages_tsv_exists",
            expected="existing frozen PACKAGES_frozen.tsv", actual=path
        )
    raw = open(path, "rb").read()
    digest = sha256_bytes(raw)
    lines = raw.decode("utf-8").splitlines()
    if not lines:
        raise GateError(
            "GATE_SPEC_CONFLICT", "frozen_packages_tsv_nonempty",
            expected="non-empty TSV", actual=0
        )
    hdr = [c.strip().lower() for c in lines[0].split("\t")]
    need = ["g", "quarter", "filename", "size_bytes", "sha256"]
    if hdr != need:
        raise GateError(
            "GATE_SPEC_CONFLICT", "frozen_packages_tsv_header",
            expected=need, actual=hdr
        )
    rows = []
    for ln_no, line in enumerate(lines[1:], start=2):
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) != 5:
            raise GateError(
                "GATE_SPEC_CONFLICT", "frozen_packages_tsv_row",
                expected="5 columns", actual=len(parts), detail=f"line {ln_no}"
            )
        g = int(parts[0].strip())
        q_str = parts[1].strip()
        m = _QUARTER_RE.match(q_str)
        if not m:
            raise GateError(
                "GATE_SPEC_CONFLICT", "frozen_packages_tsv_quarter",
                expected="YYYYQN", actual=q_str
            )
        y, q = int(m.group(1)), int(m.group(2))
        fn = _validate_safe_filename(parts[2].strip(), "frozen_filename")
        sz = int(parts[3].strip())
        sha = parts[4].strip().lower()
        if sz <= 0 or not _is_valid_sha256(sha):
            raise GateError(
                "GATE_SPEC_CONFLICT", "frozen_packages_tsv_values",
                expected="positive size and 64-hex sha256",
                actual={"g": g, "size_bytes": sz, "sha256": sha}
            )
        rows.append({
            "g": g, "year": y, "quarter": q, "quarter_str": q_str,
            "filename": fn, "size_bytes": sz, "sha256": sha
        })
    return rows, digest


def inspect_synthetic_marker(source) -> str:
    """检查包/目录的合成标记状态。

    返回：
      "synthetic" : 存在 SYNTHETIC_MARKER.txt 且内容匹配已知合法合成标记
      "missing"   : 不存在 SYNTHETIC_MARKER.txt
      "unknown"   : 存在 SYNTHETIC_MARKER.txt 但内容为空或非已知合法合成标记
    注意：对 zip 只读中央目录与该微小标记成员，不读业务表成员也不算全包哈希。
    """
    if isinstance(source, zipfile.ZipFile):
        hits = [
            n for n in source.namelist()
            if n.replace("\\", "/").rsplit("/", 1)[-1] == SYNTHETIC_MARKER_NAME
        ]
        if not hits:
            return "missing"
        try:
            raw = source.read(hits[0])
        except Exception:
            return "unknown"
    elif isinstance(source, str) and os.path.isdir(source):
        mp = os.path.join(source, SYNTHETIC_MARKER_NAME)
        if not os.path.isfile(mp):
            return "missing"
        with open(mp, "rb") as f:
            raw = f.read(1024)
    elif isinstance(source, str) and os.path.isfile(source):
        try:
            with zipfile.ZipFile(source, "r") as zf:
                return inspect_synthetic_marker(zf)
        except Exception:
            return "unknown"
    else:
        return "unknown"

    try:
        text = raw.decode("utf-8").strip().lower()
    except UnicodeDecodeError:
        return "unknown"
    if not text:
        return "unknown"
    if text in KNOWN_SYNTHETIC_MARKERS:
        return "synthetic"
    return "unknown"


@dataclass(frozen=True)
class GateGrant:
    """放行凭据（透明数据结构，不依赖私有类或随机 token 防伪造）。"""
    project: str
    mode: str
    stage: str
    run_id: str
    window_size: int
    fixture_only: bool
    bound_inputs: dict
    provenance: dict
    approved_stages: tuple = field(default_factory=tuple)
    blocked_stages: dict = field(default_factory=dict)
    trust_root_paths: dict = field(default_factory=dict)


def _read_json_obj(path: str, missing_code: str, invalid_code: str,
                   check_name: str) -> tuple:
    if not path or not os.path.isfile(path):
        raise GateError(
            missing_code, check_name,
            expected="existing JSON file", actual=path
        )
    raw = open(path, "rb").read()
    digest = sha256_bytes(raw)
    try:
        obj = json.loads(raw.decode("utf-8"))
    except Exception as e:
        raise GateError(
            invalid_code, check_name,
            expected="valid UTF-8 JSON", actual=str(e)
        ) from e
    if not isinstance(obj, dict):
        raise GateError(
            invalid_code, check_name,
            expected="JSON object", actual=type(obj).__name__
        )
    return obj, digest


def _verify_acceptance_record(acc: dict, required_tests_path: str,
                              code_root: str) -> str:
    """逐项核对验收记录（合同第二节、G4、G5、G6、G16），返回 code_set_sha256。"""
    if acc.get("project") != PROJECT_ID:
        raise GateError(
            "GATE_ACCEPTANCE_INVALID", "acceptance.project",
            expected=PROJECT_ID, actual=acc.get("project")
        )
    passed = acc.get("passed")
    if not _is_strict_bool(passed) or passed is not True:
        raise GateError(
            "GATE_ACCEPTANCE_INVALID", "acceptance.passed",
            expected=True, actual=passed,
            detail="must be JSON boolean true (strings/ints rejected)"
        )
    for k in ("collected_count", "passed_count", "failed_count",
              "skipped_count", "xfailed_count", "deselected_count"):
        v = acc.get(k)
        if not _is_strict_int(v) or v < 0:
            raise GateError(
                "GATE_ACCEPTANCE_INVALID", f"acceptance.{k}",
                expected="non-negative integer (not bool)", actual=v
            )
    if acc["collected_count"] <= 0:
        raise GateError(
            "GATE_ACCEPTANCE_INVALID", "acceptance.collected_count",
            expected=">0", actual=acc["collected_count"]
        )
    if acc["passed_count"] != acc["collected_count"]:
        raise GateError(
            "GATE_ACCEPTANCE_INVALID", "acceptance.passed_count",
            expected=acc["collected_count"], actual=acc["passed_count"]
        )
    for k in ("failed_count", "skipped_count", "xfailed_count",
              "deselected_count"):
        if acc[k] != 0:
            raise GateError(
                "GATE_ACCEPTANCE_INVALID", f"acceptance.{k}",
                expected=0, actual=acc[k]
            )
    if acc.get("runner") != "pytest":
        raise GateError(
            "GATE_ACCEPTANCE_INVALID", "acceptance.runner",
            expected="pytest", actual=acc.get("runner")
        )
    if acc.get("fallback_used") is not False or not _is_strict_bool(acc.get("fallback_used")):
        raise GateError(
            "GATE_ACCEPTANCE_INVALID", "acceptance.fallback_used",
            expected=False, actual=acc.get("fallback_used")
        )
    rc = acc.get("returncode")
    if not _is_strict_int(rc) or rc != 0:
        raise GateError(
            "GATE_ACCEPTANCE_INVALID", "acceptance.returncode",
            expected=0, actual=rc
        )

    # 独立冻结的必需测试清单与测试函数规范化 AST 源码摘要核对
    req_nodeids, req_ast_map, req_sha = load_required_tests_with_ast(required_tests_path)
    if acc.get("required_tests_sha256") != req_sha:
        raise GateError(
            "GATE_REQUIRED_TESTS_MISMATCH", "acceptance.required_tests_sha256",
            expected=req_sha, actual=acc.get("required_tests_sha256")
        )
    exec_nodeids = acc.get("executed_nodeids")
    if not isinstance(exec_nodeids, list) or not all(isinstance(x, str) for x in exec_nodeids):
        raise GateError(
            "GATE_ACCEPTANCE_INVALID", "acceptance.executed_nodeids",
            expected="list[str]", actual=type(exec_nodeids).__name__
        )
    if len(exec_nodeids) != len(set(exec_nodeids)):
        raise GateError(
            "GATE_REQUIRED_TESTS_MISMATCH", "acceptance.executed_nodeids_unique",
            expected="no duplicate nodeids", actual=len(exec_nodeids)
        )
    if set(exec_nodeids) != set(req_nodeids):
        missing = sorted(set(req_nodeids) - set(exec_nodeids))
        extra = sorted(set(exec_nodeids) - set(req_nodeids))
        raise GateError(
            "GATE_REQUIRED_TESTS_MISMATCH", "acceptance.executed_nodeids_set",
            expected=f"{len(req_nodeids)} required nodeids",
            actual={"missing": missing[:5], "extra": extra[:5]}
        )
    if acc["collected_count"] != len(req_nodeids):
        raise GateError(
            "GATE_REQUIRED_TESTS_MISMATCH", "acceptance.collected_vs_required",
            expected=len(req_nodeids), actual=acc["collected_count"]
        )

    # 代码与测试文件集合精确相等核对，且必须绑定当前进程实际加载的受控模块（HIGH 3）
    recorded_files = acc.get("code_files")
    if not isinstance(recorded_files, dict) or not recorded_files:
        raise GateError(
            "GATE_CODE_SET_MISMATCH", "acceptance.code_files",
            expected="non-empty dict", actual=type(recorded_files).__name__
        )
    actual_files = collect_code_files(code_root)
    _verify_loaded_modules_in_code_root(code_root, actual_files)
    if set(actual_files.keys()) != set(recorded_files.keys()):
        added = sorted(set(actual_files) - set(recorded_files))
        removed = sorted(set(recorded_files) - set(actual_files))
        raise GateError(
            "GATE_CODE_SET_MISMATCH", "code_file_set_exact",
            expected=f"{len(recorded_files)} recorded files",
            actual={"added": added[:5], "removed": removed[:5]}
        )
    for rel, rec_sha in recorded_files.items():
        if not _is_valid_sha256(rec_sha) or actual_files[rel] != rec_sha:
            raise GateError(
                "GATE_CODE_SET_MISMATCH", f"code_file_sha256:{rel}",
                expected=rec_sha, actual=actual_files[rel]
            )

    # 实时核对每个必需测试的函数源码规范化 AST SHA-256（防同名空断言替换）
    verify_required_tests_ast(code_root, req_ast_map)
    rec_ast_map = acc.get("executed_nodeids_ast_sha256")
    if not isinstance(rec_ast_map, dict) or rec_ast_map != req_ast_map:
        raise GateError(
            "GATE_REQUIRED_TESTS_MISMATCH", "acceptance.executed_nodeids_ast_sha256",
            expected="matching AST sha256 map", actual=type(rec_ast_map).__name__,
        )

    # 实际运行环境与依赖版本核对
    rec_env = acc.get("environment")
    if not isinstance(rec_env, dict):
        raise GateError(
            "GATE_ENV_VERSION_MISMATCH", "acceptance.environment",
            expected="dict", actual=type(rec_env).__name__
        )
    cur_env = current_environment()
    for k in ("python_version", "numpy", "pytest"):
        if rec_env.get(k) != cur_env.get(k):
            raise GateError(
                "GATE_ENV_VERSION_MISMATCH", f"environment.{k}",
                expected=rec_env.get(k), actual=cur_env.get(k)
            )
    return sha256_bytes(_canonical_json(actual_files))


def _parse_manifest_structure(manifest_path: str, mode: str,
                              expected_window_size: int):
    """解析并校验清单结构（只读清单文件本身，不碰数据文件字节）。

    返回 (pkg_entries, role_entries, manifest_sha256)。
    role_entries 为 dict: role -> entry_dict（仅结构化对象清单存在）。
    """
    if not manifest_path or not os.path.isfile(manifest_path):
        raise GateError(
            "GATE_MANIFEST_MISSING", "manifest_file_exists",
            expected="existing manifest file", actual=manifest_path
        )
    raw = open(manifest_path, "rb").read()
    if not raw.strip():
        raise GateError(
            "GATE_MANIFEST_EMPTY", "manifest_nonempty",
            expected="non-empty JSON", actual="empty file"
        )
    manifest_sha = sha256_bytes(raw)
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except Exception as e:
        raise GateError(
            "GATE_MANIFEST_INVALID", "manifest_json",
            expected="valid JSON", actual=str(e)
        ) from e

    role_entries = {}
    if isinstance(parsed, dict):
        if not parsed:
            raise GateError(
                "GATE_MANIFEST_EMPTY", "manifest_nonempty",
                expected="non-empty manifest object", actual={}
            )
        # 禁止清单自报规格覆盖字段
        for forbidden_key in ("window_size", "W", "M", "H", "sample_max",
                              "seed", "alpha"):
            if forbidden_key in parsed:
                raise GateError(
                    "GATE_SPEC_CONFLICT", f"manifest.{forbidden_key}",
                    expected="no spec override in manifest",
                    actual=parsed[forbidden_key]
                )
        pkg_list = parsed.get("packages")
        if not isinstance(pkg_list, list) or not pkg_list:
            raise GateError(
                "GATE_MANIFEST_EMPTY", "manifest.packages",
                expected="non-empty list of packages", actual=pkg_list
            )
        for role in ("dictionary", "exclusion"):
            entry = parsed.get(role)
            if mode == "real":
                if not isinstance(entry, dict):
                    raise GateError(
                        "GATE_MANIFEST_INVALID", f"manifest.{role}",
                        expected="dict entry with filename, size_bytes, sha256",
                        actual=entry
                    )
            if isinstance(entry, dict):
                role_entries[role] = entry
        for role in ("harpaz_pairs_mapped", "harpaz_event_to_pt"):
            entry = parsed.get(role)
            if entry is not None:
                if not isinstance(entry, dict):
                    raise GateError(
                        "GATE_MANIFEST_INVALID", f"manifest.{role}",
                        expected="dict entry with filename, size_bytes, sha256",
                        actual=entry,
                    )
                role_entries[role] = entry
        derived = parsed.get("derived_files")
        if derived is not None:
            if not isinstance(derived, list):
                raise GateError(
                    "GATE_MANIFEST_INVALID", "manifest.derived_files",
                    expected="list", actual=type(derived).__name__
                )
            for idx, item in enumerate(derived):
                if not isinstance(item, dict):
                    raise GateError(
                        "GATE_MANIFEST_INVALID", f"manifest.derived_files[{idx}]",
                        expected="dict", actual=type(item).__name__
                    )
                role_entries[f"derived:{idx}"] = item
    elif isinstance(parsed, list):
        if mode == "real":
            raise GateError(
                "GATE_MANIFEST_INVALID", "real_manifest_schema",
                expected="role-separated JSON object (packages, dictionary, exclusion)",
                actual="list"
            )
        if not parsed:
            raise GateError(
                "GATE_MANIFEST_EMPTY", "manifest_nonempty",
                expected="non-empty list", actual=[]
            )
        pkg_list = parsed
    else:
        raise GateError(
            "GATE_MANIFEST_INVALID", "manifest_type",
            expected="JSON object or list", actual=type(parsed).__name__
        )

    # 校验每个包条目的结构（禁止 window_size 自报、要求完整字段与 64 位 sha256）
    if len(pkg_list) != expected_window_size:
        raise GateError(
            "GATE_MANIFEST_INVALID", "manifest_package_count",
            expected=expected_window_size, actual=len(pkg_list)
        )
    seen_g = set()
    seen_fn = set()
    norm_pkgs = []
    for idx, m in enumerate(pkg_list):
        if not isinstance(m, dict):
            raise GateError(
                "GATE_MANIFEST_INVALID", f"packages[{idx}]",
                expected="dict", actual=type(m).__name__
            )
        if "window_size" in m:
            raise GateError(
                "GATE_SPEC_CONFLICT", f"packages[{idx}].window_size",
                expected="no self-declared window_size in manifest",
                actual=m["window_size"]
            )
        g = m.get("g")
        if not _is_strict_int(g) or not (1 <= g <= expected_window_size):
            raise GateError(
                "GATE_MANIFEST_INVALID", f"packages[{idx}].g",
                expected=f"int in 1..{expected_window_size}", actual=g
            )
        if g in seen_g:
            raise GateError(
                "GATE_MANIFEST_INVALID", "manifest_duplicate_g",
                expected="unique g", actual=g
            )
        seen_g.add(g)
        ey, eq = quarter_of(g)
        yr, qt = m.get("year"), m.get("quarter")
        if not _is_strict_int(yr) or not _is_strict_int(qt) or (yr, qt) != (ey, eq):
            raise GateError(
                "GATE_MANIFEST_INVALID", f"packages[g={g}].quarter",
                expected=(ey, eq), actual=(yr, qt)
            )
        fn = _validate_safe_filename(m.get("filename"), f"packages[g={g}].filename")
        expect_fn = f"faers_ascii_{ey}q{eq}.zip"
        if fn.lower() != expect_fn.lower():
            raise GateError(
                "GATE_MANIFEST_INVALID", f"packages[g={g}].filename_matches_g",
                expected=expect_fn, actual=fn
            )
        fn_key = fn.lower()
        if fn_key in seen_fn:
            raise GateError(
                "GATE_MANIFEST_INVALID", "manifest_duplicate_filename",
                expected="unique filename", actual=fn
            )
        seen_fn.add(fn_key)
        sz = m.get("size_bytes")
        if not _is_strict_int(sz) or sz <= 0:
            raise GateError(
                "GATE_MANIFEST_INVALID", f"packages[g={g}].size_bytes",
                expected="positive integer", actual=sz
            )
        if "sha256" not in m or not _is_valid_sha256(m.get("sha256")):
            raise GateError(
                "GATE_MANIFEST_HASH_MISSING", f"packages[g={g}].sha256",
                expected="64-char lowercase hex sha256",
                actual=m.get("sha256")
            )
        norm_pkgs.append({
            "g": g, "year": ey, "quarter": eq,
            "filename": fn, "size_bytes": sz, "sha256": m["sha256"],
        })

    # 精确集合校验：g 必须恰好为 1..expected_window_size
    if seen_g != set(range(1, expected_window_size + 1)):
        raise GateError(
            "GATE_MANIFEST_INVALID", "manifest_g_exact_set",
            expected=f"1..{expected_window_size}", actual=sorted(seen_g)
        )

    # 校验角色文件（词典、排除表、派生文件）条目格式
    for role, entry in role_entries.items():
        # 待作者决定的派生文件（如 filename=None 且 status="PENDING_AUTHOR_DECISION" 的 RxNorm）
        # 不挡不需要它的主分析阶段，只在实际请求对应敏感性项时拒绝（HIGH 2）
        if (role.startswith("derived:")
                and entry.get("filename") is None
                and entry.get("status") == "PENDING_AUTHOR_DECISION"):
            entry["_pending"] = True
            continue
        _validate_safe_filename(entry.get("filename"), f"manifest.{role}.filename")
        sz = entry.get("size_bytes")
        if not _is_strict_int(sz) or sz <= 0:
            raise GateError(
                "GATE_MANIFEST_INVALID", f"manifest.{role}.size_bytes",
                expected="positive integer", actual=sz
            )
        if "sha256" not in entry or not _is_valid_sha256(entry.get("sha256")):
            raise GateError(
                "GATE_MANIFEST_HASH_MISSING", f"manifest.{role}.sha256",
                expected="64-char lowercase hex sha256",
                actual=entry.get("sha256")
            )
        if role == "exclusion" and "expected_unique_pairs" in entry:
            exp_n = entry.get("expected_unique_pairs")
            if not _is_strict_int(exp_n) or exp_n < 0:
                raise GateError(
                    "GATE_MANIFEST_INVALID", "manifest.exclusion.expected_unique_pairs",
                    expected="non-negative integer", actual=exp_n,
                )

    norm_pkgs.sort(key=lambda r: r["g"])
    return norm_pkgs, role_entries, manifest_sha


def _extract_exclusion_pair_set(raw_bytes: bytes) -> set:
    """从排除表内存字节提取唯一 (成分, PT) 集合（与 run_main.load_exclusion 同口径）。"""
    text = raw_bytes.decode("utf-8")
    rd = csv.DictReader(io.StringIO(text, newline=""), delimiter="\t")
    cols = [(c or "").lstrip("\ufeff").strip().lower() for c in (rd.fieldnames or [])]
    if "diana_ingredient" in cols and "meddra_pt" in cols:
        ik = rd.fieldnames[cols.index("diana_ingredient")]
        pk = rd.fieldnames[cols.index("meddra_pt")]
    elif "diana_ingredients" in cols and "meddra_pt" in cols:
        ik = rd.fieldnames[cols.index("diana_ingredients")]
        pk = rd.fieldnames[cols.index("meddra_pt")]
    else:
        raise GateError(
            "GATE_MANIFEST_INVALID", "exclusion.columns",
            expected=["diana_ingredient(s)", "meddra_pt"], actual=rd.fieldnames,
        )
    excl = set()
    for row in rd:
        pt = (row.get(pk) or "").strip().upper()
        if not pt:
            continue
        for ing in (row.get(ik) or "").split("|"):
            ing = ing.strip()
            if ing:
                excl.add((ing, pt))
    return excl


def _count_exclusion_unique_pairs(raw_bytes: bytes) -> int:
    """从排除表内存字节统计唯一 (成分, PT) 对数（与 run_main.load_exclusion 同口径）。"""
    return len(_extract_exclusion_pair_set(raw_bytes))


def _norm_harpaz_token(s) -> str:
    return " ".join((s or "").strip().lower().split())


def parse_harpaz_reference_bytes(pairs_raw: bytes, events_raw: bytes) -> dict:
    """解析并严格校验 Harpaz 参照对映射表与事件 PT 清单表。

    强制校验：
    1. 必需列齐全、无残缺行；
    2. label 必须为 positive 或 negative；
    3. 同一规范化 (drug_concept_name, event_concept_name) 键不得重复，
       若同时出现矛盾标签（positive vs negative）立即抛 GATE_SPEC_CONFLICT；
    4. 已映射对的事件必须在事件 PT 表中存在非空 PT 清单。
    """
    ev_rd = csv.DictReader(
        io.StringIO(events_raw.decode("utf-8"), newline=""), delimiter="\t"
    )
    ev_cols = [(c or "").lstrip("\ufeff").strip().lower() for c in (ev_rd.fieldnames or [])]
    if "event_concept_name" not in ev_cols or "meddra_pt" not in ev_cols:
        raise GateError(
            "GATE_MANIFEST_INVALID", "harpaz_event_to_pt.columns",
            expected=["event_concept_name", "meddra_pt"], actual=ev_rd.fieldnames,
        )
    ek = ev_rd.fieldnames[ev_cols.index("event_concept_name")]
    pk = ev_rd.fieldnames[ev_cols.index("meddra_pt")]
    ev2pts = {}
    for row_idx, row in enumerate(ev_rd, start=2):
        ev_raw = (row.get(ek) or "").strip()
        pt = (row.get(pk) or "").strip().upper()
        if not ev_raw and not pt:
            continue
        if not ev_raw or not pt:
            raise GateError(
                "GATE_MANIFEST_INVALID", "harpaz_event_to_pt.incomplete_row",
                expected="non-empty event_concept_name and meddra_pt",
                actual={"line": row_idx, "event": ev_raw, "pt": pt},
            )
        ev2pts.setdefault(_norm_harpaz_token(ev_raw), set()).add(pt)

    pr_rd = csv.DictReader(
        io.StringIO(pairs_raw.decode("utf-8"), newline=""), delimiter="\t"
    )
    pr_cols = [(c or "").lstrip("\ufeff").strip().lower() for c in (pr_rd.fieldnames or [])]
    need = ("drug_concept_name", "diana_ingredients", "event_concept_name", "label")
    if not all(c in pr_cols for c in need):
        raise GateError(
            "GATE_MANIFEST_INVALID", "harpaz_pairs_mapped.columns",
            expected=list(need), actual=pr_rd.fieldnames,
        )
    dk = pr_rd.fieldnames[pr_cols.index("drug_concept_name")]
    ik = pr_rd.fieldnames[pr_cols.index("diana_ingredients")]
    e2k = pr_rd.fieldnames[pr_cols.index("event_concept_name")]
    lk = pr_rd.fieldnames[pr_cols.index("label")]

    seen_keys = {}
    mapped_pairs = []
    expanded = set()
    n_total = 0
    n_unmapped = 0
    for row_idx, row in enumerate(pr_rd, start=2):
        drug_name = (row.get(dk) or "").strip()
        ev_name = (row.get(e2k) or "").strip()
        raw_ing = (row.get(ik) or "").strip()
        label = (row.get(lk) or "").strip().lower()
        if not drug_name and not ev_name and not raw_ing and not label:
            continue
        if not drug_name or not ev_name:
            raise GateError(
                "GATE_MANIFEST_INVALID", "harpaz_reference.incomplete_row",
                expected="non-empty drug_concept_name and event_concept_name",
                actual={"line": row_idx, "drug": drug_name, "event": ev_name},
            )
        if label not in ("positive", "negative"):
            raise GateError(
                "GATE_MANIFEST_INVALID", "harpaz_reference.invalid_label",
                expected=["negative", "positive"],
                actual={"line": row_idx, "drug": drug_name, "event": ev_name, "label": label},
            )
        pair_key = (_norm_harpaz_token(drug_name), _norm_harpaz_token(ev_name))
        if pair_key in seen_keys:
            prev = seen_keys[pair_key]
            if prev["label"] != label:
                raise GateError(
                    "GATE_SPEC_CONFLICT", "harpaz_reference.conflicting_label",
                    expected=prev["label"],
                    actual=label,
                    detail=(
                        f"同一药物-事件键 ({drug_name!r}, {ev_name!r}) 同时存在矛盾标签 "
                        f"({prev['label']} vs {label}，行 {prev['line']} 与行 {row_idx})"
                    ),
                )
            raise GateError(
                "GATE_MANIFEST_INVALID", "harpaz_reference.duplicate_pair",
                expected="unique (drug_concept_name, event_concept_name)",
                actual={"line": row_idx, "prev_line": prev["line"],
                        "drug": drug_name, "event": ev_name},
            )
        seen_keys[pair_key] = {
            "line": row_idx, "drug": drug_name, "event": ev_name, "label": label,
        }
        n_total += 1
        if not raw_ing or raw_ing.upper() == "UNMAPPED":
            n_unmapped += 1
            continue
        ings = frozenset(
            s.strip() for s in re.split(r"[;|]", raw_ing)
            if s.strip() and s.strip().upper() != "NA"
        )
        if not ings:
            n_unmapped += 1
            continue
        ev_norm = _norm_harpaz_token(ev_name)
        pts = frozenset(ev2pts.get(ev_norm, ()))
        if not pts:
            raise GateError(
                "GATE_MANIFEST_INVALID", "harpaz_reference.missing_event_pts",
                expected=f"PT list for event {ev_name!r}", actual=None,
            )
        for ing in ings:
            for pt in pts:
                expanded.add((ing, pt))
        mapped_pairs.append({
            "drug_concept_name": drug_name,
            "diana_ingredients": ";".join(sorted(ings)),
            "ingredients": ings,
            "event_concept_name": ev_name,
            "ev_norm": ev_norm,
            "label": label,
            "pts": pts,
        })
    mapped_pairs.sort(key=lambda r: (r["drug_concept_name"], r["event_concept_name"]))
    return {
        "mapped_pairs": mapped_pairs,
        "n_total": n_total,
        "n_unmapped": n_unmapped,
        "expanded": expanded,
        "ev2pts": ev2pts,
    }


def _expand_harpaz_reference_bytes(pairs_raw: bytes, events_raw: bytes) -> set:
    """将 harpaz_pairs_mapped.tsv 与 harpaz_event_to_pt.tsv 展开为 (成分, PT) 集合，用于与冻结排除表交叉核验。"""
    return parse_harpaz_reference_bytes(pairs_raw, events_raw)["expanded"]


def _find_frozen_harpaz_spec(role: str, role_entries: dict,
                             rel_obj: dict = None,
                             exclusion_sha: str = None,
                             mode: str = "synthetic") -> dict:
    """查找 Harpaz 参照映射表在清单、放行记录或封存排除表中的冻结规格。"""
    spec_out = {}
    entry = role_entries.get(role)
    if not isinstance(entry, dict):
        for r_key, r_val in role_entries.items():
            if (r_key.startswith("derived:") and isinstance(r_val, dict)
                    and not r_val.get("_pending")
                    and r_val.get("role") in (role, f"derived_{role}")):
                entry = r_val
                break
    if isinstance(entry, dict):
        if entry.get("filename"):
            spec_out["filename"] = entry["filename"]
        if _is_strict_int(entry.get("size_bytes")):
            spec_out["size_bytes"] = entry["size_bytes"]
        if _is_valid_sha256(entry.get("sha256")):
            spec_out["sha256"] = entry["sha256"]
    if isinstance(rel_obj, dict):
        for rk in (f"{role}_sha256", f"frozen_{role}_sha256"):
            rv = rel_obj.get(rk)
            if rv is not None:
                if not _is_valid_sha256(rv):
                    raise GateError(
                        "GATE_RELEASE_INVALID", f"release.{rk}",
                        expected="64-char lowercase hex sha256", actual=rv,
                    )
                if "sha256" in spec_out and spec_out["sha256"] != rv:
                    raise GateError(
                        "GATE_SPEC_CONFLICT", f"release_vs_manifest.{role}",
                        expected=spec_out["sha256"], actual=rv,
                    )
                spec_out["sha256"] = rv
    if mode == "real" and exclusion_sha == SEALED_HARPAZ_EXCLUSION_SHA256:
        sealed = SEALED_HARPAZ_REFERENCE_SPECS.get(role)
        if sealed:
            for k, v in sealed.items():
                if k in spec_out and spec_out[k] != v:
                    raise GateError(
                        "GATE_SPEC_CONFLICT", f"sealed_harpaz.{role}.{k}",
                        expected=v, actual=spec_out[k],
                    )
                spec_out.setdefault(k, v)
    return spec_out


def _verify_harpaz_reference_tsv_file(ref_path: str) -> list:
    """核验已提交结果包内 harpaz_reference.tsv 的结构与无矛盾/重复参照键约束。"""
    need = (
        "drug_concept_name", "diana_ingredients", "event_concept_name",
        "label", "n_pts", "Q_A", "Q_B", "Q_Bp", "delta",
    )
    with open(ref_path, "r", encoding="utf-8", newline="") as f:
        rd = csv.DictReader(f, delimiter="\t")
        if rd.fieldnames is None or not all(c in rd.fieldnames for c in need):
            raise GateError(
                "GATE_BUNDLE_CORRUPT", "harpaz_reference.columns",
                expected=list(need), actual=rd.fieldnames,
            )
        seen_keys = {}
        rows_out = []
        for row_idx, row in enumerate(rd, start=2):
            drug = (row.get("drug_concept_name") or "").strip()
            ev = (row.get("event_concept_name") or "").strip()
            lbl = (row.get("label") or "").strip().lower()
            if drug or lbl:
                if not drug or not ev:
                    raise GateError(
                        "GATE_BUNDLE_CORRUPT", "harpaz_reference.incomplete_row",
                        expected="non-empty drug_concept_name and event_concept_name",
                        actual={"line": row_idx, "drug": drug, "event": ev},
                    )
                if lbl not in ("positive", "negative"):
                    raise GateError(
                        "GATE_BUNDLE_CORRUPT", "harpaz_reference.invalid_label",
                        expected=["negative", "positive"],
                        actual={"line": row_idx, "drug": drug, "event": ev, "label": lbl},
                    )
                pk = (_norm_harpaz_token(drug), _norm_harpaz_token(ev))
                if pk in seen_keys:
                    prev = seen_keys[pk]
                    if prev["label"] != lbl:
                        raise GateError(
                            "GATE_BUNDLE_CORRUPT", "harpaz_reference.conflicting_label",
                            expected=prev["label"], actual=lbl,
                            detail=(
                                f"结果表 harpaz_reference.tsv 同一药物-事件键 ({drug!r}, {ev!r}) "
                                f"同时存在矛盾标签 ({prev['label']} vs {lbl})"
                            ),
                        )
                    raise GateError(
                        "GATE_BUNDLE_CORRUPT", "harpaz_reference.duplicate_pair",
                        expected="unique (drug_concept_name, event_concept_name)",
                        actual={"line": row_idx, "prev_line": prev["line"],
                                "drug": drug, "event": ev},
                    )
                seen_keys[pk] = {"line": row_idx, "label": lbl}
            rows_out.append(row)
    return rows_out


def _read_file_bytes_and_sha(path: str, expected_sz: int, expected_sha: str, label: str) -> tuple:
    """一次性整块读入内存并校验大小与 SHA-256，返回 (raw_bytes, size, sha256)。"""
    if not path or not os.path.isfile(path):
        raise GateError(
            "GATE_INPUT_MISSING", label,
            expected="existing file", actual=path
        )
    raw = open(path, "rb").read()
    actual_sz = len(raw)
    if actual_sz != expected_sz:
        raise GateError(
            "GATE_INPUT_SIZE_MISMATCH", f"{label}.size_bytes",
            expected=expected_sz, actual=actual_sz
        )
    actual_sha = sha256_bytes(raw)
    if actual_sha != expected_sha:
        raise GateError(
            "GATE_INPUT_HASH_MISMATCH", f"{label}.sha256",
            expected=expected_sha, actual=actual_sha
        )
    return raw, actual_sz, actual_sha


def _resolve_derived_file_path(entry: dict, *, bound_aux_files: dict = None,
                               search_dirs: tuple = ()) -> str:
    fn = entry["filename"]
    role = entry.get("role")
    if isinstance(bound_aux_files, dict) and role in bound_aux_files and bound_aux_files[role]:
        cand = bound_aux_files[role]
        if os.path.basename(cand).lower() != fn.lower():
            raise GateError(
                "GATE_UNBOUND_INPUT_PATH", f"derived.{role}.filename",
                expected=fn, actual=os.path.basename(cand),
            )
        return cand
    for d in search_dirs:
        if d:
            p = os.path.join(d, fn)
            if os.path.isfile(p):
                return p
    return os.path.join(search_dirs[0], fn) if search_dirs and search_dirs[0] else fn


def _verify_against_frozen_tsv(norm_pkgs: list, frozen_rows: list):
    """核对季度包列表与冻结参考表逐项完全一致（项数、g、季度、文件名、字节数、SHA-256）。"""
    if len(norm_pkgs) != len(frozen_rows):
        raise GateError(
            "GATE_MANIFEST_INVALID", "manifest_vs_frozen_count",
            expected=len(frozen_rows), actual=len(norm_pkgs)
        )
    frozen_sorted = sorted(frozen_rows, key=lambda r: r["g"])
    for mp, fp in zip(norm_pkgs, frozen_sorted):
        if (mp["g"] != fp["g"]
                or mp["year"] != fp["year"]
                or mp["quarter"] != fp["quarter"]
                or mp["filename"].lower() != fp["filename"].lower()
                or mp["size_bytes"] != fp["size_bytes"]
                or mp["sha256"] != fp["sha256"]):
            raise GateError(
                "GATE_MANIFEST_INVALID", f"manifest_vs_frozen_g{fp['g']}",
                expected={
                    "g": fp["g"], "filename": fp["filename"],
                    "size_bytes": fp["size_bytes"], "sha256": fp["sha256"]
                },
                actual={
                    "g": mp["g"], "filename": mp["filename"],
                    "size_bytes": mp["size_bytes"], "sha256": mp["sha256"]
                }
            )


_SEAL_ERRATA_FIELD_ALIASES = {
    "frozen_input_manifest_sha256": "frozen_input_manifest_sha256",
    "frozen_inputs.frozen_input_manifest_sha256": "frozen_input_manifest_sha256",
    "frozen_packages_tsv_sha256": "frozen_packages_tsv_sha256",
    "frozen_inputs.frozen_packages_tsv_sha256": "frozen_packages_tsv_sha256",
}


def _get_seal_registered_digest(seal_obj: dict, canon_field: str):
    """读取 prereg_seal.json 中登记的指定摘要字段，返回 (found, value)。"""
    fi = seal_obj.get("frozen_inputs")
    if isinstance(fi, dict) and canon_field in fi:
        return True, fi.get(canon_field)
    if canon_field in seal_obj:
        return True, seal_obj.get(canon_field)
    return False, None


def _parse_seal_errata(rel_obj: dict, seal_obj: dict) -> dict:
    """校验 release.json 的可选字段 seal_errata（列表，每项含 field/registered/corrected/basis）。

    仅当 field 已在 prereg_seal.json 中登记且 registered 等于回执原值时接受；
    其余任何未登记字段、缺字段、格式非法或原值不匹配均拒绝。"""
    errata_raw = rel_obj.get("seal_errata")
    if errata_raw is None:
        return {}
    if not isinstance(errata_raw, list):
        raise GateError(
            "GATE_SEAL_ERRATA_INVALID", "release.seal_errata",
            expected="list", actual=type(errata_raw).__name__,
        )
    parsed = {}
    for idx, item in enumerate(errata_raw):
        if not isinstance(item, dict):
            raise GateError(
                "GATE_SEAL_ERRATA_INVALID", f"seal_errata[{idx}]",
                expected="dict with field, registered, corrected, basis",
                actual=type(item).__name__,
            )
        field_raw = item.get("field")
        if not isinstance(field_raw, str) or field_raw not in _SEAL_ERRATA_FIELD_ALIASES:
            raise GateError(
                "GATE_SEAL_ERRATA_INVALID", f"seal_errata[{idx}].field",
                expected=sorted(_SEAL_ERRATA_FIELD_ALIASES),
                actual=field_raw,
            )
        canon = _SEAL_ERRATA_FIELD_ALIASES[field_raw]
        if canon in parsed:
            raise GateError(
                "GATE_SEAL_ERRATA_INVALID", f"seal_errata[{idx}].duplicate",
                expected=f"unique erratum for {canon}", actual=field_raw,
            )
        reg = item.get("registered")
        corr = item.get("corrected")
        basis = item.get("basis")
        if not _is_valid_sha256(reg):
            raise GateError(
                "GATE_SEAL_ERRATA_INVALID", f"seal_errata[{idx}].registered",
                expected="64-char lowercase hex sha256", actual=reg,
            )
        if not _is_valid_sha256(corr):
            raise GateError(
                "GATE_SEAL_ERRATA_INVALID", f"seal_errata[{idx}].corrected",
                expected="64-char lowercase hex sha256", actual=corr,
            )
        if not isinstance(basis, str) or not basis.strip():
            raise GateError(
                "GATE_SEAL_ERRATA_INVALID", f"seal_errata[{idx}].basis",
                expected="non-empty string", actual=basis,
            )
        found, seal_val = _get_seal_registered_digest(seal_obj, canon)
        if not found or not isinstance(seal_val, str) or not seal_val.strip():
            raise GateError(
                "GATE_SEAL_ERRATA_INVALID", f"seal_errata.{canon}.unregistered",
                expected="field registered in prereg_seal.json",
                actual=field_raw,
            )
        if reg != seal_val:
            raise GateError(
                "GATE_SEAL_ERRATA_MISMATCH", f"seal_errata.{canon}.registered",
                expected=seal_val, actual=reg,
            )
        parsed[canon] = {
            "field": canon,
            "registered": reg,
            "corrected": corr,
            "basis": basis.strip(),
        }
    return parsed


def authorize(
    *,
    mode: str,
    stage: str = "full",
    manifest_path: str = None,
    packages_dir: str = None,
    dictionary_path: str = None,
    exclusion_path: str = None,
    harpaz_pairs_path: str = None,
    harpaz_events_path: str = None,
    synthetic_window_size: int = None,
    spec_overrides: dict = None,
    root_digest_path: str = None,
    release_path: str = None,
    prereg_seal_path: str = None,
    prereg_path: str = None,
    acceptance_path: str = None,
    required_tests_path: str = None,
    frozen_packages_tsv_path: str = None,
    code_root: str = None,
    allow_single_package_synthetic: bool = False,
    bound_packages: list = None,
    bound_aux_files: dict = None,
    fixture_only: bool = False,
) -> GateGrant:
    """唯一放行函数（合同第一节、第二节、第三节）。

    所有受保护入口的第一步都经此函数或校验此函数产出的 GateGrant。
    """
    if mode not in VALID_MODES:
        raise GateError(
            "GATE_MODE_UNKNOWN", "mode",
            expected=sorted(VALID_MODES), actual=mode
        )
    if stage not in VALID_STAGES:
        raise GateError(
            "GATE_STAGE_UNKNOWN", "stage",
            expected=sorted(VALID_STAGES), actual=stage
        )
    if (harpaz_pairs_path is None) != (harpaz_events_path is None):
        raise GateError(
            "GATE_INPUT_MISSING", "harpaz_reference_paths",
            expected="both harpaz_pairs_path and harpaz_events_path or neither",
            actual={
                "harpaz_pairs_path": harpaz_pairs_path,
                "harpaz_events_path": harpaz_events_path,
            },
        )
    eff_aux_files = dict(bound_aux_files) if isinstance(bound_aux_files, dict) else {}
    if harpaz_pairs_path:
        eff_aux_files.setdefault("harpaz_pairs_mapped", harpaz_pairs_path)
    if harpaz_events_path:
        eff_aux_files.setdefault("harpaz_event_to_pt", harpaz_events_path)

    code_root_eff = os.path.abspath(code_root or ANALYSIS_DIR)

    # =====================================================================
    # 真实模式：第一段 凭据预检（零数据字节读取）-> 第二段 完整性核对
    # =====================================================================
    if mode == "real":
        # 真实模式禁止任何规格覆盖或夹具标志
        if synthetic_window_size is not None:
            raise GateError(
                "GATE_SPEC_OVERRIDE_FORBIDDEN", "synthetic_window_size",
                expected=None, actual=synthetic_window_size
            )
        if spec_overrides is not None:
            raise GateError(
                "GATE_SPEC_OVERRIDE_FORBIDDEN", "spec_overrides",
                expected=None, actual=spec_overrides
            )
        if allow_single_package_synthetic or fixture_only or bound_packages:
            raise GateError(
                "GATE_SPEC_OVERRIDE_FORBIDDEN", "synthetic_fixture_flags",
                expected=False, actual=True
            )

        # 1. 根摘要（默认指向本文件夹之外不存在的位置）
        rd_path = root_digest_path or DEFAULT_ROOT_DIGEST_PATH
        if not os.path.isfile(rd_path):
            raise GateError(
                "GATE_ROOT_DIGEST_MISSING", "root_digest_exists",
                expected="existing external root digest file", actual=rd_path
            )
        root_digest = open(rd_path, "r", encoding="utf-8").read().strip().lower()
        if not _is_valid_sha256(root_digest):
            raise GateError(
                "GATE_ROOT_DIGEST_INVALID", "root_digest_format",
                expected="64-char lowercase hex sha256", actual=root_digest
            )

        # 2. release.json 实测哈希 == 根摘要
        rel_path = release_path or DEFAULT_RELEASE_PATH
        rel_obj, rel_sha = _read_json_obj(
            rel_path, "GATE_RELEASE_MISSING", "GATE_RELEASE_INVALID",
            "release.json"
        )
        if rel_sha != root_digest:
            raise GateError(
                "GATE_ROOT_DIGEST_MISMATCH", "release_vs_root_digest",
                expected=root_digest, actual=rel_sha
            )
        if rel_obj.get("project") != PROJECT_ID:
            raise GateError(
                "GATE_WRONG_PROJECT", "release.project",
                expected=PROJECT_ID, actual=rel_obj.get("project")
            )

        # 检查批准阶段、未完成项、待作者决定事项
        approved_stages = rel_obj.get("approved_stages")
        if not isinstance(approved_stages, list) or not all(
            isinstance(s, str) for s in approved_stages
        ):
            raise GateError(
                "GATE_RELEASE_INVALID", "release.approved_stages",
                expected="list[str]", actual=approved_stages
            )
        if stage not in approved_stages:
            raise GateError(
                "GATE_STAGE_NOT_APPROVED", "stage_in_approved_stages",
                expected=approved_stages, actual=stage
            )
        # 复合阶段预检：stage="full" 或 stage="timing" 时其必经子阶段也必须已批准（零读取原则）。
        _composite_required = {
            "full": (
                "ingest", "frame", "risk_set", "sample", "estimate",
                "descriptive", "sensitivity",
            ),
            "timing": (
                "ingest", "frame", "risk_set", "sample", "estimate",
            ),
        }
        if stage in _composite_required:
            missing = [s for s in _composite_required[stage] if s not in approved_stages]
            if missing:
                raise GateError(
                    "GATE_STAGE_NOT_APPROVED", "stage_in_approved_stages",
                    expected=approved_stages, actual=f"{stage} missing: {missing}"
                )
        blocked_stages = {}
        for field_name, err_code in (
            ("incomplete_items", "GATE_INCOMPLETE_ITEM_BLOCKED"),
            ("pending_author_decisions", "GATE_PENDING_DECISION_BLOCKED"),
        ):
            items = rel_obj.get(field_name)
            if not isinstance(items, list):
                raise GateError(
                    "GATE_RELEASE_INVALID", f"release.{field_name}",
                    expected="list", actual=type(items).__name__
                )
            for item in items:
                if not isinstance(item, dict):
                    raise GateError(
                        "GATE_RELEASE_INVALID", f"release.{field_name}[]",
                        expected="dict", actual=item
                    )
                blocks = item.get("blocks_stages", [])
                resolved = item.get("resolved", False)
                if not _is_strict_bool(resolved):
                    raise GateError(
                        "GATE_RELEASE_INVALID", f"release.{field_name}.resolved",
                        expected="bool", actual=resolved
                    )
                if not resolved:
                    for bs in blocks:
                        blocked_stages.setdefault(bs, (err_code, item))
                    if stage in blocks or "all" in blocks:
                        raise GateError(
                            err_code, f"{field_name}:{item.get('id', 'unknown')}",
                            expected="resolved=True", actual=item
                        )

        # 复合阶段预检：stage="full" 或 stage="timing" 时其必经子阶段不得被整阶段阻塞（零读取原则）。
        if stage in _composite_required:
            for req in _composite_required[stage]:
                if req in blocked_stages:
                    b_code, b_item = blocked_stages[req]
                    raise GateError(
                        b_code, f"stage_blocked:{req}",
                        expected="resolved=True", actual=b_item,
                    )

        # 3. prereg_seal.json 与 PREREG.md 引用链
        seal_path = prereg_seal_path or DEFAULT_PREREG_SEAL_PATH
        seal_obj, seal_sha = _read_json_obj(
            seal_path, "GATE_SEAL_MISSING", "GATE_SEAL_INVALID",
            "prereg_seal.json"
        )
        if rel_obj.get("prereg_seal_sha256") != seal_sha:
            raise GateError(
                "GATE_SEAL_MISMATCH", "release.prereg_seal_sha256",
                expected=rel_obj.get("prereg_seal_sha256"), actual=seal_sha
            )
        if not prereg_path:
            raise GateError(
                "GATE_PREREG_MISSING", "prereg_path",
                expected="explicit --prereg path to sealed PREREG.md",
                actual=None,
                detail="真实模式必须显式给出 --prereg，不得静默使用代码目录旧稿",
            )
        pr_path = prereg_path
        if not os.path.isfile(pr_path):
            raise GateError(
                "GATE_PREREG_MISSING", "prereg_file_exists",
                expected="existing PREREG.md", actual=pr_path
            )
        prereg_sha = sha256_file(pr_path)
        has_prereg_sha = "prereg_sha256" in seal_obj
        has_body_sha = "prereg_body_sha256" in seal_obj
        if has_prereg_sha and has_body_sha:
            v_legacy = seal_obj.get("prereg_sha256")
            v_body = seal_obj.get("prereg_body_sha256")
            if (not _is_valid_sha256(v_legacy)
                    or not _is_valid_sha256(v_body)
                    or v_legacy != v_body):
                raise GateError(
                    "GATE_PREREG_MISMATCH",
                    "seal.prereg_sha256_vs_prereg_body_sha256",
                    expected=v_body, actual=v_legacy,
                    detail="prereg_seal.json 同时含 prereg_sha256 与 prereg_body_sha256 但不一致或格式非法",
                )
            seal_prereg_sha = v_body
            seal_prereg_field = "seal.prereg_body_sha256"
        elif has_body_sha:
            seal_prereg_sha = seal_obj.get("prereg_body_sha256")
            seal_prereg_field = "seal.prereg_body_sha256"
        else:
            seal_prereg_sha = seal_obj.get("prereg_sha256")
            seal_prereg_field = "seal.prereg_sha256"
        if not _is_valid_sha256(seal_prereg_sha) or seal_prereg_sha != prereg_sha:
            raise GateError(
                "GATE_PREREG_MISMATCH", seal_prereg_field,
                expected=seal_prereg_sha, actual=prereg_sha
            )
        seal_errata_map = _parse_seal_errata(rel_obj, seal_obj)

        # 4. acceptance.json 引用链 + 代码集合 + 环境版本 + 必需测试集
        acc_path = acceptance_path or DEFAULT_ACCEPTANCE_PATH
        acc_obj, acc_sha = _read_json_obj(
            acc_path, "GATE_ACCEPTANCE_MISSING", "GATE_ACCEPTANCE_INVALID",
            "acceptance.json"
        )
        if rel_obj.get("acceptance_sha256") != acc_sha:
            raise GateError(
                "GATE_ACCEPTANCE_MISMATCH", "release.acceptance_sha256",
                expected=rel_obj.get("acceptance_sha256"), actual=acc_sha
            )
        req_tests_path = required_tests_path or DEFAULT_REQUIRED_TESTS_PATH
        code_set_sha = _verify_acceptance_record(
            acc_obj, req_tests_path, code_root_eff
        )

        # 5. 冻结输入清单引用链 + 冻结参考表比对（此时仍未读任何真实数据字节！）
        if not manifest_path:
            raise GateError(
                "GATE_MANIFEST_MISSING", "manifest_path",
                expected="path to frozen input manifest", actual=None
            )
        frozen_tsv_path = frozen_packages_tsv_path or DEFAULT_FROZEN_PACKAGES_TSV
        frozen_rows, frozen_tsv_sha = load_frozen_packages_tsv(frozen_tsv_path)
        has_seal_tsv, seal_tsv_sha = _get_seal_registered_digest(
            seal_obj, "frozen_packages_tsv_sha256"
        )
        if has_seal_tsv:
            err_tsv = seal_errata_map.get("frozen_packages_tsv_sha256")
            if err_tsv is not None:
                if err_tsv["corrected"] != frozen_tsv_sha:
                    raise GateError(
                        "GATE_SPEC_CONFLICT",
                        "seal_errata.frozen_packages_tsv_sha256.corrected",
                        expected=err_tsv["corrected"], actual=frozen_tsv_sha,
                    )
            elif seal_tsv_sha != frozen_tsv_sha:
                raise GateError(
                    "GATE_SPEC_CONFLICT", "seal.frozen_packages_tsv_sha256",
                    expected=seal_tsv_sha, actual=frozen_tsv_sha,
                )
        if rel_obj.get("frozen_packages_tsv_sha256") != frozen_tsv_sha:
            raise GateError(
                "GATE_SPEC_CONFLICT", "release.frozen_packages_tsv_sha256",
                expected=rel_obj.get("frozen_packages_tsv_sha256"),
                actual=frozen_tsv_sha
            )
        if len(frozen_rows) != FROZEN_G_LOCK:
            raise GateError(
                "GATE_SPEC_CONFLICT", "frozen_packages_tsv_count",
                expected=FROZEN_G_LOCK, actual=len(frozen_rows)
            )
        norm_pkgs, role_entries, manifest_sha = _parse_manifest_structure(
            manifest_path, mode="real", expected_window_size=FROZEN_G_LOCK
        )
        has_seal_man, seal_man_sha = _get_seal_registered_digest(
            seal_obj, "frozen_input_manifest_sha256"
        )
        if has_seal_man:
            err_man = seal_errata_map.get("frozen_input_manifest_sha256")
            if err_man is not None:
                if err_man["corrected"] != manifest_sha:
                    raise GateError(
                        "GATE_MANIFEST_HASH_MISMATCH",
                        "seal_errata.frozen_input_manifest_sha256.corrected",
                        expected=err_man["corrected"], actual=manifest_sha,
                    )
            elif seal_man_sha != manifest_sha:
                raise GateError(
                    "GATE_MANIFEST_HASH_MISMATCH",
                    "seal.frozen_input_manifest_sha256",
                    expected=seal_man_sha, actual=manifest_sha,
                )
        if rel_obj.get("frozen_input_manifest_sha256") != manifest_sha:
            raise GateError(
                "GATE_MANIFEST_HASH_MISMATCH", "release.frozen_input_manifest_sha256",
                expected=rel_obj.get("frozen_input_manifest_sha256"),
                actual=manifest_sha
            )
        _verify_against_frozen_tsv(norm_pkgs, frozen_rows)

        # 核对传入的 packages_dir / dictionary_path / exclusion_path 路径已提供
        if not packages_dir or not os.path.isdir(packages_dir):
            raise GateError(
                "GATE_INPUT_MISSING", "packages_dir",
                expected="existing directory", actual=packages_dir
            )
        for role, pth in (("dictionary", dictionary_path),
                          ("exclusion", exclusion_path)):
            if not pth or not os.path.isfile(pth):
                raise GateError(
                    "GATE_INPUT_MISSING", f"{role}_path",
                    expected="existing file", actual=pth
                )
            exp_fn = role_entries[role]["filename"]
            if os.path.basename(pth).lower() != exp_fn.lower():
                raise GateError(
                    "GATE_UNBOUND_INPUT_PATH", f"{role}_filename",
                    expected=exp_fn, actual=os.path.basename(pth)
                )

        # =================================================================
        # 第二段：完整性核对（先核对全部输入大小与哈希，全部通过前绝不解压任何 ZIP 成员！）
        # =================================================================
        bound_inputs = {}
        captured_bytes = {}
        pkg_raw_list = []

        # 2A-0. 命中封存排除表时，正式 full 必须携带两张 Harpaz 映射表
        # （postreg-fix3 REVIEW2 第 2 项 HIGH/A：在读取任何研究输入字节前判定）。
        # 仅当已验证清单登记的排除表摘要等于 SEALED_HARPAZ_EXCLUSION_SHA256 时启用；
        # 自造排除表的历史夹具（排除表摘要不同）不触发，保持原有可选行为。
        # 主线程收尾（第 3 轮复审 MEDIUM/B）：路径非空但文件不存在也在读输入前拒绝。
        if stage == "full" and not (
            harpaz_pairs_path and harpaz_events_path
            and os.path.isfile(harpaz_pairs_path) and os.path.isfile(harpaz_events_path)
        ):
            sealed_entry = role_entries.get("exclusion")
            sealed_excl_sha = sealed_entry.get("sha256") if isinstance(sealed_entry, dict) else None
            if sealed_excl_sha == SEALED_HARPAZ_EXCLUSION_SHA256:
                raise GateError(
                    "GATE_INPUT_MISSING", "harpaz_reference_paths",
                    expected="harpaz_pairs_path and harpaz_events_path for sealed exclusion table",
                    actual={
                        "harpaz_pairs_path": harpaz_pairs_path,
                        "harpaz_events_path": harpaz_events_path,
                    },
                    detail=(
                        "真实 full 且清单排除表摘要命中封存值时，"
                        "两张 Harpaz 映射表为必需输入"
                    ),
                )

        # 2A. 全部季度包：一次性读入内存并校验大小与 SHA-256（不解压任何成员）
        for m in norm_pkgs:
            fp = os.path.join(packages_dir, m["filename"])
            raw, actual_sz, actual_sha = _read_file_bytes_and_sha(
                fp, m["size_bytes"], m["sha256"], f"package_g{m['g']}"
            )
            np_fp = _norm_path(fp)
            captured_bytes[np_fp] = raw
            pkg_raw_list.append((m, fp, raw))
            bound_inputs[np_fp] = {
                "role": "package", "g": m["g"], "filename": m["filename"],
                "size_bytes": actual_sz, "sha256": actual_sha,
            }

        # 2B. 词典与排除表：一次性读入内存并校验大小、SHA-256 与声明的排除唯一对数
        for role, pth in (("dictionary", dictionary_path),
                          ("exclusion", exclusion_path)):
            entry = role_entries[role]
            raw, actual_sz, actual_sha = _read_file_bytes_and_sha(
                pth, entry["size_bytes"], entry["sha256"], role
            )
            if role == "exclusion" and "expected_unique_pairs" in entry:
                actual_pairs = _count_exclusion_unique_pairs(raw)
                if actual_pairs != entry["expected_unique_pairs"]:
                    raise GateError(
                        "GATE_MANIFEST_INVALID", "exclusion.expected_unique_pairs",
                        expected=entry["expected_unique_pairs"], actual=actual_pairs,
                    )
            np_pth = _norm_path(pth)
            captured_bytes[np_pth] = raw
            bound_inputs[np_pth] = {
                "role": role, "g": None, "filename": os.path.basename(pth),
                "size_bytes": actual_sz, "sha256": actual_sha,
            }

        # 2C. derived_files（非待决定项）：与季度包一样核对存在、大小与 SHA-256（HIGH 2）
        search_dirs = (
            os.path.dirname(os.path.abspath(manifest_path)),
            os.path.dirname(os.path.abspath(dictionary_path)),
            os.path.abspath(packages_dir),
        )
        for role, entry in sorted(role_entries.items()):
            if not role.startswith("derived:") or entry.get("_pending"):
                continue
            dpth = _resolve_derived_file_path(
                entry, bound_aux_files=eff_aux_files, search_dirs=search_dirs
            )
            raw, actual_sz, actual_sha = _read_file_bytes_and_sha(
                dpth, entry["size_bytes"], entry["sha256"], role
            )
            np_dp = _norm_path(dpth)
            captured_bytes[np_dp] = raw
            bound_inputs[np_dp] = {
                "role": entry.get("role") or role, "g": None,
                "filename": os.path.basename(dpth),
                "size_bytes": actual_sz, "sha256": actual_sha,
            }

        # 2C-2. Harpaz 外部参照层映射表（若提供则核验冻结摘要、无矛盾标签、并与冻结排除表交叉核验）
        harpaz_digests = {}
        if harpaz_pairs_path and harpaz_events_path:
            excl_sha_actual = bound_inputs[_norm_path(exclusion_path)]["sha256"]
            for h_role, h_pth in (
                ("harpaz_pairs_mapped", harpaz_pairs_path),
                ("harpaz_event_to_pt", harpaz_events_path),
            ):
                if not os.path.isfile(h_pth):
                    raise GateError(
                        "GATE_INPUT_MISSING", h_role,
                        expected="existing file", actual=h_pth,
                    )
                fspec = _find_frozen_harpaz_spec(
                    h_role, role_entries, rel_obj=rel_obj,
                    exclusion_sha=excl_sha_actual, mode="real",
                )
                if "filename" in fspec:
                    if os.path.basename(h_pth).lower() != fspec["filename"].lower():
                        raise GateError(
                            "GATE_UNBOUND_INPUT_PATH", f"{h_role}_filename",
                            expected=fspec["filename"],
                            actual=os.path.basename(h_pth),
                        )
                np_hp = _norm_path(h_pth)
                if np_hp in captured_bytes:
                    raw_h = captured_bytes[np_hp]
                else:
                    raw_h = open(h_pth, "rb").read()
                h_sz = len(raw_h)
                h_sha = sha256_bytes(raw_h)
                if "size_bytes" in fspec and h_sz != fspec["size_bytes"]:
                    raise GateError(
                        "GATE_INPUT_SIZE_MISMATCH", f"{h_role}.size_bytes",
                        expected=fspec["size_bytes"], actual=h_sz,
                    )
                if "sha256" in fspec and h_sha != fspec["sha256"]:
                    raise GateError(
                        "GATE_INPUT_HASH_MISMATCH", f"{h_role}.sha256",
                        expected=fspec["sha256"], actual=h_sha,
                    )
                captured_bytes[np_hp] = raw_h
                bound_inputs[np_hp] = {
                    "role": h_role, "g": None,
                    "filename": os.path.basename(h_pth),
                    "size_bytes": h_sz,
                    "sha256": h_sha,
                }
                harpaz_digests[f"{h_role}_sha256"] = h_sha
            parsed_ref = parse_harpaz_reference_bytes(
                captured_bytes[_norm_path(harpaz_pairs_path)],
                captured_bytes[_norm_path(harpaz_events_path)],
            )
            expanded_excl = parsed_ref["expanded"]
            frozen_excl_set = _extract_exclusion_pair_set(
                captured_bytes[_norm_path(exclusion_path)]
            )
            if expanded_excl != frozen_excl_set:
                raise GateError(
                    "GATE_SPEC_CONFLICT", "harpaz_reference_vs_exclusion",
                    expected=f"{len(frozen_excl_set)} frozen exclusion pairs",
                    actual={
                        "expanded": len(expanded_excl),
                        "missing_in_expanded": len(frozen_excl_set - expanded_excl),
                        "extra_in_expanded": len(expanded_excl - frozen_excl_set),
                    },
                )

        # 2D. 全部输入大小与哈希核对完毕后，才从已核验的内存字节检查不含 SYNTHETIC_MARKER（HIGH 5）
        for m, _fp, raw in pkg_raw_list:
            try:
                with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
                    mk = inspect_synthetic_marker(zf)
            except Exception:
                mk = "unknown"
            if mk != "missing":
                raise GateError(
                    "GATE_PROVENANCE_CONFLICT", f"package_g{m['g']}.marker",
                    expected="no SYNTHETIC_MARKER in real mode", actual=mk
                )

        run_id_payload = {
            "project": PROJECT_ID, "mode": "real",
            "root_digest": root_digest, "release_sha256": rel_sha,
            "seal_sha256": seal_sha, "prereg_sha256": prereg_sha,
            "acceptance_sha256": acc_sha, "code_set_sha256": code_set_sha,
            "manifest_sha256": manifest_sha, "window_size": FROZEN_G_LOCK,
        }
        if harpaz_digests:
            run_id_payload.update(harpaz_digests)
        run_id = sha256_bytes(_canonical_json(run_id_payload))
        provenance = {
            "project": PROJECT_ID,
            "mode": "real",
            "synthetic_marker": False,
            "root_digest": root_digest,
            "release_sha256": rel_sha,
            "seal_sha256": seal_sha,
            "prereg_sha256": prereg_sha,
            "acceptance_sha256": acc_sha,
            "code_set_sha256": code_set_sha,
            "manifest_sha256": manifest_sha,
            "frozen_packages_tsv_sha256": frozen_tsv_sha,
        }
        if harpaz_digests:
            provenance.update(harpaz_digests)
        if seal_errata_map:
            provenance["seal_errata_applied"] = list(seal_errata_map.values())
        grant_obj = GateGrant(
            project=PROJECT_ID,
            mode="real",
            stage=stage,
            run_id=run_id,
            window_size=FROZEN_G_LOCK,
            fixture_only=False,
            bound_inputs=bound_inputs,
            provenance=provenance,
            approved_stages=tuple(approved_stages),
            blocked_stages=blocked_stages,
            trust_root_paths={
                "root_digest_path": os.path.abspath(rd_path),
                "release_path": os.path.abspath(rel_path),
                "prereg_seal_path": os.path.abspath(seal_path),
                "prereg_path": os.path.abspath(pr_path),
                "acceptance_path": os.path.abspath(acc_path),
                "required_tests_path": os.path.abspath(req_tests_path),
                "frozen_packages_tsv_path": os.path.abspath(frozen_tsv_path),
                "manifest_path": os.path.abspath(manifest_path),
            },
        )
        _GRANT_INPUT_BYTES[id(grant_obj)] = captured_bytes
        return grant_obj

    # =====================================================================
    # 合成模式：不放行真实数据，但同样强制清单/哈希/标记/绑定路径校验
    # =====================================================================
    bound_inputs = {}
    captured_bytes = {}
    manifest_sha = None
    window_size = (
        synthetic_window_size
        if synthetic_window_size is not None
        else FROZEN_G_LOCK
    )
    if not _is_strict_int(window_size) or window_size <= 0:
        raise GateError(
            "GATE_SPEC_CONFLICT", "synthetic_window_size",
            expected="positive integer", actual=window_size
        )

    if allow_single_package_synthetic:
        # 合成单元测试直绑单包或若干包：同样必须先查标记，再读字节算哈希（HIGH 5）
        if bound_packages:
            for g, pth in bound_packages:
                if not pth or not os.path.exists(pth):
                    raise GateError(
                        "GATE_INPUT_MISSING", f"synthetic_bound_g{g}",
                        expected="existing path", actual=pth
                    )
                mk = inspect_synthetic_marker(pth)
                if mk == "missing":
                    raise GateError(
                        "GATE_MARKER_MISSING", f"synthetic_bound_g{g}.SYNTHETIC_MARKER",
                        expected="SYNTHETIC_MARKER.txt present", actual="missing",
                        detail="包内/目录内无 SYNTHETIC_MARKER.txt；合成模式拒绝无标记包",
                    )
                if mk != "synthetic":
                    raise GateError(
                        "GATE_MARKER_UNKNOWN", f"synthetic_bound_g{g}.SYNTHETIC_MARKER",
                        expected="known synthetic marker content", actual=mk,
                    )
            for g, pth in bound_packages:
                np_pth = _norm_path(pth)
                if os.path.isfile(pth):
                    raw = open(pth, "rb").read()
                    sz = len(raw)
                    sha = sha256_bytes(raw)
                    captured_bytes[np_pth] = raw
                else:
                    sz = 0
                    sha = "dir"
                bound_inputs[np_pth] = {
                    "role": "package", "g": g, "filename": os.path.basename(pth),
                    "size_bytes": sz, "sha256": sha,
                }
        if bound_aux_files:
            for role, pth in bound_aux_files.items():
                if not pth or not os.path.isfile(pth):
                    raise GateError(
                        "GATE_INPUT_MISSING", f"synthetic_aux_{role}",
                        expected="existing file", actual=pth
                    )
                raw = open(pth, "rb").read()
                np_pth = _norm_path(pth)
                captured_bytes[np_pth] = raw
                bound_inputs[np_pth] = {
                    "role": role, "g": None, "filename": os.path.basename(pth),
                    "size_bytes": len(raw),
                    "sha256": sha256_bytes(raw),
                }
        if dictionary_path:
            if not os.path.isfile(dictionary_path):
                raise GateError(
                    "GATE_INPUT_MISSING", "dictionary_path",
                    expected="existing file", actual=dictionary_path
                )
            raw = open(dictionary_path, "rb").read()
            np_pth = _norm_path(dictionary_path)
            captured_bytes[np_pth] = raw
            bound_inputs[np_pth] = {
                "role": "dictionary", "g": None,
                "filename": os.path.basename(dictionary_path),
                "size_bytes": len(raw),
                "sha256": sha256_bytes(raw),
            }
        if exclusion_path:
            if not os.path.isfile(exclusion_path):
                raise GateError(
                    "GATE_INPUT_MISSING", "exclusion_path",
                    expected="existing file", actual=exclusion_path
                )
            raw = open(exclusion_path, "rb").read()
            np_pth = _norm_path(exclusion_path)
            captured_bytes[np_pth] = raw
            bound_inputs[np_pth] = {
                "role": "exclusion", "g": None,
                "filename": os.path.basename(exclusion_path),
                "size_bytes": len(raw),
                "sha256": sha256_bytes(raw),
            }
    else:
        # 完整管道合成模式：检查清单结构 -> 先检查每个包标记 -> 再校验字节数与哈希（一次性读入内存防 TOCTOU）
        H = window_size - W - M
        if H < H_MIN:
            raise GateError(
                "GATE_SPEC_CONFLICT", "window_H_min",
                expected=f">={H_MIN}", actual=H
            )
        norm_pkgs, role_entries, manifest_sha = _parse_manifest_structure(
            manifest_path, mode="synthetic", expected_window_size=window_size
        )
        if not packages_dir or not os.path.isdir(packages_dir):
            raise GateError(
                "GATE_INPUT_MISSING", "packages_dir",
                expected="existing directory", actual=packages_dir
            )
        # 步骤 A：先检查包存在性与合成标记（不先读整个压缩文件算哈希！）
        pkg_paths = []
        for m in norm_pkgs:
            fp = os.path.join(packages_dir, m["filename"])
            if not os.path.isfile(fp):
                raise GateError(
                    "GATE_INPUT_MISSING", f"package_g{m['g']}",
                    expected=fp, actual="missing"
                )
            mk = inspect_synthetic_marker(fp)
            if mk == "missing":
                raise GateError(
                    "GATE_MARKER_MISSING", f"package_g{m['g']}.SYNTHETIC_MARKER",
                    expected="SYNTHETIC_MARKER.txt present",
                    actual="missing",
                    detail="包内/目录内无 SYNTHETIC_MARKER.txt；合成模式拒绝无标记包"
                )
            if mk != "synthetic":
                raise GateError(
                    "GATE_MARKER_UNKNOWN", f"package_g{m['g']}.SYNTHETIC_MARKER",
                    expected="known synthetic marker content", actual=mk
                )
            pkg_paths.append((m, fp))

        # 步骤 B：标记全部合法后，逐项核对字节数与 64 位 SHA-256 并缓存字节
        for m, fp in pkg_paths:
            raw, actual_sz, actual_sha = _read_file_bytes_and_sha(
                fp, m["size_bytes"], m["sha256"], f"package_g{m['g']}"
            )
            np_fp = _norm_path(fp)
            captured_bytes[np_fp] = raw
            bound_inputs[np_fp] = {
                "role": "package", "g": m["g"], "filename": m["filename"],
                "size_bytes": actual_sz, "sha256": actual_sha,
            }

        for role, pth in (("dictionary", dictionary_path),
                          ("exclusion", exclusion_path)):
            if not pth or not os.path.isfile(pth):
                raise GateError(
                    "GATE_INPUT_MISSING", f"{role}_path",
                    expected="existing file", actual=pth
                )
            raw = open(pth, "rb").read()
            actual_sz = len(raw)
            actual_sha = sha256_bytes(raw)
            if role in role_entries:
                entry = role_entries[role]
                if os.path.basename(pth).lower() != entry["filename"].lower():
                    raise GateError(
                        "GATE_UNBOUND_INPUT_PATH", f"{role}_filename",
                        expected=entry["filename"], actual=os.path.basename(pth)
                    )
                if actual_sz != entry["size_bytes"]:
                    raise GateError(
                        "GATE_INPUT_SIZE_MISMATCH", f"{role}.size_bytes",
                        expected=entry["size_bytes"], actual=actual_sz
                    )
                if actual_sha != entry["sha256"]:
                    raise GateError(
                        "GATE_INPUT_HASH_MISMATCH", f"{role}.sha256",
                        expected=entry["sha256"], actual=actual_sha
                    )
                if role == "exclusion" and "expected_unique_pairs" in entry:
                    actual_pairs = _count_exclusion_unique_pairs(raw)
                    if actual_pairs != entry["expected_unique_pairs"]:
                        raise GateError(
                            "GATE_MANIFEST_INVALID", "exclusion.expected_unique_pairs",
                            expected=entry["expected_unique_pairs"], actual=actual_pairs,
                        )
            np_pth = _norm_path(pth)
            captured_bytes[np_pth] = raw
            bound_inputs[np_pth] = {
                "role": role, "g": None, "filename": os.path.basename(pth),
                "size_bytes": actual_sz, "sha256": actual_sha,
            }

        # 合成模式下若有非待决定 derived_files 也同样核对
        search_dirs = (
            os.path.dirname(os.path.abspath(manifest_path)),
            os.path.dirname(os.path.abspath(dictionary_path)),
            os.path.abspath(packages_dir),
        )
        for role, entry in sorted(role_entries.items()):
            if not role.startswith("derived:") or entry.get("_pending"):
                continue
            dpth = _resolve_derived_file_path(
                entry, bound_aux_files=eff_aux_files, search_dirs=search_dirs
            )
            raw, actual_sz, actual_sha = _read_file_bytes_and_sha(
                dpth, entry["size_bytes"], entry["sha256"], role
            )
            np_dp = _norm_path(dpth)
            captured_bytes[np_dp] = raw
            bound_inputs[np_dp] = {
                "role": entry.get("role") or role, "g": None,
                "filename": os.path.basename(dpth),
                "size_bytes": actual_sz, "sha256": actual_sha,
            }

        syn_harpaz_digests = {}
        if harpaz_pairs_path and harpaz_events_path:
            for h_role, h_pth in (
                ("harpaz_pairs_mapped", harpaz_pairs_path),
                ("harpaz_event_to_pt", harpaz_events_path),
            ):
                if not os.path.isfile(h_pth):
                    raise GateError(
                        "GATE_INPUT_MISSING", h_role,
                        expected="existing file", actual=h_pth,
                    )
                fspec = _find_frozen_harpaz_spec(
                    h_role, role_entries, mode="synthetic",
                )
                if "filename" in fspec:
                    if os.path.basename(h_pth).lower() != fspec["filename"].lower():
                        raise GateError(
                            "GATE_UNBOUND_INPUT_PATH", f"{h_role}_filename",
                            expected=fspec["filename"],
                            actual=os.path.basename(h_pth),
                        )
                np_hp = _norm_path(h_pth)
                if np_hp in captured_bytes:
                    raw_h = captured_bytes[np_hp]
                else:
                    raw_h = open(h_pth, "rb").read()
                h_sz = len(raw_h)
                h_sha = sha256_bytes(raw_h)
                if "size_bytes" in fspec and h_sz != fspec["size_bytes"]:
                    raise GateError(
                        "GATE_INPUT_SIZE_MISMATCH", f"{h_role}.size_bytes",
                        expected=fspec["size_bytes"], actual=h_sz,
                    )
                if "sha256" in fspec and h_sha != fspec["sha256"]:
                    raise GateError(
                        "GATE_INPUT_HASH_MISMATCH", f"{h_role}.sha256",
                        expected=fspec["sha256"], actual=h_sha,
                    )
                captured_bytes[np_hp] = raw_h
                bound_inputs[np_hp] = {
                    "role": h_role, "g": None,
                    "filename": os.path.basename(h_pth),
                    "size_bytes": h_sz,
                    "sha256": h_sha,
                }
                syn_harpaz_digests[f"{h_role}_sha256"] = h_sha
            parsed_syn_ref = parse_harpaz_reference_bytes(
                captured_bytes[_norm_path(harpaz_pairs_path)],
                captured_bytes[_norm_path(harpaz_events_path)],
            )
            if exclusion_path and _norm_path(exclusion_path) in captured_bytes:
                frozen_excl_set = _extract_exclusion_pair_set(
                    captured_bytes[_norm_path(exclusion_path)]
                )
                if parsed_syn_ref["expanded"] != frozen_excl_set:
                    raise GateError(
                        "GATE_SPEC_CONFLICT", "harpaz_reference_vs_exclusion",
                        expected=f"{len(frozen_excl_set)} frozen exclusion pairs",
                        actual={
                            "expanded": len(parsed_syn_ref["expanded"]),
                            "missing_in_expanded": len(frozen_excl_set - parsed_syn_ref["expanded"]),
                            "extra_in_expanded": len(parsed_syn_ref["expanded"] - frozen_excl_set),
                        },
                    )

    code_set_sha = sha256_bytes(_canonical_json(collect_code_files(code_root_eff)))
    run_id_payload = {
        "project": PROJECT_ID,
        "mode": "synthetic",
        "fixture_only": bool(fixture_only),
        "code_set_sha256": code_set_sha,
        "manifest_sha256": manifest_sha,
        "window_size": window_size,
        "bound_hashes": {
            k: v["sha256"] for k, v in sorted(bound_inputs.items())
        },
        "spec_overrides": spec_overrides or {},
    }
    run_id = sha256_bytes(_canonical_json(run_id_payload))
    provenance = {
        "project": PROJECT_ID,
        "mode": "synthetic",
        "synthetic_marker": True,
        "fixture_only": bool(fixture_only),
        "code_set_sha256": code_set_sha,
        "manifest_sha256": manifest_sha,
        "window_size": window_size,
    }
    if not allow_single_package_synthetic and syn_harpaz_digests:
        provenance.update(syn_harpaz_digests)
    grant_obj = GateGrant(
        project=PROJECT_ID,
        mode="synthetic",
        stage=stage,
        run_id=run_id,
        window_size=window_size,
        fixture_only=bool(fixture_only),
        bound_inputs=bound_inputs,
        provenance=provenance,
        approved_stages=tuple(sorted(VALID_STAGES)),
        blocked_stages={},
        trust_root_paths={},
    )
    _GRANT_INPUT_BYTES[id(grant_obj)] = captured_bytes
    return grant_obj


def get_bound_input_bytes(grant: GateGrant, source) -> bytes:
    """获取授权阶段一次性读入并核验过的内存字节副本（防授权后磁盘篡改 TOCTOU）。
    仅对常规文件绑定输入返回 bytes；目录输入返回 None。"""
    if grant is None:
        return None
    pth = _source_path(source)
    key = _norm_path(pth)
    snap = _GRANT_INPUT_BYTES.get(id(grant))
    if snap is None:
        return None
    return snap.get(key)


def verify_grant(grant, *, required_stage: str = None,
                 allow_fixture: bool = False,
                 require_mode: str = None) -> GateGrant:
    """所有受保护入口共用的凭据核验函数。"""
    if grant is None:
        raise GateError(
            "GATE_MISSING_GRANT", "grant_present",
            expected="GateGrant from gate.authorize()", actual=None
        )
    if not isinstance(grant, GateGrant):
        raise GateError(
            "GATE_INVALID_GRANT", "grant_type",
            expected="GateGrant", actual=type(grant).__name__
        )
    if grant.project != PROJECT_ID:
        raise GateError(
            "GATE_WRONG_PROJECT", "grant.project",
            expected=PROJECT_ID, actual=grant.project
        )
    if grant.mode not in VALID_MODES:
        raise GateError(
            "GATE_MODE_UNKNOWN", "grant.mode",
            expected=sorted(VALID_MODES), actual=grant.mode
        )
    if require_mode is not None and grant.mode != require_mode:
        raise GateError(
            "GATE_PROVENANCE_CONFLICT", "grant.mode",
            expected=require_mode, actual=grant.mode
        )
    if not _is_valid_sha256(grant.run_id):
        raise GateError(
            "GATE_INVALID_GRANT", "grant.run_id",
            expected="64-char hex run_id", actual=grant.run_id
        )
    if grant.fixture_only and (grant.mode == "real" or not allow_fixture):
        raise GateError(
            "GATE_INVALID_GRANT", "grant.fixture_only",
            expected="non-fixture grant", actual="fixture_only=True"
        )
    if required_stage is not None:
        ok_stages = set(grant.approved_stages)
        blocked = getattr(grant, "blocked_stages", {}) or {}
        # 1. 被阻塞的阶段（或 "all"）一律拦截，full 不是通配（CRITICAL 1）
        if grant.mode == "real":
            if required_stage in blocked:
                b_code, b_item = blocked[required_stage]
                raise GateError(
                    b_code, f"stage_blocked:{required_stage}",
                    expected="resolved=True", actual=b_item,
                )
            if "all" in blocked:
                b_code, b_item = blocked["all"]
                raise GateError(
                    b_code, f"stage_blocked:all({required_stage})",
                    expected="resolved=True", actual=b_item,
                )
            # 2. required_stage 本身必须显式在 approved_stages 中（full 不再通配跳过）
            if required_stage not in ok_stages:
                raise GateError(
                    "GATE_STAGE_NOT_APPROVED", "grant.approved_stages",
                    expected=required_stage, actual=list(grant.approved_stages)
                )
        # 3. 请求的 grant.stage 范围约束
        if grant.stage != "full" and grant.stage != required_stage:
            # timing 模式允许 ingest/frame/risk_set/sample/estimate/timing（estimate 仍须已批准且未被阻塞）
            if not (grant.stage == "timing" and required_stage in
                    ("ingest", "frame", "risk_set", "sample", "estimate", "timing")):
                raise GateError(
                    "GATE_WRONG_STAGE", "grant.stage",
                    expected=required_stage, actual=grant.stage
                )
    if grant.mode == "real":
        # 核对真实模式凭据必须带有完整引用链摘要（防调用者临时构造空 GateGrant）
        prov = grant.provenance
        for k in ("root_digest", "release_sha256", "seal_sha256",
                  "prereg_sha256", "acceptance_sha256", "manifest_sha256"):
            if not _is_valid_sha256(prov.get(k)):
                raise GateError(
                    "GATE_INVALID_GRANT", f"grant.provenance.{k}",
                    expected="64-char hex digest", actual=prov.get(k)
                )
        if prov.get("synthetic_marker") is not False:
            raise GateError(
                "GATE_PROVENANCE_CONFLICT", "grant.provenance.synthetic_marker",
                expected=False, actual=prov.get("synthetic_marker")
            )
        # 复核 run_id 派生一致性
        expected_payload = {
            "project": PROJECT_ID, "mode": "real",
            "root_digest": prov["root_digest"],
            "release_sha256": prov["release_sha256"],
            "seal_sha256": prov["seal_sha256"],
            "prereg_sha256": prov["prereg_sha256"],
            "acceptance_sha256": prov["acceptance_sha256"],
            "code_set_sha256": prov["code_set_sha256"],
            "manifest_sha256": prov["manifest_sha256"],
            "window_size": grant.window_size,
        }
        has_hp_sha = "harpaz_pairs_mapped_sha256" in prov
        has_he_sha = "harpaz_event_to_pt_sha256" in prov
        if has_hp_sha or has_he_sha:
            if not (has_hp_sha and has_he_sha):
                raise GateError(
                    "GATE_INVALID_GRANT", "grant.provenance.harpaz_pair_digests",
                    expected="both harpaz_pairs_mapped_sha256 and harpaz_event_to_pt_sha256",
                    actual={"pairs": prov.get("harpaz_pairs_mapped_sha256"),
                            "events": prov.get("harpaz_event_to_pt_sha256")},
                )
            for hk in ("harpaz_pairs_mapped_sha256", "harpaz_event_to_pt_sha256"):
                if not _is_valid_sha256(prov.get(hk)):
                    raise GateError(
                        "GATE_INVALID_GRANT", f"grant.provenance.{hk}",
                        expected="64-char hex digest", actual=prov.get(hk),
                    )
                expected_payload[hk] = prov[hk]
        expected_run_id = sha256_bytes(_canonical_json(expected_payload))
        if grant.run_id != expected_run_id:
            raise GateError(
                "GATE_INVALID_GRANT", "grant.run_id_derivation",
                expected=expected_run_id, actual=grant.run_id
            )
    return grant


def _source_path(source) -> str:
    if isinstance(source, zipfile.ZipFile):
        fn = getattr(source, "filename", None)
        if not fn:
            raise GateError(
                "GATE_UNBOUND_INPUT_PATH", "zipfile_filename",
                expected="file-backed ZipFile", actual=None
            )
        return fn
    if isinstance(source, (str, os.PathLike)):
        return os.fspath(source)
    raise GateError(
        "GATE_UNBOUND_INPUT_PATH", "source_type",
        expected="ZipFile or path", actual=type(source).__name__
    )


def open_bound_zip(grant: GateGrant, source):
    """优先使用 authorize 阶段已核验的内存字节返回只读 ZipFile，返回 (effective_source, owned)。"""
    raw = get_bound_input_bytes(grant, source)
    if raw is not None:
        return zipfile.ZipFile(io.BytesIO(raw), "r"), True
    return source, False


def verify_bound_input(grant: GateGrant, source, *, role: str = "package",
                       g: int = None, check_marker: bool = True,
                       allow_fixture: bool = True) -> dict:
    """核对实际传入的数据对象属于凭据绑定的输入集合，并检查标记。"""
    verify_grant(grant, required_stage="ingest", allow_fixture=allow_fixture)
    pth = _source_path(source)
    key = _norm_path(pth)
    bound = grant.bound_inputs.get(key)
    if bound is None:
        raise GateError(
            "GATE_UNBOUND_INPUT_PATH", f"bound_{role}",
            expected="path in grant.bound_inputs", actual=pth
        )
    if bound.get("role") != role:
        raise GateError(
            "GATE_UNBOUND_INPUT_PATH", "bound_role",
            expected=role, actual=bound.get("role")
        )
    if g is not None and bound.get("g") is not None and bound["g"] != g:
        raise GateError(
            "GATE_UNBOUND_INPUT_PATH", "bound_g",
            expected=bound["g"], actual=g
        )
    if role == "package" and check_marker:
        bound_raw = get_bound_input_bytes(grant, source)
        if bound_raw is not None:
            try:
                with zipfile.ZipFile(io.BytesIO(bound_raw), "r") as zf:
                    mk = inspect_synthetic_marker(zf)
            except Exception:
                mk = "unknown"
        else:
            mk = inspect_synthetic_marker(source)
        if grant.mode == "synthetic":
            if mk == "missing":
                raise GateError(
                    "GATE_MARKER_MISSING", "SYNTHETIC_MARKER",
                    expected="SYNTHETIC_MARKER.txt present", actual="missing",
                    detail="包内/目录内无 SYNTHETIC_MARKER.txt；默认只接受合成输入"
                )
            if mk != "synthetic":
                raise GateError(
                    "GATE_MARKER_UNKNOWN", "SYNTHETIC_MARKER",
                    expected="known synthetic marker content", actual=mk
                )
        else:
            if mk != "missing":
                raise GateError(
                    "GATE_PROVENANCE_CONFLICT", "real_package_marker",
                    expected="no SYNTHETIC_MARKER in real mode", actual=mk
                )
    return bound


def verify_inputs_unchanged(grant: GateGrant):
    """提交前再次核对所有绑定输入文件未在运行期间被修改或替换（合同 3.3）。"""
    verify_grant(grant, allow_fixture=False)
    for norm_p, info in sorted(grant.bound_inputs.items()):
        if info["sha256"] == "dir":
            continue
        if not os.path.isfile(norm_p):
            raise GateError(
                "GATE_INPUT_MUTATED", f"input_missing_at_commit:{info['filename']}",
                expected="unchanged file", actual="missing"
            )
        actual_sz = os.path.getsize(norm_p)
        if actual_sz != info["size_bytes"]:
            raise GateError(
                "GATE_INPUT_MUTATED", f"input_size_changed:{info['filename']}",
                expected=info["size_bytes"], actual=actual_sz
            )
        actual_sha = sha256_file(norm_p)
        if actual_sha != info["sha256"]:
            raise GateError(
                "GATE_INPUT_MUTATED", f"input_hash_changed:{info['filename']}",
                expected=info["sha256"], actual=actual_sha
            )


def atomic_write_bytes(path: str, data: bytes) -> str:
    """写临时文件后原子改名，返回 SHA-256。"""
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    return sha256_bytes(data)


def atomic_write_text(path: str, text: str) -> str:
    return atomic_write_bytes(path, text.encode("utf-8"))


def check_output_dir_clean(out_dir: str):
    """正式输出目录检查：非空（含子目录和隐藏文件）一律拒绝（G12）。"""
    out_abs = os.path.abspath(out_dir)
    if os.path.isfile(out_abs):
        raise GateError(
            "GATE_OUTPUT_DIR_NONEMPTY", "out_dir_is_file",
            expected="non-existent or empty directory", actual=out_abs
        )
    if os.path.isdir(out_abs):
        entries = os.listdir(out_abs)
        if entries:
            raise GateError(
                "GATE_OUTPUT_DIR_NONEMPTY", "out_dir_nonempty",
                expected="empty directory", actual=sorted(entries)[:10],
                detail=f"输出目录非空，拒绝复用：{out_abs}"
            )


def create_exclusive_staging(out_dir: str) -> str:
    """创建独占暂存目录，防止并发生产者写同一暂存目录（G20）。"""
    out_abs = os.path.abspath(out_dir)
    staging = out_abs + ".staging"
    try:
        os.mkdir(staging)
    except FileExistsError as e:
        raise GateError(
            "GATE_CONCURRENCY_CONFLICT", "exclusive_staging_dir",
            expected="staging dir does not exist", actual=staging,
            detail="存在并发运行或未清理的失败暂存目录，拒绝覆盖"
        ) from e
    return staging


def expected_artifacts_for_stage(stage: str, *, undecidable: bool = False,
                                 early_terminated: bool = None) -> frozenset:
    """返回指定阶段权威产物集合（写入端与消费端共用，禁止调用者自选无关文件集合）。

    early_terminated=True 表示流程提前终止（两件式不可判定终态）；
    early_terminated=False 表示流程跑完产出完整阶段产物（即使主判据因 r<50 不可判定）。
    未显式传入 early_terminated 时为兼容旧调用回退至 undecidable。"""
    is_early = bool(undecidable) if early_terminated is None else bool(early_terminated)
    if is_early:
        return UNDECIDABLE_EARLY_ARTIFACTS
    if stage in STAGE_REQUIRED_ARTIFACTS:
        return STAGE_REQUIRED_ARTIFACTS[stage]
    return FULL_STAGE_ARTIFACTS


def commit_bundle(staging_dir: str, out_dir: str, grant: GateGrant,
                  artifact_names: list = None, extra_meta: dict = None,
                  *, undecidable: bool = False, early_terminated: bool = None,
                  undecidable_reason: str = None) -> dict:
    """多文件原子提交（合同 6.3）：
    1. 核对凭据和输入在运行期间未变更；
    2. 按阶段权威规格决定必需产物集合（调用者不得自选如 unrelated.txt，HIGH 7）；
    3. 核对暂存目录内仅包含登记的精确工件集合（无残留 .tmp 或 FAILED.json 或未知文件）；
    4. 原子写出 COMMIT.json；
    5. 原子发布暂存目录到 out_dir（若 out_dir 是预先建好的空目录则先移除空壳再改名）。
    """
    verify_grant(grant, allow_fixture=False)
    verify_inputs_unchanged(grant)
    check_output_dir_clean(out_dir)

    eff_early = bool(undecidable) if early_terminated is None else bool(early_terminated)
    eff_undecidable = bool(undecidable or eff_early)
    auth_set = set(expected_artifacts_for_stage(
        grant.stage, undecidable=eff_undecidable, early_terminated=eff_early
    ))
    if artifact_names is not None and set(artifact_names) != auth_set:
        raise GateError(
            "GATE_COMMIT_INCOMPLETE", "artifact_set_vs_stage_spec",
            expected=sorted(auth_set), actual=sorted(set(artifact_names)),
            detail="写入端产物集合由阶段规格决定，禁止调用者自选文件集合",
        )
    expected_set = auth_set
    actual_entries = set(os.listdir(staging_dir))
    if "FAILED.json" in actual_entries:
        raise GateError(
            "GATE_COMMIT_INCOMPLETE", "staging_has_failed_receipt",
            expected="no FAILED.json", actual=sorted(actual_entries)
        )
    if any(n.endswith(".tmp") or ".tmp." in n for n in actual_entries):
        raise GateError(
            "GATE_COMMIT_INCOMPLETE", "staging_no_tmp_files",
            expected="no temporary files", actual=sorted(actual_entries)
        )
    if actual_entries != expected_set:
        raise GateError(
            "GATE_COMMIT_INCOMPLETE", "staging_artifact_set",
            expected=sorted(expected_set), actual=sorted(actual_entries)
        )
    artifacts = {}
    for name in sorted(expected_set):
        fp = os.path.join(staging_dir, name)
        if not os.path.isfile(fp):
            raise GateError(
                "GATE_COMMIT_INCOMPLETE", f"artifact_file:{name}",
                expected="regular file", actual=fp
            )
        artifacts[name] = {
            "size_bytes": os.path.getsize(fp),
            "sha256": sha256_file(fp),
        }

    commit_record = {
        "schema_version": 2,
        "status": "committed",
        "project": PROJECT_ID,
        "mode": grant.mode,
        "synthetic_marker": grant.mode == "synthetic",
        "stage": grant.stage,
        "undecidable": eff_undecidable,
        "primary_decidable": (
            None if grant.stage == "timing" else (not eff_undecidable)
        ),
        "early_terminated": eff_early,
        "undecidable_reason": undecidable_reason,
        "run_id": grant.run_id,
        "window_size": grant.window_size,
        "provenance": dict(grant.provenance),
        "artifacts": artifacts,
    }
    if extra_meta:
        commit_record["extra"] = extra_meta

    commit_path = os.path.join(staging_dir, "COMMIT.json")
    atomic_write_text(
        commit_path,
        json.dumps(commit_record, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
    )

    out_abs = os.path.abspath(out_dir)
    if os.path.isdir(out_abs):
        # 仅当目录完全为空时才移除空目录再原子 rename
        try:
            os.rmdir(out_abs)
        except OSError as e:
            raise GateError(
                "GATE_OUTPUT_DIR_NONEMPTY", "out_dir_became_nonempty",
                expected="empty directory", actual=out_abs
            ) from e
    os.rename(staging_dir, out_abs)
    return commit_record


def verify_committed_bundle(bundle_dir: str, *, expected_mode: str = None,
                            expected_run_id: str = None,
                            required_artifacts: set = None) -> dict:
    """所有消费者必须先调用本函数核对完成记录与逐件哈希（合同 6.3、G11、G17、G20）。

    严禁消费任何 .staging 暂存目录或含 FAILED.json 的失败目录（HIGH 6）。
    """
    bdir = os.path.abspath(bundle_dir)
    parts = bdir.replace("\\", "/").split("/")
    if any(p.endswith(".staging") for p in parts):
        raise GateError(
            "GATE_BUNDLE_UNCOMMITTED", "staging_bundle_forbidden",
            expected="final committed directory (not .staging)", actual=bdir,
            detail="严禁消费未完成改名发布的 .staging 暂存目录",
        )
    if not os.path.isdir(bdir):
        raise GateError(
            "GATE_BUNDLE_UNCOMMITTED", "bundle_dir_exists",
            expected="existing directory", actual=bdir
        )
    if os.path.exists(os.path.join(bdir, "FAILED.json")):
        raise GateError(
            "GATE_BUNDLE_UNCOMMITTED", "failed_receipt_present",
            expected="no FAILED.json", actual=bdir,
        )
    commit_path = os.path.join(bdir, "COMMIT.json")
    rec, _sha = _read_json_obj(
        commit_path, "GATE_BUNDLE_UNCOMMITTED", "GATE_BUNDLE_CORRUPT",
        "COMMIT.json"
    )
    if rec.get("status") != "committed":
        raise GateError(
            "GATE_BUNDLE_UNCOMMITTED", "commit.status",
            expected="committed", actual=rec.get("status")
        )
    if rec.get("project") != PROJECT_ID:
        raise GateError(
            "GATE_WRONG_PROJECT", "commit.project",
            expected=PROJECT_ID, actual=rec.get("project")
        )
    mode = rec.get("mode")
    if mode not in VALID_MODES:
        raise GateError(
            "GATE_PROVENANCE_INVALID", "commit.mode",
            expected=sorted(VALID_MODES), actual=mode
        )
    syn_mk = rec.get("synthetic_marker")
    if not _is_strict_bool(syn_mk) or syn_mk != (mode == "synthetic"):
        raise GateError(
            "GATE_PROVENANCE_CONFLICT", "commit.synthetic_marker",
            expected=(mode == "synthetic"), actual=syn_mk
        )
    prov = rec.get("provenance")
    if not isinstance(prov, dict) or prov.get("mode") != mode or prov.get("synthetic_marker") != syn_mk:
        raise GateError(
            "GATE_PROVENANCE_CONFLICT", "commit.provenance",
            expected={"mode": mode, "synthetic_marker": syn_mk}, actual=prov
        )
    if mode == "real":
        # 真实模式结果包必须具有完整的真实引用链摘要并能复现 run_id
        for k in ("root_digest", "release_sha256", "seal_sha256",
                  "prereg_sha256", "acceptance_sha256", "manifest_sha256",
                  "code_set_sha256"):
            if not _is_valid_sha256(prov.get(k)):
                raise GateError(
                    "GATE_PROVENANCE_INVALID", f"commit.provenance.{k}",
                    expected="64-char hex digest", actual=prov.get(k)
                )
        recomputed_payload = {
            "project": PROJECT_ID, "mode": "real",
            "root_digest": prov["root_digest"],
            "release_sha256": prov["release_sha256"],
            "seal_sha256": prov["seal_sha256"],
            "prereg_sha256": prov["prereg_sha256"],
            "acceptance_sha256": prov["acceptance_sha256"],
            "code_set_sha256": prov["code_set_sha256"],
            "manifest_sha256": prov["manifest_sha256"],
            "window_size": rec.get("window_size"),
        }
        has_hp_sha = "harpaz_pairs_mapped_sha256" in prov
        has_he_sha = "harpaz_event_to_pt_sha256" in prov
        if has_hp_sha or has_he_sha:
            if not (has_hp_sha and has_he_sha):
                raise GateError(
                    "GATE_PROVENANCE_INVALID", "commit.provenance.harpaz_pair_digests",
                    expected="both harpaz_pairs_mapped_sha256 and harpaz_event_to_pt_sha256",
                    actual={"pairs": prov.get("harpaz_pairs_mapped_sha256"),
                            "events": prov.get("harpaz_event_to_pt_sha256")},
                )
            for hk in ("harpaz_pairs_mapped_sha256", "harpaz_event_to_pt_sha256"):
                if not _is_valid_sha256(prov.get(hk)):
                    raise GateError(
                        "GATE_PROVENANCE_INVALID", f"commit.provenance.{hk}",
                        expected="64-char hex digest", actual=prov.get(hk),
                    )
                recomputed_payload[hk] = prov[hk]
        recomputed_id = sha256_bytes(_canonical_json(recomputed_payload))
        if rec.get("run_id") != recomputed_id:
            raise GateError(
                "GATE_PROVENANCE_CONFLICT", "commit.run_id_recompute",
                expected=recomputed_id, actual=rec.get("run_id")
            )
    if expected_mode is not None and mode != expected_mode:
        raise GateError(
            "GATE_PROVENANCE_CONFLICT", "bundle_mode",
            expected=expected_mode, actual=mode
        )
    if expected_run_id is not None and rec.get("run_id") != expected_run_id:
        raise GateError(
            "GATE_PROVENANCE_CONFLICT", "bundle_run_id",
            expected=expected_run_id, actual=rec.get("run_id")
        )

    artifacts = rec.get("artifacts")
    if not isinstance(artifacts, dict) or not artifacts:
        raise GateError(
            "GATE_BUNDLE_CORRUPT", "commit.artifacts",
            expected="non-empty dict", actual=artifacts
        )
    actual_entries = {n for n in os.listdir(bdir) if n != "COMMIT.json"}
    if actual_entries != set(artifacts.keys()):
        raise GateError(
            "GATE_BUNDLE_CORRUPT", "bundle_file_set",
            expected=sorted(artifacts.keys()), actual=sorted(actual_entries)
        )
    # 核对产物集合符合阶段权威规格（拒绝只有 unrelated.txt 的目录，HIGH 7）
    early_val = rec.get("early_terminated")
    if early_val is not None:
        if not _is_strict_bool(early_val):
            raise GateError(
                "GATE_BUNDLE_CORRUPT", "commit.early_terminated",
                expected="bool", actual=early_val,
            )
        if early_val and not bool(rec.get("undecidable", False)):
            raise GateError(
                "GATE_BUNDLE_CORRUPT", "commit.early_terminated_vs_undecidable",
                expected=True, actual=rec.get("undecidable"),
            )
    if "primary_decidable" in rec:
        pd_val = rec.get("primary_decidable")
        if rec.get("stage") == "timing":
            if pd_val is not None:
                raise GateError(
                    "GATE_BUNDLE_CORRUPT", "commit.timing_primary_decidable",
                    expected=None, actual=pd_val,
                )
        else:
            exp_pd = not bool(rec.get("undecidable", False))
            if not _is_strict_bool(pd_val) or pd_val != exp_pd:
                raise GateError(
                    "GATE_BUNDLE_CORRUPT", "commit.primary_decidable_vs_undecidable",
                    expected=exp_pd, actual=pd_val,
                )
    stage_expected = set(expected_artifacts_for_stage(
        rec.get("stage", "full"),
        undecidable=bool(rec.get("undecidable", False)),
        early_terminated=early_val,
    ))
    if set(artifacts.keys()) != stage_expected:
        raise GateError(
            "GATE_BUNDLE_CORRUPT", "bundle_stage_artifact_set",
            expected=sorted(stage_expected), actual=sorted(artifacts.keys()),
        )
    if required_artifacts is not None:
        missing = set(required_artifacts) - set(artifacts.keys())
        if missing:
            raise GateError(
                "GATE_BUNDLE_CORRUPT", "bundle_required_artifacts",
                expected=sorted(required_artifacts),
                actual={"missing": sorted(missing)}
            )
    for name, info in sorted(artifacts.items()):
        fp = os.path.join(bdir, name)
        if not os.path.isfile(fp):
            raise GateError(
                "GATE_BUNDLE_CORRUPT", f"artifact_missing:{name}",
                expected="regular file", actual=fp
            )
        sz = os.path.getsize(fp)
        if not _is_strict_int(info.get("size_bytes")) or sz != info["size_bytes"]:
            raise GateError(
                "GATE_BUNDLE_CORRUPT", f"artifact_size:{name}",
                expected=info.get("size_bytes"), actual=sz
            )
        actual_sha = sha256_file(fp)
        if not _is_valid_sha256(info.get("sha256")) or actual_sha != info["sha256"]:
            raise GateError(
                "GATE_BUNDLE_CORRUPT", f"artifact_sha256:{name}",
                expected=info.get("sha256"), actual=actual_sha
            )
    if "run_meta.json" in artifacts and "primary_decidable" in rec:
        meta_obj, _msha = _read_json_obj(
            os.path.join(bdir, "run_meta.json"),
            "GATE_BUNDLE_CORRUPT", "GATE_BUNDLE_CORRUPT", "run_meta.json",
        )
        if ("primary_decidable" in meta_obj
                and meta_obj.get("primary_decidable") != rec.get("primary_decidable")):
            raise GateError(
                "GATE_BUNDLE_CORRUPT", "meta_vs_commit_primary_decidable",
                expected=rec.get("primary_decidable"),
                actual=meta_obj.get("primary_decidable"),
            )
    if "harpaz_reference.tsv" in artifacts:
        _verify_harpaz_reference_tsv_file(os.path.join(bdir, "harpaz_reference.tsv"))
    return rec
