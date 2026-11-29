"""共享 fixture：每次测试会话在全新临时目录里重新生成合成包并重新运行 run_main。

严格遵守 TASK.md 第 7、8 项与 COMMON_RULES.md 第 7、9 条：
- 不复用上一次会话的缓存产物（每次会话创建全新临时目录，退出时自动清理）；
- 所有 Python 子进程显式传 -X utf8、按 UTF-8 解码、Windows 下隐藏窗口；
- store fixture 通过 gate.authorize 获取合法合成凭据，绝不绕过闸门边界。
"""
import atexit
import json
import os
import shutil
import subprocess
import sys
import tempfile

import pytest

ANALYSIS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ANALYSIS_DIR)

import make_synthetic
import spec
from gate import authorize
from parse import IngredientMap
from states import CaseStore

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

# 每次测试会话使用全新临时目录，绝不复用 analysis/tests/_synthetic 等旧产物
_SESSION_TMP = tempfile.mkdtemp(prefix="p03_faers_session_")
atexit.register(lambda p=_SESSION_TMP: shutil.rmtree(p, ignore_errors=True))

WORKDIR = os.path.join(_SESSION_TMP, "synthetic")
PKG_DIR = os.path.join(WORKDIR, "packages")
MANIFEST = os.path.join(WORKDIR, "manifest.json")
INPUT_MANIFEST = os.path.join(WORKDIR, "input_manifest.json")
DICT_TSV = os.path.join(WORKDIR, "dictionary.tsv")
EXCL_TSV = os.path.join(WORKDIR, "exclusion.tsv")
TRUTH = os.path.join(WORKDIR, "truth.tsv")
RUN_OUT = os.path.join(WORKDIR, "run_out")

_GENERATED_IN_THIS_SESSION = False
_RAN_IN_THIS_SESSION = False


def run_py_utf8(args, *, cwd=None):
    """统一子进程启动器：-I -X utf8 + UTF-8 解码 + 隐藏控制台窗口。"""
    proc = subprocess.run(
        [sys.executable, "-I", "-X", "utf8", *args],
        cwd=cwd,
        capture_output=True,
        creationflags=CREATE_NO_WINDOW,
    )
    stdout = proc.stdout.decode("utf-8")
    stderr = proc.stderr.decode("utf-8")
    return subprocess.CompletedProcess(
        proc.args, proc.returncode, stdout, stderr
    )


def _generate_synthetic_fresh():
    global _GENERATED_IN_THIS_SESSION
    if _GENERATED_IN_THIS_SESSION:
        return
    if os.path.isdir(WORKDIR):
        shutil.rmtree(WORKDIR)
    os.makedirs(PKG_DIR, exist_ok=True)
    r = run_py_utf8([os.path.join(ANALYSIS_DIR, "make_synthetic.py"), WORKDIR])
    assert r.returncode == 0, r.stderr
    _GENERATED_IN_THIS_SESSION = True


def _run_main_fresh():
    global _RAN_IN_THIS_SESSION
    if _RAN_IN_THIS_SESSION:
        return
    if os.path.isdir(RUN_OUT):
        shutil.rmtree(RUN_OUT)
    r = run_py_utf8([
        os.path.join(ANALYSIS_DIR, "run_main.py"),
        "--manifest", MANIFEST,
        "--packages", PKG_DIR,
        "--dictionary", DICT_TSV,
        "--exclusion", EXCL_TSV,
        "--out", RUN_OUT,
    ])
    assert r.returncode == 0, r.stderr
    _RAN_IN_THIS_SESSION = True


@pytest.fixture(scope="session")
def synth():
    _generate_synthetic_fresh()
    return WORKDIR


@pytest.fixture(scope="session")
def store(synth):
    import zipfile
    with open(MANIFEST, "r", encoding="utf-8") as f:
        manifest = sorted(json.load(f), key=lambda m: m["g"])
    g_lock = len(manifest)
    grant = authorize(
        mode="synthetic",
        stage="ingest",
        manifest_path=MANIFEST,
        packages_dir=PKG_DIR,
        dictionary_path=DICT_TSV,
        exclusion_path=EXCL_TSV,
    )
    imap = IngredientMap(DICT_TSV, grant=grant)
    st = CaseStore(imap)
    for m in manifest:
        with zipfile.ZipFile(os.path.join(PKG_DIR, m["filename"])) as z:
            st.ingest_package(m["g"], z, grant=grant)
    st.finalize(g_lock)
    return st


@pytest.fixture(scope="session")
def run_out(synth):
    _run_main_fresh()
    return RUN_OUT
