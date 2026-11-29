"""按 §分析步骤 1–9 分阶段运行重放管道（接入 GATE_CONTRACT.md v2 统一闸门）。

用法：
  # 合成模式（默认）
  python -I -X utf8 run_main.py --manifest manifest.json --packages <dir> \
      --dictionary dictionary.tsv --exclusion exclusion.tsv --out <out_dir> \
      [--synthetic-window-size N] [--timing]

  # 真实模式（必须绑定外部根摘要 -> release.json -> 封存/验收/冻结清单完整引用链）
  python -I -X utf8 run_main.py --real-data --root-digest <path> ...

安全与提交保证：
- 第一步先检查输出目录非空（含子目录和隐藏文件）与调用唯一放行函数 gate.authorize。
- 真实模式下窗口固定为 spec.FROZEN_G_LOCK (56)，禁止清单自报 window_size 或命令行规格覆盖。
- 任何模式下输入清单每项必须有 64 位 SHA-256 与正整数 size_bytes 且与文件实测一致。
- 步骤 4/5/6（抽样框、风险集、抽样清单）先原子持久化并从磁盘复核 SHA-256，再算 Q/Δ；
  --timing 计时分支同样走阶段持久化与复核，不跳过阶段记录。
- 多文件结果在独占暂存目录生成，核对输入运行期间未变后，原子写 COMMIT.json 并原子发布。
"""
import argparse
import csv
import hashlib
import io
import json
import math
import os
import re
import sys
import time
import zipfile

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from counts import abcd, threshold_status
from frame import (build_frame, draw_sample, pair_index, risk_set,
                   slice_counts)
from gate import (
    DEFAULT_ACCEPTANCE_PATH,
    DEFAULT_FROZEN_PACKAGES_TSV,
    DEFAULT_PREREG_PATH,
    DEFAULT_PREREG_SEAL_PATH,
    DEFAULT_RELEASE_PATH,
    DEFAULT_REQUIRED_TESTS_PATH,
    DEFAULT_ROOT_DIGEST_PATH,
    FULL_STAGE_ARTIFACTS,
    UNDECIDABLE_EARLY_ARTIFACTS,
    GateError,
    atomic_write_text,
    authorize,
    check_output_dir_clean,
    commit_bundle,
    create_exclusive_staging,
    exit_code_for,
    get_bound_input_bytes,
    parse_harpaz_reference_bytes,
    sha256_file,
    verify_bound_input,
    verify_committed_bundle,
    verify_grant,
)
from interval import descriptive_interval, main_interval
from parse import (AUDIT_TABLES, DROP_RATE_LIMIT, IngredientMap, PackageError,
                   normalize_pt)
import sensitivity as sensitivity_mod


def _format_tsv(header, rows) -> str:
    """用标准 csv.writer(delimiter='\\t') 序列化 TSV；普通字段与裸拼接逐字节相同，含引号/制表符字段正确转义。"""
    buf = io.StringIO()
    w = csv.writer(buf, delimiter="\t", lineterminator="\n")
    w.writerow(header)
    for row in rows:
        w.writerow(row)
    return buf.getvalue()
from spec import (ALPHA1, A_MIN, FROZEN_G_LOCK, H_MIN, M, R_MIN, SAMPLE_MAX,
                  SEED_SAMPLE, W, g_of, quarter_of, segments)
from states import CaseStore


class OrderGuard:
    """次序门闩：步骤 4/5/6 清单原子写入 staging 目录并记录 stage_manifest.json；
    require 时从磁盘读回清单和阶段元数据重新算 SHA-256 复核。"""

    def __init__(self, out_dir, grant=None):
        self.out_dir = out_dir
        self.grant = grant
        self.hashes = {}
        self.sizes = {}
        os.makedirs(out_dir, exist_ok=True)

    def _write_stage_manifest(self):
        payload = {
            "mode": self.grant.mode if self.grant is not None else "synthetic",
            "run_id": self.grant.run_id if self.grant is not None else None,
            "artifacts": {
                k: {"sha256": self.hashes[k], "size_bytes": self.sizes[k]}
                for k in sorted(self.hashes)
            },
        }
        atomic_write_text(
            os.path.join(self.out_dir, "stage_manifest.json"),
            json.dumps(payload, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
        )

    def archive(self, name, text):
        """原子写清单并记 SHA-256 与字节数，更新 stage_manifest.json；返回哈希。"""
        path = os.path.join(self.out_dir, name)
        h = atomic_write_text(path, text)
        self.hashes[name] = h
        self.sizes[name] = os.path.getsize(path)
        self._write_stage_manifest()
        return h

    def require(self, *names):
        """进入 Q/Δ 前从磁盘复核：清单与 stage_manifest.json 存在且哈希一致。"""
        missing = [n for n in names if n not in self.hashes]
        if missing:
            raise GateError(
                "GATE_STAGE_ORDER_VIOLATION", "order_guard.archived",
                expected=list(names), actual={"missing": missing},
                detail=f"次序违规：{missing} 未存档，禁止计算任何 Q 或 Δ"
            )
        sm_path = os.path.join(self.out_dir, "stage_manifest.json")
        if not os.path.isfile(sm_path):
            raise GateError(
                "GATE_STAGE_UNCOMMITTED", "stage_manifest.json",
                expected="existing stage_manifest.json", actual="missing"
            )
        sm = json.loads(open(sm_path, "r", encoding="utf-8").read())
        if self.grant is not None and sm.get("run_id") != self.grant.run_id:
            raise GateError(
                "GATE_PROVENANCE_CONFLICT", "stage_manifest.run_id",
                expected=self.grant.run_id, actual=sm.get("run_id")
            )
        for n in names:
            path = os.path.join(self.out_dir, n)
            if not os.path.isfile(path):
                raise GateError(
                    "GATE_STAGE_ORDER_VIOLATION", f"order_guard.exists:{n}",
                    expected="existing file", actual="missing",
                    detail=f"次序违规：{n} 存档后从磁盘消失"
                )
            h = sha256_file(path)
            if h != self.hashes[n]:
                raise GateError(
                    "GATE_STAGE_ORDER_VIOLATION", f"order_guard.sha256:{n}",
                    expected=self.hashes[n], actual=h,
                    detail=f"次序违规：{n} 在磁盘上被改写（哈希不符）"
                )
            rec = sm.get("artifacts", {}).get(n, {})
            if rec.get("sha256") != h:
                raise GateError(
                    "GATE_STAGE_ORDER_VIOLATION", f"stage_manifest.sha256:{n}",
                    expected=h, actual=rec.get("sha256")
                )


def load_exclusion(path, *, grant=None):
    """排除表 -> {(成分规范名, PT 规范化)}（受保护入口，第一步核验凭据与绑定路径）。
    优先使用授权阶段核验过的内存字节，防止授权后文件被替换（HIGH 5）。
    只接受已展开的成分–PT 两列表（列名规范化后须含 diana_ingredient/
    diana_ingredients 与 meddra_pt）；列名不符 -> ValueError。"""
    verify_bound_input(grant, path, role="exclusion", check_marker=False)
    excl = set()
    bound_raw = get_bound_input_bytes(grant, path)
    fh = (
        io.StringIO(bound_raw.decode("utf-8"))
        if bound_raw is not None
        else open(path, "r", encoding="utf-8", newline="")
    )
    with fh as f:
        rd = csv.DictReader(f, delimiter="\t")
        cols = [(c or "").lstrip("\ufeff").strip().lower()
                for c in (rd.fieldnames or [])]
        if "diana_ingredient" in cols and "meddra_pt" in cols:
            ik = rd.fieldnames[cols.index("diana_ingredient")]
            pk = rd.fieldnames[cols.index("meddra_pt")]
        elif "diana_ingredients" in cols and "meddra_pt" in cols:
            ik = rd.fieldnames[cols.index("diana_ingredients")]
            pk = rd.fieldnames[cols.index("meddra_pt")]
        else:
            raise ValueError(f"排除表列不识别: {rd.fieldnames}")
        for row_idx, row in enumerate(rd, start=2):
            raw_ing = (row.get(ik) or "").strip()
            pt = normalize_pt(row.get(pk))
            if not raw_ing and not pt:
                continue
            ings = [s.strip() for s in raw_ing.split("|") if s.strip()]
            if not ings or not pt:
                raise GateError(
                    "GATE_MANIFEST_INVALID", "exclusion.incomplete_pair",
                    expected="non-empty diana_ingredient and meddra_pt",
                    actual={"line": row_idx, "ingredient": raw_ing, "pt": pt},
                )
            for ing in ings:
                excl.add((ing, pt))
    return excl


def load_harpaz_reference(pairs_path, events_path, *, grant=None):
    """载入 Harpaz 外部参照对映射（harpaz_pairs_mapped.tsv + harpaz_event_to_pt.tsv）。

    受保护入口：第一步核验凭据与绑定路径，优先读取授权阶段缓存字节；
    与 gate.parse_harpaz_reference_bytes 共用同一校验口径（拒绝矛盾标签、重复键与非法标签）。
    返回 (mapped_pairs, n_total, n_unmapped)。"""
    verify_bound_input(
        grant, pairs_path, role="harpaz_pairs_mapped", check_marker=False
    )
    verify_bound_input(
        grant, events_path, role="harpaz_event_to_pt", check_marker=False
    )
    ev_raw = get_bound_input_bytes(grant, events_path)
    if ev_raw is None:
        with open(events_path, "rb") as f:
            ev_raw = f.read()
    pr_raw = get_bound_input_bytes(grant, pairs_path)
    if pr_raw is None:
        with open(pairs_path, "rb") as f:
            pr_raw = f.read()
    parsed = parse_harpaz_reference_bytes(pr_raw, ev_raw)
    return parsed["mapped_pairs"], parsed["n_total"], parsed["n_unmapped"]


def verify_manifest(manifest, packages_dir, *, grant=None):
    """受保护清单核验入口：核验凭据并将清单条目与 grant.bound_inputs 精确绑定。
    不再读取 manifest 里的 window_size，不再跳过空 sha256。
    返回 [(m, path, sha256), ...] 按 g 升序。"""
    verify_grant(grant, required_stage="ingest", allow_fixture=False)
    if isinstance(manifest, dict):
        pkg_list = manifest.get("packages")
    elif isinstance(manifest, list):
        pkg_list = manifest
    else:
        raise GateError(
            "GATE_MANIFEST_INVALID", "manifest_type",
            expected="list or role dict", actual=type(manifest).__name__
        )
    if not isinstance(pkg_list, list) or len(pkg_list) != grant.window_size:
        raise GateError(
            "GATE_MANIFEST_INVALID", "manifest_len_vs_grant_window",
            expected=grant.window_size,
            actual=len(pkg_list) if isinstance(pkg_list, list) else None
        )
    rows = []
    seen_g = set()
    for m in pkg_list:
        if "window_size" in m:
            raise GateError(
                "GATE_SPEC_CONFLICT", "manifest.window_size",
                expected="absent", actual=m["window_size"]
            )
        g = m["g"]
        if g in seen_g:
            raise GateError(
                "GATE_MANIFEST_INVALID", "manifest_duplicate_g",
                expected="unique g", actual=g
            )
        seen_g.add(g)
        fn = m["filename"]
        fp = os.path.join(packages_dir, fn)
        bound = verify_bound_input(grant, fp, role="package", g=g,
                                   check_marker=True, allow_fixture=False)
        declared = m.get("sha256")
        if not isinstance(declared, str) or len(declared) != 64:
            raise GateError(
                "GATE_MANIFEST_HASH_MISSING", f"package_g{g}.sha256",
                expected="64-char hex sha256", actual=declared
            )
        if declared.lower() != bound["sha256"]:
            raise GateError(
                "GATE_INPUT_HASH_MISMATCH", f"package_g{g}.sha256",
                expected=declared.lower(), actual=bound["sha256"]
            )
        rows.append((m, fp, bound["sha256"]))
    rows.sort(key=lambda t: t[0]["g"])
    return rows


def scan_pair_steps(counts_fn, path, gs, pair, on_step=None):
    """对 (path, pair) 在给定步序列 gs 上逐步判阈。
    首次达阈只固定 Q；其后各步仍完成判阈和计数（§不可估的计数口径）。
    counts_fn(path, g, pair) -> {a,b,c,d,n}。
    返回 (Q 或 None, n_inestimable)。"""
    q = None
    n_inest = 0
    for g in gs:
        counts = counts_fn(path, g, pair)
        crossed, inest = threshold_status(counts)
        if on_step is not None:
            on_step(path, g, counts, crossed, inest)
        if inest:
            n_inest += 1
        if crossed and q is None:
            q = g
    return q, n_inest


def _fmt_prop(v):
    """比例格式化：None 或非有限数写 'NA' 而不是 0。"""
    if v is None or (isinstance(v, float) and not math.isfinite(v)):
        return "NA"
    return f"{v:.6f}"


def _assert_finite_numbers(values: dict):
    """合同 6.4：全部必需数值必须有限（NaN 和 Inf 都不算成功）。"""
    for k, v in values.items():
        if v is None:
            continue
        if isinstance(v, (int, float)) and not math.isfinite(v):
            raise GateError(
                "GATE_INVALID_COUNTS", f"finite_check:{k}",
                expected="finite number", actual=v
            )


def render_verdict(N, r, x_pos, x_neg, lo, hi, pi_hat, H,
                   inestimable_events=None, warmup_excl=None,
                   r_below50=False, undecidable_reason=None,
                   lo_pos=None, hi_pos=None, lo_neg=None, hi_neg=None,
                   hit_tab=None):
    """按 §判定规则 生成结论文本（PREREG.md:175–180）。

    四种情形：
    1) undecidable_reason（行级异常超限等）-> 不可判定；
    2) |U|=0 -> 不可评估，比例/区间均为缺失；
    3) r<50 -> 不可判定（风险集过小，普查），只报确切 π_U；
    4) 普查（50<=r=N<=400）或抽样（r<N）：
       - 结论句同时写出 Δ≥1 比例及区间、Δ≤−1 比例及区间；
       - 通过主判据时写入预注册唯一主结论措辞；
       - 普查写明“这是风险集全部对的普查结果，没有抽样不确定性”及提前/推迟对数，
         绝不含“显著”字样；
       - 未支持时报告 Δ>0、Δ<0 与两路各自未达阈尾部比例，绝不写“可忽略”。
    """
    if undecidable_reason:
        return (f"主判据不可判定（{undecidable_reason}）。"
                f"已发生的数据质量问题照实报告，不据此出结论。")
    if N == 0:
        return ("主判据不可评估（|U|=0，风险集为空）：抽样框经预热期筛选"
                "后没有任何合格对；Δ≥1 比例、Δ≤−1 比例、各自区间与主区间均"
                "未定义（缺失），没有抽样不确定性可言。")
    if r <= 0 or x_pos < 0 or x_neg < 0 or x_pos + x_neg > r or r > N:
        raise GateError(
            "GATE_INVALID_COUNTS", "render_verdict_counts",
            expected="0 < r <= N and x_pos + x_neg <= r",
            actual={"N": N, "r": r, "x_pos": x_pos, "x_neg": x_neg}
        )
    _assert_finite_numbers({
        "pi_hat": pi_hat, "lo": lo, "hi": hi,
        "lo_pos": lo_pos, "hi_pos": hi_pos,
        "lo_neg": lo_neg, "hi_neg": hi_neg,
    })

    prop_pos = x_pos / r
    prop_neg = x_neg / r
    is_census = (r == N)
    if is_census:
        if lo_pos is None:
            lo_pos = hi_pos = prop_pos
        if lo_neg is None:
            lo_neg = hi_neg = prop_neg

    census_note = (
        f"这是风险集全部对的普查结果，没有抽样不确定性（提前 {x_pos} 对、推迟 {x_neg} 对）；"
        "主区间退化为确切值 π_U。"
        if is_census else ""
    )
    if r < 50:
        return (f"主判据不可判定（风险集过小）：r={r}<50，属普查；"
                f"确切 π_U={_fmt_prop(pi_hat)}（提前 {x_pos} 对、推迟 {x_neg} 对、"
                f"同步或未达阈 {r - x_pos - x_neg} 对；"
                f"Δ≥1 比例 {_fmt_prop(prop_pos)} [{_fmt_prop(lo_pos)}, {_fmt_prop(hi_pos)}]，"
                f"Δ≤−1 比例 {_fmt_prop(prop_neg)} [{_fmt_prop(lo_neg)}, {_fmt_prop(hi_neg)}]）。"
                f"{census_note}")

    base = (
        f"分析样本 r={r}（N=|U|={N}）：Δ≥1 的对 {x_pos} 个"
        f"（比例 {_fmt_prop(prop_pos)}，区间 [{_fmt_prop(lo_pos)}, {_fmt_prop(hi_pos)}]），"
        f"Δ≤−1 的对 {x_neg} 个"
        f"（比例 {_fmt_prop(prop_neg)}，区间 [{_fmt_prop(lo_neg)}, {_fmt_prop(hi_neg)}]），"
        f"π̂={_fmt_prop(pi_hat)}，"
        f"预设抽样区间 [{_fmt_prop(lo)}, {_fmt_prop(hi)}]。"
    )
    if lo is not None and lo > 0:
        canonical_claim = (
            "在预先定义的条件总体（分析窗内任一路径曾有至少 3 例支持、且两条路径预热期"
            "都未达阈的非 Harpaz 对）里，最终状态按首报日期回排后较早达阈的对，"
            "所占比例高于按季度包重放较早达阈的对。"
        )
        verdict = ("存在系统性提前：" + canonical_claim + base +
                   "主区间下限 > 0，判定存在系统性提前。" + census_note)
    else:
        tail_info = ""
        if isinstance(hit_tab, dict) and r > 0:
            a_unhit = (hit_tab.get("B_only", 0) + hit_tab.get("neither", 0)) / r
            b_unhit = (hit_tab.get("A_only", 0) + hit_tab.get("neither", 0)) / r
            neither_p = hit_tab.get("neither", 0) / r
            tail_info = (
                f"尾部比例：Δ>0 占 {_fmt_prop(prop_pos)}，Δ<0 占 {_fmt_prop(prop_neg)}，"
                f"路径 A 未达阈占 {_fmt_prop(a_unhit)}，路径 B 未达阈占 {_fmt_prop(b_unhit)}，"
                f"两路均未达阈占 {_fmt_prop(neither_p)}。"
            )
        verdict = ("未支持预设的系统性提前：" + base +
                   "主区间下限 ≤ 0。" + tail_info +
                   "报告 Δ>0、Δ<0 与两路未达阈的尾部比例，不以单一汇总数掩盖尾部差异。"
                   + census_note)
    return verdict


def _detach_stdout():
    """提交后标准输出已断开：把文件描述符 1 指向空设备，
    使解释器退出时刷新缓冲不再报错（否则退出码为 120）。"""
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, 1)
        os.close(devnull)
    except OSError:
        pass
    # Windows 上描述符 1 已失效时 dup2 不生效，另把 sys.stdout 换成空设备。
    try:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    except OSError:
        pass


def _utf8_stdio():
    """命令行入口：标准输出、错误重定向到管道或文件时，Windows 默认按区域编码
    （如 cp1252）写出，中文提示会抛 UnicodeEncodeError。统一改为 UTF-8。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
        except (AttributeError, ValueError, OSError):
            pass


def run(
    manifest_path,
    packages_dir,
    dict_path,
    excl_path,
    out_dir,
    real_ok=False,
    timing=False,
    *,
    mode=None,
    synthetic_window_size=None,
    spec_overrides=None,
    stage=None,
    root_digest_path=None,
    release_path=None,
    prereg_seal_path=None,
    prereg_path=None,
    acceptance_path=None,
    required_tests_path=None,
    frozen_packages_tsv_path=None,
    code_root=None,
    harpaz_pairs_path=None,
    harpaz_events_path=None,
):
    """主管道入口（合成模式与真实模式共用同一套放行判定本体）。"""
    out_dir = os.path.abspath(out_dir)

    if mode is None:
        eff_mode = "real" if real_ok else "synthetic"
    else:
        eff_mode = mode
        if real_ok and eff_mode != "real":
            raise GateError(
                "GATE_PROVENANCE_CONFLICT", "mode_vs_real_ok",
                expected="real", actual=eff_mode
            )

    # 阶段入口校验：只支持整链 full 和计时 timing，读包前拒绝其他阶段组合，
    # 且 --stage timing 只有计时一种解释（与 --timing 等价）。
    if stage is None:
        eff_stage = "timing" if timing else "full"
        eff_timing = bool(timing)
    elif stage == "full" and not timing:
        eff_stage = "full"
        eff_timing = False
    elif stage == "timing":
        eff_stage = "timing"
        eff_timing = True
    else:
        raise GateError(
            "GATE_WRONG_STAGE", "cli.stage_entrypoint",
            expected=["full", "timing"],
            actual={"stage": stage, "timing": bool(timing)},
            detail=(
                "仅支持整链运行（省略 --stage 或传 --stage full）"
                "与计时运行（传 --timing 或 --stage timing）；"
                "中间阶段名仅用于放行记录与库函数级权限校验，不可单独启动命令行。"
            ),
        )

    # 1. 输出目录非空（含隐藏文件与子目录）立即拒绝（在任何数据读取之前）
    check_output_dir_clean(out_dir)

    # 2. 唯一放行函数：真实模式先做零数据读取的凭据预检，再做完整性核对；
    #    合成模式先查合成标记再算哈希。
    grant = authorize(
        mode=eff_mode,
        stage=eff_stage,
        manifest_path=manifest_path,
        packages_dir=packages_dir,
        dictionary_path=dict_path,
        exclusion_path=excl_path,
        harpaz_pairs_path=harpaz_pairs_path,
        harpaz_events_path=harpaz_events_path,
        synthetic_window_size=synthetic_window_size,
        spec_overrides=spec_overrides,
        root_digest_path=root_digest_path,
        release_path=release_path,
        prereg_seal_path=prereg_seal_path,
        prereg_path=prereg_path,
        acceptance_path=acceptance_path,
        required_tests_path=required_tests_path,
        frozen_packages_tsv_path=frozen_packages_tsv_path,
        code_root=code_root,
    )

    # 3. 创建独占暂存目录，失败不留下有效结论文件或 COMMIT.json
    staging = create_exclusive_staging(out_dir)
    guard = OrderGuard(staging, grant=grant)
    meta = {
        "schema_version": 2,
        "mode": grant.mode,
        "synthetic_marker": grant.mode == "synthetic",
        "real_data": grant.mode == "real",
        "run_id": grant.run_id,
        "stage": grant.stage,
        "provenance": dict(grant.provenance),
        "stages": {},
        "guard_hashes": {},
        "order_guard": "steps4-6 archived and verified from disk before any Q/Delta",
    }
    t0 = time.perf_counter()
    try:
        artifacts = _run_inner(
            manifest_path, packages_dir, dict_path, excl_path,
            staging, guard, meta, grant, eff_timing, t0,
            harpaz_pairs_path=harpaz_pairs_path,
            harpaz_events_path=harpaz_events_path,
        )
        commit_bundle(
            staging, out_dir, grant, artifacts,
            undecidable=bool(meta.get("undecidable", False)),
            early_terminated=bool(meta.get("early_terminated", False)),
            undecidable_reason=meta.get("undecidable_reason"),
        )
        # 已发布的结论打印属运行后操作：其输出通道故障不得进入失败处理、
        # 不得写 FAILED.json；运行与退出码保持成功。
        try:
            if meta.get("early_terminated"):
                v = (meta.get("stages", {})
                         .get("4_dropped_over_limit", {})
                         .get("verdict"))
                if v:
                    print(f"[X] {v}", flush=True)
            s8 = meta.get("stages", {}).get("8_main")
            if s8:
                print(f"[8] pi_hat={s8.get('pi_hat')} CI={s8.get('interval')} verdict={s8.get('verdict')}", flush=True)
        except (BrokenPipeError, OSError):
            _detach_stdout()
    except BaseException as exc:
        # 失败回执：仅写状态与原因到暂存目录（绝不发布到 out_dir，绝无 COMMIT.json）
        try:
            receipt = {
                "status": "failed",
                "mode": grant.mode,
                "run_id": grant.run_id,
                "error_type": type(exc).__name__,
                "error_code": getattr(exc, "code", "RUNTIME_ERROR"),
                "message": str(exc),
            }
            atomic_write_text(
                os.path.join(staging, "FAILED.json"),
                json.dumps(receipt, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
            )
        except Exception:
            pass
        raise
    return meta


def _run_inner(manifest_path, packages_dir, dict_path, excl_path,
               staging, guard, meta, grant, timing, t0, *,
               harpaz_pairs_path=None, harpaz_events_path=None):

    # ---- 步骤 1：冻结清单与凭据绑定核验 ---------------------------------------
    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)
    pkg_rows = verify_manifest(manifest, packages_dir, grant=grant)
    g_lock = len(pkg_rows)
    H, warm_gs, analysis, maturity = segments(g_lock)
    if H < H_MIN:
        raise GateError(
            "GATE_SPEC_CONFLICT", "H_min",
            expected=f">={H_MIN}", actual=H
        )
    pkg_sha = {m["g"]: sha for m, _fp, sha in pkg_rows}
    input_fp = {
        "manifest_sha256": sha256_file(manifest_path),
        "dictionary_sha256": sha256_file(dict_path),
        "exclusion_sha256": sha256_file(excl_path),
        "packages_sha256": pkg_sha,
    }
    if harpaz_pairs_path and harpaz_events_path:
        input_fp["harpaz_pairs_mapped_sha256"] = sha256_file(harpaz_pairs_path)
        input_fp["harpaz_event_to_pt_sha256"] = sha256_file(harpaz_events_path)
    meta["input_fingerprint"] = input_fp
    meta["stages"]["1_manifest"] = {
        "g_lock": g_lock, "H": H, "warmup_gs": warm_gs,
        "analysis_t_to_g": {t: g for t, g in analysis},
        "maturity_gs": maturity, "sha256": pkg_sha,
    }
    print(f"[1] 清单核验通过 {g_lock} 包 g_lock={g_lock} H={H} mode={grant.mode}",
          flush=True)

    # ---- 步骤 2：解析各包 ----------------------------------------------------
    imap = IngredientMap(dict_path, grant=grant)
    store = CaseStore(imap)
    # 需要敏感性第 1 项（PS/SS）时，摄取期强制 DRUG 含可识别的 role_cod 列。
    need_sens1 = (
        grant.stage == "full"
        and "sensitivity:role_PS_SS_only" not in (getattr(grant, "blocked_stages", {}) or {})
    )
    for m, fp, _sha in pkg_rows:
        g = m["g"]
        with zipfile.ZipFile(fp) as zf:
            store.ingest_package(g, zf, grant=grant,
                                 require_sensitivity_1=need_sens1)
    meta["stages"]["2_parse"] = {
        "ingest_counters": dict(store.counters),
        "row_drops": {f"{g}|{t}|{r}": n for (g, t, r), n
                      in sorted(store.row_drops.items())},
        "latin1_rows": {f"{g}|{t}": n for (g, t), n
                        in sorted(store.decodings.items()) if n},
        "n_caseids": len(store.raw),
    }
    print(f"[2] 解析完毕 caseids={len(store.raw)} counters={store.counters} "
          f"row_drops={sum(store.row_drops.values())}", flush=True)

    # ---- 步骤 3：状态函数 -----------------------------------------------------
    store.finalize(g_lock)
    meta["stages"]["3_states"] = {
        "n_caseids": len(store.timeline),
        "counters": dict(store.counters),
    }
    print(f"[3] 状态函数就绪 caseids={len(store.timeline)}", flush=True)

    cids = list(store.caseids())
    exclusion = load_exclusion(excl_path, grant=grant)

    # ---- 行级③：剔除超限 -> 不可判定 ------------------------------------------
    over = store.drop_rate_exceeded()
    if over:
        drop_reason = (
            "行级异常超限："
            + "; ".join(f"包{g} 表{t} 剔除 {d}/{n} (>0.1%)"
                        for g, t, d, n in over)
        )
        verdict = render_verdict(
            0, 0, 0, 0, None, None, None, H,
            undecidable_reason=drop_reason,
        )
        meta["stages"]["4_dropped_over_limit"] = {
            "over": [{"g": g, "table": t, "dropped": d, "rows": n}
                     for g, t, d, n in over],
            "verdict": verdict,
        }
        _publish_meta(meta, guard, staging, t0, verdict=verdict,
                      undecidable=True, early_terminated=True,
                      undecidable_reason=drop_reason)
        return ["run_meta.json", "verdict.txt"]

    if timing:
        return _timing_run(store, cids, H, exclusion, staging, guard, meta, t0,
                           grant=grant)

    # ---- 步骤 4：抽样框 F（只数支持数，不判阈） -------------------------------
    verify_grant(grant, required_stage="frame", allow_fixture=False)
    F, counts3, per_path = build_frame(store, cids, H, exclusion)
    f_text = _format_tsv(
        ["ingredient", "pt", "paths"],
        [(i, p, per_path[(i, p)]) for i, p in sorted(F)],
    )
    guard.archive("frame_F.tsv", f_text)
    meta["stages"]["4_frame"] = {
        "F_size": len(F), "support_class": counts3,
        "frame_sha256": guard.hashes["frame_F.tsv"],
    }
    print(f"[4] F={len(F)} counts={counts3} "
          f"sha={guard.hashes['frame_F.tsv'][:12]}", flush=True)

    # ---- 步骤 5：风险集 U（只判预热期） --------------------------------------
    verify_grant(grant, required_stage="risk_set", allow_fixture=False)
    U, excl3 = risk_set(store, cids, F)
    warm_inest = getattr(risk_set, "last_inestimable", {"A": 0, "B": 0})
    u_text = _format_tsv(
        ["ingredient", "pt"],
        [(i, p) for i, p in sorted(U)],
    )
    guard.archive("risk_set_U.tsv", u_text)
    meta["stages"]["5_risk_set"] = {
        "U_size": len(U), "excluded": excl3,
        "warmup_inestimable": warm_inest,
        "u_sha256": guard.hashes["risk_set_U.tsv"],
    }
    print(f"[5] U={len(U)} excluded={excl3} "
          f"sha={guard.hashes['risk_set_U.tsv'][:12]}", flush=True)

    # ---- 步骤 6：抽样 ---------------------------------------------------------
    verify_grant(grant, required_stage="sample", allow_fixture=False)
    sample, r = draw_sample(U)
    s_text = _format_tsv(
        ["ingredient", "pt"],
        [(i, p) for i, p in sample],
    )
    guard.archive("analysis_sample.tsv", s_text)
    meta["stages"]["6_sample"] = {
        "r": r, "seed": SEED_SAMPLE, "cap": SAMPLE_MAX,
        "sample_sha256": guard.hashes["analysis_sample.tsv"],
    }
    print(f"[6] r={r} sha={guard.hashes['analysis_sample.tsv'][:12]}",
          flush=True)

    # ---- 次序门闩：从磁盘复核三份清单哈希后才允许 Q/Δ -------------------------
    verify_grant(grant, required_stage="estimate", allow_fixture=False)
    guard.require("frame_F.tsv", "risk_set_U.tsv", "analysis_sample.tsv")
    meta["guard_hashes"] = dict(guard.hashes)

    # ---- 步骤 7：三路径 Q（流式稀疏索引 + 9.4 完整账本） ----------------------
    analysis_gs = [g for _t, g in analysis]
    idx, nvis = pair_index(store, cids, g_lock, paths=("A", "B", "Bp"),
                           pairs=set(sample))
    results = {}
    inestimable = {"A": 0, "B": 0, "Bp": 0}
    ledger_rows = []
    for pair in sample:
        row = {}
        for path in ("A", "B", "Bp"):
            def _rec_step(pth, g_step, cnts, crossed, inest, _pair=pair):
                status = (
                    "inestimable" if inest
                    else ("crossed" if crossed else "not_crossed")
                )
                ledger_rows.append((
                    _pair[0], _pair[1], g_step - W, g_step, pth,
                    cnts["a"], cnts["b"], cnts["c"], cnts["d"], cnts["n"],
                    status,
                ))

            q, n_inest = scan_pair_steps(
                lambda p, g, pr: slice_counts(idx, nvis, p, g, pr),
                path, analysis_gs, pair, on_step=_rec_step)
            inestimable[path] += n_inest
            row[path] = q - W if q is not None else H + 1
        results[pair] = row
    ledger_rows.sort(key=lambda r_item: (r_item[0], r_item[1], r_item[4], r_item[2]))
    ledger_text = _format_tsv(
        ["ingredient", "pt", "t", "g", "path", "a", "b", "c", "d", "n", "status"],
        ledger_rows,
    )
    atomic_write_text(
        os.path.join(staging, "step_ledger.tsv"),
        ledger_text,
    )
    meta["stages"]["7_Q"] = {
        "inestimable_events": inestimable,
        "ledger_cells": len(ledger_rows),
    }
    print(f"[7] Q 算完 inestimable={inestimable} ledger_cells={len(ledger_rows)}", flush=True)

    # ---- 步骤 8：Δ、π̂、主区间 --------------------------------------------------
    N = len(U)
    rows = []
    x_pos = x_neg = 0
    deltas = []
    hit_tab = {"both": 0, "A_only": 0, "B_only": 0, "neither": 0}
    for pair in sample:
        qa, qb, qbp = results[pair]["A"], results[pair]["B"], results[pair]["Bp"]
        d = min(qa, H + 1) - min(qb, H + 1)
        deltas.append(d)
        if d >= 1:
            x_pos += 1
        elif d <= -1:
            x_neg += 1
        a_hit, b_hit = qa <= H, qb <= H
        if a_hit and b_hit:
            hit_tab["both"] += 1
        elif a_hit:
            hit_tab["A_only"] += 1
        elif b_hit:
            hit_tab["B_only"] += 1
        else:
            hit_tab["neither"] += 1
        rows.append({"ingredient": pair[0], "pt": pair[1],
                     "Q_A": qa, "Q_B": qb, "Q_Bp": qbp, "delta": d})
    pi_hat = (x_pos - x_neg) / r if r else None
    if N and r:
        lo, hi, _kl, _ku = main_interval(N, r, x_pos, x_neg)
    else:
        lo = hi = None
    lo_pos, hi_pos = (descriptive_interval(N, r, x_pos, ALPHA1)
                      if N and r else (None, None))
    lo_neg, hi_neg = (descriptive_interval(N, r, x_neg, ALPHA1)
                      if N and r else (None, None))
    verdict = render_verdict(
        N, r, x_pos, x_neg, lo, hi, pi_hat, H,
        lo_pos=lo_pos, hi_pos=hi_pos, lo_neg=lo_neg, hi_neg=hi_neg,
        hit_tab=hit_tab,
    )
    if N == 0:
        primary_undecidable = True
        primary_undecidable_reason = "|U|=0，风险集为空"
    elif r < R_MIN:
        primary_undecidable = True
        primary_undecidable_reason = f"风险集过小（r={r}<{R_MIN}）"
    else:
        primary_undecidable = False
        primary_undecidable_reason = None
    meta["stages"]["8_main"] = {
        "N": N, "r": r, "x_pos": x_pos, "x_neg": x_neg,
        "pi_hat": pi_hat, "interval": [lo, hi],
        "verdict": verdict,
        "undecidable": primary_undecidable,
        "primary_decidable": not primary_undecidable,
        "undecidable_reason": primary_undecidable_reason,
        "pos_prop_interval": [lo_pos, hi_pos],
        "neg_prop_interval": [lo_neg, hi_neg],
    }

    # ---- 步骤 9a：描述性输出（含真正计算的 Harpaz 外部参照对） ----------------
    verify_grant(grant, required_stage="descriptive", allow_fixture=False)
    harpaz_ref_info = (
        load_harpaz_reference(harpaz_pairs_path, harpaz_events_path, grant=grant)
        if harpaz_pairs_path and harpaz_events_path
        else None
    )
    descriptive = _descriptive(store, cids, sample, results, deltas, r, N, H,
                               hit_tab, exclusion, analysis_gs,
                               harpaz_ref_info=harpaz_ref_info)
    ref_buf = io.StringIO()
    ref_w = csv.DictWriter(
        ref_buf, delimiter="\t", lineterminator="\n",
        fieldnames=[
            "drug_concept_name", "diana_ingredients", "event_concept_name",
            "label", "n_pts", "Q_A", "Q_B", "Q_Bp", "delta",
        ],
        extrasaction="ignore",
    )
    ref_w.writeheader()
    for ref_row in descriptive["harpaz_reference"]["pairs"]:
        ref_w.writerow(ref_row)
    atomic_write_text(os.path.join(staging, "harpaz_reference.tsv"), ref_buf.getvalue())

    # ---- 步骤 9b：九项敏感性分析接入主管道（用当次运行病例库/抽样/H，HIGH 10） -
    verify_grant(grant, required_stage="sensitivity", allow_fixture=False)
    sensitivity_mod._ACTIVE_PIPELINE_RUNS[id(grant)] = {
        "guard": guard,
        "store": store,
        "cids": tuple(cids),
        "sample": tuple(sample),
        "H": H,
    }
    try:
        with sensitivity_mod.pipeline_sensitivity_context(
            grant, store, cids, sample, H, _pipeline_guard=guard
        ):
            sens_payload = sensitivity_mod.run_all_for_pipeline(
                store, cids, sample, H, grant=grant
            )
    finally:
        sensitivity_mod._ACTIVE_PIPELINE_RUNS.pop(id(grant), None)
    atomic_write_text(
        os.path.join(staging, "sensitivity.json"),
        json.dumps(sens_payload, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
    )
    descriptive["sensitivity"] = {
        **sens_payload["summary"],
        "artifact": "sensitivity.json",
        "computed_items": list(sens_payload["computed_items"]),
        "blocked_items": list(sens_payload["blocked_items"]),
        "pending_author_decisions": list(
            sens_payload["summary"]["pending_author_decisions"]
        ),
        "real_mode_blocked_items": list(
            sens_payload["summary"]["real_mode_blocked_items"]
        ),
    }
    meta["stages"]["9_descriptive"] = descriptive
    print("[9] 描述性与敏感性输出完毕", flush=True)

    # ---- 结果文件（全部原子写入） ---------------------------------------------
    buf = io.StringIO()
    w = csv.DictWriter(buf, delimiter="\t", lineterminator="\n",
                       fieldnames=["ingredient", "pt", "Q_A", "Q_B",
                                   "Q_Bp", "delta"])
    w.writeheader()
    for row in rows:
        w.writerow(row)
    atomic_write_text(os.path.join(staging, "results.tsv"), buf.getvalue())
    _publish_meta(
        meta, guard, staging, t0, verdict=verdict,
        undecidable=primary_undecidable,
        early_terminated=False,
        undecidable_reason=primary_undecidable_reason,
    )
    return sorted(FULL_STAGE_ARTIFACTS)


def _publish_meta(meta, guard, staging, t0, verdict, undecidable=False,
                  early_terminated=False, undecidable_reason=None):
    """原子写 run_meta.json（含三份清单哈希、输入指纹与来源标记）与 verdict.txt。"""
    meta["guard_hashes"] = dict(guard.hashes)
    meta["elapsed_sec"] = round(time.perf_counter() - t0, 3)
    meta["undecidable"] = bool(undecidable)
    meta["primary_decidable"] = (
        None if meta.get("stage") == "timing" else (not bool(undecidable))
    )
    meta["early_terminated"] = bool(early_terminated)
    meta["undecidable_reason"] = undecidable_reason
    atomic_write_text(
        os.path.join(staging, "run_meta.json"),
        json.dumps(meta, ensure_ascii=False, indent=1, sort_keys=True,
                   default=str) + "\n",
    )
    atomic_write_text(os.path.join(staging, "verdict.txt"), verdict + "\n")


def _descriptive(store, cids, sample, results, deltas, r, N, H, hit_tab,
                 exclusion, analysis_gs, *, harpaz_ref_info=None):
    """§分析步骤 9 + §描述性分析 的全部输出。"""
    import statistics

    def _med(vals):
        return statistics.median(vals) if vals else None

    def _iqr(vals):
        if not vals:
            return [None, None]
        s = sorted(vals)
        return [s[len(s) // 4], s[(3 * len(s)) // 4]]

    desc = {}
    dpos = sum(1 for d in deltas if d >= 1)
    dneg = sum(1 for d in deltas if d <= -1)
    d2pos = sum(1 for d in deltas if d >= 2)
    obs_ab = [results[p]["A"] - results[p]["B"] for p in sample
              if results[p]["A"] <= H and results[p]["B"] <= H]
    d_primes = []
    xp2 = xn2 = 0
    q_abp, q_bpb = [], []
    all3 = []
    for p in sample:
        qa, qb, qbp = results[p]["A"], results[p]["B"], results[p]["Bp"]
        dp = min(qa, H + 1) - min(qbp, H + 1)
        d_primes.append(dp)
        if dp >= 1:
            xp2 += 1
        elif dp <= -1:
            xn2 += 1
        if qa <= H and qbp <= H:
            q_abp.append(qa - qbp)
        if qbp <= H and qb <= H:
            q_bpb.append(qbp - qb)
        if qa <= H and qb <= H and qbp <= H:
            all3.append((qa - qbp, qbp - qb))
    desc["delta"] = {
        "median": _med(deltas), "IQR": _iqr(deltas),
        "mean": (sum(deltas) / r) if r else None,
        "prop_ge1": dpos / r if r else None,
        "prop_ge2": d2pos / r if r else None,
        "prop_le_neg1": dneg / r if r else None,
        "observed_QA_minus_QB": {"n": len(obs_ab), "median": _med(obs_ab)},
    }
    desc["hit_status"] = hit_tab
    desc["prop_neither_hit"] = (hit_tab["neither"] / r) if r else None
    desc["prop_A_not_hit"] = (
        (hit_tab["B_only"] + hit_tab["neither"]) / r if r else None
    )
    desc["prop_B_not_hit"] = (
        (hit_tab["A_only"] + hit_tab["neither"]) / r if r else None
    )
    cum_A, cum_B, cum_Bp = [], [], []
    for t in range(1, H + 1):
        cum_A.append(sum(1 for p in sample if results[p]["A"] <= t))
        cum_B.append(sum(1 for p in sample if results[p]["B"] <= t))
        cum_Bp.append(sum(1 for p in sample if results[p]["Bp"] <= t))
    desc["cumulative_hit_curve"] = {"A": cum_A, "B": cum_B, "Bp": cum_Bp}
    desc["pi_prime_Bp_vs_A"] = (xp2 - xn2) / r if r else None
    desc["delta_prime_dist"] = {
        "x_pos": xp2, "x_neg": xn2,
        "median": _med(d_primes), "mean": (sum(d_primes) / r) if r else None,
    }
    desc["step_diff_A_Bp"] = {
        "n": len(q_abp), "median": _med(q_abp),
        "mean": (sum(q_abp) / len(q_abp)) if q_abp else None,
    }
    desc["step_diff_Bp_B"] = {
        "n": len(q_bpb), "median": _med(q_bpb),
        "mean": (sum(q_bpb) / len(q_bpb)) if q_bpb else None,
    }
    desc["step_diff_all3"] = {
        "n": len(all3),
        "QA_minus_QBp_median": _med([a for a, _b in all3]),
        "QBp_minus_QB_median": _med([b for _a, b in all3]),
    }
    # 成分整簇重抽（描述性敏感性分析）
    by_ing = {}
    for p in sample:
        diff = min(results[p]["A"], H + 1) - min(results[p]["B"], H + 1)
        sgn = 1 if diff >= 1 else (-1 if diff <= -1 else 0)
        by_ing.setdefault(p[0], []).append(sgn)
    m_r = len(by_ing)
    cluster = None
    if m_r >= 20:
        import numpy as np
        rng = np.random.default_rng(20261124)
        ings = sorted(by_ing)
        vals = []
        for _ in range(2000):
            pick = rng.choice(m_r, size=m_r, replace=True)
            flat = []
            for k in pick:
                flat.extend(by_ing[ings[int(k)]])
            vals.append(sum(flat) / len(flat) if flat else 0.0)
        cluster = [float(np.percentile(vals, 2.5)),
                   float(np.percentile(vals, 97.5))]
    desc["cluster_resample_interval"] = cluster
    desc["cluster_ingredients_m_r"] = m_r

    # Harpaz 外部参照层：提供映射表时按 135 个药物–事件对（按病例去重，不按 PT 相加）计算；
    # 未提供时退回按排除表逐对计算以兼容旧测试。
    harpaz = []
    if harpaz_ref_info is not None:
        mapped_pairs, n_ref_total, n_ref_unmapped = harpaz_ref_info
        target_ings = set()
        target_pts = set()
        ev_pt_map = {}
        for item in mapped_pairs:
            target_ings.update(item["ingredients"])
            target_pts.update(item["pts"])
            ev_pt_map[item["ev_norm"]] = item["pts"]
        # 为分析窗各切片构建轻量级倒排索引（仅索引参照对涉及的成分与 PT）
        ing_idx = {}
        ev_idx = {}
        nvis_ref = {}
        for path in ("A", "B", "Bp"):
            for g in analysis_gs:
                i2c = {}
                p2c = {}
                n_vis = 0
                for cid in cids:
                    rec = store.record(path, cid, g)
                    if rec is None:
                        continue
                    n_vis += 1
                    for ing in rec.ingredients:
                        if ing in target_ings:
                            i2c.setdefault(ing, set()).add(cid)
                    for pt in rec.pts:
                        if pt in target_pts:
                            p2c.setdefault(pt, set()).add(cid)
                ing_idx[(path, g)] = i2c
                ev_cids = {}
                for ev_norm, pts_set in ev_pt_map.items():
                    u = set()
                    for pt in pts_set:
                        cset = p2c.get(pt)
                        if cset:
                            u.update(cset)
                    ev_cids[ev_norm] = u
                ev_idx[(path, g)] = ev_cids
                nvis_ref[(path, g)] = n_vis
        _empty_set = frozenset()
        for item in mapped_pairs:
            ings_tup = tuple(item["ingredients"])
            ev_norm = item["ev_norm"]

            def _ev_counts(pth, g_step, _pr, _ings=ings_tup, _ev=ev_norm):
                i2c = ing_idx[(pth, g_step)]
                if len(_ings) == 1:
                    d_cids = i2c.get(_ings[0], _empty_set)
                else:
                    d_cids = set()
                    for ig in _ings:
                        cs = i2c.get(ig)
                        if cs:
                            d_cids.update(cs)
                e_cids = ev_idx[(pth, g_step)][_ev]
                a = len(d_cids & e_cids) if (d_cids and e_cids) else 0
                b = len(d_cids) - a
                c = len(e_cids) - a
                n_vis = nvis_ref[(pth, g_step)]
                return {"a": a, "b": b, "c": c, "d": n_vis - a - b - c, "n": n_vis}

            q_map = {}
            for path in ("A", "B", "Bp"):
                q_g, _n_ine = scan_pair_steps(_ev_counts, path, analysis_gs, item)
                q_map[path] = q_g - W if q_g is not None else H + 1
            harpaz.append({
                "drug_concept_name": item["drug_concept_name"],
                "diana_ingredients": item["diana_ingredients"],
                "event_concept_name": item["event_concept_name"],
                "label": item["label"],
                "n_pts": len(item["pts"]),
                "Q_A": q_map["A"],
                "Q_B": q_map["B"],
                "Q_Bp": q_map["Bp"],
                "delta": min(q_map["A"], H + 1) - min(q_map["B"], H + 1),
            })
        desc["harpaz_reference"] = {
            "level": "drug_event_pair",
            "n_pairs_in_exclusion": len(exclusion),
            "n_reference_pairs_total": n_ref_total,
            "n_unmapped_reference_pairs": n_ref_unmapped,
            "n_evaluated": len(harpaz),
            "pairs": harpaz,
        }
    else:
        if exclusion:
            ex_idx, ex_nvis = pair_index(
                store, cids, store.g_lock, paths=("A", "B", "Bp"),
                pairs=set(exclusion),
            )
            for pair in sorted(exclusion):
                q_map = {}
                for path in ("A", "B", "Bp"):
                    q_g, _n_ine = scan_pair_steps(
                        lambda p, g, pr: slice_counts(ex_idx, ex_nvis, p, g, pr),
                        path, analysis_gs, pair,
                    )
                    q_map[path] = q_g - W if q_g is not None else H + 1
                harpaz.append({
                    "ingredient": pair[0],
                    "pt": pair[1],
                    "drug_concept_name": "",
                    "diana_ingredients": pair[0],
                    "event_concept_name": pair[1],
                    "label": "",
                    "n_pts": 1,
                    "Q_A": q_map["A"],
                    "Q_B": q_map["B"],
                    "Q_Bp": q_map["Bp"],
                    "delta": min(q_map["A"], H + 1) - min(q_map["B"], H + 1),
                })
        desc["harpaz_reference"] = {
            "level": "exclusion_pair_fallback",
            "n_pairs_in_exclusion": len(exclusion),
            "n_evaluated": len(harpaz),
            "pairs": harpaz,
        }
    # 敏感性分析状态：由 sensitivity 模块统一报告
    try:
        import sensitivity as _sens_mod
        desc["sensitivity"] = _sens_mod.sensitivity_status_summary()
    except Exception:
        desc["sensitivity"] = {
            "status": "未实现",
            "items": {},
        }
    return desc


def _timing_run(store, cids, H, exclusion, staging, guard, meta, t0, *,
                grant=None):
    """受保护计时入口：分阶段记录进程峰值 RSS 与耗时；
    严格先持久化并核对 frame_F.tsv / risk_set_U.tsv / analysis_sample.tsv，
    不得跳过阶段记录（合同 5.3）。"""
    verify_grant(grant, required_stage="timing", allow_fixture=False)

    def rss_mb():
        try:
            import ctypes
            from ctypes import wintypes

            class _PCC(ctypes.Structure):
                _fields_ = [("cb", wintypes.DWORD),
                            ("PageFaultCount", wintypes.DWORD),
                            ("PeakWorkingSetSize", ctypes.c_size_t),
                            ("WorkingSetSize", ctypes.c_size_t),
                            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                            ("PagefileUsage", ctypes.c_size_t),
                            ("PeakPagefileUsage", ctypes.c_size_t)]

            psapi = ctypes.windll.psapi
            psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
            psapi.GetProcessMemoryInfo.argtypes = [
                wintypes.HANDLE, ctypes.POINTER(_PCC), wintypes.DWORD]
            pcc = _PCC()
            h = ctypes.windll.kernel32.GetCurrentProcess()
            if psapi.GetProcessMemoryInfo(h, ctypes.byref(pcc),
                                          ctypes.sizeof(pcc)):
                return pcc.PeakWorkingSetSize / 1e6
            return -1.0
        except Exception:
            try:
                import resource
                return resource.getrusage(
                    resource.RUSAGE_SELF).ru_maxrss / 1024
            except Exception:
                return -1.0

    stages = {}
    verify_grant(grant, required_stage="frame", allow_fixture=False)
    t4 = time.perf_counter()
    F, counts3, per_path = build_frame(store, cids, H, exclusion)
    f_text = _format_tsv(
        ["ingredient", "pt", "paths"],
        [(i, p, per_path[(i, p)]) for i, p in sorted(F)],
    )
    guard.archive("frame_F.tsv", f_text)
    stages["4_frame"] = {"sec": round(time.perf_counter() - t4, 3),
                         "peak_rss_mb": round(rss_mb(), 1)}
    meta["stages"]["4_frame"] = {
        "F_size": len(F), "support_class": counts3,
        "frame_sha256": guard.hashes["frame_F.tsv"],
    }

    verify_grant(grant, required_stage="risk_set", allow_fixture=False)
    t5 = time.perf_counter()
    U, excl3 = risk_set(store, cids, F)
    u_text = _format_tsv(
        ["ingredient", "pt"],
        [(i, p) for i, p in sorted(U)],
    )
    guard.archive("risk_set_U.tsv", u_text)
    stages["5_risk"] = {"sec": round(time.perf_counter() - t5, 3),
                        "peak_rss_mb": round(rss_mb(), 1)}
    meta["stages"]["5_risk_set"] = {
        "U_size": len(U), "excluded": excl3,
        "u_sha256": guard.hashes["risk_set_U.tsv"],
    }

    verify_grant(grant, required_stage="sample", allow_fixture=False)
    t6 = time.perf_counter()
    sample, r = draw_sample(U)
    s_text = _format_tsv(
        ["ingredient", "pt"],
        [(i, p) for i, p in sample],
    )
    guard.archive("analysis_sample.tsv", s_text)
    stages["6_sample"] = {"sec": round(time.perf_counter() - t6, 3),
                          "peak_rss_mb": round(rss_mb(), 1)}
    meta["stages"]["6_sample"] = {
        "r": r, "seed": SEED_SAMPLE, "cap": SAMPLE_MAX,
        "sample_sha256": guard.hashes["analysis_sample.tsv"],
    }

    # 与正式主路径同一门闩：先核对 estimate 阶段放行且未被阻塞，再从磁盘复核三份清单哈希后才允许进入步骤 7
    verify_grant(grant, required_stage="estimate", allow_fixture=False)
    guard.require("frame_F.tsv", "risk_set_U.tsv", "analysis_sample.tsv")
    meta["guard_hashes"] = dict(guard.hashes)

    t7i = time.perf_counter()
    idx, nvis = pair_index(store, cids, store.g_lock, paths=("A", "B", "Bp"),
                           pairs=set(sample))
    stages["7_index"] = {"sec": round(time.perf_counter() - t7i, 3),
                         "peak_rss_mb": round(rss_mb(), 1)}
    t7 = time.perf_counter()
    for pair in sample:
        for path in ("A", "B", "Bp"):
            scan_pair_steps(
                lambda p, g, pr: slice_counts(idx, nvis, p, g, pr),
                path, range(W + 1, W + H + 1), pair)
    stages["7_Q"] = {"sec": round(time.perf_counter() - t7, 3),
                     "peak_rss_mb": round(rss_mb(), 1)}
    meta["timing"] = {
        "elapsed_sec": round(time.perf_counter() - t0, 3),
        "stage_peaks": stages,
        "n_caseids": len(cids), "F": len(F), "U": len(U), "r": r,
        "g_lock": store.g_lock, "H": H,
    }
    meta["undecidable"] = False
    meta["primary_decidable"] = None
    meta["early_terminated"] = False
    meta["undecidable_reason"] = None
    atomic_write_text(
        os.path.join(staging, "run_meta.json"),
        json.dumps(meta, ensure_ascii=False, indent=1, sort_keys=True,
                   default=str) + "\n",
    )
    print(f"[timing] {meta['timing']}", flush=True)
    return [
        "frame_F.tsv", "risk_set_U.tsv", "analysis_sample.tsv",
        "stage_manifest.json", "run_meta.json",
    ]


def _require_exact_nonneg_int_dict(obj, required_keys, check_name: str):
    if not isinstance(obj, dict) or set(obj.keys()) != set(required_keys):
        raise GateError(
            "GATE_INVALID_COUNTS", check_name,
            expected=sorted(required_keys),
            actual=sorted(obj.keys()) if isinstance(obj, dict) else type(obj).__name__,
        )
    for k in required_keys:
        v = obj[k]
        if type(v) is not int or v < 0:
            raise GateError(
                "GATE_INVALID_COUNTS", f"{check_name}.{k}",
                expected="non-negative int", actual=v,
            )


def _require_finite_num(val, check_name: str):
    if type(val) is bool or not isinstance(val, (int, float)) or not math.isfinite(val):
        raise GateError(
            "GATE_INVALID_COUNTS", check_name,
            expected="finite number (not bool/None/NaN/Inf)", actual=val,
        )


def summarize_committed_bundle(bundle_dir, *, grant=None, expected_run_id=None):
    """受保护结果包汇总/消费入口（覆盖 G11、G13、G14、G17、G19、G20 与 HIGH 6/7/8/14）。

    1. 核对调用者凭据；
    2. 通过 gate.verify_committed_bundle 核对非 .staging、COMMIT.json、模式来源、
       expected_run_id 与阶段权威文件集合的逐件哈希；
    3. 核对 analysis_sample.tsv 与 results.tsv 的主键集合精确一致（合同 4.5 / G19）；
    4. 核对 run_meta.json 内全部必需分类键、非负整数计数与有限数值（HIGH 8）；
    5. 核对 step_ledger.tsv 逐格行数与不可估总数一致（HIGH 14），以及 sensitivity.json 完整可读。
    """
    verify_grant(grant, required_stage="descriptive", allow_fixture=False)
    if expected_run_id is not None and expected_run_id != grant.run_id:
        raise GateError(
            "GATE_PROVENANCE_CONFLICT", "expected_run_id_vs_grant",
            expected=grant.run_id, actual=expected_run_id,
        )
    commit_rec = verify_committed_bundle(
        bundle_dir,
        expected_mode=grant.mode,
        expected_run_id=grant.run_id,
    )
    meta = json.loads(
        open(os.path.join(bundle_dir, "run_meta.json"), "r", encoding="utf-8").read()
    )
    if meta.get("mode") != commit_rec["mode"] or meta.get("run_id") != commit_rec["run_id"]:
        raise GateError(
            "GATE_PROVENANCE_CONFLICT", "meta_vs_commit_provenance",
            expected={"mode": commit_rec["mode"], "run_id": commit_rec["run_id"]},
            actual={"mode": meta.get("mode"), "run_id": meta.get("run_id")},
        )
    commit_stage = commit_rec.get("stage")
    meta_stage = meta.get("stage")
    if meta_stage is not None and commit_stage is not None and meta_stage != commit_stage:
        raise GateError(
            "GATE_BUNDLE_CORRUPT", "meta_vs_commit_stage",
            expected=commit_stage, actual=meta_stage,
        )
    if commit_stage != "full" or meta_stage not in (None, "full"):
        raise GateError(
            "GATE_WRONG_STAGE", "summarize.bundle_stage",
            expected="full",
            actual={"commit_stage": commit_stage, "meta_stage": meta_stage},
            detail="主分析汇总器仅消费 full 阶段结果包，拒绝计时包（不论两件式还是五件式）",
        )
    if ("primary_decidable" in meta and "primary_decidable" in commit_rec
            and meta.get("primary_decidable") != commit_rec.get("primary_decidable")):
        raise GateError(
            "GATE_BUNDLE_CORRUPT", "meta_vs_commit_primary_decidable",
            expected=commit_rec.get("primary_decidable"),
            actual=meta.get("primary_decidable"),
        )
    commit_undec = bool(commit_rec.get("undecidable", False))
    commit_early = (
        commit_rec["early_terminated"]
        if "early_terminated" in commit_rec
        else commit_undec
    )
    if "undecidable" in meta and bool(meta.get("undecidable")) != commit_undec:
        raise GateError(
            "GATE_BUNDLE_CORRUPT", "meta_vs_commit_undecidable",
            expected=commit_undec, actual=meta.get("undecidable"),
        )
    if "early_terminated" in meta and bool(meta.get("early_terminated")) != bool(commit_early):
        raise GateError(
            "GATE_BUNDLE_CORRUPT", "meta_vs_commit_early_terminated",
            expected=bool(commit_early), actual=meta.get("early_terminated"),
        )

    # 合法两件式“不可判定”提前终止终态（仅限 full 阶段）：按两件式集合核验后直接返回不可判定原因
    if commit_early:
        if set(commit_rec["artifacts"].keys()) != set(UNDECIDABLE_EARLY_ARTIFACTS):
            raise GateError(
                "GATE_BUNDLE_CORRUPT", "bundle_required_artifacts",
                expected=sorted(UNDECIDABLE_EARLY_ARTIFACTS),
                actual=sorted(commit_rec["artifacts"].keys()),
            )
        verdict_txt = open(
            os.path.join(bundle_dir, "verdict.txt"), "r", encoding="utf-8"
        ).read().strip()
        if not verdict_txt:
            raise GateError(
                "GATE_BUNDLE_CORRUPT", "undecidable_verdict_nonempty",
                expected="non-empty verdict.txt", actual="",
            )
        reason = (
            meta.get("undecidable_reason")
            or commit_rec.get("undecidable_reason")
            or verdict_txt
        )
        return {
            "mode": commit_rec["mode"],
            "stage": commit_stage,
            "run_id": commit_rec["run_id"],
            "undecidable": True,
            "primary_decidable": False,
            "early_terminated": True,
            "undecidable_reason": reason,
            "N": None,
            "r": None,
            "x_pos": None,
            "x_neg": None,
            "pi_hat": None,
            "verdict": verdict_txt,
        }

    # 非提前终止终态：必须包含完整分析阶段全部产物（拒绝 timing 等非分析汇总包）
    missing_full = set(FULL_STAGE_ARTIFACTS) - set(commit_rec["artifacts"].keys())
    if missing_full:
        raise GateError(
            "GATE_BUNDLE_CORRUPT", "bundle_required_artifacts",
            expected=sorted(FULL_STAGE_ARTIFACTS),
            actual={"missing": sorted(missing_full)},
        )

    # 逐表核对主键精确集合一致（analysis_sample.tsv == results.tsv），统一按 csv.reader(delimiter="\t") 解码
    sample_keys = []
    with open(os.path.join(bundle_dir, "analysis_sample.tsv"), "r",
              encoding="utf-8", newline="") as f:
        rd_s = csv.reader(f, delimiter="\t")
        next(rd_s, None)
        for parts in rd_s:
            if not parts or not any(c.strip() for c in parts):
                continue
            if len(parts) < 2:
                raise GateError(
                    "GATE_INVALID_COUNTS", "analysis_sample_row_format",
                    expected=">=2 tab-separated columns", actual=parts,
                )
            sample_keys.append((parts[0], parts[1]))
    res_keys = []
    with open(os.path.join(bundle_dir, "results.tsv"), "r",
              encoding="utf-8", newline="") as f:
        rd_r = csv.reader(f, delimiter="\t")
        next(rd_r, None)
        for parts in rd_r:
            if not parts or not any(c.strip() for c in parts):
                continue
            if len(parts) < 2:
                raise GateError(
                    "GATE_INVALID_COUNTS", "results_row_format",
                    expected=">=2 tab-separated columns", actual=parts,
                )
            res_keys.append((parts[0], parts[1]))
    if len(sample_keys) != len(set(sample_keys)) or set(sample_keys) != set(res_keys):
        raise GateError(
            "GATE_INVALID_COUNTS", "sample_vs_results_key_set",
            expected=f"{len(sample_keys)} unique sample keys",
            actual={"sample": len(sample_keys), "results": len(res_keys)},
        )

    # 计数自洽与必需键/有限数值核对（G14 & HIGH 8）
    s1 = meta.get("stages", {}).get("1_manifest", {})
    s4 = meta.get("stages", {}).get("4_frame", {})
    s5 = meta.get("stages", {}).get("5_risk_set", {})
    s6 = meta.get("stages", {}).get("6_sample", {})
    s7 = meta.get("stages", {}).get("7_Q", {})
    s8 = meta.get("stages", {}).get("8_main", {})
    s9 = meta.get("stages", {}).get("9_descriptive", {})

    sc = s4.get("support_class")
    _require_exact_nonneg_int_dict(sc, ("both", "A_only", "B_only"), "support_class")
    if type(s4.get("F_size")) is not int or s4["F_size"] != sc["both"] + sc["A_only"] + sc["B_only"]:
        raise GateError(
            "GATE_INVALID_COUNTS", "F_size_sum",
            expected=s4.get("F_size"), actual=sc
        )
    ex = s5.get("excluded")
    _require_exact_nonneg_int_dict(ex, ("both", "A_only", "B_only"), "excluded")
    if (type(s5.get("U_size")) is not int
            or s4["F_size"] != s5["U_size"] + ex["both"] + ex["A_only"] + ex["B_only"]):
        raise GateError(
            "GATE_INVALID_COUNTS", "U_plus_excluded_eq_F",
            expected=s4.get("F_size"),
            actual={"U_size": s5.get("U_size"), "excluded": ex}
        )
    r = s8.get("r")
    N = s8.get("N")
    if (type(r) is not int or type(N) is not int
            or N != s5["U_size"] or r != s6.get("r") or r != len(res_keys)):
        raise GateError(
            "GATE_INVALID_COUNTS", "r_N_consistency",
            expected={"N": s5.get("U_size"), "r": s6.get("r"), "rows": len(res_keys)},
            actual={"N": N, "r": r}
        )
    ht = s9.get("hit_status")
    _require_exact_nonneg_int_dict(
        ht, ("both", "A_only", "B_only", "neither"), "hit_status"
    )
    if sum(ht[k] for k in ("both", "A_only", "B_only", "neither")) != r:
        raise GateError(
            "GATE_INVALID_COUNTS", "hit_status_sum",
            expected=r, actual=ht
        )
    xp, xn = s8.get("x_pos"), s8.get("x_neg")
    if type(xp) is not int or type(xn) is not int or xp < 0 or xn < 0 or xp + xn > r:
        raise GateError(
            "GATE_INVALID_COUNTS", "x_pos_x_neg_bounds",
            expected=f"0 <= x_pos + x_neg <= {r}",
            actual={"x_pos": xp, "x_neg": xn}
        )
    if r > 0:
        _require_finite_num(s8.get("pi_hat"), "8_main.pi_hat")
        iv = s8.get("interval")
        if not isinstance(iv, list) or len(iv) != 2:
            raise GateError(
                "GATE_INVALID_COUNTS", "8_main.interval",
                expected="2-element list", actual=iv,
            )
        _require_finite_num(iv[0], "8_main.interval[0]")
        _require_finite_num(iv[1], "8_main.interval[1]")

    # 9.4 完整账本核对（HIGH 14），统一按 csv.reader(delimiter="\t") 解码含引号/制表符成分名
    H = s1.get("H")
    if type(H) is not int or H <= 0:
        raise GateError("GATE_INVALID_COUNTS", "1_manifest.H", expected=">0 int", actual=H)
    data_rows = []
    with open(os.path.join(bundle_dir, "step_ledger.tsv"), "r",
              encoding="utf-8", newline="") as f:
        rd_l = csv.reader(f, delimiter="\t")
        next(rd_l, None)
        for parts in rd_l:
            if not parts or not any(c.strip() for c in parts):
                continue
            data_rows.append(parts)
    if len(data_rows) != r * H * 3:
        raise GateError(
            "GATE_INVALID_COUNTS", "step_ledger_row_count",
            expected=r * H * 3, actual=len(data_rows),
        )
    ledger_inest = {"A": 0, "B": 0, "Bp": 0}
    for parts in data_rows:
        if len(parts) != 11 or parts[4] not in ledger_inest or parts[10] not in ("crossed", "not_crossed", "inestimable"):
            raise GateError(
                "GATE_INVALID_COUNTS", "step_ledger_row_format",
                expected="11-col valid status", actual=str(parts)[:80],
            )
        if parts[10] == "inestimable":
            ledger_inest[parts[4]] += 1
    if ledger_inest != s7.get("inestimable_events"):
        raise GateError(
            "GATE_INVALID_COUNTS", "step_ledger_inestimable_match",
            expected=s7.get("inestimable_events"), actual=ledger_inest,
        )

    # Harpaz 外部参照层逐项核验：当凭据绑定了冻结参照映射表时，逐条比对参照键、成分、标签、事件分组
    bound_hp_path = None
    bound_he_path = None
    for b_pth, b_info in (getattr(grant, "bound_inputs", {}) or {}).items():
        if b_info.get("role") == "harpaz_pairs_mapped":
            bound_hp_path = b_pth
        elif b_info.get("role") == "harpaz_event_to_pt":
            bound_he_path = b_pth
    if bound_hp_path and bound_he_path:
        pr_raw = get_bound_input_bytes(grant, bound_hp_path)
        ev_raw = get_bound_input_bytes(grant, bound_he_path)
        if pr_raw is None:
            pr_raw = open(bound_hp_path, "rb").read()
        if ev_raw is None:
            ev_raw = open(bound_he_path, "rb").read()
        exp_ref = parse_harpaz_reference_bytes(pr_raw, ev_raw)
        exp_by_key = {
            (it["drug_concept_name"], it["event_concept_name"]): (
                it["diana_ingredients"], it["label"], len(it["pts"])
            )
            for it in exp_ref["mapped_pairs"]
        }
        ref_tsv_rows = {}
        with open(os.path.join(bundle_dir, "harpaz_reference.tsv"), "r",
                  encoding="utf-8", newline="") as f:
            for row in csv.DictReader(f, delimiter="\t"):
                key = (row.get("drug_concept_name", ""), row.get("event_concept_name", ""))
                try:
                    n_pts_v = int(row.get("n_pts", ""))
                    qa_v = int(row.get("Q_A", ""))
                    qb_v = int(row.get("Q_B", ""))
                    qbp_v = int(row.get("Q_Bp", ""))
                    d_v = int(row.get("delta", ""))
                except Exception as e:
                    raise GateError(
                        "GATE_SPEC_CONFLICT", "harpaz_reference.numeric_fields",
                        expected="integer n_pts/Q_A/Q_B/Q_Bp/delta", actual=row,
                    ) from e
                if (not (1 <= qa_v <= H + 1) or not (1 <= qb_v <= H + 1)
                        or not (1 <= qbp_v <= H + 1) or d_v != qa_v - qb_v):
                    raise GateError(
                        "GATE_SPEC_CONFLICT", "harpaz_reference.q_delta_consistency",
                        expected=f"1<=Q<={H+1} and delta==Q_A-Q_B", actual=row,
                    )
                if key in ref_tsv_rows:
                    raise GateError(
                        "GATE_SPEC_CONFLICT", "harpaz_reference.duplicate_key",
                        expected="unique (drug_concept_name, event_concept_name)", actual=key,
                    )
                ref_tsv_rows[key] = (
                    row.get("diana_ingredients", ""),
                    row.get("label", ""),
                    n_pts_v,
                    qa_v, qb_v, qbp_v, d_v,
                )
        if set(ref_tsv_rows.keys()) != set(exp_by_key.keys()):
            raise GateError(
                "GATE_SPEC_CONFLICT", "harpaz_reference.key_set_vs_frozen",
                expected=f"{len(exp_by_key)} frozen drug-event keys",
                actual={"missing": len(set(exp_by_key) - set(ref_tsv_rows)),
                        "extra": len(set(ref_tsv_rows) - set(exp_by_key))},
            )
        for key, exp_vals in exp_by_key.items():
            got_vals = ref_tsv_rows[key][:3]
            if got_vals != exp_vals:
                raise GateError(
                    "GATE_SPEC_CONFLICT", "harpaz_reference.item_vs_frozen",
                    expected={"key": key, "ingredients_label_npts": exp_vals},
                    actual={"key": key, "ingredients_label_npts": got_vals},
                )
        hr_meta = s9.get("harpaz_reference")
        if (not isinstance(hr_meta, dict)
                or hr_meta.get("level") != "drug_event_pair"
                or hr_meta.get("n_reference_pairs_total") != exp_ref["n_total"]
                or hr_meta.get("n_unmapped_reference_pairs") != exp_ref["n_unmapped"]
                or hr_meta.get("n_evaluated") != len(exp_by_key)):
            raise GateError(
                "GATE_SPEC_CONFLICT", "harpaz_reference.meta_summary_vs_frozen",
                expected={
                    "level": "drug_event_pair",
                    "n_total": exp_ref["n_total"],
                    "n_unmapped": exp_ref["n_unmapped"],
                    "n_evaluated": len(exp_by_key),
                },
                actual=hr_meta if isinstance(hr_meta, dict) else type(hr_meta).__name__,
            )
        meta_pairs = hr_meta.get("pairs")
        if not isinstance(meta_pairs, list) or len(meta_pairs) != len(ref_tsv_rows):
            raise GateError(
                "GATE_SPEC_CONFLICT", "harpaz_reference.meta_pairs_count",
                expected=len(ref_tsv_rows),
                actual=len(meta_pairs) if isinstance(meta_pairs, list) else type(meta_pairs).__name__,
            )
        for mp_item in meta_pairs:
            mkey = (mp_item.get("drug_concept_name", ""), mp_item.get("event_concept_name", ""))
            mval = (
                mp_item.get("diana_ingredients", ""),
                mp_item.get("label", ""),
                mp_item.get("n_pts"),
                mp_item.get("Q_A"), mp_item.get("Q_B"),
                mp_item.get("Q_Bp"), mp_item.get("delta"),
            )
            if mkey not in ref_tsv_rows or ref_tsv_rows[mkey] != mval:
                raise GateError(
                    "GATE_SPEC_CONFLICT", "harpaz_reference.meta_vs_tsv_item",
                    expected=ref_tsv_rows.get(mkey), actual=mval,
                )

    # sensitivity.json 核对（HIGH 10）
    sens_obj = json.loads(
        open(os.path.join(bundle_dir, "sensitivity.json"), "r", encoding="utf-8").read()
    )
    if not isinstance(sens_obj, dict) or sens_obj.get("run_id") != commit_rec["run_id"] or not isinstance(sens_obj.get("results"), dict):
        raise GateError(
            "GATE_PROVENANCE_CONFLICT", "sensitivity_json_provenance",
            expected=commit_rec["run_id"],
            actual=sens_obj.get("run_id") if isinstance(sens_obj, dict) else None,
        )

    return {
        "mode": commit_rec["mode"],
        "stage": commit_stage,
        "run_id": commit_rec["run_id"],
        "undecidable": commit_undec,
        "primary_decidable": not commit_undec,
        "early_terminated": False,
        "undecidable_reason": meta.get("undecidable_reason") or commit_rec.get("undecidable_reason"),
        "N": N,
        "r": r,
        "x_pos": xp,
        "x_neg": xn,
        "pi_hat": s8.get("pi_hat"),
        "verdict": s8.get("verdict"),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--packages", required=True)
    ap.add_argument("--dictionary", required=True)
    ap.add_argument("--exclusion", required=True)
    ap.add_argument("--harpaz-pairs", default=None,
                    help="Harpaz 参照对映射表 harpaz_pairs_mapped.tsv（与 --harpaz-events 成对提供）")
    ap.add_argument("--harpaz-events", default=None,
                    help="Harpaz 事件 PT 清单表 harpaz_event_to_pt.tsv（与 --harpaz-pairs 成对提供）")
    ap.add_argument("--out", required=True)
    ap.add_argument("--real-data", action="store_true",
                    help="请求真实模式（不构成放行；必须通过完整信任根引用链核验）")
    ap.add_argument("--timing", action="store_true")
    ap.add_argument("--synthetic-window-size", type=int, default=None,
                    help="仅合成模式有效：显式指定合成小世界包数")
    ap.add_argument("--stage", default=None)
    ap.add_argument("--root-digest", default=DEFAULT_ROOT_DIGEST_PATH)
    ap.add_argument("--release", default=DEFAULT_RELEASE_PATH)
    ap.add_argument("--prereg-seal", default=DEFAULT_PREREG_SEAL_PATH)
    ap.add_argument("--prereg", default=None,
                    help="封存版 PREREG.md 路径（真实模式必须显式给出，不得静默使用代码目录旧稿）")
    ap.add_argument("--acceptance", default=DEFAULT_ACCEPTANCE_PATH)
    ap.add_argument("--required-tests", default=DEFAULT_REQUIRED_TESTS_PATH)
    ap.add_argument("--frozen-packages-tsv", default=DEFAULT_FROZEN_PACKAGES_TSV)
    ap.add_argument("--code-root", default=None)
    ap.add_argument("--spec-override", action="append", default=None,
                    help="规格覆盖 key=val（真实模式一律拒绝）")
    args = ap.parse_args()
    _utf8_stdio()

    spec_overrides = None
    if args.spec_override:
        spec_overrides = {}
        for item in args.spec_override:
            if "=" in item:
                k, v = item.split("=", 1)
                spec_overrides[k.strip()] = v.strip()
            else:
                spec_overrides[item.strip()] = True

    try:
        run(
            args.manifest,
            args.packages,
            args.dictionary,
            args.exclusion,
            args.out,
            real_ok=args.real_data,
            timing=args.timing,
            synthetic_window_size=args.synthetic_window_size,
            spec_overrides=spec_overrides,
            stage=args.stage,
            root_digest_path=args.root_digest,
            release_path=args.release,
            prereg_seal_path=args.prereg_seal,
            prereg_path=args.prereg,
            acceptance_path=args.acceptance,
            required_tests_path=args.required_tests,
            frozen_packages_tsv_path=args.frozen_packages_tsv,
            code_root=args.code_root,
            harpaz_pairs_path=args.harpaz_pairs,
            harpaz_events_path=args.harpaz_events,
        )
    except GateError as e:
        print(str(e), file=sys.stderr, flush=True)
        sys.exit(exit_code_for(e))
    except Exception as e:
        print(f"[PIPELINE_ERROR] {type(e).__name__}: {e}", file=sys.stderr,
              flush=True)
        sys.exit(24)


if __name__ == "__main__":
    main()
