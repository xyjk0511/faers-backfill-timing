"""季度包读取、表头规范化、行级异常处置、文本规范化、成分化与删除清单。

只依赖标准库。逐行流式处理，不把整张表读进内存。
对应章节：§数据与双路径定义（表头规范、记录键、行级异常的处置）、
§四格表与达阈规则（成分化、PT 规范化）。

行级异常的处置（PREREG 第 5 版代码首审后补，集中在本模块，唯一实现点）：
  ①解码：先去成员开头的 UTF-8 BOM，再逐行按 UTF-8 解码；失败的行改按
    ISO-8859-1 解码，保留并计数。字段只按 "$" 切分，引号不作引用符，
    字段长度不设上限（不用 csv 模块切行）。
  ②行级异常剔除并计数（不停止）：字段数与表头不一致；DEMO 中
    primaryid/caseid/caseversion 任一缺失或不是十进制整数；同包 DEMO 中
    primaryid 相同而内容不完全相同的全部行（完全相同的重复行保留一行、
    另行计数）；子表中 primaryid 非十进制整数、在同包 DEMO 找不到、
    caseid 与 DEMO 不一致的行。
  ③超限即不可判定：DEMO/DRUG/REAC 任一表剔除超过 0.1% 时主判据记
    "不可判定（行级异常超限）"（由 run_main 读 row_drops 判定）。
  ④包级异常停止：必需表缺失、表头缺必需列或列名重复、同一包同名表
    两个成员、成员无法解压、表头含 ISO-8859-1 回退污染 BOM（ï»¿）。

闸门要求（GATE_CONTRACT.md 第一节、第三节）：
  - 所有读包与读辅助表入口第一步必须通过 gate.verify_bound_input 核验凭据、
    绑定路径与合成标记，拒绝无凭据/伪造凭据/未绑定路径。
  - 读表函数禁止“默认读全部列”：required_cols 缺失、None 或空列表一律拒绝。
"""
import csv
import datetime
import io
import os
import re
import sys
import zipfile

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))

from gate import (
    GateError,
    get_bound_input_bytes,
    inspect_synthetic_marker,
    open_bound_zip,
    verify_bound_input,
)
from spec import TABLE_DELIMITER

# 必需列：DEMO/DRUG/REAC 三张必需表 + 四张可选子表的主键列。
DEMO_REQUIRED_COLS = ("primaryid", "caseid", "caseversion", "init_fda_dt",
                      "fda_dt")
DRUG_REQUIRED_COLS = ("primaryid", "caseid", "drugname")   # prod_ai 允许缺列
REAC_REQUIRED_COLS = ("primaryid", "caseid", "pt")
CHILD_REQUIRED_COLS = {"drug": DRUG_REQUIRED_COLS,
                       "reac": REAC_REQUIRED_COLS,
                       "outc": ("primaryid", "caseid"),
                       "indi": ("primaryid", "caseid"),
                       "ther": ("primaryid", "caseid"),
                       "rpsr": ("primaryid", "caseid")}
# OUTC 结局列白名单：FDA 2018 年起为 outc_cod，早期历史别名 outc_code 也接受。
OUTC_OUTCOME_COLS = ("outc_cod", "outc_code")
# 七张表：必需三张 + 可选四张（B 表 Q6：全部读取；可选表成员缺失不报错，
# 但成员存在而表头缺主键列或列名重复 -> 包级异常停止）。
REQUIRED_TABLES = ("demo", "drug", "reac")
OPTIONAL_TABLES = ("outc", "indi", "ther", "rpsr")
ALL_TABLES = REQUIRED_TABLES + OPTIONAL_TABLES

DROP_RATE_LIMIT = 0.001      # 行级剔除超过 0.1% -> 主判据不可判定
AUDIT_TABLES = ("demo", "drug", "reac")   # 0.1% 界只核这三张（PREREG 明文）

_UTF8_BOM = b"\xef\xbb\xbf"
_LATIN1_BOM_MOJIBAKE = "\u00ef\u00bb\u00bf"   # "ï»¿"
_WS = re.compile(r"\s+")
_INT_RE = re.compile(r"^[0-9]+$")


class PackageError(RuntimeError):
    """包级异常（④）：必需表缺失、表头缺必需列/列名重复/BOM污染、同名表两个成员、
    成员无法解压、预期删除清单缺失。带包号与成员名信息。"""
    pass


def normalize_header(raw: str) -> str:
    """表头单元格：去开头 UTF-8 BOM (\ufeff)、去首尾空白、统一小写（§表头规范）。"""
    if raw is None:
        return ""
    return str(raw).lstrip("\ufeff").strip().lower()


def normalize_pt(raw) -> str:
    """PT 文本规范化：去首尾空白、转大写（§MedDRA 条）。"""
    if raw is None:
        return ""
    return str(raw).strip().upper()


def normalize_drug_key(raw) -> str:
    """查词典前的药名规范化（唯一）：去首尾空白、连续空白压成一个空格、
    转小写（§成分化；不去标点、不去括号、不模糊匹配）。"""
    if raw is None:
        return ""
    return _WS.sub(" ", str(raw).strip()).lower()


def is_decimal_int(s) -> bool:
    """可解析的十进制整数字符串（行级②判定用；不做替代排序）。"""
    if s is None:
        return False
    return bool(_INT_RE.match(str(s).strip()))


def is_valid_date(s) -> bool:
    """有效日期：8 位数字 YYYYMMDD 且是真实存在的日历日（§B 的入组函数）。"""
    if s is None:
        return False
    s = str(s).strip()
    if len(s) != 8 or not s.isdigit():
        return False
    try:
        datetime.date(int(s[0:4]), int(s[4:6]), int(s[6:8]))
    except ValueError:
        return False
    return True


def to_int(s, default=None):
    try:
        return int(str(s).strip())
    except (TypeError, ValueError):
        return default


def _require_columns_arg(required_cols):
    """合同 1.3：读数据函数禁止默认读全部列；缺省/None/空列表一律拒绝。"""
    if required_cols is None:
        raise GateError(
            "GATE_COLUMNS_REQUIRED", "required_cols",
            expected="non-empty sequence of column names", actual=None
        )
    if isinstance(required_cols, (str, bytes)):
        raise GateError(
            "GATE_COLUMNS_REQUIRED", "required_cols",
            expected="sequence of column names (not str)", actual=required_cols
        )
    cols = [normalize_header(c) for c in required_cols if str(c).strip()]
    if not cols:
        raise GateError(
            "GATE_COLUMNS_REQUIRED", "required_cols",
            expected="non-empty sequence of column names", actual=[]
        )
    return tuple(cols)


def _find_member(source, member_prefix, required=True):
    """在 zip 或目录里按 basename 前缀找唯一 .txt 成员。
    找不到：required -> PackageError；否则返回 None。
    多个同名表成员（歧义）-> PackageError（包级异常④）。"""
    hits = []
    if isinstance(source, zipfile.ZipFile):
        for n in source.namelist():
            base = n.replace("\\", "/").rsplit("/", 1)[-1].lower()
            if base.startswith(member_prefix.lower()) and base.endswith(".txt"):
                hits.append(n)
        if len(hits) > 1:
            raise PackageError(
                f"包内同名表 {member_prefix}* 有两个成员: {sorted(hits)}")
        if not hits:
            if required:
                raise PackageError(f"必需表 {member_prefix}* 在包内不存在")
            return None
        return ("zip", hits[0])
    for root, _dirs, files in os.walk(source):
        for fn in files:
            base = fn.lower()
            if base.startswith(member_prefix.lower()) \
                    and base.endswith(".txt"):
                hits.append(os.path.join(root, fn))
    if len(hits) > 1:
        raise PackageError(
            f"目录内同名表 {member_prefix}* 有两个成员: {sorted(hits)}")
    if not hits:
        if required:
            raise PackageError(f"必需表 {member_prefix}* 在目录内不存在")
        return None
    return ("file", hits[0])


def _open_member(source, loc):
    kind, name = loc
    if kind == "zip":
        return source.open(name)
    return open(name, "rb")


def _resolve_bound_zip(source, grant):
    """优先使用 authorize 阶段整块读入并核验过哈希的内存字节构建只读 ZipFile，
    防止授权后磁盘文件被替换（HIGH 5 TOCTOU 防护）。返回 (effective_source, owned)。"""
    return open_bound_zip(grant, source)


def iter_member_rows(source, member_prefix, required=True, lineno=False,
                     *, grant=None, g=None):
    """按行级异常①读取一个成员（受保护入口，第一步核验凭据与绑定路径）。

    产出 (fields: list[str], latin1: bool)；lineno=True 时产出
    (fields, latin1, physical_line_no)。表头行按同样规则产出（行号 1）。
    成员无法解压/读取 -> PackageError。
    """
    verify_bound_input(grant, source, role="package", g=g, check_marker=True)

    def _gen():
        eff_source, owned = _resolve_bound_zip(source, grant)
        try:
            yield from _iter_member_rows_checked(
                eff_source, member_prefix, required=required, lineno=lineno
            )
        finally:
            if owned:
                eff_source.close()

    return _gen()


def _iter_member_rows_checked(source, member_prefix, required=True,
                              lineno=False):
    loc = _find_member(source, member_prefix, required=required)
    if loc is None:
        return
    try:
        fh = _open_member(source, loc)
    except Exception as e:
        raise PackageError(f"成员 {loc[1]} 无法解压/读取: {e}") from e
    with fh:
        try:
            data = fh.read()
        except Exception as e:
            raise PackageError(f"成员 {loc[1]} 无法解压/读取: {e}") from e
    if data.startswith(_UTF8_BOM):
        data = data[len(_UTF8_BOM):]
    # 逐行：按原始字节切（兼容 \r\n / \n），逐行 UTF-8 解码
    for i, raw in enumerate(data.splitlines(), start=1):
        try:
            line = raw.decode("utf-8")
            latin1 = False
        except UnicodeDecodeError:
            line = raw.decode("iso-8859-1")
            latin1 = True
        fields = line.split(TABLE_DELIMITER)
        if lineno:
            yield fields, latin1, i
        else:
            yield fields, latin1


def _norm_cols(header_fields, member_prefix=""):
    """规范化表头列名；检测 ISO-8859-1 回退残留的 ï»¿ BOM 污染；返回 (cols, dup_cols)。"""
    cols = []
    for raw_c in header_fields:
        c = normalize_header(raw_c)
        if _LATIN1_BOM_MOJIBAKE in c:
            raise PackageError(
                f"{member_prefix} 表头含 ISO-8859-1 回退残留的 UTF-8 BOM (ï»¿): {raw_c!r}")
        cols.append(c)
    seen, dups = set(), set()
    for c in cols:
        if c in seen:
            dups.add(c)
        seen.add(c)
    return cols, dups


class TableResult:
    """一张表的解析结果：records + 行级剔除计数 + 解码计数。"""

    __slots__ = ("cols", "records", "drops", "latin1_rows", "n_data_rows")

    def __init__(self):
        self.cols = None
        self.records = []          # list[dict]
        self.drops = {}            # reason -> n_dropped
        self.latin1_rows = 0
        self.n_data_rows = 0

    def drop(self, reason, n=1):
        self.drops[reason] = self.drops.get(reason, 0) + n


def parse_table(source, member_prefix, required_cols=None, g=None,
                required=True, lineno_bad=False, outcome_cols=None, *,
                grant=None):
    """读一张表 -> TableResult（受保护入口）。

    1. 核验凭据、绑定路径与标记；
    2. 强制要求非空 required_cols（禁止默认读全部列）；
    3. 校验表头无 BOM 污染、无重复列、必需列齐全；
    4. 行级②里“字段数与表头不一致”在此剔除计数。
    5. outcome_cols：可选结局列白名单，成员存在时表头必须至少含其中一个；
       用于 OUTC 的 outc_cod / outc_code 双写法兼容。
    """
    verify_bound_input(grant, source, role="package", g=g, check_marker=True)
    req_cols = _require_columns_arg(required_cols)

    eff_source, owned = _resolve_bound_zip(source, grant)
    try:
        # 先显式检查成员是否存在：可选表确实缺成员才返回 None；
        # 若存在两个同名候选成员（歧义）或无法解压，一律抛出 PackageError（HIGH 9）。
        loc = _find_member(eff_source, member_prefix, required=required)
        if loc is None:
            return None
        res = TableResult()
        it = _iter_member_rows_checked(eff_source, member_prefix, required=required,
                                       lineno=True)
        try:
            first = next(it)
        except StopIteration:
            if outcome_cols is not None:
                raise PackageError(
                    f"{member_prefix} 成员存在但无表头行，无法核对结局列")
            if required:
                raise PackageError(f"表 {member_prefix} 为空（无表头行）")
            return res
        hdr_fields, latin1, _ln = first
        cols, dups = _norm_cols(hdr_fields, member_prefix=member_prefix)
        if dups:
            raise PackageError(f"{member_prefix} 表头列名重复: {sorted(dups)}")
        missing = [c for c in req_cols if c not in cols]
        if missing:
            raise PackageError(
                f"{member_prefix} 表头缺必需列 {missing}; 实有列 {cols}")
        if outcome_cols is not None:
            oc = [normalize_header(c) for c in outcome_cols]
            hits = [c for c in oc if c in cols]
            if not hits:
                raise PackageError(
                    f"{member_prefix} 表头缺结局列（任一即可）{oc}; 实有列 {cols}")
            if len(hits) > 1:
                raise PackageError(
                    f"{member_prefix} 表头同时含结局列 {hits}，列名有歧义")
        res.cols = cols
        res.latin1_rows += int(latin1)
        for fields, latin1, ln in it:
            if len(fields) == 1 and fields[0] == "":
                continue                        # 空行跳过（不计数据行也不计剔除）
            res.n_data_rows += 1
            res.latin1_rows += int(latin1)
            if len(fields) != len(cols):
                res.drop("field_count")
                continue
            row = {cols[i]: fields[i] for i in range(len(cols))}
            if lineno_bad:
                row["__ln__"] = ln
            res.records.append(row)
        return res
    finally:
        if owned:
            eff_source.close()


def iter_table(source, member_prefix, required_cols=None, *, grant=None, g=None):
    """受保护表迭代入口：必须提供凭据与非空 required_cols。"""
    verify_bound_input(grant, source, role="package", g=g, check_marker=True)
    req_cols = _require_columns_arg(required_cols)
    res = parse_table(source, member_prefix, req_cols, g=g, required=True,
                      grant=grant)
    for row in res.records:
        row.pop("__ln__", None)
        yield row


def _is_deletion_member(base):
    """成员 basename 是否为当季新增删除清单。成员名含 'delet'；
    排除累计清单（如 alldeletedcases.txt —— 累计清单只作交叉核对）。"""
    b = base.lower()
    return "delet" in b and "all" not in b


def iter_deletion_ids(source, *, grant=None, g=None, expect_present=False):
    """产出包内删除清单的 caseid 集合 -> (set, n_rows)（受保护入口）。

    成员同样去 BOM、逐行解码（ISO-8859-1 回退）；每行取第一个 $ 或空白
    分隔字段作为 caseid；表头 'caseid' 行跳过。同名删除成员有多个 ->
    PackageError（歧义）。expect_present=True 且找不到 -> PackageError。
    """
    verify_bound_input(grant, source, role="package", g=g, check_marker=True)
    eff_source, owned = _resolve_bound_zip(source, grant)
    try:
        hits = []
        if isinstance(eff_source, zipfile.ZipFile):
            for n in eff_source.namelist():
                base = n.replace("\\", "/").rsplit("/", 1)[-1]
                if _is_deletion_member(base):
                    hits.append(("zip", n))
        else:
            for root, _dirs, files in os.walk(eff_source):
                for fn in files:
                    if _is_deletion_member(fn):
                        hits.append(("file", os.path.join(root, fn)))
        if len(hits) > 1:
            raise PackageError(
                f"包内同名删除清单有两个成员: {[h[1] for h in hits]}")
        if not hits:
            if expect_present:
                raise PackageError(
                    f"包 g={g} 预期存在当季新增删除清单（g>=26），但未找到成员")
            return set(), 0
        try:
            fh = _open_member(eff_source, hits[0])
            data = fh.read()
            fh.close()
        except Exception as e:
            raise PackageError(f"删除清单成员 {hits[0][1]} 无法读取: {e}") from e
    finally:
        if owned:
            eff_source.close()
    if data.startswith(_UTF8_BOM):
        data = data[len(_UTF8_BOM):]
    ids, n = set(), 0
    for raw in data.splitlines():
        try:
            line = raw.decode("utf-8")
        except UnicodeDecodeError:
            line = raw.decode("iso-8859-1")
        line = line.lstrip("\ufeff").strip()
        if not line:
            continue
        tok = re.split(r"[$\s]", line)[0]
        if tok.lower() == "caseid":
            continue
        if tok:
            ids.add(tok)
            n += 1
    return ids, n


def marker_present(source):
    """包是否带合法已知的 SYNTHETIC_MARKER.txt（合成标记检查）。"""
    return inspect_synthetic_marker(source) == "synthetic"


class IngredientMap:
    """成分化（§成分化条）：prod_ai 存在且非空时优先，否则用 drugname；
    两者经同一规范化后查词典。词典键 -> frozenset(成分规范名)。

    输入文件格式（冻结产物 diana_key_to_ingredients.tsv 同构；表头列名
    规范化后必须含 drugname_key 与 ingredients）：
        drugname_key \\t ingredients \\t n_ingredients \\t n_records
    ingredients 为单个成分，或以 ";" / "|" 分隔的多个成分（复方）。
    'NA' 成分（含大小写）视为未映射、单独计数。
    """

    def __init__(self, dict_path=None, *, grant=None):
        self.table = {}
        self._dict_sha256 = None
        if dict_path is not None:
            self.load(dict_path, grant=grant)

    def load(self, path, *, grant=None):
        """载入键 -> 成分集合表（受保护入口，第一步核验凭据与绑定路径）。

        table[key] = (subs, is_na, ambiguous)：
          subs        = frozenset(成分规范名，保留原大小写) 或 None
          is_na       = 词典记录的成分为 NA（按未映射处理，单独计数）
          ambiguous   = 同键多条且成分集合互不相同（按未映射处理，单独计数）
        文件格式不符（缺必需列）-> ValueError。
        """
        bound = verify_bound_input(grant, path, role="dictionary", check_marker=False)
        self._dict_sha256 = bound.get("sha256")
        raw = {}
        bound_raw = get_bound_input_bytes(grant, path)
        fh = (
            io.StringIO(bound_raw.decode("utf-8"), newline="")
            if bound_raw is not None
            else open(path, "r", encoding="utf-8", newline="")
        )
        with fh as f:
            reader = csv.reader(f, delimiter="\t")
            header_row = next(reader, None)
            if header_row is None:
                raise ValueError(f"词典文件为空: {path}")
            cols = [normalize_header(c) for c in header_row]
            need = {"drugname_key", "ingredients"}
            if not need.issubset(set(cols)):
                raise ValueError(
                    f"词典文件格式不识别：需要制表符分隔且含列 "
                    f"{sorted(need)}，实有列 {cols}")
            ki, ii = cols.index("drugname_key"), cols.index("ingredients")
            for parts in reader:
                if not parts or all(not c.strip() for c in parts):
                    continue
                key = parts[ki].strip() if ki < len(parts) else ""
                if not key:
                    continue
                ing = parts[ii].strip() if ii < len(parts) else ""
                is_na = ing.upper() == "NA"
                # 成分规范名：去分隔符两侧首尾空白，保留原大小写及标点（§成分规范名）
                subs = frozenset(
                    s.strip() for s in re.split(r"[|;]", ing)
                    if s.strip() and s.strip().upper() != "NA")
                raw.setdefault(key, set()).add((frozenset(subs), is_na))
        for key, vals in raw.items():
            distinct_subs = {v[0] for v in vals}
            if len(distinct_subs) > 1:
                self.table[key] = (None, False, True)
            else:
                subs, is_na = next(iter(vals))
                if is_na or not subs:
                    self.table[key] = (None, True, False)
                else:
                    self.table[key] = (subs, False, False)

    def map_record(self, row, counters):
        """对一条 DRUG 记录返回 frozenset(成分) 或 None（未映射）。
        counters 更新 'na_key'、'unmapped'、'ambiguous' 计数。"""
        key_src = row.get("prod_ai", "") or ""
        if not key_src.strip():
            key_src = row.get("drugname", "") or ""
        key = normalize_drug_key(key_src)
        if not key:
            counters["unmapped"] = counters.get("unmapped", 0) + 1
            return None
        hit = self.table.get(key)
        if hit is None:
            counters["unmapped"] = counters.get("unmapped", 0) + 1
            return None
        subs, is_na, ambiguous = hit
        if ambiguous:
            counters["ambiguous"] = counters.get("ambiguous", 0) + 1
            return None
        if subs is None:
            counters["na_key"] = counters.get("na_key", 0) + 1
            return None
        return frozenset(subs)
