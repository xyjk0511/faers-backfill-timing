"""A、B、B' 三条路径在每个全局包 g 上的可见状态（§数据与双路径定义）。

核心语义：
  - 删除按 caseid 生效，自公告包 g 起生效；有效记录段 = 最近一次删除生效之后
    出现的记录（即包号 > 删除包 的记录）。
  - 同包内同一 caseid 的多个 primaryid：取 caseversion 最高、version 相同取
    primaryid 整数最大的一行（其余弃用并计数）。参与版本选择的
    caseversion/primaryid 必须可解析为十进制整数，非法行按行级②剔除。
  - 同版本跨包重现：同一 caseversion 在多个包出现，取包号最大者整份替换
    （DEMO、DRUG、REAC、OUTC、INDI、THER、RPSR 整份，不取并集）。
  - 同包既在 DEMO 又在删除清单：删除优先（当步不可见）。
  - A(g)：包号 <=g 范围内的可见记录（按上述规则）。
  - B：锁库终态（A(g_lock) 的结果）+ 入组函数（init_fda_dt -> 最早 fda_dt ->
    A 首次可见包）。入组日期早于 2012Q4 -> 期初存量（g=1 起可见）；晚于
    g_lock 季度末 -> 永不入组（保守处理，SPEC_QUESTIONS）。
  - B'：可见时点与 A 完全一致；内容取锁库终态；终态已删除的病例取其最后
    一次删除生效之前的最后一份有效记录（从 A 的变化点序列反向取最后一条
    非空有效记录）。

闸门边界（GATE_CONTRACT.md 第一节、第三节）：
  - CaseStore.ingest_package 是受保护入口：第一步核验 gate.GateGrant 凭据、
    绑定输入路径与合成标记；无凭据、伪造凭据、real_ok=True 布尔开关、
    未绑定路径、缺标记或未知标记一律在读任何表成员之前拒绝。
"""
import bisect
import datetime

from gate import GateError, verify_bound_input
from parse import (ALL_TABLES, CHILD_REQUIRED_COLS, DEMO_REQUIRED_COLS,
                   OUTC_OUTCOME_COLS, IngredientMap, PackageError,
                   is_decimal_int, is_valid_date, iter_deletion_ids,
                   normalize_drug_key, normalize_pt, parse_table)
from spec import DELETION_LIST_FIRST_G, quarter_end_date


class CaseRecord:
    """一份完整病例记录（某包某 primaryid）：成分集合 + PT 集合 + 关键字段。
    保留主分析及预注册敏感性分析用得到的字段（event_dt/rept_dt/ps_ss_ingredients/outc）。"""

    __slots__ = ("g", "primaryid", "caseversion", "init_fda_dt", "fda_dt",
                 "event_dt", "rept_dt", "ingredients", "ps_ss_ingredients",
                 "raw_drug_keys", "pts", "outc")

    def __init__(self, g, primaryid, caseversion, init_fda_dt, fda_dt,
                 ingredients, pts, outc=(), event_dt="", rept_dt="",
                 ps_ss_ingredients=None, raw_drug_keys=()):
        self.g = g                    # 所在包号
        self.primaryid = primaryid
        self.caseversion = caseversion
        self.init_fda_dt = init_fda_dt
        self.fda_dt = fda_dt
        self.event_dt = event_dt
        self.rept_dt = rept_dt
        self.ingredients = frozenset(ingredients)   # 全部用药角色成分规范名集合
        self.ps_ss_ingredients = (
            frozenset(ps_ss_ingredients)
            if ps_ss_ingredients is not None
            else self.ingredients
        )
        self.raw_drug_keys = frozenset(raw_drug_keys)   # 全部 DRUG 行规范化原始药名键（含 DiAna 未映射）
        self.pts = frozenset(pts)                   # 规范化 PT 集合
        self.outc = frozenset(outc)                 # OUTC 代码集合（结局）


class CaseStore:
    """全部 caseid 的记录与删除事件。ingest 各包后 finalize(g_lock)，再按 g 查询。

    行级剔除计数（按包、表、原因）：self.row_drops[(g, table, reason)] -> int
    解码回退计数：self.decodings[(g, table)] -> 非 UTF-8 行数
    表数据行数：self.table_rows[(g, table)] -> int（0.1% 界用）
    """

    def __init__(self, imap: IngredientMap):
        self.imap = imap
        self.raw = {}            # caseid -> {'recs': {g: CaseRecord}, 'earliest_fda_dt': str|None, ...}
        self.del_members = {}    # g -> set(caseid)   该包新增删除清单
        self.del_events = {}     # caseid -> sorted list of g
        self.counters = {"unmapped": 0, "na_key": 0, "ambiguous": 0,
                         "dup_rows_dropped": 0,
                         "del_and_demo_same_pkg": 0, "no_valid_date": 0}
        self.row_drops = {}      # (g, table, reason) -> n
        self.drug_header_cols = {}  # g -> tuple(drug 表头规范列名)，供敏感性第 1 项核验
        self.decodings = {}      # (g, table) -> latin1 行数
        self.table_rows = {}     # (g, table) -> 数据行数（剔除前）
        self._ingested_packages = {}  # g -> bound package sha256
        self._final = False
        self.g_lock = 0
        self.timeline = {}       # caseid -> {'lock','entry_g','a_starts','a_recs','bp_content'}

    # ---------------- 计数辅助 ----------------
    def _drop(self, g, table, reason, n=1):
        key = (g, table, reason)
        self.row_drops[key] = self.row_drops.get(key, 0) + n

    def drop_rate_exceeded(self):
        """行级③：DEMO/DRUG/REAC 任一表剔除超过该表数据行数 0.1% ->
        返回超限的 (g, table, dropped, n_rows) 列表（空 = 未超限）。"""
        from parse import AUDIT_TABLES, DROP_RATE_LIMIT
        bad = []
        for (g, table), n_rows in self.table_rows.items():
            if table not in AUDIT_TABLES or n_rows == 0:
                continue
            dropped = sum(v for (gg, tt, _r), v in self.row_drops.items()
                          if gg == g and tt == table)
            if dropped > n_rows * DROP_RATE_LIMIT:
                bad.append((g, table, dropped, n_rows))
        return bad

    # ---------------- 读包 ----------------
    def ingest_package(self, g, source, real_ok=False, *, grant=None,
                       strict_numeric_caseid=None,
                       require_sensitivity_1=False):
        """读一个包（ZipFile 或目录路径）。流式：七表各逐行。

        第一步核验凭据、绑定路径与标记（合同 1.1、1.2、3.3）：
        - real_ok=True 不构成放行，必须提供经 gate.authorize 签发的有效 GateGrant；
        - 缺失、伪造、跨项目/跨阶段、未绑定路径或标记不符在读任何表成员之前拒绝。
        - require_sensitivity_1=True 表示本次运行需要敏感性第 1 项（PS/SS 过滤）；
          此时 DRUG 表头必须含可识别的 role_cod 列，缺失时明确报错。
        """
        if real_ok and (grant is None or getattr(grant, "mode", None) != "real"):
            raise GateError(
                "GATE_MISSING_GRANT", "real_ok_requires_real_grant",
                expected="real-mode GateGrant from gate.authorize()",
                actual={"real_ok": real_ok, "grant": type(grant).__name__}
            )
        bound = verify_bound_input(grant, source, role="package", g=g, check_marker=True)

        if grant.mode == "real" and strict_numeric_caseid is not None:
            raise GateError(
                "GATE_SPEC_OVERRIDE_FORBIDDEN",
                "ingest_package.strict_numeric_caseid",
                expected=None,
                actual=strict_numeric_caseid,
                detail="真实模式禁止通过库函数参数覆盖 caseid 严格数字规则",
            )

        expect_del = (grant.mode == "real" and g >= DELETION_LIST_FIRST_G)
        ids, _n = iter_deletion_ids(source, grant=grant, g=g,
                                    expect_present=expect_del)
        if ids:
            self.del_members[g] = ids

        require_num_cid = (
            strict_numeric_caseid
            if strict_numeric_caseid is not None
            else (grant.mode == "real")
        )

        # DEMO：行级② 标识符校验 + 同 pid 重复行规则
        tres = parse_table(source, "demo", DEMO_REQUIRED_COLS, g=g, grant=grant)
        self.table_rows[(g, "demo")] = tres.n_data_rows
        self.decodings[(g, "demo")] = tres.latin1_rows
        for reason, n in tres.drops.items():
            self._drop(g, "demo", reason, n)
        by_pid = {}
        for row in tres.records:
            pid = (row.get("primaryid") or "").strip()
            cid = (row.get("caseid") or "").strip()
            cv = (row.get("caseversion") or "").strip()
            cid_ok = is_decimal_int(cid) if require_num_cid else bool(cid)
            if not (is_decimal_int(pid) and cid_ok and is_decimal_int(cv)):
                self._drop(g, "demo", "identifier")
                continue
            by_pid.setdefault(pid, []).append(row)
        demo = {}
        for pid, rows in by_pid.items():
            if len(rows) == 1:
                demo[pid] = rows[0]
                continue
            first = rows[0]
            same = all(r == first for r in rows[1:])
            if same:
                demo[pid] = first
                self._drop(g, "demo", "dup_row_identical", len(rows) - 1)
            else:
                self._drop(g, "demo", "dup_pid_conflict", len(rows))
        # pid -> DEMO 行（供子表 caseid 交叉核对）
        pid_caseid = {pid: (r.get("caseid") or "").strip()
                      for pid, r in demo.items()}

        # 子表：DRUG/REAC/OUTC/INDI/THER/RPSR，行级②校验
        child = {}          # pid -> {ing:set, ps_ss:set, pt:set, outc:set}
        for table in ALL_TABLES[1:]:
            required = table in ("drug", "reac")
            if table == "drug" and require_sensitivity_1:
                outcome_cols = ("role_cod",)
            elif table == "outc":
                outcome_cols = OUTC_OUTCOME_COLS
            else:
                outcome_cols = None
            t = parse_table(source, table, CHILD_REQUIRED_COLS[table], g=g,
                            required=required, outcome_cols=outcome_cols,
                            grant=grant)
            if t is None:
                continue
            self.table_rows[(g, table)] = t.n_data_rows
            self.decodings[(g, table)] = t.latin1_rows
            if table == "drug" and t.cols is not None:
                self.drug_header_cols[g] = tuple(t.cols)
            for reason, n in t.drops.items():
                self._drop(g, table, reason, n)
            for row in t.records:
                pid = (row.get("primaryid") or "").strip()
                cid = (row.get("caseid") or "").strip()
                if not is_decimal_int(pid):
                    self._drop(g, table, "identifier")
                    continue
                if pid not in pid_caseid:
                    self._drop(g, table, "orphan_pid")
                    continue
                if cid != pid_caseid[pid]:
                    self._drop(g, table, "caseid_mismatch")
                    continue
                slot = child.setdefault(pid, {"ing": set(), "ps_ss": set(),
                                              "raw_keys": set(), "pt": set(),
                                              "outc": set()})
                if table == "drug":
                    raw_src = (row.get("prod_ai") or "").strip() or (row.get("drugname") or "").strip()
                    rk = normalize_drug_key(raw_src)
                    if rk:
                        slot["raw_keys"].add(rk)
                    subs = self.imap.map_record(row, self.counters)
                    if subs:
                        slot["ing"].update(subs)
                        role_cod = (row.get("role_cod") or "").strip().upper()
                        if role_cod in ("PS", "SS"):
                            slot["ps_ss"].update(subs)
                elif table == "reac":
                    pt = normalize_pt(row.get("pt"))
                    if pt:
                        slot["pt"].add(pt)
                elif table == "outc":
                    v = ((row.get("outc_cod") or "").strip()
                         or (row.get("outc_code") or "").strip()).upper()
                    if v:
                        slot["outc"].add(v)
                # indi/ther/rpsr 字段当前不入记录（预注册输出未用），
                # 读入与校验仍执行（B 表 Q6 整份替换语义）。

        # 同包同 caseid 多行：先按 cid 聚全部 primaryid，再取胜出者
        per_cid = {}
        for pid, d in demo.items():
            cid = pid_caseid[pid]
            cc = child.get(pid, {})
            rec = CaseRecord(
                g, pid, int(d["caseversion"].strip()),
                (d.get("init_fda_dt") or "").strip(),
                (d.get("fda_dt") or "").strip(),
                cc.get("ing", ()), cc.get("pt", ()),
                cc.get("outc", ()),
                event_dt=(d.get("event_dt") or "").strip(),
                rept_dt=(d.get("rept_dt") or "").strip(),
                ps_ss_ingredients=cc.get("ps_ss", ()),
                raw_drug_keys=cc.get("raw_keys", ()),
            )
            per_cid.setdefault(cid, []).append(rec)
            slot = self.raw.setdefault(cid, {"recs": {},
                                             "earliest_fda_dt": None})
            fda_dt = (d.get("fda_dt") or "").strip()
            if is_valid_date(fda_dt):
                cur = slot["earliest_fda_dt"]
                if cur is None or fda_dt < cur:
                    slot["earliest_fda_dt"] = fda_dt
        for cid, recs in per_cid.items():
            if len(recs) > 1:
                # 同包同 caseid 多 primaryid：caseversion 最高、并列取
                # primaryid 整数最大；其余弃用并计数。
                self.counters["dup_rows_dropped"] += len(recs) - 1
            win = recs[0]
            for rec in recs[1:]:
                if rec.caseversion != win.caseversion:
                    if rec.caseversion > win.caseversion:
                        win = rec
                    continue
                if int(rec.primaryid) > int(win.primaryid):
                    win = rec
            self.raw[cid]["recs"][g] = win
        self._ingested_packages[g] = bound.get("sha256")

    # ---------------- A 路径 ----------------
    def _valid_segment_start(self, cid, max_g):
        """有效记录段起点：max_g 范围内最近一次删除的包号 + 1（删除自该包起
        生效，该包及之前的记录作废）。无删除 -> 1。"""
        g0 = 1
        for dg in self.del_events.get(cid, ()):
            if dg <= max_g and dg + 1 > g0:
                g0 = dg + 1
        return g0

    def _a_record(self, cid, g):
        """路径 A 在包 g 的可见记录（None = 不可见）。"""
        slot = self.raw.get(cid)
        if not slot:
            return None
        # 同包既在 DEMO 又在删除清单：删除优先，当步不可见
        dels_here = self.del_members.get(g)
        if dels_here and cid in dels_here:
            return None
        g0 = self._valid_segment_start(cid, g)
        best = None
        best_g = -1
        for rg, win in slot["recs"].items():
            if rg > g or rg < g0:
                continue
            if (best is None or win.caseversion > best.caseversion
                    or (win.caseversion == best.caseversion and rg > best_g)):
                best, best_g = win, rg
        return best

    # ---------------- 终态与入组 ----------------
    def finalize(self, g_lock):
        """全部包读完后调用；g_lock 由包清单（manifest）决定，不由数据反推。"""
        self.g_lock = g_lock
        self.del_events = {}
        for g, ids in self.del_members.items():
            for cid in ids:
                self.del_events.setdefault(cid, []).append(g)
        for cid in self.del_events:
            self.del_events[cid].sort()
        # 同包删除优先计数（重置避免重复 finalize 累加）
        self.counters["del_and_demo_same_pkg"] = 0
        self.counters["no_valid_date"] = 0
        for g, ids in self.del_members.items():
            for cid in ids:
                slot = self.raw.get(cid)
                if slot and g in slot["recs"]:
                    self.counters["del_and_demo_same_pkg"] += 1
        self.timeline = {}
        for cid, slot in self.raw.items():
            # 变化点 = 记录所在包号 ∪ 删除公告包号（都在 [1, g_lock] 内）
            cps = set(slot["recs"].keys())
            for dg in self.del_events.get(cid, ()):
                if 1 <= dg <= g_lock:
                    cps.add(dg)
            cps = sorted(c for c in cps if 1 <= c <= g_lock)
            starts, recs = [], []
            prev = "unset"
            for c in cps:
                cur = self._a_record(cid, c)
                if prev == "unset" or (cur is None) != (prev is None) or \
                        (cur is not None and cur is not prev):
                    starts.append(c)
                    recs.append(cur)
                prev = cur
            lock = self._a_record(cid, g_lock)
            first_a = next((s for s, r in zip(starts, recs)
                            if r is not None), None)
            eg = None
            if lock is not None:
                if is_valid_date(lock.init_fda_dt):
                    eg = self._g_of_date(lock.init_fda_dt)
                elif slot["earliest_fda_dt"]:
                    eg = self._g_of_date(slot["earliest_fda_dt"])
                else:
                    eg = first_a            # 兜底③：A 首次实际可见的包
                    self.counters["no_valid_date"] += 1
            bp_content = lock
            if lock is None:
                # 终态已删：从 A 的变化点序列反向取最后一条非空有效记录
                for r in reversed(recs):
                    if r is not None:
                        bp_content = r
                        break
            self.timeline[cid] = {"lock": lock, "entry_g": eg,
                                  "a_starts": starts, "a_recs": recs,
                                  "bp_content": bp_content}
        self._final = True

    def _g_of_date(self, ymd):
        """日期 -> 覆盖该日期的最小包号；早于 2012Q4 季末 -> 1（期初存量）；
        晚于 g_lock 季度末 -> g_lock+1（永不入组的哨兵）。"""
        d = datetime.date(int(ymd[0:4]), int(ymd[4:6]), int(ymd[6:8]))
        if d <= quarter_end_date(1):
            return 1
        if d > quarter_end_date(self.g_lock):
            return self.g_lock + 1
        lo, hi = 1, self.g_lock
        while lo < hi:
            mid = (lo + hi) // 2
            if quarter_end_date(mid) >= d:
                hi = mid
            else:
                lo = mid + 1
        return lo

    # ---------------- 查询 ----------------
    def record(self, path, cid, g):
        """路径 'A'|'B'|'Bp' 在包 g 上的可见记录，不可见返回 None。
        三路共用范围检查：1 <= g <= g_lock，越界报错（B 表 Q3 裁定）。"""
        if not self._final:
            raise RuntimeError("finalize(g_lock) 之前不可查询")
        if not (1 <= int(g) <= self.g_lock):
            raise ValueError(
                f"查询步 g={g} 超出定义域 1..{self.g_lock}")
        ent = self.timeline.get(cid)
        if ent is None:
            return None
        if path == "A":
            i = bisect.bisect_right(ent["a_starts"], g) - 1
            return ent["a_recs"][i] if i >= 0 else None
        if path == "B":
            if ent["lock"] is None or ent["entry_g"] is None:
                return None
            return ent["lock"] if ent["entry_g"] <= g else None
        if path == "Bp":
            content = ent["bp_content"]
            if content is None:
                return None
            i = bisect.bisect_right(ent["a_starts"], g) - 1
            a_vis = ent["a_recs"][i] if i >= 0 else None
            return content if a_vis is not None else None
        raise ValueError(path)

    def visible(self, path, cid, g):
        return self.record(path, cid, g) is not None

    def caseids(self):
        return self.timeline.keys()
