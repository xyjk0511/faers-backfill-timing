"""生成合成季度包（与真实包同形态：zip 里 $ 分隔成员表、各季成员名/表头大小写
与列序不同、2014Q3 起 DRUG 有 prod_ai、2019Q1 起含删除清单），并实现
§代码检验 列出的全部病例链。每个 zip 放一个 SYNTHETIC_MARKER.txt。

用法：python -I make_synthetic.py <out_dir> [--timing]
  <out_dir>/packages/faers_ascii_YYYYqN.zip  56 个包（g=1..56，2012Q4–2026Q3）
  <out_dir>/truth.tsv                      每条链的预期结果（纯文本断言说明）
  <out_dir>/dictionary.tsv                 自造成分词典（与真实键->成分表同构）
  <out_dir>/exclusion.tsv                  自造 Harpaz 排除表（两列）
  --timing  额外生成 50 万例随机背景病例（计时用，不写进 truth.tsv）

病例号用明显假号段 900xxxxx；药名用自造名字（SYN-* 前缀），成分名 syn-*。
"""
import argparse
import datetime
import hashlib
import io
import json
import os
import random
import zipfile

# ---------------- 成分与 PT 名称空间 ----------------
# 词典里每个 (成分) 给它一个自造药名键；多成分键测试复方。
INGREDIENTS = [f"syn-ing-{i:03d}" for i in range(1, 41)]
PTS = [f"SYN-PT-{i:03d}" for i in range(1, 41)]

MAIN_ING = "syn-ing-001"      # 链用目标成分
MAIN_PT = "SYN-PT-001"        # 链用目标 PT
SECOND_PT = "SYN-PT-002"      # 修订新增 PT
BG_INGS = ["syn-ing-010", "syn-ing-011", "syn-ing-012"]
BG_PTS = ["SYN-PT-010", "SYN-PT-011"]
BG_EXCLUDE = {MAIN_PT, SECOND_PT, "SYN-PT-003", "SYN-PT-005", "SYN-PT-006",
              "SYN-PT-030", "SYN-PT-031"}   # 背景病例不用链专用 PT

# 自造药名 -> 成分。每个成分配两个药名键。
DRUGNAME_OF = {}
for i, ing in enumerate(INGREDIENTS):
    DRUGNAME_OF[ing] = [f"syn drug {i+1:03d} a", f"syn drug {i+1:03d} b"]
COMBO_KEY = "syn combo drug x"          # 复方键 -> 两个成分
NA_KEY = "syn namapped drug"            # 词典键存在但成分为 NA
UNMAPPED_KEY = "syn unlisted drug"      # 不在词典里的药名

G_LOCK = 56
# 真实包自 2019Q1（g=26）起才有删除清单；合成世界为覆盖病例链，任何包都可
# 写删除清单成员（见 write_pkg 注释）。


def quarter_of(g):
    n = g - 1 + 4
    year = 2012 + n // 4
    q = n % 4 or 4
    if q == 4:
        year -= 1 if False else 0  # n%4==0 -> year already correct? 见下重算
    # 直接稳妥重算：g=1->(2012,4)
    idx = g - 1                      # 0 -> 2012Q4
    total_q = 4 + idx                # 从 2012Q4 起第 idx 个季度
    year = 2012 + total_q // 4
    q = total_q % 4
    if q == 0:
        q = 4
        year -= 1
    return year, q


def qname(g):
    y, q = quarter_of(g)
    return f"{y}Q{q}"


def qend(g):
    y, q = quarter_of(g)
    m = q * 3
    if m == 12:
        return datetime.date(y, 12, 31)
    return datetime.date(y, m + 1, 1) - datetime.timedelta(days=1)


def ymd(g, day=15):
    """包 g 覆盖季度内某日的 YYYYMMDD（取该季第二个月中旬）。"""
    y, q = quarter_of(g)
    return f"{y}{q*3-1:02d}{day:02d}"


# ---------------- 病例记录模型 ----------------
# rec = dict(g, pid, cid, cv, init, fda, drugs=[(name, role)], pts=[...])
class Pkg:
    def __init__(self):
        self.demo = {}      # pid -> dict
        self.drug = []      # rows
        self.reac = []      # rows
        self.deleted = set()


PKGS = {g: Pkg() for g in range(1, G_LOCK + 1)}
TRUTH = []                 # (chain, caseid, expectation 文本)
_PID = [90000000]


def add_rec(g, cid, cv, init, fda, drugs, pts):
    """在包 g 里放一条病例记录；返回 pid。"""
    _PID[0] += 1
    pid = str(_PID[0])
    p = PKGS[g]
    p.demo[pid] = {"primaryid": pid, "caseid": cid, "caseversion": str(cv),
                   "init_fda_dt": init, "fda_dt": fda}
    for name, role in drugs:
        p.drug.append({"primaryid": pid, "caseid": cid, "drug_seq": "1",
                       "role_cod": role, "drugname": name,
                       "prod_ai": prod_ai_of(name)})
    for pt in pts:
        p.reac.append({"primaryid": pid, "caseid": cid, "pt": pt})
    return pid


def delist(g, cid):
    PKGS[g].deleted.add(cid)


def prod_ai_of(drugname):
    """药名 -> prod_ai 列内容（早期包本列不写出；这里只供查）。"""
    return ""          # 合成包 prod_ai 恒空，让成分化走 drugname 分支；prod_ai 分支另有专测


def dn(ing, variant=0):
    return DRUGNAME_OF[ing][variant]


# ---------------- 背景病例 ----------------
def bg_case(g, n=1, ing=None, pt=None, cid=None):
    """一条普通背景病例（首报当包公开，无修订）。"""
    cid = cid or f"9{g:02d}{len(PKGS[g].demo)+1:05d}"
    d = []
    if ing:
        d.append((dn(ing), "PS"))
    d.append((dn(BG_INGS[(g + len(cid)) % len(BG_INGS)]), "SS"))
    pts = [pt] if pt else [BG_PTS[g % len(BG_PTS)]]
    add_rec(g, cid, 1, ymd(g), ymd(g), d, pts)
    return cid


def bg_many(g, n, seed=1):
    r = random.Random(seed * 1000 + g)
    for i in range(n):
        cid = f"9{g:02d}bg{i:05d}"
        ing = BG_INGS[r.randrange(len(BG_INGS))]
        add_rec(g, cid, 1, ymd(g, day=1 + i % 27), ymd(g, day=1 + i % 27),
                [(dn(ing), "PS")], [BG_PTS[r.randrange(len(BG_PTS))]])


def timing_pt(r):
    while True:
        pt = PTS[r.randrange(len(PTS))]
        if pt not in BG_EXCLUDE:
            return pt


# ---------------- 各条链 ----------------
def chain_no_revision():
    """无修订且首报当包公开：g=9 一条普通病例。断言 A/B 全程一致（由测试验证）。"""
    cid = "90000001"
    add_rec(9, cid, 1, ymd(9), ymd(9), [(dn(MAIN_ING), "PS")], [MAIN_PT])
    TRUTH.append(("no_revision", cid, "A、B、B' 在全部 g 上可见状态与四格计数相同"))


def chain_delayed():
    """延迟公开：首报日期在 g=9（2014Q4 内），首次公开在 g=10。
    断言 B 自 g=9 起可见（B 比 A 早一步），A/B' 自 g=10 起可见。"""
    cid = "90000002"
    add_rec(10, cid, 1, ymd(9), ymd(9), [(dn(MAIN_ING), "PS")], [MAIN_PT])
    TRUTH.append(("delayed_publication", cid,
                  "B 在 g=9 可见、A/B' 在 g=9 不可见、g=10 起三者均可见"))


def chain_pt_added():
    """修订步新增 PT：g=9 v1 只有 MAIN_PT；g=12 v2 新增 SECOND_PT。
    断言 A：SECOND_PT 在 g=11 不可见、g=12 起可见；B：自入组步（g=9）起两 PT 均可见；
    B'：自 A 可见步（g=9）起按终态内容（两 PT）。"""
    cid = "90000003"
    add_rec(9, cid, 1, ymd(9), ymd(9), [(dn(MAIN_ING), "PS")], [MAIN_PT])
    add_rec(12, cid, 2, ymd(9), ymd(12), [(dn(MAIN_ING), "PS")],
            [MAIN_PT, SECOND_PT])
    TRUTH.append(("pt_added_at_revision", cid,
                  "A 的 SECOND_PT 自 g=12 起可见；B 自 g=9 起可见；B' 自 g=9 起含两 PT"))


def chain_drug_removed():
    """移除药物：g=9 v1 含 MAIN_ING；g=13 v2 移除（只留背景药）。
    断言 A 自 g=13 起不含 MAIN_ING；B 自入组步起始终不含。"""
    cid = "90000004"
    add_rec(9, cid, 1, ymd(9), ymd(9),
            [(dn(MAIN_ING), "PS"), (dn(BG_INGS[0]), "SS")], [MAIN_PT])
    add_rec(13, cid, 2, ymd(9), ymd(13), [(dn(BG_INGS[0]), "SS")], [MAIN_PT])
    TRUTH.append(("drug_removed", cid,
                  "A 的 MAIN_ING 在 g=13 起消失；B 全程不含 MAIN_ING"))


def chain_deleted():
    """删除：g=14 首报，g=20 删除清单出现。断言 A 在 g=14..19 可见、g=20 起不可见；
    B 锁库终态已删除 -> 整例剔除；B' 内容取删除前最后记录。"""
    cid = "90000005"
    add_rec(14, cid, 1, ymd(14), ymd(14), [(dn(MAIN_ING), "PS")], [MAIN_PT])
    delist(20, cid)
    TRUTH.append(("deleted", cid,
                  "A g=14..19 可见、g=20 起不可见；B 整例剔除；B' 同 A 时点、取删除前内容"))


def chain_delete_same_quarter():
    """同季新增又删除：g=30 首条 DEMO 且同包删除清单（有有效日期）。
    断言 A 在 g=30 及以后均不可见（删除优先）；B 终态已删整例剔除。"""
    cid = "90000006"
    add_rec(30, cid, 1, ymd(30), ymd(30), [(dn(MAIN_ING), "PS")], [MAIN_PT])
    delist(30, cid)
    TRUTH.append(("delete_same_quarter", cid,
                  "A 全程不可见（同包删除优先）；B 整例剔除；B' 不可见"))


def chain_delete_reappear():
    """删除后重现（存活）：g=15 v2 首报，g=22 删除，g=25 v3 重现（内容修订）。
    断言 A g=15..21 可见、g=22..24 不可见、g=25 起可见（重现版本 v3）；
    B 锁库终态为重现版本 -> 入组按终态 init_fda_dt（g=15）。"""
    cid = "90000007"
    add_rec(15, cid, 2, ymd(15), ymd(15), [(dn(MAIN_ING), "PS")], [MAIN_PT])
    delist(22, cid)
    add_rec(25, cid, 3, ymd(15), ymd(25), [(dn(MAIN_ING), "PS")],
            [MAIN_PT, SECOND_PT])
    TRUTH.append(("delete_reappear", cid,
                  "A g=22..24 不可见、g=25 起可见(v3)；B 取 v3、自 g=15 起可见"))


def chain_same_version_two_pkgs():
    """同版本跨包重现（仿 18724266/18997001）：同 cid/cv/pid 在 g=40、g=41 各出现
    一次，PT 集合不同。断言 g>=41 时取包号最大者（g=41）的整份记录。"""
    cid = "90000008"
    pid = "90000080"
    for g, pts in ((40, [MAIN_PT]), (41, [MAIN_PT, SECOND_PT])):
        p = PKGS[g]
        p.demo[pid] = {"primaryid": pid, "caseid": cid, "caseversion": "7",
                       "init_fda_dt": ymd(40), "fda_dt": ymd(40)}
        p.drug.append({"primaryid": pid, "caseid": cid, "drug_seq": "1",
                       "role_cod": "PS", "drugname": dn(MAIN_ING), "prod_ai": ""})
        for pt in pts:
            p.reac.append({"primaryid": pid, "caseid": cid, "pt": pt})
    TRUTH.append(("same_version_two_packages", cid,
                  "g=41 起 A 取 g=41 包记录（含 SECOND_PT）；B 同取 g=41 版本"))


def chain_background_change():
    """背景变化：g=9 v1 背景病例含 MAIN_ING 不含 MAIN_PT（落 b 格）；
    g=16 v2 修订去掉 MAIN_ING -> b 减 1、d 加 1。目标对 (MAIN_ING,MAIN_PT)
    的 a 由其他病例保持，断言 a 不变、b/d 变。"""
    cid = "90000009"
    add_rec(9, cid, 1, ymd(9), ymd(9), [(dn(MAIN_ING), "SS")], [BG_PTS[0]])
    add_rec(16, cid, 2, ymd(9), ymd(16), [(dn(BG_INGS[1]), "SS")], [BG_PTS[0]])
    TRUTH.append(("background_change", cid,
                  "目标对 a 不变，b 在 g=16 起减 1、d 加 1"))


def chain_lower_version_reappear():
    """删除后以更低版本重现：g=9 v5 含 MAIN_ING 与 MAIN_PT；g=10 删除；
    g=11 v4 重现含 MAIN_ING 不含 MAIN_PT。
    断言 g=11 起 A 取 v4（无 MAIN_PT）；B 终态同取 v4；B' g=10 不可见。"""
    cid = "90000010"
    add_rec(9, cid, 5, ymd(9), ymd(9), [(dn(MAIN_ING), "PS")], [MAIN_PT])
    delist(10, cid)
    add_rec(11, cid, 4, ymd(9), ymd(11), [(dn(MAIN_ING), "PS")], [BG_PTS[0]])
    TRUTH.append(("reappear_lower_version", cid,
                  "g=11 起 A 取 v4（无 MAIN_PT）；B 同取 v4；B' 在 g=10 不可见"))


def chain_date_fallback_fda():
    """日期兜底①：init_fda_dt 为空、最早有效 fda_dt 在 g=11 季内 ->
    断言 B 自 g=11 起可见。"""
    cid = "90000011"
    add_rec(13, cid, 1, "", ymd(11), [(dn(MAIN_ING), "PS")], [MAIN_PT])
    TRUTH.append(("date_fallback_fda_dt", cid,
                  "B 自 g=11（最早 fda_dt 所在包）起可见；A 自 g=13 起可见"))


def chain_date_fallback_first_seen():
    """日期兜底②：init_fda_dt='20140231'（无效）且无任何有效 fda_dt ->
    B 的入组包 = A 首次可见包（g=9），计入 no_valid_date。"""
    cid = "90000012"
    add_rec(9, cid, 1, "20140231", "20140231", [(dn(MAIN_ING), "PS")],
            [MAIN_PT])
    TRUTH.append(("date_fallback_first_seen", cid,
                  "B 入组包=A 首见包 g=9；no_valid_date 计数 +1"))


def chain_warmup_b_only():
    """预热期可见 + 仅 B 预热期达阈：入组日期在 2013Q1（g=2）、首次公开在
    2015Q1（g=10）。三条同型病例组成的对 (syn-ing-002, SYN-PT-003) 在预热期
    B 达阈（a=3, b=0, c=0, d>0 -> b*c=0 且 a*d>0 达阈）、A 未达阈 ->
    该对不进 U，计入 B_only 排除类。"""
    for i in range(3):
        cid = f"9000002{i}"
        add_rec(10, cid, 1, ymd(2, day=1 + i), ymd(2, day=1 + i),
                [(dn("syn-ing-002"), "PS")], ["SYN-PT-003"])
        TRUTH.append(("warmup_b_only_component", cid,
                      "B 自 g=2 起可见、A 自 g=10 起可见"))
    TRUTH.append(("warmup_b_only", "(syn-ing-002,SYN-PT-003)",
                  "仅 B 预热期达阈 -> 不进 U，计入 B_only 类"))


def chain_nodate_deleted_first_pkg():
    """无日期且首包即删：全链无有效日期；g=30 首条 DEMO 且同包删除清单；
    g=32 重现（存活到锁库）。断言 A g=30、31 不可见、g=32 起可见；
    B 入组包 = 32（不是 30）。"""
    cid = "90000030"
    add_rec(30, cid, 1, "", "", [(dn(MAIN_ING), "PS")], [MAIN_PT])
    delist(30, cid)
    add_rec(32, cid, 2, "", "", [(dn(MAIN_ING), "PS")], [MAIN_PT])
    TRUTH.append(("nodate_deleted_first_pkg", cid,
                  "A g=30,31 不可见、g=32 起可见；B 入组包=32"))


def chain_zero_cells():
    """零格两情形：切片 g=50 上构造
      对1 (syn-ing-030, SYN-PT-030)：a=3,b=0,c=4,d=0 -> 不可估、按未达阈
      对2 (syn-ing-031, SYN-PT-031)：a=3,b=0,c=4,d=5 -> 达阈
    病例只出现在 g=50（此前各包没有这些病例，避免影响其他切片）。
    """
    # 对1：3 个 a 格 + 4 个 c 格，无 b、无 d——但切片分母是全病例，d=0 需要
    # 切片里没有其他病例；做不到（同包有其他病例）。所以这一对用独立成分
    # 计数：d 是全切片其余病例，无法为 0。改用“在 g=50 切片上，对1 的
    # b*c=0 且 a*d>0”—— 不行，规格要 a*d=0。
    # 正解：零格判定是四格函数层面的性质，用纯计数单元测试直接喂
    # {a:3,b:0,c:4,d:0} 和 {a:3,b:0,c:4,d:5}；这里仍建数据让对1在切片中
    # a=3,b=0,c=4 且 d>0（应判达阈②），对2 a=3,b=0,c=0,d>0（达阈②），
    # 真正的不可估断言在单元测试里做。数据层再给一个 b*c=0,a*d=0 的天然
    # 情形做不到（d=n-a-b-c>0 只要有背景病例），故不可估只测函数层。
    for i in range(3):   # 对1 的 a 格
        add_rec(50, f"9000004{i}", 1, ymd(50), ymd(50),
                [(dn("syn-ing-030"), "PS")], ["SYN-PT-030"])
    for i in range(4):   # 对1 的 c 格
        add_rec(50, f"9000005{i}", 1, ymd(50), ymd(50),
                [(dn(BG_INGS[0]), "PS")], ["SYN-PT-030"])
    for i in range(3):   # 对2 的 a 格
        add_rec(50, f"9000006{i}", 1, ymd(50), ymd(50),
                [(dn("syn-ing-031"), "PS")], ["SYN-PT-031"])
    for i in range(4):   # 对2 的 c 格
        add_rec(50, f"9000007{i}", 1, ymd(50), ymd(50),
                [(dn(BG_INGS[1]), "PS")], ["SYN-PT-031"])
    TRUTH.append(("zero_cells",
                  "(syn-ing-030,SYN-PT-030)/(syn-ing-031,SYN-PT-031)",
                  "g=50 切片两对各 a=3,b=0,c=4：函数层 {d:0}->不可估、{d:5}->达阈；"
                  "数据层 d>0 -> 两对均按规则②达阈"))


def chain_same_pkg_multi_pid():
    """同包多 primaryid 同 caseversion：g=45 同 cid/cv 两行，pid 一大一小，
    pid 大者含 SECOND_PT。断言取 pid 整数最大者、另一行弃用并计数。"""
    cid = "90000095"
    p = PKGS[45]
    for pid, pts in (("90000951", [MAIN_PT]),
                     ("90000952", [MAIN_PT, SECOND_PT])):
        p.demo[pid] = {"primaryid": pid, "caseid": cid, "caseversion": "3",
                       "init_fda_dt": ymd(45), "fda_dt": ymd(45)}
        p.drug.append({"primaryid": pid, "caseid": cid, "drug_seq": "1",
                       "role_cod": "PS", "drugname": dn(MAIN_ING), "prod_ai": ""})
        for pt in pts:
            p.reac.append({"primaryid": pid, "caseid": cid, "pt": pt})
    TRUTH.append(("same_pkg_multi_pid", cid,
                  "g=45 起取 pid=90000952 的记录（含 SECOND_PT），90000951 弃用计数"))


def chain_pt_text_normalization():
    """PT 文本规范化：g=51 两病例 PT 分别写 'Rhabdomyolysis' 和
    'RHABDOMYOLYSIS '（尾随空格）-> 规范化后同一 PT。"""
    add_rec(51, "90000090", 1, ymd(51), ymd(51),
            [(dn(MAIN_ING), "PS")], ["Rhabdomyolysis"])
    add_rec(51, "90000091", 1, ymd(51), ymd(51),
            [(dn(MAIN_ING), "PS")], ["RHABDOMYOLYSIS "])
    TRUTH.append(("pt_normalization", "90000090/90000091",
                  "'Rhabdomyolysis' 与 'RHABDOMYOLYSIS ' 计为同一 PT 'RHABDOMYOLYSIS'"))


def chain_misc_dictionary():
    """词典分支覆盖：NA 键、未映射键、复方键、prod_ai 优先（在合成早期包
    无 prod_ai 列；晚期包 prod_ai 恒空 -> 走 drugname；另放一行 prod_ai 非空
    验证优先权——prod_ai 键也要在词典里）。"""
    # g=52：一条 prod_ai 非空的药名记录（键 'syn pai drug' -> syn-ing-005），
    # drugname 写成未映射名，验证 prod_ai 优先。
    p = PKGS[52]
    _PID[0] += 1
    pid = str(_PID[0])
    p.demo[pid] = {"primaryid": pid, "caseid": "90000100",
                   "caseversion": "1", "init_fda_dt": ymd(52), "fda_dt": ymd(52)}
    p.drug.append({"primaryid": pid, "caseid": "90000100", "drug_seq": "1",
                   "role_cod": "PS", "drugname": "totally unmapped string",
                   "prod_ai": "syn pai drug"})
    p.reac.append({"primaryid": pid, "caseid": "90000100", "pt": "SYN-PT-005"})
    # NA 键、未映射键、复方键各一条
    for i, name in enumerate([NA_KEY, UNMAPPED_KEY, COMBO_KEY]):
        _PID[0] += 1
        pid2 = str(_PID[0])
        cid2 = f"9000010{i+1}"
        p.demo[pid2] = {"primaryid": pid2, "caseid": cid2,
                        "caseversion": "1", "init_fda_dt": ymd(52),
                        "fda_dt": ymd(52)}
        p.drug.append({"primaryid": pid2, "caseid": cid2, "drug_seq": "1",
                       "role_cod": "PS", "drugname": name, "prod_ai": ""})
        p.reac.append({"primaryid": pid2, "caseid": cid2, "pt": "SYN-PT-006"})
    TRUTH.append(("dictionary_branches", "90000100-90000103",
                  "prod_ai 优先于 drugname；NA 键/未映射键/复方键分开计数"))


def build_all(timing=False):
    """先放各条链病例，再每包放背景病例。"""
    chain_no_revision()
    chain_delayed()
    chain_pt_added()
    chain_drug_removed()
    chain_deleted()
    chain_delete_same_quarter()
    chain_delete_reappear()
    chain_same_version_two_pkgs()
    chain_background_change()
    chain_lower_version_reappear()
    chain_date_fallback_fda()
    chain_date_fallback_first_seen()
    chain_warmup_b_only()
    chain_nodate_deleted_first_pkg()
    chain_zero_cells()
    chain_same_pkg_multi_pid()
    chain_pt_text_normalization()
    chain_misc_dictionary()
    # 每包背景病例（少量，计时场景另加 --timing 大量随机病例）
    for g in range(1, G_LOCK + 1):
        bg_many(g, 20, seed=7)
    if timing:
        r = random.Random(99)
        total = 500_000
        per_g = total // G_LOCK
        for g in range(1, G_LOCK + 1):
            for i in range(per_g):
                cid = f"9t{g:02d}{i:06d}"
                # 计时档位要有多药、多 PT、多版本的病例（Astra D 表裁定：
                # 每个计时随机病例只有一药一 PT 的代表性不足）。
                n_drugs = 1 + r.randrange(4)         # 1..4 个药
                n_pts = 1 + r.randrange(3)           # 1..3 个 PT
                drugs = [(dn(INGREDIENTS[r.randrange(len(INGREDIENTS))]),
                          r.choice(("PS", "SS", "C", "I")))
                         for _ in range(n_drugs)]
                pts = [timing_pt(r) for _ in range(n_pts)]
                add_rec(g, cid, 1, ymd(g, day=1 + i % 28),
                        ymd(g, day=1 + i % 28), drugs, pts)
                # 一部分病例在后续包出修订版本（多版本）
                if i % 11 == 0 and g + 3 <= G_LOCK:
                    g2 = g + 1 + r.randrange(3)
                    add_rec(g2, cid, 2, ymd(g, day=1 + i % 28),
                            ymd(g2, day=1 + i % 28), drugs,
                            pts + [timing_pt(r)])


# ---------------- 包写法 ----------------
MEMBER_STYLES = [
    # (目录, DEMO 名, DRUG 名, REAC 名, 删除目录, 删除名, demo表头风格, drug有prod_ai)
    ("ascii", "demo{y}q{q}.txt", "drug{y}q{q}.txt", "reac{y}q{q}.txt",
     None, None, "lower", False),
    ("ascii", "DEMO{y}Q{q}.txt", "DRUG{y}Q{q}.txt", "REAC{y}Q{q}.txt",
     None, None, "lower", False),
]

DEMO_COLS = ["primaryid", "caseid", "caseversion", "i_f_code", "event_dt",
             "mfr_dt", "init_fda_dt", "fda_dt", "rept_cod", "mfr_num",
             "mfr_sndr", "age", "age_cod", "gndr_cod", "e_sub", "wt", "wt_cod",
             "rept_dt", "to_mfr", "occp_cod", "reporter_country", "occr_country"]
DRUG_COLS_NOPAI = ["primaryid", "caseid", "drug_seq", "role_cod", "drugname",
                   "val_vbm", "route", "dose_vbm", "cum_dose_chr",
                   "cum_dose_unit", "dechal", "rechal", "lot_nbr", "exp_dt",
                   "nda_num", "dose_amt", "dose_unit", "dose_form", "dose_freq"]
DRUG_COLS_PAI = ["primaryid", "caseid", "drug_seq", "role_cod", "drugname",
                 "prod_ai", "val_vbm", "route", "dose_vbm", "cum_dose_chr",
                 "cum_dose_unit", "dechal", "rechal", "lot_num", "exp_dt",
                 "nda_num", "dose_amt", "dose_unit", "dose_form", "dose_freq"]
REAC_COLS_V1 = ["primaryid", "caseid", "pt"]
REAC_COLS_V2 = ["primaryid", "caseid", "pt", "drug_rec_act"]


def write_pkg(g, out_path):
    """把 PKGS[g] 写成一个 zip；成员名/大小写按真实包风格轮换。"""
    y, q = quarter_of(g)
    yy = str(y)[2:]
    style = g % 3           # 轮换目录大小写和文件名大小写
    if style == 0:
        folder = "ascii"
        demo_name, drug_name, reac_name = \
            f"demo{yy}q{q}.txt", f"drug{yy}q{q}.txt", f"reac{yy}q{q}.txt"
        del_folder = "deleted"
    elif style == 1:
        folder = "ascii"
        demo_name, drug_name, reac_name = \
            f"DEMO{yy}Q{q}.txt", f"DRUG{yy}Q{q}.txt", f"REAC{yy}Q{q}.txt"
        del_folder = "DELETED"
    else:
        folder = "ASCII"
        demo_name, drug_name, reac_name = \
            f"DEMO{yy}Q{q}.txt", f"DRUG{yy}Q{q}.txt", f"REAC{yy}Q{q}.txt"
        del_folder = "Deleted"
    has_pai = g >= 8        # 早期 7 个包无 prod_ai（同真实）
    reac_cols = REAC_COLS_V1 if g <= 7 else REAC_COLS_V2

    def demo_lines():
        # g=9 换列序（同时把 filler 字段换到新位置），验证按列名取而非按位置
        if g == 9:
            hdr = [DEMO_COLS[1], DEMO_COLS[0]] + DEMO_COLS[2:]
            filler = [DEMO_COLS[0], DEMO_COLS[1]] + DEMO_COLS[2:]
        else:
            hdr = list(DEMO_COLS)
            filler = hdr
        yield "$".join(hdr)
        idx = {c: i for i, c in enumerate(hdr)}
        for pid, d in PKGS[g].demo.items():
            row = [""] * len(hdr)
            for i, c in enumerate(filler):
                v = d.get(c, "")
                row[idx[c]] = v
            yield "$".join(row)

    def drug_lines():
        cols = DRUG_COLS_PAI if has_pai else DRUG_COLS_NOPAI
        yield "$".join(cols)
        idx = {c: i for i, c in enumerate(cols)}
        for d in PKGS[g].drug:
            row = [""] * len(cols)
            for k in ("primaryid", "caseid", "drug_seq", "role_cod", "drugname"):
                row[idx[k]] = d[k]
            if has_pai:
                row[idx["prod_ai"]] = d.get("prod_ai", "")
            yield "$".join(row)

    def reac_lines():
        yield "$".join(reac_cols)
        for d in PKGS[g].reac:
            row = [d["primaryid"], d["caseid"], d["pt"]]
            if len(reac_cols) == 4:
                row.append("")
            yield "$".join(row)

    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("SYNTHETIC_MARKER.txt",
                   "synthetic faers package; not real data\n")
        demo_body = "\r\n".join(demo_lines()) + "\r\n"
        if g == 1:
            demo_body = "﻿" + demo_body   # 首包 DRUG/DEMO 加 BOM（同真实）
        drug_body = "\r\n".join(drug_lines()) + "\r\n"
        if g == 1:
            drug_body = "﻿" + drug_body
        z.writestr(f"{folder}/{demo_name}", demo_body)
        z.writestr(f"{folder}/{drug_name}", drug_body)
        z.writestr(f"{folder}/{reac_name}", "\r\n".join(reac_lines()) + "\r\n")
        # 删除清单：真实包 2019Q1 起才有；合成世界里病例链要求更早的包也能
        # 删除（如 g=10、20、22），所以有删除事件就写清单成员，不按 2019Q1 限制。
        if PKGS[g].deleted:
            del_name = f"{del_folder}/DELETE{yy}Q{q}.txt"
            z.writestr(del_name, "\r\n".join(sorted(PKGS[g].deleted)) + "\r\n")


def write_dictionary(path):
    """自造词典：drugname_key <TAB> ingredients <TAB> n_ingredients <TAB> n_records。"""
    lines = ["drugname_key\tingredients\tn_ingredients\tn_records"]
    for ing, names in DRUGNAME_OF.items():
        for n in names:
            lines.append(f"{n}\t{ing}\t1\t1")
    lines.append(f"{COMBO_KEY}\tsyn-ing-020|syn-ing-021\t2\t1")
    lines.append(f"{NA_KEY}\tNA\t1\t1")
    lines.append("syn pai drug\tsyn-ing-005\t1\t1")
    lines.append("\tsyn-ing-099\t1\t1")   # 空键行（真实表第一行即空键）
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")


def write_exclusion(path):
    """自造排除表：把一对链里用不到的对放进去（验证排除生效）。"""
    lines = ["diana_ingredient\tmeddra_pt",
             "syn-ing-035\tSYN-PT-035",
             "syn-ing-036\tSYN-PT-036"]
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out_dir")
    ap.add_argument("--timing", action="store_true")
    args = ap.parse_args()
    os.makedirs(args.out_dir, exist_ok=True)
    pkg_dir = os.path.join(args.out_dir, "packages")
    os.makedirs(pkg_dir, exist_ok=True)
    build_all(timing=args.timing)
    # 排除表验证对：构造 syn-ing-035 / SYN-PT-035 在 g=52 达到 a=3，
    # 有排除表时排除在 F 外，移除排除表时可验证确进入 F。
    for i in range(3):
        add_rec(52, f"9000035{i}", 1, ymd(52), ymd(52),
                [(dn("syn-ing-035"), "PS")], ["SYN-PT-035"])
    manifest = []
    for g in range(1, G_LOCK + 1):
        y, q = quarter_of(g)
        fn = f"faers_ascii_{y}{'q' if g % 2 else 'Q'}{q}.zip"
        fp = os.path.join(pkg_dir, fn)
        write_pkg(g, fp)
        manifest.append({
            "g": g, "year": y, "quarter": q, "filename": fn,
            "size_bytes": os.path.getsize(fp),
            "sha256": _sha256_file(fp),
        })
    dict_path = os.path.join(args.out_dir, "dictionary.tsv")
    excl_path = os.path.join(args.out_dir, "exclusion.tsv")
    write_dictionary(dict_path)
    write_exclusion(excl_path)
    with open(os.path.join(args.out_dir, "truth.tsv"), "w",
              encoding="utf-8", newline="\n") as f:
        f.write("chain\tcaseid_or_pair\texpected\n")
        for c, cid, exp in TRUTH:
            f.write(f"{c}\t{cid}\t{exp}\n")
    with open(os.path.join(args.out_dir, "manifest.json"), "w",
              encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=1)
    role_manifest = {
        "schema_version": 2,
        "packages": manifest,
        "dictionary": {
            "filename": "dictionary.tsv",
            "size_bytes": os.path.getsize(dict_path),
            "sha256": _sha256_file(dict_path),
        },
        "exclusion": {
            "filename": "exclusion.tsv",
            "size_bytes": os.path.getsize(excl_path),
            "sha256": _sha256_file(excl_path),
        },
    }
    with open(os.path.join(args.out_dir, "input_manifest.json"), "w",
              encoding="utf-8") as f:
        json.dump(role_manifest, f, ensure_ascii=False, indent=1)
    print(f"wrote {G_LOCK} packages to {pkg_dir}; timing={args.timing}")


if __name__ == "__main__":
    main()
