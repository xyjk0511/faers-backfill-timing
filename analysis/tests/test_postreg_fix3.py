# -*- coding: utf-8 -*-
"""登记后第 3 轮修复（postreg-fix3）回归测试。

覆盖 work/postreg-fix3/TASK_FIX3.md 本轮修复项（REVIEW2 第 2 项 HIGH／A）：

- 真实模式 + stage="full" 且已验证清单登记的排除表摘要等于封存值
  SEALED_HARPAZ_EXCLUSION_SHA256 时，两张 Harpaz 映射表为必需输入；
  省略两表必须在读取任何研究输入字节前报 GATE_INPUT_MISSING。
- 同条件两表齐全时按既有冻结摘要与内容校验正常放行。
- 负对照：清单排除表为自造摘要（不等于封存值）时，两表省略仍按旧行为放行，
  保护冻结测试 test_agy2_regressions.py 中 --real-data --stage full 的夹具。

实现与“已验证清单中的排除表摘要”口径一致：直接比对清单 exclusion.sha256 字段。
合成测试环境用 monkeypatch 把 SEALED_HARPAZ_EXCLUSION_SHA256 指为合成排除表摘要。
"""
import builtins
import json
import os
import sys
from pathlib import Path

import pytest

ANALYSIS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import gate
from gate import GateError, authorize, sha256_file
from trust_helpers import build_synthetic_real_trust_root


def _resign_release(env, rel_obj):
    env["release_path"].write_text(
        json.dumps(rel_obj, ensure_ascii=False, indent=1, sort_keys=True) + chr(10),
        encoding="utf-8",
    )
    env["root_digest_path"].write_text(
        sha256_file(str(env["release_path"])) + chr(10), encoding="utf-8"
    )


def _bind_sealed_exclusion(env):
    """写合成排除表、把清单与放行记录重签为其摘要，返回 (路径, 摘要)。"""
    ctrl = env["manifest_path"].parent
    excl_path = ctrl / "sealed_harpaz_exclusion.tsv"
    excl_path.write_text(
        "diana_ingredient" + chr(9) + "meddra_pt" + chr(10) + "seal-ing-001" + chr(9) + "SEAL-PT-001" + chr(10),
        encoding="utf-8",
    )
    excl_sha = sha256_file(str(excl_path))
    man = json.loads(env["manifest_path"].read_text(encoding="utf-8"))
    man["exclusion"] = {
        "filename": excl_path.name,
        "size_bytes": os.path.getsize(excl_path),
        "sha256": excl_sha,
    }
    env["manifest_path"].write_text(
        json.dumps(man, ensure_ascii=False, indent=1, sort_keys=True) + chr(10),
        encoding="utf-8",
    )
    rel = json.loads(env["release_path"].read_text(encoding="utf-8"))
    rel["frozen_input_manifest_sha256"] = sha256_file(str(env["manifest_path"]))
    _resign_release(env, rel)
    return excl_path, excl_sha


def _write_consistent_harpaz(env, excl_path):
    """写出与合成排除表展开结果一致的两张 Harpaz 映射表并返回路径。"""
    ctrl = env["manifest_path"].parent
    hp = ctrl / "harpaz_pairs_mapped.tsv"
    he = ctrl / "harpaz_event_to_pt.tsv"
    hp.write_text(
        "drug_concept_name" + chr(9) + "diana_ingredients" + chr(9) + "event_concept_name" + chr(9) + "label" + chr(10) + "SealDrug" + chr(9) + "seal-ing-001" + chr(9) + "SealEvent" + chr(9) + "positive" + chr(10),
        encoding="utf-8",
    )
    he.write_text(
        "event_concept_name" + chr(9) + "meddra_pt" + chr(10) + "SealEvent" + chr(9) + "SEAL-PT-001" + chr(10),
        encoding="utf-8",
    )
    return hp, he


def _authorize(env, excl_path, **kw):
    return authorize(
        mode="real", stage="full",
        manifest_path=str(env["manifest_path"]),
        packages_dir=str(env["pkgs_dir"]),
        dictionary_path=str(env["dict_path"]),
        exclusion_path=str(excl_path),
        **env["trust_kwargs"],
        **kw,
    )


def _is_research_input(env, excl_path, file):
    """研究输入：季度包目录下任一文件、词典、排除表（复审第 3 轮：监视实际读取的全部研究文件）。"""
    f = os.path.abspath(str(file))
    pk = os.path.abspath(str(env["pkgs_dir"])) + os.sep
    return f.startswith(pk) or f in (
        os.path.abspath(str(env["dict_path"])), os.path.abspath(str(excl_path)),
    )


def test_fix3_sealed_exclusion_full_requires_harpaz_tables(tmp_path, monkeypatch):
    """清单排除表摘要命中封存值时，full 省略两表必须在读取研究输入前拒绝。"""
    env = build_synthetic_real_trust_root(tmp_path / "sealed_root")
    excl_path, excl_sha = _bind_sealed_exclusion(env)
    monkeypatch.setattr(gate, "SEALED_HARPAZ_EXCLUSION_SHA256", excl_sha)

    reads = []
    orig_open = builtins.open
    def spy_open(file, mode="r", *args, **kwargs):
        if "b" in mode and _is_research_input(env, excl_path, file):
            reads.append(str(file))
        return orig_open(file, mode, *args, **kwargs)
    monkeypatch.setattr(builtins, "open", spy_open)

    with pytest.raises(GateError) as e:
        _authorize(env, excl_path)
    assert e.value.code == "GATE_INPUT_MISSING"
    assert "harpaz" in e.value.check
    assert reads == [], f"拒绝前不得读取任何研究输入字节，实际: {reads}"


def test_fix3_sealed_exclusion_full_with_harpaz_tables_passes(tmp_path, monkeypatch):
    """同条件两表齐全且内容一致时，full 正常放行。"""
    env = build_synthetic_real_trust_root(tmp_path / "sealed_root2")
    excl_path, excl_sha = _bind_sealed_exclusion(env)
    monkeypatch.setattr(gate, "SEALED_HARPAZ_EXCLUSION_SHA256", excl_sha)
    hp, he = _write_consistent_harpaz(env, excl_path)
    monkeypatch.setattr(gate, "SEALED_HARPAZ_REFERENCE_SPECS", {
        "harpaz_pairs_mapped": {
            "filename": hp.name,
            "size_bytes": os.path.getsize(hp),
            "sha256": sha256_file(str(hp)),
        },
        "harpaz_event_to_pt": {
            "filename": he.name,
            "size_bytes": os.path.getsize(he),
            "sha256": sha256_file(str(he)),
        },
    })
    grant = _authorize(
        env, excl_path,
        harpaz_pairs_path=str(hp),
        harpaz_events_path=str(he),
    )
    assert grant.mode == "real"
    assert grant.stage == "full"


def test_fix3_unsealed_exclusion_full_without_harpaz_still_passes(tmp_path, monkeypatch):
    """负对照：自造排除表摘要不等于封存值时，省略两表仍按旧行为放行。"""
    env = build_synthetic_real_trust_root(tmp_path / "unsealed_root")
    monkeypatch.setattr(gate, "SEALED_HARPAZ_EXCLUSION_SHA256", "c" * 64)
    grant = _authorize(env, env["excl_path"])
    assert grant.mode == "real"
    assert grant.stage == "full"


def test_fix3_sealed_exclusion_full_missing_harpaz_file_rejected_before_reads(tmp_path, monkeypatch):
    """路径非空但文件不存在：仍须在读取任何研究输入前报 GATE_INPUT_MISSING（第 3 轮复审 MEDIUM/B）。"""
    env = build_synthetic_real_trust_root(tmp_path / "sealed_root_missing")
    excl_path, excl_sha = _bind_sealed_exclusion(env)
    monkeypatch.setattr(gate, "SEALED_HARPAZ_EXCLUSION_SHA256", excl_sha)
    hp, he = _write_consistent_harpaz(env, excl_path)
    missing = hp.parent / "does_not_exist.tsv"
    reads = []
    orig_open = builtins.open
    def spy_open(file, mode="r", *args, **kwargs):
        if "b" in mode and _is_research_input(env, excl_path, file):
            reads.append(str(file))
        return orig_open(file, mode, *args, **kwargs)
    monkeypatch.setattr(builtins, "open", spy_open)
    for kw in ({"harpaz_pairs_path": str(missing), "harpaz_events_path": str(he)},
               {"harpaz_pairs_path": str(hp), "harpaz_events_path": str(missing)}):
        with pytest.raises(GateError) as e:
            _authorize(env, excl_path, **kw)
        assert e.value.code == "GATE_INPUT_MISSING"
        assert "harpaz" in e.value.check
    assert reads == [], f"拒绝前不得读取任何研究输入字节，实际: {reads}"


def test_fix3_research_input_spy_detects_reads(tmp_path, monkeypatch):
    """读取对照：两表齐全放行时，同一监视器必须记录到研究输入读取，证明监视器能让断言失败。"""
    env = build_synthetic_real_trust_root(tmp_path / "sealed_root_spy")
    excl_path, excl_sha = _bind_sealed_exclusion(env)
    monkeypatch.setattr(gate, "SEALED_HARPAZ_EXCLUSION_SHA256", excl_sha)
    hp, he = _write_consistent_harpaz(env, excl_path)
    monkeypatch.setattr(gate, "SEALED_HARPAZ_REFERENCE_SPECS", {
        "harpaz_pairs_mapped": {"filename": hp.name, "size_bytes": os.path.getsize(hp),
                                "sha256": sha256_file(str(hp))},
        "harpaz_event_to_pt": {"filename": he.name, "size_bytes": os.path.getsize(he),
                               "sha256": sha256_file(str(he))},
    })
    reads = []
    orig_open = builtins.open
    def spy_open(file, mode="r", *args, **kwargs):
        if "b" in mode and _is_research_input(env, excl_path, file):
            reads.append(str(file))
        return orig_open(file, mode, *args, **kwargs)
    monkeypatch.setattr(builtins, "open", spy_open)
    _authorize(env, excl_path, harpaz_pairs_path=str(hp), harpaz_events_path=str(he))
    assert any(r.startswith(os.path.abspath(str(env["pkgs_dir"]))) for r in map(os.path.abspath, reads))
