# ENVIRONMENT.md

- Python：3.12.10（本机 `python`，命令一律加 `-I`）
- 操作系统：Windows 11（PowerShell + Git Bash 可用；代码本身只依赖标准库与 numpy，平台无关）
- 标准库模块：`argparse, bisect, csv, datetime, hashlib, io, json, math, os, re, subprocess, sys, time, tracemalloc, zipfile`；测试另用 `fractions, tempfile, copy`
- 第三方包（仅限规格写定处）：
  - `numpy` 2.3.5 —— 仅两处：`frame.draw_sample`（`numpy.random.default_rng(20261123).choice`，§目标对清单与抽样 写死的抽样实现）与 `run_main` 步骤 9 的成分整簇重抽（`default_rng(20261124)` + `numpy.percentile`）。
  - `scipy` 1.17.1 已安装但**未使用**：超几何尾概率在 `interval.py` 用 `math.lgamma` 自实现，由 `reference_enum.py`（`math.comb` + `Fraction` 穷举，独立实现）逐端点核对。
  - `pytest` 9.1.1（测试用；运行时逻辑不依赖）。
- 未安装任何新包；未使用 `pylibs/`。
