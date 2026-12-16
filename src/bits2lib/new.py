"""b2l new：为赛中新漏洞 / 新变体建骨架（记录 + 可选 recipe），不覆盖已有文件。"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

from .catalog import Catalog

_ID_RE = re.compile(r"^[A-Z]+-\d{4}-\d{4,}$")

VULN_TEMPLATE = """id: {id}
title: {title}
aliases: []
class: {cls}
cwe: {cwe}
goal: {goal}
severity: unknown
disclosed: "{year}"
added: "{today}"
tags: [{tags}]
affects: []
fingerprint:
  headers: {{}}
  body: []
  deps: []
precondition:
  auth: none
  oob: none
  need: []
recipes:{recipes}
notes: |
  TODO: 前置条件、指纹依据、CTF 变体踩坑
references: []
provenance: {{}}
"""

RECIPE_TEMPLATE = """name: {name}
summary: ""
goal: {goal}
entry: exploit.py
probe: probe.py
runtime: python
vars:
  - name: TARGET
    required: true
    desc: 目标根 URL，如 http://10.0.0.5:8080
  - name: CMD
    required: false
    default: "id"
    desc: 要执行的命令
expected_regex: ""
timeout: 60
noise: low
needs: []
verified:
  lab: false
notes: |
  TODO
"""

EXPLOIT_STUB = '''#!/usr/bin/env python3
"""TODO: exploit for {vid} / {name}.

契约：
  - 参数来自环境变量：B2L_TARGET 以及每个 var 的 B2L_<NAME>（如 B2L_CMD）。
  - 证据打印到 stdout；退出码 0 表示利用动作已执行。
  - 成功判定由 recipe.yaml 的 expected_regex 对 stdout+stderr 做匹配。
"""

import os

TARGET = os.environ.get("B2L_TARGET", "")


def main() -> int:
    raise SystemExit("[stub] exploit 尚未实现：读上游 PoC / notes.md 改写后先 b2l run --dry 自检")


if __name__ == "__main__":
    raise SystemExit(main())
'''

PROBE_STUB = '''#!/usr/bin/env python3
"""无害探测：只读请求目标，打印可用于判定指纹的信息，不发送利用载荷。"""

import os
import sys

import httpx

TARGET = os.environ.get("B2L_TARGET", "").rstrip("/")
if not TARGET:
    sys.exit("[probe] 缺少 B2L_TARGET")

try:
    resp = httpx.get(TARGET + "/", timeout=10, follow_redirects=True, verify=False)
except Exception as exc:  # noqa: BLE001
    sys.exit(f"[probe] 请求失败: {exc}")

print(
    f"[probe] status={resp.status_code} server={resp.headers.get('server', '')} "
    f"x-powered-by={resp.headers.get('x-powered-by', '')} len={len(resp.text)}"
)
'''


class NewError(RuntimeError):
    pass


def _write_new(path: Path, content: str, created: list[Path]) -> None:
    if path.exists():
        raise NewError(f"已存在，拒绝覆盖: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    created.append(path)


def new_vuln(
    cat: Catalog,
    vid: str,
    *,
    cls: str,
    goal: str = "rce",
    title: str | None = None,
    cwe: str = "",
    tags: list[str] | None = None,
    recipes: list[str] | None = None,
) -> list[Path]:
    vid = vid.strip()
    if not _ID_RE.match(vid):
        raise NewError(f"非法漏洞编号: {vid}（期望形如 CVE-2026-12345）")
    if cat.get(vid) is not None:
        raise NewError(f"catalog 里已存在 {vid}，如需新变体请加 --recipe 或直接编辑 notes.md")
    year = vid.split("-")[1]
    created: list[Path] = []

    recipes = recipes or []
    if recipes:
        lines = []
        for rname in recipes:
            if not re.match(r"^[a-z0-9][a-z0-9\-_]*$", rname):
                raise NewError(f"非法 recipe 名: {rname}（小写字母/数字/中划线）")
            lines.append(f"\n  - dir: recipes/{year}/{vid}/{rname}\n    name: {rname}\n    summary: \"\"")
        recipes_block = "".join(lines)
    else:
        recipes_block = " []"

    tags_str = ", ".join(t for t in (tags or []) if t)
    record_path = cat.vulns_dir / year / f"{vid}.yml"
    content = VULN_TEMPLATE.format(
        id=vid,
        title=json.dumps(title or vid, ensure_ascii=False),
        cls=cls,
        cwe=json.dumps(cwe or "", ensure_ascii=False),
        goal=goal,
        year=year,
        today=time.strftime("%Y-%m-%d"),
        tags=tags_str,
        recipes=recipes_block,
    )
    _write_new(record_path, content, created)

    for rname in recipes:
        rdir = cat.recipes_dir / year / vid / rname
        _write_new(rdir / "recipe.yaml", RECIPE_TEMPLATE.format(name=rname, goal=goal), created)
        _write_new(rdir / "exploit.py", EXPLOIT_STUB.format(vid=vid, name=rname), created)
        _write_new(rdir / "probe.py", PROBE_STUB, created)
        _write_new(rdir / "notes.md", f"# {vid} / {rname}\n\n- 来源：\n- 指纹依据：\n- 前置条件核对：\n- CTF 变体与踩坑：\n", created)
    return created
