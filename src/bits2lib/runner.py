"""recipe 执行器：参数解析、dry-run 计划、子进程执行、结果断言与运行日志。

recipe 契约：
  - 入口脚本从环境变量读取参数：B2L_TARGET 以及每个 var 对应的 B2L_<NAME>（大写）。
  - 证据打印到 stdout；退出码 0 表示"利用动作已执行"。
  - 成功判定：若 recipe.expected_regex 非空，则在 stdout+stderr 中搜索该正则；
    否则以退出码 0 为准。
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from .catalog import Catalog
from .models import Recipe, RecipeRef, VulnRecord


class RunError(RuntimeError):
    pass


def pick_recipe(cat: Catalog, rec: VulnRecord, recipe_name: str | None) -> tuple[RecipeRef, Path]:
    refs = list(rec.recipes)
    if recipe_name:
        refs = [
            r
            for r in refs
            if r.dir_name == recipe_name or r.name == recipe_name or r.dir.endswith("/" + recipe_name)
        ]
    if not refs:
        available = [r.dir_name for r in rec.recipes]
        raise RunError(f"{rec.id}: 找不到 recipe {recipe_name or '(默认)'}；可用: {available or '无'}")
    if len(refs) > 1 and not recipe_name:
        available = [r.dir_name for r in rec.recipes]
        raise RunError(f"{rec.id} 有多个 recipe，请用 --recipe 指定: {available}")
    ref = refs[0]
    return ref, cat.recipe_dir(rec, ref)


def resolve_vars(recipe: Recipe, target: str | None, overrides: dict[str, str]) -> dict[str, str]:
    vals: dict[str, str] = {}
    for v in recipe.vars:
        if v.default is not None:
            vals[v.name] = v.default
    for k, v in overrides.items():
        vals[k] = v
    if target:
        vals["TARGET"] = target
    missing = [v.name for v in recipe.vars if v.required and not vals.get(v.name)]
    if missing:
        hints = " ".join(f"--var {k}=<value>" for k in missing)
        raise RunError(f"缺少必填变量: {', '.join(missing)}（用 --target 或 {hints} 提供）")
    return vals


def build_plan(
    cat: Catalog,
    rec: VulnRecord,
    recipe_name: str | None,
    target: str | None,
    overrides: dict[str, str],
) -> dict:
    ref, rdir = pick_recipe(cat, rec, recipe_name)
    manifest = rdir / "recipe.yaml"
    if not manifest.is_file():
        raise RunError(f"缺少 {manifest}")
    recipe = cat.load_recipe(rdir)
    vals = resolve_vars(recipe, target, overrides)

    if recipe.runtime == "bash":
        argv = ["bash", recipe.entry]
    else:
        argv = [sys.executable, recipe.entry]

    env = {
        "B2L_CVE": rec.id,
        "B2L_RECIPE": recipe.name,
        "B2L_TARGET": target or vals.get("TARGET", ""),
    }
    for name, value in vals.items():
        key = re.sub(r"[^A-Za-z0-9_]", "_", name).upper()
        env[f"B2L_{key}"] = value

    return {
        "cve": rec.id,
        "recipe": recipe.name,
        "goal": recipe.goal or rec.goal,
        "dir": str(rdir),
        "runtime": recipe.runtime,
        "argv": argv,
        "env": env,
        "vars": vals,
        "timeout": recipe.timeout,
        "expected_regex": recipe.expected_regex or None,
        "noise": recipe.noise,
        "verified_lab": recipe.verified.lab,
        "dry_run": False,
    }


def execute(cat: Catalog, plan: dict) -> dict:
    rdir = Path(plan["dir"])
    env = dict(os.environ)
    env.update(plan["env"])
    started = time.time()
    timed_out = False
    try:
        proc = subprocess.run(
            plan["argv"],
            cwd=str(rdir),
            env=env,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=plan["timeout"],
        )
        returncode, stdout, stderr = proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        returncode = -9
        stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = (exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")) + (
            f"\n[b2l] timeout after {plan['timeout']}s"
        )
    except OSError as exc:
        returncode, stdout, stderr = -1, "", f"[b2l] 无法启动 recipe: {exc}"

    regex = plan.get("expected_regex")
    if regex:
        success = bool(re.search(regex, (stdout or "") + "\n" + (stderr or "")))
    else:
        success = returncode == 0

    record = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(started)),
        "duration_s": round(time.time() - started, 2),
        "cve": plan["cve"],
        "recipe": plan["recipe"],
        "argv": plan["argv"],
        "env": plan["env"],
        "returncode": returncode,
        "timed_out": timed_out,
        "expected_regex": regex,
        "success": success,
        "stdout": stdout,
        "stderr": stderr,
    }
    cat.runs_dir.mkdir(parents=True, exist_ok=True)
    run_file = cat.runs_dir / f"{time.strftime('%Y%m%d-%H%M%S')}-{plan['cve']}-{plan['recipe']}.json"
    record["log_file"] = str(run_file)
    run_file.write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
    return record
