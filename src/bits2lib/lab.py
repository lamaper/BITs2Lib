"""lab 靶场封装：定位并驱动 docker compose。"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from .catalog import Catalog
from .models import VulnRecord
from .runner import RunError


def find_compose(cat: Catalog, rec: VulnRecord, recipe_name: str | None = None) -> Path | None:
    candidates: list[Path] = []
    refs = rec.recipes
    if recipe_name:
        refs = [r for r in refs if r.dir_name == recipe_name or r.dir.endswith("/" + recipe_name)]
        if not refs:
            raise RunError(f"{rec.id}: 找不到 recipe {recipe_name}")
    for ref in refs:
        d = cat.recipe_dir(rec, ref)
        candidates += [d / "lab" / "docker-compose.yml", d / "lab" / "compose.yml", d / "docker-compose.yml"]
    candidates += [
        cat.root / "labs" / rec.id / "docker-compose.yml",
        cat.root / "labs" / rec.id / "compose.yml",
     ]
    for c in candidates:
        if c.is_file():
            return c
    return None


def compose(cat: Catalog, rec: VulnRecord, action: str, recipe_name: str | None = None) -> dict:
    compose_file = find_compose(cat, rec, recipe_name)
    if compose_file is None:
        raise RunError(f"{rec.id}: 还没有 lab（在 recipe 目录下放 lab/docker-compose.yml，或 labs/{rec.id}/docker-compose.yml）")
    docker = shutil.which("docker")
    if not docker:
        raise RunError("未找到 docker 命令；lab 功能需要 Docker（含 compose v2）")
    base = [docker, "compose", "-f", str(compose_file)]
    if action == "up":
        cmd = base + ["up", "-d", "--build"]
    elif action == "down":
        cmd = base + ["down", "-v", "--remove-orphans"]
    elif action == "ps":
        cmd = base + ["ps"]
    elif action == "logs":
        cmd = base + ["logs", "--tail", "100"]
    else:
        raise RunError(f"未知 lab 动作: {action}")
    proc = subprocess.run(cmd, cwd=str(compose_file.parent), capture_output=True, text=True, errors="replace", timeout=600)
    return {"compose": str(compose_file), "action": action, "argv": cmd, "returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}
