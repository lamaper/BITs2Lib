"""catalog 加载、查找与校验。"""

from __future__ import annotations

import os
from pathlib import Path

import yaml
from pydantic import ValidationError

from .models import Recipe, VulnRecord


class CatalogError(RuntimeError):
    pass


class Catalog:
    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()
        self.vulns_dir = self.root / "catalog" / "vulns"
        self.recipes_dir = self.root / "catalog" / "recipes"
        self.index_dir = self.root / "index"
        self.runs_dir = self.root / "runs"
        self._records: list[VulnRecord] | None = None
        self.problems: list[str] = []

    # ---------- discovery ----------
    @classmethod
    def discover(cls, start: str | Path | None = None) -> "Catalog":
        env = os.environ.get("B2L_ROOT")
        if env:
            return cls(env)
        cur = Path(start or Path.cwd()).resolve()
        for cand in [cur, *cur.parents]:
            if (cand / "catalog" / "vulns").is_dir():
                return cls(cand)
        pkg_root = Path(__file__).resolve().parents[2]
        if (pkg_root / "catalog" / "vulns").is_dir():
            return cls(pkg_root)
        raise CatalogError("找不到 catalog/vulns：请在仓库内运行，或设置环境变量 B2L_ROOT 指向仓库根目录")

    # ---------- loading ----------
    def _iter_vuln_files(self) -> list[Path]:
        if not self.vulns_dir.is_dir():
            return []
        return sorted(
            p for p in self.vulns_dir.rglob("*") if p.is_file() and p.suffix.lower() in (".yml", ".yaml")
        )

    def records(self, reload: bool = False) -> list[VulnRecord]:
        if self._records is not None and not reload:
            return self._records
        recs: list[VulnRecord] = []
        problems: list[str] = []
        for f in self._iter_vuln_files():
            rel = f.relative_to(self.root)
            try:
                data = yaml.safe_load(f.read_text(encoding="utf-8"))
                if not isinstance(data, dict):
                    raise ValueError("顶层必须是 mapping")
                recs.append(VulnRecord.model_validate(data))
            except (yaml.YAMLError, ValidationError, ValueError) as exc:
                problems.append(f"{rel}: {exc}")
        self._records = recs
        self.problems = problems
        return recs

    def get(self, vid: str) -> VulnRecord | None:
        needle = vid.strip().lower()
        for r in self.records():
            if r.id.lower() == needle or any(a.lower() == needle for a in r.aliases):
                return r
        return None

    # ---------- recipes ----------
    def recipe_dir(self, rec: VulnRecord, ref) -> Path:
        """RecipeRef.dir 相对 catalog/ 或仓库根均可。"""
        rel = ref.dir
        candidates = [self.root / "catalog" / rel, self.root / rel]
        for c in candidates:
            if c.is_dir():
                return c.resolve()
        return candidates[0].resolve()

    def load_recipe(self, path: Path) -> Recipe:
        data = yaml.safe_load((path / "recipe.yaml").read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("recipe.yaml 顶层必须是 mapping")
        return Recipe.model_validate(data)

    # ---------- validation ----------
    def validate(self) -> tuple[list[str], list[str]]:
        errors: list[str] = []
        warnings: list[str] = []
        recs = self.records(reload=True)
        errors.extend(self.problems)
        seen: set[str] = set()
        for r in recs:
            if r.id in seen:
                errors.append(f"duplicate id: {r.id}")
            seen.add(r.id)
            if not r.affects and not r.fingerprint.deps and not r.fingerprint.headers and not r.fingerprint.body:
                warnings.append(f"{r.id}: 没有任何 affects/fingerprint，无法被指纹命中")
            if not r.recipes and not r.pocs:
                warnings.append(f"{r.id}: 既没有 recipe 也没有 pocs 收藏")
            for ref in r.recipes:
                d = self.recipe_dir(r, ref)
                if not d.is_dir():
                    errors.append(f"{r.id}: recipe 目录不存在 {ref.dir}")
                    continue
                manifest = d / "recipe.yaml"
                if not manifest.is_file():
                    errors.append(f"{r.id}: 缺少 {ref.dir}/recipe.yaml")
                    continue
                try:
                    rc = self.load_recipe(d)
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"{r.id}: {ref.dir}/recipe.yaml 解析失败: {exc}")
                    continue
                if rc.name != ref.dir_name:
                    warnings.append(f"{r.id}: recipe 目录名 {ref.dir_name} 与 manifest name {rc.name} 不一致")
                if not (d / rc.entry).is_file():
                    errors.append(f"{r.id}/{rc.name}: 入口脚本缺失 {rc.entry}")
                if rc.probe and not (d / rc.probe).is_file():
                    errors.append(f"{r.id}/{rc.name}: probe 脚本缺失 {rc.probe}")
                if rc.goal and r.goal and rc.goal != r.goal:
                    warnings.append(f"{r.id}/{rc.name}: recipe.goal={rc.goal} 与 record.goal={r.goal} 不一致")
                if rc.expected_regex:
                    try:
                        import re

                        re.compile(rc.expected_regex)
                    except re.error as exc:
                        errors.append(f"{r.id}/{rc.name}: expected_regex 非法: {exc}")
                elif r.goal in ("rce", "file_read"):
                    warnings.append(f"{r.id}/{rc.name}: 未定义 expected_regex，成功判定只能依赖退出码")
                if not rc.verified.lab:
                    warnings.append(f"{r.id}/{rc.name}: 尚未通过 lab 验证 (verified.lab=false)")
        return errors, warnings
