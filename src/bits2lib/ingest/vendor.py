"""vendor：把 upstream/pocs 的本地克隆过滤后复制进仓库的 `pocs/<owner>__<repo>/`。

背景：catalog 的 `pocs[]` 只记录 repo / url / commit，`upstream/` 被 gitignore；
换机器或赛场断网时只有链接、没有代码。vendor 会把每个已克隆仓库的代码与文档
按「每仓库预算 1MB、单文件 ≤200KB」复制进 `pocs/` 并入库（真实 PoC 代码随仓库走），
跳过 .git、依赖目录、二进制/压缩包/图片、锁文件等。commit 与统计写回
`ingest/lock.json` 的 `vendored` 字段，catalog 里每个 `pocs[].local` 得到相对路径。
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import yaml

from ..catalog import Catalog
from .fetch import poc_dir_name
from .harvest import dump_yaml
from .manifest import load_lock, save_lock

VENDOR_DIR = "pocs"
DEFAULT_BUDGET_BYTES = 1_000_000
DEFAULT_MAX_FILE_BYTES = 200_000

SKIP_DIRS = {
    ".git",
    ".github",
    ".gitlab",
    "node_modules",
    "bower_components",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    "site-packages",
    ".idea",
    ".vscode",
    "target",
    "build",
    "dist",
    "out",
    ".pytest_cache",
    ".mypy_cache",
    ".gradle",
    ".next",
    ".nuxt",
    "vendor",
    "coverage",
    ".terraform",
    "Pods",
    "images",
    "img",
    "screenshots",
}

SKIP_EXT = {
    ".jar", ".war", ".ear", ".class", ".exe", ".dll", ".so", ".dylib", ".bin", ".zip",
    ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".iso", ".img", ".apk", ".ipa",
    ".whl", ".egg", ".deb", ".rpm", ".dmg", ".msi", ".pkg", ".pyc", ".pyo", ".o", ".a",
    ".lib", ".obj", ".pdb", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".mp4", ".mp3", ".wav",
    ".avi", ".mov", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".sqlite", ".db", ".mdb",
    ".jks", ".keystore", ".p12", ".pfx", ".der", ".crl", ".swf", ".psd", ".ai", ".eps",
}

SKIP_NAMES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "composer.lock",
    "cargo.lock",
    "poetry.lock",
    "gemfile.lock",
    "go.sum",
    "pipfile.lock",
}

# 名字含这些片段的文件一律跳过：密钥字典 / 私钥 / SSH key 等（既是敏感物又常触发 GitHub 推送保护）
SKIP_NAME_PARTS = ("secretkey", "secret_key", "private_key", "id_rsa", "id_dsa", "id_ed25519", ".pem")

CODE_EXT = {
    ".py", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".js", ".mjs", ".cjs", ".ts",
    ".go", ".rb", ".php", ".java", ".c", ".cc", ".cpp", ".h", ".hpp", ".cs", ".jsp",
    ".asp", ".aspx", ".html", ".htm", ".sql", ".xml", ".yaml", ".yml", ".json", ".conf",
    ".ini", ".toml", ".cfg", ".txt", ".md", ".http", ".exp", ".pl", ".lua", ".rs",
}

KEYWORDS = (
    "exploit", "poc", "payload", "rce", "attack", "gadget", "shell", "vuln", "cve",
    "exp", "scan", "detect", "bypass", "run",
)


def select_files(
    repo_dir: Path,
    *,
    budget: int = DEFAULT_BUDGET_BYTES,
    max_file: int = DEFAULT_MAX_FILE_BYTES,
) -> tuple[list[tuple[Path, int]], int]:
    """按优先级挑选要入仓的文件，返回 ([(相对路径, 字节数)], 跳过文件数)。

    优先级：根目录文件 > 路径含 exploit/poc/rce 等关键词 > 代码/文档扩展名 > 其余；
    同档按路径深度、字典序。超过 budget 后跳过剩余文件（并计入 skipped）。
    """
    cands: list[tuple[int, int, str, int, Path]] = []
    skipped = 0
    for dp, dn, fn in os.walk(repo_dir):
        dn[:] = sorted(d for d in dn if d not in SKIP_DIRS)
        base = Path(dp)
        for name in sorted(fn):
            p = base / name
            if p.is_symlink():
                skipped += 1
                continue
            low_name = name.lower()
            if (
                p.suffix.lower() in SKIP_EXT
                or low_name in SKIP_NAMES
                or any(part in low_name for part in SKIP_NAME_PARTS)
            ):
                skipped += 1
                continue
            try:
                size = p.stat().st_size
            except OSError:
                skipped += 1
                continue
            if size > max_file:
                skipped += 1
                continue
            rel = p.relative_to(repo_dir)
            depth = len(rel.parts) - 1
            low = rel.as_posix().lower()
            if depth == 0:
                rank = 0
            elif any(k in low for k in KEYWORDS):
                rank = 1
            elif p.suffix.lower() in CODE_EXT:
                rank = 2
            else:
                rank = 3
            cands.append((rank, depth, low, size, rel))
    cands.sort(key=lambda x: (x[0], x[1], x[2]))

    kept: list[tuple[Path, int]] = []
    total = 0
    for _rank, _depth, _low, size, rel in cands:
        if total + size > budget:
            skipped += 1
            continue
        kept.append((rel, size))
        total += size
    kept.sort(key=lambda x: x[0].as_posix().lower())
    return kept, skipped


def _dest_rel(repo: str) -> str:
    return f"{VENDOR_DIR}/{poc_dir_name(repo)}"


def sync_local_paths(cat: Catalog) -> dict:
    """把 lock 里 vendored 的路径写回各记录 pocs[].local（没有的移除）。返回统计。"""
    lock = load_lock(cat)
    local_map = {
        repo: e["vendored"]["path"]
        for repo, e in (lock.get("pocs") or {}).items()
        if isinstance(e, dict) and isinstance(e.get("vendored"), dict) and e["vendored"].get("path")
    }
    changed = 0
    records = 0
    pocs_with_local = 0
    for path in sorted(cat.vulns_dir.rglob("*.yml")):
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (yaml.YAMLError, OSError):
            continue
        if not isinstance(data, dict):
            continue
        recs = data.get("pocs") or []
        if not isinstance(recs, list) or not recs:
            continue
        records += 1
        dirty = False
        for p in recs:
            if not isinstance(p, dict):
                continue
            want = local_map.get(p.get("repo"))
            if p.get("local") != want:
                if want:
                    p["local"] = want
                else:
                    p.pop("local", None)
                dirty = True
        if any(isinstance(p, dict) and p.get("local") for p in recs):
            pocs_with_local += 1
        if dirty:
            dump_yaml(data, path)
            changed += 1
    return {"records": records, "changed": changed, "pocs_with_local": pocs_with_local}


def vendor_pocs(
    cat: Catalog,
    *,
    repos: list[str] | None = None,
    cves: list[str] | None = None,
    dry_run: bool = False,
    budget: int = DEFAULT_BUDGET_BYTES,
    max_file: int = DEFAULT_MAX_FILE_BYTES,
    log=print,
) -> dict:
    """把 lock 中已克隆的仓库过滤后复制到 `pocs/`，并更新 lock 与 catalog 的 local 字段。"""
    lock = load_lock(cat)
    all_pocs: dict = lock.get("pocs") or {}
    unknown: list[str] = []

    if repos:
        selected = [r for r in repos if r in all_pocs]
        unknown = [r for r in repos if r not in all_pocs]
    elif cves:
        wanted = {c.upper() for c in cves}
        names: set[str] = set()
        for rec in cat.records():
            if rec.id.upper() in wanted:
                names.update(p.repo for p in rec.pocs)
        selected = sorted(n for n in names if n in all_pocs)
        unknown = sorted(n for n in names if n not in all_pocs)
    else:
        selected = sorted(all_pocs)

    result: dict = {
        "repos": len(selected),
        "vendored": 0,
        "files": 0,
        "bytes": 0,
        "empty": [],
        "missing": [],
        "unknown": unknown,
        "dry_run": dry_run,
    }
    for repo in selected:
        entry = all_pocs[repo]
        src_rel = entry.get("path") if isinstance(entry, dict) else None
        src = cat.root / str(src_rel) if src_rel else None
        if src is None or not src.is_dir():
            result["missing"].append(repo)
            if isinstance(entry, dict):
                entry.pop("vendored", None)
            continue
        kept, skipped = select_files(src, budget=budget, max_file=max_file)
        if not kept:
            result["empty"].append(repo)
            entry.pop("vendored", None)
            continue
        rel_dir = _dest_rel(repo)
        total = sum(s for _, s in kept)
        if not dry_run:
            dest = cat.root / rel_dir
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(parents=True, exist_ok=True)
            for rel, _ in kept:
                target = dest / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src / rel, target)
        entry["vendored"] = {"path": rel_dir, "files": len(kept), "bytes": total, "skipped": skipped}
        result["vendored"] += 1
        result["files"] += len(kept)
        result["bytes"] += total
        if log:
            log(f"[vendored] {repo:<48} files={len(kept):<4} {total/1024:.0f} KB (skipped {skipped})")

    if not dry_run:
        if not repos and not cves:
            # 全量运行：清掉不再被引用的旧 vendor 目录
            root = cat.root / VENDOR_DIR
            keep = {
                poc_dir_name(r)
                for r, e in all_pocs.items()
                if isinstance(e, dict) and e.get("vendored")
            }
            if root.is_dir():
                for d in root.iterdir():
                    if d.is_dir() and d.name not in keep:
                        shutil.rmtree(d)
        save_lock(cat, lock)
        result["sync"] = sync_local_paths(cat)
    return result
