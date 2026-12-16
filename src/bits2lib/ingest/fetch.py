"""上游仓库发现与克隆：GitHub 仓库搜索、git 源拉取、PoC 仓库克隆（钉 commit 写入 ingest/lock.json）。"""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

import httpx

from ..catalog import Catalog
from .manifest import Source, load_lock, now_iso, save_lock

GITHUB_API = "https://api.github.com"


class IngestError(RuntimeError):
    pass


# --------------------------------------------------------------------------- git
def _run_git(args: list[str], cwd: Path | None = None, timeout: int = 600) -> str:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    try:
        proc = subprocess.run(
            ["git", *args], cwd=str(cwd) if cwd else None, env=env, capture_output=True, text=True, errors="replace", timeout=timeout
        )
    except FileNotFoundError as exc:
        raise IngestError("未找到 git 命令") from exc
    except subprocess.TimeoutExpired as exc:
        raise IngestError(f"git {' '.join(args[:2])} 超时 ({timeout}s)") from exc
    if proc.returncode != 0:
        raise IngestError(f"git {' '.join(args[:3])} 失败: {(proc.stderr or proc.stdout).strip()[:300]}")
    return proc.stdout.strip()


def clone_or_update(url: str, dest: Path) -> str:
    """浅克隆或更新到 origin 默认分支最新 commit，返回完整 commit sha。"""
    if (dest / ".git").exists():
        _run_git(["fetch", "--depth", "1", "origin"], cwd=dest)
        _run_git(["reset", "--hard", "FETCH_HEAD"], cwd=dest)
    else:
        if dest.exists() and any(dest.iterdir()):
            raise IngestError(f"目标目录已存在且不是 git 仓库，拒绝覆盖: {dest}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        _run_git(["clone", "--depth", "1", "--single-branch", url, str(dest)])
    return _run_git(["rev-parse", "HEAD"], cwd=dest)


# --------------------------------------------------------------------------- GitHub search
def _parse_search_items(payload: dict) -> list[dict]:
    out: list[dict] = []
    for it in payload.get("items", []) or []:
        if not isinstance(it, dict) or not it.get("full_name"):
            continue
        lic = (it.get("license") or {}).get("spdx_id") or "unknown"
        if lic == "NOASSERTION":
            lic = "unknown"
        out.append(
            {
                "full_name": it["full_name"],
                "url": it.get("html_url") or f"https://github.com/{it['full_name']}",
                "clone_url": it.get("clone_url") or f"https://github.com/{it['full_name']}.git",
                "stars": int(it.get("stargazers_count") or 0),
                "pushed_at": str(it.get("pushed_at") or "")[:10],
                "description": (it.get("description") or "").strip(),
                "license": lic,
                "language": it.get("language") or "",
                "archived": bool(it.get("archived")),
            }
        )
    return out


def discover_github(cve: str, top: int = 10, timeout: float = 25.0) -> list[dict]:
    """按 CVE 号在 GitHub 搜仓库（按 star 排序）。无 token 时限 10 次/分钟。"""
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "bits2lib-ingest"}
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        resp = httpx.get(
            f"{GITHUB_API}/search/repositories",
            params={"q": cve, "sort": "stars", "order": "desc", "per_page": max(1, min(50, top))},
            headers=headers,
            timeout=timeout,
        )
    except httpx.HTTPError as exc:
        raise IngestError(f"GitHub API 请求失败: {exc}") from exc
    if resp.status_code in (403, 429):
        raise IngestError(f"GitHub API 限流或被拒 (HTTP {resp.status_code})；设置环境变量 GITHUB_TOKEN 可提升到 30 次/分钟")
    if resp.status_code != 200:
        raise IngestError(f"GitHub API 返回 HTTP {resp.status_code}: {resp.text[:200]}")
    return _parse_search_items(resp.json())


def save_candidates(cat: Catalog, cve: str, candidates: list[dict]) -> Path:
    path = cat.root / "upstream" / "candidates" / f"{cve}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"cve": cve, "discovered_at": now_iso(), "candidates": candidates}
    path.write_text(json_dumps(payload), encoding="utf-8")
    return path


def json_dumps(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2) + "\n"


def load_candidates(cat: Catalog) -> dict[str, list[dict]]:
    directory = cat.root / "upstream" / "candidates"
    out: dict[str, list[dict]] = {}
    if not directory.is_dir():
        return out
    for f in sorted(directory.glob("*.json")):
        try:
            payload = json.loads(f.read_text(encoding="utf-8"))
            out[f.stem] = payload.get("candidates", [])
        except Exception:  # noqa: BLE001
            continue
    return out


# --------------------------------------------------------------------------- fetch / clone
def fetch_source(cat: Catalog, source: Source) -> dict:
    if not source.url:
        raise IngestError(f"源 {source.id} 没有 url，无法拉取")
    dest_rel = f"upstream/sources/{source.id}"
    dest = cat.root / dest_rel
    commit = clone_or_update(source.url, dest)
    lock = load_lock(cat)
    entry = {"url": source.url, "commit": commit, "path": dest_rel, "fetched_at": now_iso()}
    lock.setdefault("sources", {})[source.id] = entry
    save_lock(cat, lock)
    return entry


def poc_dir_name(full_name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.\-]", "__", full_name)


def clone_poc(cat: Catalog, full_name: str, *, url: str | None = None, meta: dict | None = None) -> dict:
    dest_rel = f"upstream/pocs/{poc_dir_name(full_name)}"
    dest = cat.root / dest_rel
    clone_url = url or f"https://github.com/{full_name}.git"
    commit = clone_or_update(clone_url, dest)
    lock = load_lock(cat)
    entry = {"url": clone_url, "commit": commit, "path": dest_rel, "fetched_at": now_iso(), **(meta or {})}
    lock.setdefault("pocs", {})[full_name] = entry
    save_lock(cat, lock)
    return entry
