"""批量采集（harvest）：给定一批 CVE，自动 搜索 → 克隆 → 静态扫描 → 写入/合并记录的 pocs 层。

定位：**广泛搜集期**工具。不做 lab 验收、不整理 recipe——新 CVE 只生成"自动记录"（元数据 + pocs），
已有记录只合并/更新 pocs，不动标题/notes/recipes 等人工字段。
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

import yaml

from ..catalog import Catalog
from .fetch import IngestError, clone_poc, discover_github, load_candidates, save_candidates
from .scan import scan_tree

ENTRY_RE = re.compile(r"\.(py|go|c|sh|js|rb|php|java)$")


class _Dumper(yaml.SafeDumper):
    pass


def _str_rep(dumper, data):
    style = "|" if "\n" in data else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style=style)


_Dumper.add_representer(str, _str_rep)


def dump_yaml(rec: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as f:
        yaml.dump(rec, f, Dumper=_Dumper, allow_unicode=True, sort_keys=False, width=1000)


def load_record(cat: Catalog, cve: str) -> tuple[dict | None, Path | None]:
    for p in cat.vulns_dir.rglob(f"{cve}.yml"):
        try:
            data = yaml.safe_load(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data, p
        except yaml.YAMLError:
            return None, p
    return None, None


def guess_entry(repo_dir: Path) -> str | None:
    """启发式猜入口文件：仓库根目录第一个 .py/.go/.c/.sh/...，跳过 setup/install/test 开头。"""
    if not repo_dir.is_dir():
        return None
    cands = [
        p.name
        for p in sorted(repo_dir.iterdir())
        if p.is_file() and ENTRY_RE.search(p.name) and not p.name.lower().startswith(("setup.", "install.", "test"))
    ]
    return cands[0] if cands else None


def infer_class_goal(text: str) -> tuple[str, str]:
    t = (text or "").lower()
    rules = [
        (("privilege escalation", "local privilege", "lpe", "提权", "container escape", "容器逃逸"), "priv-esc/auto", "priv_esc"),
        (("sql injection", "sqli", "sql注入", "sql 注入"), "sqli/auto", "leak"),
        (("ssrf",), "ssrf/auto", "ssrf"),
        (("authentication bypass", "auth bypass", "authorization bypass", "improper authentication", "认证绕过", "权限绕过", "authorization bypass"), "auth-bypass/auto", "auth_bypass"),
        (("path traversal", "directory traversal", "路径遍历", "目录遍历"), "path-traversal/auto", "file_read"),
        (("deserialization", "反序列化"), "rce/deserialization", "rce"),
        (("remote code execution", "code injection", "command injection", "os command", "rce", "unrestricted upload", "文件上传", "远程代码执行", "命令注入"), "rce/auto", "rce"),
    ]
    for keys, cls, goal in rules:
        if any(k in t for k in keys):
            return cls, goal
    return "unknown/auto", "rce"


def scan_summary(cat: Catalog, rel_path: str) -> dict:
    rep = scan_tree(cat.root / rel_path)
    return rep.to_dict()


def build_poc(cat: Catalog, full_name: str, lock_entry: dict, scan: dict, note: str = "") -> dict:
    verdict = scan.get("verdict")
    if not note:
        if verdict == "blocked":
            note = "静态扫描 blocked：禁止宿主机运行，先人工审阅。"
        elif verdict == "review":
            note = "静态扫描 review：运行前人工过目。"
    return {
        "repo": full_name,
        "url": f"https://github.com/{full_name}",
        "commit": str(lock_entry.get("commit", ""))[:40] or None,
        "entry": guess_entry(cat.root / lock_entry["path"]),
        "note": note,
        "stars": lock_entry.get("stars"),
        "license": lock_entry.get("license") if lock_entry.get("license") not in (None, "", "unknown") else None,
        "verdict": verdict,
    }


def merge_pocs(existing: list[dict], new: list[dict]) -> tuple[list[dict], int, int]:
    """按 repo 合并：保留人工 note；更新 commit/verdict/entry/stars/license；返回 (pocs, added, updated)。"""
    out = [dict(p) for p in existing]
    index = {p.get("repo"): i for i, p in enumerate(out)}
    added = updated = 0
    for p in new:
        repo = p["repo"]
        if repo in index:
            cur = out[index[repo]]
            changed = False
            for k in ("commit", "verdict", "entry", "stars", "license"):
                if p.get(k) is not None and cur.get(k) != p.get(k):
                    # note 为空时 note 也随 verdict 更新
                    cur[k] = p[k]
                    changed = True
            if not cur.get("note") and p.get("note"):
                cur["note"] = p["note"]
                changed = True
            updated += 1 if changed else 0
        else:
            out.append(p)
            index[repo] = len(out) - 1
            added += 1
    return out, added, updated


def make_auto_record(cve: str, candidates: list[dict], pocs: list[dict], meta: dict | None = None) -> dict:
    meta = meta or {}
    year = cve.split("-")[1]
    descs = [c.get("description", "").strip() for c in candidates if c.get("description", "").strip()]
    title = meta.get("title") or (descs[0] if descs else f"{cve}（自动收录，待人工精校）")
    text = " ".join(descs + [meta.get("title", "")])
    cls, goal = meta.get("cls"), meta.get("goal")
    if not cls or not goal:
        icls, igoal = infer_class_goal(text)
        cls = cls or icls
        goal = goal or igoal
    tags = list(dict.fromkeys([*(meta.get("tags") or []), "auto-collected"]))
    notes = (meta.get("notes") or "").strip()
    curated = bool(meta.get("title") or meta.get("cls") or meta.get("goal") or notes)
    if curated:
        auto_note = (
            "人工整理元数据（标题 / 分类 / 考点笔记，见下方备注）+ b2l ingest harvest 自动搜集 pocs：\n"
            "GitHub 搜索 → 浅克隆 → 静态扫描；commit 钉在 pocs[].commit 与 ingest/lock.json；未跑 lab 验证。"
        )
    else:
        auto_note = (
            "自动收录（b2l ingest harvest）：仅元数据 + pocs 收藏，标题/分类由仓库描述启发式推断，未人工精校。\n"
            "后续可人工补 affects / fingerprint / recipe，或从 pocs 里挑一个整理成 recipe。"
        )
    pre = {"auth": "user" if goal == "priv_esc" else "none", "oob": "none", "need": []}
    for k in ("auth", "oob", "need"):
        if meta.get(k):
            pre[k] = meta[k]
    rec = {
        "id": cve,
        "title": title,
        "aliases": list(dict.fromkeys([*(meta.get("aliases") or [])])) or [],
        "class": cls,
        "cwe": meta.get("cwe") or None,
        "goal": goal,
        "severity": meta.get("severity") or "unknown",
        "disclosed": meta.get("disclosed") or None,
        "added": time.strftime("%Y-%m-%d"),
        "tags": tags,
        "affects": meta.get("affects") or [],
        "fingerprint": {"headers": {}, "body": [], "deps": []},
        "precondition": pre,
        "recipes": [],
        "pocs": pocs,
        "notes": (auto_note + ("\n\n" + notes if notes else "")).strip() + "\n",
        "references": meta.get("references") or [f"https://github.com/{p['repo']}" for p in pocs[:3]],
        "provenance": {
            "source": "b2l ingest harvest（自动收录：GitHub 搜索 + 浅克隆 + 静态扫描；pin 见 ingest/lock.json 与 pocs[].commit）",
            "license": "引用式归档，未 vendor 源码；许可见 pocs[].license",
        },
    }
    if not rec["cwe"]:
        rec.pop("cwe")
    for k in ("disclosed",):
        if rec[k] is None:
            rec.pop(k)
    return rec


def load_meta_file(path: str | None) -> dict[str, dict]:
    if not path:
        return {}
    p = Path(path)
    if not p.is_file():
        raise IngestError(f"meta 文件不存在: {p}")
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise IngestError("meta 文件顶层应为 {CVE: {...}} 映射")
    return {str(k).upper(): (v or {}) for k, v in data.items()}


def harvest_one(
    cat: Catalog,
    cve: str,
    *,
    top: int = 8,
    clone: int = 2,
    refresh: bool = False,
    meta: dict | None = None,
) -> dict:
    """处理单个 CVE；返回 {cve, status, candidates, cloned_new, added, updated, total_pocs, error?}。"""
    cve = cve.strip().upper()
    result = {"cve": cve, "status": "ok", "candidates": 0, "cloned_new": 0, "added": 0, "updated": 0, "total_pocs": 0}
    cache = cat.root / "upstream" / "candidates" / f"{cve}.json"
    if refresh or not cache.is_file():
        cands = discover_github(cve, top=top)
        save_candidates(cat, cve, cands)
    else:
        cands = load_candidates(cat).get(cve, [])
    result["candidates"] = len(cands)

    from .manifest import load_lock, save_lock

    lock = load_lock(cat)
    pocs_lock = lock.setdefault("pocs", {})
    new_cloned: list[str] = []
    cloned_names: list[str] = []
    for it in sorted(cands, key=lambda c: -(c.get("stars") or 0))[: max(0, clone)]:
        fn = it["full_name"]
        cloned_names.append(fn)
        try:
            entry = clone_poc(
                cat,
                fn,
                url=it.get("clone_url"),
                meta={"cve": cve, "stars": it.get("stars"), "license": it.get("license"), "description": it.get("description", "")},
            )
            new_cloned.append(fn)
            lock = load_lock(cat)  # clone_poc 会写 lock；重新读避免覆盖
        except IngestError as exc:
            result.setdefault("warnings", []).append(f"clone {fn}: {exc}")
    result["cloned_new"] = len(new_cloned)
    lock = load_lock(cat)
    pocs_lock = lock.setdefault("pocs", {})

    new_pocs: list[dict] = []
    for fn in cloned_names:
        entry = pocs_lock.get(fn)
        if not entry:
            continue
        scan = scan_summary(cat, entry["path"])
        new_pocs.append(build_poc(cat, fn, entry, scan))

    existing, path = load_record(cat, cve)
    if existing is not None:
        merged, added, updated = merge_pocs(existing.get("pocs") or [], new_pocs)
        existing["pocs"] = merged
        # 自动记录：若之前无 recipes 且标题是占位/缺失，可随意保持原样（不动人工字段）
        dump_yaml(existing, path)
        result.update(added=added, updated=updated, total_pocs=len(merged), status="merged")
    else:
        rec = make_auto_record(cve, cands, new_pocs, meta or {})
        year = cve.split("-")[1]
        dump_yaml(rec, cat.vulns_dir / year / f"{cve}.yml")
        result.update(added=len(new_pocs), updated=0, total_pocs=len(new_pocs), status="created")
    return result


def harvest_many(
    cat: Catalog,
    cves: list[str],
    *,
    top: int = 8,
    clone: int = 2,
    sleep_s: float = 6.5,
    refresh: bool = False,
    meta_map: dict[str, dict] | None = None,
    log=print,
) -> list[dict]:
    meta_map = meta_map or {}
    results: list[dict] = []
    seen: set[str] = set()
    for cve in cves:
        cve = cve.strip().upper()
        if not cve or cve in seen:
            continue
        seen.add(cve)
        cached = (cat.root / "upstream" / "candidates" / f"{cve}.json").is_file()
        try:
            res = harvest_one(cat, cve, top=top, clone=clone, refresh=refresh, meta=meta_map.get(cve))
            if not cached and not refresh:
                time.sleep(max(0.0, sleep_s))  # 刚调过 GitHub 搜索：限流节奏
        except IngestError as exc:
            msg = str(exc)
            if ("限流" in msg or "403" in msg or "429" in msg) and not cached and not refresh:
                time.sleep(65)
                try:
                    res = harvest_one(cat, cve, top=top, clone=clone, refresh=True, meta=meta_map.get(cve))
                except IngestError as exc2:
                    res = {"cve": cve, "status": "error", "error": str(exc2), "candidates": 0, "cloned_new": 0, "added": 0, "updated": 0, "total_pocs": 0}
            else:
                res = {"cve": cve, "status": "error", "error": msg, "candidates": 0, "cloned_new": 0, "added": 0, "updated": 0, "total_pocs": 0}
        log(
            f"[{res['status']:<8}] {cve:<18} cand={res['candidates']:<2} new={res['cloned_new']} "
            f"pocs+{res['added']}/~{res['updated']} total={res['total_pocs']}"
            + (f"  ERR: {res.get('error', '')[:80]}" if res.get("error") else "")
            + (f"  warn: {res['warnings'][0][:60]}" if res.get("warnings") else "")
        )
        results.append(res)
    return results
