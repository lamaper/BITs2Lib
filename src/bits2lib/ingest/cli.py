"""b2l ingest 子命令实现。"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from ..catalog import Catalog
from .fetch import IngestError, clone_poc, discover_github, fetch_source, load_candidates, save_candidates
from .harvest import harvest_many, load_meta_file
from .manifest import load_lock, load_sources
from .scan import scan_tree
from .vendor import DEFAULT_BUDGET_BYTES, DEFAULT_MAX_FILE_BYTES, vendor_pocs


def _emit_json(obj) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2))


# --------------------------------------------------------------------------- sources
def cmd_sources(args) -> int:
    cat = Catalog.discover()
    lock = load_lock(cat)
    rows = []
    for s in load_sources(cat):
        pin = lock.get("sources", {}).get(s.id) or {}
        rows.append(
            {
                "id": s.id,
                "kind": s.kind,
                "status": s.status,
                "url": s.url,
                "purpose": s.purpose,
                "commit": pin.get("commit", ""),
                "fetched_at": pin.get("fetched_at", ""),
            }
        )
    if args.json:
        _emit_json(rows)
        return 0
    for r in rows:
        commit = (r["commit"] or "-")[:12]
        print(f"{r['id']:<16} {r['kind']:<6} {r['status']:<8} {commit:<12} {r['purpose']}")
    return 0


# --------------------------------------------------------------------------- discover
def cmd_discover(args) -> int:
    cat = Catalog.discover()
    cands = discover_github(args.cve, top=args.top)
    path = save_candidates(cat, args.cve, cands)
    cloned = []
    if args.clone > 0:
        for it in cands[: args.clone]:
            try:
                entry = clone_poc(
                    cat,
                    it["full_name"],
                    url=it.get("clone_url"),
                    meta={
                        "cve": args.cve,
                        "stars": it.get("stars"),
                        "license": it.get("license"),
                        "description": it.get("description", ""),
                    },
                )
                cloned.append({"full_name": it["full_name"], "commit": entry["commit"]})
                if not args.json:
                    print(f"[cloned] {it['full_name']} @ {entry['commit'][:12]}")
            except IngestError as exc:
                cloned.append({"full_name": it["full_name"], "error": str(exc)})
                if not args.json:
                    print(f"[skip]   {it['full_name']}: {exc}", file=sys.stderr)
    if args.json:
        _emit_json({"cve": args.cve, "candidates_file": str(path), "candidates": cands, "cloned": cloned})
        return 0
    print(f"candidates saved: {path.relative_to(cat.root)}  ({len(cands)})")
    for c in cands:
        print(f"  {c['stars']:>5}*  {c['full_name']:<48} {c['license']:<9} {c['pushed_at']}  {c['description'][:64]}")
    return 0


# --------------------------------------------------------------------------- clone
def cmd_clone(args) -> int:
    cat = Catalog.discover()
    full_name = args.repo.strip().strip("/")
    if full_name.startswith("https://github.com/"):
        full_name = full_name[len("https://github.com/") :]
    if full_name.endswith(".git"):
        full_name = full_name[: -len(".git")]
    if full_name.count("/") != 1:
        raise IngestError("repo 需要是 owner/name 形式（或 https://github.com/owner/name）")
    entry = clone_poc(cat, full_name)
    if args.json:
        _emit_json(entry)
    else:
        print(f"[cloned] {full_name} @ {entry['commit']}  ->  {entry['path']}")
    return 0


# --------------------------------------------------------------------------- scan
def _scan_targets(cat: Catalog) -> list[tuple[str, dict]]:
    lock = load_lock(cat)
    out: list[tuple[str, dict]] = []
    for key, entry in (lock.get("pocs") or {}).items():
        out.append((f"poc:{key}", entry))
    for key, entry in (lock.get("sources") or {}).items():
        out.append((f"source:{key}", entry))
    return out


def cmd_scan(args) -> int:
    cat = Catalog.discover()
    reports = []
    for label, entry in _scan_targets(cat):
        rep = scan_tree(cat.root / entry["path"])
        reports.append(
            {
                "label": label,
                "path": entry["path"],
                "commit": str(entry.get("commit", ""))[:12],
                **rep.to_dict(),
            }
        )
    if args.json:
        _emit_json(reports)
        return 0
    if not reports:
        print("upstream 里还没有已克隆的仓库；先 b2l ingest discover <CVE> --clone N")
        return 0
    for r in reports:
        c = r["counts"]
        print(
            f"{r['label']:<48} {r['verdict']:<8} files={r['files_scanned']:<4} "
            f"high={c['high']} med={c['medium']} low={c['low']} info={c['info']}"
        )
        for f in r["findings"]:
            if f["severity"] in ("high", "medium"):
                print(f"    [{f['severity']}] {f['rule']} {f['file']}:{f['line']}  {f['excerpt'][:90]}")
    return 0


# --------------------------------------------------------------------------- report
def build_report(cat: Catalog, cve: str | None = None) -> list[dict]:
    lock = load_lock(cat)
    pocs_lock = lock.get("pocs") or {}
    cands = load_candidates(cat)
    scanned: dict[str, dict] = {}

    def scan_of(fn: str, path: str) -> dict:
        if fn not in scanned:
            scanned[fn] = scan_tree(cat.root / path).to_dict()
        return scanned[fn]

    rows: list[dict] = []
    seen: set[str] = set()
    for cve_id, items in cands.items():
        if cve and cve_id.lower() != cve.lower():
            continue
        for it in items:
            fn = it["full_name"]
            seen.add(fn)
            pinfo = pocs_lock.get(fn)
            row = {
                "cve": cve_id,
                "full_name": fn,
                "stars": it.get("stars"),
                "pushed_at": it.get("pushed_at"),
                "license": it.get("license"),
                "description": it.get("description", ""),
                "cloned": bool(pinfo),
                "commit": (pinfo or {}).get("commit", ""),
                "verdict": None,
                "counts": None,
                "high": [],
            }
            if pinfo:
                info = scan_of(fn, pinfo["path"])
                row["verdict"] = info["verdict"]
                row["counts"] = info["counts"]
                row["high"] = [f"{f['rule']} {f['file']}:{f['line']}" for f in info["findings"] if f["severity"] == "high"][:4]
            rows.append(row)

    for fn, pinfo in pocs_lock.items():
        if fn in seen:
            continue
        if cve and str(pinfo.get("cve", "")).lower() not in ("", cve.lower()):
            continue
        info = scan_of(fn, pinfo["path"])
        rows.append(
            {
                "cve": pinfo.get("cve", "-"),
                "full_name": fn,
                "stars": pinfo.get("stars"),
                "pushed_at": "",
                "license": pinfo.get("license", "unknown"),
                "description": pinfo.get("description", ""),
                "cloned": True,
                "commit": pinfo.get("commit", ""),
                "verdict": info["verdict"],
                "counts": info["counts"],
                "high": [f"{f['rule']} {f['file']}:{f['line']}" for f in info["findings"] if f["severity"] == "high"][:4],
            }
        )
    rows.sort(key=lambda r: (r["cve"], -(r["stars"] or 0), r["full_name"]))
    return rows


def cmd_report(args) -> int:
    cat = Catalog.discover()
    rows = build_report(cat, args.cve)
    if args.json:
        _emit_json(rows)
        return 0
    if not rows:
        print("暂无候选。先 b2l ingest discover <CVE> --clone N")
        return 0
    current = None
    for r in rows:
        if r["cve"] != current:
            current = r["cve"]
            print(f"\n== {current} ==")
        stars = f"{r['stars']}*" if r["stars"] is not None else "-"
        if r["verdict"]:
            state = f"{r['verdict']}({r['counts']['high']}H/{r['counts']['medium']}M)"
        else:
            state = "candidate"
        commit = r["commit"][:10] if r["commit"] else "-"
        print(f"  {stars:>7} {r['full_name']:<50} {str(r['license'] or '-'):<9} {commit:<11} {state}")
        for h in r["high"][:2]:
            print(f"            !! {h}")
    return 0


# --------------------------------------------------------------------------- fetch
def cmd_fetch(args) -> int:
    cat = Catalog.discover()
    sources = load_sources(cat)
    wanted = set(args.ids or [])
    done, failed = [], []
    for s in sources:
        if wanted and s.id not in wanted:
            continue
        if s.kind != "git" or not s.url:
            if wanted:
                failed.append({"id": s.id, "error": f"kind={s.kind} 暂不支持自动拉取"})
            continue
        try:
            entry = fetch_source(cat, s)
            done.append({"id": s.id, **entry})
            if not args.json:
                print(f"[fetched] {s.id:<18} @ {entry['commit'][:12]}  ->  {entry['path']}")
        except IngestError as exc:
            failed.append({"id": s.id, "error": str(exc)})
            if not args.json:
                print(f"[failed] {s.id}: {exc}", file=sys.stderr)
    if args.json:
        _emit_json({"fetched": done, "failed": failed})
        return 0 if not failed else 2
    if not done and not failed:
        print("没有匹配的 git 源")
    return 0 if not failed else 2


# --------------------------------------------------------------------------- harvest
def cmd_harvest(args) -> int:
    cat = Catalog.discover()
    cves: list[str] = list(args.cves or [])
    if args.file:
        for line in Path(args.file).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                cves.append(line.split()[0])
    if not cves:
        raise IngestError("没有 CVE：给位置参数，或用 --file 指定名单文件（每行一个 CVE，可带 # 注释）")
    meta_map = load_meta_file(args.meta_file)
    log = (lambda s: None) if args.json else print
    results = harvest_many(
        cat, cves, top=args.top, clone=args.clone, sleep_s=args.sleep, refresh=args.refresh, meta_map=meta_map, log=log
    )
    if args.json:
        _emit_json(results)
        return 0 if all(r["status"] != "error" for r in results) else 2
    ok = [r for r in results if r["status"] != "error"]
    err = [r for r in results if r["status"] == "error"]
    print(
        f"harvest done: {len(ok)} ok "
        f"({sum(1 for r in results if r['status'] == 'created')} created, {sum(1 for r in results if r['status'] == 'merged')} merged), "
        f"{len(err)} error(s); next: b2l validate && b2l ingest report"
    )
    return 0 if not err else 2


# --------------------------------------------------------------------------- vendor
def cmd_vendor(args) -> int:
    cat = Catalog.discover()
    log = (lambda s: None) if args.json else print
    res = vendor_pocs(
        cat,
        repos=args.repo or None,
        cves=args.cve or None,
        dry_run=args.dry_run,
        budget=args.budget_bytes,
        max_file=args.max_file_bytes,
        log=log,
    )
    if args.json:
        _emit_json(res)
        return 0
    print(
        f"vendor {'(dry-run) ' if args.dry_run else ''}done: {res['vendored']}/{res['repos']} repos, "
        f"{res['files']} files, {res['bytes'] / 1e6:.1f} MB"
        + (f", empty={len(res['empty'])}" if res["empty"] else "")
        + (f", missing={len(res['missing'])}" if res["missing"] else "")
        + (f", unknown={len(res['unknown'])}" if res["unknown"] else "")
    )
    if not args.dry_run and res.get("sync"):
        s = res["sync"]
        print(f"catalog local paths: {s['pocs_with_local']} records with local code, {s['changed']} updated")
    if res["empty"]:
        print("empty (no selectable code): " + ", ".join(res["empty"][:12]))
    return 0


def cmd_ingest(args) -> int:
    if not getattr(args, "ingest_action", None):
        args.ingest_parser.print_help()
        return 0
    return int(args.ingest_func(args) or 0)


def add_parser(sub) -> None:
    p = sub.add_parser("ingest", help="上游采集：发现 PoC 仓库 / 克隆钉 commit / 静态安全扫描 / 汇总（M2）")
    s2 = p.add_subparsers(dest="ingest_action")

    ps = s2.add_parser("sources", help="列出 ingest/sources.yaml 中的上游源及锁定 commit")
    ps.add_argument("--json", action="store_true")
    ps.set_defaults(ingest_func=cmd_sources)

    pd = s2.add_parser("discover", help="按 CVE 在 GitHub 搜索 PoC 仓库（按 star 排序），可顺手克隆前 N 个")
    pd.add_argument("cve")
    pd.add_argument("--top", type=int, default=10)
    pd.add_argument("--clone", type=int, default=0, dest="clone")
    pd.add_argument("--json", action="store_true")
    pd.set_defaults(ingest_func=cmd_discover)

    pc = s2.add_parser("clone", help="克隆/更新 owner/repo 到 upstream/pocs/（钉 commit 进 ingest/lock.json）")
    pc.add_argument("repo")
    pc.add_argument("--json", action="store_true")
    pc.set_defaults(ingest_func=cmd_clone)

    psc = s2.add_parser("scan", help="对已克隆的上游仓库做静态安全扫描")
    psc.add_argument("--json", action="store_true")
    psc.set_defaults(ingest_func=cmd_scan)

    pr = s2.add_parser("report", help="汇总候选仓库：star / 许可 / commit / 扫描结论")
    pr.add_argument("cve", nargs="?")
    pr.add_argument("--json", action="store_true")
    pr.set_defaults(ingest_func=cmd_report)

    pf = s2.add_parser("fetch", help="拉取/更新 sources.yaml 中 kind=git 的上游源")
    pf.add_argument("ids", nargs="*")
    pf.add_argument("--json", action="store_true")
    pf.set_defaults(ingest_func=cmd_fetch)

    ph = s2.add_parser("harvest", help="批量采集：给一批 CVE，自动 搜索→克隆→静态扫描→写入/合并记录 pocs（广泛搜集期主命令）")
    ph.add_argument("cves", nargs="*", help="一个或多个 CVE 编号")
    ph.add_argument("--file", help="名单文件：每行一个 CVE（可用 # 注释，行内可跟备注）")
    ph.add_argument("--top", type=int, default=8, help="每个 CVE 取 GitHub 搜索结果前 N 个（默认 8）")
    ph.add_argument("--clone", type=int, default=2, help="每个 CVE 克隆 star 最高的前 N 个（默认 2）")
    ph.add_argument("--sleep", type=float, default=6.5, help="每次 GitHub 搜索后的间隔秒数（无 token 限 10 次/分钟，默认 6.5）")
    ph.add_argument("--refresh", action="store_true", help="忽略候选缓存，重新搜索")
    ph.add_argument("--meta-file", help="可选 JSON：{CVE: {title, cls, goal, tags, notes, ...}} 覆盖/补充自动推断")
    ph.add_argument("--json", action="store_true")
    ph.set_defaults(ingest_func=cmd_harvest)

    pv = s2.add_parser("vendor", help="把已克隆的上游 PoC 过滤后复制进仓库 pocs/（真实代码随仓库离线可用），并写 pocs[].local")
    pv.add_argument("--repo", action="append", help="只处理指定 owner/repo（可多次）")
    pv.add_argument("--cve", action="append", help="只处理指定 CVE 挂的仓库（可多次）")
    pv.add_argument("--budget-bytes", type=int, default=DEFAULT_BUDGET_BYTES, help=f"每仓库入仓预算（默认 {DEFAULT_BUDGET_BYTES} 字节）")
    pv.add_argument("--max-file-bytes", type=int, default=DEFAULT_MAX_FILE_BYTES, help=f"单文件上限（默认 {DEFAULT_MAX_FILE_BYTES} 字节）")
    pv.add_argument("--dry-run", action="store_true", help="只统计不复制")
    pv.add_argument("--json", action="store_true")
    pv.set_defaults(ingest_func=cmd_vendor)

    p.set_defaults(func=cmd_ingest, ingest_parser=p)
