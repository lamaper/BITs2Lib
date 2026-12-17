"""b2l 命令行入口。

约定：所有子命令的 --json 输出都是纯 JSON（只写 stdout），供 pi 等编码智能体稳定解析。
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

from . import __version__
from .catalog import Catalog, CatalogError
from .embed import EmbedConfig, embed_texts
from .fingerprint import fingerprint_dir, fingerprint_url
from .index import _read_meta, build_index, catalog_signature
from .ingest.cli import add_parser as add_ingest_parser
from .ingest.fetch import IngestError
from .lab import compose
from .new import NewError, new_vuln
from .runner import RunError, build_plan, execute
from .views import search_service, show_payload


def _emit_json(obj) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def _fail(msg: str, code: int = 2) -> int:
    print(f"[b2l] {msg}", file=sys.stderr)
    return code


# --------------------------------------------------------------------------- find
def cmd_find(args) -> int:
    cat = Catalog.discover()
    query = " ".join(args.query).strip()

    if args.response:
        resp_path = Path(args.response)
        if not resp_path.is_file():
            return _fail(f"--response 文件不存在: {resp_path}")
        text = resp_path.read_text(encoding="utf-8", errors="replace")
        try:
            data = json.loads(text)
            if isinstance(data, dict) and ("stdout" in data or "stderr" in data):
                text = f"{data.get('stdout', '')}\n{data.get('stderr', '')}"
        except json.JSONDecodeError:
            pass
        query = (query + "\n" + text[:8000]).strip()

    auth = "none" if args.no_auth else args.auth
    oob = "none" if args.no_oob else args.oob
    res = search_service(
        cat,
        query,
        cls=args.cls,
        goal=args.goal,
        tag=args.tag,
        auth=auth,
        oob=oob,
        limit=args.top,
        lexical=args.lexical,
        on_warn=lambda msg: print(msg, file=sys.stderr),
    )

    if args.json:
        _emit_json(res)
        return 0

    from rich.console import Console
    from rich.table import Table

    console = Console()
    if not res["results"]:
        console.print("[yellow]无结果[/yellow] · 试试更宽的关键词、去掉过滤，或 `b2l fp <目录|URL>` 做指纹")
        return 0
    table = Table(box=None, header_style="bold", pad_edge=False)
    table.add_column("#", justify="right", style="dim")
    table.add_column("score", justify="right", style="dim")
    table.add_column("id", no_wrap=True)
    table.add_column("goal")
    table.add_column("auth")
    table.add_column("oob")
    table.add_column("title", overflow="fold")
    table.add_column("recipes", style="dim")
    for i, r in enumerate(res["results"], 1):
        table.add_row(
            str(i),
            f"{r['score']:.4f}",
            r["id"],
            r["goal"],
            r["auth"],
            r["oob"],
            r["title"],
            ",".join(r["recipes"]) or "-",
        )
    console.print(table)
    flags = ["index rebuilt" if res["rebuilt"] else None, "hybrid" if res["vector"] else "lexical"]
    console.print(f"[dim]{res['count']} results · {' · '.join(f for f in flags if f)} · next: b2l show <id>[/dim]")
    return 0


# --------------------------------------------------------------------------- show
def cmd_show(args) -> int:
    cat = Catalog.discover()
    rec = cat.get(args.id)
    if rec is None:
        return _fail(f"catalog 中没有 {args.id}（别名也可以查）")

    data = show_payload(cat, rec)
    if args.json:
        _emit_json(data)
        return 0
    recipes_out = data["recipes"]

    lines: list[str] = [f"{rec.id}  {rec.title}"]
    if rec.aliases:
        lines.append(f"aliases: {', '.join(rec.aliases)}")
    lines.append(f"class: {rec.cls}   cwe: {rec.cwe or '-'}   goal: {rec.goal}   severity: {rec.severity or '-'}")
    pc = rec.precondition
    lines.append(f"precondition: auth={pc.auth}  oob={pc.oob}")
    for n in pc.need:
        lines.append(f"  - need: {n}")
    for a in rec.affects:
        fixed = f"  fixed: {a.fixed}" if a.fixed else ""
        lines.append(f"affects: {a.product} [{a.ecosystem or '-'}]  versions: {a.versions}{fixed}")
    fp = rec.fingerprint
    if fp.headers:
        lines.append("fingerprint.headers: " + "; ".join(f"{k}={v or '(present)'}" for k, v in fp.headers.items()))
    if fp.body:
        lines.append("fingerprint.body: " + "; ".join(fp.body))
    for d_ in fp.deps:
        lines.append(f"fingerprint.dep: {d_.pkg} [{d_.ecosystem or '*'}] range: {d_.range}")
    lines.append("recipes:")
    for item in recipes_out:
        m = item["manifest"] or {}
        verified = bool((m.get("verified") or {}).get("lab"))
        lines.append(f"  - {item['name']}  [{'verified' if verified else 'UNVERIFIED'}]  {item['ref'].get('summary', '')}")
        lines.append(f"      dir: {item['path']}")
        if item.get("error"):
            lines.append(f"      ERROR: {item['error']}")
        elif m:
            vars_s = " ".join(v["name"] + ("*" if v.get("required") else "") for v in m.get("vars", [])) or "-"
            lines.append(
                f"      vars: {vars_s}   expected_regex: {m.get('expected_regex') or '-'}   timeout: {m.get('timeout')}s"
            )
            for v in m.get("vars", []):
                if v.get("desc"):
                    lines.append(f"        {v['name']}: {v['desc']}" + (f" (default {v['default']!r})" if v.get("default") is not None else ""))
        else:
            lines.append(f"      files: {', '.join(item['files']) or '(empty)'}")
    if rec.pocs:
        lines.append("pocs (上游收藏，已钉 commit；尚未整理成 recipe):")
        for p in rec.pocs:
            bits = []
            if p.verdict:
                bits.append(p.verdict)
            if p.stars is not None:
                bits.append(f"{p.stars}*")
            if p.license and p.license != "unknown":
                bits.append(p.license)
            head = f"  - {p.repo}" + (f" @ {p.commit[:12]}" if p.commit else "") + (f"  [{', '.join(bits)}]" if bits else "")
            lines.append(head)
            if p.entry:
                lines.append(f"      entry: {p.entry}")
            if p.local:
                lines.append(f"      local: {p.local}/  (真实 PoC 代码，随仓库离线可读)")
            if p.note:
                lines.append(f"      {p.note}")
    if rec.notes.strip():
        lines.append("notes:")
        lines += ["  " + ln for ln in rec.notes.strip().splitlines()]
    for item in recipes_out:
        if item.get("notes_md") and item["notes_md"].strip():
            lines.append(f"notes.md ({item['name']}):")
            lines += ["  " + ln for ln in item["notes_md"].strip().splitlines()]
    if rec.references:
        lines.append("references:")
        lines += [f"  - {u}" for u in rec.references]
    lines.append("next:")
    if recipes_out:
        rn = recipes_out[0]["name"]
        lines.append(f"  b2l run {rec.id} --recipe {rn} --target http://TARGET --dry")
    lines.append("  b2l fp <source-dir|url>")
    print("\n".join(lines))
    return 0


# --------------------------------------------------------------------------- fp
def cmd_fp(args) -> int:
    cat = Catalog.discover()
    target = args.target
    try:
        if target.startswith(("http://", "https://")):
            res = fingerprint_url(cat, target, timeout=args.timeout)
        else:
            p = Path(target)
            if not p.exists():
                return _fail(f"路径不存在: {p}")
            res = fingerprint_dir(cat, p)
    except Exception as exc:  # noqa: BLE001
        return _fail(f"指纹失败: {exc}")

    if args.json:
        _emit_json(res)
        return 0

    print(f"target: {res['target']}  ({res['kind']})")
    if res["kind"] == "dir":
        print(f"deps found: {len(res['deps'])}")
    else:
        for k, v in res.get("status_headers", {}).items():
            print(f"  {k}: {v}")
    cands = res["candidates"]
    if not cands:
        print("无候选命中。可尝试: b2l find <关键词|报错症状>，或为该漏洞补充 fingerprint 规则。")
        return 0
    print(f"candidates ({len(cands)}):")
    for c in cands:
        print(f"  [{c['score']}/{c['rules']} rules, conf {c['confidence']}] {c['id']}  {c['title']}")
        for m in c["matched"]:
            print(f"      · {m}")
    print("next: b2l show <id> → 核对 precondition → b2l run <id> --recipe <name> --target <T> --dry")
    return 0


# --------------------------------------------------------------------------- run
def cmd_run(args) -> int:
    cat = Catalog.discover()
    rec = cat.get(args.cve)
    if rec is None:
        return _fail(f"catalog 中没有 {args.cve}")
    overrides: dict[str, str] = {}
    for item in args.var or []:
        if "=" not in item:
            return _fail(f"--var 需要 KEY=VALUE 形式: {item}")
        k, v = item.split("=", 1)
        overrides[k.strip()] = v

    plan = build_plan(cat, rec, args.recipe, args.target, overrides)
    if args.dry:
        plan["dry_run"] = True
        if args.json:
            _emit_json(plan)
        else:
            print(f"[dry-run] {plan['cve']} / {plan['recipe']}  goal={plan['goal']}  noise={plan['noise']}  verified_lab={plan['verified_lab']}")
            print(f"  dir : {plan['dir']}")
            print(f"  argv: {' '.join(plan['argv'])}")
            for k, v in plan["env"].items():
                print(f"  env : {k}={v}")
            print("  未执行；去掉 --dry 才会真正运行。")
        return 0

    result = execute(cat, plan)
    if args.json:
        _emit_json(result)
    else:
        if result["stdout"].strip():
            print("--- stdout ---")
            print(result["stdout"].rstrip())
        if result["stderr"].strip():
            print("--- stderr ---")
            print(result["stderr"].rstrip())
        verdict = "SUCCESS" if result["success"] else "FAILED"
        print(f"\n[{verdict}] {result['cve']}/{result['recipe']} rc={result['returncode']} {result['duration_s']}s  log={result['log_file']}")
        if not result["success"]:
            print(f"next: b2l find --response {result['log_file']}    # 带着真实响应回查")
    return 0 if result["success"] else 2


# --------------------------------------------------------------------------- lab
def cmd_lab(args) -> int:
    cat = Catalog.discover()
    rec = cat.get(args.cve)
    if rec is None:
        return _fail(f"catalog 中没有 {args.cve}")
    res = compose(cat, rec, args.action, args.recipe)
    if res["stdout"].strip():
        print(res["stdout"].rstrip())
    if res["stderr"].strip():
        print(res["stderr"].rstrip(), file=sys.stderr)
    if res["returncode"] != 0:
        return _fail(f"docker compose {args.action} 失败 (rc={res['returncode']})", code=res["returncode"])
    return 0


# --------------------------------------------------------------------------- index
def cmd_index(args) -> int:
    cat = Catalog.discover()
    if args.action == "build":
        cfg = EmbedConfig.from_env() if args.embed else None
        fn = (lambda texts: embed_texts(cfg, texts)) if cfg else None  # noqa: E731
        res = build_index(cat, embed_fn=fn)
        res["embed"] = bool(fn)
        res["embed_model"] = cfg.model if cfg else None
        if args.json:
            _emit_json(res)
        else:
            extra = f"  +{res['vectors']} vectors dim={res['dim']} via {cfg.model}" if fn else "  (lexical only)"
            print(f"indexed {res['docs']} docs → {res['db']}{extra}")
        return 0

    db = cat.index_dir / "b2l.sqlite"
    meta = _read_meta(db)
    info = {
        "db": str(db),
        "exists": db.exists(),
        "size_kb": round(db.stat().st_size / 1024, 1) if db.exists() else 0.0,
        "docs": int(meta.get("count", 0)),
        "vectors": int(meta.get("vector_count", 0)),
        "vector_dim": int(meta.get("vector_dim", 0)),
        "built_at": meta.get("built_at"),
        "stale": (not db.exists()) or meta.get("signature") != catalog_signature(cat),
        "embed_configured": EmbedConfig.from_env() is not None,
    }
    if args.json:
        _emit_json(info)
    else:
        for k, v in info.items():
            print(f"{k}: {v}")
    return 0


# --------------------------------------------------------------------------- validate
def cmd_validate(args) -> int:
    cat = Catalog.discover()
    errors, warnings = cat.validate()
    if args.json:
        _emit_json({"errors": errors, "warnings": warnings, "ok": not errors})
        return 1 if errors else 0
    for e in errors:
        print(f"[ERROR] {e}")
    for w in warnings:
        print(f"[WARN ] {w}")
    print(f"validate: {len(errors)} error(s), {len(warnings)} warning(s)")
    return 1 if errors else 0


# --------------------------------------------------------------------------- new
def cmd_new(args) -> int:
    cat = Catalog.discover()
    tags = [t.strip() for t in (args.tags or "").split(",") if t.strip()]
    created = new_vuln(
        cat,
        args.id,
        cls=args.cls,
        goal=args.goal,
        title=args.title,
        cwe=args.cwe,
        tags=tags,
        recipes=args.recipe or [],
    )
    if args.json:
        _emit_json({"created": [str(p) for p in created]})
    else:
        for p in created:
            print(f"created {p.relative_to(cat.root)}")
        print("next: 填好记录/recipe → b2l validate → 下次 b2l find 会自动重建索引")
    return 0


# --------------------------------------------------------------------------- tui
def cmd_tui(args) -> int:
    cat = Catalog.discover()
    query = " ".join(args.query).strip()
    fzf = shutil.which("fzf")
    if not fzf:
        print("[b2l] 未找到 fzf（brew install fzf）。先给你普通列表：", file=sys.stderr)
        return cmd_find(argparse.Namespace(query=args.query, cls=None, goal=None, tag=None, auth=None, no_auth=False, no_oob=False, oob=None, response=None, top=20, lexical=True, json=False))
    res = search(cat, query, limit=200)
    if not res["results"]:
        print("无结果")
        return 0
    rows = "\n".join(f"{r['id']}\t{r['goal']}\t{r['title']}" for r in res["results"])
    preview = f'"{sys.executable}" -m bits2lib show {{1}}'
    proc = subprocess.run(
        [fzf, "--delimiter=\t", "--with-nth=1,3", f"--preview={preview}", "--preview-window=right:62%:wrap", "--height=90%"],
        input=rows,
        text=True,
        capture_output=True,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return 0
    vid = proc.stdout.split("\t")[0].strip()
    return cmd_show(argparse.Namespace(id=vid, json=False))


# --------------------------------------------------------------------------- web
def cmd_web(args) -> int:
    cat = Catalog.discover()
    from .web import serve

    return serve(cat, host=args.host, port=args.port, open_browser=not args.no_open)


# --------------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="b2l", description="BITs2Lib — CTF n-day 知识库与可执行 recipe 库（人机共用，离线可用）")
    p.add_argument("--version", action="version", version=f"b2l {__version__}")
    sub = p.add_subparsers(dest="command")

    pf = sub.add_parser("find", help="混合检索漏洞记录")
    pf.add_argument("query", nargs="*", help="CVE 号 / 别名 / 技术栈词 / 报错症状 / 中文描述")
    pf.add_argument("--cls", help="漏洞类过滤，如 rce（前缀匹配 rce/deserialization）")
    pf.add_argument("--goal", help="rce | file_read | auth_bypass | ssrf | leak ...")
    pf.add_argument("--tag", help="标签过滤，如 php、nextjs、反序列化")
    pf.add_argument("--auth", choices=["none", "user", "admin"], help="前置认证要求")
    pf.add_argument("--no-auth", action="store_true", help="等价于 --auth none")
    pf.add_argument("--oob", choices=["none", "dns", "http", "any"], help="外带要求")
    pf.add_argument("--no-oob", action="store_true", help="等价于 --oob none")
    pf.add_argument("--response", metavar="FILE", help="把 HTTP 响应/报错文本（或 runs/*.json）当作症状来查")
    pf.add_argument("-n", "--top", type=int, default=10, help="返回条数（默认 10）")
    pf.add_argument("--lexical", action="store_true", help="禁用向量，仅词法检索")
    pf.add_argument("--json", action="store_true", help="输出纯 JSON")
    pf.set_defaults(func=cmd_find)

    ps = sub.add_parser("show", help="查看一条漏洞记录：前置条件、指纹、recipe、踩坑")
    ps.add_argument("id", help="CVE 编号或别名")
    ps.add_argument("--json", action="store_true")
    ps.set_defaults(func=cmd_show)

    pfp = sub.add_parser("fp", help="对源码目录或在线 URL 做指纹 → 候选 CVE 排序")
    pfp.add_argument("target", help="源码目录，或 http(s):// 目标")
    pfp.add_argument("--timeout", type=float, default=10.0)
    pfp.add_argument("--json", action="store_true")
    pfp.set_defaults(func=cmd_fp)

    pr = sub.add_parser("run", help="执行 recipe（先 --dry 看计划）")
    pr.add_argument("cve", help="CVE 编号或别名")
    pr.add_argument("-r", "--recipe", help="recipe 名（多个 recipe 时必填）")
    pr.add_argument("-t", "--target", help="目标，写入 B2L_TARGET 与 TARGET 变量")
    pr.add_argument("-v", "--var", action="append", metavar="KEY=VALUE", help="覆盖/补充 recipe 变量（可多次）")
    pr.add_argument("--dry", action="store_true", help="只打印将执行的命令与环境变量，不发请求")
    pr.add_argument("--json", action="store_true")
    pr.set_defaults(func=cmd_run)

    pl = sub.add_parser("lab", help="本地靶场：起/停/看 compose")
    pl.add_argument("action", choices=["up", "down", "ps", "logs"])
    pl.add_argument("cve")
    pl.add_argument("-r", "--recipe")
    pl.set_defaults(func=cmd_lab)

    pi = sub.add_parser("index", help="构建/查看本地索引")
    pi.add_argument("action", choices=["build", "stats"])
    pi.add_argument("--embed", action="store_true", help="同时构建向量（需 B2L_EMBED_BASE_URL）")
    pi.add_argument("--json", action="store_true")
    pi.set_defaults(func=cmd_index)

    pv = sub.add_parser("validate", help="校验 catalog 与 recipe 完整性")
    pv.add_argument("--json", action="store_true")
    pv.set_defaults(func=cmd_validate)

    pn = sub.add_parser("new", help="为赛中新漏洞/新变体建骨架")
    pn.add_argument("id", help="形如 CVE-2026-12345")
    pn.add_argument("--class", "--cls", dest="cls", required=True, help="如 rce/deserialization")
    pn.add_argument("--goal", default="rce")
    pn.add_argument("--title")
    pn.add_argument("--cwe", default="")
    pn.add_argument("--tags", default="", help="逗号分隔")
    pn.add_argument("-r", "--recipe", action="append", help="同时创建 recipe 骨架（可多次）")
    pn.add_argument("--json", action="store_true")
    pn.set_defaults(func=cmd_new)

    pw = sub.add_parser("web", help="启动本地 Web UI（给人类查索引、看详情、复制命令、做指纹匹配）")
    pw.add_argument("--host", default="127.0.0.1", help="监听地址（默认仅本机）")
    pw.add_argument("--port", type=int, default=8787)
    pw.add_argument("--no-open", action="store_true", help="不自动打开浏览器")
    pw.set_defaults(func=cmd_web)

    pt = sub.add_parser("tui", help="人类用：fzf 模糊搜 + 右侧预览")
    pt.add_argument("query", nargs="*")
    pt.set_defaults(func=cmd_tui)

    add_ingest_parser(sub)

    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass

    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    try:
        return int(args.func(args) or 0)
    except (CatalogError, RunError, NewError, IngestError) as exc:
        return _fail(str(exc))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
