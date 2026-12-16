"""CLI 与 Web UI 共用的查询 / 详情视图逻辑。"""

from __future__ import annotations

from typing import Callable

from .catalog import Catalog
from .embed import EmbedConfig, embed_texts
from .index import search
from .models import VulnRecord


def search_service(
    cat: Catalog,
    query: str = "",
    *,
    cls: str | None = None,
    goal: str | None = None,
    tag: str | None = None,
    auth: str | None = None,
    oob: str | None = None,
    limit: int = 10,
    lexical: bool = False,
    on_warn: Callable[[str], None] | None = None,
) -> dict:
    """带环境 embedding 配置的检索：服务不可达时自动降级为词法。"""
    cfg = None if lexical else EmbedConfig.from_env()
    embed_fn = None
    qvec = None
    if cfg is not None:
        embed_fn = lambda texts: embed_texts(cfg, texts)  # noqa: E731
        if query:
            try:
                qvec = embed_texts(cfg, [query])[0]
            except Exception as exc:  # noqa: BLE001
                if on_warn:
                    on_warn(f"[b2l] embedding 服务不可用，降级为 lexical: {exc}")
    return search(
        cat,
        query,
        cls=cls,
        goal=goal,
        tag=tag,
        auth=auth,
        oob=oob,
        limit=limit,
        qvec=qvec,
        embed_fn=embed_fn,
    )


def show_payload(cat: Catalog, rec: VulnRecord) -> dict:
    """一条记录的完整详情：记录本体 + 每条 recipe 的 manifest / notes.md / 文件列表。"""
    recipes_out = []
    for ref in rec.recipes:
        d = cat.recipe_dir(rec, ref)
        item: dict = {
            "ref": ref.model_dump(),
            "name": ref.dir_name,
            "path": str(d),
            "exists": d.is_dir(),
            "manifest": None,
            "notes_md": None,
            "files": [],
        }
        if d.is_dir():
            item["files"] = sorted(p.name for p in d.iterdir())
            if (d / "recipe.yaml").is_file():
                try:
                    item["manifest"] = cat.load_recipe(d).model_dump()
                except Exception as exc:  # noqa: BLE001
                    item["error"] = str(exc)
            if (d / "notes.md").is_file():
                item["notes_md"] = (d / "notes.md").read_text(encoding="utf-8")
        recipes_out.append(item)
    return {"vuln": rec.model_dump(by_alias=True), "recipes": recipes_out}
