"""ingest/sources.yaml 与 ingest/lock.json 的读写。

lock.json 入库（记录钉死的 commit / 许可 / star），upstream/ 本身不入库。
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path

import yaml

from ..catalog import Catalog


@dataclass
class Source:
    id: str
    kind: str = ""
    url: str | None = None
    purpose: str = ""
    status: str = "planned"


def load_sources(cat: Catalog) -> list[Source]:
    path = cat.root / "ingest" / "sources.yaml"
    if not path.is_file():
        return []
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    out: list[Source] = []
    for item in data.get("sources", []) or []:
        if isinstance(item, dict) and item.get("id"):
            out.append(
                Source(
                    id=str(item["id"]),
                    kind=str(item.get("kind", "")),
                    url=item.get("url"),
                    purpose=str(item.get("purpose", "")),
                    status=str(item.get("status", "planned")),
                )
            )
    return out


def lock_path(cat: Catalog) -> Path:
    return cat.root / "ingest" / "lock.json"


def load_lock(cat: Catalog) -> dict:
    path = lock_path(cat)
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data.setdefault("version", 1)
                data.setdefault("sources", {})
                data.setdefault("pocs", {})
                return data
        except json.JSONDecodeError:
            pass
    return {"version": 1, "sources": {}, "pocs": {}}


def save_lock(cat: Catalog, lock: dict) -> None:
    path = lock_path(cat)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(lock, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")
