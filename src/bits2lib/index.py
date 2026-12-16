"""本地索引：SQLite FTS5（BM25 + CJK bigram）+ 可选向量（RRF 融合）。

索引是纯生成物，存放在 <root>/index/b2l.sqlite，不入库；
catalog 任一 yml 变化后首次检索会自动重建。
"""

from __future__ import annotations

import array
import hashlib
import json
import re
import sqlite3
import time
from pathlib import Path
from typing import Callable

from .catalog import Catalog
from .models import VulnRecord

CJK_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]+")
RRF_K = 60

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS docs(id TEXT PRIMARY KEY, meta TEXT NOT NULL);
CREATE VIRTUAL TABLE IF NOT EXISTS docs_fts USING fts5(id UNINDEXED, content, tokenize='unicode61 remove_diacritics 2');
CREATE TABLE IF NOT EXISTS vectors(id TEXT PRIMARY KEY, dim INTEGER NOT NULL, vec BLOB NOT NULL);
"""


def cjk_expand(text: str) -> str:
    """把连续 CJK 串展开为重叠 bigram（空格分隔），让 FTS5 能命中中文子串。"""

    def repl(m: re.Match[str]) -> str:
        run = m.group(0)
        if len(run) == 1:
            return f" {run} "
        return " " + " ".join(run[i : i + 2] for i in range(len(run) - 1)) + " "

    return CJK_RE.sub(repl, text)


def doc_text(rec: VulnRecord) -> str:
    parts = [
        rec.id,
        " ".join(rec.aliases),
        rec.title,
        rec.cls,
        rec.goal,
        " ".join(rec.tags),
        " ".join(a.product for a in rec.affects),
        " ".join(rec.precondition.need),
        " ".join(f"{ref.dir_name} {ref.summary}" for ref in rec.recipes),
        " ".join(f"{p.repo} {p.entry or ''} {p.note}" for p in rec.pocs),
        rec.notes[:4000],
    ]
    return "\n".join(p for p in parts if p)


def catalog_signature(cat: Catalog) -> str:
    h = hashlib.sha1()
    files: list[Path] = []
    if cat.vulns_dir.is_dir():
        files += [p for p in cat.vulns_dir.rglob("*") if p.is_file() and p.suffix.lower() in (".yml", ".yaml")]
    if cat.recipes_dir.is_dir():
        files += [p for p in cat.recipes_dir.rglob("recipe.yaml") if p.is_file()]
    for f in sorted(files):
        st = f.stat()
        h.update(f"{f.relative_to(cat.root)}|{st.st_mtime_ns}|{st.st_size}\n".encode())
    return h.hexdigest()


def build_index(
    cat: Catalog,
    db_path: str | Path | None = None,
    embed_fn: Callable[[list[str]], list[list[float]]] | None = None,
) -> dict:
    db_path = Path(db_path) if db_path else cat.index_dir / "b2l.sqlite"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    recs = cat.records()
    con = sqlite3.connect(db_path)
    try:
        con.executescript(_SCHEMA)
        vectors = 0
        dim = 0
        if embed_fn is not None and recs:
            vecs = embed_fn([doc_text(r) for r in recs])
            for r, v in zip(recs, vecs):
                dim = len(v)
                con.execute("INSERT INTO vectors(id, dim, vec) VALUES (?,?,?)", (r.id, dim, array.array("f", v).tobytes()))
                vectors += 1
        for r in recs:
            verified: dict[str, bool] = {}
            for ref in r.recipes:
                rdir = cat.recipe_dir(r, ref)
                ok = False
                try:
                    if (rdir / "recipe.yaml").is_file():
                        ok = bool(cat.load_recipe(rdir).verified.lab)
                except Exception:  # noqa: BLE001
                    ok = False
                verified[ref.dir_name] = ok
            meta = {
                "title": r.title,
                "cls": r.cls,
                "goal": r.goal,
                "auth": r.precondition.auth,
                "oob": r.precondition.oob,
                "tags": r.tags,
                "aliases": r.aliases,
                "recipes": [ref.dir_name for ref in r.recipes],
                "verified": verified,
                "poc_count": len(r.pocs),
            }
            con.execute("INSERT OR REPLACE INTO docs(id, meta) VALUES (?,?)", (r.id, json.dumps(meta, ensure_ascii=False)))
            text = doc_text(r)
            con.execute("INSERT INTO docs_fts(id, content) VALUES (?,?)", (r.id, text + "\n" + cjk_expand(text)))
        con.executemany(
            "INSERT OR REPLACE INTO meta(key, value) VALUES (?,?)",
            [
                ("signature", catalog_signature(cat)),
                ("built_at", time.strftime("%Y-%m-%dT%H:%M:%S")),
                ("count", str(len(recs))),
                ("vector_count", str(vectors)),
                ("vector_dim", str(dim)),
            ],
        )
        con.commit()
    finally:
        con.close()
    return {"db": str(db_path), "docs": len(recs), "vectors": vectors, "dim": dim}


def _read_meta(db: Path) -> dict[str, str]:
    if not db.exists():
        return {}
    try:
        con = sqlite3.connect(db)
        rows = con.execute("SELECT key, value FROM meta").fetchall()
        con.close()
        return {k: v for k, v in rows}
    except sqlite3.Error:
        return {}


def ensure_index(
    cat: Catalog,
    embed_fn: Callable[[list[str]], list[list[float]]] | None = None,
) -> tuple[Path, bool]:
    db = cat.index_dir / "b2l.sqlite"
    meta = _read_meta(db)
    if meta.get("signature") == catalog_signature(cat) and db.exists():
        return db, False
    build_index(cat, db, embed_fn=embed_fn)
    return db, True


def _fts_query(query: str) -> str:
    q = cjk_expand(query)
    tokens = [t.replace('"', " ").strip() for t in re.split(r"\s+", q)]
    tokens = [t for t in tokens if t]
    return " OR ".join(f'"{t}"' for t in tokens)


def _meta_pass(meta: dict, cls: str | None, goal: str | None, tag: str | None, auth: str | None, oob: str | None) -> bool:
    if cls:
        c = str(meta.get("cls", "")).lower()
        x = cls.lower()
        if not (c == x or c.startswith(x + "/") or x in c.split("/")):
            return False
    if goal and str(meta.get("goal", "")).lower() != goal.lower():
        return False
    if tag and tag.lower() not in [t.lower() for t in meta.get("tags", [])]:
        return False
    if auth and meta.get("auth") != auth:
        return False
    if oob and meta.get("oob") != oob:
        return False
    return True


def _parse_blob(blob: bytes) -> array.array:
    arr = array.array("f")
    arr.frombytes(blob)
    return arr


def search(
    cat: Catalog,
    query: str = "",
    *,
    cls: str | None = None,
    goal: str | None = None,
    tag: str | None = None,
    auth: str | None = None,
    oob: str | None = None,
    limit: int = 10,
    qvec: list[float] | None = None,
    embed_fn: Callable[[list[str]], list[list[float]]] | None = None,
) -> dict:
    db, rebuilt = ensure_index(cat, embed_fn=embed_fn)
    con = sqlite3.connect(db)
    con.row_factory = sqlite3.Row
    try:
        docs = {r["id"]: json.loads(r["meta"]) for r in con.execute("SELECT id, meta FROM docs")}
        q = (query or "").strip()
        fts_ranked: list[str] = []
        if q:
            match = _fts_query(q)
            if match:
                try:
                    rows = con.execute(
                        "SELECT id, bm25(docs_fts) AS s FROM docs_fts WHERE docs_fts MATCH ? ORDER BY s LIMIT ?",
                        (match, max(limit * 8, 100)),
                    ).fetchall()
                    fts_ranked = [r["id"] for r in rows]
                except sqlite3.OperationalError:
                    fts_ranked = []
        else:
            fts_ranked = sorted(docs)

        vec_scores: dict[str, float] = {}
        if qvec:
            for row in con.execute("SELECT id, dim, vec FROM vectors"):
                if row["dim"] != len(qvec):
                    continue
                arr = _parse_blob(row["vec"])
                vec_scores[row["id"]] = sum(a * b for a, b in zip(qvec, arr))
    finally:
        con.close()

    fts_rank = {doc_id: i + 1 for i, doc_id in enumerate(fts_ranked)}
    vec_rank: dict[str, int] = {}
    if vec_scores:
        vec_rank = {doc_id: i + 1 for i, doc_id in enumerate(sorted(vec_scores, key=lambda k: -vec_scores[k]))}

    candidates = set(fts_rank) | set(vec_rank)
    scored: list[tuple[float, str]] = []
    for doc_id in candidates:
        if doc_id not in docs:
            continue
        meta = docs[doc_id]
        if not _meta_pass(meta, cls, goal, tag, auth, oob):
            continue
        score = 0.0
        if doc_id in fts_rank:
            score += 1.0 / (RRF_K + fts_rank[doc_id])
        if doc_id in vec_rank:
            score += 1.0 / (RRF_K + vec_rank[doc_id])
        scored.append((score, doc_id))
    scored.sort(key=lambda x: (-x[0], x[1]))

    results = []
    for score, doc_id in scored[:limit]:
        meta = docs[doc_id]
        matched = []
        if doc_id in fts_rank:
            matched.append("fts")
        if doc_id in vec_rank:
            matched.append("vec")
        results.append(
            {
                "id": doc_id,
                "title": meta.get("title", ""),
                "score": round(score, 5),
                "cls": meta.get("cls", ""),
                "goal": meta.get("goal", ""),
                "auth": meta.get("auth", "none"),
                "oob": meta.get("oob", "none"),
                "tags": meta.get("tags", []),
                "recipes": meta.get("recipes", []),
                "verified": meta.get("verified", {}),
                "poc_count": meta.get("poc_count", 0),
                "matched": matched,
            }
        )
    return {
        "query": q,
        "rebuilt": rebuilt,
        "vector": bool(vec_scores),
        "count": len(results),
        "results": results,
    }
