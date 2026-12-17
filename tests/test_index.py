from bits2lib.catalog import Catalog
from bits2lib.index import build_index, catalog_signature, ensure_index, search


def test_build_and_lexical_search(catalog: Catalog, tmp_path):
    stats = build_index(catalog, tmp_path / "idx.sqlite")
    assert stats["docs"] >= 3
    assert stats["vectors"] == 0

    # 用临时索引文件直接查询前先替换 catalog.index_dir 不可行；这里用仓库默认索引目录下的行为
    res = search(catalog, "react2shell")
    assert res["results"], "react2shell 应能命中"
    assert res["results"][0]["id"] == "CVE-2025-55182"


def test_chinese_symptom_search(catalog: Catalog):
    res = search(catalog, "反序列化", limit=500)
    ids = [r["id"] for r in res["results"]]
    assert "CVE-2025-55182" in ids

    res = search(catalog, "内存破坏", limit=500)
    ids = [r["id"] for r in res["results"]]
    assert "CVE-2026-109618" in ids


def test_filters(catalog: Catalog):
    res = search(catalog, "", cls="rce", auth="none", oob="none", limit=500)
    ids = {r["id"] for r in res["results"]}
    assert {"CVE-2025-55182", "CVE-2026-109618", "CVE-2026-109619"} <= ids
    assert all("rce" in r["cls"].split("/") and r["auth"] == "none" and r["oob"] == "none" for r in res["results"])

    res = search(catalog, "", goal="auth_bypass", limit=200)
    ids = [r["id"] for r in res["results"]]
    assert "CVE-2025-29927" in ids and {"CVE-2026-41940", "CVE-2026-33032"} <= set(ids)
    assert all(r["goal"] == "auth_bypass" for r in res["results"])

    res = search(catalog, "next", tag="nextjs", limit=50)
    ids = {r["id"] for r in res["results"]}
    assert "CVE-2025-29927" in ids and "CVE-2025-55182" in ids

    res = search(catalog, "next", cls="rce/deserialization", limit=50)
    assert [r["id"] for r in res["results"]] == ["CVE-2025-55182"]


def test_auto_rebuild_on_catalog_change(catalog: Catalog, tmp_path):
    # 新增一条记录 → signature 变化 → ensure_index 自动重建
    before = catalog_signature(catalog)
    extra = catalog.vulns_dir / "2026" / "CVE-2099-99999.yml"
    extra.write_text(
        "id: CVE-2099-99999\ntitle: 临时测试条目 zzz-unique-marker\nclass: rce/test\ngoal: rce\n",
        encoding="utf-8",
    )
    try:
        assert catalog_signature(catalog) != before
        _, rebuilt = ensure_index(catalog)
        assert rebuilt is True
        res = search(catalog, "zzz-unique-marker")
        assert res["results"] and res["results"][0]["id"] == "CVE-2099-99999"
    finally:
        extra.unlink()
        ensure_index(catalog)


def test_vector_rrf_fusion(catalog: Catalog, tmp_path):
    # 注入一个假的向量器：把 "CVE-2025-29927" 的向量设为与查询向量最接近
    recs = catalog.records()

    def fake_embed(texts: list[str]) -> list[list[float]]:
        out = []
        for t in texts:
            if "CVE-2025-29927" in t:
                out.append([1.0, 0.0])
            else:
                out.append([0.0, 1.0])
        return out

    stats = build_index(catalog, tmp_path / "vec.sqlite", embed_fn=fake_embed)
    assert stats["vectors"] == len(recs)
    assert stats["dim"] == 2

    # 直接验证 RRF：用仓库索引重建（带假向量器），查询 "php"（词法指向 php2shell）但查询向量指向 29927
    build_index(catalog, embed_fn=fake_embed)
    res = search(catalog, "php", qvec=[1.0, 0.0], limit=400)
    assert res["vector"] is True
    ids = [r["id"] for r in res["results"]]
    assert "CVE-2025-29927" in ids  # 向量通道召回了词法不命中的条目
    # 清掉假向量，恢复纯词法索引
    build_index(catalog)
