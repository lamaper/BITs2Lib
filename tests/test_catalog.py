from bits2lib.catalog import Catalog


def test_seed_catalog_loads(catalog: Catalog):
    recs = catalog.records()
    ids = {r.id for r in recs}
    assert {"CVE-2025-55182", "CVE-2025-29927", "CVE-2026-109618"} <= ids
    assert catalog.problems == []


def test_alias_lookup(catalog: Catalog):
    rec = catalog.get("React2Shell")
    assert rec is not None and rec.id == "CVE-2025-55182"
    assert catalog.get("php2shell").id == "CVE-2026-109618"
    assert catalog.get("CVE-2099-0000") is None


def test_record_fields(catalog: Catalog):
    rec = catalog.get("CVE-2025-55182")
    assert rec.goal == "rce"
    assert rec.precondition.auth == "none"
    assert rec.precondition.oob == "none"
    assert rec.recipes and rec.recipes[0].dir_name == "rsc-rce"
    assert any(d.pkg == "next" for d in rec.fingerprint.deps)


def test_validate_has_no_errors(catalog: Catalog):
    errors, warnings = catalog.validate()
    assert errors == []
    # 种子 recipe 都是骨架，应产生"未通过 lab"与"缺 expected_regex"告警
    assert any("verified.lab=false" in w for w in warnings)


def test_recipe_manifest_loads(catalog: Catalog):
    rec = catalog.get("CVE-2025-55182")
    ref = rec.recipes[0]
    recipe = catalog.load_recipe(catalog.recipe_dir(rec, ref))
    assert recipe.name == "rsc-rce"
    assert recipe.entry == "exploit.py"
    assert recipe.probe == "probe.py"
    assert any(v.name == "TARGET" and v.required for v in recipe.vars)
