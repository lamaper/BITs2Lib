import json

from bits2lib.catalog import Catalog
from bits2lib.fingerprint import fingerprint_dir, scan_directory


def test_scan_package_json_and_lock(tmp_path):
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"next": "^15.1.0", "react": "^19.0.0"}}), encoding="utf-8"
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "chal"},
                    "node_modules/next": {"version": "15.1.2"},
                    "node_modules/next/node_modules/ws": {"version": "8.0.0"},
                },
            }
        ),
        encoding="utf-8",
    )
    deps = {(d.ecosystem, d.pkg): d.version for d in scan_directory(tmp_path)}
    assert deps[("npm", "next")] == "15.1.2"  # lockfile 覆盖 manifest
    assert ("npm", "ws") not in deps  # 嵌套依赖不取
    assert deps[("npm", "react")] == "19.0.0"


def test_scan_composer_and_python(tmp_path):
    (tmp_path / "composer.json").write_text(
        json.dumps({"require": {"php": ">=8.1", "laravel/framework": "^10.0"}}), encoding="utf-8"
    )
    (tmp_path / "composer.lock").write_text(
        json.dumps({"packages": [{"name": "laravel/framework", "version": "v10.48.1"}]}), encoding="utf-8"
    )
    (tmp_path / "requirements.txt").write_text("flask==3.0.2\nrequests>=2.31\n", encoding="utf-8")
    (tmp_path / "go.mod").write_text("module chal\n\nrequire github.com/gin-gonic/gin v1.9.1\n", encoding="utf-8")
    deps = {(d.ecosystem, d.pkg): d.version for d in scan_directory(tmp_path)}
    assert deps[("composer", "laravel/framework")] == "10.48.1"
    assert ("composer", "php") not in deps
    assert deps[("pypi", "flask")] == "3.0.2"
    assert deps[("pypi", "requests")] == "2.31"
    assert deps[("golang", "github.com/gin-gonic/gin")] == "1.9.1"


def test_fingerprint_dir_react2shell(catalog: Catalog, tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"next": "15.1.0"}}), encoding="utf-8")
    res = fingerprint_dir(catalog, tmp_path)
    cands = {c["id"]: c for c in res["candidates"]}
    # next@15.1.0 同时落在 react2shell 与 middleware 绕过两个区间里，两条都是真阳性
    assert {"CVE-2025-55182", "CVE-2025-29927"} <= set(cands)
    top = cands["CVE-2025-55182"]
    assert top["score"] == 1 and top["rules"] == 4 and top["confidence"] == 0.25
    assert any("next@15.1.0" in m for m in top["matched"])
    # 命中规则数相同时，confidence 高的排在前面（29927 只有 1 条 next 规则）
    assert res["candidates"][0]["id"] == "CVE-2025-29927"


def test_fingerprint_dir_excludes_patched(catalog: Catalog, tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"next": "15.2.6"}}), encoding="utf-8")
    res = fingerprint_dir(catalog, tmp_path)
    ids = [c["id"] for c in res["candidates"]]
    assert "CVE-2025-55182" not in ids  # 15.2.6 已修复 react2shell
    assert "CVE-2025-29927" not in ids  # 15.2.6 也已修复 middleware 绕过


def test_fingerprint_both_next_bugs_range(catalog: Catalog, tmp_path):
    # 15.2.0：同时落在两个漏洞区间
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"next": "15.2.0"}}), encoding="utf-8")
    ids = {c["id"] for c in fingerprint_dir(catalog, tmp_path)["candidates"]}
    assert {"CVE-2025-55182", "CVE-2025-29927"} <= ids
