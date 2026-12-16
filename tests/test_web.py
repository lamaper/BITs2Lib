import json
import threading
import urllib.error
import urllib.request
from urllib.parse import quote

import pytest

from bits2lib.web import make_server


@pytest.fixture()
def web_base(catalog):
    httpd = make_server(catalog, "127.0.0.1", 0)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def _get(url: str):
    with urllib.request.urlopen(url, timeout=30) as resp:
        return resp.status, resp.headers.get("Content-Type", ""), resp.read().decode("utf-8")


def test_index_html(web_base):
    code, ctype, body = _get(web_base + "/")
    assert code == 200 and "text/html" in ctype
    assert "BITs2Lib" in body and "/api/search" in body


def test_api_meta(web_base):
    data = json.loads(_get(web_base + "/api/meta")[2])
    assert data["records"] >= 3
    assert "embed_configured" in data and "vectors" in data


def test_api_search(web_base):
    data = json.loads(_get(web_base + "/api/search?q=react2shell")[2])
    top = data["results"][0]
    assert top["id"] == "CVE-2025-55182"
    assert top["verified"] == {"rsc-rce": False}


def test_api_search_filters(web_base):
    data = json.loads(_get(web_base + "/api/search?goal=auth_bypass")[2])
    ids = [r["id"] for r in data["results"]]
    assert "CVE-2025-29927" in ids and {"CVE-2026-41940", "CVE-2026-33032"} <= set(ids)
    assert all(r["goal"] == "auth_bypass" for r in data["results"])
    data = json.loads(_get(web_base + "/api/search?auth=none&oob=none&cls=rce&limit=100")[2])
    assert len(data["results"]) == 100
    assert all("rce" in r["cls"].split("/") and r["auth"] == "none" for r in data["results"])
    # 用搜索词精准定位：react 相关 rce 里仍有我们的记录
    data = json.loads(_get(web_base + "/api/search?q=react2shell&cls=rce")[2])
    assert data["results"][0]["id"] == "CVE-2025-55182"


def test_api_search_chinese(web_base):
    data = json.loads(_get(web_base + "/api/search?q=" + quote("内存破坏"))[2])
    assert "CVE-2026-109618" in [r["id"] for r in data["results"]]


def test_api_show(web_base):
    code, _, body = _get(web_base + "/api/show?id=React2Shell")
    data = json.loads(body)
    assert code == 200
    assert data["vuln"]["id"] == "CVE-2025-55182"
    assert data["recipes"][0]["manifest"]["name"] == "rsc-rce"
    assert data["recipes"][0]["notes_md"]


def test_api_show_404(web_base):
    with pytest.raises(urllib.error.HTTPError) as exc:
        _get(web_base + "/api/show?id=CVE-2000-0000")
    assert exc.value.code == 404


def test_api_fp_dir(web_base, tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"next": "15.1.0"}}), encoding="utf-8")
    data = json.loads(_get(web_base + "/api/fp?target=" + quote(str(tmp_path)))[2])
    ids = [c["id"] for c in data["candidates"]]
    assert ids[0] == "CVE-2025-29927" and "CVE-2025-55182" in ids


def test_api_fp_missing_path(web_base):
    with pytest.raises(urllib.error.HTTPError) as exc:
        _get(web_base + "/api/fp?target=" + quote("/definitely/not/exists/xyz"))
    assert exc.value.code == 400


def test_unknown_route(web_base):
    with pytest.raises(urllib.error.HTTPError) as exc:
        _get(web_base + "/nope")
    assert exc.value.code == 404
