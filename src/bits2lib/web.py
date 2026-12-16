"""b2l web：本地 Web UI（stdlib http.server，零新增依赖，离线可用）。

启动后浏览器打开 http://127.0.0.1:8787/ 即可搜索索引、查看前置条件与可直接复制的 recipe 命令，
并支持把题目源码目录 / 在线 URL 丢进去做指纹匹配。只监听回环地址，数据全部来自本地 catalog。
"""

from __future__ import annotations

import json
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import __version__
from .catalog import Catalog
from .embed import EmbedConfig
from .fingerprint import fingerprint_dir, fingerprint_url
from .index import _read_meta
from .views import search_service, show_payload

_WEBUI = Path(__file__).resolve().parent / "webui.html"


class _Handler(BaseHTTPRequestHandler):
    server_version = "b2l-web"
    protocol_version = "HTTP/1.1"
    catalog: Catalog  # 由 make_server 注入

    def log_message(self, fmt: str, *args) -> None:  # 安静点，别刷终端
        return

    # ---------- helpers ----------
    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, obj, code: int = 200) -> None:
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    # ---------- routes ----------
    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        route = parsed.path
        qs = {k: v[-1] for k, v in parse_qs(parsed.query, keep_blank_values=True).items()}
        cat = self.catalog
        try:
            if route in ("/", "/index.html"):
                self._send(200, _WEBUI.read_bytes(), "text/html; charset=utf-8")
            elif route == "/favicon.ico":
                self._send(204, b"", "image/x-icon")
            elif route == "/api/meta":
                meta = _read_meta(cat.index_dir / "b2l.sqlite")
                self._json(
                    {
                        "version": __version__,
                        "records": len(cat.records()),
                        "vectors": int(meta.get("vector_count", 0)),
                        "embed_configured": EmbedConfig.from_env() is not None,
                    }
                )
            elif route == "/api/search":
                limit = max(1, min(100, int(qs.get("limit") or 30)))
                res = search_service(
                    cat,
                    qs.get("q", ""),
                    cls=qs.get("cls") or None,
                    goal=qs.get("goal") or None,
                    tag=qs.get("tag") or None,
                    auth=qs.get("auth") or None,
                    oob=qs.get("oob") or None,
                    limit=limit,
                    lexical=qs.get("lexical") == "1",
                )
                self._json(res)
            elif route == "/api/show":
                rec = cat.get(qs.get("id", ""))
                if rec is None:
                    self._json({"error": f"未找到 {qs.get('id', '')}"}, 404)
                else:
                    self._json(show_payload(cat, rec))
            elif route == "/api/fp":
                target = (qs.get("target") or "").strip()
                if not target:
                    self._json({"error": "缺少 target"}, 400)
                elif target.startswith(("http://", "https://")):
                    self._json(fingerprint_url(cat, target, timeout=8.0))
                else:
                    p = Path(target).expanduser()
                    if not p.is_absolute():
                        p = cat.root / p
                    if not p.exists():
                        self._json({"error": f"路径不存在: {p}"}, 400)
                    else:
                        self._json(fingerprint_dir(cat, p.resolve()))
            else:
                self._json({"error": "not found"}, 404)
        except ValueError as exc:
            self._json({"error": f"参数错误: {exc}"}, 400)
        except Exception as exc:  # noqa: BLE001
            self._json({"error": f"{type(exc).__name__}: {exc}"}, 500)


def make_server(cat: Catalog, host: str = "127.0.0.1", port: int = 8787) -> ThreadingHTTPServer:
    handler = type("B2LWebHandler", (_Handler,), {"catalog": cat})
    return ThreadingHTTPServer((host, port), handler)


def serve(cat: Catalog, host: str = "127.0.0.1", port: int = 8787, open_browser: bool = True) -> int:
    try:
        httpd = make_server(cat, host, port)
    except OSError as exc:
        print(f"[b2l web] 无法监听 {host}:{port} — {exc}")
        return 2
    actual_port = httpd.server_address[1]
    url = f"http://{host}:{actual_port}/"
    print(f"[b2l web] {url}    Ctrl+C 退出    数据目录: {cat.root}")
    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[b2l web] stopped")
    finally:
        httpd.server_close()
    return 0
