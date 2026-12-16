"""指纹引擎：对题目源码目录或在线目标给出候选 CVE 排序。

全部是确定性规则（记录里的 fingerprint.headers / body / deps），不依赖模型。
"""

from __future__ import annotations

import json
import re
import tomllib
import warnings
from dataclasses import dataclass
from pathlib import Path

from .catalog import Catalog
from .models import VulnRecord
from .rules import version_in_range


@dataclass(frozen=True)
class FoundDep:
    ecosystem: str
    pkg: str
    version: str


def _loose_version(raw: str) -> str | None:
    s = str(raw).strip()
    if not s:
        return None
    m = re.search(r"\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.\-]+)?", s)
    return m.group(0) if m else None


def scan_directory(path: str | Path) -> list[FoundDep]:
    """从常见依赖清单里提取 (ecosystem, pkg, version)。lockfile 优先于 manifest。"""
    path = Path(path)
    found: dict[tuple[str, str], FoundDep] = {}

    def add(eco: str, pkg: str | None, ver: object) -> None:
        if not pkg:
            return
        v = _loose_version(str(ver)) if ver is not None else None
        if not v:
            return
        found[(eco, pkg.strip().lower())] = FoundDep(eco, pkg.strip().lower(), v)

    # ---- npm: package.json 先，lock 覆盖 ----
    pj = path / "package.json"
    if pj.is_file():
        try:
            data = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
            for section in ("dependencies", "devDependencies", "optionalDependencies"):
                for name, ver in (data.get(section) or {}).items():
                    add("npm", name, ver)
        except (json.JSONDecodeError, OSError):
            pass
    pl = path / "package-lock.json"
    if pl.is_file():
        try:
            data = json.loads(pl.read_text(encoding="utf-8", errors="replace"))
            for key, meta in (data.get("packages") or {}).items():
                if not key.startswith("node_modules/") or not isinstance(meta, dict):
                    continue
                rest = key[len("node_modules/") :]
                if "/node_modules/" in rest:
                    continue
                add("npm", meta.get("name") or rest, meta.get("version"))

            def walk(deps: dict) -> None:
                for name, meta in (deps or {}).items():
                    if isinstance(meta, dict):
                        add("npm", name, meta.get("version"))
                        walk(meta.get("dependencies") or {})

            walk(data.get("dependencies") or {})
        except (json.JSONDecodeError, OSError, AttributeError):
            pass

    # ---- composer ----
    cj = path / "composer.json"
    if cj.is_file():
        try:
            data = json.loads(cj.read_text(encoding="utf-8", errors="replace"))
            for name, ver in (data.get("require") or {}).items():
                if name == "php" or name.startswith("ext-"):
                    continue
                add("composer", name, ver)
        except (json.JSONDecodeError, OSError):
            pass
    cl = path / "composer.lock"
    if cl.is_file():
        try:
            data = json.loads(cl.read_text(encoding="utf-8", errors="replace"))
            for section in ("packages", "packages-dev"):
                for pkg in data.get(section) or []:
                    if isinstance(pkg, dict):
                        add("composer", pkg.get("name"), pkg.get("version"))
        except (json.JSONDecodeError, OSError):
            pass

    # ---- python ----
    req = path / "requirements.txt"
    if req.is_file():
        for line in req.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith(("#", "-", "git+", "http")):
                continue
            m = re.match(r"^([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*(?:===|==|>=|~=)?\s*([0-9][^\s;#]*)", line)
            if m:
                add("pypi", m.group(1), m.group(3))
    pp = path / "pyproject.toml"
    if pp.is_file():
        try:
            data = tomllib.loads(pp.read_text(encoding="utf-8", errors="replace"))
            for dep in (data.get("project") or {}).get("dependencies") or []:
                m = re.match(r"^\s*([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*(.*)$", str(dep))
                if m:
                    add("pypi", m.group(1), m.group(3))
            poetry = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
            for name, spec in poetry.items():
                if name.lower() == "python":
                    continue
                add("pypi", name, spec if isinstance(spec, str) else (spec or {}).get("version"))
        except (tomllib.TOMLDecodeError, OSError, TypeError):
            pass

    # ---- maven ----
    pom = path / "pom.xml"
    if pom.is_file():
        text = pom.read_text(encoding="utf-8", errors="replace")
        for block in re.findall(r"<dependency>(.*?)</dependency>", text, flags=re.S):
            art = re.search(r"<artifactId>\s*([^<\s]+)\s*</artifactId>", block)
            ver = re.search(r"<version>\s*([^<\s]+)\s*</version>", block)
            grp = re.search(r"<groupId>\s*([^<\s]+)\s*</groupId>", block)
            if art and ver and "${" not in ver.group(1):
                add("maven", f"{grp.group(1)}:{art.group(1)}" if grp else art.group(1), ver.group(1))

    # ---- go ----
    gm = path / "go.mod"
    if gm.is_file():
        text = gm.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(
            r"^\s*(?:require\s+)?([a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/[\w.\-/]+)\s+(v\d+[\w.\-+]*)", text, flags=re.M
        ):
            add("golang", m.group(1), m.group(2).lstrip("v"))

    # ---- rubygems ----
    gl = path / "Gemfile.lock"
    if gl.is_file():
        for line in gl.read_text(encoding="utf-8", errors="replace").splitlines():
            m = re.match(r"^ {4}([A-Za-z0-9_.\-]+) \(([0-9][^)]*)\)", line)
            if m:
                add("rubygems", m.group(1), m.group(2))

    return sorted(found.values(), key=lambda d: (d.ecosystem, d.pkg))


def _pkg_name_matches(rule_pkg: str, rule_eco: str | None, dep: FoundDep) -> bool:
    rp = rule_pkg.lower()
    if rule_eco and rule_eco != dep.ecosystem:
        return False
    if dep.pkg == rp:
        return True
    if dep.pkg.endswith("/" + rp):
        return True
    if dep.pkg.endswith(":" + rp):
        return True
    return False


def match_deps(rec: VulnRecord, deps: list[FoundDep]) -> list[str]:
    matched: list[str] = []
    for rule in rec.fingerprint.deps:
        for d in deps:
            if _pkg_name_matches(rule.pkg, rule.ecosystem, d) and version_in_range(d.version, rule.range):
                matched.append(f"dep:{d.ecosystem}:{d.pkg}@{d.version} in [{rule.range}]")
                break
    return matched


def fetch_target(url: str, timeout: float = 10.0) -> tuple[dict[str, str], str]:
    import httpx

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with httpx.Client(follow_redirects=True, timeout=timeout, verify=False) as client:
            resp = client.get(url)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return headers, resp.text[:300_000]


def match_http(rec: VulnRecord, headers: dict[str, str], body: str) -> list[str]:
    matched: list[str] = []
    for key, want in rec.fingerprint.headers.items():
        have = headers.get(key.lower())
        if have is not None and (want == "" or want.lower() in have.lower()):
            matched.append(f"header:{key}: {have}")
    low = body.lower()
    for marker in rec.fingerprint.body:
        if marker.lower() in low:
            matched.append(f"body:{marker}")
    return matched


def _rank(
    scored: list[tuple[int, VulnRecord, list[str]]],
    rule_count: dict[str, int],
) -> list[dict]:
    """按命中规则数排序；confidence = 命中数 / 该目标类型下可用规则数。"""
    out = []
    for score, rec, matched in scored:
        total = rule_count.get(rec.id, 0)
        out.append(
            {
                "id": rec.id,
                "title": rec.title,
                "score": score,
                "rules": total,
                "confidence": round(score / total, 2) if total else 0.0,
                "goal": rec.goal,
                "cls": rec.cls,
                "auth": rec.precondition.auth,
                "oob": rec.precondition.oob,
                "recipes": [ref.dir_name for ref in rec.recipes],
                "matched": matched,
            }
        )
    out.sort(key=lambda x: (-x["score"], -x["confidence"], x["id"]))
    return out


def fingerprint_dir(cat: Catalog, path: str | Path) -> dict:
    deps = scan_directory(path)
    recs = cat.records()
    scored: list[tuple[int, VulnRecord, list[str]]] = []
    for rec in recs:
        matched = match_deps(rec, deps)
        if matched:
            scored.append((len(matched), rec, matched))
    counts = {r.id: len(r.fingerprint.deps) for r in recs}
    return {
        "target": str(path),
        "kind": "dir",
        "deps": [d.__dict__ for d in deps],
        "candidates": _rank(scored, counts),
    }


def fingerprint_url(cat: Catalog, url: str, timeout: float = 10.0) -> dict:
    headers, body = fetch_target(url, timeout=timeout)
    recs = cat.records()
    scored: list[tuple[int, VulnRecord, list[str]]] = []
    for rec in recs:
        matched = match_http(rec, headers, body)
        if matched:
            scored.append((len(matched), rec, matched))
    counts = {r.id: len(r.fingerprint.headers) + len(r.fingerprint.body) for r in recs}
    return {
        "target": url,
        "kind": "url",
        "status_headers": {k: headers[k] for k in ("server", "x-powered-by", "via", "set-cookie") if k in headers},
        "candidates": _rank(scored, counts),
    }
