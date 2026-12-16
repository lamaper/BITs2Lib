"""版本区间匹配（无第三方依赖，语义覆盖 CTF 常见写法）。

支持：
  - 比较：>= <= > < = == !=
  - 通配：x / X / *
  - npm 风格：^（兼容版本）~（次版本）
  - 闭区间：a - b
  - AND：逗号或空格分隔多个子句；OR：||
  - 纯数字精确匹配（19.0.0）

局限：按点分数字段比较，prerelease 仅保留并按字符串前缀截断；不实现生态特有语法（如 npm 的 || 组合之外的复杂表达式）。
"""

from __future__ import annotations

import re

_CLAUSE = re.compile(r"(>=|<=|==|!=|>|<|\^|~|=)?\s*([0-9][0-9A-Za-z.\-+]*|[xX*])")
_HYPHEN_RANGE = re.compile(r"^\s*([0-9][0-9A-Za-z.\-+]*)\s+-\s+([0-9][0-9A-Za-z.\-+]*)\s*$")


def _nums(version: str) -> tuple[int, ...]:
    v = version.strip()
    if v[:1] in ("v", "V"):
        v = v[1:]
    out: list[int] = []
    for part in re.split(r"[.\-+]", v):
        m = re.match(r"\d+", part)
        if not m:
            break
        out.append(int(m.group()))
    return tuple(out) if out else (0,)


def _cmp(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    n = max(len(a), len(b))
    a2 = a + (0,) * (n - len(a))
    b2 = b + (0,) * (n - len(b))
    return (a2 > b2) - (a2 < b2)


def _wildcard_prefix(part: str) -> list[int] | None:
    fixed: list[int] = []
    for tok in part.split("."):
        if tok.lower() in ("x", "*"):
            return fixed
        m = re.match(r"\d+", tok)
        if not m:
            break
        fixed.append(int(m.group()))
    return None


def _match_clause(ver: tuple[int, ...], op: str | None, part: str) -> bool:
    if part in ("x", "X", "*"):
        return True
    op = op or ""
    wc = _wildcard_prefix(part)
    if op in ("", "=", "=="):
        if wc is not None:
            return tuple(ver[: len(wc)]) == tuple(wc)
        return _cmp(ver, _nums(part)) == 0
    base = _nums(part)
    c = _cmp(ver, base)
    if op == ">=":
        return c >= 0
    if op == ">":
        return c > 0
    if op == "<=":
        return c <= 0
    if op == "<":
        return c < 0
    if op == "!=":
        return c != 0
    if op == "^":
        if base[0] > 0:
            hi = (base[0] + 1, 0, 0)
        else:
            hi = (0, (base[1] if len(base) > 1 else 0) + 1, 0)
        return c >= 0 and _cmp(ver, hi) < 0
    if op == "~":
        hi = (base[0], (base[1] if len(base) > 1 else 0) + 1, 0)
        return c >= 0 and _cmp(ver, hi) < 0
    return False


def _match_alt(ver: tuple[int, ...], alt: str) -> bool:
    alt = alt.strip()
    if not alt:
        return True
    m = _HYPHEN_RANGE.match(alt)
    if m:
        low, high = _nums(m.group(1)), _nums(m.group(2))
        return _cmp(ver, low) >= 0 and _cmp(ver, high) <= 0
    clauses = _CLAUSE.findall(alt)
    if not clauses:
        return False
    return all(_match_clause(ver, op or None, part) for op, part in clauses)


def version_in_range(version: str, spec: str) -> bool:
    """判断 version 是否落在 spec 描述的受影响区间内。"""
    v = _nums(version)
    spec = (spec or "").strip()
    if not spec or spec == "*":
        return True
    alts = [a for a in spec.split("||") if a.strip()]
    return any(_match_alt(v, a) for a in alts)
