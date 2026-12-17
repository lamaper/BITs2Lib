"""Port of node-tar's path sanitisation in Unpack[CHECKPATH] for four tags.

Only the string logic is ported. Nothing is extracted, created or opened.

| tag    | `..` check                                  | root stripping                       | after resolve |
|--------|---------------------------------------------|--------------------------------------|---------------|
| v6.1.0 | regex (^|/|\\)..(\\|/|$) on the raw path     | one win32.parse root if isAbsolute   | none          |
| v6.1.1 | same regex                                  | stripAbsolutePath (loop, 1f036ca)    | none          |
| v6.1.8 | normPath(p).split('/').includes('..')       | same loop                            | cwd-replace check |
| v6.1.9 | + on Windows /^[a-z]:\\.\\.$/i on parts[0]   | loop also on parsed.root, //?/ kept (875a37e) | escape check + cwd-replace |

The `strip` and `preservePaths` options are fixed at 0 / false.
"""
import re

from . import nodepath as P

VERSIONS = ("6.1.0", "6.1.1", "6.1.8", "6.1.9")
PLATFORMS = ("posix", "win32")

_DOTDOT_RE = re.compile(r"(^|/|\\)\.\.(\\|/|$)")       # v6.1.0/v6.1.1 unpack.js
_DRIVE_DOTDOT_RE = re.compile(r"^[a-z]:\.\.$", re.IGNORECASE)  # v6.1.9 unpack.js
_RAW = ("|", "<", ">", "?", ":")  # winchars.js


def wc_encode(s: str) -> str:
    """winchars.encode: each of | < > ? : becomes chr(0xF000 + ord(c))."""
    for c in _RAW:
        s = s.replace(c, chr(0xF000 + ord(c)))
    return s


def norm_path(platform: str, p: str) -> str:
    """normalize-windows-path.js (v6.1.8+): only on win32, \\ -> /."""
    return p.replace("\\", "/") if platform == "win32" else p


def strip_absolute_path(version: str, path: str) -> tuple[str, str]:
    """lib/strip-absolute-path.js; v6.1.0 has no such file (single-pass inline)."""
    if version == "6.1.0":
        if P.win32_is_absolute(path):
            root = P.win32_parse_root(path)
            return root, path[len(root):]
        return "", path
    r = ""
    if version in ("6.1.1", "6.1.8"):
        while P.win32_is_absolute(path):
            root = "/" if path[:1] == "/" else P.win32_parse_root(path)
            path = path[len(root):]
            r += root
        return r, path
    if version == "6.1.9":
        parsed_root = P.win32_parse_root(path)
        while P.win32_is_absolute(path) or parsed_root:
            root = "/" if (path[:1] == "/" and path[:4] != "//?/") else parsed_root
            path = path[len(root):]
            r += root
            parsed_root = P.win32_parse_root(path)
        return r, path
    raise ValueError(f"unknown version {version}")


class Env:
    """Platform, extraction cwd and the stand-ins for process.cwd()/process.env."""

    def __init__(self, platform: str, cwd: str, process_cwd: str | None = None,
                 drive_cwds: dict | None = None):
        if platform not in PLATFORMS:
            raise ValueError(platform)
        self.platform = platform
        self.cwd_opt = cwd
        self.process_cwd = process_cwd or cwd
        self.drive_cwds = dict(drive_cwds or {})

    def is_abs(self, p: str) -> bool:
        return P.win32_is_absolute(p) if self.platform == "win32" else P.posix_is_absolute(p)

    def resolve(self, *a: str) -> str:
        if self.platform == "win32":
            return P.win32_resolve(*a, process_cwd=self.process_cwd, drive_cwds=self.drive_cwds)
        return P.posix_resolve(*a, process_cwd=self.process_cwd)


def check_path(version: str, env: Env, entry_path: str, entry_type: str = "File") -> dict:
    """Return what CHECKPATH decides for one entry, with the intermediate values."""
    win = env.platform == "win32"
    trace = []
    out = {"decision": None, "stripped_root": "", "entry_path": entry_path,
           "absolute": None, "trace": trace}
    modern = version in ("6.1.8", "6.1.9")
    if modern:
        # ReadEntry constructor (lib/read-entry.js:50 at v6.1.8/v6.1.9):
        # `this.path = normPath(header.path)`. v6.1.0/v6.1.1 keep header.path.
        entry_path = norm_path(env.platform, entry_path)
        out["entry_path"] = entry_path
    cwd = norm_path(env.platform, env.resolve(env.cwd_opt)) if modern else env.resolve(env.cwd_opt)
    out["cwd"] = cwd

    p = norm_path(env.platform, entry_path) if modern else entry_path
    if modern:
        parts = p.split("/")
        bad = ".." in parts
        if version == "6.1.9" and win and _DRIVE_DOTDOT_RE.match(parts[0]):
            bad = True
            trace.append("drive-relative '..' in parts[0]")
    else:
        bad = _DOTDOT_RE.search(p) is not None
    if bad:
        out["decision"] = "REJECT_DOTDOT"
        trace.append("TAR_ENTRY_ERROR path contains '..'")
        return out

    root, stripped = strip_absolute_path(version, p)
    if root:
        entry_path = stripped
        out["stripped_root"] = root
        trace.append(f"TAR_ENTRY_INFO stripping {root} from absolute path")

    if not modern:
        if win:  # v6.1.0/v6.1.1 encode entry.path before resolving
            pr = P.win32_parse_root(entry_path)
            entry_path = wc_encode(entry_path) if pr == "" else pr + wc_encode(entry_path[len(pr):])
        absolute = entry_path if env.is_abs(entry_path) else env.resolve(cwd, entry_path)
    else:
        if env.is_abs(entry_path):
            absolute = norm_path(env.platform, env.resolve(entry_path))
        else:
            absolute = norm_path(env.platform, env.resolve(cwd, entry_path))
        if version == "6.1.9" and not absolute.startswith(cwd + "/") and absolute != cwd:
            out.update(decision="REJECT_ESCAPED", entry_path=entry_path, absolute=absolute)
            trace.append("TAR_ENTRY_ERROR path escaped extraction target")
            return out
        if absolute == cwd and entry_type not in ("Directory", "GNUDumpDir"):
            out.update(decision="REJECT_CWD_REPLACE", entry_path=entry_path, absolute=absolute)
            return out
        if win:
            ar = P.win32_parse_root(absolute)
            absolute = ar + wc_encode(absolute[len(ar):])
            pr = P.win32_parse_root(entry_path)
            entry_path = pr + wc_encode(entry_path[len(pr):])
    out.update(decision="ACCEPT", entry_path=entry_path, absolute=absolute)
    out["lands"] = lands(env, out["cwd"], absolute)
    return out


def lands(env: Env, cwd: str, absolute: str) -> str:
    """Model judgement (not node-tar code): where would the write land?

    Both sides are canonicalised with the platform resolve; on win32 the
    comparison is case-insensitive because NTFS normally is.
    """
    a = env.resolve(absolute)
    c = env.resolve(cwd)
    sep = "\\" if env.platform == "win32" else "/"
    if env.platform == "win32":
        a, c = a.lower(), c.lower()
    if a == c:
        return "CWD"
    if a.startswith(c.rstrip(sep) + sep):
        return "INSIDE"
    return "OUTSIDE"


def outcome(r: dict) -> str:
    if r["decision"] != "ACCEPT":
        return r["decision"]
    return "WRITE_OUTSIDE" if r["lands"] == "OUTSIDE" else "WRITE_" + r["lands"]
