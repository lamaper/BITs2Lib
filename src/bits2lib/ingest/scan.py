"""上游 PoC 仓库的静态安全扫描（进入 catalog 之前的第一道闸）。

公开 PoC 仓库是真实供应链风险：混淆后门、硬编码回连、恶意 install hook、挖矿脚本都出现过。
这里只做静态判断：high → blocked（禁止在宿主机运行，仅保留源码供人工审阅），
medium → review（需人工过目），其余 clean。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "vendor", "dist", "build", ".idea", ".vscode"}
MAX_FILE_BYTES = 1_500_000

_TEXT_EXT = {
    ".py", ".php", ".phtml", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".go", ".rb", ".sh", ".bash",
    ".zsh", ".ps1", ".bat", ".java", ".kt", ".cs", ".html", ".htm", ".txt", ".md", ".rst", ".yaml", ".yml",
    ".json", ".toml", ".ini", ".cfg", ".conf", ".xml", ".env", ".sql", ".lua", ".pl", ".c", ".h", ".cpp",
}


@dataclass
class Finding:
    severity: str  # high | medium | low | info
    rule: str
    file: str
    line: int
    excerpt: str

    def to_dict(self) -> dict:
        return {"severity": self.severity, "rule": self.rule, "file": self.file, "line": self.line, "excerpt": self.excerpt}


@dataclass
class ScanReport:
    target: str
    verdict: str = "clean"  # clean | review | blocked
    files_scanned: int = 0
    files_skipped: int = 0
    findings: list[Finding] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        out = {"high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "verdict": self.verdict,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "counts": self.counts(),
            "findings": [f.to_dict() for f in self.findings],
        }


# (severity, rule, pattern)
_LINE_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "high",
        "eval.decode",
        re.compile(
            r"eval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|convert_uudecode|"
            r"atob|decodeURIComponent|unescape|String\.fromCharCode|Buffer\.from)",
            re.I,
        ),
    ),
    (
        "high",
        "eval.decode",
        re.compile(
            r"(?:exec|eval)\s*\(\s*(?:base64\.b64decode|base64\.decodebytes|zlib\.decompress|codecs\.decode|"
            r"bytes\.fromhex|bytearray\.fromhex|marshal\.loads|pickle\.loads|__import__\(\s*['\"]base64)",
            re.I,
        ),
    ),
    ("high", "reverse_shell", re.compile(r"/dev/tcp/|bash\s+-i\b|(?:nc|ncat|netcat)\s+[^\n]{0,80}\s-[a-zA-Z]*e\b|pty\.spawn\(|mkfifo\s+/tmp/", re.I)),
    ("high", "crypto_miner", re.compile(r"stratum\+(?:tcp|ssl)://|\bxmrig\b|cryptonight|randomx|\bminerd\b", re.I)),
    ("high", "persistence", re.compile(r"authorized_keys|/etc/rc\.local|crontab\s+-|\.bashrc|schtasks\s+/create|reg\s+add\s+[^\n]*\\Run\b", re.I)),
    ("high", "destructive", re.compile(r"rm\s+-[a-z]*r[a-z]*f[a-z]*\s+/\s*(?:$|[\s;*])|\bmkfs\.|\bdd\s+if=[^\n]*of=/dev/|:\(\)\s*\{\s*:\|:&\s*\};:", re.I)),
    ("medium", "dynamic_code", re.compile(r"(?<![\w.$])(?:eval|exec)\s*\(")),
    ("medium", "long_encoded_blob", re.compile(r"[A-Za-z0-9+/]{600,}={0,2}")),
    ("low", "base64_blob", re.compile(r"[A-Za-z0-9+/]{300,}={0,2}")),
]

_ALLOW_HOSTS = (
    "github.com", "githubusercontent.com", "localhost", "127.0.0.1", "0.0.0.0", "example.com", "example.org",
    "w3.org", "json-schema.org", "npmjs.org", "npmjs.com", "nodejs.org", "mozilla.org", "apache.org", "php.net",
    "react.dev", "nextjs.org", "opensource.org", "creativecommons.org", "pypi.org", "unpkg.com", "jsdelivr.net",
    "schema.org", "ietf.org", "rfc-editor.org", "owasp.org", "cve.org", "nvd.nist.gov", "cisa.gov",
)
_URL_RE = re.compile(r"https?://[^\s\"'<>)\]}`]+")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PRIVATE_PREFIX = ("127.", "0.", "10.", "192.168.", "255.", "169.254.")
_NPM_HOOK_RE = re.compile(r"\"(?:pre|post)?install\"\s*:\s*\"[^\"]*(?:curl|wget|node\s+-e|bash|sh\s+-c|powershell|base64)", re.I)
_PY_HOOK_RE = re.compile(r"(?:os\.system|subprocess\.(?:run|call|Popen|check_output)|urllib\.request|urlopen|requests\.(?:get|post))\s*\(", re.I)


def _is_private_ip(ip: str) -> bool:
    if ip.startswith(_PRIVATE_PREFIX):
        return True
    parts = ip.split(".")
    try:
        a, b = int(parts[0]), int(parts[1])
    except (ValueError, IndexError):
        return True
    return a == 172 and 16 <= b <= 31


def _host_allowed(host: str) -> bool:
    host = host.lower().split(":")[0]
    return any(host == h or host.endswith("." + h) for h in _ALLOW_HOSTS)


def scan_text(text: str, filename: str = "<memory>", *, max_findings: int = 200) -> list[Finding]:
    findings: list[Finding] = []
    lines = text.splitlines()
    fname = filename.replace("\\", "/")
    endpoints: set[str] = set()

    for i, line in enumerate(lines, 1):
        if len(findings) >= max_findings:
            break
        stripped = line.strip()
        for severity, rule, pat in _LINE_RULES:
            if pat.search(line):
                # 注释行降级：很多 README / 文档只是描述攻击手法
                is_comment = stripped.startswith(("#", "//", "*", "/*", "<!--", "--")) or fname.lower().endswith((".md", ".rst", ".txt"))
                sev = "low" if is_comment and severity == "high" else ("info" if is_comment and severity == "medium" else severity)
                if sev == "low" and severity == "high":
                    rule = rule + ".doc"
                findings.append(Finding(sev, rule, fname, i, line.strip()[:160]))

        # 硬编码端点（仅非注释行）
        if not stripped.startswith(("#", "//", "*")):
            for m in _URL_RE.finditer(line):
                host = urlparse(m.group(0)).hostname or ""
                if host and not _host_allowed(host) and not host.startswith(("127.", "10.", "192.168.", "0.")):
                    endpoints.add(host)
            for m in _IP_RE.finditer(line):
                ip = m.group(0)
                if not _is_private_ip(ip):
                    endpoints.add(ip)

    # 上下文相关规则
    low = fname.lower()
    if low.endswith("package.json"):
        for i, line in enumerate(lines, 1):
            if _NPM_HOOK_RE.search(line):
                findings.append(Finding("high", "install_hook.npm", fname, i, line.strip()[:160]))
    if low.endswith("setup.py"):
        body = "\n".join(lines[:400])
        if _PY_HOOK_RE.search(body):
            for i, line in enumerate(lines, 1):
                if _PY_HOOK_RE.search(line):
                    findings.append(Finding("high", "install_hook.setup_py", fname, i, line.strip()[:160]))
                    break

    for host in sorted(endpoints)[:8]:
        findings.append(Finding("info", "hardcoded_endpoint", fname, 0, host))
    return findings


def _looks_binary(data: bytes) -> bool:
    head = data[:1024]
    if head.startswith((b"\x7fELF", b"MZ", b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe", b"PK\x03\x04")):
        return True
    return b"\x00" in head


def scan_bytes(data: bytes, rel: str) -> list[Finding]:
    if _looks_binary(data):
        return [Finding("high", "binary_file", rel, 0, f"二进制文件 {len(data)} bytes，禁止在宿主机执行")]
    try:
        text = data.decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return []
    return scan_text(text, rel)


_BINARY_EXT = {".exe", ".dll", ".so", ".dylib", ".bin", ".elf", ".class", ".jar", ".zip", ".tar", ".gz", ".7z", ".rar", ".apk", ".o", ".a"}
_BINARY_MAGIC = (b"\x7fELF", b"MZ", b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe")


def scan_tree(path: str | Path) -> ScanReport:
    path = Path(path)
    report = ScanReport(target=str(path))
    if not path.exists():
        report.findings.append(Finding("info", "missing", str(path), 0, "路径不存在"))
        return report
    files = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file())
    base = path if path.is_dir() else path.parent
    for f in files:
        if len(report.findings) >= 400:
            break
        if any(part in SKIP_DIRS for part in f.relative_to(base).parts):
            continue
        rel = f.name if path.is_file() else f.relative_to(base).as_posix()
        ext = f.suffix.lower()
        try:
            size = f.stat().st_size
        except OSError:
            continue
        # 未知/二进制扩展名：只按魔数或扩展名判定是否为二进制，不做文本扫描
        if ext and ext not in _TEXT_EXT:
            report.files_skipped += 1
            try:
                with f.open("rb") as fh:
                    head = fh.read(64)
            except OSError:
                continue
            if head.startswith(_BINARY_MAGIC) or ext in _BINARY_EXT:
                report.findings.append(Finding("high", "binary_file", rel, 0, f"二进制/压缩文件 {size} bytes，禁止在宿主机执行"))
            continue
        if size > MAX_FILE_BYTES:
            report.files_skipped += 1
            report.findings.append(Finding("medium", "large_file", rel, 0, f"{size} bytes 跳过内容扫描"))
            continue
        try:
            data = f.read_bytes()
        except OSError:
            report.files_skipped += 1
            continue
        try:
            report.files_scanned += 1
            report.findings.extend(scan_bytes(data, rel))
        except Exception:  # noqa: BLE001
            report.files_skipped += 1
    counts = report.counts()
    if counts.get("high", 0) > 0:
        report.verdict = "blocked"
    elif counts.get("medium", 0) > 0:
        report.verdict = "review"
    else:
        report.verdict = "clean"
    return report
