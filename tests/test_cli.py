import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from bits2lib.cli import main

REPO = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _root(monkeypatch):
    monkeypatch.setenv("B2L_ROOT", str(REPO))


def _run(capsys, *argv):
    code = main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_find_json(capsys):
    code, out, _ = _run(capsys, "find", "react2shell", "--json")
    assert code == 0
    data = json.loads(out)
    assert data["results"][0]["id"] == "CVE-2025-55182"


def test_show_json(capsys):
    code, out, _ = _run(capsys, "show", "React2Shell", "--json")
    assert code == 0
    data = json.loads(out)
    assert data["vuln"]["id"] == "CVE-2025-55182"
    assert data["recipes"][0]["manifest"]["name"] == "rsc-rce"
    assert data["recipes"][0]["exists"] is True


def test_show_missing(capsys):
    code, _, err = _run(capsys, "show", "CVE-2000-0000")
    assert code == 2
    assert "没有" in err


def test_run_dry(capsys):
    code, out, _ = _run(capsys, "run", "CVE-2025-55182", "-r", "rsc-rce", "-t", "http://10.0.0.9:3000", "--dry", "--json")
    assert code == 0
    plan = json.loads(out)
    assert plan["dry_run"] is True
    assert plan["env"]["B2L_TARGET"] == "http://10.0.0.9:3000"
    assert plan["env"]["B2L_CMD"] == "id"
    assert plan["argv"][1].endswith("exploit.py")


def test_run_requires_target(capsys):
    code, _, err = _run(capsys, "run", "CVE-2025-55182", "-r", "rsc-rce", "--dry")
    assert code == 2
    assert "TARGET" in err


def test_run_unreachable_target_fails_cleanly(capsys):
    """真实 exploit 面对不可达目标：不抛异常、写运行日志、退出码 2。"""
    code, out, _ = _run(capsys, "run", "CVE-2025-55182", "-r", "rsc-rce", "-t", "http://127.0.0.1:1", "--json")
    assert code == 2
    result = json.loads(out)
    assert result["success"] is False
    assert result["returncode"] == 1
    assert "请求失败" in result["stderr"]
    assert Path(result["log_file"]).is_file()


def test_run_success_assertion(capsys, tmp_path):
    """用临时 catalog 验证 expected_regex 断言与 --var 覆盖。"""
    root = tmp_path / "repo"
    shutil.copytree(REPO / "catalog", root / "catalog")
    recipe_dir = root / "catalog" / "recipes" / "2025" / "CVE-2025-55182" / "rsc-rce"
    (recipe_dir / "exploit.py").write_text(
        "import os\nprint('hello', os.environ['B2L_TARGET'], os.environ.get('B2L_CMD'))\n", encoding="utf-8"
    )
    manifest = recipe_dir / "recipe.yaml"
    text = re.sub(r"(?m)^expected_regex:.*$", 'expected_regex: "hello .* whoami"', manifest.read_text(encoding="utf-8"), count=1)
    manifest.write_text(text, encoding="utf-8")
    os.environ["B2L_ROOT"] = str(root)
    try:
        code, out, _ = _run(capsys, "run", "CVE-2025-55182", "-r", "rsc-rce", "-t", "http://x", "-v", "CMD=whoami", "--json")
        assert code == 0
        result = json.loads(out)
        assert result["success"] is True
        assert "hello http://x whoami" in result["stdout"]
    finally:
        os.environ["B2L_ROOT"] = str(REPO)


def test_new_and_validate(capsys, tmp_path):
    root = tmp_path / "repo"
    shutil.copytree(REPO / "catalog", root / "catalog")
    os.environ["B2L_ROOT"] = str(root)
    try:
        code, out, _ = _run(capsys, "new", "CVE-2026-12345", "--class", "rce/deserialization", "--goal", "rce", "--title", "测试 漏洞", "--recipe", "my-variant", "--json")
        assert code == 0
        created = json.loads(out)["created"]
        assert len(created) == 5
        assert (root / "catalog" / "recipes" / "2026" / "CVE-2026-12345" / "my-variant" / "exploit.py").is_file()
        code, out, _ = _run(capsys, "validate", "--json")
        data = json.loads(out)
        assert code == 0 and data["ok"] is True
        # 重复创建必须拒绝
        code, _, err = _run(capsys, "new", "CVE-2026-12345", "--class", "rce")
        assert code == 2 and "已存在" in err
    finally:
        os.environ["B2L_ROOT"] = str(REPO)


def test_console_script_help():
    b2l = shutil.which("b2l")
    exe = b2l or str(Path(sys.executable).parent / ("b2l.exe" if os.name == "nt" else "b2l"))
    proc = subprocess.run([exe, "--help"], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0
    assert "find" in proc.stdout and "show" in proc.stdout
