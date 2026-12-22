import shutil
import subprocess
import sys

import pytest

from aivault import desktop

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux only")


@pytest.fixture
def calls(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    (tmp_path / "icon.svg").write_text("<svg/>")
    seen = []
    monkeypatch.setattr(desktop, "systemctl", lambda *args, check=True: seen.append(args))
    monkeypatch.setattr(desktop, "require_linux", lambda: None)
    return seen


def test_install_and_uninstall(calls, tmp_path):
    files = desktop.install(tmp_path)
    assert len(files) == 3 and all(f.is_relative_to(tmp_path) for f in files)
    assert ("enable", desktop.SERVICE) in calls and ("restart", desktop.SERVICE) in calls
    vault = tmp_path / ".local/share/aivault/vault.db"
    vault.parent.mkdir(parents=True)
    vault.touch()
    assert desktop.uninstall() == files
    assert vault.exists() and not any(f.exists() for f in files)


def test_open_uses_default_browser(calls, monkeypatch):
    opened = []
    monkeypatch.setattr(desktop, "listening", lambda port: True)
    monkeypatch.setattr(desktop.webbrowser, "open", lambda url: opened.append(url) or True)
    desktop.open_page(7443)
    assert opened == ["https://localhost:7443"]


@pytest.mark.skipif(shutil.which("systemd-analyze") is None, reason="needs systemd")
def test_unit_file_is_valid(tmp_path, monkeypatch):
    folder = tmp_path / "with space"
    folder.mkdir()
    program = folder / "aivault"
    program.write_text("#!/bin/sh\n")
    program.chmod(0o755)
    monkeypatch.setattr(desktop, "program", lambda: program)
    unit = tmp_path / desktop.SERVICE
    unit.write_text(desktop.service_unit())
    done = subprocess.run(["systemd-analyze", "--user", "verify", str(unit)], capture_output=True, text=True)
    assert done.returncode == 0 and "aivault" not in done.stderr, done.stderr
