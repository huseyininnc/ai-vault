"""Desktop integration for Linux: background service and menu entry."""
import os
import shutil
import socket
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

SERVICE = "aivault.service"
START_WAIT = 20


def program() -> Path:
    return Path(sys.executable).with_name("aivault")


def _config() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")


def _data() -> Path:
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")


def paths() -> dict[str, Path]:
    return {
        "service": _config() / "systemd/user" / SERVICE,
        "menu": _data() / "applications/aivault.desktop",
        "icon": _data() / "icons/hicolor/scalable/apps/aivault.svg",
    }


def service_unit() -> str:
    # systemd expands % and $ inside ExecStart.
    command = str(program()).replace("%", "%%").replace("$", "$$")
    return f"""[Unit]
Description=AI Vault

[Service]
ExecStart="{command}" serve
Restart=on-failure
RestartSec=3
UMask=0077
LimitCORE=0

[Install]
WantedBy=default.target
"""


def desktop_entry(icon: Path) -> str:
    command = str(program()).replace("%", "%%")
    return f"""[Desktop Entry]
Type=Application
Name=AI Vault
Comment=Credentials that AI agents can use but not read
Exec="{command}" open
Icon={icon}
Terminal=false
Categories=Utility;Security;
"""


def systemctl(*args: str, check: bool = True) -> None:
    done = subprocess.run(["systemctl", "--user", *args], capture_output=True, text=True)
    if check and done.returncode:
        raise SystemExit(f"systemctl --user {' '.join(args)} failed: {done.stderr.strip()}")


def require_linux() -> None:
    if sys.platform != "linux" or shutil.which("systemctl") is None:
        raise SystemExit("This command needs Linux with systemd. Elsewhere, add 'aivault serve' to your startup programs.")


def install(web: Path) -> list[Path]:
    require_linux()
    files = paths()
    for path in files.values():
        path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(web / "icon.svg", files["icon"])
    files["service"].write_text(service_unit())
    files["menu"].write_text(desktop_entry(files["icon"]))
    systemctl("daemon-reload")
    systemctl("enable", SERVICE)
    # restart, so running install again after an upgrade loads the new version
    systemctl("restart", SERVICE)
    return list(files.values())


def uninstall() -> list[Path]:
    require_linux()
    systemctl("disable", "--now", SERVICE, check=False)
    removed = [p for p in paths().values() if p.exists()]
    for path in removed:
        path.unlink()
    systemctl("daemon-reload")
    return removed


def listening(port: int) -> bool:
    with socket.socket() as sock:
        sock.settimeout(1)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def open_page(port: int) -> None:
    if not listening(port) and paths()["service"].exists():
        systemctl("start", SERVICE)
    deadline = time.monotonic() + START_WAIT
    while not listening(port):
        if time.monotonic() > deadline:
            raise SystemExit("AI Vault is not running. Start it with: aivault serve")
        time.sleep(0.2)
    if not webbrowser.open(f"https://localhost:{port}"):
        raise SystemExit(f"No browser found. Open https://localhost:{port} yourself.")
