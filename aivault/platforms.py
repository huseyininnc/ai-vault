"""Everything that differs between Linux, macOS and Windows."""
import asyncio
import ctypes
import errno
import os
import shutil
import signal
import socket
import subprocess
import sys
from pathlib import Path

WINDOWS = sys.platform == "win32"
MACOS = sys.platform == "darwin"

PR_SET_DUMPABLE = 4
PT_DENY_ATTACH = 31


def data_dir() -> Path:
    if custom := os.environ.get("AIVAULT_HOME"):
        return Path(custom)
    if WINDOWS:
        return Path(os.environ["LOCALAPPDATA"]) / "aivault"
    if MACOS:
        return Path.home() / "Library/Application Support/aivault"
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share") / "aivault"


def protect_memory() -> None:
    """Keep debuggers of the same user out of the process. Windows has no equivalent call."""
    if WINDOWS:
        return
    libc = ctypes.CDLL(None, use_errno=True)
    if MACOS:
        failed = libc.ptrace(PT_DENY_ATTACH, 0, None, 0) != 0
    else:
        failed = libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0
    if failed:
        raise OSError(ctypes.get_errno(), "Could not protect the vault's memory")


def loopback_sockets(port: int) -> list[socket.socket]:
    """Listen on both loopback addresses: 'localhost' may resolve to either one."""
    sockets = []
    for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        try:
            sock = socket.socket(family, socket.SOCK_STREAM)
            # On Windows SO_REUSEADDR would let another program take over the port.
            option = socket.SO_EXCLUSIVEADDRUSE if WINDOWS else socket.SO_REUSEADDR
            sock.setsockopt(socket.SOL_SOCKET, option, 1)
            sock.bind((host, port))
        except OSError as error:
            no_ipv6 = error.errno in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT)
            if family == socket.AF_INET6 and no_ipv6:
                continue
            raise SystemExit(f"Cannot listen on {host}:{port}: {error.strerror}") from None
        sockets.append(sock)
    return sockets


def notify(text: str) -> None:
    if MACOS:
        command = ["/usr/bin/osascript", "-e", f'display notification "{text}" with title "AI Vault"']
    elif program := shutil.which("notify-send"):
        command = [program, "-a", "AI Vault", "AI Vault", text]
    else:
        return
    subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def command_env() -> dict[str, str]:
    """A small fixed environment: commands do not inherit what the vault was started with."""
    if WINDOWS:
        root = os.environ["SYSTEMROOT"]
        keep = ("SYSTEMROOT", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "TEMP", "TMP")
        return {k: os.environ[k] for k in keep if k in os.environ} | {"PATH": rf"{root}\System32;{root}"}
    path = "/usr/local/bin:/usr/bin:/bin"
    if MACOS:
        path = f"/opt/homebrew/bin:{path}"
    return {"PATH": path, "HOME": str(Path.home()), "LANG": "C.UTF-8"}


def new_group() -> dict:
    """Arguments that let kill_group reach a process and everything it started."""
    return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if WINDOWS else {"start_new_session": True}


async def kill_group(process: asyncio.subprocess.Process) -> None:
    if WINDOWS:
        taskkill = Path(os.environ["SYSTEMROOT"]) / "System32/taskkill.exe"
        killer = await asyncio.create_subprocess_exec(
            str(taskkill), "/T", "/F", "/PID", str(process.pid),
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        await killer.wait()
        return
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        # macOS answers EPERM when only zombies are left in the group.
        pass
