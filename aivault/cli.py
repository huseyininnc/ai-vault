import argparse
import os
import sqlite3
from pathlib import Path

from . import desktop, tls
from .platforms import data_dir, loopback_sockets, notify, protect_memory

PORT = 7443
WEB = Path(__file__).resolve().parent / "web"


def serve(args) -> None:
    import uvicorn

    from .api import create_app
    from .store import Vault

    protect_memory()
    os.umask(0o077)
    home = data_dir()
    tls.ensure_certificates(home / "tls")
    if not (WEB / "200.html").exists():
        print("The web page is not built. In a source checkout run: pnpm --dir web build")
    app = create_app(Vault(home / "vault.db"), WEB, args.auto_lock_hours * 3600,
                     lambda: notify("An agent is waiting for your approval"))
    config = uvicorn.Config(app, ssl_certfile=home / "tls/server.pem", ssl_keyfile=home / "tls/server.key",
                            access_log=False, log_level="warning", server_header=False, timeout_graceful_shutdown=3)
    sockets = loopback_sockets(args.port)
    print(f"AI Vault: https://localhost:{args.port}", flush=True)
    uvicorn.Server(config).run(sockets=sockets)


def trust(args) -> None:
    directory = data_dir() / "tls"
    tls.ensure_certificates(directory)
    changed = tls.trust(directory / "ca.pem", Path.home(), args.remove)
    if not changed:
        print("No browser store was changed. Start the browser once, then try again.")
        return
    print("Removed from:" if args.remove else "Trusted in:", *changed, sep="\n  ")
    print("Restart the browser to apply.")


def install(args) -> None:
    desktop.require_linux()
    if not args.no_trust:
        trust(argparse.Namespace(remove=False))
    print("Installed:", *desktop.install(WEB), sep="\n  ")
    print("AI Vault is running and starts when you log in. Open it from the application menu.")


def uninstall(args) -> None:
    removed = desktop.uninstall()
    trust(argparse.Namespace(remove=True))
    print("Removed:", *removed, sep="\n  ")
    print(f"Your vault is still in {data_dir()}")


def backup(args) -> None:
    source = data_dir() / "vault.db"
    if not source.exists():
        raise SystemExit("There is no vault yet")
    try:
        os.close(os.open(args.file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    except FileExistsError:
        raise SystemExit(f"{args.file} already exists") from None
    with sqlite3.connect(source) as src, sqlite3.connect(args.file) as dst:
        src.backup(dst)
    print(f"Encrypted copy written to {args.file}. It opens with the current master password.")


def mcp(args) -> None:
    from .mcp_server import main as run

    run(os.environ.get("AIVAULT_URL", f"https://localhost:{PORT}"), data_dir() / "tls/ca.pem")


def main() -> None:
    parser = argparse.ArgumentParser(prog="aivault", description="Local credential vault for AI agents")
    commands = parser.add_subparsers(required=True, metavar="command")

    p = commands.add_parser("serve", help="start the vault and its web page")
    p.add_argument("--port", type=int, default=PORT)
    p.add_argument("--auto-lock-hours", type=float, default=12, help="lock this long after unlocking (default 12)")
    p.set_defaults(run=serve)

    p = commands.add_parser("trust", help="make Chrome and Firefox accept the local certificate")
    p.add_argument("--remove", action="store_true", help="undo it")
    p.set_defaults(run=trust)

    p = commands.add_parser("install", help="add AI Vault to the menu and start it at login (Linux)")
    p.add_argument("--no-trust", action="store_true", help="leave the browser certificate stores alone")
    p.set_defaults(run=install)

    p = commands.add_parser("uninstall", help="undo install; the vault itself is kept")
    p.set_defaults(run=uninstall)

    p = commands.add_parser("open", help="open AI Vault in your default browser")
    p.set_defaults(run=lambda args: desktop.open_page(PORT))

    p = commands.add_parser("mcp", help="MCP server for one agent (stdio, needs AIVAULT_TOKEN)")
    p.set_defaults(run=mcp)

    p = commands.add_parser("backup", help="write an encrypted copy of the vault")
    p.add_argument("file", type=Path)
    p.set_defaults(run=backup)

    args = parser.parse_args()
    args.run(args)
