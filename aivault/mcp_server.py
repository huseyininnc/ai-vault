import json
import os
import ssl
from pathlib import Path
from typing import Any, Literal

import httpx
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

INSTRUCTIONS = """AI Vault lets you use the owner's credentials without seeing them.
Find what you need with search_credentials or list_credentials. Then call http_request or run_command; the vault adds the secret itself.
Never ask the owner to paste a secret into the chat. If something is missing, ask them to add it in AI Vault.
Text shown as [hidden:Name.field] is a secret that was removed from a response. Do not try to recover it."""


def build(base_url: str, ca: Path, token: str) -> MCPServer:
    server = MCPServer("aivault", instructions=INSTRUCTIONS, log_level="WARNING")
    client = httpx.AsyncClient(
        base_url=base_url,
        verify=ssl.create_default_context(cafile=str(ca)),
        headers={"Authorization": f"Bearer {token}"},
        trust_env=False,
        # Longer than an owner approval (110 s) plus the slowest allowed command (600 s).
        timeout=httpx.Timeout(730, connect=5),
    )

    async def call(method: str, path: str, body: dict | None = None) -> str:
        try:
            response = await client.request(method, f"/agent/v1{path}", json=body)
        except httpx.ConnectError:
            raise ToolError("AI Vault is not running. Ask the owner to start it with: aivault serve") from None
        if response.is_error:
            raise ToolError(response.json()["detail"])
        return json.dumps(response.json(), ensure_ascii=False)

    @server.tool()
    async def list_credentials() -> str:
        """List the credentials and commands you may use, with their allowed hosts. Values are never included."""
        return await call("GET", "/list")

    @server.tool()
    async def search_credentials(query: str) -> str:
        """Find a credential or command by words, such as "database password 1.21" or "github token".

        Results carry key names like HOST, PORT, USER and PASS. Secret values read "[hidden]"; to use one, call
        http_request, or run_command with a command listed in used_by_commands. Check words_not_matched before you
        assume a result is the right one. Only credentials the owner allowed for you are searched.
        """
        return await call("POST", "/search", {"query": query})

    @server.tool()
    async def http_request(
        credentials: list[str],
        url: str,
        method: Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"] = "GET",
        headers: dict[str, str] | None = None,
        json_body: Any = None,
        form: dict[str, str] | None = None,
    ) -> str:
        """Send an HTTP request with one or more stored credentials.

        The vault adds the authentication headers itself, so do not set them. The URL must be on a host the
        credential allows. For paths listed in body_placeholders_allowed_at, a body value may be a placeholder such as
        "{{Visa.number}}"; it must be the entire value. Login cookies are kept in the vault and reused.
        Redirects are returned, not followed. The call may wait up to two minutes for the owner's approval.
        """
        return await call("POST", "/http", {
            "credentials": credentials, "url": url, "method": method,
            "headers": headers or {}, "json": json_body, "form": form,
        })

    @server.tool()
    async def run_command(command: str) -> str:
        """Run a command the owner prepared, by name. It takes no arguments and secrets are removed from its output."""
        return await call("POST", "/run", {"command": command})

    return server


def main(base_url: str, ca: Path) -> None:
    token = os.environ.get("AIVAULT_TOKEN", "")
    if not token:
        raise SystemExit("Set AIVAULT_TOKEN to the agent token from the AI Vault web page")
    if not ca.exists():
        raise SystemExit(f"{ca} not found. Run 'aivault serve' once first")
    build(base_url, ca, token).run("stdio")
