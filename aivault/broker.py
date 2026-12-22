import asyncio
import json
import re
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request

from .models import FIELD_REF, DecisionIn, HttpIn, RunIn, SearchIn
from .platforms import command_env, kill_group, new_group
from .redact import Redactor, basic_auth
from .search import item_text, keys, search
from .store import Vault, new_id

APPROVAL_WAIT = 110
MAX_PENDING = 10
MAX_OUTPUT = 2 * 1024 * 1024
PLACEHOLDER = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")
HIDDEN_CHARS = re.compile("[\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")
READ_METHODS = {"GET", "HEAD"}
STRICTNESS = {"never": 0, "writes": 1, "always": 2}
# Range would let an agent collect an echoed secret in pieces that redaction cannot recognise.
BLOCKED_HEADERS = {
    "host", "authorization", "proxy-authorization", "cookie", "range", "if-range", "accept-encoding", "content-length",
    "transfer-encoding", "te", "trailer", "connection", "upgrade", "expect", "x-http-method-override",
    "x-method-override", "x-http-method",
}
SHOWN_HEADERS = {"content-type", "location", "link", "etag", "last-modified", "retry-after"}
TEXT_TYPE = re.compile(r"^(text/|application/(json|xml|javascript|x-www-form-urlencoded|x-ndjson|yaml)|[^;]+\+(json|xml))")


@dataclass
class Approval:
    agent: str
    action: str
    target: str
    detail: str
    answer: asyncio.Future
    id: str = field(default_factory=new_id)
    created: float = field(default_factory=time.time)

    def view(self) -> dict:
        return {k: getattr(self, k) for k in ("id", "agent", "action", "target", "detail", "created")}


def origin_allows(origin: str, url: httpx.URL) -> bool:
    scheme, _, rest = origin.partition("://")
    host, _, port = rest.partition(":")
    default = {"https": 443, "http": 80}
    if url.scheme != scheme or (url.port or default[scheme]) != (int(port) if port else default[scheme]):
        return False
    actual = url.raw_host.decode("ascii").lower()
    return actual.endswith(host[1:]) and len(actual) > len(host) - 1 if host.startswith("*.") else actual == host


def preview_request(line: str, body: HttpIn) -> str:
    """Everything the agent chose, in full: the owner must not approve something they were not shown."""
    parts = [line, *(f"{name}: {value}" for name, value in body.headers.items())]
    payload = body.json_body if body.json_body is not None else body.form
    if payload is not None:
        parts.append(json.dumps(payload, ensure_ascii=False, indent=2))
    # Direction overrides and zero-width characters can make text read differently from what is sent.
    return HIDDEN_CHARS.sub(lambda m: f"\\u{ord(m[0]):04x}", "\n".join(parts))


def refuse(message: str, status: int = 403) -> HTTPException:
    return HTTPException(status, message)


class Broker:
    """Performs work with secrets on behalf of agents. No method returns a secret value."""

    def __init__(self, vault: Vault, notify: Callable[[], None] = lambda: None):
        self.vault = vault
        self.notify = notify
        self.pending: dict[str, Approval] = {}
        self.clients: dict[tuple, httpx.AsyncClient] = {}
        self.tls = ssl.create_default_context()

    def reset(self) -> None:
        """Called when the vault locks: refuse what is waiting and forget upstream sessions."""
        for approval in self.pending.values():
            if not approval.answer.done():
                approval.answer.set_result(False)
        for client in self.clients.values():
            asyncio.ensure_future(client.aclose())
        self.clients = {}

    # access

    def granted(self, agent: dict, kind: str, ref: str) -> dict:
        record = self.vault.find(kind, ref)
        if record is None or record["id"] not in agent["grants"]:
            # Same answer for both cases, so names cannot be probed.
            self.vault.log(agent["name"], "refused", ref[:80], "no permission", ok=False)
            raise refuse(f"'{ref[:80]}' is not available to this agent. Use the list to see what is.")
        return record

    async def approve(self, request: Request, agent: dict, records: list[tuple[str, dict]],
                      write: bool, action: str, detail: str) -> None:
        level = max(STRICTNESS[agent["grants"][record["id"]]] for _, record in records)
        if level == 0 or (level == 1 and not write):
            return
        if sum(a.agent == agent["name"] for a in self.pending.values()) >= MAX_PENDING:
            raise refuse("Too many requests are waiting for approval", 429)
        target = ", ".join(record["name"] for _, record in records)
        approval = Approval(agent["name"], action, target, detail, asyncio.get_running_loop().create_future())
        self.pending[approval.id] = approval
        self.notify()
        deadline = time.monotonic() + APPROVAL_WAIT
        try:
            while not approval.answer.done() and time.monotonic() < deadline:
                await asyncio.wait({approval.answer}, timeout=1)
                if await request.is_disconnected():
                    raise refuse("The agent went away", 499)
        finally:
            del self.pending[approval.id]
        if not approval.answer.done():
            self.vault.log(agent["name"], "approval timed out", target, detail, ok=False)
            raise refuse("The owner did not answer in time. Ask them to open AI Vault, then try again.", 408)
        if not approval.answer.result():
            if self.vault.unlocked:
                self.vault.log(agent["name"], "denied by owner", target, detail, ok=False)
            raise refuse("The owner denied this request")
        # The approval covers what the owner saw. If anything changed meanwhile, start over.
        same = self.vault.get("agent", agent["id"]) is agent and all(
            self.vault.get(kind, record["id"]) is record for kind, record in records
        )
        if not same:
            raise refuse("Permissions changed while waiting. Try again.", 409)

    # HTTP

    def _fill_body(self, value, items: dict[str, tuple[dict, dict]], path: str):
        if isinstance(value, dict):
            return {k: self._fill_body(v, items, path) for k, v in value.items()}
        if isinstance(value, list):
            return [self._fill_body(v, items, path) for v in value]
        if not isinstance(value, str) or not PLACEHOLDER.search(value):
            return value
        whole = PLACEHOLDER.fullmatch(value)
        if whole is None:
            raise refuse("A placeholder must be the whole value, not part of a longer text", 422)
        name, _, field_name = whole[1].rpartition(".")
        if not name and len(items) == 1:
            name = next(iter(items))
        if name.casefold() not in items:
            raise refuse(f"Unknown placeholder {value}. Write {{{{Credential name.field}}}}", 422)
        item, fields = items[name.casefold()]
        if path not in item["body_paths"]:
            raise refuse(f"'{item['name']}' may not be placed in the body of {path}. The owner can allow this path.")
        if field_name not in fields:
            raise refuse(f"'{item['name']}' has no field '{field_name}'", 422)
        return fields[field_name]

    def _secret_headers(self, loaded: list[tuple[dict, dict]]) -> dict[str, str]:
        headers: dict[str, str] = {}
        for item, fields in loaded:
            values = {**fields, "basic": basic_auth(fields)}
            for name, template in item["headers"].items():
                if name.lower() in headers:
                    raise refuse(f"Two credentials both set the header {name}", 422)
                value = FIELD_REF.sub(lambda m: values[m[1]], template)
                if re.search(r"[\r\n\0]", value):
                    raise refuse(f"The value stored in '{item['name']}' has a line break and cannot go in a header", 422)
                headers[name.lower()] = value
        return headers

    def _client(self, agent: dict, records: list[dict]) -> httpx.AsyncClient:
        # Kept per agent and credential: reuses connections, and login cookies stay in here.
        key = (agent["id"], *sorted(r["id"] for r in records))
        if key not in self.clients:
            self.clients[key] = httpx.AsyncClient(verify=self.tls, trust_env=False, follow_redirects=False, timeout=60)
        return self.clients[key]

    async def http(self, request: Request, agent: dict, body: HttpIn) -> dict:
        records = list({r["id"]: r for r in (self.granted(agent, "item", ref) for ref in body.credentials)}.values())
        try:
            url = httpx.URL(body.url)
        except httpx.InvalidURL:
            raise refuse("Not a valid URL", 422) from None
        if url.scheme not in ("http", "https") or not url.host or url.userinfo:
            raise refuse("Use a full http(s) URL without a user name in it", 422)
        path = url.raw_path.decode("ascii").partition("?")[0]
        shown = f"{body.method} {url.scheme}://{url.netloc.decode('ascii')}{path}"
        for record in records:
            if not any(origin_allows(o, url) for o in record["origins"]):
                self.vault.log(agent["name"], "refused", record["name"], f"{shown} (host not allowed)", ok=False)
                allowed = ", ".join(record["origins"]) or "none"
                raise refuse(f"'{record['name']}' may not be sent to {url.host}. Allowed: {allowed}")
        reserved = BLOCKED_HEADERS | {h.lower() for r in records for h in r["headers"]}
        for name, value in body.headers.items():
            if name.strip().lower() in reserved:
                raise refuse(f"The header {name} is not yours to set. The vault adds credentials by itself.", 422)
            if not re.fullmatch(r"[A-Za-z0-9-]+", name) or re.search(r"[\r\n\0]", value):
                raise refuse(f"Not a valid header: {name}", 422)

        payload = body.json_body if body.json_body is not None else body.form
        preview = preview_request(shown + (f"?{url.query.decode('ascii')}" if url.query else ""), body)
        await self.approve(request, agent, [("item", r) for r in records],
                           body.method not in READ_METHODS, "HTTP request", preview)

        loaded = [(r, self.vault.secret(r["id"])) for r in records]
        redact = Redactor(loaded)
        filled = self._fill_body(payload, {r["name"].casefold(): (r, s) for r, s in loaded}, path)
        headers = {**body.headers, **self._secret_headers(loaded)}
        content = {"json": filled} if body.json_body is not None else {"data": filled} if body.form is not None else {}
        started = time.perf_counter()
        target = ", ".join(r["name"] for r in records)
        try:
            async with self._client(agent, records).stream(body.method, url, headers=headers, **content) as response:
                data, truncated = await self._read(response)
        except httpx.HTTPError as error:
            self.vault.log(agent["name"], "http", target, f"{shown} ({type(error).__name__})", ok=False)
            raise refuse(redact(f"Request failed: {type(error).__name__}: {error}"), 502) from None
        self.vault.log(agent["name"], "http", target, f"{shown} -> {response.status_code}", ok=response.status_code < 400)

        kind = response.headers.get("content-type", "")
        result = {
            "status": response.status_code,
            "headers": {k: redact(v) for k, v in response.headers.items()
                        if k in SHOWN_HEADERS or k.startswith("x-ratelimit")},
            "ms": round((time.perf_counter() - started) * 1000),
        }
        if not data or TEXT_TYPE.match(kind.lower()):
            result["body"] = redact.clean(data, response.encoding or "utf-8", truncated)
            result["truncated"] = truncated
        else:
            result["body_omitted"] = f"{kind or 'unknown type'}, {len(data)} bytes. Only text responses are returned."
        return result

    @staticmethod
    async def _read(response: httpx.Response) -> tuple[bytes, bool]:
        data = bytearray()
        async for chunk in response.aiter_bytes():
            data += chunk
            if len(data) > MAX_OUTPUT:
                return bytes(data[:MAX_OUTPUT]), True
        return bytes(data), False

    # commands

    async def run(self, request: Request, agent: dict, body: RunIn) -> dict:
        command = self.granted(agent, "command", body.command)
        items = {e["item"]: self.vault.get("item", e["item"]) for e in command["env"].values()}
        await self.approve(request, agent, [("command", command)], True, "Run command", " ".join(command["argv"]))
        loaded = {rid: (item, self.vault.secret(rid)) for rid, item in items.items()}
        redact = Redactor(list(loaded.values()))
        env = command_env()
        for name, source in command["env"].items():
            value = loaded[source["item"]][1].get(source["field"])
            if value is None:
                raise refuse(f"The field for {name} no longer exists. The owner has to fix this command.", 409)
            env[name] = value
        try:
            process = await asyncio.create_subprocess_exec(
                *command["argv"], cwd=command["cwd"] or Path.home(), env=env, **new_group(),
                stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
            )
        except OSError as error:
            self.vault.log(agent["name"], "command", command["name"], f"could not start: {error.strerror}", ok=False)
            raise refuse(f"The command could not start: {error.strerror}", 502) from None

        output = bytearray()
        truncated = timed_out = False

        async def collect():
            nonlocal truncated
            while chunk := await process.stdout.read(65536):
                room = MAX_OUTPUT - len(output)
                truncated |= len(chunk) > room
                output.extend(chunk[:room])
            await process.wait()

        try:
            await asyncio.wait_for(collect(), command["timeout"])
        except TimeoutError:
            timed_out = True
        finally:
            # Also reached when the agent disconnects; nothing may keep running with the secret.
            await kill_group(process)
        await process.wait()
        ok = process.returncode == 0 and not timed_out
        if self.vault.unlocked:
            outcome = "timed out" if timed_out else f"exit {process.returncode}"
            self.vault.log(agent["name"], "command", command["name"], outcome, ok=ok)
        return {"exit_code": process.returncode, "timed_out": timed_out, "truncated": truncated,
                "output": redact.clean(bytes(output), "utf-8", truncated or timed_out)}


def agent_router(broker: Broker, sessions, bearer) -> tuple[APIRouter, APIRouter]:
    vault = broker.vault

    def current_agent(request: Request) -> dict:
        sessions.expire()
        agent = vault.agent_by_token(bearer(request))
        if agent is None or not agent["enabled"] or (agent["expires_at"] and agent["expires_at"] < time.time()):
            raise HTTPException(401, "This agent token is not valid")
        return agent

    agents = APIRouter(prefix="/agent/v1")
    owner = APIRouter(prefix="/api", dependencies=[Depends(sessions.check)])

    def describe_item(item: dict, agent: dict) -> dict:
        grants = agent["grants"]
        return {
            "name": item["name"], "type": item["type"], "keys": keys(item), "fields": item["fields"],
            "allowed_hosts": item["origins"], "sets_headers": list(item["headers"]),
            "body_placeholders_allowed_at": item["body_paths"], "owner_approval": grants[item["id"]],
            "used_by_commands": [c["name"] for c in vault.all("command")
                                 if c["id"] in grants and any(e["item"] == item["id"] for e in c["env"].values())],
        }

    def describe_command(command: dict, agent: dict) -> dict:
        return {"name": command["name"], "type": "command", "description": command["description"],
                "owner_approval": agent["grants"][command["id"]]}

    def allowed(kind: str, agent: dict) -> list[dict]:
        return [r for r in vault.all(kind) if r["id"] in agent["grants"]]

    @agents.get("/list")
    async def available(agent: dict = Depends(current_agent)):
        return {"credentials": [describe_item(i, agent) for i in allowed("item", agent)],
                "commands": [describe_command(c, agent) for c in allowed("command", agent)]}

    @agents.post("/search")
    async def find(body: SearchIn, agent: dict = Depends(current_agent)):
        entries = [(describe_item(i, agent), item_text(i)) for i in allowed("item", agent)]
        entries += [(describe_command(c, agent), f"command {c['name']} {c['description']}") for c in allowed("command", agent)]
        return {"results": search(body.query, entries)}

    @agents.post("/http")
    async def http(body: HttpIn, request: Request, agent: dict = Depends(current_agent)):
        return await broker.http(request, agent, body)

    @agents.post("/run")
    async def run(body: RunIn, request: Request, agent: dict = Depends(current_agent)):
        return await broker.run(request, agent, body)

    @owner.get("/approvals")
    async def approvals():
        return [a.view() for a in broker.pending.values()]

    @owner.post("/approvals/{rid}", status_code=204)
    async def decide(rid: str, body: DecisionIn):
        approval = broker.pending.get(rid)
        if approval is None or approval.answer.done():
            raise HTTPException(404, "This request is no longer waiting")
        approval.answer.set_result(body.approve)

    return agents, owner
