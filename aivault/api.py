import asyncio
import base64
import hashlib
import re
import secrets
import sys
import time
from pathlib import Path

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from starlette.datastructures import MutableHeaders
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .broker import Broker, agent_router
from .models import FIELD_REF, SERVER_FIELDS, SERVER_TYPES, AgentIn, CommandIn, ItemIn, PasswordIn, SetupIn, UnlockIn
from .platforms import WINDOWS
from .store import Locked, Vault, WrongPassword, new_id, token_hash

SESSION_IDLE = 15 * 60
FREE_ATTEMPTS = 3
MAX_DELAY = 60
HOSTS = ["localhost", "aivault.localhost", "127.0.0.1"]


class Sessions:
    """Owner sessions and vault lifetime. Tokens travel in a header, so other sites cannot replay them."""

    def __init__(self, vault: Vault, auto_lock: float, on_lock=lambda: None):
        self.vault = vault
        self.auto_lock = auto_lock
        self.on_lock = on_lock
        self.active: dict[str, float] = {}
        self.unlocked_at = 0.0
        self.failures = 0
        self.failures_to_log = 0
        self.retry_at = 0.0
        self.kdf_slot = asyncio.Lock()

    def expire(self) -> None:
        if self.vault.unlocked and time.monotonic() - self.unlocked_at > self.auto_lock:
            self.lock()

    def lock(self) -> None:
        self.active.clear()
        self.vault.lock()
        self.on_lock()

    def open(self) -> str:
        token = secrets.token_urlsafe(32)
        self.active[token_hash(token)] = time.monotonic()
        return token

    def check(self, request: Request) -> str:
        self.expire()
        digest = token_hash(bearer(request))
        seen = self.active.get(digest)
        now = time.monotonic()
        if seen is None or not self.vault.unlocked or now - seen > SESSION_IDLE:
            self.active.pop(digest, None)
            raise HTTPException(401, "Sign in again")
        # Background polling must not keep an abandoned tab signed in.
        if request.headers.get("x-background") != "1":
            self.active[digest] = now
        return digest

    async def guarded(self, action, *args) -> None:
        """Run one password check at a time, slowing down after repeated failures."""
        wait = self.retry_at - time.monotonic()
        if wait > 0:
            raise HTTPException(429, f"Too many attempts. Try again in {int(wait) + 1} seconds",
                                {"Retry-After": str(int(wait) + 1)})
        if self.kdf_slot.locked():
            raise HTTPException(429, "Another password check is running")
        async with self.kdf_slot:
            try:
                await asyncio.to_thread(action, *args)
            except WrongPassword:
                self.failures += 1
                self.failures_to_log += 1
                if self.failures >= FREE_ATTEMPTS:
                    delay = min(2 ** (self.failures - FREE_ATTEMPTS + 1), MAX_DELAY)
                    self.retry_at = time.monotonic() + delay
                raise HTTPException(403, "Wrong password") from None
            self.failures = 0


def bearer(request: Request) -> str:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(401, "Missing token")
    return token


def found(record: dict | None) -> dict:
    if record is None:
        raise HTTPException(404, "Not found")
    return record


def hint(item_type: str, fields: dict[str, str]) -> str:
    if item_type == "card" and len(fields.get("number", "")) >= 12:
        return "•••• " + fields["number"][-4:]
    if item_type in SERVER_TYPES and "host" in fields:
        return ":".join(fields[f] for f in ("host", "port") if f in fields)
    return fields.get("username", "")


def owner_router(vault: Vault, sessions: Sessions) -> tuple[APIRouter, APIRouter]:
    public = APIRouter(prefix="/api")
    owner = APIRouter(prefix="/api", dependencies=[Depends(sessions.check)])

    def unique_name(kind: str, name: str, rid: str | None = None) -> None:
        # Agents may refer to records by name, so a name has to mean one thing across items and commands.
        kinds = ("agent",) if kind == "agent" else ("item", "command")
        for other in kinds:
            match = vault.find(other, name)
            if match and match["id"] != rid:
                raise HTTPException(409, f"The name '{name}' is already used")

    @public.get("/status")
    async def status():
        sessions.expire()
        return {"initialized": vault.initialized, "unlocked": vault.unlocked}

    @public.post("/setup", status_code=201)
    async def setup(body: SetupIn):
        if vault.initialized:
            raise HTTPException(409, "The vault already exists")
        await sessions.guarded(vault.setup, body.password)
        sessions.unlocked_at = time.monotonic()
        vault.log("owner", "vault created")
        return {"token": sessions.open()}

    @public.post("/unlock")
    async def unlock(body: UnlockIn):
        if not vault.initialized:
            raise HTTPException(409, "Create the vault first")
        await sessions.guarded(vault.unlock, body.password)
        sessions.unlocked_at = time.monotonic()
        if sessions.failures_to_log:
            vault.log("unknown", "wrong password", detail=f"{sessions.failures_to_log} failed attempts", ok=False)
            sessions.failures_to_log = 0
        vault.log("owner", "unlocked")
        return {"token": sessions.open()}

    @owner.post("/lock", status_code=204)
    async def lock():
        vault.log("owner", "locked")
        sessions.lock()

    @owner.post("/signout", status_code=204)
    async def signout(request: Request):
        sessions.active.pop(token_hash(bearer(request)), None)

    @owner.post("/password", status_code=204)
    async def password(body: PasswordIn, request: Request):
        await sessions.guarded(vault.change_password, body.old, body.new)
        current = token_hash(bearer(request))
        sessions.active = {k: v for k, v in sessions.active.items() if k == current}
        vault.log("owner", "password changed")

    @owner.get("/info")
    async def info():
        return {"program": str(Path(sys.executable).with_name("aivault.exe" if WINDOWS else "aivault"))}

    # items

    def save_item(body: ItemIn, current: dict | None) -> dict:
        unique_name("item", body.name, current and current["id"])
        fields = vault.secret(current["id"]) if current else {}
        for name, value in body.fields.items():
            if value:
                fields[name] = value
            elif value is None:
                fields.pop(name, None)
        if not fields:
            raise HTTPException(422, "Fill in at least one field")
        for template in body.headers.values():
            for ref in FIELD_REF.findall(template):
                needed = ("username", "password") if ref == "basic" else (ref,)
                if any(n not in fields for n in needed):
                    raise HTTPException(422, f"Header uses {{{ref}}}, but this item has no such field")
        record = {
            "id": current["id"] if current else new_id(),
            "name": body.name,
            "type": body.type,
            "fields": sorted(fields),
            "hint": hint(body.type, fields),
            "public": {f: fields[f] for f in SERVER_FIELDS if body.type in SERVER_TYPES and f in fields},
            "origins": body.origins,
            "headers": body.headers,
            "body_paths": body.body_paths,
            "created": current["created"] if current else time.time(),
        }
        vault.put("item", record, fields)
        vault.log("owner", "item changed" if current else "item added", body.name)
        return record

    @owner.get("/items")
    async def items():
        return vault.all("item")

    @owner.post("/items", status_code=201)
    async def add_item(body: ItemIn):
        return save_item(body, None)

    @owner.put("/items/{rid}")
    async def edit_item(rid: str, body: ItemIn):
        return save_item(body, found(vault.get("item", rid)))

    @owner.get("/items/{rid}/secret")
    async def reveal(rid: str):
        item = found(vault.get("item", rid))
        vault.log("owner", "secret viewed", item["name"])
        return vault.secret(rid)

    def drop_grants(rid: str) -> None:
        for agent in vault.all("agent"):
            if rid in agent["grants"]:
                grants = {k: v for k, v in agent["grants"].items() if k != rid}
                vault.put("agent", {**agent, "grants": grants})

    @owner.delete("/items/{rid}", status_code=204)
    async def delete_item(rid: str):
        item = found(vault.get("item", rid))
        users = [c["name"] for c in vault.all("command") if any(e["item"] == rid for e in c["env"].values())]
        if users:
            raise HTTPException(409, f"Still used by command: {', '.join(users)}")
        drop_grants(rid)
        vault.delete("item", rid)
        vault.log("owner", "item deleted", item["name"])

    # commands

    def save_command(body: CommandIn, current: dict | None) -> dict:
        unique_name("command", body.name, current and current["id"])
        if not Path(body.argv[0]).is_absolute():
            raise HTTPException(422, "Use the full path of the program, for example /usr/bin/psql")
        if body.cwd and not Path(body.cwd).is_dir():
            raise HTTPException(422, "The working directory does not exist")
        for env in body.env.values():
            item = vault.get("item", env.item)
            if item is None or env.field not in item["fields"]:
                raise HTTPException(422, "An environment variable points to a missing item or field")
        record = body.model_dump() | {
            "id": current["id"] if current else new_id(),
            "created": current["created"] if current else time.time(),
        }
        vault.put("command", record)
        vault.log("owner", "command changed" if current else "command added", body.name)
        return record

    @owner.get("/commands")
    async def commands():
        return vault.all("command")

    @owner.post("/commands", status_code=201)
    async def add_command(body: CommandIn):
        return save_command(body, None)

    @owner.put("/commands/{rid}")
    async def edit_command(rid: str, body: CommandIn):
        return save_command(body, found(vault.get("command", rid)))

    @owner.delete("/commands/{rid}", status_code=204)
    async def delete_command(rid: str):
        command = found(vault.get("command", rid))
        drop_grants(rid)
        vault.delete("command", rid)
        vault.log("owner", "command deleted", command["name"])

    # agents

    def agent_view(agent: dict) -> dict:
        return {k: v for k, v in agent.items() if k != "token_hash"}

    def save_agent(body: AgentIn, current: dict | None, digest: str) -> dict:
        unique_name("agent", body.name, current and current["id"])
        for rid in body.grants:
            if vault.get("item", rid) is None and vault.get("command", rid) is None:
                raise HTTPException(422, "A permission points to a missing item or command")
        record = body.model_dump() | {
            "id": current["id"] if current else new_id(),
            "created": current["created"] if current else time.time(),
            "token_hash": digest,
        }
        vault.put("agent", record)
        vault.log("owner", "agent changed" if current else "agent added", body.name)
        return agent_view(record)

    @owner.get("/agents")
    async def agents():
        return [agent_view(a) for a in vault.all("agent")]

    @owner.post("/agents", status_code=201)
    async def add_agent(body: AgentIn):
        token = "aiv_" + secrets.token_urlsafe(32)
        return {**save_agent(body, None, token_hash(token)), "token": token}

    @owner.put("/agents/{rid}")
    async def edit_agent(rid: str, body: AgentIn):
        current = found(vault.get("agent", rid))
        return save_agent(body, current, current["token_hash"])

    @owner.post("/agents/{rid}/token")
    async def new_token(rid: str):
        agent = found(vault.get("agent", rid))
        token = "aiv_" + secrets.token_urlsafe(32)
        vault.put("agent", {**agent, "token_hash": token_hash(token)})
        vault.log("owner", "agent token replaced", agent["name"])
        return {"token": token}

    @owner.delete("/agents/{rid}", status_code=204)
    async def delete_agent(rid: str):
        agent = found(vault.get("agent", rid))
        vault.delete("agent", rid)
        vault.log("owner", "agent deleted", agent["name"])

    @owner.get("/audit")
    async def audit(limit: int = 200):
        return vault.audit(min(max(limit, 1), 1000))

    return public, owner


def content_security_policy(html: str) -> str:
    """Allow only the inline scripts that the Nuxt build produced."""
    inline = re.findall(r"<script(?![^>]*\ssrc=)[^>]*>(.*?)</script>", html, re.S)
    hashes = {base64.b64encode(hashlib.sha256(s.encode()).digest()).decode() for s in inline if s}
    scripts = " ".join(["'self'", *(f"'sha256-{h}'" for h in sorted(hashes))])
    # Nuxt UI writes its colour variables into a <style> tag at runtime.
    return (f"default-src 'none'; script-src {scripts}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


def mount_web(app: FastAPI, web: Path) -> str:
    shell = web / "200.html"
    if not shell.exists():
        return "default-src 'none'; frame-ancestors 'none'"
    # A fixed map built at startup: request paths never reach the filesystem.
    files = {f"/{p.relative_to(web).as_posix()}": p for p in web.rglob("*") if p.is_file()}

    @app.get("/{path:path}", include_in_schema=False)
    async def page(path: str):
        if path.startswith(("api/", "agent/")):
            raise HTTPException(404, "Not found")
        file = files.get(f"/{path}")
        if file is None and path.startswith("_"):
            raise HTTPException(404, "Not found")
        cache = "public, max-age=31536000, immutable" if path.startswith("_nuxt/") else "no-cache"
        return FileResponse(file or shell, headers={"Cache-Control": cache})

    return content_security_policy(shell.read_bytes().decode())


class SecurityHeaders:
    def __init__(self, app, csp: str):
        self.app = app
        self.extra = {
            "Content-Security-Policy": csp,
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Resource-Policy": "same-origin",
        }

    async def __call__(self, scope, receive, send):
        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers.setdefault("Cache-Control", "no-store")
                headers.update(self.extra)
            await send(message)

        await self.app(scope, receive, send_with_headers if scope["type"] == "http" else send)


def create_app(vault: Vault, web: Path, auto_lock: float = 12 * 3600, notify=lambda: None) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    broker = Broker(vault, notify)
    sessions = Sessions(vault, auto_lock, broker.reset)
    app.state.sessions = sessions
    for router in (*owner_router(vault, sessions), *agent_router(broker, sessions, bearer)):
        app.include_router(router)
    csp = mount_web(app, web)

    @app.exception_handler(Locked)
    async def locked(request, exc):
        return JSONResponse({"detail": "The vault is locked. Ask the owner to unlock it."}, 423)

    @app.exception_handler(RequestValidationError)
    async def invalid(request, exc: RequestValidationError):
        # The default handler echoes the input, which may hold a password.
        problems = [f"{'.'.join(str(p) for p in e['loc'][1:])}: {e['msg']}" for e in exc.errors()]
        return JSONResponse({"detail": "; ".join(problems)}, 422)

    app.add_middleware(TrustedHostMiddleware, allowed_hosts=HOSTS)
    app.add_middleware(SecurityHeaders, csp=csp)
    return app
