import base64
import json
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from aivault import broker as broker_module

TOKEN = "ghp_supersecret"


@pytest.fixture
def upstream():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def handle_any(self):
            body = self.rfile.read(int(self.headers.get("content-length", 0))).decode()
            seen.append({"method": self.command, "path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body})
            auth = self.headers.get("authorization", "")
            kind, status, extra = "application/json", 200, {}
            # An unfriendly server that reflects what it received in several encodings.
            reply = json.dumps({"auth": auth, "b64": base64.b64encode(TOKEN.encode()).decode(),
                                "hex": TOKEN.encode().hex(), "body": body})
            if self.path == "/redirect":
                status, extra = 302, {"Location": f"http://evil.example/?t={TOKEN}"}
            elif self.path == "/login":
                extra = {"Set-Cookie": "sid=session-cookie; Path=/"}
            elif self.path == "/image":
                kind = "image/png"
            elif self.path == "/big":
                reply = "x" * (broker_module.MAX_OUTPUT - 5) + TOKEN
            data = reply.encode()
            self.send_response(status)
            for k, v in {"Content-Type": kind, "Content-Length": str(len(data)), **extra}.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_DELETE = handle_any

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    server.seen = seen
    server.url = f"http://127.0.0.1:{server.server_port}"
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def item(api, upstream):
    return api("POST", "/api/items", {"name": "GitHub", "type": "api_token", "fields": {"token": TOKEN},
                                      "origins": [upstream.url], "headers": {"Authorization": "Bearer {token}"}}, status=201)


def make_agent(api, grants, **extra):
    return api("POST", "/api/agents", {"name": "claude", "grants": grants, **extra}, status=201)


@pytest.fixture
def agent(api, item):
    return make_agent(api, {item["id"]: "never"})


def call(api, agent, url, status=200, **body):
    return api("POST", "/agent/v1/http", {"credentials": ["GitHub"], "url": url, **body}, token=agent["token"], status=status)


def test_server_gets_secret_but_agent_does_not(api, agent, upstream):
    result = call(api, agent, upstream.url + "/me")
    assert upstream.seen[0]["headers"]["authorization"] == f"Bearer {TOKEN}"
    text = json.dumps(result)
    assert result["status"] == 200 and "[hidden:GitHub.token]" in text
    for form in (TOKEN, base64.b64encode(TOKEN.encode()).decode(), TOKEN.encode().hex()):
        assert form not in text


def test_agent_has_no_route_to_values(api, agent, item):
    listing = api("GET", "/agent/v1/list", token=agent["token"])
    assert listing["credentials"][0]["name"] == "GitHub" and TOKEN not in str(listing)
    for path in ("/api/items", f"/api/items/{item['id']}/secret", "/api/approvals", "/api/audit"):
        api("GET", path, token=agent["token"], status=401)
    # An owner session is not an agent either.
    api("GET", "/agent/v1/list", status=401)


@pytest.mark.parametrize("url", [
    "http://evil.example/", "https://127.0.0.1/", "http://127.0.0.1:1/", "http://127.0.0.1@evil.example/",
    "http://localhost/", "ftp://127.0.0.1/", "file:///etc/passwd", "/me",
])
def test_other_destinations_are_refused(api, agent, upstream, url):
    result = api.http.post("/agent/v1/http", json={"credentials": ["GitHub"], "url": url},
                           headers={"Authorization": f"Bearer {agent['token']}"})
    assert result.status_code in (403, 422) and upstream.seen == []


@pytest.mark.parametrize("origin,url,ok", [
    ("https://*.example.com", "https://api.example.com/", True),
    ("https://*.example.com", "https://a.b.example.com/", True),
    ("https://*.example.com", "https://example.com/", False),
    ("https://*.example.com", "https://.example.com/", False),
    ("https://*.example.com", "https://evilexample.com/", False),
    ("https://example.com", "https://example.com.evil.com/", False),
    ("https://example.com", "http://example.com/", False),
    ("https://example.com", "https://EXAMPLE.com:443/", True),
    ("https://example.com", "https://example.com:8443/", False),
])
def test_origin_matching(origin, url, ok):
    try:
        parsed = broker_module.httpx.URL(url)
    except broker_module.httpx.InvalidURL:
        assert not ok
        return
    assert broker_module.origin_allows(origin, parsed) is ok


def test_redirects_are_reported_not_followed(api, agent, upstream):
    result = call(api, agent, upstream.url + "/redirect")
    assert result["status"] == 302 and TOKEN not in str(result) and len(upstream.seen) == 1


@pytest.mark.parametrize("header", ["Authorization", "range", "Cookie", "Host", "X-HTTP-Method-Override"])
def test_agent_cannot_set_sensitive_headers(api, agent, upstream, header):
    call(api, agent, upstream.url, headers={header: "x"}, status=422)
    assert upstream.seen == []


def test_placeholders_only_work_whole_and_at_allowed_paths(api, upstream):
    card = api("POST", "/api/items", {"name": "Visa", "type": "card", "origins": [upstream.url], "body_paths": ["/pay"],
               "fields": {"number": "4242424242424242", "cvv": "123", "holder": "H I"}}, status=201)
    agent = make_agent(api, {card["id"]: "never"})
    send = lambda path, body, status=200: api("POST", "/agent/v1/http", {
        "credentials": ["Visa"], "method": "POST", "url": upstream.url + path, "json": body}, token=agent["token"], status=status)
    result = send("/pay", {"card": {"n": "{{Visa.number}}", "c": "{{cvv}}", "h": "{{ visa.holder }}"}, "order": 91234})
    assert json.loads(upstream.seen[0]["body"]) == {"card": {"n": "4242424242424242", "c": "123", "h": "H I"}, "order": 91234}
    assert "4242424242424242" not in str(result) and '"123' not in result["body"] and "91234" in result["body"]
    send("/gists", {"n": "{{Visa.number}}"}, 403)
    send("/pay", {"n": "a{{Visa.number}}"}, 422)
    send("/pay", {"n": "{{Other.number}}"}, 422)
    assert len(upstream.seen) == 1


def test_login_cookies_stay_in_the_vault(api, agent, upstream):
    result = call(api, agent, upstream.url + "/login")
    assert "session-cookie" not in str(result)
    call(api, agent, upstream.url + "/me")
    assert "session-cookie" in upstream.seen[1]["headers"]["cookie"]


def test_binary_and_cut_responses(api, agent, upstream):
    assert "body" not in call(api, agent, upstream.url + "/image")
    big = call(api, agent, upstream.url + "/big")
    assert big["truncated"] and "ghp" not in big["body"]


def test_unknown_and_ungranted_look_the_same(api, agent):
    api("POST", "/api/items", {"name": "Private", "type": "note", "fields": {"text": "x"}}, status=201)
    answers = [api("POST", "/agent/v1/http", {"credentials": [n], "url": "https://a.com"}, token=agent["token"], status=403)
               for n in ("Private", "Missing")]
    assert answers[0]["detail"].replace("Private", "") == answers[1]["detail"].replace("Missing", "")


def test_disabled_expired_replaced_and_locked(api, item, upstream):
    agent = make_agent(api, {item["id"]: "never"})
    base = {"name": "claude", "grants": {item["id"]: "never"}}
    url = f"/api/agents/{agent['id']}"
    for change in ({"enabled": False}, {"expires_at": time.time() - 1}):
        api("PUT", url, base | change)
        call(api, agent, upstream.url, status=401)
    api("PUT", url, base)
    call(api, agent, upstream.url)
    fresh = api("POST", url + "/token")
    call(api, agent, upstream.url, status=401)
    api("POST", "/api/lock", status=204)
    call(api, fresh, upstream.url, status=423)


def wait_for_approval(api):
    for _ in range(100):
        if waiting := api("GET", "/api/approvals"):
            return waiting[0]
        time.sleep(0.02)
    raise AssertionError("no approval appeared")


@pytest.mark.parametrize("approve,status", [(True, 200), (False, 403)])
def test_approval(api, item, upstream, approve, status):
    agent = make_agent(api, {item["id"]: "writes"})
    call(api, agent, upstream.url)
    with ThreadPoolExecutor() as pool:
        job = pool.submit(call, api, agent, upstream.url + "/x", status, method="POST", json={"a": 1})
        waiting = wait_for_approval(api)
        assert waiting["agent"] == "claude" and "/x" in waiting["detail"] and '"a": 1' in waiting["detail"]
        assert len(upstream.seen) == 1
        api("POST", f"/api/approvals/{waiting['id']}", {"approve": approve}, status=204)
        job.result()
    assert len(upstream.seen) == (2 if approve else 1) and api("GET", "/api/approvals") == []


def test_approval_is_void_after_change_or_timeout_or_lock(api, item, upstream, monkeypatch):
    agent = make_agent(api, {item["id"]: "always"})
    with ThreadPoolExecutor() as pool:
        job = pool.submit(call, api, agent, upstream.url, 409)
        waiting = wait_for_approval(api)
        api("PUT", f"/api/agents/{agent['id']}", {"name": "claude", "grants": {}})
        api("POST", f"/api/approvals/{waiting['id']}", {"approve": True}, status=204)
        job.result()
        api("PUT", f"/api/agents/{agent['id']}", {"name": "claude", "grants": {item["id"]: "always"}})
        monkeypatch.setattr(broker_module, "APPROVAL_WAIT", 0)
        call(api, agent, upstream.url, 408)
        monkeypatch.setattr(broker_module, "APPROVAL_WAIT", 30)
        job = pool.submit(call, api, agent, upstream.url, 403)
        wait_for_approval(api)
        api("POST", "/api/lock", status=204)
        job.result()
    assert upstream.seen == []


def command(api, item, argv, **extra):
    return api("POST", "/api/commands", {"name": "Job", "argv": argv, **extra,
               "env": {"TOKEN": {"item": item["id"], "field": "token"}}}, status=201)


def test_command_uses_secret_and_hides_it(api, item, monkeypatch):
    monkeypatch.setenv("OUTSIDE", "leak")
    code = "import os, sys; t = os.environ['TOKEN']; print('len', len(t), t, os.environ.get('OUTSIDE')); sys.exit(3)"
    job = command(api, item, [sys.executable, "-c", code])
    agent = make_agent(api, {job["id"]: "never"})
    result = api("POST", "/agent/v1/run", {"command": "job"}, token=agent["token"])
    assert result["exit_code"] == 3
    assert result["output"].strip() == f"len {len(TOKEN)} [hidden:GitHub.token] None"
    # A command grant does not include the credential it uses.
    call(api, agent, "https://a.com", status=403)
    api("POST", "/agent/v1/run", {"command": "GitHub"}, token=agent["token"], status=403)


def test_command_timeout_kills_children(api, item, tmp_path):
    started, late = tmp_path / "started", tmp_path / "late"
    child = f"import time; open({str(started)!r}, 'w').close(); time.sleep(4); open({str(late)!r}, 'w').close()"
    parent = f"import subprocess, sys; subprocess.run([sys.executable, '-c', {child!r}])"
    job = command(api, item, [sys.executable, "-c", parent], timeout=2)
    agent = make_agent(api, {job["id"]: "never"})
    result = api("POST", "/agent/v1/run", {"command": "Job"}, token=agent["token"])
    assert result["timed_out"] and started.exists()
    time.sleep(4)
    assert not late.exists()


def test_audit_records_use_without_values(api, agent, upstream):
    call(api, agent, upstream.url + "/me?q=1")
    call(api, agent, "https://evil.example/", status=403)
    entries = api("GET", "/api/audit")
    assert entries[0]["ok"] is False and "evil.example" in entries[0]["detail"]
    assert entries[1]["actor"] == "claude" and entries[1]["detail"].endswith("/me -> 200")
    assert TOKEN not in str(entries)


def test_approval_shows_everything_the_agent_chose(api, item, upstream):
    agent = make_agent(api, {item["id"]: "always"})
    body = {"filler": "x" * 9000, "last": "pay \u202eeno on\u200b"}
    with ThreadPoolExecutor() as pool:
        job = pool.submit(call, api, agent, upstream.url + "/x?q=1", 403, method="POST", headers={"X-Mode": "force"}, json=body)
        waiting = wait_for_approval(api)
        api("POST", f"/api/approvals/{waiting['id']}", {"approve": False}, status=204)
        job.result()
    assert "/x?q=1\nX-Mode: force\n" in waiting["detail"]
    assert "x" * 9000 in waiting["detail"] and r"pay \u202eeno on\u200b" in waiting["detail"]


def test_agent_cannot_pose_as_owner(api):
    api("POST", "/api/agents", {"name": " Owner "}, status=422)
