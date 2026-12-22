import sys

import pytest
from conftest import PASSWORD

from aivault import api as api_module


def test_every_owner_route_needs_a_session(api):
    checked = 0
    for method, path in [("GET", "/api/info"), ("GET", "/api/items"), ("POST", "/api/items"), ("PUT", "/api/items/x"),
                         ("DELETE", "/api/items/x"), ("GET", "/api/items/x/secret"), ("GET", "/api/agents"),
                         ("POST", "/api/agents"), ("PUT", "/api/agents/x"), ("POST", "/api/agents/x/token"),
                         ("DELETE", "/api/agents/x"), ("GET", "/api/commands"), ("POST", "/api/commands"),
                         ("PUT", "/api/commands/x"), ("DELETE", "/api/commands/x"), ("GET", "/api/audit"),
                         ("POST", "/api/lock"), ("POST", "/api/password"), ("POST", "/api/signout")]:
        api(method, path, token="wrong", status=401)
        checked += 1
    assert checked == 19


def test_setup_runs_once_and_requires_long_password(api):
    api("POST", "/api/setup", {"password": "another password"}, status=409)
    answer = api("POST", "/api/setup", {"password": "short-pw"}, status=422)
    assert "short-pw" not in str(answer)


def test_wrong_passwords_slow_down(api):
    api("POST", "/api/lock", status=204)
    for _ in range(3):
        api("POST", "/api/unlock", {"password": "bad"}, status=403)
    api("POST", "/api/unlock", {"password": PASSWORD}, status=429)
    api.app.state.sessions.retry_at = 0
    api.token = api("POST", "/api/unlock", {"password": PASSWORD})["token"]
    assert any(e["action"] == "wrong password" and "3 failed" in e["detail"] for e in api("GET", "/api/audit"))


def test_idle_session_ends_but_vault_stays_open(api, monkeypatch):
    api("GET", "/api/items")
    monkeypatch.setattr(api_module, "SESSION_IDLE", -1)
    api("GET", "/api/items", status=401)
    assert api("GET", "/api/status")["unlocked"]


def test_background_polling_does_not_extend_session(api):
    active = api.app.state.sessions.active
    # An older timestamp, because the Windows clock may not move between two requests.
    for digest in active:
        active[digest] -= 60
    before = dict(active)
    api("GET", "/api/items", headers={"X-Background": "1"})
    assert active == before
    api("GET", "/api/items")
    assert active != before


def test_auto_lock(api):
    api.app.state.sessions.unlocked_at -= 13 * 3600
    api("GET", "/api/items", status=401)
    assert not api("GET", "/api/status")["unlocked"]


def test_item_lists_never_carry_values(api, github):
    assert "ghp_supersecret" not in str(github) + str(api("GET", "/api/items"))
    assert api("GET", f"/api/items/{github['id']}/secret") == {"token": "ghp_supersecret"}


def test_edit_keeps_omitted_fields(api):
    item = api("POST", "/api/items", {"name": "Shop", "type": "login",
                                      "fields": {"username": "me", "password": "pw-value"}}, status=201)
    url = f"/api/items/{item['id']}"
    api("PUT", url, {"name": "Shop 2", "type": "login", "fields": {"username": "you"}})
    assert api("GET", url + "/secret") == {"username": "you", "password": "pw-value"}
    api("PUT", url, {"name": "Shop 2", "type": "login", "fields": {"username": None}})
    assert api("GET", url + "/secret") == {"password": "pw-value"}


def test_card_hint_shows_last_four(api):
    item = api("POST", "/api/items", {"name": "Visa", "type": "card", "fields": {"number": "4242424242424242"}}, status=201)
    assert item["hint"] == "•••• 4242" and "42424242" not in str(item)


@pytest.mark.parametrize("change", [
    {"origins": ["*.com"]}, {"origins": ["*"]}, {"origins": ["https://a.com/path"]}, {"origins": ["a.com@evil.com"]},
    {"headers": {"X-Key": "{missing}"}}, {"headers": {"Host": "x"}}, {"headers": {"A": "b\r\nC: d"}},
    {"body_paths": ["login"]}, {"fields": {"basic": "x"}}, {"fields": {}}, {"extra": 1},
])
def test_bad_items_are_refused(api, change):
    api("POST", "/api/items", {"name": "Bad", "type": "api_token", "fields": {"token": "t"}} | change, status=422)


def test_names_are_unique_across_items_and_commands(api, github):
    api("POST", "/api/items", {"name": "github", "type": "note", "fields": {"text": "x"}}, status=409)
    api("POST", "/api/commands", {"name": "GITHUB", "argv": [sys.executable]}, status=409)


def test_deleting_an_item_cleans_grants_and_protects_commands(api, github):
    agent = api("POST", "/api/agents", {"name": "claude", "grants": {github["id"]: "never"}}, status=201)
    assert "token_hash" not in agent and agent["token"].startswith("aiv_")
    command = api("POST", "/api/commands", {"name": "Deploy", "argv": [sys.executable],
                                            "env": {"TOKEN": {"item": github["id"], "field": "token"}}}, status=201)
    api("DELETE", f"/api/items/{github['id']}", status=409)
    api("DELETE", f"/api/commands/{command['id']}", status=204)
    api("DELETE", f"/api/items/{github['id']}", status=204)
    assert api("GET", "/api/agents")[0]["grants"] == {}


def test_change_password(api):
    api("POST", "/api/password", {"old": "bad", "new": "a new long password"}, status=403)
    api("POST", "/api/password", {"old": PASSWORD, "new": "a new long password"}, status=204)
    api("POST", "/api/lock", status=204)
    api("POST", "/api/unlock", {"password": PASSWORD}, status=403)
    api("POST", "/api/unlock", {"password": "a new long password"})


def test_foreign_host_header_is_refused(api):
    r = api.http.get("/api/status", headers={"Host": "evil.example"})
    assert r.status_code == 400
