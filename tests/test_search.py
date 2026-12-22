import sys

import pytest
from test_broker import make_agent

from aivault.models import SERVER_TYPES, ItemIn
from aivault.search import TYPE_WORDS

SECRET = "ora-secret-value"


@pytest.fixture
def databases(api):
    def add(name, host):
        return api("POST", "/api/items", {"name": name, "type": "oracle", "fields": {
            "host": host, "port": "1521", "user": "app", "password": SECRET, "service": "ORCL"}}, status=201)
    return {name: add(name, host) for name, host in
            [("Test", "192.168.1.21"), ("Live", "192.168.1.211"), ("Old", "192.168.11.21"), ("Private", "10.0.1.21")]}


@pytest.fixture
def find(api, databases, github):
    job = api("POST", "/api/commands", {"name": "Migrate", "argv": [sys.executable],
              "description": "apply schema", "env": {"PASS": {"item": databases["Test"]["id"], "field": "password"}}}, status=201)
    grants = {databases[n]["id"]: "always" for n in ("Test", "Live", "Old")}
    agent = make_agent(api, {**grants, github["id"]: "never", job["id"]: "never"})
    return lambda query: api("POST", "/agent/v1/search", {"query": query}, token=agent["token"])["results"]


def test_finds_server_by_partial_address(find):
    results = find("database password 1.21")
    assert [r["name"] for r in results] == ["Test"]
    assert results[0]["keys"] == {"HOST": "192.168.1.21", "PORT": "1521", "USER": "app", "PASS": "[hidden]", "SERVICE": "ORCL"}
    assert results[0]["used_by_commands"] == ["Migrate"] and results[0]["words_not_matched"] == []
    assert SECRET not in str(results)


def test_partial_match_says_what_is_missing(find):
    results = find("database 9.99")
    assert len(results) == 3 and all(r["words_not_matched"] == ["9.99"] for r in results)


def test_ungranted_items_do_not_show(find):
    assert find("10.0.1.21") == [] and find("private") == []


def test_other_kinds(find):
    assert find("GitHub token")[0]["keys"] == {"TOKEN": "[hidden]"}
    assert find("schema")[0]["type"] == "command"


@pytest.mark.parametrize("kind", sorted(SERVER_TYPES))
def test_every_server_type_shows_address_but_not_password(api, kind):
    item = api("POST", "/api/items", {"name": "Box", "type": kind, "fields": {
        "host": "10.1.1.5", "port": "99", "user": "root", "password": SECRET}}, status=201)
    assert item["hint"] == "10.1.1.5:99" and SECRET not in str(item)
    agent = make_agent(api, {item["id"]: "never"})
    result = api("POST", "/agent/v1/search", {"query": f"{kind} password 1.5"}, token=agent["token"])["results"][0]
    assert result["keys"] == {"HOST": "10.1.1.5", "PORT": "99", "USER": "root", "PASS": "[hidden]"}
    assert result["words_not_matched"] == []


def test_every_type_has_search_words():
    assert set(ItemIn.model_fields["type"].annotation.__args__) == set(TYPE_WORDS)
