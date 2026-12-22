import pytest

from aivault.crypto import KdfParams
from aivault.store import Vault

PASSWORD = "correct horse battery"
FAST_KDF = KdfParams(time_cost=1, memory_kib=64, parallelism=1)


@pytest.fixture
def vault(tmp_path):
    v = Vault(tmp_path / "vault.db", FAST_KDF)
    v.setup(PASSWORD)
    return v


class Client:
    """Thin wrapper that carries the owner token."""

    def __init__(self, http):
        self.http = http
        self.token = None

    def __call__(self, method, path, json=None, token=None, status=200, **kw):
        token = token or self.token
        headers = kw.pop("headers", {}) | ({"Authorization": f"Bearer {token}"} if token else {})
        r = self.http.request(method, path, json=json, headers=headers, **kw)
        assert r.status_code == status, r.text
        return r.json() if r.content else None


@pytest.fixture
def api(tmp_path):
    from fastapi.testclient import TestClient

    from aivault.api import create_app

    app = create_app(Vault(tmp_path / "vault.db", FAST_KDF), tmp_path / "web")
    with TestClient(app, base_url="https://localhost") as http:
        client = Client(http)
        client.token = client("POST", "/api/setup", {"password": PASSWORD}, status=201)["token"]
        client.app = app
        yield client


@pytest.fixture
def github(api):
    return api("POST", "/api/items", {
        "name": "GitHub", "type": "api_token", "fields": {"token": "ghp_supersecret"},
        "origins": ["api.github.com"], "headers": {"Authorization": "Bearer {token}"},
    }, status=201)
