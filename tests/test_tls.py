import shutil
import stat
import subprocess
from datetime import timedelta

import pytest
from cryptography import x509

from aivault import tls


def verify(directory, *extra):
    return subprocess.run(["openssl", "verify", "-x509_strict", "-CAfile", str(directory / "ca.pem"), *extra,
                           str(directory / "server.pem")], capture_output=True, text=True)


def test_chain_verifies_and_keys_are_private(tmp_path):
    tls.ensure_certificates(tmp_path)
    for args in (["-verify_hostname", "localhost"], ["-verify_hostname", "aivault.localhost"], ["-verify_ip", "127.0.0.1"]):
        assert verify(tmp_path, *args).returncode == 0
    if not tls.WINDOWS:
        assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in tmp_path.glob("*.key"))


def test_ca_cannot_sign_other_domains(tmp_path, monkeypatch):
    tls.ensure_certificates(tmp_path)
    real = x509.DNSName
    monkeypatch.setattr(tls.x509, "DNSName", lambda name: real("bank.example"))
    tls._create_leaf(tmp_path)
    result = verify(tmp_path)
    assert result.returncode != 0 and "permitted subtree violation" in result.stderr


def test_server_cert_renews_but_ca_stays(tmp_path, monkeypatch):
    tls.ensure_certificates(tmp_path)
    ca, leaf = (tmp_path / "ca.pem").read_bytes(), (tmp_path / "server.pem").read_bytes()
    tls.ensure_certificates(tmp_path)
    assert (tmp_path / "server.pem").read_bytes() == leaf
    monkeypatch.setattr(tls, "RENEW_BEFORE", timedelta(days=400))
    tls.ensure_certificates(tmp_path)
    assert (tmp_path / "server.pem").read_bytes() != leaf and (tmp_path / "ca.pem").read_bytes() == ca


@pytest.mark.skipif(shutil.which("certutil") is None or tls.WINDOWS, reason="needs NSS certutil")
def test_trust_adds_and_removes_in_browser_stores(tmp_path):
    tls.ensure_certificates(tmp_path / "tls")
    stores = [tmp_path / ".pki/nssdb", tmp_path / ".mozilla/firefox/abc.default"]
    for store in stores:
        store.mkdir(parents=True)
        subprocess.run(["certutil", "-N", "-d", f"sql:{store}", "--empty-password"], check=True)
    (tmp_path / ".mozilla/firefox/Crash Reports").mkdir()
    listed = lambda s: subprocess.run(["certutil", "-L", "-d", f"sql:{s}"], capture_output=True, text=True).stdout
    tls._trust_nss(tmp_path / "tls/ca.pem", tmp_path, False)
    assert tls._trust_nss(tmp_path / "tls/ca.pem", tmp_path, False) == [str(s) for s in stores]
    assert all(listed(s).count(tls.CA_NAME) == 1 for s in stores)
    assert tls._trust_nss(tmp_path / "tls/ca.pem", tmp_path, True) == [str(s) for s in stores]
    assert all(tls.CA_NAME not in listed(s) for s in stores)
