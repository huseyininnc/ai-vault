import sqlite3
import stat

import pytest
from conftest import FAST_KDF, PASSWORD
from cryptography.exceptions import InvalidTag

from aivault.cli import main
from aivault.platforms import WINDOWS
from aivault.store import Locked, Vault, WrongPassword


def add(vault, rid="a1", name="GitHub", value="ghp_supersecret"):
    return vault.put("item", {"id": rid, "name": name}, {"token": value})


def test_reopen_and_wrong_password(vault, tmp_path):
    add(vault)
    again = Vault(tmp_path / "vault.db", FAST_KDF)
    with pytest.raises(Locked):
        again.secret("a1")
    with pytest.raises(WrongPassword):
        again.unlock("nope")
    assert not again.unlocked
    again.unlock(PASSWORD)
    assert again.secret("a1") == {"token": "ghp_supersecret"}
    assert again.find("item", "github")["id"] == "a1"


def test_lock_drops_everything(vault):
    add(vault)
    vault.lock()
    for call in (lambda: vault.all("item"), lambda: vault.secret("a1"), lambda: vault.log("x", "y")):
        with pytest.raises(Locked):
            call()


def test_files_hold_no_plaintext_and_are_private(vault, tmp_path):
    add(vault)
    vault.log("claude", "http", "GitHub")
    files = list(tmp_path.glob("vault.db*"))
    raw = b"".join(f.read_bytes() for f in files)
    for word in (b"GitHub", b"ghp_supersecret", b"claude", PASSWORD.encode()):
        assert word not in raw
    if not WINDOWS:
        assert all(stat.S_IMODE(f.stat().st_mode) == 0o600 for f in files)


def test_swapped_rows_are_rejected(vault, tmp_path):
    add(vault, "a1", "One", "first")
    add(vault, "b2", "Two", "second")
    db = sqlite3.connect(tmp_path / "vault.db")
    db.execute("UPDATE records SET blob = (SELECT blob FROM records WHERE kind='secret' AND id='b2') "
               "WHERE kind='secret' AND id='a1'")
    db.commit()
    with pytest.raises(InvalidTag):
        vault.secret("a1")


def test_change_password(vault, tmp_path):
    add(vault)
    with pytest.raises(WrongPassword):
        vault.change_password("bad", "new password 123")
    vault.change_password(PASSWORD, "new password 123")
    again = Vault(tmp_path / "vault.db", FAST_KDF)
    with pytest.raises(WrongPassword):
        again.unlock(PASSWORD)
    again.unlock("new password 123")
    assert again.secret("a1")["token"] == "ghp_supersecret"


def test_second_setup_cannot_replace_vault(vault):
    with pytest.raises(sqlite3.IntegrityError):
        vault.setup("attacker password")


def test_delete_removes_secret(vault):
    add(vault)
    vault.delete("item", "a1")
    assert vault.secret("a1") == {} and vault.all("item") == []


def test_backup_opens_while_original_is_in_use(vault, tmp_path, monkeypatch):
    add(vault)
    monkeypatch.setenv("AIVAULT_HOME", str(tmp_path))
    copy = tmp_path / "copy.db"
    monkeypatch.setattr("sys.argv", ["aivault", "backup", str(copy)])
    main()
    if not WINDOWS:
        assert stat.S_IMODE(copy.stat().st_mode) == 0o600
    with pytest.raises(SystemExit, match="already exists"):
        main()
    restored = Vault(copy, FAST_KDF)
    restored.unlock(PASSWORD)
    assert restored.secret("a1")["token"] == "ghp_supersecret"
