import hashlib
import json
import os
import secrets
import sqlite3
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag

from .crypto import KEY_LEN, KdfParams, derive_key, seal, unseal

AUDIT_KEEP = 10_000
CACHED_KINDS = ("item", "agent", "command")


class Locked(Exception):
    pass


class WrongPassword(Exception):
    pass


def new_id() -> str:
    return secrets.token_hex(8)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Vault:
    """Encrypted record store.

    The database only shows record ids, kinds and sizes. Item metadata, agents and commands
    are decrypted once at unlock and kept in memory; secret values are decrypted per use.
    """

    def __init__(self, path: Path, kdf: KdfParams | None = None):
        self.kdf = kdf or KdfParams()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.executescript("""
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA secure_delete = ON;
            CREATE TABLE IF NOT EXISTS header (id INTEGER PRIMARY KEY CHECK (id = 1), data TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS records (
                kind TEXT NOT NULL, id TEXT NOT NULL, blob BLOB NOT NULL, PRIMARY KEY (kind, id)
            ) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS audit (seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL, blob BLOB NOT NULL);
        """)
        self._key: bytes | None = None
        self.cache: dict[str, dict[str, dict]] = {}

    # header and key

    def _header(self) -> dict | None:
        row = self.db.execute("SELECT data FROM header").fetchone()
        return json.loads(row[0]) if row else None

    @property
    def initialized(self) -> bool:
        return self._header() is not None

    @property
    def unlocked(self) -> bool:
        return self._key is not None

    @property
    def key(self) -> bytes:
        if self._key is None:
            raise Locked
        return self._key

    def _wrap(self, password: str, key: bytes) -> str:
        salt = os.urandom(16)
        wrapped = seal(derive_key(password, salt, self.kdf), key, "vault-key")
        return json.dumps({"v": 1, "salt": salt.hex(), "kdf": self.kdf.as_dict(), "wrapped": wrapped.hex()})

    def _unwrap(self, password: str) -> bytes:
        header = self._header()
        if header is None:
            raise WrongPassword
        kek = derive_key(password, bytes.fromhex(header["salt"]), KdfParams(**header["kdf"]))
        try:
            return unseal(kek, bytes.fromhex(header["wrapped"]), "vault-key")
        except InvalidTag:
            raise WrongPassword from None

    def setup(self, password: str) -> None:
        key = os.urandom(KEY_LEN)
        # Plain INSERT: a second setup fails on the primary key instead of replacing the vault key.
        self.db.execute("INSERT INTO header (id, data) VALUES (1, ?)", (self._wrap(password, key),))
        self._open(key)

    def unlock(self, password: str) -> None:
        self._open(self._unwrap(password))

    def _open(self, key: bytes) -> None:
        cache: dict[str, dict[str, dict]] = {kind: {} for kind in CACHED_KINDS}
        for kind, rid, blob in self.db.execute("SELECT kind, id, blob FROM records WHERE kind != 'secret'"):
            cache[kind][rid] = json.loads(unseal(key, blob, f"{kind}:{rid}"))
        self.cache = cache
        self._key = key

    def lock(self) -> None:
        self._key = None
        self.cache = {}

    def change_password(self, old: str, new: str) -> None:
        key = self._unwrap(old)
        self.db.execute("UPDATE header SET data = ? WHERE id = 1", (self._wrap(new, key),))

    # records

    def _write(self, kind: str, rid: str, value: dict) -> None:
        blob = seal(self.key, json.dumps(value).encode(), f"{kind}:{rid}")
        self.db.execute("INSERT OR REPLACE INTO records (kind, id, blob) VALUES (?, ?, ?)", (kind, rid, blob))

    def all(self, kind: str) -> list[dict]:
        self.key
        return sorted(self.cache[kind].values(), key=lambda r: r["name"].casefold())

    def get(self, kind: str, rid: str) -> dict | None:
        self.key
        return self.cache[kind].get(rid)

    def find(self, kind: str, ref: str) -> dict | None:
        """Look a record up by id or by case-insensitive name."""
        wanted = ref.strip().casefold()
        return self.get(kind, ref) or next((r for r in self.all(kind) if r["name"].casefold() == wanted), None)

    def put(self, kind: str, record: dict, secret: dict | None = None) -> dict:
        record["updated"] = time.time()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self._write(kind, record["id"], record)
            if secret is not None:
                self._write("secret", record["id"], secret)
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        self.cache[kind][record["id"]] = record
        return record

    def delete(self, kind: str, rid: str) -> None:
        self.key
        self.db.execute("DELETE FROM records WHERE id = ? AND kind IN (?, 'secret')", (rid, kind))
        self.cache[kind].pop(rid, None)

    def secret(self, rid: str) -> dict[str, str]:
        row = self.db.execute("SELECT blob FROM records WHERE kind = 'secret' AND id = ?", (rid,)).fetchone()
        return json.loads(unseal(self.key, row[0], f"secret:{rid}")) if row else {}

    def agent_by_token(self, token: str) -> dict | None:
        self.key
        digest = token_hash(token)
        return next((a for a in self.cache["agent"].values() if secrets.compare_digest(a["token_hash"], digest)), None)

    # audit

    def log(self, actor: str, action: str, target: str = "", detail: str = "", ok: bool = True) -> None:
        rid = new_id()
        entry = {"at": time.time(), "actor": actor, "action": action, "target": target, "detail": detail, "ok": ok}
        blob = seal(self.key, json.dumps(entry).encode(), f"audit:{rid}")
        seq = self.db.execute("INSERT INTO audit (id, blob) VALUES (?, ?)", (rid, blob)).lastrowid
        if seq % 500 == 0:
            self.db.execute("DELETE FROM audit WHERE seq <= ?", (seq - AUDIT_KEEP,))

    def audit(self, limit: int = 200) -> list[dict]:
        rows = self.db.execute("SELECT seq, id, blob FROM audit ORDER BY seq DESC LIMIT ?", (limit,))
        return [{"seq": seq, **json.loads(unseal(self.key, blob, f"audit:{rid}"))} for seq, rid, blob in rows]
