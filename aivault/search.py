"""What an agent is told about a credential, and how it finds one."""
import re

DB = "database db sql server password"
TYPE_WORDS = {
    "api_token": "api token key",
    "basic_auth": "basic auth http login password",
    "login": "login password account",
    "card": "credit card payment",
    "ssh": "ssh server linux password key",
    "rdp": "rdp remote desktop windows server password",
    "postgres": f"postgres postgresql {DB}",
    "oracle": f"oracle {DB}",
    "mysql": f"mysql mariadb {DB}",
    "mssql": f"mssql sql server microsoft {DB}",
    "mongodb": f"mongodb mongo nosql {DB}",
    "redis": f"redis cache {DB}",
    "database": DB,
    "smtp": "smtp mail email server password",
    "note": "secret note",
}
KEY_NAMES = {"password": "PASS"}
HIDDEN = "[hidden]"
MAX_RESULTS = 10


def keys(item: dict) -> dict[str, str]:
    """Key names with the values that are safe to show, such as HOST. Secrets stay hidden."""
    shown = item.get("public", {})
    return {KEY_NAMES.get(f, f.upper()): shown.get(f, HIDDEN) for f in item["fields"]}


def _matches(word: str, text: str) -> bool:
    if any(c.isdigit() for c in word):
        # "1.21" should find 192.168.1.21 but not 192.168.1.211 or 192.168.11.21.
        return re.search(rf"(?<!\d){re.escape(word)}(?!\d)", text) is not None
    return word in text


def search(query: str, entries: list[tuple[dict, str]]) -> list[dict]:
    """Return the entries that match the most words, saying which words did not match."""
    words = list(dict.fromkeys(query.casefold().split()))
    scored = []
    for view, text in entries:
        missing = [w for w in words if not _matches(w, text.casefold())]
        if len(missing) < len(words):
            scored.append((len(missing), view | {"words_not_matched": missing}))
    best = min((n for n, _ in scored), default=0)
    return [view for n, view in scored if n == best][:MAX_RESULTS]


def item_text(item: dict) -> str:
    return " ".join([item["name"], TYPE_WORDS[item["type"]], item["hint"], *item["fields"], *item["origins"],
                     *item.get("public", {}).values()])
