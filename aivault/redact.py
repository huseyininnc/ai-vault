import base64
import html
import json
import re
from urllib.parse import quote, quote_plus

from .models import PUBLIC_FIELDS

SHORT = 6


def basic_auth(fields: dict[str, str]) -> str:
    return base64.b64encode(f"{fields.get('username', '')}:{fields.get('password', '')}".encode()).decode()


def _variants(value: str) -> set[str]:
    """The value itself plus the encodings a server or program is likely to print it in."""
    raw = value.encode()
    b64 = base64.b64encode(raw).decode()
    found = {
        value, value.strip(), quote(value), quote(value, safe=""), quote_plus(value), html.escape(value),
        json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1],
        b64, b64.rstrip("="), base64.urlsafe_b64encode(raw).decode(), base64.urlsafe_b64encode(raw).decode().rstrip("="),
        raw.hex(),
    }
    if value.isdigit() and len(value) >= 12:
        groups = [value[i:i + 4] for i in range(0, len(value), 4)]
        found |= {" ".join(groups), "-".join(groups)}
    found |= {line.strip() for line in value.splitlines() if len(line.strip()) >= 16}
    return {v for v in found if v}


class Redactor:
    """Removes the secrets used in one call from whatever that call returns."""

    def __init__(self, items: list[tuple[dict, dict[str, str]]]):
        labels: dict[str, str] = {}
        for item, fields in items:
            for name, value in fields.items():
                if name in PUBLIC_FIELDS or not value.strip():
                    continue
                for variant in _variants(value):
                    labels.setdefault(variant.lower(), f"{item['name']}.{name}")
            if "password" in fields:
                labels.setdefault(basic_auth(fields).lower(), f"{item['name']}.password")
        self.labels = labels
        self.longest = max(map(len, labels), default=0)
        parts = []
        for variant in sorted(labels, key=len, reverse=True):
            escaped = re.escape(variant)
            # A 3-digit CVV must not blank out every number that contains it.
            parts.append(rf"(?<!\w){escaped}(?!\w)" if len(variant) < SHORT else escaped)
        self.pattern = re.compile("|".join(parts), re.IGNORECASE) if parts else None

    def __call__(self, text: str) -> str:
        if self.pattern is None:
            return text
        return self.pattern.sub(lambda m: f"[hidden:{self.labels.get(m[0].lower(), 'secret')}]", text)

    def clean(self, data: bytes, encoding: str, truncated: bool) -> str:
        text = data.decode(encoding, "replace")
        if truncated:
            # The cut may have split a secret in half, so drop the tail that could hold a fragment.
            text = text[: max(len(text) - self.longest, 0)]
        return self(text)
