import re
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator

# For servers, agents also see these values, so they can tell one machine from another.
SERVER_FIELDS = ("host", "port", "user", "database", "service", "domain")
SERVER_TYPES = {"postgres", "oracle", "mysql", "mssql", "mongodb", "redis", "database", "ssh", "rdp", "smtp"}
# Not removed from responses; every other field counts as a secret.
PUBLIC_FIELDS = {"username", "holder", "exp_month", "exp_year", "url", *SERVER_FIELDS}

FIELD_REF = re.compile(r"\{(\w+)\}")
ORIGIN = re.compile(
    r"^(?:(?P<scheme>https?)://)?(?P<host>(?:\*\.(?=[a-z0-9-]+\.))?[a-z0-9-]+(?:\.[a-z0-9-]+)*)(?::(?P<port>\d{1,5}))?/?$"
)
HEADER_NAME = re.compile(r"^[A-Za-z0-9-]{1,64}$")

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)]
FieldName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,39}$")]
FieldValue = Annotated[str, StringConstraints(max_length=20_000)]
EnvName = Annotated[str, StringConstraints(pattern=r"^[A-Z_][A-Z0-9_]{0,63}$")]
Password = Annotated[str, StringConstraints(min_length=1, max_length=1024)]
NewPassword = Annotated[str, StringConstraints(min_length=12, max_length=1024)]
Approval = Literal["never", "writes", "always"]


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SetupIn(Body):
    password: NewPassword


class UnlockIn(Body):
    password: Password


class PasswordIn(Body):
    old: Password
    new: NewPassword


class ItemIn(Body):
    name: Name
    type: Literal["api_token", "basic_auth", "login", "card", "ssh", "rdp", "postgres", "oracle", "mysql", "mssql",
                  "mongodb", "redis", "database", "smtp", "note"]
    # On update: a missing field keeps its value, null removes it.
    fields: dict[FieldName, FieldValue | None] = Field(max_length=30)
    origins: list[str] = Field(default=[], max_length=20)
    headers: dict[str, str] = Field(default={}, max_length=10)
    body_paths: list[str] = Field(default=[], max_length=20)

    @field_validator("fields")
    @classmethod
    def no_reserved_field(cls, fields):
        if "basic" in fields:
            raise ValueError("'basic' is reserved for HTTP basic auth")
        return fields

    @field_validator("origins")
    @classmethod
    def normalize_origins(cls, origins):
        result = []
        for raw in origins:
            match = ORIGIN.match(raw.strip().lower())
            if not match:
                raise ValueError(f"Not a valid host: {raw}")
            port = f":{match['port']}" if match["port"] else ""
            result.append(f"{match['scheme'] or 'https'}://{match['host']}{port}")
        return list(dict.fromkeys(result))

    @field_validator("headers")
    @classmethod
    def check_headers(cls, headers):
        for name, value in headers.items():
            if not HEADER_NAME.match(name) or "\n" in value or "\r" in value:
                raise ValueError(f"Not a valid header: {name}")
            if name.lower() in {"host", "content-length", "transfer-encoding", "connection"}:
                raise ValueError(f"Header cannot be set: {name}")
        return headers

    @field_validator("body_paths")
    @classmethod
    def check_paths(cls, paths):
        for path in paths:
            if not path.startswith("/") or "?" in path or "#" in path:
                raise ValueError(f"Path must start with / and have no query: {path}")
        return paths


class CommandEnv(Body):
    item: str
    field: FieldName


class CommandIn(Body):
    name: Name
    description: str = Field(default="", max_length=500)
    argv: list[Annotated[str, StringConstraints(min_length=1, max_length=4000)]] = Field(min_length=1, max_length=50)
    cwd: str = Field(default="", max_length=1000)
    env: dict[EnvName, CommandEnv] = Field(default={}, max_length=30)
    timeout: int = Field(default=60, ge=1, le=600)


class AgentIn(Body):
    name: Name
    enabled: bool = True
    expires_at: float | None = None
    # item or command id -> when the owner must approve
    grants: dict[str, Approval] = {}

    @field_validator("name")
    @classmethod
    def not_reserved(cls, name):
        # History uses these names for people.
        if name.casefold() in {"owner", "unknown"}:
            raise ValueError("This name is reserved")
        return name


class HttpIn(Body):
    credentials: list[str] = Field(min_length=1, max_length=5)
    method: Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"] = "GET"
    url: str = Field(max_length=8000)
    headers: dict[str, str] = Field(default={}, max_length=30)
    # `json` would shadow a BaseModel method, hence the alias.
    json_body: object | None = Field(default=None, alias="json")
    form: dict[str, str] | None = None

    @model_validator(mode="after")
    def one_body(self):
        if self.json_body is not None and self.form is not None:
            raise ValueError("Send either json or form, not both")
        return self


class SearchIn(Body):
    query: str = Field(min_length=1, max_length=200)


class RunIn(Body):
    command: str


class DecisionIn(Body):
    approve: bool
