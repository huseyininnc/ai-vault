# AI Vault

Let AI agents use your tokens, passwords and cards without showing them the values. The vault runs on your computer. An
agent asks for a call, the vault adds the secret and makes the call, and the agent gets the result.

![An agent's request waiting for approval](docs/approval.png)

- Works with Claude Code and any other MCP client
- Web page to add credentials, limit agents, approve requests and read the history
- Linux, macOS and Windows; everything stays on your machine, over HTTPS on localhost

This is a young project without an outside security audit. Read [Limits](#limits) before you trust it with a card.

## Install

You need Python 3.12 or newer and [pipx](https://pipx.pypa.io) or [uv](https://docs.astral.sh/uv/).

```bash
pipx install https://github.com/huseyininnc/ai-vault/releases/download/v0.1.0/aivault-0.1.0-py3-none-any.whl
# or: uv tool install <the same URL>
```

On Linux, one command sets up the rest:

```bash
aivault install
```

It starts the vault in the background now and at every login, adds AI Vault to the application menu, and makes your
browsers accept the local certificate. Click the menu entry, or pin it to your taskbar, to open the page in your default
browser. The vault starts locked, so unlock it once after a restart. Run `install` again after an upgrade.
`aivault uninstall` undoes all of this and keeps your vault.

On macOS and Windows, or to run it by hand:

```bash
aivault trust    # once: your browser accepts the local certificate
aivault serve
```

Restart the browser after `trust`, open https://localhost:7443 and create the master password. `aivault trust --remove`
undoes the browser change. On Linux, `install` and `trust` need `certutil` (package `libnss3-tools` on Debian and Ubuntu).

On the web page:

1. Add a credential. Templates cover API token, basic auth, login, credit card, SSH, RDP, PostgreSQL, Oracle, MySQL,
   SQL Server, MongoDB, Redis, SMTP and notes. For web credentials, list the hosts they may be sent to.
2. Add an agent and choose what it may use. New permissions start at "No access".
3. Copy the `claude mcp add` command from the dialog and run it.

![Adding an Oracle credential](docs/credential.png)

## What an agent can do

| MCP tool | Effect |
|---|---|
| `search_credentials` | Finds a credential by words, such as `database password 1.21`. |
| `list_credentials` | Lists everything this agent may use. |
| `http_request` | The vault adds the secret and sends the request, only to hosts you allowed. |
| `run_command` | Runs a command you wrote, with secrets as environment variables. The agent cannot pass arguments. |

A search for `database password 1.21` answers with key names. Addresses and user names of servers are shown, secrets are
not:

```json
{"name": "Test server", "type": "oracle",
 "keys": {"HOST": "192.168.1.21", "PORT": "1521", "USER": "app", "SERVICE": "ORCL", "PASS": "[hidden]"},
 "used_by_commands": ["Run migrations"], "words_not_matched": []}
```

Databases, SSH and RDP do not use HTTP, so agents reach them through `run_command`. You write the command once on the
Commands page, and "Add all of Test server" fills in `HOST`, `PORT`, `USER` and `PASS` as its variables.

No agent endpoint returns a secret. If a response or command output contains the secret used in that call, in plain
form, URL-encoded, base64 or hex, it is replaced with `[hidden:Name.field]`.

For logins and cards, list the exact path (such as `/login`) where the value may go into the request body. The agent
then writes `"{{Visa.number}}"` as the value and the vault fills it in.

Each permission has a rule: use freely, ask before changes (anything other than GET and HEAD), or always ask. Requests
that need you appear under Approvals and as a desktop notification.

## How it protects data

- The master password goes through Argon2id (256 MiB) and unlocks a random key. Records are sealed with AES-256-GCM.
  The database file shows record counts and sizes, no names.
- On Linux and macOS, other programs of the same user cannot attach a debugger to the vault. Windows has no such switch.
- The vault locks 12 hours after unlocking (`--auto-lock-hours`). The web session ends after 15 idle minutes.
- The local certificate authority is limited to `localhost` and loopback addresses, so its key cannot be used to
  impersonate other sites.
- Redirects are not followed, login cookies stay inside the vault, and agents cannot set authentication headers.

## Limits

- **An agent with a free shell under your user account is outside this protection.** It could change the vault's code,
  record your keyboard, or read the environment of a command while it runs. For strong separation, run the agent in a
  container or as another user.
- Redaction catches common encodings. A host that returns the secret in some other form would get past it, so allow only
  hosts you trust and keep the list of body paths short.
- An agent can still do anything the credential allows on that host. Use tokens with narrow scopes.
- Agents cannot type a card into a web form through the vault. Any tool that controls the page could read the field back.
- A forgotten master password cannot be recovered. `aivault backup FILE` makes an encrypted copy.

Data lives in `~/.local/share/aivault` on Linux, `~/Library/Application Support/aivault` on macOS and
`%LOCALAPPDATA%\aivault` on Windows. Set `AIVAULT_HOME` to use another folder. Desktop notifications work on Linux and
macOS; on Windows, keep the web page open.

## Development

```bash
git clone https://github.com/huseyininnc/ai-vault && cd ai-vault
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
pnpm --dir web install && pnpm --dir web build    # writes to aivault/web
.venv/bin/aivault serve
```

Checks: `.venv/bin/python -m pytest -q` and `pnpm --dir web typecheck`. CI runs the tests on all three systems.

Found a security problem? See [SECURITY.md](SECURITY.md). Everything else is welcome as an issue or pull request.

MIT licensed.
