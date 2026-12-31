# CipherGate

<img src="src/ui/public/lockup.png" alt="CipherGate" width="320">

[![CI](https://github.com/maverick0628/ciphergate/actions/workflows/ci.yml/badge.svg)](https://github.com/maverick0628/ciphergate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node](https://img.shields.io/badge/node-22.12%2B-brightgreen)](package.json)
[![MCP](https://img.shields.io/badge/MCP-stdio%20%2B%20http-8A63D2)](docs/mcp-http-transport.md)
[![Runtime dependencies](https://img.shields.io/badge/runtime%20deps-5-informational)](package.json)

**A self-hosted secrets manager with one core and three surfaces — REST, CLI and
MCP — plus a proxy that hands credentials to AI agents without ever letting them
hold one.**

Built for a single node you control. It replaces scattered `.env` files with a
store where every secret is AES-256-GCM encrypted at rest, scoped to named
consumers, and audit-logged on every read. Self-hosted, Docker-deployable, SQLite
underneath, no cloud dependency.

If you have wired Claude Code, Cursor or another MCP client to real
infrastructure, you have probably noticed your API keys sitting in plaintext in a
JSON config file. That is the problem this exists to fix.

> Published as a reference implementation, not a product. It is a single-node
> store with no HA, clustering, dynamic secrets, PKI or SSO. If you need those,
> use [Vault](https://www.hashicorp.com/products/vault) or
> [OpenBao](https://openbao.org/). What is here is a small, legible codebase that
> does one thing carefully.

## What makes it interesting

Most credential tooling for agents proxies secrets. This also **polices what the
agent does with them**. `gateway-proxy guard` sits in the JSON-RPC stream between
an MCP client and a downstream server, enforcing a per-server policy: a tool
allowlist, argument filtering, and response redaction. A trading server can be
allowed to read quotes and denied the ability to place an order, and the denial is
enforced at the wire, not by asking the model nicely.

The allowlist filters `tools/list` as well, so a denied tool is never advertised
to the model in the first place. It cannot attempt what it cannot see. The list is
default-deny, so a tool the policy has never heard of stays blocked until someone
adds it rather than allowed until someone notices.

The browser UI is the other half of the idea. It can add and edit every secret in
the store, and it **never displays one**. No endpoint behind it returns plaintext
— the detail view shows `sk-l...c9ae` and nothing more — so a stolen session
yields metadata and eight characters. Editing tags or consumers cannot touch a
stored value, because the write path is a genuine partial update rather than an
upsert.

![A secret's detail view: the stored value shows only as sk-d...fwRc, alongside its tags, consumers and rotation policy](docs/screenshots/ui-secret-detail.png)

Anything that would print a credential lives in the console instead: copyable
commands to run on the gateway host, where the output stays in a terminal you
are watching.

![The console overlay listing CLI commands for adding, revoking and rotating consumers](docs/screenshots/ui-console.png)

Both screenshots come from a throwaway store seeded with demo values.

## Who it is for

Someone running services on hardware they own — a homelab, a VPS, a single
production box — who has outgrown `.env` files but does not want to operate
Vault. Particularly if some of those consumers are AI agents, because that is
where the design does something other tools do not.

If you need high availability, dynamic secrets, PKI or SSO, this is the wrong
tool and the comparison below says so plainly.

## How it compares

| | CipherGate | Vault / OpenBao | Infisical / Doppler | `.env` files |
|---|---|---|---|---|
| Runs on your hardware | yes | yes | self-host tier | yes |
| Operational weight | one container | unsealing, HA, policies | SaaS account | none |
| Encrypted at rest | AES-256-GCM | yes | yes | **no** |
| Per-consumer scoping | yes | yes | yes | no |
| Audit log | every read | yes | yes | no |
| MCP server built in | **yes** | no | no | — |
| Policy enforcement for agents | **yes** | no | no | — |
| High availability | **no** | yes | yes | — |
| Dynamic secrets, PKI, SSO | **no** | yes | partial | — |

The honest summary: Vault and OpenBao are more capable and considerably more
work. Infisical and Doppler are easier but put your secrets on someone else's
infrastructure. CipherGate sits in the gap — one container, no cloud account,
and a codebase small enough to actually read.

The MCP and agent-policy rows are the ones without a real competitor today.

## Architecture

- **REST API** — Fastify on `:8400`. Consumer-scoped bearer keys, per-endpoint
  rate limits, lockout per failing key and per IP, in-process cache with TTL.
- **CLI** — `gateway`, for init, consumers, secrets, env output, backup, restore
  and import. Works against a local database or a remote gateway.
- **MCP server** — stdio *and* streamable-http, four tools: `get_secret`,
  `list_secrets`, `get_env`, `rotation_report`. Values are masked unless the call
  passes `reveal: true`.
- **Scoped-injector proxy** — `gateway-proxy` launches downstream MCP servers
  with credentials injected at runtime, so they never store keys and every read
  is audited. `gateway-proxy guard` adds policy enforcement.
- **Browser UI** — its own listener on `:8405`, its own credential, TLS by
  default. Add, edit, search, rotate. Never reveals, never deletes.
- **Watchdog** — `gateway-watchdog` probes HTTP and TCP targets and alerts on
  *state transition* rather than every tick.
- **Backup** — `gateway-backup`, encrypted archives with retention.
- **Storage** — SQLite with AES-256-GCM column encryption; the data key is
  derived from a keyfile with Argon2id.

Five runtime dependencies, deliberately: Fastify, better-sqlite3, argon2,
commander, and the MCP SDK.

## Quick start

```bash
npm install
npm run build
head -c 32 /dev/urandom | base64 > gateway.key
GATEWAY_DB_PATH=./gateway.db GATEWAY_KEYFILE=./gateway.key ./dist/cli.js init
```

`init` prints an admin API key **once**. Keep it.

```bash
GATEWAY_DB_PATH=./gateway.db GATEWAY_KEYFILE=./gateway.key npm start
```

REST on `:8400`, UI on `:8405`. Set a UI password before the interface will let
anyone in:

```bash
./dist/cli.js ui set-password
```

Docker:

```bash
cp .env.example .env
docker build -t ciphergate:latest .
docker compose up -d
```

## Using it

```bash
gateway secret set STRIPE_API_KEY --value 'sk-...' --consumers billing --tags prod
gateway secret set SIGNING_KEY --file ./signing.pem   # multi-line values, or pipe them in
gateway secret list --tag prod
gateway env --consumer billing          # dotenv to stdout
gateway rotation-report
gateway audit --limit 50
```

Secret names must match `/^[A-Z][A-Z0-9_]{0,127}$/`.

A file or a pipe is stored in full, less one final line ending. A multi-line paste
at the prompt is refused, and so is input that is not UTF-8 text. The prompt waits 100 ms for
more lines, so over a slow connection use `--file` for a multi-line value.

`gateway env` and `GET /v1/env` emit a single-line value exactly as stored, unquoted. A
value containing a line break (U+2028 and U+2029 included) is quoted, because its later lines would otherwise read as
extra assignments: in single quotes, or in double quotes with `\`, `"`, `$` and `` ` ``
escaped if it contains a `'`. A comment line may be added next to a value whose quotes or
final backslash could confuse a parser.

| Reader | Multi-line values |
|---|---|
| npm `dotenv` 16 to 18 | Read as one value, with carriage returns turned into newlines. **Not exact** for a double-quoted value that also holds `\`, `"`, `$` or `` ` ``: the added backslashes stay in the value, and a literal `\n` or `\r` in it becomes a real line break |
| `sh`, `bash`, `zsh` | Exact. Single-line values are not quoted for a shell, so do not `source` output holding one with spaces or shell characters |
| Line-based readers such as `docker run --env-file` | **Not supported.** They take each line as its own entry, so leave multi-line secrets out with `--names` or `--tag` |
| Any other parser, including `node --env-file` | **Not tested.** |

For an exact value every time, use `GET /v1/secret/:name` or [`mcp-wrap`](docs/mcp-wrap.md).

Wire it into an MCP client by pointing at `dist/mcp-server.js`, or run the HTTP
transport with `MCP_TRANSPORT=http`. See [docs/mcp-http-transport.md](docs/mcp-http-transport.md).

**The MCP tools hide values by default. This is a breaking change:** in 1.4.1 and
earlier, `get_secret` and `get_env` always returned plaintext.

| Tool | Default | With `reveal: true` |
|---|---|---|
| `get_secret` | `name`, `masked` and `version`, no `value` field | adds `value`, the plaintext |
| `get_env` | `NAME=<hidden>` for each secret | `NAME=value`, the plaintext |

`reveal` must be the boolean `true`. A client that needs the real value has to pass it,
and that value then stays in the conversation and any saved transcript. This limits
accidental exposure and is not an access control: any caller holding the key can
reveal. `get_env` also rejects a `names` argument that is not an array of names, which
it used to ignore. The REST API, the CLI, `mcp-wrap` and `gateway-proxy` are unchanged.

To hand a credential to a process without it ever being stored in that process's
config, use [`scripts/mcp-wrap`](docs/mcp-wrap.md):

```bash
mcp-wrap SENTRY_AUTH_TOKEN my-server --flag
```

The value is fetched at launch, exported into the child's environment, and never
written to disk.

## Security

Read [SECURITY.md](SECURITY.md) before deploying. It covers the threat model, what
is in scope for a report, and how to report privately.

Two things worth knowing up front. The **keyfile is the root of trust** — anyone
who can read it can read every secret, so protect it with filesystem permissions
and back it up separately from the database. And the **REST API defaults to plain
HTTP**, because its consumers are expected to be on a network you trust; if yours
are not, terminate TLS in front of it. The browser UI gets TLS by default because
it is the highest-value surface in the system.

UI sessions follow two independent rules, both configurable: a 12-hour absolute
ceiling (`GATEWAY_UI_SESSION_TTL`, seconds) and a 60-minute idle timeout
(`GATEWAY_UI_IDLE_TTL`, seconds). Both default to those values, and `0` turns a
rule off. Turning them off trades a longer-lived cookie for fewer forced logins,
which can be reasonable on a single-operator instance on a trusted network and
is not for anything with more than one operator or wider exposure. A session
keeps the ceiling it was issued with, so changing the setting does not extend
sessions that already exist, and logout revokes immediately either way. The UI
rechecks its session whenever the tab regains focus, and the server logs why it
rejected a request (`no_cookie`, `unknown_token`, `expired` or `idle`) without
logging the token.

## Documentation

| Doc | What it covers |
|---|---|
| [AGENTS.md](AGENTS.md) | Orientation for picking the codebase up cold, and the rules that are load-bearing |
| [DECISIONS.md](DECISIONS.md) | Why things are the way they are, including the bugs that shaped them |
| [SECURITY.md](SECURITY.md) | Threat model and disclosure |
| [docs/scoped-injector.md](docs/scoped-injector.md) | The proxy |
| [docs/mcp-guardrails.md](docs/mcp-guardrails.md) | Policy enforcement on the JSON-RPC stream |
| [docs/mcp-wrap.md](docs/mcp-wrap.md) | Runtime credential injection |
| [docs/mcp-http-transport.md](docs/mcp-http-transport.md) | Remote MCP |
| [docs/backups.md](docs/backups.md) | Backup and restore |
| [docs/watchdog.md](docs/watchdog.md) | Health probing and alerts |
| [docs/pushover-alerts.md](docs/pushover-alerts.md) | Audit alerting |

## Testing

```bash
npm test
```

485 tests. They cover the encryption round-trip, consumer authorization, the
auth-bypass regression, the no-plaintext-in-any-response guarantee, and the
partial-update property the UI depends on.

CI additionally builds the Docker image and asserts what it ships, because the
image has a restricted build context and a green test run says nothing about it.

## License

MIT. See [LICENSE](LICENSE).
