# Decisions

Why things are the way they are. Newest first.

Operational entries about the private deployment this was extracted from have
been left out. What remains is the reasoning that shaped the code.

## 2026-12-29 — API auth is decided on the matched route

The API's auth hook and rate limiter chose what to act on from the request's URL
string. They now use the route Fastify matched, for the reason given below under
"Never gate authentication on a raw URL string". Every matched route needs a key unless
it is listed as keyless, and only `/health` is, so a route added later is closed until
someone opens it. Rate limits count per matched route and its decoded parameters, which
keeps the one bucket per secret. A path that matches no route has no handler to protect,
and still answers 401 under `/v1/` and 404 elsewhere.

## 2026-12-29 — MCP reads are masked unless the caller asks to reveal

**Breaking.** `get_secret` and `get_env` returned plaintext, which then stayed in the
conversation and its saved transcript, though many calls only need to know that a secret
exists. Both now return masked or hidden values unless `reveal` is `true`. REST, the CLI,
`mcp-wrap` and `gateway-proxy` are unchanged, so programs still get real values. This
lowers accidental exposure and is not an access control: a caller holding the key can
still reveal.

## 2026-12-29 — API lockout uses two buckets

Failures were counted per address, so one stale key retried by a scheduled job locked out
every other consumer on its host. A failing key now locks only itself, keyed on the address
and a hash tag of the key. The per-address bucket counts distinct unknown keys, so cycling
through guesses still locks the address at the same rate. An expired or revoked key matched
a stored hash, so it is a stale job rather than a guess and never counts toward the address.
Raising the limit was rejected: it hides the next stale key and gives a guesser more tries.

## 2026-12-29 — `secret set` refuses a multi-line paste

A piped value was cut at its first line. A pipe or `--file` is now stored in full, less one
final line ending. A multi-line paste at the prompt is refused rather than stored, because a
prompt cannot tell a finished paste from a slow one, and storing part of a key destroys the
old value. Input that is not UTF-8 is refused too, since decoding would change it.

## 2026-11-16 — Match REST consumer validation to the browser

Validate supplied consumer lists on both REST secret write methods before storage. Omitting the field preserves the existing create and partial-update defaults. Use a dedicated linked worktree because the managed checkout did not return during setup. Retain the verified commit locally until the coordinated release is approved.

## iOS layout fixes keep the stacked list

On a phone the list still scrolls inside a scrolling page. A list/detail toggle would remove that, but it is a new navigation model, so this change only stops the list's end from dragging the page (`overscroll-behavior: contain`). Full-height views and the console use `dvh` with a `vh` fallback so iOS's address bar no longer hides the bottom edge (the stacked sidebar stays on `vh`, since an in-flow `dvh` height would resize as the toolbar collapses), and mono inputs are 16px on the stacked layout because iOS zooms the page on focus for anything smaller. Checked by computed style at 375px in Chromium, not on an iPhone.

## The UI rechecks its session on return and keeps an edit across a re-login

A tab left idle looked logged in until Save returned a 401, and the login screen
then discarded the form. The page only checked `/api/session` once, at load. It
now rechecks when the tab becomes visible or regains focus (at most every 5
seconds). A 401 while the app is open sets a resume flag, so the next login by
the same user returns to the same detail pane with the form intact and a note to
press Save again. A different user, or a 401 during the first load, starts clean.

**A write is not replayed after the re-login.** Replaying would apply a rotation
the operator had stopped watching, against a stored version that may have moved
in the meantime. The cost is one extra click.

**The auth gate logs why it rejected a request**, as `no_cookie`,
`unknown_token`, `expired` or `idle`, via `inspectSession` (`verifySession` is a
wrapper over it). The label is fixed text, never the token or the cookie header.
`no_cookie` points at the browser not sending the cookie, `unknown_token` at the
server not knowing the session, and the other two at a TTL rule. The UI logger
is on unless `GATEWAY_LOG_LEVEL` is `error`, so the line only appears when it is
not `error`.
`buildUiApp` accepts Fastify logger options as well as a boolean so a test can
capture the output.

## UI session expiry is configurable, and the defaults did not move

Both expiry rules were hard-coded: a 12-hour absolute ceiling and a 60-minute
idle timeout. They are now `GATEWAY_UI_SESSION_TTL` and `GATEWAY_UI_IDLE_TTL`,
where `0` disables that rule. Code defaults stay at 43200 and 3600, so the repo
still ships the conservative policy and a secrets manager does not default to
immortal sessions. A setting rather than new constants means changing the policy
is a compose edit and a restart, not a rebuild.

**Two things fell out of the implementation.** `expires_at` is NOT NULL and
`deleteExpiredUiSessions` compares it as a string, so a never-expiring session
stores a far-future sentinel (`9999-12-31T23:59:59.999Z`) rather than null. That
also means it is never swept, and the table grows by a row per login, which is
accepted at single-operator volume. And `verifySession` checks the stored
`expires_at` rather than the current config, so changing the ceiling does not
retroactively change sessions that already exist, in either direction. The idle
timeout is different: it is read from the live setting, so changing
`GATEWAY_UI_IDLE_TTL` and restarting applies to existing sessions too.

**Cookie `Max-Age` caps at 400 days**, because browsers clamp there regardless.
A never-expiring session therefore still means one login every 400 days when the
cookie is dropped. The server-side row survives, so nothing is lost.

## README screenshots come from a demo store

The README shows the UI through real screenshots, taken from a throwaway
database seeded with random demo values rather than from any live deployment.
The detail view was picked because it shows the masked value, which is the
UI's whole argument. The login screen was left out because the lockup
already heads the README.

## The README states the real test count

The Testing section claimed "500+ tests". `npm test` reports 469.

That is a bad claim to round up in this particular README, which spends most of
its length being careful about what CipherGate is not: no HA, no dynamic
secrets, no PKI or SSO and a pointer to Vault or OpenBao for anyone who needs
them. It is also the cheapest claim in the file to check. A reader who runs one
command, finds the number padded and then re-reads the disclaimers has been
given a reason to discount the part that is actually worth trusting.

The number is now exact, in README and AGENTS.md both. It will drift low as
tests are added, which is the safe direction for it to drift.

## Never gate authentication on a raw URL string

A pre-landing review of the browser UI found an authentication bypass that every
test had missed. The session hook read:

```ts
if (!request.url.startsWith('/api/')) return;
```

`request.url` is the **raw** url, but Fastify's router matches the **decoded**
path. So `GET /%61pi/secrets` routed straight to the handler while the string
check saw no match and skipped the gate entirely. Every secret's name, tags and
consumer list was readable with no session, and any percent-encoding of any
character in the prefix defeated it.

The tests missed it because they all addressed the API with literal paths, which
is exactly the blind spot: they proved the gate works when the attacker spells
the URL the way the developer did.

The API routes now live in an encapsulated Fastify scope that carries the hook,
so Fastify's router decides what is gated. A string comparison against a
user-controlled URL is not an authorization mechanism, and the structural fix
removes the whole class rather than the one encoding.

## Payload types can be an authorization concern

From the same review. Storage persists `consumers` with `JSON.stringify`, and the
REST API authorizes with `secret.consumers.includes(consumerName)`. Given an
array that is correct membership testing; given a **string** it silently becomes
substring matching — so a secret written with `consumers: "claude-code"` would
have granted access to a consumer named `claude`. The UI accepted the string and
stored it.

Writes are now type-validated before reaching storage: `consumers` and `tags`
must be arrays of non-empty strings, `rotation_days` a positive integer or null,
`value` and `description` strings. Everything else is a 400.

## The browser UI is built on PUT, and that is the whole point

`PUT /v1/secret/:name` is a genuine partial update: storage only archives to
history and bumps the version when new ciphertext arrives. The CLI's `secret set`
is an upsert over the same layer, which is why omitting a value there can write
an empty one and destroy the credential.

Editing tags or consumers through the UI therefore cannot touch the stored value.
Consumers keep replace semantics in storage, so the form renders the full set as
pre-populated checkboxes and always submits all of it — "I meant to add one
consumer and dropped the rest" stops being expressible.

## The UI never displays a secret

The detail view shows a mask (`sk-l...c9ae`) and **no UI endpoint returns
plaintext at all**, so a stolen session yields metadata and eight characters
rather than everything. Reading a real value is a CLI or MCP operation.

Deleting is also absent by design. A GUI makes actions easy, which is the last
property an irreversible operation needs.

Computing the mask requires the plaintext, so the detail view genuinely is a read
and is audit-logged as one. The list view returns no masks at all, so browsing
decrypts nothing.

## Green should mean "checked and fine"

`computeRotationStatus` reports `ok` when `rotation_days` is null. That made a
secret nobody is watching render identically to one being actively checked — and
most secrets have no rotation policy, so the reassurance was mostly false.

`listSecretsForUi` adds a `none` state, rendered as a hollow dot. The REST API's
shape is deliberately untouched.

## Two accent colours, doing different jobs

`--brand` is identity. `--accent` is amber and is *semantic*: it appears only
where a stored value is at risk — rotation overdue, the rotate compartment.
Keeping them separate is what lets the amber rule keep meaning something.

## No downloaded fonts, no external requests

The UI is served by the process holding every credential, on a network that may
have no route out. A webfont request would be both a phone-home and a hard
dependency on the internet being up. The mark is inline SVG; the wordmark's
character comes from caps and tracking.

Asserted in tests rather than left to discipline, alongside no `localStorage`, no
`innerHTML`, and no external loads.

## TLS on the UI listener only

Enabling TLS on the API port is not free: consumers address it over plain HTTP,
and a self-signed certificate is rejected by most clients unless verification is
disabled — which is worse than plain HTTP on a trusted network.

The UI listener has no such consumers, and it is where the exposure actually is:
writing a secret sends plaintext from the browser. It generates a self-signed
certificate into the data directory on first start, and falls back to HTTP with a
warning rather than refusing to boot. A broken certificate should degrade, not
take the UI offline at the moment someone needs to rotate a credential.

The session cookie's `Secure` flag is conditional on the listener actually
serving HTTPS. Setting it unconditionally would make login fail silently in that
fallback, because the browser would never send the cookie back.

## Don't use magic OS paths as test fixtures

CI once hung for ten minutes on a suite that runs in seven seconds locally. A test
passed `/proc/nonexistent-and-unwritable` as a stand-in for "certificate
generation is impossible". macOS has no `/proc`, so it failed instantly and the
suite was green; on Linux `mkdirSync(path, { recursive: true })` against that
procfs path never returned.

The fix removed two defects. The `mkdir` was dead defensiveness — the data
directory necessarily exists, because SQLite already opened a database inside it.
And the test now uses a regular file as the directory, so any write beneath it
fails `ENOTDIR` instantly on every platform.

The general rule: a fixture that depends on a path the OS treats specially is not
portable, and "green locally" says nothing about the platform CI runs on.

## CI builds the image, because nothing else catches a build-context error

`npm run build` gained a dependency on `scripts/copy-ui-assets.mjs`, which the
Dockerfile's builder stage did not copy. A local build and the test job both
passed, because both have the whole repo on disk. Only the image has a restricted
context, and the failure surfaced at deploy time.

CI now builds the image and asserts it ships the UI assets, `openssl`, and the
`ui set-password` command.

## Hidden prompts must survive readline's repaint

`gateway ui set-password` looked hung on a real terminal. It was reading input
with an invisible prompt.

readline repaints the whole line on every keystroke in terminal mode, and the
repaint begins by clearing to end of screen — so a prompt written with
`process.stdout.write` *before* `question()` is erased by the first repaint.
Muting `_writeToOutput` stops the echo of typed characters but not the clear,
which is issued directly against the output stream.

readline now owns the prompt, and its renderer repaints the prompt rather than
the buffer. No test caught this because the suite drives those helpers through
pipes, where readline never enters terminal mode.

## Serialize the native build

Alpine is musl, so `better-sqlite3` has no usable prebuild and node-gyp compiles
from source at `make -j<nproc>`. On a small host that parallel spike can OOM at
the wrong instant. `ENV JOBS=1` costs a couple of minutes and removes the risk.
