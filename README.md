# Ninjafy customer-hosted MCP reference server

A small, complete MCP server that meets every requirement in
[`REQUIREMENTS.md`](./REQUIREMENTS.md), so you can read a working example rather
than only a specification.

**Status: DRAFT, contract version 0.1.0-draft.** The Ninjafy side that issues
these tokens is not live yet. Build against this to review the contract, not to
put a server into production expecting calls.

## What it demonstrates

Ninjafy mints a fresh, single-use token for every individual call to your
server. The hard part is not checking a signature, it is checking that **the
request in front of you is the request the token was minted for**. This server
does that in one place, before anything is dispatched:

* [`src/verify.ts`](./src/verify.ts) is the single verification step. Signature,
  token type, issuer, audience, organization, expiry, method, tool, argument
  digest, then a single-use token id, in that order.
* [`src/canonical-json.ts`](./src/canonical-json.ts) computes the argument
  digest. This is the one value your server and Ninjafy must compute
  identically, so it is the first thing to port and the first thing to test.
* [`src/server.ts`](./src/server.ts) shows where verification sits relative to
  dispatch, and refuses the request shapes no single token can authorise.
* [`src/tools.ts`](./src/tools.ts) shows a read tool and a write tool, with
  closed schemas, honest annotations and an idempotent write.

The token id store is deliberately behind an interface
([`src/jti-store.ts`](./src/jti-store.ts)): the implementation here is
in-memory and works for exactly one instance. Running more than one requires a
shared store, and the file says what shape it needs.

## Using the skill in your own codebase

Cloning this repository is enough to get the authoring guidance: the skill in
`.claude/skills/` loads whenever you work inside the clone.

To have it available while you work in **your own** codebase instead, install it
as a plugin:

```
/plugin marketplace add Integrity-Labs/ninjafy-mcp
/plugin install ninjafy-customer-mcp --marketplace Integrity-Labs/ninjafy-mcp
```

The plugin version is pinned to the contract version, so it is `0.1.0-draft`
until the contract stops being a draft. It carries the same warning as the top of
`REQUIREMENTS.md`, and for the same reason: an installed skill activates on its
own, long after whoever installed it read anything.

## Quick start

You need Node 20 or newer and npm. Serving a test key set locally over https
also needs `openssl`, because Node cannot make a certificate on its own; if you
do not have it, see "Developing without an https key set" below.

```bash
npm ci            # installs exactly what package-lock.json pins
npm test          # the whole suite, no network needed
```

The suite needs no configuration and no network. Running the server needs three
variables, all required, with no way to disable verification.

### You do not need anything from Ninjafy to start

Generate your own audience and org id. The real ones are both UUIDs. The server
checks only that the audience is a **UUID**, never that it is a real one, and it
doesn't check the org id's format. While you are developing you are minting the
test tokens as well, so any UUID works as long as the same one goes in both
places.

```bash
node -e 'console.log(crypto.randomUUID())'   # your development audience
node -e 'console.log(crypto.randomUUID())'   # your development org id
```

```bash
export NINJAFY_AUDIENCE='paste-the-first-uuid-here'
export NINJAFY_ORG='paste-the-second-uuid-here'
export NINJAFY_JWKS_URL='https://<your own test key set>/customer-mcp-jwks.json'

npm run dev       # listens on :8080
```

`npm run dev` is `tsx watch`, which restarts on every save. For a plain process,
build once and start it: `npm run build && npm start` (that runs
`dist/main.js`).

Two optional variables exist as well. `PORT` moves the listener off `8080`.
`NINJAFY_CLOCK_TOLERANCE_SECONDS` allows clock skew when checking `exp`, up to
a hard maximum of 30; it defaults to 0, and a wider window extends how long a
token stays replayable, so raise it only if your clocks demand it.

**Generate them once and keep them.** The comparison is an exact string match,
so a fresh UUID in your next shell makes every token fail as a bare `401`. The
401 itself says nothing, deliberately, but the server's log does: read it. Every
refusal prints one line, and a mismatch here prints

```
[auth] refused tools/list: bad-signature-or-claims (unexpected "aud" claim value)
```

which names the problem exactly. That line is your only diagnostic, so when
something is refused and you cannot see why, it is the first thing to look at.
For the same reason, beware that `uuidgen` on macOS prints
UPPERCASE while `crypto.randomUUID()` prints lowercase: mixing the two is a
mismatch that looks exactly like a broken server. Pick one and use that exact
string everywhere, including the conformance runner's `--aud` and `--org`.

`NINJAFY_JWKS_URL` is the one value you cannot invent, because the server
fetches keys from it. It does that when a call first needs a key, not at boot:
at boot only the URL's shape is checked, so a URL nothing is serving still
starts the server, and every call is then refused as `keyset-unreachable` (see
below). Generate a test key set with `npm run conformance -- keygen` and serve
it at an https URL whose path ends in `/customer-mcp-jwks.json`.

### Serving your own test key set over https

`conformance-keys/jwks.json` holds public keys only, so it is safe to put
anywhere. `https` is required and not negotiable: `src/config.ts` refuses any
other scheme at boot. That leaves two routes, plus a third for local
development only.

**Upload it to any static https host** you already use, at a path ending in
`/customer-mcp-jwks.json`. Nothing else is needed: the certificate is already
trusted, and a published public key set is not a secret. If you have no such
host, use the next route.

**Or serve it locally** with the runner's own `serve` command, which needs
`openssl` and a certificate your Node process trusts.
A self-signed certificate is not enough on its own, because `NODE_EXTRA_CA_CERTS`
trusts an *issuer*; serve a certificate signed by a local CA and point Node at
that CA:

```bash
# local-tls/ is gitignored: two of these files are private keys.
mkdir -p local-tls && cd local-tls

# a local CA, then a certificate for localhost signed by it
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 7 \
  -subj "/CN=Local Test CA" -addext "basicConstraints=critical,CA:TRUE"
openssl req -new -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr \
  -subj "/CN=localhost"
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -out leaf.pem -days 7 \
  -extfile <(printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth')
cd ..
```

Then serve the key set with that certificate, in its own terminal. This serves
the public half only, and refuses outright if you point it at the private one:

```bash
npm run conformance -- serve --cert local-tls/leaf.pem --key local-tls/leaf.key
```

```bash
# In the terminal that will run the server. NODE_EXTRA_CA_CERTS is read at
# process start, so it must be set BEFORE the server boots, not after.
export NODE_EXTRA_CA_CERTS="$PWD/local-tls/ca.pem"
export NINJAFY_JWKS_URL='https://localhost:8443/.well-known/customer-mcp-jwks.json'
```

Only the **path suffix** `/customer-mcp-jwks.json` is checked, so the port and
the `/.well-known/` prefix above are an example rather than a requirement.

**Never reach for `NODE_TLS_REJECT_UNAUTHORIZED=0`.** It makes this work by
switching off the verification you are here to test, and it passes just as
happily against a key set an attacker is serving.

See "Checking a deployed server" below.

### Developing without an https key set

If you have neither `openssl` nor an https host, you can still run a server
that really verifies tokens, by handing it the key set in-process. `Deps` in
`src/server.ts` takes a `keyStore`, marked **test-only**: it replaces the
remote fetch entirely, and it is how `test/conformance.test.ts` runs the probes
against a real socket.

**This is for local development only.** A server started this way never reads
`NINJAFY_JWKS_URL`, so it trusts whatever key set file is on its disk. Never
deploy it, and never point Ninjafy at it.

Save this as `dev-local.ts` at the root of the clone:

```ts
// dev-local.ts: LOCAL DEVELOPMENT ONLY. Trusts conformance-keys/jwks.json from disk.
import { readFile } from 'node:fs/promises';
import { createLocalJWKSet } from 'jose';
import { loadConfig } from './src/config.js';
import { createMcpHttpServer } from './src/server.js';

const config = loadConfig();
const jwks = JSON.parse(await readFile('conformance-keys/jwks.json', 'utf8'));
createMcpHttpServer({ config, keyStore: createLocalJWKSet(jwks) }).listen(config.port, () => {
  console.log(`listening on :${config.port}, verifying against conformance-keys/jwks.json (LOCAL ONLY)`);
});
```

`loadConfig()` still requires all three variables, so give `NINJAFY_JWKS_URL`
any https URL ending in `/customer-mcp-jwks.json`. It is checked for shape and
never fetched:

```bash
npm run conformance -- keygen
export NINJAFY_JWKS_URL='https://localhost/customer-mcp-jwks.json'   # shape only
npx tsx dev-local.ts
```

### Calling it by hand

The examples use `/mcp`, but this server answers a POST on any path. If you put
it behind a proxy, route only the path you publish.

Every call needs its own token, minted for that exact call: a token is
single-use, and a `tools/call` token is bound to the tool name and the
arguments. The runner's minting helpers in `conformance/mint.ts` are plain
exports, so a short script can mint one. Save this as `mint-one.ts`:

```ts
// mint-one.ts: prints one token for one call. Uses the TEST private key.
import { readFile } from 'node:fs/promises';
import { signerFromPrivateJwk, validClaims } from './conformance/mint.js';

const [method = 'tools/list', tool, argsJson] = process.argv.slice(2);
const jwk = JSON.parse(await readFile('conformance-keys/private-jwk.json', 'utf8'));
const sign = await signerFromPrivateJwk(jwk, jwk.kid);
console.log(await sign(validClaims({
  method,
  audience: process.env.NINJAFY_AUDIENCE!,
  organizationId: process.env.NINJAFY_ORG!,
  tool,
  args: argsJson === undefined ? undefined : JSON.parse(argsJson),
})));
```

The server needs both of these request headers, or the MCP transport rejects
the call before your tools see it:

```bash
TOKEN=$(npx tsx mint-one.ts tools/list)
curl -sS http://localhost:8080/mcp \
  -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

For a `tools/call`, mint with the same tool name and arguments you send, and
send `arguments` exactly as you minted them:

```bash
TOKEN=$(npx tsx mint-one.ts tools/call list_tickets '{"status":"open"}')
curl -sS http://localhost:8080/mcp \
  -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_tickets","arguments":{"status":"open"}}}'
```

Run `mint-one.ts` again for every request. Reusing a token is refused as a
replay, and a token for different arguments is refused as a digest mismatch;
both show up as a bare `401` and a line in the server's log.

### The real values, and why you cannot get them yet

All three are meant to be handed to you when an administrator in your
organization approves the integration. **That approval screen does not exist
yet**, the Ninjafy key set URL returns a `404`, and nothing on the Ninjafy side
issues these tokens, so a server built today has no counterparty. When the real
values exist you swap them in and change nothing else.

The audience is deliberately an opaque UUID rather than a short name, so it is
not a value you can derive or guess. It names one integration in one
organization, which is what stops a token minted for somebody else being
replayed against your server.

Configuration is resolved before the server listens, so a missing or wrong value
is a crash on deploy rather than a server quietly accepting things it cannot
verify.

That covers the **shape** of each value, which is all the server can check
without a network call. A `NINJAFY_JWKS_URL` that is well formed but unreachable,
or served under a certificate this process does not trust, starts normally and
then refuses every call. It is not mistaken for a bad token: those refusals are
logged as `keyset-unreachable`, with the underlying TLS or DNS code, which is a
different fault with a different fix.

### This server speaks HTTP, and the contract requires HTTPS

`src/server.ts` builds a plain `node:http` listener, which is why the
"Calling it by hand" examples above call it over `http://localhost:8080`. That
is fine while you develop and is
not acceptable for a deployment Ninjafy calls: terminate TLS in front of it,
with whatever your platform already uses (a load balancer, an ingress, a
reverse proxy), and publish the `https://` URL. Nothing in this server needs to
change for that, which is why it does no TLS of its own.

### Serving your own tools

`src/main.ts` passes no tools, so it serves the demo surface from
`src/tools.ts`. Replace them either way round: edit that file in place, or keep
your surface in your own module and hand it over, which is what the tests do.

In `src/main.ts`:

```ts
createMcpHttpServer({ config, tools: createMyTools() }).listen(config.port);
```

The test harness takes them too, so the refusal tests keep working against your
surface rather than the demo one: `startHarness({ tools: createMyTools() })`
records every invocation, which is what lets a test assert that nothing ran.

Each tool needs a `title`. It is optional in MCP and the contract doesn't ask for
one, but the types in `src/tools.ts` do, so a tool without one won't compile.

Check the arguments at the start of `run`, because nothing checks them against
your schema first. Return `isError: true` with a message for a bad one. An error
thrown from `run` reaches the caller the same way, message included, so don't
throw anything you wouldn't show them.

Either way the rules in `src/tools.ts` still apply, and `Deps` in
`src/server.ts` is where the other seams are: the token id store, a refusal
hook for your own logging, and `keyStore`, a **test-only** override for where
public keys come from (see "Developing without an https key set"). Leave
`keyStore` unset in anything you deploy, so the server reads its keys from
`NINJAFY_JWKS_URL`.

## The test suite is the point

Most of the value here is in the tests, not the server.

**Every token in [`test/auth.test.ts`](./test/auth.test.ts) is correct in every
respect except one.** That is what makes the suite discriminating: if you delete
any single check from `verify.ts`, exactly one test turns red and its name tells
you which check went missing. A token with two defects would stay refused by a
server that had quietly stopped enforcing one of them.

**Every refusal also asserts that no tool ran.** A 401 returned after a side
effect has already been committed is not a refusal, and a status code on its own
cannot tell the two apart.

The suite covers the six probes Ninjafy sends at approval, plus the checks those
probes cannot reach. Those probes only ever touch `tools/list`, so they can show
that verification exists somewhere; only your own tests can show that your
`tools/call` path goes through it.

### Shared vectors

[`vectors/args-sha256.json`](./vectors/args-sha256.json) states the arguments,
the canonical string and the digest for each case that has caused a
disagreement, including the UTF-16 versus code-point key ordering trap and the
values that must be refused rather than coerced.

**Test your implementation against that file, not against ours.** A minter and a
verifier written by the same hand agree with each other by construction; only
shared data catches a real disagreement.

## Checking a deployed server

The suite above runs in-process. Once your server is deployed somewhere, the
conformance runner presents the same malformed tokens to it at the URL you
give. Give it the `https://` URL Ninjafy will call. The runner also accepts a
plain `http://` URL, which is useful locally, but a PASS over http says nothing
about the HTTPS transport rule in `REQUIREMENTS.md` (section 1):

```bash
npm run conformance -- keygen
# publish conformance-keys/jwks.json at an https URL ending in
# /customer-mcp-jwks.json, point NINJAFY_JWKS_URL at it, restart the server

npm run conformance -- probe \
  --url https://your-server.example.com/mcp \
  --key conformance-keys/private-jwk.json \
  --aud "$NINJAFY_AUDIENCE" --org "$NINJAFY_ORG" \
  --read-tool <a read-only tool name>
```

`--read-tool` must name a tool this server really has, spelled as `tools/list`
reports it, and it must succeed when the probe calls it. With no `--read-args`
it is called with **no arguments**, so a read tool with a required argument
needs them supplied:

```bash
  --read-tool get_order --read-args '{"order_id":"A-1"}'
```

Three things to know before reading a result.

**The generated key set is for testing only.** Its private half is a file on
your disk, so a live server pointed at that key set can be driven by anyone who
reads the file. Switch `NINJAFY_JWKS_URL` back to Ninjafy afterwards.

**A positive control failing ends the run as INCONCLUSIVE.** A server that
refuses everything would otherwise pass every refusal probe, which is the shape
of a misconfigured server rather than a compliant one.

**A pass is not an approval, and it cannot see inside your server.** Refusals
are a uniform 401 by design, so the runner shows that a bad token was refused
and never why. It also cannot show that a refused call did not reach your tool
handler. That assertion lives in the in-process suite, with a recording double,
and it is the one worth copying into your own tests first.

Every `tools/call` probe is aimed at the read-only tool you name, so a run never
writes anything. Tool-mismatch is built from a token minted for a tool name that
does not exist.

## Porting this to another language

In this order:

1. The canonical JSON and digest, verified against `vectors/args-sha256.json`.
2. The single verification step, with the claim checks in the same order.
3. The refusal tests, keeping one defect per token.
4. The transport rules: POST only, no stream, no batches.

The conformance runner is language-neutral: it talks HTTP, so it checks a server
written in anything.

## Licence

MIT, see [LICENSE](./LICENSE). Provided as an example to build from. Copy it,
change it, keep nothing.
