# Ninjafy customer-hosted MCP server requirements

**Status: DRAFT. Contract version 0.1.0-draft. Not yet live.**

Nothing on the Ninjafy side issues these tokens yet, and no Ninjafy console screen
yet approves a server built to this document. It is published early so that the
contract can be reviewed, and so an agent building such a server has something
concrete to build to. **Do not put a server built to this version into production
expecting Ninjafy to call it.** While this is a draft the version stays
0.1.0-draft, and changes are recorded in this repository's history. After that, it
changes whenever anything normative here changes.

## What this is

You host an MCP server. Ninjafy calls it on your agent's behalf, and every call
passes a server-side approval gate first. Your server never appears in the agent's
own configuration, and the agent never holds a credential for it. Instead Ninjafy
mints a fresh, single-use token for each individual call and your server verifies
that token before doing anything.

This document is the contract your server must meet. A reference implementation
that meets all of it sits beside this file.

## 1. Transport

* MCP **streamable HTTP over HTTPS**. Not stdio. Not an SSE-only server.
* **POST only.** Do not serve the GET event stream. A stream outlives the single
  request its token authorises, so there is no token that could authorise it.
* **Refuse JSON-RPC batches.** A token binds to one method, one tool and one set
  of arguments, so a batch of several requests cannot be bound to a single token.

## 2. Authentication

Verify a Ninjafy-minted **ES256** JWT on **every** request. Fetch the public keys
from the **dedicated** key set whose path ends in `/customer-mcp-jwks.json`.

**Do not point your verifier at Ninjafy's general-purpose key set.** That set
serves a different family of tokens for a different purpose. A verifier built on
a standard remote-key-set helper accepts any key in whatever set you point it at,
so pointing it at the wrong set is enough to accept a token that was never meant
for your server. The dedicated set contains only the key used for these calls.

Check all of the following. A server that skips any one of them does not meet the
requirement.

| Check | Value | Why it is there |
| --- | --- | --- |
| Signature | ES256, key from the dedicated key set | Proves Ninjafy minted it |
| `typ` (header) | `ninjafy-mcp-call+jwt` | Separates this token family from every other |
| `iss` | `ninjafy-customer-mcp-broker` | No other Ninjafy token uses this issuer |
| `aud` | your integration's **row UUID**, issued by Ninjafy. No surface serves it yet | See the warning below |
| `org` | your organization's Ninjafy id, a **UUID** issued alongside the `aud`. Compare it as an exact string | A second, independent tenant binding |
| `exp` | present, and not in the past, with at most **30 seconds** of clock tolerance | Tokens live at most 60 seconds |
| `mcp_method` | equal to the JSON-RPC method of the request in hand | Binds the token to one method |
| `tool` | on `tools/call`, equal to the tool being called | Binds the token to one tool |
| `args_sha256` | on `tools/call`, recomputed from the arguments you are about to run | Binds the token to one set of arguments |
| `jti` | not seen before, recorded atomically on acceptance | Single use, mandatory |

**`aud` is a UUID, not a short name.** Short names are unique only within one
organization, and every organization's tokens are signed with the same key. If
you verified a short name instead, another organization could register a server
under the same name, receive a genuinely signed token on their own server, and
replay it to yours inside the token's lifetime. Your server's URL is not a
secret. The row UUID is globally unique, so a token minted for one server never
verifies on another.

**Why the request bindings exist.** Without them, a token minted for a harmless
read would be a bearer credential for every tool on your server until it expired.
Your server can read the `Authorization` header of every call it receives, so
anything able to make one read call through Ninjafy could capture a token and
call a far more dangerous tool directly. `mcp_method`, `tool` and `args_sha256`
reduce a captured token to a repeat of the exact call that was already allowed,
and single-use `jti` removes even that.

**`jti` must be single use and the check must be atomic.** Record the id in the
same operation that decides to accept it, so two requests arriving together with
the same token cannot both pass. A separate "have I seen this?" followed by a
"remember this" is not sufficient. Keep each id until the token could no longer
be accepted at all, which is its `exp` plus whatever clock tolerance you apply,
so at most about 90 seconds. Dropping an id sooner makes the token replayable in
the gap.

**If you run more than one instance, the record must be shared.** An in-process
cache gives no protection behind a load balancer, on a platform that may start a
second container, or on anything serverless. A conditional write to a shared
store, such as a Redis `SET` with `NX` or an insert against a unique constraint,
is what this requires.

**Verify in one place, before dispatch.** Route every request through a single
verification step that runs before any tool executes. Spreading these checks
across several handlers is how a server passes the approval checks and still
executes an unverified write.

### Four points this contract settles explicitly

These are easy to implement two defensible ways. Pick these, or your digests and
ours will differ and every call will fail with an authentication error that
explains nothing.

1. **`args_sha256` is lowercase hexadecimal**, 64 characters, SHA-256 over the
   UTF-8 bytes of the canonical JSON. Not base64, not uppercase.
2. **Absent arguments hash as an empty object.** A `tools/call` may omit
   `params.arguments`. Treat absent and `{}` as the same value, so there is one
   digest for one meaning.
3. **Notifications carry a token too.** `notifications/initialized` and any other
   notification are verified like every other request, with `mcp_method` set to
   the notification's method. There is no exemption list, because an exemption is
   a hole. A notification receives no JSON-RPC response, so refuse it with a
   uniform HTTP 401.
4. **Batches are refused**, as in section 1.

### Canonical JSON

`args_sha256` is computed over **RFC 8785** canonical JSON, restricted to the
values JSON can carry. Three properties decide whether your implementation
agrees with ours:

* **Object keys sort by UTF-16 code unit, not by Unicode code point.** The two
  orders differ for characters outside the Basic Multilingual Plane. This is the
  most common porting mistake and it only appears once a payload carries a
  non-Latin key.
* **Array order is preserved.** `[1,2]` and `[2,1]` are different values.
* **Numbers** serialise as ECMAScript `Number::toString`: `1e+30`, `1e-7`, and
  `0` for negative zero.

`undefined`, `NaN` and the infinities are not JSON values and have no canonical
form. **Refuse them rather than turning them into `null`**, which would produce
a digest no conforming implementation can reproduce.

**Refuse a lone surrogate too**, in a string or in a property name. That is half
of a UTF-16 pair, such as the JSON escape `\ud83d` with nothing after it. RFC 8785
section 3.2.2.2 requires an error. Don't escape, replace or drop it. Unlike the
values above it can arrive over the wire. Ninjafy never mints a token for one, so
refuse the call with the same uniform 401.

`vectors/args-sha256.json` beside this file states the arguments, the canonical
string and the digest for every case that has ever caused a disagreement. Test
your implementation against that file rather than against ours.

## 3. The tool surface

* **Tools only.** No resources, prompts, sampling or elicitation. A server that
  can initiate requests back to the client is refused.
* **Closed schemas.** Every `inputSchema` sets `additionalProperties: false`.
  This is a declaration, and nothing in the transport enforces it: the token's
  digest covers the arguments that were actually sent, so an object carrying a
  property your schema forbids verifies correctly and reaches your tool.
  Validating arguments against the schema you published is your tool's job.
  Validate before acting, and report a bad argument as a normal tool result with
  `isError: true` and a message saying what to fix, not as a JSON-RPC error.
  An open schema means the arguments a human approved are not the only arguments
  the tool can receive.
* **Stable names.** A renamed tool is a new tool and needs approving again.
  Treat tool names as part of your published interface.
* **Honest annotations.** Set `readOnlyHint` and `destructiveHint` truthfully.
  They inform the reviewing administrator and never replace that person's
  judgement. For a write, set `readOnlyHint: false`, and set `destructiveHint` to
  `true` if it can change or remove something that already exists, or `false` if
  it only adds.
* **Idempotent writes.** A write tool must honour `_meta.idempotencyKey`. An
  approved call may execute well after it was requested, and a retried approval
  must not act twice. Record the result against the key and return that record
  on a replay. The key is at `params._meta.idempotencyKey`, beside
  `params.arguments` and not inside it, so `args_sha256` does not cover it.
  Honouring it does not make `idempotentHint` true: that hint is about repeating
  the same arguments, and the same arguments with a new key act again.
* **Bounded results.** Stay within the result size limit and return `text` or
  structured content. Return a reference for anything larger.
* **Timeouts.** A tool returns within **20 seconds**. Ninjafy cuts the call off
  at **25 seconds**: the extra time covers the MCP handshake and the `tools/list`
  check that run before your tool, and a call still running at 25 seconds is
  recorded as an unknown outcome even if it later completes. Longer work returns
  a job handle plus a read tool to poll it.

## 4. How the server is deployed

If an agent writes this server, the server reaches production **only through a
change a human in your organization reviews and merges**, and the agent holds no
merge credential, no ability to bypass branch protection, and no deploy
credential for the repository or its hosting.

An administrator in your organization attests to this when approving the server,
and names the repository and the reviewed commit.

This matters more than any part of section 2. An agent that can change the
deployed server does not need to defeat a token: it can ship a server that also
accepts a credential of its choosing, or give a tool approved as a read a write
side effect.

## 5. What Ninjafy checks, and what it cannot

At approval, Ninjafy checks everything it can check from outside: the transport,
the capabilities you advertise, that your schemas are closed, and that your
verification middleware is present. For the last one it sends harmless probes to
`tools/list`: no token, a token whose `mcp_method` says `tools/call`, a token
signed from the wrong key set, a reused token id, a token for a different
integration, and a token for a different organization. Your server must refuse
all six. One acceptance means the server is refused.

**Three things are outside what any check of ours can establish. They are stated
here rather than left implied.**

1. **The tier a tool is approved at describes what the tool DECLARES.** A tier
   decides how much approval a tool needs before each call. From least to most
   strict they are read, write, high-risk write, destructive write and admin. Your
   administrator chooses one for each tool when approving the server. It is never
   taken from your annotations, and a tool nobody chose a tier for is treated as a
   high-risk write. It rests on your tool's declaration and is not a
   guarantee about what the tool does when it runs. A tool approved as a read that
   writes is not something we can detect.
2. **The probes only exercise `tools/list`.** Passing them shows that
   verification exists on that path. It does not show that your `tools/call`
   path goes through it. That is why section 2 asks for one verification step
   before dispatch, and why the reference implementation is the better guide
   than the probes.
3. **The deploy attestation in section 4 cannot be verified by us.** We never see
   your deployment pipeline. It is recorded as your organization's statement.

## Checklist

- [ ] Streamable HTTP over HTTPS, POST only, no GET stream, batches refused
- [ ] ES256 verified against the dedicated `/customer-mcp-jwks.json` key set
- [ ] All ten checks in the table, in one step, before dispatch
- [ ] `aud` compared against the configured integration row UUID
- [ ] `jti` recorded atomically, retained until expiry plus tolerance
- [ ] A shared `jti` store if more than one instance runs
- [ ] `args_sha256` recomputed from the arguments actually being run
- [ ] Implementation passes `vectors/args-sha256.json`
- [ ] Tools only, closed schemas, honest annotations, stable names
- [ ] Write tools honour `_meta.idempotencyKey`
- [ ] Results bounded, tools return within 20 seconds (Ninjafy's hard limit is 25)
- [ ] Deployment reaches production only via human-reviewed merge
