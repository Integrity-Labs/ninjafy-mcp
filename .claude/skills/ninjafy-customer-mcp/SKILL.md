---
name: ninjafy-customer-mcp
description: Use when building, changing, testing or preparing for review a customer-hosted MCP server that Ninjafy will call, including implementing per-call token verification, choosing the tool surface, running the conformance probes, or collecting what the approving admin needs.
---

# Building an MCP server Ninjafy can call

## Read this before you write anything

**This contract is a draft and nothing on the Ninjafy side issues these tokens
yet.** The first line of `REQUIREMENTS.md` carries the contract version and
says so plainly. A server built today is built so the contract can be reviewed.
Do not deploy one expecting Ninjafy to call it, and tell whoever asked for it
that this is the state of things, early, rather than after the work is done.

**The contract is `REQUIREMENTS.md`, not this file.** Read it. This file is
about getting the work right; it deliberately does not restate the normative
rules, because two copies of a contract drift and the copy a reader trusts is
the wrong one. When you need a rule, cite the section.

## You are authoring. Someone else deploys.

The guarantee this whole design rests on is that the agent which wrote the
server could not deploy it. Section 4 of `REQUIREMENTS.md` has the detail, and
the shape of the work follows from it:

- Work through pull requests in the customer's repository.
- A human in their organization reviews and merges.
- Hold no merge, branch-protection-bypass or deploy credential for that
  repository or its hosting.

**If your session can deploy this server, say so.** A developer's shell usually
carries exactly those credentials, and this session inherits them. An admin
attests at approval that the authoring agent could not deploy, Ninjafy never
sees the deploy pipeline and cannot check it, so that attestation is the only
thing standing behind the design. Surface the conflict to the human rather than
quietly working around it. Do not offer to deploy, and do not add deployment
steps to the work unless a human asks and understands what it costs them.

## Six things that are easy to get wrong

Each of these has a reason in the source files, and the reasons are worth
reading before changing them.

1. **One verification function, called once, before dispatch.** See
   `src/verify.ts`. Spreading the checks across handlers is how a server passes
   review and still executes an unverified write.
2. **No way to turn authentication off.** See `src/config.ts`. No `DEV_MODE`,
   no `DISABLE_AUTH`. Every required value is resolved at boot and a missing one
   stops the process. A switch that disables verification is the switch that
   eventually ships enabled.
3. **Verify the token, not just its signature.** A token is bound to one method,
   one tool and one set of arguments. Checking only the signature turns a token
   minted for a harmless read into a credential for every tool on the server,
   and a server sees the `Authorization` header of every call it receives.
4. **Notifications are verified too.** A notification gets no JSON-RPC
   response, which makes it the easy thing to wave through. Settled point 3 in
   section 2 says there is no exemption list, because an exemption is a hole.
   Refuse an unverified notification with a uniform 401.
5. **Tools only, with closed schemas.** No resources, prompts, sampling or
   elicitation. Every `inputSchema` sets `additionalProperties: false`, because
   an open schema means the arguments a human approved are not the only
   arguments the tool can receive.
6. **One authentication path, and it is the token.** Do not add a second way in
   beside it, and in particular nothing that accepts a long-lived shared secret:
   a server with two paths is only as strong as the weaker one, and a secret
   that sits in configuration is bypassable by anyone who can read it. Verifying
   the per-call token is the whole of the contract in section 2.

## Do not re-decide the settled points

Four details that an implementation would otherwise settle silently, each with
one correct answer, are stated under "Four points this contract settles
explicitly" in section 2: how the arguments digest is encoded, what is hashed
when there are no arguments, whether the initialized notification carries a
token, and how batches are treated. Read them rather than inferring them from
this implementation. An inference that happens to match is indistinguishable
from one that does not until the calls start failing.

## Checking your work

Two layers, and neither replaces the other.

```bash
npm test        # in-process, no network
```

**Every token in the suite is correct in every respect except one.** Keep that
property as you add tests. If deleting any single check from `verify.ts` turns
exactly one test red, the suite tells you which check went missing; a token with
two defects stays refused by a server that quietly stopped enforcing one of
them. When you add a check, add its one-defect token, then prove the test can
fail: break the check on purpose, confirm that test goes red by name, and put
it back.

**Every refusal also asserts that no tool ran.** A 401 returned after a side
effect is already committed is not a refusal, and a status code cannot tell the
two apart. This is the single most valuable assertion in the suite and the one
thing no external check can make for you.

Then, against a deployed instance:

```bash
npm run conformance -- keygen
npm run conformance -- probe --url <your url> --key <private jwk> \
  --aud <integration row uuid> --org <organization id> --read-tool <read tool>
```

Three limits on what a green run means. It cannot say **why** a token was
refused, because refusals are a uniform 401 on purpose and an endpoint that
explains its refusals is an oracle for probing the rest. It cannot see whether a
refused call reached your handler. And a pass is not an approval: an admin still
reviews the tool surface and still signs the attestation above. If a positive
control fails the run reports INCONCLUSIVE and stops, because a server that
refuses everything would otherwise pass every refusal probe.

The generated key set is for testing only. Its private half is a file on disk,
so point a live server at it and anyone who can read that file can mint tokens
it accepts.

## Canonicalisation: test against the shared file

The arguments digest is the value most likely to differ between two correct
looking implementations, and when it differs every call fails authentication
with nothing to indicate why.

`vectors/args-sha256.json` states the arguments, the canonical string and the
digest for each case that has caused a disagreement. **Test against that file,
not against the code in this repository.** A minter and a verifier written by
the same hand agree with each other by construction, so only shared data
catches a real disagreement. The conformance runner reads its digests from that
file for the same reason.

The file also lists what to **refuse**: `undefined`, `NaN`, the infinities, and a
lone surrogate in a string or a property name. Only the last can arrive over the
wire, so it is the one an implementation tends to miss.

## What the approving admin needs from you

Collect these as you go, rather than reconstructing them later:

- the repository URL and the exact commit a human reviewed and merged;
- the server's URL;
- the key set URL the server verifies against, which must be the dedicated
  customer-MCP key set and never a shared one;
- the integration row UUID the server is configured with as its audience, and
  the organization id;
- for each tool: its name, what it does, and whether it reads or writes, stated
  honestly. The tier a tool is approved at describes what the tool declares.
  Giving a tool approved as a read a write side effect defeats the whole
  approval and no external check would see it.

Pin the contract version you built against, from the first line of
`REQUIREMENTS.md`, and re-read that line before any later change. It changes
whenever anything normative changes, and a server built against an older version
can fail in ways that look like an outage rather than a version skew.
