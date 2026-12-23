# Bridged MCP servers: knowing who is calling

A bridged MCP server is an external server an operator registered
(`noo mcp server add`) and placed on a node. Its tools reach people through the
gateway's doors (`/mcp/user`, `/mcp/operator`) and through chat. By default the
server sees no caller at all. This page is for the person who writes such a
server and wants to know who is asking.

## For people

**What it is.** Register the server with `--forward-identity signed` and the
gateway attaches, to every `tools/call` it forwards, a small signed token: a
statement of who is calling. The node agent carries it unchanged in the
`X-Noo-Caller-Assertion` request header. The server checks the signature against
the gateway's public key, so it does not have to trust the node it runs on to
say who the caller is.

```bash
noo mcp server add media --transport http --url https://127.0.0.1:9000/mcp \
    --header Authorization=$MEDIA_KEY --audience company --forward-identity signed
```

The default is `none`: the server is sent exactly what it was sent before, with
no token and no new field. Turning `signed` on tells the server the account
name, role and team names of every person who calls it; turn it on only for a
server you trust with that. `noo mcp server show <id>` prints the mode, where
the key set is served and the current key id.

**What the token says.** A signed JWS (ES256), valid for 60 seconds, with these
claims and no others:

| Claim | Meaning |
|---|---|
| `iss` | `noo-gateway` |
| `aud` | `mcp:<server id>`: the id the operator registered the server under. A token for one server is useless at another |
| `sub` | the caller's account name (a connection `alice/laptop` is the account `alice`). Absent when no person is behind the call |
| `role` | `user`, `operator` or `admin`, as the gateway used it for the call. Under a "View as" view it is the narrowed role, never the wider one. Absent with `sub` |
| `teams` | team names, without the `team:` prefix; always present, an empty list when the person is in none |
| `door` | `user`, `operator`, `chat`, or `internal` when no person is behind the call |
| `tool` | the tool name as the server knows it |
| `jti` | a fresh UUID per call; the same value is the `request_id` of the gateway's call record |
| `iat`, `exp` | seconds since the epoch; `exp` is `iat` + 60 |
| `act` | optional, `{"sub": "key:<name>"}`: the name of the key the call arrived with, where the door knows it. Informational |

The header is `alg: ES256`, `typ: noo-caller+jwt` and a `kid`.

**What it does not prove.** It says who the gateway authenticated for this call
and what role and teams that person had at that moment. It does not say the
person meant these arguments: the arguments are not in the token and not
signed. It does not carry the caller's credentials, their prompts or any
gateway permission (no scopes). A copied token can be replayed for its 60
seconds, against that one server and that one tool, with other arguments; a
server that spends money or GPU time on a call should also remember each `jti`
for a minute and refuse a repeat.

**Where the key is.** `GET /.well-known/jwks.json` on the gateway. It is
public, needs no credential, is served whether or not any add-on is on, and
carries only public members. With no signing key configured it answers
`{"keys": []}`. The gateway signs with the key it already holds for exchanged
agent tokens (`NOO_JWT_SIGNING_KEY`); there is no separate key and no extra
setting. During a rolling rotation the set holds more than one key; pick the
key by the token's `kid`, and re-fetch the set when a `kid` is not in your
cached copy ([Rotating the signing key](../security/secrets.md#rotating-the-signing-key)). `signed` is refused at registration when that key is not set, and a
call is refused, not sent unsigned, when it cannot be signed.

**When a call is refused.** Before anything reaches the server, with a tool
error that begins with the code:

| Code | When |
|---|---|
| `identity_mint_failed` | no ES256 key, or the caller's role could not be established |
| `identity_too_large` | the token would be over 4096 bytes (very many or very long team names) |
| `node_cannot_forward_identity` | no placed node advertises that its agent forwards the assertion (an older agent); update the node agent |
| `forward_identity_not_built` | the registration holds a mode this gateway does not build |

A node whose agent is older is skipped like an unreachable one; if every placed
node is skipped for that reason the call is refused. A server registered `signed`
is never called without identity.

A registration may not set the header `X-Noo-Caller-Assertion` itself, in any
mode, and the node agent removes any copy of it before it sets its own. The
node-local secret headers (`--header K=$NAME`) keep working unchanged alongside.

**Redirects.** A bridged call follows a redirect only within the registered
server's origin (the same scheme, host and port), and only a 307 or 308, which
keep the method and the body. Register the server under the address it finally
answers on: a proxy that answers `/mcp` with a 301 to `/mcp/` needs `/mcp/`, and
a server that moves `http` to `https` needs the `https` address. Any other
redirect fails the call:

| Error | What the server answered |
|---|---|
| `redirect_to_other_origin` | a redirect to another scheme, host or port |
| `redirect_drops_request` | a 301, 302 or 303 within its origin, after which the call would not be sent |
| `too_many_redirects` | 10 redirects in a row |
| `redirect_unreadable` | a redirect to something that is not a URL |

The tool error does not name the other address. The operator reads its scheme,
host and port in the hosting node's agent log (`noo cluster logs <node> agent`).

## Content a tool returns

What the gateway hands the caller of a bridged tool, block by block:

| The server returns | The caller gets |
|---|---|
| `text` | the text. Consecutive texts and notes are joined by a newline into one text block |
| `resource_link` | a mesh-file handle (see [files a tool returns](../channels/mcp-your-client.md)) |
| `image` | the image, unchanged, when it passes the rules below; otherwise a one-line note |
| anything else (`audio`, an embedded `resource`, an unknown kind) | `[<kind> content omitted]`, the kind named |

An image passes when its `mimeType` (trimmed, lowercased) is `image/png`,
`image/jpeg`, `image/webp` or `image/gif`, its `data` is valid base64, it is at
most 1 MiB decoded, and the images of the reply together stay within 4 MiB
decoded (counted in order). A passing image keeps its `data` and `mimeType`
exactly as the server sent them, in its place among the texts. Otherwise it is
replaced by one of these notes:

| Note | Why |
|---|---|
| `[image omitted: type image/svg+xml is not passed through]` | the type is not in the list (SVG never is) |
| `[image omitted: no mimeType]` | the block has no `mimeType` |
| `[image omitted: data is not valid base64]` | the data does not decode |
| `[image omitted: 2.3 MiB exceeds the 1 MiB limit]` | one image is over 1 MiB decoded |
| `[image omitted: the reply's images exceed the 4 MiB total]` | the image would take the reply past 4 MiB |

1 MiB per image is about fifteen times a typical 40-70 KB screenshot and keeps
what a client model takes in bounded; 4 MiB per reply bounds the memory of a
door's answer and stays well under the node's 16 MiB reply limit (base64 adds
a third on the wire, about 5.4 MiB). With no image in the reply, the answer is
one text block. On a node reached over the bus only (see [Sizes](#sizes)) the
whole reply is held to 900 KiB, so images there come to about 670 KiB decoded
per reply at most.

A caller that reads text only (chat, a scheduled run) gets a rendering in
which an image reads `[image image/png 48 KiB]`: its type and size, never its
data. Logs, audit rows and the call record hold counts and sizes only.

## A changed tool list waits for an operator

The hosting node re-lists a bridged server every few minutes and reports its
tools to the controller. The controller keeps an **approved** copy of each
server's list and the doors serve only that copy. When a server's list changes
(a tool added or removed, an input schema or a description changed), the
change is held as **pending**: callers keep the approved list until an operator
confirms the change on the controller.

- **A new registration.** The first list its node reports is approved by the
  act of registering it, once, and audited as the first list.
- **On upgrade to this version.** Every existing server's list, as the
  controller holds it then, becomes its approved list. Nothing is raised for
  what is already served; a change after that waits.
- **A tool the server no longer offers** leaves what the doors serve at once
  (it cannot be called) and is shown in the pending change.
- **What counts as a change.** The mesh computes a digest over each tool's
  name, input schema and description in a canonical form (key order and
  spacing do not count). Nothing the server says about its own version decides
  it.

While a change waits, `noo mcp server list` and `show` say how many tools it
touches, `noo cluster verify` prints a `bridged tool lists` warning row, and
one operator alert is raised for that change. To review and confirm it:

```bash
noo mcp server upgrade srv_a                  # shows the change, then asks
noo mcp server upgrade srv_a --yes --expect sha256:<digest>
noo mcp server upgrade srv_a --reject         # keep the approved list
```

The command lists each tool added (`+`), removed (`-`) and changed (`~`),
saying whether its input schema, its description or both changed, with a
changed description shown before and after. It confirms only the list it
showed: if the server changed again in between, the controller refuses and
nothing is adopted. `--expect` pins that list from a script; without a
terminal, `--yes` is required. A rejected list is not raised again; a further
change is. Confirming does not re-register the server, re-enter a secret,
change a placement or restart anything: the doors serve the new list at once,
and a client with a session is told the list changed on its next request.
Each step is in the audit log (`mcp_server_tools_pending`, `_confirmed`,
`_rejected`, `_first_list`) with the actor, the digest and the counts.

The same verb changes a registration in place from an export:
`noo mcp export -f servers.yaml`, edit the server's entry, then
`noo mcp server upgrade srv_a --from-file servers.yaml`. It shows each field
that differs (`spec`, `kind`, `audience`, `note`, `enabled`), asks, and
updates only those; a field the entry leaves out is kept, and the transport is
not changed in place. Secrets are never part of it: a header names a `$NAME`
the node resolves (`noo node mcp-secret set` on that node). If the server's
tool list differs after the change, that waits for confirmation like any
other. `noo mcp export` does not carry the approved list, and `noo mcp import`
never approves one.

This gates the tool LIST only. What an existing tool does can still change when
the server changes; the server's audience, the identity it is sent and the
node's sandbox bound what it may reach.

## For agents

**Make a repeated call harmless where you can.** The gateway sends a call to a
second node only when it did not start on the first (see
[A server placed on several nodes](#a-server-placed-on-several-nodes)), but a
caller may call again after an error that says the tool may have run. Take an
id for the work from the caller, and answer a repeat with the first result.

**Verify on every `tools/call`**, in this order. `initialize`,
`notifications/*` and `tools/list` carry no assertion by design and must not
require one.

1. Exactly one `X-Noo-Caller-Assertion` header, at most 4096 bytes, three
   dot-separated segments; else refuse (`identity_missing` / `identity_malformed`).
2. Header `alg` is `ES256` (refuse `none` and every `HS*`), `typ` is
   `noo-caller+jwt`, a `kid` is present.
3. Find the key by `kid` in the cached key set. On an unknown `kid`, refetch once
   (at most once a minute); still unknown: `identity_untrusted_key`. Cache the
   set up to an hour. Never accept a token you could not verify; if the fetch
   fails and the cache is older than an hour, refuse.
4. Verify the signature.
5. `iss` is `noo-gateway`.
6. `aud` is `mcp:` plus your own registered id.
7. Allow 30 seconds of leeway on `iat` and `exp`; refuse a token whose
   `exp - iat` is over 120.
8. `tool` equals the JSON-RPC `params.name`.
9. Optional, recommended for costly tools: refuse a `jti` already seen in the
   last `exp - now + 30` seconds.
10. Only now read `sub`, `role`, `teams`, `door`.

On any failure return a tool error (`isError: true`) naming only the reason
class. Do not run the tool, do not echo the token or claims, do not fall back to
running as nobody, and log the class and the `jti`, never the token.

Using the identity: store `sub` as the owner of anything a call creates, and
filter every list, status, cancel and download by it. An absent `sub`
(`door: internal`) means the gateway itself, never "anyone". Never take an
account from the tool arguments or a path: an argument is data, the token is the
caller. Do not bind an identity to an `Mcp-Session-Id`; the assertion on each
`tools/call` is the only source.

An example only (Python, `pip install "pyjwt[crypto]"`); `deny` returns a tool
error and stops:

```python
import jwt
from jwt import PyJWKClient

JWKS = "https://ctrl.example/.well-known/jwks.json"
MY_ID = "mcp:srv_a"                       # "mcp:" + the id you were registered under
keys = PyJWKClient(JWKS, cache_keys=True, lifespan=3600)

def caller(headers, tool_name):
    tok = headers.get("X-Noo-Caller-Assertion") or deny("identity_missing")
    try:
        if jwt.get_unverified_header(tok).get("typ") != "noo-caller+jwt":
            deny("identity_malformed")
        key = keys.get_signing_key_from_jwt(tok).key
        c = jwt.decode(tok, key, algorithms=["ES256"], audience=MY_ID,
                       issuer="noo-gateway", leeway=30,
                       options={"require": ["exp", "iat", "iss", "aud", "jti", "tool"]})
    except jwt.PyJWTError as e:
        deny("identity_" + type(e).__name__)   # a reason class, never the token
    if c["tool"] != tool_name or c["exp"] - c["iat"] > 120:
        deny("identity_claims")
    return c.get("sub"), c.get("role"), c.get("teams", []), c["jti"]
```

The gateway's own verifier refuses an assertion (its `aud` is not the
gateway's), so a token a server receives cannot be used against the gateway.

## Sizes

How large a call to a bridged tool, and its answer, may be:

| What | Limit |
|---|---|
| A request to either door (`/mcp/user`, `/mcp/operator`) | 256 KiB |
| A `tools/call` to a bridged server's tool, at either door | up to `mcp_bridge.max_call_mib`: 16 MiB by default, 1 to 16 |
| The call request the node agent accepts | 17 MiB (16 MiB of arguments plus 1 MiB for the tool name and caller assertion). Not adjustable in this release: the node agent has no setting for it, so the gateway is where it is lowered |
| The reply the node agent reads from the server | 16 MiB. Not adjustable in this release |
| The answer the gateway reads from the node | 17 MiB (the reply limit plus 1 MiB of envelope) |
| A call to a node reached over the bus only (no live tunnel and no HTTPS address) | 900 KiB each way: the request and the reply each travel as one bus message |

The gateway sends a bridged call down the hosting node's tunnel when one is
live, else over HTTPS to the node agent: both carry any size, so the limits
above are the ones that apply. It uses the bus only for a node that has
neither, and there both bodies are held to one bus message. When no
connection to the node can be made over HTTPS, nothing has reached it, and
the call goes over the bus once instead. Once a call may have reached the
node, the gateway never repeats it over another transport.

The 256 KiB limit holds for every other request. A call is checked after the
key is: a caller with no valid key has no body read. Set the call limit with
`noo config set mcp_bridge '{"max_call_mib": 8}'`; a gateway restart applies
it, and a value outside 1 to 16 is refused when written, naming the key
(`mcp_bridge.max_call_mib out of range: 0 (allowed 1 to 16)`).

Two refusals carry a stable name:

- `request_too_large`: a JSON-RPC error (code `-32030`, HTTP 200) whose
  message starts `request_too_large:` and states the limit and the size
  received, with `error.data` of `{"name": "request_too_large", "limit_bytes":
  N, "received_bytes": M}`. When reading stopped at the limit, the message says
  "more than" the limit and `received_bytes` is what had been read. The node
  agent answers a call request over its own limit with HTTP 413 and the same
  name in its error text; a call request over 900 KiB to a node reached over
  the bus only is refused the same way by the gateway, before anything is sent
  (`request_too_large: the call request is N bytes and <node> is reached over
  the bus only ...`). Another hosting node may still take the call; when none
  does, the tool error is that text, beginning `request_too_large`.
- `reply_too_large`: the server's reply is over 16 MiB (the node agent), the
  node's answer is over what the gateway reads, or, on a node reached over the
  bus only, the reply is over the 900 KiB one bus message carries. It is a tool
  error beginning `reply_too_large`, never a truncated or unparseable reply.
  The tool has run, so the call ends there: it is not sent to another node.

Input larger than these limits belongs in a file the caller placed in storage,
with the tool taking its address; a tool that returns a large result returns it
as a file (see [Files a bridged tool returns](../channels/mcp-your-client.md#files-a-bridged-tool-returns)).
`noo cluster verify` shows the effective limits in one line on its
`MCP file store` row.

## How long a call may run

| What | Limit |
|---|---|
| A tool call, from the node agent to the server | the `timeout_secs` of the call request the node agent receives, up to 600 seconds (a larger value counts as 600); 120 seconds when it names none |
| Connecting to an HTTP server, and its answers to `initialize` and `tools/list` | 10 seconds each. Not adjustable in this release |

The gateway's doors and chat name no `timeout_secs`, so a call made through
them has 120 seconds. The limit covers the whole reply, also one sent as an
event stream: a progress frame does not extend it. A call that reaches it is a
tool error that names the server, the tool and the limit (`deadline exceeded:
MCP server "srv_a" did not answer tool "render" within 2m0s (the tool may still
be running)`). The gateway waits 10 seconds longer than that for the node, so
this error is the one that arrives. A tool that needs longer returns an id at
once and offers a second tool that reads the result.

## A server placed on several nodes

A call goes to the first hosting node, in node-id order. Another node is asked
only when the call certainly did not start on the one before, so a tool that
changes something is not run twice by the gateway:

| What happened on a node | Another node is tried |
|---|---|
| No connection to the node, or no way to reach it | yes |
| The node says the server is not placed or not running there, its handshake failed (a redirect that was not followed included), or nothing listens at its address | yes |
| The node refused the request before running it (its size, its authorization, too many calls at once) | yes |
| The call reached its deadline, or the node did not answer in time | no |
| The connection to the node was lost once the request was on its way | no |
| The server answered the tool call with a redirect that was not followed, or that led to no connection | no |
| The server answered with an error of its own (an HTTP error status, a JSON-RPC error) | no |
| The reply was too large, or could not be read | no |

Where no other node is tried because the call failed part-way, the caller gets
that node's error as a tool error ending `'render' may have run there, so the
call was not sent to another node`. Check whether the tool did its work before
calling it again. The error does not repeat the URL of the node or of the server.
The gateway does not read a tool's `readOnlyHint` or
`idempotentHint`: every tool is treated as one that must not run twice.

The node agent says which case it is in the `started` field of its error
answer: `false` when the call was never handed to the server, `true` when it
may have run. When an HTTP server refuses a call that names a session (404, or
400), the call counts as one that may have run and is not sent again; the next
call starts a new session. For an agent that does not send the field, the gateway decides
from the status and the error text, and treats what it cannot place as a call
that may have run.

## Calls in flight

Two settings bound how much the gateway holds at once for bridged calls:

| Setting | Default | Range | What it counts |
|---|---|---|---|
| `mcp_bridge.in_flight_mib` | 64 | 33 to 4096 | bytes held gateway-wide for bridged calls in flight: a request body over 256 KiB while it is read and sent, and a reply as it arrives |
| `mcp_bridge.calls_per_key` | 4 | 1 to 64 | bridged tool calls one service key has in flight at once, at either door |

Set them with `noo config set mcp_bridge '{"in_flight_mib": 128, "calls_per_key": 8}'`;
a gateway restart applies them. A value outside its range is refused when
written, naming the key. The lowest `in_flight_mib` (33) holds one call at the
largest request and the largest reply, so a single call always runs when
nothing else is in flight.

How a call is counted:

- The key is checked first. A caller without a valid key has nothing reserved
  and no body read.
- Before a byte of the body is read, a request whose `Content-Length` is over
  256 KiB reserves that length and one of its key's calls. A request with no
  `Content-Length` reserves the per-call maximum (`max_call_mib`) while it is
  read. Once read, the reservation becomes the size received; a body that
  turns out to be 256 KiB or less gives everything back.
- A bridged `tools/call` of 256 KiB or less needs no bytes: it takes one of
  its key's calls when it is dispatched.
- A reply is counted as it arrives, chunk by chunk, until the call returns. It
  is not reserved at its 17 MiB maximum up front: most replies are small, and
  that reservation would let only three bridged calls run at once under the
  default 64 MiB.
- Everything is given back when the request ends, however it ends.

A limit that is reached refuses at once; nothing waits for room. The refusal
is named `bridge_busy`:

- Before anything ran (the byte budget for a request body, or the key's
  calls): a JSON-RPC error with code `-32031`, HTTP 200, whose message starts
  `bridge_busy:` and names the setting and its value, for example
  `bridge_busy: this key has 4 bridged tool calls in flight, the most
  mcp_bridge.calls_per_key allows; nothing ran, retry when one of them has
  answered`. `error.data` is `{"name": "bridge_busy", "limit":
  "calls_per_key" | "request_bytes", "setting": "mcp_bridge.…", "limit_value":
  N, "retry": true}`. Nothing reached the node, so a client may send the same
  call again: after one of its own calls has answered for `calls_per_key`, or
  after a short pause (a second or more, growing on repeats) for
  `request_bytes`.
- While a reply was being read (the byte budget filled while it arrived): a
  tool error beginning `bridge_busy:` that says the tool ran and its reply was
  not kept. The tool has run; sending the call again runs it again, so a
  client retries only a call that is safe to repeat.

`noo cluster verify` shows both settings on its `MCP file store` row
(`≤ 64 MiB in flight, ≤ 4 per key`). The gateway's `/metrics` counts the
refusals in `noo_mcp_bridge_busy_total{reason}` and shows the bytes held now in
`noo_mcp_bridge_in_flight_bytes` (see
[Monitoring](../operating/monitoring.md#the-gateway-metrics-endpoint)).

Not built: waiting in a queue for room, a limit per bridged server, and
streaming a request body to the node without holding it in the gateway.
