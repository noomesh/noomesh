# The node-agent trust contract

What the controller may make a node do, and what it may not.

Work in this mesh flows controller → node. The controller holds the
database, and the database is where desired state lives: which backends a
node runs, where its models live, which external MCP servers it hosts. A
node reads that state and converges toward it.

The question this page answers is the next one. **A controller that has been
taken over — a compromised gateway process, an edited `noo_node_config` row,
a stolen gateway certificate — is inside the trust boundary for issuing
instructions. It must not thereby own the boxes.** The node agent runs as
`noo-agent` in the `docker` group on Linux (a Mac runs it as the enrolling user; a controller host with no `noo-agent` account runs it as root), and the docker socket is host-root-equivalent; if desired
state can name any path, any image and any command, then one row in one table
is root on every node in the fleet.

So the node bounds what it will act on. The controller **proposes**; the node
**disposes**. Every bound below is compiled into the agent or read from the
node's own `/etc/noo-node-agent.env` — never from a request field and never
from a database row, because an allow-list the controller can extend is not
an allow-list.

---

## The contract

### The controller MAY

| Instruction | Bound |
|---|---|
| Start a backend from the agent's own spec table (`vllm`, `llamacpp`, `ollama`, `embedding`, `reranker`, `airllm`, `harness`) | The container shape is the agent's. The placement chooses model, image, port, TLS and *tuning* env |
| Choose the `/models` mount source (`node_config.models_dir`) | The path must resolve **under a root this node declared** — see [Declared host roots](#declared-host-roots) |
| Set placement `env` | Only keys on the [tuning allow-list](#placement-env-allow-list) |
| Run a skill in the skills sandbox (`POST /api/skills/run`) | Non-root, `CapDrop ALL`, `no-new-privileges`, pid cap, no host network, bind sources under the declared skill roots (or inline `files`) |
| Start a managed container (`POST /api/containers/start`) | The same floor as a skill, plus an image allow-list |
| Place an external MCP server | `streamable_http` only — a URL the node dials out to. Any other transport from the controller is refused as `mcp_transport_not_dialled`; servers that run on the node are declared on the node |
| Call a tool on a placed MCP server, read logs, read metrics, run inference, clean disk, restart the agent | Controller identity required — see [Who is the controller](#who-is-the-controller) |
| Preseed a model weight from the controller's store | Only against a **digest the controller states in its artifact manifest** |
| Benchmark the running chat model (`POST /bench`) | Controller identity required, one bench at a time, 600 s in all — see [Harness profile](#harness-profile) |
| Set two of the agent's timings (desired-config `node_timing`: the leftover grace, 120 to 86400 s, and the reconcile tick, 30 to 300 s) | Those two whole numbers and nothing else, held in memory: no other name is read, nothing is written to the node's config or environment, and a value outside its range is refused on the node with the one in force kept — see [`node_timing`](../reference/config.md#node_timing--node-agent-timings-delivered-to-every-node-gateway) |
| Set the node's harness profile (desired-config `harness_profile`) | Numbers and enums the agent applies to its own bounds; the env on the box still wins — see [Harness profile](#harness-profile) |
| Have a backend container removed after an explicit unplace (desired-config `unplaced`) | Only that node's own record, at most 24 h old, seen on two consecutive good reads, for a container the agent labelled and named, created before the unplace — see [Removing a backend after an unplace](#removing-a-backend-after-an-unplace) |

### The controller MAY NOT

- **Mount an arbitrary host path.** Not `/`, not `/etc`, not a user's home,
  not anywhere outside the node's declared roots.
- **Run an arbitrary host command.** There is no exec verb, and there is no
  longer a stdio MCP placement either — see below.
- **Use host networking.** Neither skills nor managed containers. A container
  on the node's loopback is in reach of every service that trusts
  `127.0.0.1`, the agent's own control API included.
- **Read the agent's environment.** Child processes get a built environment
  (`PATH`, `HOME`, `LANG`, `LC_ALL`, `TZ` plus their own resolved values),
  never `os.Environ()`. Secret references in an MCP spec resolve against a
  node-local file the operator wrote — not against the agent's env, which
  holds the fleet secret, the node-agent token and the NATS password.
- **Give a container capabilities.** Backends, skills and managed containers
  all run `CapDrop ALL` + `no-new-privileges`.
- **Run a tool on the node.** Tools run in the gateway's tool gate, which
  owns approval, sandboxing and audit. The `tool_exec` job type refuses.
- **Reach a node that cannot identify it.** See below.

---

## Who is the controller

Every route below `/health` is gated by a bearer that is either
`NOO_NODE_AGENT_TOKEN` or an HMAC signed with `NOO_CLUSTER_SECRET`. Both are
**fleet** secrets — every node holds them, because every node needs them to
talk to the controller. A token signed with a shared key names its caller,
but that name is a claim, so the token answers "is this the fleet?" and never
"is this the controller?".

**The HMAC is bound to the request (v2).** The original token signed only
`<actor>:<time>`, so a copy of one `Authorization` header worked on any route,
with any body, for five minutes. The current form signs

```
v2 \n METHOD \n path?query \n sha256(body) \n actor \n time \n nonce
```

and travels as `v2:<actor>:<time>:<nonce>:<signature>`, with a fresh 128-bit
nonce per request. A verifier checks the signature against *the request in
front of it*, so the same header cannot be moved to another path, method or
body, and remembers every nonce it accepted for the five-minute window, so a
captured request cannot be sent twice (the gateway keeps the set in Redis,
falling back to its own memory; a node agent keeps it in memory, bounded, and
refuses new tokens rather than admit unchecked if it ever fills). It applies
in both directions: nodes sign their calls to the controller (registration,
heartbeat, log shipping, desired-config, manifests, the apply report) and the
agent verifies v2 from the peers and the controller that call it. A body over
64 MiB (gateway) or 32 MiB (agent) is refused instead of admitted unbound.

**The old form is gone.** The v1 token (`<actor>:<time>:<hmac>`) is refused
everywhere: the gateway and every node agent answer it `401
cluster_token_v1_refused` (the agent: `403`) with the fix in the body, and
count it as a refusal under `cluster_hmac_v1_refused` (gateway and agents
alike), so a caller still signing it is visible by name for one release: `noo
cluster verify --controller`, row `legacy lanes`, warns and names it. There is
no switch to re-admit it. The `NOO_CLUSTER_TOKEN_V1` posture gate, the v1
admission lane (`cluster_hmac_v1`) and the signer pin
`NOO_CLUSTER_TOKEN_SIGN=v1` were deleted once the fleet had run on v2 alone
(the gate was closed live on 2026-10-26; the last v1 admission fleet-wide was
2026-10-20). A node agent that cannot sign a request as v2 (an unreadable or
oversize body) fails that call with an error instead of sending a v1 token that
would only be refused. Roll the controller first (it must understand v2
before a node sends it), then the nodes; `noo upgrade --nodes` rolls the
nodes.

An upgrading box that still holds a `NOO_CLUSTER_TOKEN_V1` posture row is not
broken by it: the key is retired and inert, `posture list` shows it under
`retired`, the gateway deletes a closed row at the next start and warns while
one is set on (`noo security posture set NOO_CLUSTER_TOKEN_V1 0` closes it). A
leftover `NOO_CLUSTER_TOKEN_V1=` or `NOO_CLUSTER_TOKEN_SIGN=` line in a node's
env or in `.env` is ignored; the next bundle rewrites the node's file without
it.

One claimed name is refused outright: an HMAC whose actor is the `noo` CLI
(`cli`, or `cli-` followed by a purpose) gets a `403` on every route, valid
signature or not. No CLI calls a node with the shared secret — the CLI talks
to the controller with the operator's own login — so such a token is either
a stale client or the shared secret being spent under the CLI's name.

The certificate answers it. The cluster CA stamps a different Organization on
each kind of leaf:

| Organization | Holder |
|---|---|
| `Mesh Cluster Gateway` | the controller — the gateway alone. The worker, trellion, trellion-intel and Prometheus each present their own service leaf |
| `Mesh Cluster Node` | a node agent |
| `Mesh Cluster Service` | a sidecar |

A node cannot obtain a gateway leaf: issuing one needs the CA key, which
lives on the controller. So the client certificate decides, and revocation
stays the PKI's job.

Because the leaf decides, two callers need no bearer at all:

- **The controller.** A request with no `Authorization` header and the
  controller's leaf is admitted on every route the gateway calls. The agent
  reports `controller_leaf_only: true` on registration and every heartbeat,
  and the gateway stops sending `NOO_NODE_AGENT_TOKEN` to that node. An agent
  that has not reported it keeps getting the token.
- **This node's own harness** (the agent loop placed beside a model). Its
  request needs this node's leaf (`CN=` the node id, `O=Mesh Cluster Node`)
  and must come from a loopback socket. It is admitted on
  `POST /v1/chat/completions` only. `/health` tells that caller
  `own_harness_leaf_only: true`, and the harness drops the token once it
  reads it. A peer node's leaf, or this node's leaf from another host, is
  refused as before.

`GET /tailnet/whois` answers "who is this tailnet IP" for any IP it is asked
about, so it is the controller's alone: a peer node holding the fleet secret
is refused (`403`).

A request that carries a bearer is still judged by the bearer, so an older
gateway or harness keeps working. Every use of the static token is counted
(`noo cluster verify --controller`, row `legacy lanes`).

**An agent that cannot identify its callers refuses the controller's routes
outright — `503`, naming the missing configuration.** It does not serve them
with a warning. On a node with no `NOO_TLS_CA`/`NOO_TLS_CERT`/`NOO_TLS_KEY`,
every caller looks alike, so serving would mean any holder of the fleet
secret — that is, every other node — could start, stop, pull, clean, run a
skill or read container logs on that box. The agent reports its own posture
as `peer_identity_enforced` on registration, and the gateway raises an
operator alert when a node registers without it.

**The control API is mTLS-only, and an agent without its material does not
start.** `:8081` (and `:8082` for the sensors instance) requires a
cluster-CA client certificate at the handshake, always. It also **listens only
where it is reached**: on the address the controller dials this node on (`NODE_IP`
as registered, else the source address of the route to the controller) and on
loopback, not on every interface. A docker bridge, a second NIC or a public
address no longer sees the port. `NODE_AGENT_BIND` overrides: `all` (or
`0.0.0.0`) restores every interface, or a comma list of IPs binds exactly
those; a hostname is refused at start with a message naming the setting. Set it for the fleet on the controller (`NODE_AGENT_BIND` in `.env` / `compose_env`): `noo cluster provision` renders it into each node's env with every bundle, and refuses an invalid value before staging anything. When
no usable address is known the agent falls back to every interface and logs
that it did, and a derived address that later changes (DHCP, tailscale coming
up after the agent) is followed within a minute by a rebind. There is no
plaintext listener and no weaker mode: with any of `NOO_TLS_CA`,
`NOO_TLS_CERT`, `NOO_TLS_KEY` unset or unreadable the agent exits at
startup with an error naming the missing file and the fix — `noo cluster
provision <node>` delivers all three (Linux `/etc/noo/pki`, macOS
`~/noomesh/pki`). A node that only ran `noo enroll` has the CA anchor and
no node certificate yet; it is not listening until provisioned. The
refusal is deliberate: an agent that "helpfully" served plaintext registered
as reachable and was not, which read as a network fault.

`NOO_MTLS_NODES` no longer selects anything. It once relaxed the handshake
to "verify if given"; a stale `false`/`0`/`no`/`off` line now **refuses the
start**, naming the line to remove, so a downgrade someone once chose is
loud rather than silently dropped. Any other value (including the empty
one `noo cluster provision` renders) is inert. `noo cluster verify <node>`
fails a node whose agent reports `peer_identity_enforced: false`.

`/health` is the one unauthenticated route, and it answers two shapes. An
anonymous caller gets liveness and the build version, because a Docker
healthcheck and a reachability probe must work without being anybody.
Everything *about* the node — its id, its NATS URL and bus username, its
disk layout and free space — is behind the bearer.

---

## Control over the bus

Small controller-to-node control calls no longer need the node's inbound
`:8081` listener. A node that holds an outbound NATS connection answers them
as NATS request/reply on `node.<id>.rpc.<op>` (followup i131, phase 1). The
ops: `health`, `gpu`, `stats`, `models`, `start`, `stop`, `restart`, `reconcile`
(a desired-state pass now; the gateway sends it after every placement write),
`clean`, `cleanup` (`images` | `logs`), `logs` (a container tail, or the
container list), `pull`, `skills.run`, `mcp.call`, `mcp.servers`. Each runs **the same
handler the HTTPS route runs** (`internal/api/rpc.go` builds the request the
route would have received and calls that handler), so status, headers and
body are the HTTPS answer; `TestEveryOpAnswersWhatItsHTTPSRouteAnswers` pins
it. Streaming and bulk stay on HTTPS until the tunnel (phase 2): inference
SSE, embeddings, the container proxy, device blobs, `/metrics`, logs over one
bus message (the node answers `413` with `Noo-Overflow` and the gateway reads
the same logs over HTTPS). There is no `tools` op: the agent has no such route.

`pull` and `skills.run` can take minutes. The node acks at once (`202`,
`Noo-Async: 1`) and publishes a keepalive every 10 s, then the result, on
`node.<id>.evt.<op_id>`; the gateway chooses the `op_id`, subscribes first,
and treats 45 s of silence as the node being gone. `start` already returns at
once over HTTPS; over the bus its eventual outcome is also published on its
event stream.

The gateways' change feed (`feed.changed.*`) is not one of these ops and a
node has no grant on it: it can neither publish nor subscribe, so a node
cannot wake another gateway process or hear that one did. See
[the change feed is the gateway's alone](networks-and-containers.md#the-change-feed-is-the-gateways-alone).

### Two gates, and why there are two

1. **The bus.** nats-server permissions (`noo cluster nats-users render`): a
   node may *subscribe* only `node.<its id>.rpc.>`, may *publish* only
   `node.<its id>.evt.>` and its reply inbox, and no principal but the gateway
   may publish `node.*.rpc.>` (the worker, every add-on and every node carry
   an explicit deny). This gate is silent when it refuses, because NATS
   returns success to a denied publisher, so it is never the only one.
2. **The envelope.** Every message carries `{op, node, ts, nonce, arg, query,
   op_id, timeout_s, body_sha256}` signed by the controller's leaf key (the
   gateway's own `NOO_TLS_KEY`), with that leaf attached. The node verifies
   the chain to the cluster CA, that the leaf carries the controller
   organization (the test `ControllerOnly` applies to a TLS peer), the
   signature over the whole message including a hash of the body, a 300 s
   window, and an unseen nonce. The nonce set is bounded (16 384); if it is
   full of unexpired entries the node refuses rather than forget one. A
   refused message gets a `403` naming the reason and never reaches a handler.

**Why the leaf and not the fleet signing key.** The signing key that verifies
rail manifests is deliberately not on the gateway (`scripts/noo-apply.sh`: a
gateway compromise must not be able to sign code). Using it here would put it
there. The controller leaf is the identity nodes already trust for `:8081`, so
this adds no new trust and removes none: a holder of the leaf can do over the
bus exactly what it can do over HTTPS today, and nothing the signing key
guards.

### When the bus is not available

| Situation | What happens |
|---|---|
| Old node (no `nats_rpc`) | HTTPS, as before |
| New node, controller NATS file from before this change (the subscription is denied) | The node detects the refusal (it flushes after subscribing and reads the server's async permission error), logs it with the remedy, does **not** advertise `nats_rpc`, and retries every minute; control stays on HTTPS |
| A grant dropped later, or a reply/event publish denied | Any permission violation naming this node's subjects withdraws `nats_rpc` at the next heartbeat |
| Gateway's bus is down | Routing, not a retry: nothing was sent, so the call goes over HTTPS |
| Bus call fails (no responders, timeout) on `health`, `gpu`, `stats`, `models`, `logs`, `mcp.servers`, `reconcile` | One fall-back read over HTTPS, logged and counted (`control_calls.fallbacks`) |
| Bus call fails on `start`, `stop`, `restart`, `clean`, `cleanup`, `pull`, `skills.run`, `mcp.call` | The node is reported unreachable, as the HTTPS path reports it. **Never retried over HTTPS**: the node may have run it |

`NOO_CONTROL_OVER_BUS=0` on the gateway sends everything over HTTPS again.
`GET /api/cluster/nodes` carries `control_calls` per node (`bus`,
`https_control`, `https_other`, `fallbacks`, since the gateway started): the
number the later "outbound-only" gate reads. `noo cluster verify` has a
`control over bus` row per node: a `health` round trip over NATS, **NOT
CHECKED** (a warning, never ok) for a node that does not advertise `nats_rpc`,
**FAIL** for a node that advertises it and does not answer.

### Roll order

1. Upgrade the controller (gateway, CLI) first. Nothing changes: no node
   advertises `nats_rpc` yet.
2. `noo cluster nats-users render` on the controller (a stack roll re-renders it too). This writes the new
   grants and reloads NATS; the `rpc`/`evt` grants are static, so they survive
   the reload. Node credentials do **not** change and need no re-delivery over
   the rail: only the controller-side permission file is new.
3. Upgrade the nodes (`noo upgrade --nodes`, the rail). A new node subscribes,
   proves the subscription, and starts advertising on its next heartbeat. A
   node upgraded **before** step 2 simply keeps taking control over HTTPS and
   picks up the bus within a minute of the render.
4. `noo cluster verify`: every node shows `control over bus` green.

Rollback: set `NOO_CONTROL_OVER_BUS=0` on the gateway (no node change), or
roll a node back (it stops subscribing and stops advertising).

---

## The node-held tunnel

Streaming and bulk controller-to-node calls no longer need the node's inbound
`:8081` listener either. A node dials the gateway **outbound**, over the same
HTTPS listener every other node call uses, upgrades the connection to a
WebSocket (`GET /api/node/tunnel`) and keeps it (followup i131, phase 2). The
gateway opens one stream per call on it: inference SSE, the container proxy,
logs, device blobs, and any other call the bus does not take. The node serves
each stream **in-process through its existing route table**, so a handler does
not know which way a request came; `TestSSEBytesAreIdenticalOverTheTunnelAndOverHTTP`
(node) and `sse_bytes_are_identical_over_the_tunnel_and_over_https` (gateway)
pin that the bytes of a canned SSE stream are identical both ways.

### Trust model

The node dials; the controller never dials in. Four independent checks, and
the tunnel is not used until all hold:

1. **The node refuses a server that is not the controller.** The TLS
   handshake already verifies the gateway's certificate against the cluster CA;
   the node additionally requires its organization to be `Mesh Cluster Gateway`
   (`VerifyConnection`), so a service leaf or another node's leaf that chains to
   the same CA cannot stand in. A gateway behind a reverse proxy that
   re-terminates TLS with another certificate therefore never gets a tunnel:
   the node logs `not the controller's` once and control stays on HTTPS.
2. **The node cannot open a tunnel as another node.** The upgrade is an
   ordinary authenticated request: a cluster token whose actor is a node
   (`NODE_ROUTES`) **and** an mTLS leaf that names the same node. A token that
   names a different node than the certificate is a `403` (`a node can open a
   tunnel only as itself`). The node id comes from the certificate subject, never
   from a message.
3. **A short signed challenge, both ways.** After the upgrade the gateway sends
   `{node, nonce, ts}` signed with its leaf; the node verifies the chain to the
   cluster CA, the controller organization and the signature, and that the
   challenge names *this* node. The node answers with the same nonce signed with
   **its** leaf key; the gateway verifies it against the certificate the TLS
   handshake presented (its thumbprint must match) and that the certificate names
   the node. Nothing in either message can be replayed on another connection, and
   a holder of the fleet secret without the node's private key cannot answer.
4. **Newest tunnel per node wins.** A second tunnel from the same node closes
   the first and aborts its streams.

**The tunnel principal.** Every stream is opened by the gateway and stamped
`principal: controller`. The node serves it through its own mux as if
`ControllerOnly` had passed, but **only** for a stream that arrived on its own
authenticated session. The authority is a value in the request's Go context
(`auth.WithTunnelController`), set by the tunnel client and nothing else. It
is never read from a header or any other property of a request: a request that
arrives on `:8081` is built by `net/http` and has no such value, so no header
a TCP caller writes can mint it (`TestATcpRequestCarryingTheTunnelPrincipalIsRefused`
runs the real route table with `X-Noo-Tunnel-Principal` and variants). The
tunnel client also drops `Authorization`, hop-by-hop headers and everything in
the reserved `X-Noo-Tunnel-*` namespace from a stream's headers, and the gateway
drops them on the way in. A stream cannot reach the harness-only route
(`/harness/placement`): the tunnel principal is the controller, not the node's
own harness.

### Multiplexing and backpressure

Our own framing over WebSocket binary messages (`type u8 | stream u32 | payload`:
`OPEN`, `HEAD`, `DATA`, `END`, `CREDIT`, `RESET`); the spec is the package
comment of `node-agent-go/internal/tunnel`. No `yamux` crate: it is not in
`Cargo.lock`, and WebSocket already gives message boundaries, so the
multiplexer is a few hundred lines that are tested end to end instead of a
dependency that cannot be re-locked here. Each direction of each stream has a
256 KiB window; a `DATA` frame costs `max(len, 1 KiB)` of it (tiny frames
cannot outrun the window) and the receiver grants it back with `CREDIT` when
the bytes reach the consumer. A response a slow reader is not pulling stops the
node's handler after one window instead of filling a buffer. At most **64**
streams per node; the 65th call is answered `503` (`tunnel_busy`,
`Retry-After: 1`), not sent somewhere else. Keepalive: a ping every 15 s from
each side, a peer silent (no frame, no pong) for 45 s is dropped.

### How the gateway chooses

`NodeLink` (frozen signatures) carries a call down the tunnel when the node's
record says `control_transports.tunnel` **and** this gateway holds a live
tunnel for it, and not otherwise:

| Call | Takes |
|---|---|
| a small control op (`start`, `health`, ...) on a node with the bus | NATS, as before |
| a bridged tool call (`mcp.call`), whose reply may be up to 16 MiB | the tunnel, else HTTPS :8081; NATS only for a node with neither (or when no HTTPS connection can be made), and there the request and the reply are each held to one bus message (900 KiB) and refused by name (`request_too_large`, `reply_too_large`) over it. Sent once, never repeated on another transport |
| `NodeRequest::send` for anything else (container proxy, logs bodies, device blobs, pulls on a node without the bus), including a link built from an address | the tunnel, else HTTPS :8081 |
| `backend_stream` / `NodeLink::stream` (inference SSE) | the tunnel, else HTTPS :8081 |

Streams that hold only a URL reach the tunnel through a loopback door inside
the gateway (`tunnel_door.rs`): a listener on `127.0.0.1` that starts with the
first tunnel, forwards **only** to a node that holds a live tunnel to this
gateway, and requires a 256-bit per-process secret in the `x-noo-tunnel-door` header (never in the URL, which reqwest prints in error text). It dials nothing. A
gateway run with `HTTP_PROXY` set must also set `NO_PROXY=127.0.0.1`, or the
client would send door requests to the proxy.

### When the tunnel breaks

| Situation | What happens |
|---|---|
| Old node (no `tunnel`) | HTTPS, as before |
| Old gateway, new node | The dial gets `404`/`403`; the node logs **one** line (`not available from this controller`), stays on HTTPS and asks again every ~10 min |
| Tunnel not up (reconnecting) | `control_transports.tunnel` is false from the next heartbeat (the agent kicks one at once on every connect and every loss, at least 2 s after the previous beat); calls use HTTPS. Reconnect backoff is 1 s doubling to 60 s, jittered; a refused or reset dial (gateway restarting) retries within 5 s, and a session that reached ready and dropped within 30 s does not lengthen the wait |
| Tunnel drops mid-stream | In-flight streams end with a **distinct** error (`tunnel_lost: the tunnel to node X dropped (...)`, counted in `control_calls.tunnel_aborts`), never a clean end. Over the loopback door the response is cut without its terminating chunk. The node cancels the handlers (their contexts end) |
| Drop before the response head, a read (`GET`/`HEAD`) | One retry over HTTPS, logged and counted (`fallbacks`) |
| Drop before the response head, anything else | The node is reported unreachable (`tunnel-lost`); **never retried**: the node may have run it |
| Inference stream cut before the head | A plain `502` (`x-noo-tunnel-error`), which the failover lane already treats as the backend being down: nothing was sent, so another node may be tried. After the head, tokens may have flowed and the stream is not restarted |
| Caller stops reading | The gateway resets the stream; the node's handler is cancelled |

`NOO_NODE_TUNNEL=0` on the gateway makes the endpoint answer `404` (as an
older gateway does) and routes everything the old way; `NOO_AGENT_TUNNEL=off`
on a node keeps that node from dialing. `GET /api/cluster/nodes` carries, per
node, `control_calls.tunnel`, `tunnel_aborts`, `https_other` (streams still on
HTTPS) and `tunnel_live`. `noo cluster verify` has a `streaming over tunnel`
row: one stream round trip, **NOT CHECKED** (a warning, never ok) for a node
that does not advertise a tunnel, **FAIL** for one that advertises it while the
gateway holds none or gets no answer.

### Roll order

1. Upgrade the controller (gateway, CLI). Nothing changes: no node advertises a
   tunnel. The endpoint is on `NODE_ROUTES`; an older gateway answers `403`.
2. Upgrade the nodes (`noo upgrade --nodes`). A new node dials, completes the
   challenge, and advertises `tunnel` on its next heartbeat. A node upgraded
   before step 1 asks, is refused, logs once and retries every ten minutes.
3. `noo cluster verify`: every node shows `streaming over tunnel` green.

Rollback: `NOO_NODE_TUNNEL=0` on the gateway, or roll a node back.

**Not in this slice:** turning `:8081` off (phase 3), Prometheus and other
metrics scrapes, tailnet dialback, and discovery handing out `noo-node://<id>`
instead of `https://<ip>:8081` (a caller that holds only an address still
reaches the tunnel: the gateway maps the address it OBSERVED the tunnel
connecting from, plus the agent port, to that node's live tunnel. Never an
`agent_url` or `ip_address` a node reports, which any node could set to
another node's address; an address a live node already holds is not shared,
and a call to it stays on HTTPS. Behind NAT the observed address will not match
the agent's, so those calls stay on HTTPS too).

**A node's `agent_url` is held to its registered address.** The gateway
stores the `agent_url` a heartbeat reports only when it is https, names an
explicit port, and its host is the node's registered `ip_address`, with no
user info, path, query or fragment. One that does not fit is neither stored
nor dialled: the gateway dials `https://<ip>:8081`, and `noo cluster verify`
shows an `agent address` FAIL naming the node and the reason.

**A node's certificate must cover the address it is dialled at.** A node
enrolled without a tailnet address gets its leaf for the address the gateway
saw at enrollment. Behind a reverse proxy, Docker Desktop's forwarder or a
hairpin that is not the node's own, and every call to it then fails TLS.
`noo cluster verify`'s `agent certificate` row:
- **FAIL:** the leaf misses the dialled address. `push-nodes` mints only
  vetted addresses (below), and an address the leaf misses is not one, so the
  remedy is `noo security pki push-nodes <node> --prove`: the controller first
  dials that address and accepts only a TLS 1.3 server holding the node's own
  current key (pinned to its leaf, never matched by name), checks again that
  no other node has claimed the address meanwhile, and only then issues a
  leaf, with a fresh key, for exactly that address. It needs the node's
  `agent_url` to name an IP, not a host name, and a leaf that has not
  expired; otherwise `--prove` refuses and says why. The row says which
  address it would certify. On a node whose leaf already covers that address,
  `--prove` still dials it: proven, it answers "already covers <address>, and
  <address>:<port> answered with <node>'s own key: nothing to re-issue"
  (exit 0; `--json`: `changed: false, proven: true`); not proven, it fails
  like any other proof, and nothing is issued.
  The proof pins the node's key and chain; it does not check the server name
  on the wire.
- **FAIL with no remedy:** that address is also another node's (registered,
  dialled, or in its leaf). Investigate first; `push-nodes` refuses it too,
  unless `--allow-shared-address <addr>` names it.
- **WARN:** the controller cannot read the node's leaf.
- **No row:** the leaf covers the address.

**`push-nodes` mints only vetted addresses.** A node's dialled address is
what its own heartbeat reported, so `noo security pki push-nodes` issues a
leaf for it only when it is one of: the node's enrollment address (seen by
the controller when the node redeemed its token), its tailnet address, an
address its current CA-signed leaf already carries, or its own name. Any
other address is refused with `<addr> is not <node>'s enrollment, tailnet or
current-leaf address; if <node> moved there, prove it: noo security pki
push-nodes <node> --prove`. `--allow-shared-address` answers a claim by
another node, not this check.

## The controller pins the node it dials

Every node leaf names its node (`CN=` and the first DNS SAN are the node id,
`O=Mesh Cluster Node`). The controller checks that name, not only the
cluster-CA chain and the dialled address (i1174):

- **The address book.** The gateway keeps which node owns which agent
  address (`host:port`), written only from what it accepted in that node's
  heartbeat or registration, and seeded from `mesh_nodes` at start. The newest
  accepted report owns an address; a forgotten node owns none, and a node not
  heard from for ten minutes owns none.
- **At the handshake.** Every client built from the cluster TLS config (the
  unary, streaming and failover clients and the WebSocket relay) runs webpki's
  verification, then requires the leaf presented at an address in the book
  to be a NODE leaf naming a node that owns an agent address on that host.
  A leaf of another kind at such an address is refused too, except on the
  controller's own machine (an address of the self node), where the
  gateway's and the stack services' leaves answer on the same address. No
  other leaf carries a node's address: node backend doors name only
  `127.0.0.1`, add-on and role leaves carry no IP. Addresses not in the book
  and docker service names are verified exactly as before. A mismatch fails
  the handshake: the call is refused, the error
  carries `node_identity_mismatch` (the dialled host, the expected node, the
  names the leaf presented), and the gateway logs `node_identity_mismatch`.
  The gateway keeps the latest refusal per node for ten minutes;
  `/api/cluster/nodes` carries it as `node_identity_mismatch`, and `noo
  cluster verify <node>`'s `node identity` row FAILs with the address, the
  name it answered with and the next command.
- **Before the dial.** A link resolved for a node (`noo` verbs, inference,
  the class table, the per-node container and log lists) is not built towards
  an address the book gives to another node; the refusal is a `502` naming
  `node_identity_mismatch`. Inference resolves its backend by node, never by
  address alone.
- **A sensor companion** (`<node>-sensors`) presents its machine's node leaf,
  so the pin accepts that node's name for it. The handshake cannot see the
  port, so two agents on one host share that host's accepted names; the
  agent's target check below tells them apart.

The pin is on the node's NAME. It does not pin the leaf's key: a re-issue
(push-nodes, provision's re-key) mints a fresh key, and the controller dials
before the node's next heartbeat could report it.

## An agent refuses calls addressed to another node

The gateway sends `X-Noo-Node: <node id>` on every call to a node agent: over
HTTPS, on calls handed to another consumer (the mesh embed and rerank
targets, the WebSocket relay), and in the headers the node-held tunnel
replays. The bus addresses a node by its own subject and needs none.

The agent's HTTPS listener refuses a call whose `X-Noo-Node` names another
node: `421` with `{"code":"wrong_node"}`, whoever sent it. A call that names
no node is accepted until the controller says otherwise:

- the agent reports `checks_target_node: true` on registration and every
  heartbeat;
- the controller then sets `require_target_node: true` in that node's
  desired-config, per node;
- from the agent's next desired-config read, a controller call (the gateway's
  leaf) that names no node is refused with the same `421`. `GET /health` and
  `GET /metrics` stay open to a header-less caller.

The agent reports what it applied as `requires_target_node`. An older
controller sends no field, which the agent reads as false, so it accepts
header-less calls again (a call naming another node is still refused). The
normal roll, controller first and then nodes, never strands a node: an older
agent ignores the header and is never made strict. `noo cluster verify
<node>`'s `target-node check` row reads `strict`, or WARN `tolerant` with the
reason: the agent is older than the controller, or it has not been told yet.
The agent starts tolerant: its listener is up before its first desired-config
read, and a header-less call in that window is what an older controller
sends anyway; a call naming another node is refused from the first second.
Every caller that names another node is refused with `421`, whoever it is.
An agent records a misaddressed call only when the controller sent it (the
controller's leaf): it reports that latest refusal for ten minutes as
`wrong_node_refused` (`target`, `path`, `at`), and the same row then FAILs
naming the call and the node it was meant for. A misaddressed controller call
is a controller or routing problem, so it belongs on that row.

A peer's misaddressed call (a node or service leaf) is refused and logged,
never recorded on the refusing node's row:

- the agent logs `misaddressed_call_refused` with the caller's leaf name (its
  common name, nothing else from the certificate), the node named and the
  path, at most once per caller per ten minutes (`earlier_calls` counts the
  calls since the previous line). It tracks at most 64 callers; the one seen
  longest ago is dropped first;
- its heartbeat lists those callers for ten minutes as `misaddressed_from`
  (`caller`, `count`, `last_at`);
- the gateway raises the `node.misaddressed_calls` operator alert on the
  CALLER, phrased as the refusing node's report ("node B reports that A sent
  calls addressed to another node"), at most once per caller per hour. It
  marks no node failed: it is one node's account of another.

## A heartbeat cannot claim another node's address

The address a heartbeat or registration reports becomes where the
controller dials that node. The gateway stores it only when:

- no other node holds it (its registered address or its agent address in the
  address book), unless the node's own CA-signed leaf, presented on that very
  heartbeat, carries it: that is how an address that moved (DHCP) is taken
  over;
- it is not one of the controller's own addresses (its self node's agent, its
  self-agent URL, its controller URL), which belong to the self node and its
  sensor companion only;
- when the heartbeat arrived from a tailnet address, it is that address. A
  node reaches the controller from one tailnet address, so a tailnet peer that
  differs from a tailnet address reported is refused. Behind NAT, a bridge or
  docker's userland proxy the peer is a router or gateway address and
  legitimately differs; that is not judged.

A refused address is never stored, whether a heartbeat or a registration
reported it. The record keeps its last accepted address (dropped instead when
that one, too, is another node's or the controller's; a first registration
has none to keep, and the node is reached over its bus or tunnel) and carries
`ip_address_refused` with the reason; the gateway logs `ip_address_refused`,
and on a heartbeat raises the `node.ip_address_refused` operator alert, which
points at `noo cluster verify <node>`. Its `agent address` row FAILs with the
reason, the address kept (if any), and the next command for it.

---

## Declared host roots

A node declares where its data lives in its own environment. The controller
may choose a path **under** one of these, never a new one:

| Variable | Meaning |
|---|---|
| `MODELS_DIR` | the model store |
| `NOO_DATA_ROOT` | the node's data tree |
| `HF_CACHE_DIR` | the HuggingFace cache |
| `OLLAMA_DATA_DIR` | ollama's blob store |
| `NOO_SKILLS_HOST_DIR` | the skills tree |
| `NOO_HOST_ROOTS` | the operator's explicit widening — a `PATH`-style list |

`noo cluster provision` writes the first four into
`/etc/noo-node-agent.env` on every node, so this is not new configuration.

A path is canonicalized (symlinks resolved, including through components
that do not exist yet) before it is compared, and the boundary is a path
separator — `/data-evil` is not inside `/data`. A node that declares nothing
accepts nothing.

**A refused path refuses the placement.** The models dir is not created, it
is not mounted, and GGUF placements that depend on it are skipped. It does
not fall back to the node's own default: a backend running against a
different models dir than the placement describes is a wrong answer wearing
a success.

## Placement env allow-list

Placement `env` is a `jsonb` blob the gateway ships verbatim. A placement's
job is to **tune** a backend, so it may set model/runtime tuning keys and
nothing else:

- exact: `MODEL_PATH` `MODEL_ID` `MODEL_NAME` `PORT` `HOST` `N_GPU_LAYERS`
  `N_CTX` `N_THREADS` `N_BATCH` `N_PARALLEL` `GPU_MEMORY_UTILIZATION`
  `TENSOR_PARALLEL_SIZE` `GPU_COUNT` `OLLAMA_MODEL` `OLLAMA_HOST`
  `OLLAMA_NUM_PARALLEL` `OLLAMA_KEEP_ALIVE` `OLLAMA_MAX_LOADED_MODELS`
  `OLLAMA_CONTEXT_LENGTH` `OLLAMA_FLASH_ATTENTION` `OLLAMA_KV_CACHE_TYPE`
  `LOG_LEVEL` `RUST_LOG`
  (embed placements: `--env OLLAMA_NUM_PARALLEL=4` is the declared way to raise
  an ollama embedder's concurrency; an EMBEDDER's context window is not a
  placement setting, the gateway sends `options.num_ctx` on each embed
  request; `OLLAMA_CONTEXT_LENGTH` sets the daemon-wide default for CHAT
  models, which a vendor CLI harness needs: e.g. `--env
  OLLAMA_CONTEXT_LENGTH=32768`)
- prefixes: `VLLM_` `LLAMA_ARG_` `TEI_` `RERANK_`

`GPU_COUNT` is how a vLLM placement asks for more than one GPU
(`noo cluster place <node> vllm <model> --gpus 2`). The agent puts that many
cards in the container's device request and sets `TENSOR_PARALLEL_SIZE` to the
same number; an explicit `TENSOR_PARALLEL_SIZE` that differs is refused, and so
is a count above the NVIDIA cards the node has (`gpu_count_refused:` in the
start failure; the count is never lowered). It is a number of cards, not a
choice of cards: device visibility stays the node's decision. A placement with
no `GPU_COUNT` starts exactly as before.

Refused, by construction: `LD_*` and `PATH` (the dynamic loader reads them
before the program starts), `PYTHONPATH`/`PYTHONSTARTUP` (both execute chosen
code at interpreter start), `NVIDIA_*` (device visibility is the node's
decision), every credential including `HF_TOKEN`, and the whole `NOO_*` and
`NATS_*` namespaces. Widening the list is a code change in the agent.

The hardware target (`noo cluster place --on cpu|gpu`) is a placement
**field**, not an env key, for the same reason `NVIDIA_*` is refused: device
visibility is the agent's decision. On `target: cpu` the agent itself
withholds the GPU device request, sets `CUDA_VISIBLE_DEVICES` empty, and (for
llama.cpp) forces `N_GPU_LAYERS=0`. For llama.cpp it also mirrors the
allow-listed `N_THREADS` / `N_CTX` / `N_BATCH` / `N_PARALLEL` /
`N_GPU_LAYERS` onto llama-server's own `LLAMA_ARG_*` names (which the
upstream ARM image reads), and raises the container's CPU quota to the
placement's `N_THREADS`, never above the node's cores. A llama.cpp placement's `memory_limit_bytes`
(derived by the gateway from the fit estimate, capped by the usage profile)
replaces the container's fixed 8 GiB memory limit.

## Container floor

Every container the agent creates on a controller's instruction runs with:

- `no-new-privileges`
- `CapDrop: ALL`, plus — for backends only — `CHOWN`, `DAC_OVERRIDE`,
  `FOWNER`, `SETGID`, `SETUID`, which is what the entrypoint pattern these
  images share needs (start as root, chown the cache directory, drop to a
  service user). GPU access needs none of them: the NVIDIA container runtime
  works through device cgroups and bind-mounted driver libraries.
- skills and managed containers additionally run as a non-root user with a
  process cap.
- a read-only root filesystem with a tmpfs `/tmp` for llama.cpp, the
  llama.cpp reranker and every door sidecar (except on the `alpine` fallback
  image): their write set outside their mounts is empty. vLLM and Ollama
  keep a writable root until theirs is moved to a cache mount
  ([networks and containers](networks-and-containers.md#container-hardening)).

`NOO_BACKEND_CAP_ADD` (a node-local declaration, [below](#the-nodes-own-declarations)) widens the backend set for an image that
genuinely needs more, from an allow-list only: a capability that lets a
container reach the host (`SYS_ADMIN`, `SYS_PTRACE`, `DAC_READ_SEARCH`,
`NET_ADMIN`, `ALL`, …) is refused: dropped, so the backend starts without
it, and reported in the heartbeat; `noo cluster verify`'s `backend caps` row
WARNs naming the node, the refused names and the allow-list
([env reference](../reference/env.md)). `NOO_CONTAINER_RUN_USER` and
`NOO_CONTAINER_IMAGE_ALLOW` do the same for managed containers.

The agent's own root helper container (the `chown` of an Ollama store, a
`test -e` on a host directory) runs with `CapDrop ALL` plus only `CHOWN`,
`DAC_OVERRIDE` and `FOWNER`, `no-new-privileges` and no network, and only
on a path under the node's declared data roots. A `/pull` request's
`remove_container` removes only a backend container the agent manages.

## Backend doors on a node

Every backend the agent starts serves TLS with a cluster-CA **client
certificate required** at the door a caller reaches, the same set of doors
the controller's compose file fronts
A listener that admits any peer on the `noo-cluster` bridge hands every
prompt and reply to whatever else runs there; since 2026-09-29 none does.
The backend's own port is never published on the host.

| Backend | Door | What requires the certificate |
|---|---|---|
| vLLM | `https://noo-vllm:8000` | the `noo-stunnel-vllm` sidecar (`verify = 2`, the `vllm` leaf), which joins the bridge under the alias `noo-vllm`: the name every caller already dials and the vllm leaf already carries (door generation 5). The engine serves plain on `127.0.0.1:8000` inside the door's namespace and mounts no PKI; its healthcheck probes that loopback listener. Until generation 5 vLLM served TLS itself (`--ssl-cert-reqs 2`), which admitted any cluster-CA leaf |
| llama.cpp | `https://noo-stunnel-llamacpp:8085` | a stunnel sidecar the agent runs beside it (`verify = 2`, the `llamacpp` leaf); llama-server has no TLS listener |
| Ollama | `https://noo-stunnel-ollama:11434` | the same sidecar shape, the `ollama` leaf |
| reranker | `https://noo-stunnel-reranker:443` | the same, the `reranker` leaf, `llama-server --reranking` on 8085 sits behind it |
| airllm | `http://noo-airllm:8000` | **plaintext, by the same named exception as compose**: opt-in, experimental; the deferred private-network step covers it |

The sidecar is one shape reused per backend (`internal/docker/sidecar.go`):
the published `Dockerfile.stunnel` image (`STUNNEL_IMAGE` when set, else
`NOO_IMAGE_PREFIX/stunnel:NOO_IMAGE_TAG`, taken locally or over the rail),
and nothing else: when it is not staged the start fails and names it, with
`noo cluster sync-images --stage-only --lock` as the fix (the controller-only
`noomesh/stunnel:latest` and the alpine-plus-`apk add` fallback are retired,
so a door never installs software at start and always runs on a read-only
root); the conf travels
in `STUNNEL_CONF` (the agent owns no host directory a root-in-container
sidecar should read from); `no-new-privileges`, `CapDrop ALL` plus
`DAC_OVERRIDE` to read the leaf key, and `NET_BIND_SERVICE` only for a
door below 1024. The agent runs it as root (`User: "0"`) whatever the image's
`USER` says: the published image runs the controller's doors as uid 65532, but
a node's leaf is a root-owned `0600` file.

**The sidecar is the only door** (door generation 3). The backend container
has no network of its own: it runs in its sidecar's network namespace
(`NetworkMode: container:noo-stunnel-<x>`; compose `network_mode:
service:stunnel-<x>`) and listens on `127.0.0.1` only. The sidecar accepts
on its own bridge address (its hostname, never `0.0.0.0`) and forwards
plaintext to `127.0.0.1:<port>` inside the namespace. No other container on
the bridge and no host process can reach the backend's plain port; until
generation 3 any bridge peer could. The sidecar owns the namespace: an engine
that restarts rejoins it, and an engine stranded by a sidecar restart (left
in the old namespace) is a `backend_door` row and is restarted on the next
reconcile pass. A backend still on the bridge beside its sidecar (created
before generation 3) is the same `backend_door` row until the reconciler
recreates it, which the generation bump does once, on the first pass after
the agent rolls.

**The door admits named callers only** (door generation 4). A cluster-CA
certificate is necessary, not sufficient: each agent-run door carries
`checkHost` lines for this node's own agent leaf (its first DNS SAN, the
node id, read from `NOO_TLS_CERT`, never from `NODE_ID`) and for the
controller's service callers (`gateway`, `worker`, `trellion`,
`trellion-intel`, `evolve`), the same list as the compose doors
(`docker/stunnel-<x>.conf`). Those service leaves exist only on the
controller, so on any other node only its own agent opens its doors; another
node's leaf, an add-on's or a backend's is refused at the handshake. An agent
whose leaf cannot be read, or names a SAN every node leaf carries
(`localhost`, `node-agent`) first, does not start the door. vLLM's own TLS
listener could not pin by name, so since door generation 5 it sits behind
the same sidecar. The compose stack's vLLMs on the controller still serve
TLS themselves and admit any cluster-CA leaf until their own door lands.

A door's image moves with the node's release (`ReleaseSidecarImage`, folded
into the spec hash), so a release roll recreates each fronted backend once,
except a **pinned door**. The stunnel image is rebuilt every release, so its
digest moves even when nothing in it changed, and for vLLM a recreate is a
model load. vLLM's door therefore runs a pinned image of its own:
`config/door-images.json` names a published release's stunnel tag and digest
(the node agent embeds a byte-equal copy). The spec hash carries the pin, so
vLLM is recreated when the pin moves and never on a release roll alone. The
controller stages the pin on the rail with every release (`noo upgrade`,
`noo cluster sync-images`; source `door-pin`, which release retention never
prunes). A rail node fetches it by its tag, verified against the
controller's manifest, and any other node by its digest. A pin that is not
staged fails the start, naming the image: there is no fallback, which would
move the door off its pin. To move the door, set the file to a newer
release's `stunnel@sha256:…` lock row; that costs one vLLM reload.

**What a node must hold.** Each door serves with a service leaf under
`$NOO_PKI_DIR/services/<x>/service.{crt,key}` (`vllm`, `llamacpp`,
`ollama`, `reranker`) that **names the door** in its SANs
(`noo-vllm`, `noo-stunnel-<x>`; the controller's own service leaves carry
these — `onboard/steps.rs svc_extra_hostnames`). The agent checks the
leaf, the CA and the SAN **before touching the running container**: a
node without the leaf refuses to start that backend, records a
`backend_tls` refusal the heartbeat carries (a `noo cluster verify` row),
and whatever ran before keeps running. A provision bundle carries
`ca.crt` + the node cert only; delivering service leaves on the rail is a
deferred step — until then they are issued and copied by hand

**Who dials, with what.** The agent's inference proxy, `/rerank`, `/embed`
and `/decide` proxies, job executor, GPU-watchdog probe and heartbeat model
inventory all present the **node leaf** (`NOO_TLS_CERT`/`NOO_TLS_KEY`)
and verify the door against the cluster CA. The gateway never dials a
backend on a node directly: it dials the agent (`https://<ip>:8081`). Which
URL the agent dials is decided by the **running containers' declaration**
(`docker.BackendDialURL`): a vLLM whose command carries `--ssl-cert-reqs`
over https, a backend whose `noo-stunnel-<x>` runs at the sidecar — the
same read on a controller's compose backends and a node's agent-started
ones — and, with no declaration readable, the TLS door. A running backend
that declares **neither** is a pre-door container (created by an older
agent, or by compose before 2026-09-28): it is dialled plain, a
`backend_door` refusal names it on the heartbeat, and the reconciler
recreates it on its next tick (`BackendDoorGeneration` is part of the
spec hash, so the binary roll itself is the trigger — once the leaf is
there). `/decide` has no plain form: it dials `noo-stunnel-decider` and, where
that door does not run, answers 503 `no_local_decider`. Its errors and log
lines carry a status and never the text it was sent.

**The retired switches.** `NOO_VLLM_TLS`, `NOO_LLAMACPP_TLS`,
`NOO_OLLAMA_TLS`, `NOO_RERANKER_TLS` select nothing (`NOO_TEI_TLS` went with the TEI engine, removed in 0.6.30, and is ignored).
`provision` renders them empty; a `false`/`0`/`no`/`off` value **refuses
the agent's start**, naming the line, like `NOO_MTLS_NODES`.

**What the controller sees after a change.** A reconcile pass that started
or stopped a backend, or recorded a new start refusal, asks the heartbeat for
one beat at the end of the pass, so `running_backends` and the start refusals
that `noo cluster status`, `noo cluster verify` and placement show follow in
about a second instead of at the next interval beat. A start of Ollama waits
for its door to answer first; no beat goes out before the engine does. The
reporter keeps at least 2 s between a beat and the next one it is asked for,
so a burst of changes is one extra beat. A pass that changed nothing sends
none, and the interval beat (`HEARTBEAT_INTERVAL`, 30 s) is unchanged.

### Removing a backend after an unplace

The agent removes a backend container only after an explicit unplace, never
because a placement is absent: a controller whose database came up empty or
was restored from an older backup answers "nothing placed" as confidently as
a real one. `noo cluster unplace` records the unplace (a `backend_unplaced:`
record, written only by the unplace, in the same transaction as the placement
removal; a place of the same backend and role deletes it in its own
transaction), and desired-config ships the node its own records, at most 24 h
old, in a separate `unplaced` array that is never part of `placements`. The
agent stops a backend on one only when all of these hold:

- the read is good: desired-config answered and decoded, it names the node,
  and the controller is not away; and it is not the first good read since
  the agent started;
- the same record (backend, role, time) was in two consecutive good reads (one
  reconcile interval apart when no event asks for a pass, so a shorter
  `node_timing.reconcile_every_secs` shortens this wait too);
- the controller lists `reap_unplaced_backends` in `gateway_features`;
- no placement of the backend remains;
- the container carries `noo.managed-by=node-agent-go` and
  `noo.backend=<backend>` and is named exactly the backend's container (never
  a native backend, the harness, a compose service, a node workload or an
  add-on container);
- Docker created the container before the unplace, so a record replayed from
  an old backup can never remove a container placed again since.

It then uses the normal stop (a timeout so a serving request drains, then the
container and its door are removed), logs `reconcile.stopping_unplaced_backend`
and reports the removal on its heartbeat for 24 h (`reaped_backends`; the
controller then deletes the record). Model files, volumes, the PKI directory
and images are not touched. A container the agent owns that no placement wants
and no record names is reported (`orphan_backends`, the `unplaced backends`
verify row) and left running; `noo cluster stop-backend <node> <backend>`
removes it. The generic settings writes refuse the `backend_unplaced:` key
namespace, so the authority to change a setting is not the authority to have a
container removed.

### Removing a backend container an adopted runtime replaced

When a node's backend of some kind is served by an adopted runtime (the
controller's own node uses the stack's Ollama; a Mac uses its native Ollama),
the container the agent made for that kind before, and its door, belong to no
placement: the agent never converges an adopted backend, so nothing would stop
them, and they keep a GPU reservation and their images. The reconcile pass
sweeps them. It removes a container only when all of these hold:

- it carries `noo.managed-by=node-agent-go` and `noo.backend=<backend>` and is
  named exactly the backend's container; its door is taken with it only when
  the door carries `noo.managed-by=node-agent-go` and
  `noo.sidecar-for=<backend>` and is named exactly the backend's door. A name
  alone, or a label alone, is never enough; a container with a compose
  service, add-on or node workload label is never touched;
- the adopted runtime serves the backend on this pass, so the container is not
  the one any placement of the node runs;
- the read is good (desired-config names the node, the controller is not away)
  and the controller lists `remove_agent_leftovers` in `gateway_features`;
- it is not the agent's first or second good read since it started (an apply
  that replaces the agent restarts it, and the count starts again), and Docker
  is not creating or removing the container or its door;
- all of the above held on three consecutive passes and for at least the grace,
  10 minutes by default, since this agent run first saw it (two passes after
  the first at the default 5-minute interval; quicker passes never shorten it).
  A pass that ended early, a runtime that went down, a stack runtime that was
  recreated since the last pass (a stack upgrade; its container id changed,
  however quickly it came back) or a new container id starts the count again. A
  Mac's native runtime has no container id: its restart starts the count again
  only when a pass finds it down;
- the host guard: desired-config's node id is this agent's node id;
- the adopted runtime is read again right before the removal and still serves
  the backend (the first read is at the start of the pass); if it does not
  answer, nothing is removed and the count starts again.

A door the agent made whose backend container is gone (no container carries
`noo.backend=<backend>` or the backend's container name) is a leftover in its
own right, by the door's ownership label, exact name and
`noo.sidecar-for=<backend>`, under the same rules and grace.

It then lists the containers again, re-judges each by its id, and stops and
removes them by id (a stop timeout, no force). Volumes, bind-mounted model
data, the PKI directory and images are never touched. Each removal logs
`reconcile.removing_leftover_backend` with the container id, its labels and
why, and is on the heartbeat for 24 h (`removed_leftovers`); each leftover is
on it while it runs (`leftover_backends`, with its container id, and off it as
soon as the agent has removed it), and `noo cluster verify` names it in the
`leftover backends` row with its age, the node's grace and when it is removed. `noo
cluster stop-backend <node> <backend>` removes it at once: for a backend an
adopted runtime serves, the agent removes the container it made by the same
ownership rules and host guard (the call's addressed node is this node), and
leaves the runtime alone; with no such container it refuses as before
(`backend_runtime_unmanaged`). Only `stop-backend` sends that request; other
stop callers keep their meaning.

**How long the agent waits** is two settings of the controller's
`noomesh.yaml`, delivered to every node with its desired state:
`node_timing.leftover_grace_secs` (120 to 86400; unset, 600) and
`node_timing.reconcile_every_secs` (30 to 300; unset, 300), how often a pass
runs when no event asks for one. A node applies a change in the pass that reads
it, with no restart; nothing on the node declares them. How to set them, when
they apply and how releases mix is in the
[`node_timing` reference](../reference/config.md#node_timing--node-agent-timings-delivered-to-every-node-gateway).

The three consecutive passes are not a setting: they hold at any grace, so at
the default tick a grace under 600 still takes about 10 minutes, and removal
within about 2 minutes needs a grace of 120 and a tick of 60 or less. The tick
is never longer than half of `NOO_OLLAMA_VERIFY_EVERY_S`. The agent checks both
ranges itself: a value out of range or not a whole number is refused and logged
once, and the value in force stays.

The grace counts from when this agent run first saw the leftover, so a shorter
one includes the time already passed: lowering it can remove an eligible
leftover on the next pass. A return from a longer grace to the default does the
same (`null`, a value out of range in the controller's file, or a controller
that predates the key). The controller refuses a misspelled key when it is
written.

A container whose `noo.backend` names a backend this agent does not run at all
(a retired backend key) is reported in the same row and never removed: on an
agent rolled back one release a newer agent's backend reads the same way. Remove
it on the node by its exact name (`docker stop <name> && docker rm <name>`).

**Leftover TEI containers.** The TEI engine was removed in 0.6.30. On its first
reconcile pass after an upgrade the agent stops and removes the TEI containers
an older agent made: `noo-tei`, `noo-tei-gpu`, their `noo-stunnel-tei` and
`noo-stunnel-tei-gpu` doors, and a `noo-reranker` running the TEI image. It
matches those names exactly and only when the container carries the agent's own
`noo.managed-by=node-agent-go` label, so a compose-run container or anyone
else's is never touched. Each removal logs one line naming the replacement. A
placement still in desired state is refused (`backend_start`, shown by `noo
cluster show`) with `noo cluster place <node> ollama <model> --role embed` (an
embedder) or `noo cluster place <node> reranker <file>.gguf` (a reranker).
`noo cluster verify` shows the placement in its `unsupported engine` row. An
embedding space whose model was a TEI model keeps serving searches over its
existing vectors and refuses embed writes until a node serves it or
`noo cluster embedding-space migrate` moves it. The controller no longer issues a
`tei` service leaf; a node that still holds one is not refused for it for one
release.

**The one plaintext hop that stays.** A host-native Ollama — the
operator's own process outside Docker (macOS Metal, or a Linux install the
agent adopts) — is reached at `http://127.0.0.1:11434`: loopback on the
host, so the bytes never leave the machine and no container on the bridge
can reach it. The agent does not own that process and runs no listener in
front of it. The standalone controller's own `ollama-embed` is **not**
this exception: the agent's "stack" lane reaches it at the
`stunnel-ollama-embed` door's loopback publish,
`OLLAMA_URL=https://127.0.0.1:11434`, presenting the node leaf
(`backendrt/native.go` `laneTransport`; probes, model pulls, the model
inventory and the inference proxy alike). An https `OLLAMA_URL` with
`NOO_TLS_CA`/`NOO_TLS_CERT`/`NOO_TLS_KEY` unset or unreadable is an error the
lane reports on every call, never a bare client.

**Chat to an Ollama goes over its native `/api/chat`.** The inference
proxy answers `POST /v1/chat/completions` for an `ollama` backend by
translating the request to `/api/chat` and the reply back to OpenAI chat
(`internal/api/ollama_chat.go`): messages and tools, a tool call's
arguments (a string on OpenAI's wire, an object on Ollama's), sampling
fields to `options`, reasoning control to `think`, and the reply's
`thinking` as `reasoning`. Ollama's own OpenAI-compatible layer holds a
tool-carrying stream until the whole answer exists (84 s to the first byte
against 2 s natively, measured on an M4 with gemma4:12b), and every
harness call carries tools; natively each token streams as it is made, so
the gateway's and the harness's stream idle bounds see progress rather
than silence. `/v1/completions` and `/v1/embeddings` are reverse-proxied
as before.

**A full backend is busy, not wedged.** The proxy counts each inference
request against the backend's declared slots (`internal/occupancy`: Ollama's
`OLLAMA_NUM_PARALLEL`, llama.cpp's `N_PARALLEL`, vLLM's `VLLM_MAX_NUM_SEQS`,
read from the placement env the reconciler started it with; undeclared =
unknown = counted, never queued here). When every slot is taken a request
is not left to sit silently in the engine's own queue: with `X-Noo-Busy:
reject` it gets `503 backend_busy` at once with `Retry-After` and
`X-Noo-Queue` (how many wait ahead), so a caller with another candidate goes
there; otherwise it waits its turn, first come first served, up to the
first-byte bound, and a STREAMING request gets its SSE headers at once and a
`: queued` / `: keep-alive` comment every 5 s while it waits. An admitted
stream whose engine stays silent for 10 s (a long prefill) gets its headers
and keep-alives the same way, so the gateway's 30 s windows see a live
connection; an engine that refuses faster than that keeps its own status
code, and a refusal that arrives after the headers went out is carried as an
SSE error event. Every response names `X-Noo-In-Flight` and `X-Noo-Slots`,
and each backend's heartbeat entry carries `in_flight`, `slots`, `queued`.
SSE comment lines are ignored by every consumer on the path (the gateway's
aggregate reader counts bytes; its pass-through forwards them; the harness
and the vendor-CLI translator skip lines that are not `data:`).
noomesh-internal i159, parts A and B.

**A GPU hold is an owned lease, and it drains first.** `POST /gpu/hold`
(controller-only) carries `{reason, owner, operation_id, workload, purpose,
mode, timeout_secs, force}` and `POST /gpu/release` carries `{operation_id, generation, force,
resume}` (`internal/gpuyield`, `lease.go`). The agent persists the lease
(`owner`, `operation_id`, the node's monotonic `generation`) and reports it
in `gpu_contention.lease`; a release must quote the operation id and
generation it was given (compare-and-set) or it is `409 held_by_other` with
the current lease, so a stale retry can never end another operation's hold.
`purpose` is a closed set: absent, or `user` for the operator's own use of
the GPU (noomesh-internal i344b), which the lease carries; any other value,
or `user` beside a `workload`, is refused and no hold is taken. `for_secs` (60 s to 7 days, only with
`purpose: user`) sets `expires_at` on the lease: the agent ends the hold at
that time and returns to the automatic policy (no resume-now), also after a
restart; the same operation asking again moves it. Any other use of
`for_secs` is refused.
`force` takes over or ends any hold and the gateway audits it as a force; a
body with no operation id is a legacy call from an older CLI, treated as a
force and audited `legacy`. One hold or release runs per node at a time
(`409 transition_in_progress`, in the gateway and in the agent). In mode
`drain` (the default) the hold closes admission on the GPU backends first
(`occupancy.SetDraining`: a new request is answered `503 backend_draining`
with `X-Noo-Busy: draining` at once, never queued; the gateway serves it
elsewhere and raises no alert), waits until `in_flight` is 0 on each of
them up to `timeout_secs` (default 120, cap 900), then stops them as before.
A drain that times out aborts the hold: admission reopens, the state is
restored, nothing was stopped, and the answer is `409 drain_timeout`
(`status: needs_attention`, the counts still in flight). A request in
flight is never cut by a drain hold; `immediate` (the old behaviour, a 30 s
grace then kill) is for emergencies and is labelled so in the lease. The
gateway marks the node's lanes out of routing before it asks the agent
(`classes::set_node_draining`) and keeps the paused lanes out until the
release, so the heartbeat's `paused_backends` never has to catch up. A
drain cut short by an agent restart is not restored as a hold; the
generation is.

**The add-on workload actuator.** `POST /api/addon-workloads/{addon}/{workload}/start|stop`
and `GET /api/addon-workloads/{addon}/{workload}` (controller-only) act on
ONE kind of container: one that a verified add-on bundle declared
(desired-config `addon_workloads`: `{addon, name, container, gpu, need_mb}`,
held in `internal/addonwl`) AND that carries the labels `noo.addon=<addon>`
and `noo.workload=<workload>` AND has the declared name. The caller sends
the two names and nothing else: no image, command, mount or env ever comes
over this door; start means start the container the add-on's own compose
created, stop is a graceful stop that keeps its spec. An undeclared workload
is 404 `not_declared`, a declared one with no such container 404
`no_container`, and a GPU workload is refused 409 `gpu_not_held` unless the
node's GPU is under a hold (the reservation holds first, so the pool's
backends are paused, never stopped under the worker). The container proxy
(`/api/containers/{name}/proxy/…`) admits a declared workload container
beside the ones the agent started itself, so the gateway's reserved-workload
proxy reaches the worker's loopback port, WebSocket upgrades included.

**How a host agent reaches a door.** The agent is a host process
(systemd on Linux, launchd on macOS); container names do not resolve on
the host. Every door dial goes through the host-mode dialer
(`internal/containerdial`), which swaps the container name for an address
the host can reach **at socket level** — the URL, and with it TLS SNI and
hostname verification, stay on the door's name (`noo-vllm`,
`noo-stunnel-<x>`), which is the SAN the door leaf carries. `noo-vllm` is
the engine's container name and the door's bridge alias: the engine has no
address of its own, so the dialer follows its `container:` network mode one
hop to the door (`ContainerDialAddr`), the same address docker DNS gives a
containerised caller. The CA the
proxy verifies doors with is the agent's `NOO_TLS_CA` (the container path
`/app/pki/ca.crt` only for a containerised agent). Every transport the
agent builds to dial a backend (the inference proxies, the Ollama store
import, an adopted lane's `OLLAMA_URL`) takes the shared dialer through
`containerdial.ApplyDial`; a test fails on one that does not.

| Host | Address the dialer uses | Published on the host |
|---|---|---|
| Linux | the door container's bridge IP, on the door port | **nothing** |
| macOS (Docker Desktop) | `127.0.0.1:<ephemeral>` — the door's loopback publish, read back from `docker inspect` | the **door only** (the `noo-stunnel-<x>` sidecar's accept port) on `127.0.0.1`; never the raw port of a sidecar-fronted backend, never `0.0.0.0` |

Docker Desktop runs containers in a VM whose bridge IPs the Mac cannot
route to, so there the door is published on loopback (a macOS-only line
in the reconciler's spec hash recreates a pre-publish container once). A
name that **is** a container is never handed to the system resolver: a
door that refuses (a vLLM still loading its model) is reported as
`container noo-vllm (host-mode dial <addr>): … connection refused`, not
as a DNS miss — until 2026-09-29 the fallback surfaced every cold load as
`lookup noo-vllm on 100.100.100.100:53: no such host`.

`tests/test_node_backends_require_client_certs.py` pins the node door set
to the compose one; `tests/test_backend_listeners_require_client_certs.py`
is the compose half.

## MCP servers

`streamable_http` placements are a URL and headers — the node dials **out**,
so the controller may place them freely. That is the transport to reach for.

`stdio` servers are a different thing wearing the same word: a command, its
arguments, its working directory and its environment, which the node
**executes**. The controller may not supply one, in any shape.

The rule the agent applies to every controller placement is the positive one:
its transport is exactly `streamable_http`. `stdio` is refused with its own
message. Any other value, including `container` (the transport of a server
the node declares in its own file, below) and an unknown or differently
spelled one, is refused on the refusals channel with a reason that begins
`mcp_transport_not_dialled:`, and nothing starts. The node's own entries are
not controller placements, and keep the `container` transport.

An earlier pass bounded this with an agent-side command allow-list and kept
the placement. That is not enough, and the reason is worth stating because
it generalises: the commands an operator would allow-list for MCP are
`uvx`, `npx`, `python`, `node` — and every one of them runs arbitrary code
from its *arguments*, which the placement also carried. An allow-listed
interpreter with attacker-chosen argv is the same hole wearing a hat.

So the split follows the rest of this page. The controller keeps the half
that is about coordination — which servers, running or stopped, by id — and
the node owns every byte of what actually runs.

### Declaring one

`/etc/noo/mcp-servers.json`, overridable with `NOO_MCP_STDIO_FILE`. A JSON
array; absent means this node runs no stdio MCP server, which is every node
until an operator writes the file.

```json
[
  {
    "id": "git",
    "image": "ghcr.io/noomesh/mcp-runtime:v1",
    "command": "/usr/local/lib/noo-mcp/mcp-server-git",
    "args": ["--repository", "/srv/repos/app"],
    "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "env": {"GIT_AUTHOR_NAME": "noo", "GITHUB_TOKEN": "$GITHUB_TOKEN"},
    "volumes": {"/srv/repos/app": "/srv/repos/app"},
    "network": "none",
    "disabled": false
  }
]
```

| Field | Rule |
|---|---|
| `id` | `[a-z0-9][a-z0-9_-]{0,63}` — it becomes the `mcp_<id>_<tool>` prefix |
| `image` | **required.** The container the server runs in. Must be in this node's `NOO_CONTAINER_IMAGE_ALLOW`. An entry without it is **refused** — see [The floor](#the-floor) |
| `command` | **absolute path**, root-owned, not group/world-writable. No `PATH` lookup: `PATH` is environment, and resolving through it means what runs depends on state other than this file. It is bind-mounted **read-only into the container at that same path** |
| `args`, `cwd` | as given; `cwd` must be absolute |
| `sha256` | optional. Verified on every load when present — a binary swapped underneath the file stops the server instead of running |
| `env` | `$NAME` resolves from the node's MCP secrets file (below) |
| `volumes` | optional extra read-only binds, host path → container path. Sources must sit under this node's **declared host roots** (`MODELS_DIR`, `NOO_DATA_ROOT`, `NOO_HOST_ROOTS`, …) |
| `network` | `none` (default) or a named docker network. `host` is refused |
| `memory` | optional Docker-style size (`"512m"`) |
| `disabled` | keeps the entry without running it |

**The file and its directory must be owned by `root` (uid 0) and must not be
group- or world-writable, or the agent refuses the whole file.** That check
is the entire trust basis: the agent runs as `noo-agent`, so a file
`noo-agent` could write would let anything that compromised *the agent* hand
the agent a new binary to run — and the point of this wall is that a
control-plane compromise does not become code execution.

A bad *entry* is refused on its own and reported; the other entries still
run, because a typo in the fifth server must not take the other four
offline. A bad *file* — unreadable, wrongly owned, not a JSON array — stops
everything it would have started. That one is not a typo.

Changes take effect on the next agent restart:
`sudo systemctl restart noo-node-agent`.

### Who is calling

A server registered with `--forward-identity signed` is sent, on each `tools/call`
only, a token the gateway signed (ES256, 60 seconds) naming the caller's
account, role and teams, in the `X-Noo-Caller-Assertion` header. The agent
holds no signing key: it forwards the string it was given, never parses, edits
or logs it, and sets it from the call's own context rather than from the shared
per-server header map, so two concurrent callers never see each other's. It
deletes any copy of that header a registration carried, and sends none on
`initialize`, `notifications/*` or `tools/list`. A `signed` call whose token is
missing or malformed is answered `400 caller_assertion_missing` and nothing is
sent to the server. The agent advertises `mcp_forward_identity: ["signed"]` in
its heartbeat; the controller sends a `signed` call only to a node that does.
What the token carries and how a server checks it:
[bridged-servers.md](../development/bridged-servers.md).

### Secrets

Secret references (`$NAME`, in a stdio entry's `env` or an http placement's
`headers`) resolve against `/etc/noo/mcp-secrets.env` — a `KEY=VALUE` file
the node's operator writes, overridable with `NOO_MCP_SECRETS_FILE`. They
deliberately do **not** resolve against the agent's own environment: that
would let a placement write `headers: {"X-Api-Key": "$NOO_CLUSTER_SECRET"}`
and post the fleet secret to any URL it named.

The controller never holds these values. The registry stores the reference
(`$NAME`); the node stores the secret, so a controller compromise yields
names, not credentials. That is also why the command that writes them runs on
the node, as root, and nothing on the controller can call it.

Set, list and remove them on the node that dials the server:

```
printf %s "$TOKEN" | sudo "$(command -v noo)" node mcp-secret set EXAMPLE_AUTH --stdin --prefix "Bearer "
sudo "$(command -v noo)" node mcp-secret set EXAMPLE_KEY --from-file ./key.txt
sudo "$(command -v noo)" node mcp-secret list
sudo "$(command -v noo)" node mcp-secret unset EXAMPLE_AUTH
```

- The value comes from a file (`--from-file`) or standard input (`--stdin`),
  never from an argument: there is no `--value` flag, so the secret is not in
  the process list or the shell history. It is not printed, logged or put in
  an error message, and `list` prints names only.
- One trailing newline is dropped. An empty value, a value with a line break
  or a NUL byte, and a value the agent's reader would alter (outer
  whitespace, or one matching pair of quotes around it) are refused.
- The registry requires a header's whole value to be one `$NAME` reference,
  so a header secret is stored as its full header value: `--prefix "Bearer "`
  puts `Bearer <value>` on the line.
- `NAME` follows the registry's reference grammar:
  `^[A-Za-z_][A-Za-z0-9_]*$`.
- The file is replaced atomically (a temp file in the same directory, fsynced,
  then renamed), owned by `root` with the node agent's group, mode `0640`.
  Comments, blank lines and other names are kept as they were. A symlink at
  the path is refused. `NOO_MCP_SECRETS_FILE` is honoured as the agent
  honours it.

**No restart.** The agent checks the file's inode, modification time and size
at each lookup and re-reads it when they changed. Before every call to a
bridged server it resolves that server's `$NAME` references again; when what
they resolve to changed since the server started, that one server is
restarted first. So after `set` the next call carries the new value, and
after `unset` the next call is refused with `unresolved secret reference(s)
[NAME]` and nothing is sent. The agent's reconcile tick does the same for a
server nobody is calling. A server that uses no `$NAME`, or whose names did
not change, is not restarted. A placement that failed with `unresolved secret
reference(s)` starts on its next call or tick once the name exists. A missing
file reads as no secrets; an unreadable one reads as no secrets until it is
readable again.

A server's environment is **built**, never inherited: `LANG`, `LC_ALL`, `TZ`
plus its own resolved values (`PATH` and `HOME` come from the image). The
agent's environment holds the fleet secret, the node-agent token and the NATS
password, and a child that inherits its parent's secrets has its parent's
reach.

### The floor

A node-local MCP server runs **in a container, under the same sandbox floor as
`/api/skills/run`** — literally the same `HostConfig` object, not a copy of it
(`docker.SkillFloorHostConfig`):

| | |
|---|---|
| user | non-root (`NOO_SKILL_RUN_USER`, default `65534:65534`) |
| capabilities | `CapDrop: ALL` |
| privilege escalation | `no-new-privileges` — a setuid binary in the image cannot buy root back |
| processes | `PidsLimit` — a fork bomb cannot take this node's backends with it |
| network | `none` by default; `host` is refused outright |
| filesystem | the declared `command`, read-only, plus `volumes` under declared roots |

JSON-RPC rides the container's attached stdio (`ContainerAttach`, frames
demultiplexed with `stdcopy`), so nothing about how a server is written has to
change — only where it runs.

**An entry with no `image` does not start.** There is no plain-exec fallback
and no flag that restores one. It used to run as `noo-agent`, and `noo-agent`
is in the `docker` group: an operator-chosen binary that was compromised
upstream — the realistic case for anything pulled from a package registry —
could open `/var/run/docker.sock` and be root on the host.

That could not be fixed in place. Dropping a supplementary group needs
`CAP_SETGID`, which a non-root agent does not have, and Go offers no hook
between `fork` and `exec` in which to call `prctl(PR_SET_NO_NEW_PRIVS)`. Both
come free inside a container, which is why the transport moved rather than the
flags.

Still treat an entry in this file as you would a line in `/etc/sudoers`: the
floor bounds what a compromised server reaches, it does not make one safe. Pin
the `sha256`.

A node with no Docker runs no node-local MCP server at all, and says so by
name on the refusals channel. Register it as `streamable_http` and give the
node a URL to dial instead.

### Files a server returns

`POST /api/mcp/{server}/fetch` (controller only, like the call route) opens a
file a server named in a result and streams it back. The body is
`{"uri": ..., "max_bytes": ...}`. The address must have the scheme, host and
port of the URL the server was registered with and no userinfo; it is checked
before anything is sent, because the request carries the server's own headers,
which hold its secrets. A redirect is not followed. The reply is always
`application/octet-stream` (the server's own type is not forwarded), a file
over `max_bytes` is refused by its declared length or cut off by aborting the
reply so the reader sees a failed transfer, and error text never repeats the
address, which can carry a token. A node-local (contained) server cannot serve
files through this route and says so. The controller keeps what it receives for the
retention the operator set (7 days by default), in a private directory only the
gateway can read (0700 per account, files 0600, each read back after it is made),
and deletes it. The directory can be network storage the operator chooses
([putting bridged-server files on network storage](../operating/runbooks/bridged-server-files-on-network-storage.md));
the gateway never changes the owner or mode of that directory itself, only of
the account directories and files it makes inside it. Only the owning account's
key can download a file. See
[Files a bridged tool returns](../channels/mcp-your-client.md#files-a-bridged-tool-returns).

**Bounds worth knowing.** A transfer reserves its declared length (the per-file
limit when none was declared) in its account's budget before a file is made,
and gives it back on every exit path, so concurrent transfers in one gateway
process cannot together pass the account total. The count is per gateway
process; one controller runs one. A request that is cancelled mid-transfer can
leave a partial file, which the sweep removes after an hour.

## Model weights

A GGUF preseed from the controller's weight cache proceeds only when the
controller's artifact manifest states a `sha256` for those bytes, which the
agent process verifies while streaming (no helper container). A missing manifest **refuses the preseed**;
it does not copy the bytes unverified. The manifest route hashes the same
directory the cache serves, so a missing manifest means the cache does not
hold the file either.

This needs a gateway at `stack-v0.2.25` or newer. Against an older gateway a
node never preseeds GGUFs — ship the file with `noo cluster
sync-model-files`, or roll the gateway first.

### Model stores are not world-writable

A store any account on the host can write is a store anyone can plant model
bytes in. The `model stores` row of `noo cluster verify` reads each node's
declared data roots (the data root, the HF cache, the models dir, the Ollama
store) and their first-level directories from the heartbeat, and WARNs on
any that is writable by others without the sticky bit. The WARN names each
path, its mode and owner, the exact `sudo chmod o-w <path>`, and what that
store's loads are protected by: HF weights are verified against the
controller's manifest at each backend start on a placed node (an unverifiable
snapshot refuses the start; a running container is not re-hashed; an unplaced
node is not checked); GGUF files are hashed against the controller's manifest
at each start on a placed node and re-fetched on a mismatch; a file proven
not to match whose re-fetch fails is moved aside (`<file>.quarantined-<time>`,
never deleted) and the start is refused, naming the file and `noo cluster
sync-model-files <node> -m <file>`; every later start is refused too (a
quarantined gguf is never started, nor one missing from a models dir the
controller declared; a first placement on the node's own default dir is
still fetched by the start's preseed), and verify's `backend
starts` row shows the refusal until the verified file is shipped (`noo
cluster sync-model-files <node> -m <model>`); a container already running
keeps running until its next start; with no manifest, or an unreachable
controller and no proof of a mismatch, the agent logs a WARN and llama.cpp
loads the local file; Ollama models are checked every 10 to 15 minutes (on the agent's 5-minute reconcile tick, once 10 minutes have passed since the model's last check; the interval is the node's `NOO_OLLAMA_VERIFY_EVERY_S`, below) and at backend start,
repaired from the controller, and refused only when the repair fails (native
Ollama on a Mac is report-only), a hand pull is not.

**How often a model is re-verified** is a tuning setting on the node:
`NOO_OLLAMA_VERIFY_EVERY_S`, in whole seconds, from `30` to `3600`; unset, it
is `600` (10 minutes). Declare it in the node's local file,
`/etc/noo-node-agent.local.env`, and restart the agent (the agent reads it
once, at start). A model is due once that long has passed since its last
check. The reconcile pass that runs the checks ticks every 5 minutes (or the
controller's shorter [`node_timing.reconcile_every_secs`](../reference/config.md#node_timing--node-agent-timings-delivered-to-every-node-gateway)), or every
half of this setting when that is shorter, so at the default the tick is still
5 minutes and a model is checked within 1.5 times the setting. A check that has
run longer than the setting lets the next model's check start beside it.

The trade-off: a shorter value notices a damaged or replaced model file sooner,
at the cost of more disk reads (a check of unchanged blobs is a stat and one
controller lookup, but the first check after an upgrade, or of a changed file,
hashes the whole model). The floor exists because hashing a large model every
few seconds is heavy disk work; the ceiling because a damaged file would go
unnoticed for too long. A value below `30`, above `3600`, or not a whole number
is refused: the default stands, the agent starts, and the `node-local` row of
`noo cluster verify` names the refusal. A previous release of the agent does
not know the key: it ignores the line and names it, and keeps `600`.

Put models on a node with `noo models pull` (or `noo cluster
sync-model-files` for GGUF), or run a hand download as the store's owner.
Never make a store world-writable so a download works.

### Ollama models are verified against the controller

On every node where the agent runs Ollama, each placed model is checked
against the controller's store, and the `ollama models` row of `noo cluster
verify` reports it:

- **A registry tag the controller holds a manifest for**: staged with every
  blob (`noo models fetch ollama:<tag>`), or recorded alone when the
  controller pulled it (`noo models pull <tag>`, and onboard's first model).
  The local manifest's layers must equal that manifest's, and every blob must
  hash to its digest. This proves the bytes are unchanged since the
  controller recorded the tag, not that the registry served the right model.
- **A model built from a GGUF** (a `<name>.Modelfile` in the store): its
  model layer must be the controller's GGUF, by sha256. The other layers
  (template, parameters) are not anchored yet.

Every model the node holds is in the row on every report. Until the agent
has checked it (right after the agent starts, or before a new model's first
check) it reads "<model>: not yet checked": not a problem, and not a verdict.
The row's verdict comes from the checked models alone, and a row whose models
are all not yet checked is OK. "Not yet" is never "cannot": a model whose
presence the agent could not read on 3 passes in a row (its Ollama did not
answer the model list) is a WARN, "could not be checked", with the count and
the last error.

A mismatch is repaired from the controller (the bad blobs are removed, then
the model is re-installed or rebuilt from the verified GGUF). A pulled model
is not repaired: the record of a pull holds no bytes, so a blob it needs is
refused at once ("no bytes to repair from"), and the remedy is the re-pull.
Only when a repair fails, or cannot be made, is the model refused: the node stops advertising it, the
gateway routes elsewhere, and the row is a FAIL naming the model, the blob
and the remedy. Hashing is cached by file identity (device, inode, size,
mtime, ctime), so only the first check after a change reads the whole file.

A node's first pull of a registry tag retries a registry blip in place (a 5xx or a connect/timeout error: 3 tries, waits of 10 s then 30 s, logged as `reconcile.ollama_pull_retry`); a 404 or an auth refusal fails at once, and what still fails falls back to the 10-minute backoff.

A model the controller has no record of (a hand `ollama pull`) is never
refused: the row WARNs with a remedy that acts on THAT node's Ollama. On the
controller's own node it is `noo models pull <model>`, which pulls through the
gateway's Ollama and writes the record. `noo models pull` reaches no other
node, so on any other node (a container or a Mac's native Ollama) the remedy
stages the tag on the controller and imports it there: `noo models fetch
ollama:<tag>`, then `noo cluster import-model <node> ollama:<tag>`. harrier
is an artifact, never a registry tag, on every node kind: `noo cluster
import-model <node> harrier` on another node, and on the controller's own node
`noo models pull harrier`, which copies the release artifact into the stack's
embed container. The record is the
manifest the pull installed, written only when every layer the registry's
manifest names (config, weights, template, parameters, licence) is in it with
the same digest and size, and it adds only the manifest Ollama pulled (whose
digest must be the registry manifest the controller fetched) and the list
that named it. So every layer matches what the registry served at the pull. A
tag that moved between the two requests leaves no record and says so; any
other difference names the entries that differ. An
`hf.co/` ref has no record and no remedy. A placed node (rail, pull-only)
still needs the bytes staged with `noo models fetch ollama:<tag>`: importing
from a record alone is refused by name.
There is no setting that marks a model trusted. On a node whose Ollama the
agent does not manage (a Mac's native Ollama) a mismatch is reported, never
repaired or refused.

The controller's own node adopts the stack's Ollama (`noo-ollama-embed` on a
one-box install). Its check reads the store compose binds for that container,
`${NOO_DATA_ROOT}/ollama/models` (not `OLLAMA_DATA_DIR`, and not the agent's
home), and is report-only: compose manages that Ollama, so the agent removes
nothing and re-installs nothing there. A mismatch names the fix on that box,
`noo models pull <tag>`, which pulls into the stack's Ollama again and rewrites
the record.

The agent reads Ollama's store through its "other" permission bits (the store
belongs to the Ollama image's user). A manifest or blob it may not read is
reported as "cannot read <path>" with its own remedy, never as a missing
manifest or a mismatch. Our Ollama image writes the store with umask 0022
(directories 755, files 644), which the agent can read; a 0600 file usually
means something other than our image wrote it, or the umask was changed. The
remedy first re-pulls through noo (`noo models pull <tag>` on the
controller's own node), which has Ollama rewrite the blobs and the manifest
with its own modes; if the files stay unreadable: `sudo chmod -R o+rX
<store>`.

### The harrier embedder artifact

harrier, the default embedder, is not in any Ollama registry: it ships as an
OCI image of three files (`harrier-Q4_K_M.gguf`, `harrier.Modelfile`,
`harrier.sha256`), published once per tag by `publish-harrier.yml`, which
refuses to overwrite a tag that exists and pushes no `:latest`. The release
pins it **by digest** (`scripts/harrier-artifact.json`), and the lock job
writes two lines into the signed stack lock:

| Lock line | Value (0.6.28's harrier, `models-harrier-v1`) |
|---|---|
| `harrier@sha256:…` (the image) | `sha256:2fe41964a009bda0c55f299b632b122bcb4561ca4a833e3293c9f3cc685bab79` |
| `# harrier-gguf-sha256 …` (the GGUF inside it) | `5f26506ab57fd817ce4a8b9d24946a60d40bc76d82a2defa7cd754ae01e9de80` |

The lock job pulls that digest, runs `sha256sum -c harrier.sha256` on its files
and checks that the file names the pinned GGUF sha before it signs. Every
fetch on an install is `<prefix>/harrier@<the lock's digest>`: onboard (and
`noo migrate import`, which is onboard), `noo models pull harrier`, the
embedder check after `noo upgrade --stack`, and `noo cluster import-model
<node> harrier` when it stages the pair into the controller store (which runs
the same `sha256sum -c` first and stages nothing on a mismatch). A host whose
`stack.lock` pins no harrier refuses the pull rather than take the mutable
tag, and there is no override: the signed lock is the only source of the pin.
The refusal reads "this release's lock pins no harrier yet: run `noo upgrade
--stack` first". The lock row is never staged to nodes and no compose service
runs it: nodes import the weights from the controller store.

**Checked means the lock agrees.** A fetched pair is used only when `sha256sum
-c harrier.sha256` passes AND the GGUF's sha256 equals the lock's
`harrier-gguf-sha256`: the sum file travels inside the image, so on its own it
is the image's word, not the release's. A GGUF the lock does not name is
refused, by the fetch and by `import-model` staging alike.

**The store copy.** When onboard, `noo models pull harrier` or the roll's
embedder check has a checked pair, it also puts it into the controller's model
store (`MODELS_DIR`, else `<NOO_DATA_ROOT>/models`) exactly as `import-model`
stages it: `harrier-Q4_K_M.gguf`, `harrier.Modelfile` (its `FROM ./` rewritten
to the bare name the agent requires) and `harrier.sha256`, plus
`harrier.artifact-pin`, a record of the image digest, GGUF sha and Modelfile
sha the pair came from (removed first and written last, so a half-replaced
pair has none). The GGUF is hard-linked from the temp dir when the store is on
the same filesystem, else copied; either way the store holds about 0.4 GB for
harrier. A node agent then finds `harrier.Modelfile` in the store (the
gateway's `modelfile` manifest), treats harrier as import-only and imports it
through the verified path, instead of refusing an Ollama registry pull.

**Retries.** The `docker pull` of `harrier@<digest>`, and only it, is retried
when it fails transiently: a registry 5xx or 429, a timeout, a reset or a
refused connection. The status is read as a number from docker's error format
(`received unexpected HTTP status: <code>`, or containerd's `unexpected status
from … request to …: <code>`), never from a substring of the message; a 401,
403, 404, a digest mismatch or anything unrecognised fails at once, and a
checksum failure is never retried. Five tries at most, 5 s, 15 s, 30 s and
40 s apart (90 s of waiting), each retry said ("ghcr.io answered 500; retrying
in 15 s (2 of 4)").

**The fallback: the lock decides, never the network.** If the registry still
cannot be reached, the store's copy is used for `ollama create` only when its
record names the lock's image digest and GGUF, and the copy's GGUF and
Modelfile hash to what was recorded (the files are copied out first, and the
copies are what is checked and used). The fetch then says "used the controller
store's verified copy (registry unreachable)". A copy from another digest or
GGUF, or with no record, is never used. When the fetch still fails it names
one command, `noo models pull harrier`; the next `noo upgrade` roll and `noo
onboard` retry it on their own, and `noo stack start` does not.

**The upgrade window.** A 0.6.29 CLI over a lock that pins no harrier (before
`noo upgrade --stack` has written the new lock, or after a rollback to 0.6.28
or older) refuses every fresh harrier fetch: the onboard embedder step, `noo
models pull harrier` and `noo cluster import-model <node> harrier` staging.
Nodes, and the controller's embed container, that already have harrier are
unaffected: nothing is refetched while the model is present. The remedy is
`noo upgrade --stack`.

`noo cluster verify`'s `ollama models` row holds harrier to the release, not
only to the controller: a node's (or the controller's own embed container's)
harrier model layer is the sha256 of the GGUF `ollama create` imported, so it
is compared with the lock's `harrier-gguf-sha256`. A different value FAILs,
naming the node's weights, the pinned image and the pinned GGUF; an equal one
says "the release's harrier". With no pin in the lock it is not compared.

## Backend door leaves

Every backend the agent starts serves through a door that requires a
cluster-CA client certificate: vLLM's own listener, a `noo-stunnel-<x>`
sidecar in front of llama.cpp, ollama and the reranker. Each door
serves with a service leaf at `$NOO_PKI_DIR/services/<x>/service.{crt,key}`
whose SANs name the host the agent dials it by, and the agent refuses to
start a backend whose leaf is missing or does not name its door.

Those leaves reach a node on the rail, the same as its node certificate:

| Bundle kind | Controller source | Node install path | Mode |
|---|---|---|---|
| `svc-<x>.crt` | `$NOO_PKI_DIR/nodes/<node>/services/<x>/service.crt` | `/etc/noo/pki/services/<x>/service.crt` (Mac: `~/noomesh/pki/services/<x>/`) | 0644 |
| `svc-<x>.key` | `$NOO_PKI_DIR/nodes/<node>/services/<x>/service.key` (0600, the CLI only) | `/etc/noo/pki/services/<x>/service.key` | 0600, root on Linux (read by root inside the door's container); on a Mac the `~/noomesh` tree belongs to the enrolling user, who runs the agent and Docker Desktop |

`<x>` is one of `vllm` (doors `noo-vllm`, `noo-vllm-secondary`), `llamacpp`,
`ollama`, `reranker` (door `noo-stunnel-<x>`). The table is
`noo-cli/src/commands/node_leaves.rs` `NODE_DOOR_LEAVES`;
`tests/test_node_backend_leaves_on_the_rail.py` pins it against the
applier's install loop and the agent's own door table.

- **One leaf per node per door, node-scoped on the controller.** No node
  holds another node's key or the controller's own `services/<x>` key.
- **The fixed set, not the placements.** Every node gets all five, so a
  backend placed later is not refused while nobody re-provisions. A leaf
  for a door the node never opens grants nothing: it is a `Mesh Cluster
  Service` leaf, which neither the gateway nor any node agent admits to
  anything: both open `/metrics` to `CN=prometheus` only, so a node's door
  leaves cannot read another node's metrics.
- **Delivered by** `noo cluster provision <node>` and `noo upgrade --nodes`
  (both issue or renew first) and by any cert bundle —
  `noo security pki rotate-all`, `push-nodes`, `issue-node` — which
  carries whatever pairs are on disk.
- **A Mac below noo-cli 0.5.63 gets them one restage later.** Its applier
  is the Mac's `noo` binary, which refuses a kind it does not know and
  with it the whole bundle, so `noo cluster provision` withholds the
  `svc-*` kinds from a Mac whose agent reports an older CLI
  (`node_leaves::applier_knows_leaf_kinds`). That bundle carries the new
  CLI. `noo upgrade --nodes` (and `--all`) then waits for each such Mac to
  report the new CLI, up to 10 minutes (`NOO_UPGRADE_MAC_LEAVES_WAIT_SECS`,
  `0` to skip the wait), and restages it with the leaves. A Mac that does
  not report in time is named in the closing failure with
  `noo cluster provision <node>` as the remaining step. A direct
  `noo cluster provision <mac>` does not wait; its note asks you to run it
  again once the node reports the new CLI.
- **Checked before install.** The applier refuses a half pair, a
  certificate that does not chain to the CA the node trusts, and a key
  that is not the certificate's. Each file is written beside its target
  and renamed over it.
- **Never deleted by a restage.** A leaf the bundle does not carry stays.
  Revoking one node's leaf is a separate act: delete
  `nodes/<node>/services/<x>/` on the controller and re-provision (a new
  leaf with a new key replaces the node's copy). There is no revocation
  list, so a leaf copied off the node stays valid until it expires (90
  days).
- **No agent restart.** The reconciler starts a refused backend on its
  next tick once the leaf is there. A running door keeps the leaf it
  started with until its backend is recreated.

`noo cluster verify <node>` judges this in its `backend doors` row: for
each door-backed backend on the node, no `backend_tls` or `backend_door`
refusal, the controller's copy names the door and is not expiring, and the
node's own copy does too. The controller's copy is read from the controller's
PKI dir, so `noo cluster verify <node>` run where there is none (no `nodes/`
dir: an operator's CLI on a worker box) says the controller's copies were not
checked there and to run it on the controller: a WARN, never a red that
blames the controller (i213). The node's side is judged as always.

The node's copy is what the agent reports. On every heartbeat, and on
registration, it sends `backend_leaves`: for each door service it holds a
parseable `$NOO_PKI_DIR/services/<x>/service.crt` for, the certificate's
DNS SANs and NotAfter (unix seconds):

```json
"backend_leaves": {
  "vllm":     {"dns": ["vllm", "localhost", "noo-vllm", "noo-vllm-secondary"], "not_after": 1790000000},
  "reranker": {"dns": ["reranker", "localhost", "noo-stunnel-reranker"], "not_after": 1790000000}
}
```

- **Certificates only.** The agent reads `service.crt` and never opens
  `service.key`; nothing secret leaves the node.
- **Absent is absent.** A service with no leaf, or one that does not parse
  (logged once as `backend_leaves.unparseable`), is missing from the map,
  never an entry with nulls. The map itself is always sent, `{}` when the
  node holds none.
- **Reported, not judged.** An expired or misnamed leaf is reported as it
  is; the verdict is `cluster verify`'s.
- **Cheap.** A beat stats each of the five paths and re-parses only a file
  whose size or mtime moved (`node-agent-go/internal/backendleaves`).

An agent that does not send `backend_leaves` (an older agent) makes the row a warning, not a pass: until the agent reports them,
the controller can prove only its own copy and the absence of a refusal.
`noo upgrade --nodes <node>` clears it.

### A door that is still warming up

The first `cluster verify` after a bundle apply can catch a backend the
reconciler has just recreated: the node has no leaf for its door yet, or
the agent refused to start it for that reason a moment ago. The controller
never runs `docker inspect` on a node, so the agent reports each running
backend container's start time and health on every heartbeat and on
registration, as `backend_containers`:

```json
"backend_containers": {
  "vllm":      {"running": true, "started_at": 1790000000, "health": "starting"},
  "embedding": {"running": true, "started_at": 1789990000}
}
```

`health` is left out when the container has no healthcheck. The map is
left out entirely when docker cannot be listed.

A chat engine (`vllm`, `vllm-secondary`, `llamacpp`) also carries
`serving`: whether its model server is answering. Docker's health cannot
tell: a hung vLLM engine passes its healthcheck while every request times
out. The agent counts what its inference proxy relays: the engine's first
body byte is an answer, and a failed upstream call or a 5xx is a failure. A
caller that went away counts as neither. An engine with no evidence for 5
minutes, and nothing in flight, gets one probe: a one-token chat bounded at
60 s. Two relayed failures in a row, or one failed probe, report
`"serving": false` with a `serving_reason`. The probe then repeats every
60 s, and the first answer reports `true` again. The key is left out until
there is evidence and while the engine is still warming up. A recreated
container starts over. Ollama is not probed, since a probe would load a
model nobody asked for. The gateway ranks a backend reported as not
serving with the unhealthy ones, after every healthy candidate, so it still
answers when nothing else can. A missing key counts as serving, which is
how an older agent's heartbeat reads.

The `backend doors` row reads **starting**, not a failure, only when every
problem on it is "the node holds no leaf yet" or that `backend_tls`
refusal, and every backend involved is reported running, started less than
180 s ago, with health `starting` or none. It is not a pass: the verb
still exits 1, and `noo cluster verify <node> --wait` polls until the row
settles. Past 180 s the row fails and names the backend. A security fault
never reads as starting, however new the container is. That covers a leaf
that does not name its door, an expiring leaf, a plaintext door
(`backend_door`), any other `backend_tls` reason, or a wrong copy on the
controller. An agent that does not send `backend_containers` leaves the
row exactly as it was.

### Backend images

Each entry also carries the ref the container was created from (`image`)
and whether that ref can move under it (`image_floating`: no `@sha256`
digest, tag `latest` or none, and not one of our rail-only images). The
agent refuses to *create* a backend from a floating ref, but a container an
older agent made before that refusal keeps running on one. The `backend
images` row fails and names it. The agent never replaces a running
container by itself, so the remedy is to remove it on the node (`docker rm -f
noo-ollama`): the agent recreates it from the stack lock's pinned ref, which
the controller sends in desired-config for every placement with no image of
its own (from 0.6.9; before that only a manual `/start` carried it, and a
recreate fell back to the node's versioned default with no digest, which the
agent refuses).

From 0.6.10 the agent replaces it by itself: on its next reconcile, a
running backend on a floating ref is drift, recreated once from the pinned
ref through the normal start path. That path still honours a GPU yield or
hold, still needs the placement, and leaves the old container running if
the start is refused (a controller `OLLAMA_IMAGE` naming `:latest`, say);
the row then stays, and the agent's `reconcile.start_failed` says why.

The controller never sends a floating ref either. An operator
`VLLM_IMAGE`, `VLLM2_IMAGE` or `OLLAMA_IMAGE` set to `:latest` (or with no
tag) is skipped with a warning. Compose renders `VLLM_IMAGE` into the
locked variable too, so in that case the node uses its own versioned
default. Pin an override as `repo:version@sha256:…`, or unset it to use the
lock.

---

## Harness profile

The controller resolves a per-node **harness profile** (a tier default,
refined by a per-node override and by a measured model speed) and sends it in
desired-config as `harness_profile`. The agent keeps the last good one: a
fetch that fails, or a profile that does not parse, keeps it; a desired-config
with no `harness_profile` clears it, and no profile is exactly the behaviour
from before profiles. The agent applies four of its fields:

- **`first_byte_secs`** is the inference proxy's wait for a backend's
  response headers. Precedence: `NOO_BACKEND_FIRST_BYTE_TIMEOUT_SECS` on the
  box (the operator's override, read once) > the profile > 290 s. It is
  live: the proxy builds its transport per request, and each build reads the
  bound in force, so a profile change applies to the next request with no
  agent restart (a request already in flight keeps the bound it started
  with). An unusable env value is not an override; the profile or the
  default applies.
- **`context`** (named `ollama_context` until 0.6.13) is the default context window for this node's chat
  engine when its placement does not decide one: `OLLAMA_CONTEXT_LENGTH` for
  Ollama, `VLLM_MAX_MODEL_LEN` for vLLM (which otherwise runs at the image
  default, 16384), `N_CTX` for llama.cpp (a placement that sets
  `LLAMA_ARG_CTX_SIZE` has decided too; the window is shared across the
  server's parallel slots). A placement that sets the key is never touched.
  The name is historical (proposal i226 renames it); the value is one per
  tier for every engine. On Linux it joins the container env before
  the spec hash is taken, so a changed default recreates the container like
  any placement env edit. On macOS it reaches a brew-managed ollama through
  the plist tuning, and the guard rewrites the key and boots the job out and
  back once, as for its other tuning keys (it never removes a key, so
  clearing the profile leaves the last value in the plist).
- **`foreign_kinds`** lists the foreign harness kinds this node offers. After
  the kind checks above (wire, table, runner, vendor CLI), a foreign kind the
  profile does not list is refused (`backend_start` / `harness`) with:
  harness kind "claude-code": this node's profile (tier 3) does not offer it;
  set it with noo cluster profile &lt;node&gt; --set foreign_kinds=… (the
  node's id in place of &lt;node&gt;). `noo` is never refused by the profile,
  and with no profile there is no new refusal.
- The whole resolved object is passed to the node's own harness as `profile`
  in `GET /harness/placement` (omitted when there is none); the harness reads
  `stream_idle_secs`, `thinking` and `claude_prompt` from it. The profile
  carries numbers, enums and kind names, never a secret, and the placement
  env beside it keeps its secret-looking-key filter.

`POST /bench` measures the running chat model for the measured
`first_byte_secs`. It is a controller-only route (`ctrlMW`, the class of
`/restart` and `/gpu/hold`; a peer node, a service leaf and the node's own
harness are refused): a bench occupies the GPU, so it is a command. It
benches the desired placement with role chat (409 when there is none, or its
backend is not running; 409 while another bench runs), dialled exactly as the
inference proxy dials it (same door, TLS and client certificate; the header
wait is the bench budget, not the first-byte bound it measures):

1. `load_secs`: time to the first token of a streamed one-token completion,
   **as found**: a model already loaded gives a warm number, one that is not
   gives its cold load.
2. A deterministic ~8192-token prompt (one leading nonce line so a prefix
   cache cannot answer it) streamed with `max_tokens` 64 and
   `stream_options.include_usage`: `prefill_tps` = prompt tokens / time to
   first token, `decode_tps` = tokens after the first / the time after it.
   Token counts come from the backend's `usage`; without one the prompt is
   counted at chars/4 and the completion by content chunks.

The whole bench is bounded at 600 s (504 on expiry, 502 on a backend error).
The answer is the heartbeat's `model_bench`
(`{"model","backend","load_secs","prefill_tps","decode_tps","prompt_tokens","at"}`),
kept in memory and sent beside `host_services` on every heartbeat after; it
is absent until a bench has run on this agent process.

## When a node refuses

The node records what it declined and carries it to the gateway on the next
heartbeat as `reconcile_refusals` — scope, target, reason, and when it was
first seen. The gateway stores it on the node record and raises one operator
alert per node per day.

This matters because `noo_backend_placements` records *intent* and nothing
else. Without the report, a node that refused an instruction on purpose looks
from the controller exactly like a node that was never asked — and a wall the
operator cannot see is a wall they will debug as a bug.

The fix for a refusal is one of two things, and the message says which:

- the instruction was wrong — change the placement or the node config; or
- the node's declaration is too narrow — widen it in
  `/etc/noo-node-agent.env` and restart that agent; or
- the node lacks material the instruction needs — a `backend_tls` row
  names the service leaf a backend's door serves with (see Backend doors
  above); a `backend_door` row names a running backend that still serves
  plaintext and will be recreated once that leaf is there.

## When a node refuses a bundle

The node's applier refuses a bundle with an exit code (65 to 78) and the
line that failed. Its last line names the refusal:

```text
noo-apply: refusal=env_shape (exit 65)
```

The fetcher sends that name with its apply report. `noo cluster provision`
and `noo upgrade --nodes` show the reason and the next step for that name,
not only for the exit code. Under one code a refused bundle can need a
re-provision, an upgrade, or a person: exit 76 is an applier older than the
bundle (`noo cluster upgrade-applier <node>`) or a part that names another
node (`noo cluster provision <node>`). A node on an older applier sends no
name; the CLI then shows the code's own row, as before.

A bundle the node cannot decrypt with its birth key is reported too
(`bundle_decrypt_failed`, exit 65), and the node does not retry that bundle.
Any new staging is a new ciphertext, so it is tried. If the birth key cannot
be read, or a disk error stops the decrypt, the report names that instead
and the node retries on its next poll.

### For agents

- The names and their codes are the applier's `refusal_table`
  (`scripts/noo-apply.sh`). The words and remedies are `REFUSALS` in
  `noo-cli/src/commands/provision.rs`. Two guards hold them equal. Add a name
  to both, never a new exit code.
- A name counts only under its own code (`apply_refusal_for`). An unknown
  name, or one of another code, falls back to the code's row.
- The controller stores no separate field: the name travels as the last
  line of `apply_msg` (noo-fetch also sends a `refusal` field, which the
  gateway does not store), and the CLI reads it from there. `--json` keeps
  `code` per exit code and adds `refusal` (null when the node named none).
- The name line never contains `REFUSED` and never a bare `(NN)`. The
  rehearsal counts `REFUSED` lines, and `cluster_verify` cuts the release
  line at `(75)`.
- Every refusal site assigns `NOO_REFUSAL=<name>` and nothing else. Blocks
  of the applier are sourced on their own by tests and by the rehearsal.

## Checking which agent a node runs

`noo cluster show <node>` reports the running agent's version from its
heartbeat, and needs nothing on the node. On the node itself,
`noo-node-agent --version` is **safe** since 2026-09-30: it prints the
version (first line identical to the heartbeat's `app_version`) and exits 0
before it reads the environment, opens a file or binds a port; `--help`
does the same. Any other argument exits 2 and starts nothing. Only running
the binary with **no** arguments starts an agent — leave that to the
service (`systemctl restart noo-node-agent`).

An agent binary older than that fix parses no flags: `--version` on it
starts a SECOND agent, which exits only because the operator's shell lacks
`NOO_TLS_*`. On a node not yet upgraded, read the version from
`noo cluster show <node>` or `journalctl -u noo-node-agent`, never by
running the binary. The fix reaches nodes through
`noo cluster provision <node> --wait` (or `noo upgrade --nodes`).

## Container images come from the controller

A node holds **no registry credential**, and nothing in this design gives
it one. Every image a node runs reaches it the way weights do: the
controller pulls it with its own login, stages a `docker save` tar on the
mTLS model-cache, and the node's agent pulls that tar as its own identity
and verifies its sha256 against the gateway's artifact manifest before
`docker load` ([weight-cache.md](../models/weight-cache.md#container-images)).

What this does and does not add:

- **No new remote capability.** The node pulls; the controller pushes
  nothing. A placement or container request still names an image, and the
  agent's allow-lists still judge it; the rail only changes where the bytes
  come from.
- **The integrity root is the manifest the node asks for** over mTLS with
  its cluster-HMAC bearer. A tar whose bytes do not hash to it is refused
  before `docker load`; an archive that holds more than one image or tags
  anything but the requested ref is refused before `docker load`; a loaded
  image that does not resolve under the requested ref, or is built for
  another architecture, is refused before a container starts. Those are
  VERIFICATION failures: never run, never fallen back from. A TRANSPORT
  failure (cache unreachable, timeout) with the image already present runs
  the local copy, reported as `local`, and the rail is not retried for 30
  minutes. Too little disk space (checked before the fetch, or a real
  ENOSPC) runs a present local copy the same way but is retried on the next
  reconcile pass.
- **What this does NOT protect against, said plainly.** The manifest is
  authenticated, not signed: under this design **a compromised gateway (or
  anyone who can write the controller's image store) chooses the bytes
  behind every allow-listed image name** a node pulls over the rail — the
  digest it serves is whatever the store holds. The manifest's
  `lock_digest` is **informational**: no node checks it against anything.
  Verifying images on the node against the release-signed stack lock is
  a planned later phase (a `chain.json` from the lock's index digest to the
  per-platform manifest to the config digest, and a release-key verifier in
  the agent). Until then the rail moves *where* the
  bytes come from (no registry, no credential on the node); it does not
  raise the bar above "the controller vouches".
- **Our images are rail-only.** A not-staged image of ours is a refusal
  naming `noo cluster sync-images <node> -i <image>` / `noo upgrade`, never
  a registry pull. A release-pinned image is staged by its lock digest (`noo cluster sync-images --stage-only --lock`), also when named with `-i`; `-i` is for images the release does not carry.
- **Vendor CLIs are rail-only too.** A harness kind's vendor CLI (and the
  runtime it runs on) is fetched by the controller with
  `noo cluster vendor stage`, verified against the sha256 pinned in
  `config/harness-kinds.json`, and carried in the node's signed bundle; the
  node never fetches it
  ([../getting-started/supported-agent-harnesses.md](../getting-started/supported-agent-harnesses.md#vendor-clis-are-staged-by-the-controller)).
- **The rail is the only image source.** There is no mode switch: images
  come from the controller, never from a registry the node holds a
  credential for. The retired `NOO_IMAGE_SOURCE` variable is ignored (and
  logged once at startup). The heartbeat's `image_source_mode` is always
  `rail`. `noo upgrade` refuses a node roll after a failed release stage
  while any online Linux node exists, an older agent that becomes rail on
  the roll included.
- **Third-party public images** may fall back to their registry only under
  `NOO_IMAGE_REGISTRY_FALLBACK=public` (a [node-local declaration](#the-nodes-own-declarations); the default). Set it to
  `off` for a node that must never reach an internet registry. Every
  fallback is logged and shows on `noo cluster verify` as source
  `registry`.

The agent has exactly one registry pull (`ImagePull`, in the fallback and
the legacy mode) and no `ImageCreate`; a guard test keeps it that way.

## Foreign CLIs run in a jail

A foreign harness kind (`claude-code`, `copilot`, `codex`) runs a vendor
CLI whose file tools act at the model's direction, so at the direction of
whoever wrote the task. **Foreign CLIs run in a Landlock jail, and never
without one.** The harness (`noo-gateway harness`) builds a Landlock
ruleset before it starts the CLI, and the CLI's process applies it
(`PR_SET_NO_NEW_PRIVS`, then `landlock_restrict_self`) between `fork` and
`exec`. The ruleset handles every filesystem right the kernel's Landlock
ABI knows, so anything not granted below is denied:

| Access | Paths |
|---|---|
| read + execute | `/usr`, `/lib`, `/lib64`, `/lib32`, `/bin`, `/sbin`, `/opt/noo/vendor`, and the directory the CLI's executable resolves to |
| read | `/proc`; the directories `/etc/ssl/certs`, `/etc/ca-certificates`, `/etc/ld.so.conf.d` |
| read (one file each) | `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf`, `/etc/passwd`, `/etc/group`, `/etc/localtime`, `/etc/ld.so.cache`, `/etc/ld.so.conf`, `/etc/host.conf`, `/etc/gai.conf`, the cluster CA file (`NOO_TLS_CA`, the file and never its directory), and the run's MCP config file |
| read + write + ioctl | `/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/random` (not `/dev/tty`) |
| everything | the task's working directory, its HOME and its TMPDIR |

Paths that do not exist on the node are left out. Nothing else is
reachable: not `/etc/noo/pki/nodes`, `/etc/noo-*.env`,
`/etc/noo/harness-secrets`, the data root, `/run`, the docker socket,
`/home` or `/root`. The jail refuses to start if any granted path is, or
contains, one of those.

- **Other processes.** `/proc` is readable because runtimes read
  `/proc/self`. Landlock also scopes ptrace: a jailed process cannot pass a
  ptrace read check against a process outside its own Landlock domain, and
  `/proc/<pid>/environ`, `mem` and `fd/` are gated on that check. So the
  CLI cannot read the harness's environment, which holds the node's bus
  password and agent bearer, and it cannot read another task's CLI either.
  The harness also makes itself non-dumpable when it starts, so no other
  process of its user can read its `/proc` files, jailed or not.
- **Network is not restricted.** The CLI must reach the loopback
  translator, whose port is chosen per run, and the gateway's user door.
- **Fail closed.** A kernel without Landlock (ABI v1 is the floor), with
  Landlock disabled at boot, or with a seccomp filter that hides its
  syscalls cannot run a foreign kind. Each task is checkpointed with the note
  `harness jail unavailable: <why>; foreign CLIs never run unjailed`, and the
  harness logs `harness_jail_refused`. At startup the harness logs
  `harness jail: landlock ABI <n>`, or the refusal, once, so
  `noo cluster logs <node> harness` shows it before any task runs.
- **The unit.** `noo-harness.service` runs as user and group `noo-harness`,
  in no other group. Its TLS material is its own copy of the node's
  certificate and key, `/etc/noo/pki/harness/node.{crt,key}`
  (`root:noo-harness`, 0640, installed by the applier from the same bundle
  files as the agent's pair), plus the cluster CA. It reads all three as
  systemd credentials: `LoadCredential=` lines in the unit have systemd,
  as root, copy them at start into the service's own credentials directory
  (`/run/credentials/noo-harness.service`), and `/etc/noo-harness.env`
  points `NOO_TLS_CA/CERT/KEY` there. The harness needs no access to
  `/etc/noo/pki`, which stays 0750 `root:noo-agent`. A file systemd cannot
  load fails the start, naming the unit. The applier restarts the harness
  when the CA or its pair changes. `LoadCredential=` needs systemd 247 or
  newer. On an older systemd the applier refuses the new unit
  (`REFUSED harness-unit`), keeps the installed one, points the env's
  `NOO_TLS_*` back at `/etc/noo/pki`, applies the rest of the bundle, and
  `noo cluster verify` shows a `harness systemd` warning naming the node.
  The agent's pair, env file and secret
  files are `InaccessiblePaths=` for it. So even a CLI that escaped the jail runs
  with a uid and gid that cannot read the agent's key material.
- **macOS.** The CLI runs under `/usr/bin/sandbox-exec` with a profile that
  denies the whole of `~/noomesh` (pki, birth key, env files, secrets) and
  the data root, names `~/noomesh/pki`, `~/noomesh/secrets`,
  `~/noomesh/harness-secrets` and both env files in a deny of their own,
  then re-allows the CLI's own `~/noomesh/vendor` and `~/noomesh/bin`, the
  CA file, and the task's directories. On a Mac the harness runs as the
  operator's own user, so the profile first denies that user's whole real
  home (`~/.ssh`, `~/Documents`, keychains), re-allowing under it only
  those same paths and a `stat` of `~` and `~/noomesh`; the self-test
  plants a file in the real home and proves it unreadable. No
  `sandbox-exec` means a refusal, the same as on Linux.
- **Other processes on a Mac.** macOS has no Landlock, and the harness and
  the agent run as the same user as the CLI, so a plain process could read
  their arguments and environment with `sysctl(KERN_PROCARGS2)` (what
  `ps -E` uses) and their details with `proc_pidinfo`. The profile closes
  both: `(deny process-info*)` then `(allow process-info* (target self))`,
  and `(deny sysctl-read (sysctl-name "kern.procargs2") (sysctl-name
  "kern.procargs"))`. Apple does not document the profile language; these
  forms are the ones Apple's own WebKit WebContent profile and Chromium's
  profiles use, and the self-test below checks the result on each node.
- **Secrets are files, never environment, on both systems.** A secret the
  agent or the harness reads arrives as a `NAME_FILE` pointer, never as a
  value in its environment: on Linux the applier rewrites
  `/etc/noo-node-agent.env` and `/etc/noo-harness.env` (systemd
  `EnvironmentFile=`), and on a Mac `noo node fetch` rewrites
  `~/noomesh/agent.env` and `~/noomesh/harness.env` (sourced by
  `run-agent.sh` and `run-harness.sh`). The keys are
  `NOO_NODE_AGENT_TOKEN`, `NOO_CLUSTER_SECRET` and `NATS_NODE_PASSWORD`.
  Each value goes to its own 0600 file: `~/noomesh/secrets/` for the agent
  and `~/noomesh/harness-secrets/` for the harness on a Mac,
  `/etc/noo/agent-secrets/` and `/etc/noo/harness-secrets/` on Linux. The
  rewrite runs after every write to the env file, and only when the
  installed binary carries the marker that says it reads files (an older
  binary gets plain values back, so it never boots pointed at a file it
  cannot read). So even a process that could read the agent's environment
  would find only paths, and the jail denies those paths.
- **The self-test.** A jail that is wrong on some node's kernel or OS
  release must not be trusted on faith. When a harness for a foreign kind
  starts (after it makes itself non-dumpable, before it takes any task or
  turn), it proves the jail on this node. It creates a scratch workspace
  under its task directory root (`NOO_HARNESS_WORKDIR`), plants a secret
  file outside it (Linux: a fresh directory beside it that is not on the
  allow-list; macOS: under `~/noomesh/secrets`), and starts an
  ordinary unjailed process of its own user with a unique canary in its
  environment. Then it runs `/bin/sh` through the same jail a CLI gets.
  The shell must be able to read and write its workspace. It must NOT be
  able to read the planted secret, the canary process's environment, the
  harness's own environment (`/proc/<pid>/environ` on Linux, `ps -E` on
  macOS), or the node's real secrets where they exist (`/etc/noo/pki`
  including the harness's own key pair, the secret directories and the env
  files on Linux; `~/noomesh/pki`, both secret directories and both env
  files on a Mac). Each must-fail check is judged on what the shell
  printed: the canary or secret text must be absent, so a nonzero exit is
  not enough. If the same read also fails OUTSIDE the jail, the check
  proves nothing, and the result lists it as unproved instead of passed.
  On success the harness logs `harness jail self-test: ok (<os>,
  <mechanism>)`, with what was proved and how long it took (well under a
  second on a Linux node). On failure it logs
  `harness_jail_selftest_failed: <what leaked>` and refuses every foreign
  task and turn for the life of the process, with the same checkpoint note
  as a missing jail. The verdict is kept until the harness restarts and
  runs the test again. It is visible in the harness's log only: the
  agent's heartbeat reports the harness service's state, not this verdict.

### The harness unit is held off the internet

This holds on Linux with systemd and `harness-egress=enforced` only. A Mac
(launchd) has no egress hold: its harness runs with nothing holding it off
the internet. A failed pre-check or an old systemd also leaves the harness
unrestricted (the tag below says so). Where it is held, the harness reaches
loopback and the controller's own addresses, nothing else. Containers it
starts through Docker (the jail) are outside this hold: the jail's own
network policy is their isolation.

The Landlock jail limits files. On Linux the network is limited by the node's applier
(`scripts/noo-apply.sh`), as root, on every apply that carries the harness
unit or its env. It renders `/etc/noo/harness-net/` (a `resolv.conf` that
names only 192.0.2.53, a TEST-NET-1 address that is never allowed, so a name
lookup fails at once with no packet sent; an `nsswitch.conf` that is the
host's with `hosts: files`, so no lookup asks DNS; and a `hosts` file that holds only the names
the harness needs, the hosts of `NOO_GATEWAY_URL` and `NATS_URL`, resolved
by the applier) and the drop-in
`noo-harness.service.d/50-noomesh-egress.conf`. The drop-in sets
`IPAddressDeny=0.0.0.0/0 ::/0` (every address; written as prefixes because
`systemd-run -p`, which the pre-check uses, rejects `any` and `localhost`) and allows exactly `127.0.0.1/32` and `::1/128`
plus each address of the controller names in the hosts file (and a literal
controller IP) as one `/32` or `/128`: no range, so no other host on the LAN
or the tailnet is reachable. The harness needs nothing more: its model
endpoint is this node's agent on loopback, and it resolves no name at run
time. The drop-in sets `NOO_HARNESS_EGRESS_HOLD=1`, binds the three files for
the unit and its CLIs (where the host's resolver file lives in a directory
of its own, such as systemd-resolved's, the held copy is bound over that
directory, so a host rewrite of the file does not reach the unit), and hides
the host's resolver sockets. The allowed addresses are also written to
`/etc/noo/harness-net/allow`. The files are rewritten only when
their content changes; a change reloads systemd and restarts the harness the
applier's usual way. A name that does not resolve is left out of the hosts
file and is never looked up through a real resolver: the harness then fails
to connect to it, which is loud. The applier also runs a probe (a transient
unit denying every address but 127.0.0.1 and ::1 that connects to 127.0.0.2:9, which nothing listens on: unrestricted, the kernel refuses at once; held, the SYN is dropped, seen as EPERM or a timeout, and no packet ever leaves the host) and adds a tag
to the `applied:` line: `harness-egress=enforced` when the canary is
dropped, `harness-egress=UNENFORCED:<reason>` when it is refused or connects, or for anything
else (including no `systemd-run`), and `harness-egress=UNRESOLVED:<name>` per
unresolved name. The probe never refuses the harness unit; the node agent
reports the state and refuses the kinds that need enforcement. A teardown
removes the drop-in and the directory.

The harness checks its hold from inside its own unit at start and again
every minute: no internet name resolves, the loopback canary is dropped, no
allowed address answers DNS, its private `resolv.conf` is still in place,
and the gateway answers. Under an installed hold, a check that does not hold
stops the harness taking new work (the gateway runs a turn itself; a task
waits for this node) until a later check holds again.

Before it installs the hold, the applier runs a pre-check under the hold's own
settings: every controller name must resolve from the rendered `hosts` file,
and every controller port must answer. A controller URL that is a literal IPv4
address is connected to without a lookup and allowed as itself. If the
pre-check fails, nothing is installed and the tag says why (the apply output
names the address that did not answer and the allowed list):
- `UNENFORCED:selfcheck-<host>-<port>`: this node cannot reach that controller
  address under the hold;
- `UNENFORCED:selfcheck-unavailable`: no `systemd-run` on this host.

`noo cluster verify`'s `harness egress` row reads the harness's latest check
(no row where no harness runs):
- **OK:** the unit is held and the harness's own check confirms it, with how
  long ago it ran.
- **FAIL:** not held (codex placements are refused there); or held but the
  gateway does not answer from inside the hold, which a re-apply fixes.
- **WARN:** unknown (including a check more than three minutes old); the
  harness's private `resolv.conf` replaced (still held, a restart restores
  it); or the node runs another runtime (launchd).
- **The remedy:** `noo cluster provision <node>`. Its apply report carries the
  tag above.

## The helper image

Every host operation the agent performs — create the models dir, chown it,
test whether a weight file is present, copy weights out of the controller's
store — runs in a short-lived container built from **one** image: the agent's
own. On a released node that resolves to
`$NOO_IMAGE_PREFIX/node-agent:$NOO_IMAGE_TAG` (the pair `noo cluster
provision` writes into `/etc/noo-node-agent.env`); `NOO_HELPER_IMAGE`
overrides it.

**A host-process node does not start with that image.** The agent is
installed as a *binary*; nothing ever asked Docker for the image whose name
that binary derives, and the registry is private, so the daemon cannot fetch
it either — the node holds no registry credential, by design.

So the node fetches it **over the artifact rail**: the controller's exported
tar, digest-verified, pulled by the node as its own identity — the same path
backend images arrive on, and the same one that carries model weights. No
registry, no credential, no controller-side push. The fetch happens lazily,
on the first host operation that needs it, so a node that never runs one
never transfers the bytes.

When the rail cannot supply it, that is a **refusal**, not a fallback. It
reaches the controller on the heartbeat with the exact command to fix it:

```
noo cluster sync-images <node> -i <the ref> --no-restart
```

A release-pinned image is staged by its lock digest (`noo cluster sync-images --stage-only --lock`), also when named with `-i`; `-i` is for images the release does not carry.

The `-i` matters. A bare `noo cluster sync-images <node>` ships the
*unprefixed local build* names, so on a released node it reports success
having shipped nothing the node will ever look for. (`default_sync_images`
now derives the release ref from the controller's own
`NOO_IMAGE_PREFIX`/`NOO_IMAGE_TAG`, which closes that skew — but a
controller whose env names no release pair still needs the explicit `-i`.)

**Why the agent image, and not a small dedicated one.** The helper needs a
shell (`mkdir`, `chown`, `test`) *and* the agent binary, because the preseed
steps are the agent's own `-preseed` / `-preseed-file` subcommands — the
digest-verifying fetch has to be the same code as the agent that asked for
it. The released agent image already **is** "Alpine plus that binary"
(~17 MB locally, ~5 MB as an exported tar), so a dedicated helper would be
the same picture minus a couple of megabytes, at the cost of a second
artifact to build, publish, export and keep in lockstep with the binary
whose subcommand it runs. A version skew there would be silent and would
corrupt weights. One image, one version, no skew.

**Why provision does not ship the image to the node.** It does not need to:
the node fetches it on demand, so shipping ~5 MB into every provision bundle
would pay for bytes most nodes already have and the rest can get when they
first need them. What provision *must* guarantee is the other end — that the
controller has **exported a tar** for the node's release ref, which is what
the `default_sync_images` fix above is for. The failure was never "the node
could not receive it"; it was "nobody offered it".

## Rehearsing the container egress filter (plan only)

`noo-hostd egress-filter plan [--observe 30m] [--json]` is the read-only half of
a host egress filter that would keep noomesh containers off the internet
except the few that do work you ask for (`noo-gateway`, `noo-worker`,
`noo-worker-extra`, `noo-trellion`, `noo-browser`). It installs nothing. It
measures this node's own noomesh Docker networks and firewall, then prints the
exact rules a later step would add: one chain `NOO-EGRESS` (RETURN for the
egress-class containers, RETURN for private and local destinations, DROP per
noomesh subnet, never an ACCEPT) and one `DOCKER-USER` jump added only when
absent, or the `inet noomesh` nftables equivalent when Docker uses nftables.
It says "not applicable" on Docker Desktop, rootless Docker, and a node with
no noomesh containers, and "could not measure" where a tool is missing or
needs root, rather than reading an unmeasured thing as nothing to do.

With `--observe` (root and conntrack-tools) it watches the connection tracker
and lists every flow from a noomesh subnet to a non-private address as
"would pass (egress class)", "WOULD DROP" or "WOULD DROP (unattributed)", with
bytes each way. Its one host change is `net.netfilter.nf_conntrack_acct`, set
to 1 for the run and restored when it ends (Ctrl-C, error or panic; a
SIGKILL cannot be caught, so read the value back if you kill it that hard).
Every command it runs goes through an allow-list that refuses any firewall or
Docker write before it executes. It does no name lookups; use
`docs/security/egress-capture.sh` for hostnames.

## The agent's unit: it writes only where it must

On a node whose bundle carries an agent-env, the root applier adds
`/etc/systemd/system/noo-node-agent.service.d/50-noomesh-protect.conf`:
`ProtectSystem=strict`, `PrivateTmp=yes`, `ProtectHome=read-only`, and one
`ReadWritePaths=` per path the agent writes: its state dir
(`/var/lib/noo-node-agent`), the node's declared data roots (`NOO_DATA_ROOT`,
`MODELS_DIR`, `HF_CACHE_DIR`, `OLLAMA_DATA_DIR`, `NOO_SKILLS_HOST_DIR`, each
`NOO_HOST_ROOTS` entry) and Docker's container logs. The rest of the host is
read-only to the agent process.

The paths come from the agent-env, so each is checked before it is written
into the unit: absolute and normalised, from a narrow character set (no
whitespace, `%`, quotes or backslash), and never `/`, a system tree (`/etc`,
`/usr`, `/boot`, `/root`, `/var/lib/docker`, …) or a parent of one, checked
again after symlinks are resolved. One bad value leaves the installed drop-in
as it was and the applier's line says `agent-protect=REFUSED:<KEY>`.

`noo cluster verify` shows the hold as the `agent protect` row, from each
node's last apply: OK names every held node and how many paths it leaves
writable; a refusal is a FAIL naming the node and the setting, with the
`noo cluster set-config` that fixes it. Any other node with no hold report is
a WARN naming it: a fresh controller's own agent is installed by `noo onboard`
outside the applier and is not held until its first rail apply
(`noo cluster provision <self> --wait`). A Mac (no systemd) owes no hold and
is not listed; a Mac-only fleet has no row.

## Root code comes from a release

The fleet signing key (`signing.key` on the controller) decides what a node
*applies*: certs, env, units, which backends to run. Since applier generation
2 (noomesh 0.6.27) it no longer decides what **root code** a node runs. A
node installs a root-run file only if its sha256 is in a list the **release
key** signed. That key's seed is held by the release maintainers (the
release pipeline's secret store and their own build machine), never by a
controller. So through the rail, meaning any bundle a controller stages,
whoever holds `signing.key` or the controller's operator account can install
only root code that a published release or rc ships.

Two root installs do not go through the rail and are not covered by this
check. Both need the operator at the machine:
- **The self node's first install inside `noo onboard`.** It installs
  `noo-hostd` with sudo on the controller itself, checked against the CLI's
  own signed manifest rather than the applier's release check. It also
  reuses a `/usr/local/bin/noo-hostd` that is already there.
- **Vendor CLIs** (below).

| Root-run kind | Must be listed in | Under |
|---|---|---|
| `applier` (`noo-apply`) | the CLI release's `sha256sums.txt` | `noo-apply.sh` |
| `fetcher` (`noo-fetch`) | the same | `noo-fetch.sh` |
| `hostd-binary` | the same | `noo-hostd-<target>` |
| `harness-binary` | the same | `noo-gateway-<target>` |
| `agent-binary` (Linux) | the stack's `stack-<tag>.lock` | `# node-agent-sha256 linux/<arch> <sha256>` |
| Mac `cli-binary`, `hostd-binary`, `agent-binary`, `harness-binary` | the CLI release's `sha256sums.txt` | `noo-*-apple-darwin` |
| Mac `agent-plist`, `harness-plist` | this release's own template for this node's user (never root) | — |
| `netns-unit` (the controller's self node) | nothing: it carries only `user=` and `root=`; the applier renders `noo-netns-restore.service` from its own template, never with `User=root` | — |

- **The netns restore unit needs no sudo on a roll.** When `noo upgrade`
  finds `noo-netns-restore.service` missing or stale on a controller, it stages
  the `netns-unit` kind to the self node. That node's applier checks the two
  values (the owner is a real account other than root and owns the install
  and its `scripts/noo-netns-restore.sh`), renders the unit, and installs and
  enables it. A bad value refuses the kind and leaves the unit as it was. If
  the self node's applier is older than the kind, nothing runs and
  `noo cluster verify` names the roll that fixes it. A controller with no self
  node, or a root install, keeps one stated sudo: run at a terminal or as
  root, never unattended.
- **The lists ride in the bundle.** `noo cluster provision` attaches
  `sha256sums.txt` and its signature, the version text it names, and (with a
  Linux agent) the stack lock and its signature. It checks them first with the
  node's own rule, so it never stages a bundle the node would refuse.
- **One step back, no further.** A node records the last two finals it
  applied (`/etc/noo/release-floor`, root-owned; on a Mac under
  `/Library/Application Support/noomesh/pki/`). It accepts the current final
  and the previous one, and an rc of the current or a later release, nothing
  older. So an old release cannot be replayed, and a node will take one
  step back. The controller-side command that stages a step back is not in
  0.6.27: the node accepts it, the CLI cannot yet send it.
- **Each release vouches for the one before.** The release job adds the
  previous final's own root-run payloads to this release's lists, by digest
  from that final's signed lists: `<sha>  <asset>@v<prev>` in
  `sha256sums.txt`, `# node-agent-sha256@v<prev> linux/<arch> <sha>` in the
  lock. A payload matched only by such a row is judged as release `<prev>`
  (one back accepted, two back refused) and does not move the record. A list
  names one such release, a final older than its own. No row ever installs a
  generation-1 applier.
- **A node ahead of its controller says so.** A staged release older than the
  record allows is refused as "this node is ahead of its controller", naming
  the release to roll the controller to (`noo upgrade --stack`). The
  controller reads each node's reported record and refuses to stage such a
  bundle first; `noo cluster verify`'s `release check` row FAILs for a node
  whose last bundle was refused, since it refuses every bundle until fixed.
- **No dev path.** A build that is not a published release or rc has no
  signed list. The node refuses its root code with exit 75 and one line
  naming the kind, its sha256 and the remedy: roll to a published release or
  rc.
- **A re-key does not open a door.** The release keys are compiled into the
  applier itself, which is root code and listed like the rest. Nothing a
  bundle installs (`signing.pub`, `ca.crt`) feeds the check, and a bundle
  that carries `signing-pub` is checked like any other.
- **What stays on the signing key alone:** config (agent env and image
  choice, certs, fleet secrets, teardown), the user's own `~/.local/bin/noo`
  on Linux (not root), and **vendor CLIs**. A vendor CLI (Claude Code,
  Copilot CLI, Codex) is third-party. It installs root-owned under
  `/usr/local/bin` with only the sha256 this controller pinned
  (`config/harness-kinds.json`) behind it: self-attested by the bundle.
- **See it:** `noo cluster verify --controller`, rows `release check`
  (which nodes enforce it and the floor each holds; a refusal FAILs it) and
  `vendor CLIs` (which nodes carry a self-attested CLI).

The first roll to 0.6.27 installs the checking applier on the signing key
alone, because the applier already on the node predates the check. That
first, applier-only bundle carries the release-signed list. An older applier
replaces itself before it checks kinds, so the list never trips its
unknown-kind refusal, and the new applier verifies the list like any other.
If the controller has no verified list (a CLI that is not a published
release or rc), it warns and stages the applier alone, which a checking
applier refuses. An applier-only bundle without a list whose one payload is
the installed applier itself is a clean no-op: `applier-only bundle: this
applier is already installed`. The full bundle, with its lists, follows.
From then on the generation floor refuses any applier older than
generation 2.

### For agents

- Never stage root code that is not in the release's signed list. If
  `noo cluster provision` stops with `release_check`, the CLI or stack on the
  controller is not a published release or rc: roll it (`noo upgrade --all`).
  There is no opt-in, dev key or environment switch, and none may be added.
- A node's exit 75 in `apply_rc`, or a `release check` FAIL, names the kind
  and sha256: compare it with the release's `sha256sums.txt` or
  `stack-<tag>.lock`.
- A node steps back one final at most. Two finals back is refused by design:
  the remedy is a newer release or rc that carries the fix, never editing the
  floor file.
- `NOO_APPLY_RELEASE_PUBKEYS_HEX` and `NOO_APPLY_RELEASE_FLOOR` are test seams,
  read only in `NOO_APPLY_VERIFY_ONLY=1` mode, which installs nothing.
- A Linux node verifies the Ed25519 signature with OpenSSL 3 (`pkeyutl
  -rawin`), else with a standard-library Ed25519 check in python3 that is
  part of the applier (so the applier's release row covers it). With
  neither, it refuses root code: "needs OpenSSL 3 or python3".
- `noo cluster upgrade-hostd` ships the release's own hostd asset with the
  release's signed list; there is no checkout build.

## The node's own declarations

A node limits what the controller may make it do. Those limits are the
node's own declarations, made ON the node, in `/etc/noo-node-agent.local.env`
(Linux and Mac alike), a file only the node's operator writes and that no
apply or roll ever touches. It is root's file: owned by root, mode `644`, in
a root-owned directory. The agent, which runs as its own unprivileged user,
can read it but never write it, so a compromised agent can never grant itself
a capability: a declaration the agent could write for itself would not bound
it. It holds no secrets.

```sh
# Linux
sudo install -m 644 -o root -g root /dev/null /etc/noo-node-agent.local.env
echo 'NOO_ALLOW_OLLAMA_REGISTRY_PULL=1' | sudo tee -a /etc/noo-node-agent.local.env
sudo systemctl restart noo-node-agent
# Mac
sudo install -m 644 -o root -g wheel /dev/null /etc/noo-node-agent.local.env
echo 'NOO_ALLOW_OLLAMA_REGISTRY_PULL=1' | sudo tee -a /etc/noo-node-agent.local.env
sudo launchctl kickstart -k system/net.noomesh.node-agent
```

The controller-rendered agent env (`/etc/noo-node-agent.env`, the Mac's
`agent.env`) is replaced whole on every apply, so a line added there by hand
is gone at the next roll. Declarations go in the local file instead.

The agent reads the file itself at start (it is data, never run by a shell)
and takes only these keys, by name:

- **trust declarations:** `NOO_BACKEND_CAP_ADD`, `NOO_CONTAINER_IMAGE_ALLOW`,
  `NOO_CONTAINER_RUN_USER`, `NOO_SKILL_RUN_USER`, `NOO_SKILL_BIND_ROOTS`,
  `NOO_MCP_SECRETS_FILE`, `NOO_ALLOW_OLLAMA_REGISTRY_PULL`,
  `NOO_IMAGE_REGISTRY_FALLBACK`;
- **tuning:** `NOO_GPU_YIELD`, `NOO_GPU_YIELD_FOREIGN_MB`,
  `NOO_GPU_YIELD_AFTER_S`, `NOO_GPU_RESUME_AFTER_S`, `NOO_GPU_TIMEOUT_GRACE_S`,
  `NOO_LOG_SHIP`, `NOO_LOG_SHIP_UNITS`, `NOO_AGENT_TUNNEL`,
  `NOO_OLLAMA_VERIFY_EVERY_S` (how often a served Ollama model is re-verified,
  in whole seconds from 30 to 3600; unset, 600; see
  [Ollama models are verified against the controller](#ollama-models-are-verified-against-the-controller)).

Any other name in the file is ignored and named: the file can never set a
controller-owned value such as the cluster secret or the bind address.

Each value is held to its own narrow rule, whatever its source:

- capabilities only from the agent's allow-list; an image allow-list of
  repositories or namespace prefixes (a whole registry is refused); run users
  `uid[:gid]` and never root; bind roots absolute, normalised and outside the
  system trees; `0`/`1`, `on`/`off` and whole numbers where those are meant;
- a value with a quote, backslash, `$`, backtick, `%` or space is refused.

**Fail closed:**

- a refused trust declaration is NOT in effect (a refused registry fallback is
  `off`);
- a refused tuning value leaves the agent's default.

A file that is not a regular file, is group- or world-writable, is not owned
by root, sits in a directory that is not root's alone (checked where the path
really leads: macOS's `/etc` is `/private/etc`), or that the agent cannot read
is refused whole, named in the row, and nothing in it is applied.

A node-local key that still arrives through the agent's environment (a
systemd drop-in) keeps working, held to the same rules; the local file wins
when both set a key. `noo cluster verify`'s `node-local` row:

- lists each node's declarations and where each came from;
- WARNs on a refused one, on a refused file, and on a trust declaration read
  from the environment (move it into the local file).

## What is still root

`noo-hostd` is root on a worker node (on the controller it runs as the operator's user), and deliberately so: it has no listener, it
reads a file spool, and it runs a fixed list of operations. Host filesystem
work the agent needs (creating and chowning the models dir) runs through a
short-lived helper container rather than through the agent itself, with the
path validated against the declared roots and every externally-supplied value
passed as a shell **argument**, never interpolated into a command line.

`noo-hostd` takes a request only from the install's own writers, judged by the
owner of the open file: on a node the spool directory's owner, the `noo-agent`
account and root; on the controller the spool directory's owner, the gateway
(uid 65532), root and the account `noo-hostd` runs as. The file must be a
regular file with one name, not writable by every account, and a file that holds
one of `noo-hostd`'s own results is no request. On the controller
`restart` and `rebuild` act only on a container of the install's compose project
or one the node agent started: the name is looked up in Docker's list of those,
and another name runs nothing.

The node agent is not a privileged container, and on a prepared node it is not
root: on Linux it is a
systemd host process running as `noo-agent` with `NoNewPrivileges=true` and
membership of the `docker` group (on a Mac it runs as the enrolling user, with no
`docker` group; with no `noo-agent` account the unit runs as root). The docker socket is the agent's real
privilege, and it is why every bound on this page exists.
