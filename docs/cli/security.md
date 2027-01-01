# Security

Covers: users, secrets, PKI, scanning and CA trust (`security`), and per-user CLI credentials (`auth`).

Does not cover: exec-approval decisions (`noo approval`, under Agents & channels) or the posture flags' runtime effects, which live with the subsystem they gate.

## Disambiguation

- `noo auth` is **your** credential for this CLI (login, status, logout). `noo security user` is the **accounts** an operator administers.
- **Scopes** (`--scope read|write|admin|peer|ingest|graph`, set at `user create`/`set-scopes`) decide what a login may *do*. `read`, `write` and `admin` map to the roles User / Operator / Admin; `ingest` and `graph` are additive capabilities for a User that open exactly one thing each (document upload; the six graph query routes, see [below](#graph-scope)) and change nothing else; **KB roles** (`grant-role --role team:ops`) decide which *documents* a user can see. Different axes, different verbs.
- A **service key** (`service-key issue <consumer>`) is minted by an operator for an external system with explicit scopes and a rate cap; **your own MCP key** (`service-key self`) is bound to your account and carries your scopes — nothing more. Neither is a JWT.
- `pki rotate-all` re-issues expiring **leaf** certs and delivers them; `pki rotate-ca` replaces the **CA** with a cross-signed transition; `pki push-nodes` re-issues every registered node's cert and stages it on the pull rail in one pass, for a fleet that missed a delivery. `pki rotate` only writes local files; `issue-node` issues a cert and delivers it, waiting for the node to confirm it applied (`--mint-only` skips delivery).
- Certificates of services the stack no longer runs (the TEI engine, removed in 0.6.30: `services/tei*/` and `nodes/<node>/services/tei*/`) are never rotated and are left out of verify's `cert expiry` row. `pki status` lists them under "retired (safe to remove)"; `noo security pki prune-retired` lists the exact files, and `--yes` removes them. Nothing removes them unasked.
- `secrets audit` reports; `secrets resync` makes a Postgres role match the value already in the store; `secrets rotate` mints a **new** value and applies it. Fleet-wide secrets are pushed with `noo cluster push-secrets` (Fleet), never rotated here.
- **Posture** gates (`posture set`) are a short allow-list of security switches stored in the database and applied at gateway boot; everything else is `noo config` (Stack & data).

## Recipes

### Log in

```sh
noo auth login alice
noo auth status
```

`login` posts your password to `/auth/token` with no other credential
attached, stores an access + refresh pair in
`~/.config/mesh/credentials.json` (mode 0600) and prints `logged in as
alice on <controller>` with your scopes. A wrong password exits 4 (an
operator can reset it with `noo security user set-password alice`).
`status` shows which credential the CLI would use — flag, env, or stored
file (there is no shared-secret credential) — and whether the gateway
accepts it. It also prints
the gateway URL with the rung that produced it, the **TLS trust anchor**
(enrolled controller / `$NOO_TLS_CA` / the cluster CA at
`$NOO_PKI_DIR/ca.crt` or `/etc/noo/pki/ca.crt` / the platform verifier), the
config root and how it was chosen, and a line for any config file whose
transport keys were ignored because it lives in a checkout this box is not
installed from. There is no unverified-TLS fallback: an unusable anchor, or a
non-loopback `http://` gateway, exits 3 (`tls_untrusted`) instead. `logout`
revokes the refresh token server-side, deletes the file, and ends the
access token it was holding: the gateway keeps a per-account "not before"
time (kept in milliseconds, so a token minted in the same second as the
logout is ordered against it correctly: one minted before is refused, a
re-login's token minted after is accepted) and the account's open dashboard sockets close.
The floor is kept for one access-token lifetime in three places, read in
this order: Redis (shared by every gateway instance), the gateway's memory,
and Postgres (`noo_session_floors`, the durable copy, loaded at boot). A
Redis outage or a restart therefore no longer forgets an account change; with
neither Redis nor Postgres readable the gateway applies the floors it holds in
memory and logs a warning rather than refusing every request.
Scripts pass `--token` or `NOO_TOKEN`; the resolution order is in
[README.md#contracts](README.md#contracts).

### Reset the admin password

```sh
noo security admin-password reset
```

Run on the controller. It writes the account through the database, so it
works with the gateway down and needs no login. The same transaction ends the
account's sessions: every refresh token is revoked and the durable
"not before" floor (`noo_session_floors`) is raised, so a running gateway
refuses the old access tokens within about five seconds (its Postgres
re-read interval) and a stopped one honours the floor at its next start. The
floor is stored in milliseconds (`floor_ms`). The
reset does not call the gateway, deliberately: it must work when the gateway
cannot be reached or the password is lost.

The account is a super admin afterwards. Nobody else's flag changes: if no
enabled admin was named a super admin before, every admin counted as one, and
now only this account does.

### Super admins

```sh
noo security user super-admin <username> on --reason "<why>"
```

A super admin is an enabled admin with the super-admin flag. Only a super
admin names or removes one, with a reason and their own password; wrong
passwords count toward the login lockout.

- A super admin is managed only by a super admin: an admin without the flag
  cannot change the account, change the service keys bound to it, exchange a
  key for a token of it, change its token allowance, approve a proposal about
  it, or revoke its operator certificates.
- The last super admin stays: it cannot be unflagged, disabled, demoted or
  erased. Name another one first.
- The first admin of a new install is a super admin. An admin made later is
  not, until one is named.
- While nobody is named, every enabled admin counts as a super admin.

`noo cluster verify --controller` counts them on its `super admins` row. Once
you have a second admin, name two, each a person's own account. If no super
admin can sign in, reset the admin password on the controller.

### Verify the audit log

```sh
noo security audit verify
```

Recomputes every row's hash, checks the hash chain for deleted or reordered
rows, and compares the chain head with the **exported head**. Every 15
minutes the gateway appends `{seq, chain_hash, time, mac}` (MAC under the
audit key) to `/data/audit-archive/chain-head.jsonl` (opened append-only, mode
0600, on the gateway's data volume, outside Postgres) and publishes it to the
operator event stream (`events.ops.audit.chain_head`). If the database head is
older than an exported head, or the same sequence carries another hash, the
newest rows were truncated or history was rewritten: the verdict is `fail` and
the exit code 1. If there is no export yet, or the file cannot be read, the
head line says `NOT CHECKED` and why; it is never reported as intact. A line
that fails its MAC fails the check and names the line; after a deliberate
audit-key rotation, move the file aside and the export starts a new one.
`chattr +a` on the file makes the kernel enforce append-only. Override the
location with `NOO_AUDIT_HEAD_FILE`.

### Create a user and give them knowledge access

```sh
noo security user create alice --scope read --scope write
noo security team create ops --description "On-call team"
noo security user grant-role alice --role team:ops
noo security user list
noo security user link alice telegram 123456789 --name "Alice"
```

`create` prompts for the password (12 characters minimum, not a common
password, not containing the username; the CLI and the gateway enforce the
same rule on `create` and `set-password`, so `--password-stdin` is checked
too, and existing accounts keep logging in; only a new or changed password
is checked). Your own password also takes the current one: `set-password`
prompts for it, or reads it as the second line of `--password-stdin` (the new
password is the first). A wrong current password exits 4 with the gateway's
sentence and counts toward the login lockout. Another account's needs only
the new one. `create` prints `user 'alice' created with scopes read, write` (`read` alone when `--scope` is omitted: new accounts are read-only, and `read` + `write` is the Operator tier). `team
create` makes the team and its `team:ops` KB role; `grant-role` adds it
(`alice KB roles: team:ops`; everyone already has `user:<name>`,
`company` and `system`). `link` maps a channel identity (a Telegram chat
id, a Google Chat `users/123`, a WhatsApp number) to the account so
messages from that sender run as alice; `links alice` lists them.
`set-scopes` **replaces** the scope set and is admin-only. Scopes are baked
into the JWT, so the change **ends every session of that account
immediately** (its refresh tokens are revoked, open sockets close, and a
token issued before the change is refused): the user logs in again and gets
the new scopes. `disable`, `set-role` and `set-password` do the same, and
`service-key revoke --disable-account` too. Disabling an account (either
way) also stops every task it owns that is still live and cuts a loop in
flight: nothing after its last checkpoint is kept. A disabled account's bound MCP
keys stop within the key cache interval (5 s) and its refresh cookie is
refused. `disable` does not revoke keys that are not bound to the account
(machine keys issued with `service-key issue`); revoke those by name.

<a id="addon-scopes"></a>
**Add-on scopes.** A scope written `<addon>:<word>` (for example
`evolve:read_items`) is accepted by `set-scopes`, `create` and
`service-key issue --scopes` only when a loaded add-on's route manifest declares
it on some route. Anything else is refused with the list of scopes the loaded
add-ons do declare (or a note that none is loaded, e.g. the add-on is off), so
a typo never reads as a permission. The check is made by the gateway, not the
CLI, and applies to a proposal that carries scopes too. An add-on scope opens
that add-on's `GET` route for an account that holds `read` plus the scope, and
nothing else; it never opens a write. Granting one is admin-only like any scope
change and ends the account's sessions, so it applies at the next login:
`noo security user set-scopes alice --scope read --scope evolve:read_items`
(the set is replaced). `noo security user list` shows them with the rest of the
scopes. A service key carrying one (with `addon`, so it can exchange) gets a
token that also holds `read`, which the route needs.

<a id="graph-scope"></a>
**The `graph` scope.** A plain `read` account is refused every
`POST /api/v1/graph/*` (the intended boundary). An account that
holds `read` **and** `graph` may call exactly six of them: `classify-intent`,
`explain-path`, `navigate`, `search-clusters`, `semantic-search` and `traverse`
(the `noo_graph_*` tools on the user MCP door, and `graph.navigate` /
`graph.traverse` through `POST /api/v1/ops`). Nothing else opens: `recluster`,
`entity-cleanup`, `extract-relations` and the prune routes stay Operator or
Admin. Every result is cut to the documents that account may read, and the
evidence behind an edge (snippet, page, page number, any reinforced edge) is
withheld, so a relationship is shown only when a single readable document
supports it. Grant it per account: `noo security user set-scopes alice --scope read --scope graph`
(the set is replaced, so list `read` too; the user logs in again to pick it up).
It needs the Intelligent tier; without it the routes answer `503`. Roll
`trellion-intel` out before `noomesh`: until it is rolled, a `graph` account
gets `503` rather than unfiltered data. The injected KB context (the graph
facts added to chat answers) is unchanged and still needs `write`. To remove
someone: `disable`, then `erase alice` shows a dry-run of what would be
deleted per store; `erase alice --yes` executes it (`--keep-account`
keeps the row). An erase keeps a copy of what it deleted for 30 days, so a
mistake can be undone, and the gateway then purges that copy automatically;
after 30 days the erase is final. `noo cluster verify --controller` fails the
`erasure archive` row if that purge stops running. An erase removes the
account's request-trace summaries (`noo_request_trace`, its connection logins'
included) but **not the spans in Tempo**: those carry the same account name
(`enduser.id`) and stay until Tempo's own retention drops them
(`NOO_TEMPO_RETENTION`, 30 days by default). Agents can propose accounts (`user proposals`); an
operator decides with `user decide <id> --approve`, which prints the
generated password once.

### Mint a service key with a quota

```sh
noo security service-key issue reranker-bot --scopes chat --scopes embeddings --rpm 60 --note "batch job"
noo security service-key list
noo security service-key set-quota reranker-bot 0        # 0 = uncapped
noo security service-key rotate reranker-bot             # new key; the old one stays live until retired
noo security service-key retire reranker-bot             # once the new key has been used
noo security service-key revoke reranker-bot
```

Some consumer-name prefixes belong to the gateway: `operator:`, `self:`,
`harness:`, `addon-caller:`, `mcp-external:`, `service-key:`, `key:`,
`addon:`, `node:`, `worker:`, `kiosk:`, `peer:`, `heartbeat:` and
`internal:`. `issue` and `rotate` refuse them with `400
consumer_name_reserved`. A stored key that already has such a name keeps
working; `list` shows it as `reserved name` and `noo cluster verify
--controller` warns on `service key bindings`. Issue its client a key under
another name, then revoke the old one. `svc:<service>` is not reserved.

A consumer name is used exactly as issued: every command takes the stored
name, unchanged. A new name has at most 100 characters, no whitespace at
either end, no control or invisible character, no `/`, only the plain `:` and
no `-` at its start, and is not `self`, `.` or `..`; `issue` and `rotate`
answer `400 consumer_name_invalid` otherwise. A stored key with such a name
keeps working and is managed by its exact stored name; `list` shows it as
`invalid name`, quoted for the shell, and `noo cluster verify --controller`
warns on `service key bindings` (`invalid_name`). Replace it the same way:
issue a new name, then revoke it. No command takes the names `self`, `.`, `..`
or one that begins with `-`: revoke such a key by its id. `list` prints the
command with the id for those and for every name it shows in quotes, and
`--json` carries every key's `id`:

```sh
noo security service-key revoke --id 3f2a9c10-0000-4000-8000-000000000001
```

One name can hold keys bound to different accounts. Issuing under a name,
rotating, retiring, revoking or limiting it takes authority over every one of
those accounts: an Operator manages the accounts strictly below their tier,
plus their own; an Admin manages all.

In the audit log a call through an MCP door has the actor
`key:<consumer>:<account>` (`noo security audit list --event mcp_tool_call
--actor key:reranker-bot:alice`; `--actor` is exact). A token exchange
(`identity_token_issue`) has the actor `key-exchange:<consumer>`.

### An over-long prompt: flag or refuse

When a consumer's prompt on `/v1/chat/completions` or
`/api/external/chat/completions` is longer than the Ollama model's context,
Ollama cuts it. By default (`flag`) the prompt is sent and the cut is said
after: `X-Noo-Context-Truncated: evaluated/sent_estimate/context` and
`usage.noo_truncated` on the answer, `noo_context_truncated_total` in the
metrics. `refuse` answers 413 `context_too_small` before sending instead, and
tries another candidate whose context holds the prompt first.

```sh
noo security service-key set-context-overflow reranker-bot refuse
noo security service-key set-context-overflow reranker-bot flag   # the default
```

A person sets it (the operator CLI or the console); a service key, a token
exchanged from one or an agent's credential gets 403.

Scopes are `chat`, `embeddings`, `rerank`, `classify`, `mcp` (all of them when
`--scopes` is omitted) and `decision`, which a key carries only when you name it
(`--scopes decision`, on `issue` or `rotate`; with `mcp`, `--scopes mcp,decision
--user <account>`, it also opens the `noo_decide` tool on the user MCP door).
Wherever a command takes scopes (`--scopes` on `service-key`, `--scope` on
`user create` and `set-scopes`), a list may be given with commas or by
repeating the flag. The raw key is printed once under
`raw key (shown once, store it now)` — it is the only line `--quiet`
emits — together with the client config (`base_url=https://<controller>:8080/api/external`,
`Authorization: Bearer <key>`); a key with the `mcp` or `mcp:operator` scope
gets its door's address there as well. `list` shows state, rpm, created and
last-used; never the key (`--all` adds revoked keys). `rotate` keeps the
quota and leaves the superseded key working until `retire` deactivates it,
so the consumer can switch over without an outage; `revoke` kills every
key of the consumer at once (`--disable-account` also kills tokens already
issued). For your **own** MCP key, log in and run
`noo security service-key self` (scopes fixed to `mcp`; one unnamed key
per account, re-running rotates it). Give each client its own key with
`self --name laptop` (an account may hold up to 20 active keys, the unnamed
one included); `self-status` lists them and `self-revoke --name laptop`
(or `--all`) revokes one client's key without touching the others. See
[mcp-your-client.md](../channels/mcp-your-client.md).

### Check and rotate certificates

```sh
noo security pki status
noo security pki rotate-all --warn-days 30 --new-days 90
```

`status` lists every cert under the PKI dir with expiry, days left and
`OK` / `EXPIRING SOON` / `EXPIRED`. `rotate-all` re-issues leaves only:
the gateway's, the nodes' and the services'. It never re-issues the CA, an
add-on's own certificates (`addons/`), or a node's **birth certificate**
(`nodes/<node>/birth.crt`), which is not a leaf: it is a self-signed copy of
`/etc/noo/birth.crt` on the controller. The list you confirm is what will be
re-issued; anything else inside the window is on one line, `not rotated by
this command: …` (`not_rotated` in `--json`, where `expiring` is everything
inside the window; `renewed_by` maps an add-on's certificate to the command
that renews it). If the controller's copy differs from
`/etc/noo/birth.crt`, `rotate-all` sets it back to that file, and removes the
`birth.key` beside it when that key belongs to the CA-issued certificate
being replaced; this needs no confirmation of its own, and runs without any
when there is nothing to rotate. It prints what it changed; `--json` has
`birth_cert_restored`, `birth_key_removed` and, only when the copy could not
be set, `birth_cert_error`. To put every one of the mesh's own leaves on one
expiry date, use a wide window: `--warn-days 36500`.

**An add-on's certificates** (`addons/<addon>/`) are re-issued by
`noo stack start`, `noo stack restart` and `noo stack rebuild` when 30 days or
fewer are left and the add-on is enabled; there is no early renewal.
`noo stack start` recreates an add-on's services when its certificate changed;
`noo stack restart` does so only with `--force`. When `noo cluster verify`
names one, run:

```sh
noo stack restart <addon> --force   # recreates that add-on's services only
noo security pki status             # shows the new expiry
```

Run every command the row prints: one start, restart or rebuild renews the due
certificates of every enabled add-on, but each add-on's services use a renewed
certificate only after they are recreated. Three cases differ:

- An add-on that was only provisioned: run its
  `noo addons enable <addon> --provision-only` command again. It re-issues the
  add-on's database client certificate when 30 days or fewer are left.
- An add-on that is switched off: its certificates are renewed once it is on
  again.
- A certificate the add-on's bundle no longer declares: no command renews it,
  and it stays listed.

What an add-on declares to get a certificate:
[Declaring runtime inputs](../development/addons.md#declaring-runtime-inputs).

`rotate-all` scans, confirms, backs up to `pki/.rotate-backup-<ts>`,
re-issues the mesh's own leaves expiring within `--warn-days`, delivers node certs
on the pull rail (no fallback — a node with no birth cert on record must
be re-enrolled first), restarts the consumers with the
gateway last (a model backend's TLS door sidecar, `stunnel-<backend>`,
is instead reloaded in place; see below), and waits for them (up to 150 s). **Docker's own health
decides whether a rotation is reverted; the CLI's HTTP probe of `/health`
can confirm a rotation but never condemns one on a failure of its own side.**

- **Healthy** (done): every restarted or reloaded container is running and, for those
  with a healthcheck, Docker reports `healthy` (not merely "not
  unhealthy": a container still `starting` is not healthy yet), or
  `/health` answered 200 with no container not running or `unhealthy`.
- **Reverted** (the backup is restored, the consumers restart again,
  `pki/public/` is re-synced to the restored certificates, exit 1): at the
  deadline a restarted container is not running, Docker reports one
  `unhealthy`, or `/health` was reached over a verified TLS connection to
  this machine and answered a non-200 status. If the revert's own gate
  fails the same way the message says "REVERT DID NOT RECOVER"; if it
  cannot tell, it says the revert could not be verified.
- **Kept, not confirmed** (`rotation_unconfirmed`, exit 1, nothing
  restarted again) for everything else at the deadline: a container still
  `starting`; no address to probe; no trust anchor; nothing answering
  `/health`; and every failure on the CLI's side, such as a certificate
  name mismatch (the gateway certificate does not name the address the
  gateway is now bound to) or an unknown issuer (a stale `$NOO_TLS_CA`).
  The new certificates stay, and so do node certificates already
  delivered (same CA). The message says what Docker reported (`running;
  health: healthy|starting|none`), the URL probed and the error, to run
  `noo cluster verify --wait`, and the copy-back from the backup
  (`cp -a`, `noo security pki fix-modes` to re-sync `pki/public/`,
  `docker restart`, with `--instance` when one is in use). A `docker
  inspect` that fails or says nothing is "state unknown": neither healthy
  nor bad, so alone it ends here, never in a revert. If a revert's
  restore fails part-way the message says the restore is PARTIAL and names
  the backup.

`/health` is probed at the address the gateway is bound to: `NOO_BIND_ADDR`,
else `NOO_BIND_MODE` (read from the environment, then `.env`, as the
launcher reads them): the tailnet address on a tailnet controller,
`127.0.0.1` for `local` or `all`, and a literal IP address in
`NOO_BIND_MODE` as itself (any other value, such as a host name or a mode
in the wrong case, is not an address: the bind is then unknown). With no
bind known, the configured
gateway URL is tried, and its answer counts only when its host is this
machine. `pki rotate-ca` runs the same wait but only warns
(`rotated_with_warnings`); it never reverts. Certificate scans (`status`,
`rotate-all`, `cluster verify`) skip the dot-directories of the PKI dir
(`.rotate-backup-*`, `.forgotten-*`). A node that did not take its cert makes the
exit code 1 too; `--no-deliver`/`--no-reload` skip those steps and say
so. Nothing expiring prints `no certificates expiring within N days`;
when only certificates it does not re-issue are inside the window, it prints
`no certificates to rotate within N days` and names them. Both exit 0.
Leaf rotation also runs unattended from the `cert_auto_rotate` autonomy
rule once it is live: `noo autonomy live cert_auto_rotate`.

**Door sidecars reload in place.** Only the sidecar of a model backend
door (`stunnel-ollama`, `-ollama-embed`, `-ollama-embed-cpu`, `-llamacpp`,
`-vllm`, `-vllm-secondary`) mounts the certificate; the backend shares its
network namespace. Once every file is written, rotate-all sends the sidecar
`SIGHUP` (`docker kill -s HUP`), which makes stunnel re-read the certificate,
key and CA while the container, its open connections and the backend keep
running; the backend is not restarted, so a model server that takes minutes
to load stays up. The reload is then verified from the sidecar's log since
the signal: `Configuration successful` means it serves the new certificate;
`Failed to reload` (stunnel keeps serving the OLD certificate) or no outcome
within 10 s means it is unconfirmed, and the command falls back to restarting
the sidecar and then the backend (the backend shares the sidecar's network
namespace, so it must restart after it), and says so; the copy-back command
printed on a kept or failed rotation orders a door pair the same way. A
vllm rotation also reloads `stunnel-vllm-secondary`, which mounts the same
leaf. Everything else (gateway,
NATS, Postgres, the node agent, replicas) restarts as before. The health gate
judges the reloaded sidecars with the restarted containers and the revert
rules are unchanged; a revert restores the files and reloads (verified, with
the same fallback) instead of restarting. `pki rotate-ca` still restarts its
consumers. A change to a sidecar's configuration (not its certificate) still
needs a restart.

`--no-reload` does not restart anything; it prints what to run **on
this machine**, from the same list the reload path acts on (the running
containers that present a rotated certificate, plus running replicas).
For door sidecars it prints `docker kill -s HUP <sidecar>` and
`docker logs --since 1m <sidecar>` (look for `Configuration successful`; the
backend needs no restart), then, gateway last,
gateway last: `sudo systemctl restart noo-node-agent` (plain `systemctl`
as root) when this machine's node certificate rotated and the agent is a
host unit; one `noo stack restart <service>...` for the named services
and the gateway on its own command last (`noo --instance <name> stack
restart ...` for a named instance); `docker restart <container>` for a
container with no service name (a replica). It then says nothing else on
this machine needs restarting, or, when nothing needs restarting, that no
restart is needed. When Docker does not answer, it says so and prints every
consumer of a rotated certificate, running or not, and never says no
restart is needed. The agent's copy under `/etc/noo/pki` is synced only by
the reload path. Certificates rotated for other machines are not restarted
from here: they are delivered over the pull rail in the delivery step
(skipped, and said so, with `--no-deliver`). `--json` adds
`would_restart` (the ordered container names), `would_reload` (the door
sidecars to reload in place) and `docker_answered` on that path. On the reload path Docker must answer before anything restarts
(otherwise the command stops, rotated and unrestarted, and prints the
follow-up), and `--json` adds `restarted` (every container restarted, door fallbacks
included), `reloaded_in_place` (door sidecars reloaded and verified) and
`reload_fallbacks` (doors whose reload was not verified, with the outcome);
`reloaded` lists everything that took the new certificate. In reload mode Docker is asked right after the
confirmation, before the backup: if it cannot be asked, nothing is changed.

### Rotate the CA and re-key the fleet

```sh
noo security pki rotate-ca                 # mint the next CA, transition every node, promote
noo stack restart <addon> --force          # each add-on: its leaves are re-issued under the new CA
noo security pki rotate-ca --retire-old    # later: drop the old CA from every anchor
noo stack restart <addon> --force          # each add-on once more: it takes the single-CA file
```

These commands and an add-on's start verify certificates with `openssl`, so
the controller needs it installed.

`rotate-ca` mints the next CA into `pki/ca-next`, then for each remote
node re-issues its leaf under the new CA and ships a transition bundle
whose anchor is the new **and** old CA concatenated, signed with the old
key so the node's current anchor verifies it. Only when **every** node
has landed does it promote locally (new key in, old pair backed up, local
leaves re-issued, consumers reloaded); any node failing means nothing
promotes and you re-run.

An add-on's leaves (`pki/addons/<addon>/`) are re-issued when the add-on
starts, so `rotate-ca` lists them (`--json`: `addon_leaves_on_old_ca`, and
`addon_leaves_check_error`, the reason when they could not be checked and all
are listed). Restart every add-on with `noo stack restart <addon> --force`: a
running add-on uses its new certificate only after it is recreated.

`--retire-old` is a separate, later step that ships a new-only anchor once
every leaf on disk, the add-ons' included, chains to the new CA. Until then
it refuses (code `stragglers`) and names each leaf, with the restart command
for an add-on's; `--json` adds `leaves` and `addon_leaves` (`leaf`, `addon`,
`command`; the last two are `null` when the path names no add-on). When the
leaves cannot be checked at all, the code is `ca_check` and the message says
why. For the add-on leaves it names:

- each is re-issued when its add-on starts;
- for an add-on that was only provisioned, run
  `noo addons enable <addon> --provision-only`;
- for an add-on that is off and was not only provisioned, or a certificate its
  bundle no longer declares, remove that `.crt` and its `.key` under
  `<pki dir>/addons/<addon>/`: an add-on that needs one gets a new one at its
  start.

After `--retire-old`, restart every add-on with `--force` once more: each
takes the single-CA file when it is recreated. For an add-on that was only
provisioned, run `noo addons enable <addon> --provision-only` again.

A node's birth certificate is self-signed, not a leaf: neither step re-issues
it or waits for it.
Both steps ask for confirmation. If a CA changed outside that path (a
re-onboard, for instance) and remote agents are crash-looping on
`certificate signed by unknown authority`, `noo security pki push-nodes`
re-issues each node's cert and stages a bundle carrying it plus `ca.crt`
on the pull rail for the node's own applier to collect and apply
(exit 1 if any node fails). It mints only a vetted address for each node:
its enrollment address, its tailnet address, or one its current leaf already
carries; any other dialled address is refused with the proof remedy
(`push-nodes <node> --prove`). A **fresh** node never needs
`push-nodes` — `noo cluster provision` issues its cert.

### Trust the CA on this machine

```sh
noo security trust-ca
noo security untrust-ca -y
```

`trust-ca` installs `$NOO_PKI_DIR/ca.crt` into the OS trust store with
native elevation (Linux and WSL2 `update-ca-certificates`, macOS System
keychain) and prints `CA trusted by the operating system`, then a note that
Chrome/Chromium on Linux and Firefox keep their own stores — see
[trust-the-cluster-ca.md](../getting-started/trust-the-cluster-ca.md). If it
cannot install, it prints the manual steps and still exits 0.
`untrust-ca` removes it by certificate CN, so it works after the PEM is
gone — which is why `noo stack clean --deep` runs it before deleting the
PKI dir.

### Audit and repair secrets

```sh
noo security secrets audit
noo security secrets resync --all --dry-run
noo security secrets resync POSTGRES_PASSWORD
```

`audit` decrypts `secrets/env.sops` in memory and compares it with `.env`
key by key — presence, blank values, digests — and probes the Postgres
role passwords. It never prints a value; findings are named
(`credential-in-env`, `value-drift`, `consumer-gap`, `blank-value`,
`required-key-absent`, `db-password-does-not-authenticate`, …) with a
fix line each, and the exit code is 0 regardless (use `--json` to gate
on it). When a role password is behind the store, `resync <KEY>` runs
`ALTER ROLE` to the value already in the store — no new secret, no
container recreate. It refuses when it cannot tell (a `trust` pg_hba
path) or Postgres is unreachable, and only `db-password` keys are valid
arguments. `secrets absorb-files` folds file-shaped credentials (a
service-account JSON) and any `secrets/<name>.txt` an older wizard left
beside the store into `env.sops`, shredding each file only after its value
reads back from the store; a file that disagrees with the store is reported
and left in place. `secrets tidy` moves config keys that do not belong in
the store back to `.env`; `secrets remove <key>...` deletes unused keys
(refuses any key something reads, keeps a backup; `--dry-run`); `secrets
reveal <NAME>` shows one human-held secret once on the terminal and offers
it to the clipboard.

### Rotate a secret

```sh
noo security secrets rotate --all-generated --dry-run
noo security secrets rotate REDIS_PASSWORD NOO_JWT_SECRET --restart
echo -n "$KEY" | noo security secrets rotate OPENAI_API_KEY --set-from-stdin
```

`rotate` plans, prepares a fully encrypted replacement store next to the
original, applies the datastore side (`ALTER ROLE` for database
passwords, verified by a real login and reverted on failure), then
commits with one rename — any failure earlier leaves the store
byte-identical. `--all-generated` covers every key the tool can mint and
apply itself; provider-issued keys need `--set-from-stdin` (stdin must be
a pipe, never a TTY); fleet-wide keys (`NOO_CLUSTER_SECRET`,
`NOO_NODE_AGENT_TOKEN`) are refused here — mint a value with `noo security
generate-secret cluster`, edit the store with `sops`, restart the stack,
then `noo cluster push-secrets`. The report
shows `<KEY>  len NNN  sha256 xxxxxxxx` per key, never the value, and
names the containers that still hold the old value; `--restart` recreates
the stack for you (`noo stack restart --force` otherwise — a plain
restart keeps the old environment). See
[backup-restore-secrets.md](../operating/runbooks/backup-restore-secrets.md).

### Apply a security posture

```sh
noo security posture list
noo security posture apply-profile hardened
noo security posture set NOO_EXEC_APPROVAL_MODE approval
noo stack restart gateway
```

The gates are `NOO_EXEC_APPROVAL_MODE`, `NOO_NODE_AGENT_PRIVILEGED`,
and `NOO_MCP_EXTERNAL_ENABLED`; `list` shows
`gate | running | desired (db) | source | restart` and how many are pending
a restart. (Tenant isolation is not among them — it is unconditional, not a
gate.) `NOO_NODE_AGENT_PRIVILEGED` is consumed by compose when the node-agent
container is created, not by the gateway, so `set` and `apply-profile` mirror
it into `.env` (as `true`/`false`) and **recreate the node-agent container**
when it differs; `list` and `cluster verify` report the container's actual
`HostConfig.Privileged` (`docker inspect`), so "at desired" means the
container. On a host with no such container the row says "container not
checked". The profiles are `hardened` (approval mode, unprivileged opt-in node-agent container) and
`dev` (the opposite); the profile only affects that compose container, and fleet node agents are host processes with the Docker socket; **both** leave the external MCP door closed —
opening it is a decision about a specific person,
never a side effect of a bundle. `set` and `apply-profile` are
operator-only (your operator client certificate plus a token bound to it,
never an app admin and never a shared secret) and take effect at the next
gateway boot. `noo security scan` is the local complement.

**What it scanned.** The first line says which root it read and how that root
was chosen (`$NOO_REPO_ROOT`, the standalone install home, the checkout you
are standing in, or derived), and `--json` carries the same as `scanned`. On
a host that is an **enrolled node** (it has `/etc/noo/controller-url`) and has
no install of its own, it scans the node's real surfaces instead: the modes
and ownership of everything under `/etc/noo/pki` (a world-readable key is
CRITICAL), `/etc/noo-node-agent.env` (must be `0600` root), the birth key
`/etc/noo/birth.key`, a stale legacy `NATS_USER`/`NATS_PASSWORD` in the
agent's env file, and the node-agent unit (`User=` not root,
`NoNewPrivileges=true`). The controller-only rows (JWT, cluster and
controller secrets, Redis, TLS, Grafana, the audit key, mTLS, CSP, exec
approval) are listed as "not applicable on a node", never as passed. With no
install and no enrollment there is nothing to scan: it says so and exits 1.

**Never "ok" for what it could not see.** Anything it could not read is
printed as `NOT CHECKED` (and listed under `not_checked` in `--json`): the
agent's env file is `0600 root`, so a non-root scan reports the file's mode
but says its contents were not read; the gateway-side rows need an operator
login (`noo auth login`); the node-agent container needs docker. "No issues
found" then says how many surfaces were not checked.

**What it checks on a controller.** Secrets (JWT, cluster, **controller**,
node-agent token, Redis, Grafana, the bootstrap `NOO_ADMIN_PASSWORD`) for
empty values and for the **published placeholders** (`changeme`, `admin`,
`password`, `secret`, `test`, `example`, `dev-secret-change-in-production`);
the **audit key** (`NOO_AUDIT_HMAC_KEY` missing is CRITICAL: the gateway
refuses to start without it); **mTLS enforcement** judged on its effective
value (explicitly off, or no cluster CA, is HIGH); an explicit `NOO_CSP=0`/`off`
(MEDIUM; CSP is opt-in); the env-only hatches
`NOO_NATS_ALLOW_ANONYMOUS` and `NOO_ALLOW_LOCAL_PYTHON_EXEC` (HIGH each);
the gateway's running **exec approval mode** when it is neither `strict` nor
`approval` (HIGH; a not-yet-restarted `auto` row is MEDIUM);
`NOO_SANDBOX_ISOLATION=process` (MEDIUM, a downgrade from `bwrap`); the
node-agent container actually running **privileged** (HIGH, from `docker
inspect`); plaintext residue under `secrets/`; retired shared NATS names;
inline registry logins in `~/.docker/config.json`; `.env` permissions; TLS;
the PKI; and the **gateway transport**. Exit 1 on a CRITICAL, or on anything
with `--strict`; `--json` for CI. A store that is present but cannot be
decrypted — `sops` off `PATH`, no age key — is one HIGH finding that says so,
not a CRITICAL "unset" per secret. A gateway URL the CLI could not verify — a
non-loopback `http://` URL, or an `https://` one with no usable trust anchor —
is reported as `CRITICAL / Gateway Transport`; `http://` to loopback is
reported as `LOW`, because that is the local-development default.

### Sign and verify an add-on lock

An add-on releases from its own repository with its own signed lock: the
add-on's version, the commit it was built from, the stack versions it runs
on, and each image pinned by digest. The add-on's release workflow signs it
with the add-on's own Ed25519 seed, never the stack release key:

```sh
printf '%s' "$ADDON_SIGNING_SEED" | noo security addon-lock sign \
  --addon example_addon --version 1.2.0 --source-commit "$GITHUB_SHA" \
  --supports v0.6.0 \
  --image example-addon=ghcr.io/example/example-addon@sha256:<64 hex> \
  --registry ghcr.io/example/example-addon \
  --seed-file - --out addon-lock.json
noo security addon-lock verify addon-lock.json --key <pubkey hex> \
  --addon example_addon --registry ghcr.io/example/example-addon --stack v0.6.0
```

`sign` writes the lock in its one canonical JSON form and the signature
(`noo-sig1`, the stack lock's envelope) next to it as `addon-lock.json.sig`.
It reads the seed from a file, or from standard input with `--seed-file -`,
never from an environment variable, and never prints it: keep the seed file
outside the add-on's repository, mode 0600, never committed. It refuses a lock
no verifier would accept. `--base trellion=sha256:…` records the stack image
an add-on is built on.

`verify` refuses a lock whose signature does not match a `--key` (repeat the
flag for a rotation: current key first), a lock for another add-on, an image
outside `--registry` or not pinned by digest, a lock with no stack version,
and a lock that is not in canonical form. `--stack` also requires the lock to
list that stack version exactly; an rc and its final are separate entries.

A release also signs a **bundle** lock: the same command with one
`--file <name>=<path>` per file the add-on ships beside its images (its
compose overlay, `--file docker-compose.yml=bundle/docker-compose.yml`, at
least). The lock then has format `noo-addon-lock/2` and lists each file's
sha256 under `files`, so the one signature covers them. Write it to
`--out addon-bundle.json`; `verify addon-bundle.json … --files-dir <dir>`
also refuses any listed file in `<dir>` that is missing or does not hash to
the lock. The layout both locks are published in is in
[the add-on guide](../development/addons.md#the-signed-add-on-lock).

`publish` pushes what `sign` wrote to the add-on's own registry package, one
OCI artifact per supported stack tag (`<root>:stack-<tag>`), and reads each
tag back through the upgrade's own fetch; a tag that does not read back as
pushed fails the publish:

```sh
noo security addon-lock publish addon-bundle.json \
  --registry ghcr.io/example/example-addon --token-file ~/.config/example/ghcr-token
```

It takes `addon-bundle.json.sig` and, when present, the `addon-lock.json` pair
from beside the bundle, and the bundle's files from the same directory (or
`--files-dir <dir>`). The token comes from `--token-file` (or `-` for
standard input), else `GH_TOKEN` / `GITHUB_TOKEN`, and is never printed.
`--dry-run` lists the tags and layers and pushes nothing.

## Related guides

- [../security/secrets.md](../security/secrets.md) — the secret store and `noo security secrets`
- [../operating/runbooks/backup-restore-secrets.md](../operating/runbooks/backup-restore-secrets.md) — SOPS/age secrets: backup, restore, rotation
- [README.md#contracts](README.md#contracts) — how the CLI picks a credential

## Command reference

The `noo security at-rest` commands are opt-in and not yet validated on real
hardware (decision 2026-10-26).

<!-- BEGIN GENERATED: cli-reference section="Security" — do not edit; regenerate with scripts/gen-cli-docs.py -->
### `noo security` — Users, secrets, PKI, scanning, CA trust
| Command | Arguments | What it does |
|---|---|---|
| `noo security pki status` | — | List every certificate under the PKI dir with expiry and days left |
| `noo security pki init` | — | Generate the cluster CA in the PKI dir (refuses to overwrite an existing one) |
| `noo security pki issue` | `<node_id> <ip> [--days <n>] [--san <name>]...` | Issue a node certificate signed by the cluster CA (adds the tailnet IP SAN) |
| `noo security pki issue-service` | `<service> [--days <n>] [--san <name>]...` | Issue a service certificate with this box's derived names; --san adds more |
| `noo security pki issue-gateway` | `[<hostname>] [<ip>] [--days <n>] [--extra-ip <ip>]... [--extra-san <san>]...` | Issue the dual-purpose gateway certificate (defaults gateway/127.0.0.1) |
| `noo security pki issue-sso-key` | `[--force]` | Issue the Grafana SSO key pair (pki/sso/); --force re-mints and logs Grafana out |
| `noo security pki rotate` | `<node_id> <ip> [--days <n>]` | Hidden: alias of `pki issue` (local files only; not delivered) |
| `noo security pki fix-modes` | `[--dry-run]` | Repair PKI key modes now (upgrade and issue do too); print sudo lines for the rest |
| `noo security pki prune-retired` | `[-y\|--yes]` | List (or with --yes remove) certificate files of retired services |
| `noo security pki issue-client` | `<operator> [--days <n>] [--force]` | Issue and register your operator client certificate for posture writes (key 0600, own dir) |
| `noo security pki rotate-client` | `<operator> [--days <n>]` | Replace your operator certificate: register the new one, then revoke the old |
| `noo security pki revoke-client` | `<operator> [--thumbprint <tp> \| --others] [-y\|--yes]` | Revoke an operator's certificates (bare: ALL of them); asks for confirmation (-y) |
| `noo security user list` | — | List user accounts with scopes, role, and login stats |
| `noo security user create` | `<username> [--scope <scope>]... [--password-stdin]` | Create a user account (read-only unless --scope is given; prompts for password) |
| `noo security user grant-role` | `<username> -r\|--role <role>...` | Grant extra KB roles to a user |
| `noo security user revoke-role` | `<username> -r\|--role <role>...` | Revoke KB roles from a user |
| `noo security user list-roles` | — | List extra KB role grants across all users |
| `noo security user link` | `<username> <channel> <channel_user_id> [--name <display>]` | Link a channel identity to a user account |
| `noo security user unlink` | `<channel> <channel_user_id>` | Remove a channel identity link |
| `noo security user links` | `<username>` | List the channel identities linked to a user |
| `noo security user set-password` | `<username> [--password-stdin]` | Set a user's password (prompts unless --password-stdin); your own needs the current one |
| `noo security admin-password reset` | `[--stdout] [--yes]` | On the controller, no login: reset the admin, end its sessions, show the new password once |
| `noo security user set-scopes` | `<username> --scope <scope>...` | Replace a user's auth scopes with the given set (admin-only) |
| `noo security user super-admin` | `<username> on\|off --reason <text> [--password-stdin] [-y\|--yes]` | Name or remove a super admin; re-enter your own password (super admin only) |
| `noo security user allowance` | `<username> [-t\|--tokens <n>] [-p\|--period day\|week\|month] [--clear]` | Show, set or clear a user's standing token allowance per period (setting is admin-only) |
| `noo security user set-org` | `<username> <org_id>` | Assign a user to an org |
| `noo security user disable` | `<username> [-y\|--yes]` | Disable a user account (undo with `user enable`); asks for confirmation (-y) |
| `noo security user enable` | `<username>` | Re-enable a disabled user account |
| `noo security user erase` | `<username> [--yes] [--keep-account]` | Erase a user's data (dry-run preview without --yes; -y executes) |
| `noo security user proposals` | — | List agent-filed user proposals and their status |
| `noo security user decide` | `<id> (--approve \| --deny) [--reason <text>]` | Approve or deny a user proposal (prints a generated password once) |
| `noo security team list` | — | List registered teams with members and doc counts |
| `noo security team create` | `<name> [--description <text>]` | Create a team and its team:<name> KB role |
| `noo security team delete` | `<name> [--force] [--yes]` | Delete a team; asks for confirmation (-y); --force deletes with members/docs |
| `noo security team link-space` | `<team> <channel> <space_id>` | Link a channel space to a team as a shared space |
| `noo security team unlink-space` | `<channel> <space_id>` | Unlink a channel space from its team |
| `noo security team spaces` | `<team>` | List the channel spaces linked to a team |
| `noo security org list` | — | List orgs with member counts |
| `noo security org create` | `<org_id> [--name <name>] [--description <text>]` | Create an org |
| `noo security tailnet policy` | `[--merge \| --push] [--yes]` | Compare live tailnet policy to declared; --merge adds what is missing, --push replaces |
| `noo security audit verify` | — | Verify audit hashes, the chain, and its head against the exported head (operator-only) |
| `noo security audit list` | `[--since <30m\|24h\|7d\|time>] [--event <type>] [--actor <name>] [-n\|--limit <n>] [--cursor <c>]` | List security audit rows, newest first, with source address (operator-only) |
| `noo security at-rest status` | `[--json]` | Show TPM facts, how to enable one, and your recorded at-rest encryption decision |
| `noo security at-rest opt-out` | — | Record that you accept unencrypted data at rest (audited; needs your own login) |
| `noo security at-rest opt-in` | — | Withdraw the at-rest opt-out (audited; needs your own login) |
| `noo security at-rest create-volume` | `[--size <GiB>] [--pcrs 7\|none\|auto] [--defer-recovery-key] [--dry-run]` | Create the TPM-unlocked encrypted state volume; shows its recovery key once |
| `noo security at-rest seal` | `[--pcrs 7\|none\|auto] [--dry-run]` | Seal the age key to this TPM; unsealed into RAM at boot, plaintext kept until finalize |
| `noo security at-rest finalize` | `[--dry-run] [-y\|--yes]` | Remove the plaintext age key once a reboot unsealed it and a fresh backup decrypts |
| `noo security at-rest migrate` | `[--dry-run] [--rollback] [--yes] [--confirm-offbox <phrase>]` | Move this controller's state onto the encrypted volume: backup first, reversible |
| `noo security at-rest wipe-plaintext` | `[--dry-run] [--hours <N>] [--confirm <phrase>]` | Delete the old plaintext state after a verified migration and a day of healthy running |
| `noo security at-rest recovery-key` | `[--dry-run]` | Enroll a new recovery key, shown once; the old one is removed only after you confirm |
| `noo security at-rest reenroll` | `[--pcrs 7\|none\|auto] [--dry-run]` | Re-enroll the TPM after a firmware or Secure Boot change and reseal the age key |
| `noo security at-rest preflight-firmware` | `[--json]` | Before a BIOS or firmware update: check the recovery key and a fresh backup |
| `noo security posture list` | — | List security posture gates: running vs desired value (operator-only) |
| `noo security posture set` | `<key> <value>` | Set a posture gate; needs an operator cert (`pki issue-client`); restart to apply |
| `noo security posture apply-profile` | `<profile> [--include-bridges]` | Apply a posture profile (needs an operator cert); leaves rollout bridges; restart to apply |
| `noo security service-key issue` | `<consumer> [--scopes <scope>]... [--note <text>] [--rpm <n>] [--user <username>]` | Issue a service key, shown once; scopes default to chat,embeddings,rerank,classify,mcp |
| `noo security service-key list` | `[--all] [--callers]` | List service keys (hashes only); --all adds revoked ones, --callers retired add-on callers |
| `noo security service-key revoke` | `(<consumer> \| --id <id>) [--disable-account] [-y\|--yes]` | Revoke a consumer's keys, or one by id, for good; --disable-account also ends its tokens |
| `noo security service-key rotate` | `<consumer> [--scopes <scope>]... [--note <text>]` | Rotate a consumer's key; scopes and rpm kept, old key live until `retire` |
| `noo security service-key retire` | `<consumer>` | Finish a rotation: deactivate the superseded key, once the new one has been used |
| `noo security service-key provision` | `<name> [--scopes <s>]... [--wait <secs>] [-y\|--yes]` | Show the declared grant and confirm, then mint, store, recreate and PROVE the key |
| `noo security service-key set-quota` | `<consumer> <rpm>` | Set the per-minute request cap for a consumer's keys (0 = uncapped) |
| `noo security service-key set-context-overflow` | `<consumer> flag\|refuse` | Refuse (413) or send and flag a consumer's prompts that overflow the model's context |
| `noo security service-key self` | `[--name <client>] [--note <label>]` | Mint or rotate the caller's own MCP key, one per client with --name (shown once) |
| `noo security service-key self-status` | — | List the caller's active MCP keys and when each was used |
| `noo security service-key self-revoke` | `[--name <client>] [--all]` | Revoke the caller's MCP key: --name one client's, --all every one, else the unnamed key |
| `noo security generate-secret` | `[<type>] [--length <bytes>]` | Print a random secret: general (jwt, cluster alike) or fernet; --length not for fernet |
| `noo security entitlement keygen` | `[--out <file>]` | Hidden: create the entitlement signing key, mode 600 (vendor builds only) |
| `noo security entitlement issue` | `--sub <customer> (--terms <version>\|--no-terms) [--tier intelligent] [--features a,b] [--days <n>] [--id <id>] [--addon <name>=<registry>:<key>[,<key>]]... [--pull-host <host>] [--bind-key <hex>] [--key <file>]` | Hidden: sign an entitlement token for a customer (vendor builds only) |
| `noo security entitlement install` | `<token> [--enable] [--ci] [--accept-terms <version>]` | Verify and store a token as NOO_ENTITLEMENT; --enable mints and switches on what it grants |
| `noo security entitlement show` | — | Show the installed entitlement, its validity, and which add-ons it unlocks |
| `noo security entitlement verify` | `<token>` | Verify a token offline against this build's entitlement key |
| `noo security entitlement pubkey` | — | Print this controller's add-on key (hex) for the vendor to bind the entitlement to |
| `noo security release-sign` | `<file> [--seed-file <path>] [--out <file.sig>]` | Hidden: sign sha256sums.txt with the release key (CI only) |
| `noo security release-verify` | `<file> [<file.sig>]` | Verify a release manifest signature against the keys baked into this build |
| `noo security addon-lock sign` | `--addon <name> --version <v> --source-commit <sha> --supports <tag>[,<tag>]... --image <name>=<ref@digest>... [--base <image>=<digest>] [--file <name>=<path>]... [--registry <root>] --seed-file <path\|-> --out <path>` | Sign an add-on lock with the add-on's own key; keep the seed outside its repo, mode 0600 |
| `noo security addon-lock publish` | `<bundle.json> --registry <root> [--files-dir <dir>] [--user <name>] [--token-file <path\|->] [--dry-run]` | Push a signed add-on lock to its registry, one artifact per stack tag, and read each back |
| `noo security addon-lock verify` | `<path> --key <pubkey>... --addon <name> --registry <root> [--sig <path>] [--stack <tag>] [--files-dir <dir>] [--dev-key <pubkey>]...` | Verify a signed add-on lock against the add-on's release keys and registry root |
| `noo security secrets tidy` | `[-y\|--yes]` | Thin the store to secrets only: move config to .env, drop retired keys, blank .env copies |
| `noo security secrets audit` | `[--sops-file <path>] [--env-file <path>]` | Compare env.sops against .env by digest and report findings (no values shown) |
| `noo security secrets resync` | `<key>... \| --all [--dry-run] [--sops-file <path>] [--pg-container <c>] [--pg-db <db>] [--pg-superuser <user>]` | Make Postgres role passwords match the values already in the SOPS store |
| `noo security secrets remove` | `<key>... [--yes] [--dry-run] [--sops-file <path>]` | Remove unused keys from env.sops; refuses any key something reads, keeps a backup |
| `noo security secrets rotate` | `<key>... [--all-generated] [--dry-run] [--yes] [--prompt] [--set-from-stdin] [--stdout] [--restart] [--sops-file <path>] [--pg-container <c>] [--pg-db <db>] [--pg-superuser <user>]` | Rotate secrets in env.sops, Postgres and the backup files atomically; confirms unless -y |
| `noo security secrets reveal` | `<NAME> [--no-clipboard] [--stdout] [--sops-file <path>]` | Show one human-held secret once on this terminal and offer it to the clipboard |
| `noo security scan` | `[--strict]` | Scan this install's or node's posture; exit 1 on a CRITICAL, or any finding with --strict |
| `noo security pki rotate-all` | `[--warn-days <n>] [--new-days <n>] [--yes] [--reload \| --no-reload] [--no-deliver]` | Re-issue expiring certs, deliver to nodes, restart consumers; asks for confirmation (-y) |
| `noo security pki rotate-ca` | `[--ca-days <n>] [--leaf-days <n>] [--yes] [--retire-old]` | Cross-signed CA rotation across every node; asks for confirmation (-y) |
| `noo security pki rotate-signing-key` | `[<node>] [--deliver-only] [-y\|--yes]` | Mint the fleet code-signing key and deliver its public half to every node (-y to confirm) |
| `noo security secrets absorb-files` | `[-y\|--yes]` | Fold file credentials and legacy secrets/*.txt into env.sops; shreds what reads back (-y) |
| `noo security pki issue-node` | `<node> [<ip>] [--days <n>] [--mint-only]` | Issue a node cert and deliver it, waiting for the node to confirm it applied |
| `noo security pki push-nodes` | `[<node>] [--days <n>] [--yes] [--allow-shared-address <addr>] [<node> --prove]` | Re-issue node certs and stage them on the rail; --prove proves the node's address first |
| `noo security trust-ca` | `[<ca_path>]` | Install the cluster CA into the OS trust store (default $NOO_PKI_DIR/ca.crt) |
| `noo security untrust-ca` | `[-y\|--yes]` | Remove the cluster CA (by name) from the OS trust store; asks for confirmation (-y) |

### `noo auth` — Per-user CLI credentials
| Command | Arguments | What it does |
|---|---|---|
| `noo auth connect` | `google [--drive] [--gmail] [--pair]` | Connect Google in a browser; --pair displays a code to approve on your phone |
| `noo auth login` | `[<username>] [-u <username>] [--password-stdin]` | Log in to the gateway and store a per-user access/refresh credential |
| `noo auth status` | — | Show which credential this CLI would use and whether the gateway accepts it |
| `noo auth logout` | — | Revoke the stored refresh token server-side and delete the local credential |
<!-- END GENERATED -->
