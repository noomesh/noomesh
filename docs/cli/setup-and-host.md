# Setup & host

Covers: what this box is (`whoami`), the setup wizard (`onboard`), joining or leaving a fleet as a worker (`enroll`, `node`, `offboard`), self-update (`upgrade`), host-plane health checks with guided recovery (`doctor`, `health`), moving a controller to another device (`migrate`), warm-standby failover (`controller`), signed bundle inspection (`bundle`) switching optional systems and add-ons on or off (`systems`, `addons`), backups (`backups`) and the display kiosk (`kiosk`).

Does not cover: the Docker stack on this host (`noo stack`), schema migrations (`noo db upgrade` — `noo migrate` moves a controller, NOT schemas), or the fleet of nodes (`noo cluster`).

## Disambiguation

- `noo onboard` sets **this machine** up as a controller; `noo enroll` joins this machine to an **existing** controller as a worker. A box can be both.
- `noo migrate` moves a **controller** to another device (export an archive, import it there). `noo db upgrade` applies pending **schema** migrations to the databases and never leaves the host.
- `noo offboard` tears down a **controller** install to bare prep; the node-side counterpart is `noo cluster teardown-node <node>` from the controller (or `sudo noo-deenroll` on an orphaned node).
- `noo upgrade` updates the **binary** (and, with `--stack`/`--nodes`, the stack and the fleet's agents); `noo stack rebuild` rebuilds **images from source** on a checkout.
- `noo health` asks the **gateway** how its dependencies are; `noo doctor docker` inspects the **Docker daemon** on this host and works when the gateway is down.
- `noo tui` is retired — the web dashboard is the interactive UI and `noo chat` covers the terminal; the command answers with that pointer and exits 1.

## Recipes

Every recipe below runs on the controller unless it says otherwise. The
handlers gate themselves: a controller-only verb run on a node-only box
exits 2 with `wrong_host_role`.

### Find out what this box is

```sh
noo whoami
```

Reads only local markers (`~/.noo/.noo-standalone` or a checkout's `.env`
+ `noomesh.yaml` for the controller side; `/etc/noo/node-name` and
`/etc/noo/controller-url` for the node side). No network, no sudo. Output
is one of:

```
this box: controller + node 'controller-1' (standalone, /home/you/.noo)
this box: node 'worker-1' → controller https://noo-controller.example.ts.net:8080
this box: no install on this box (client-only, fresh, or offboarded)
```

followed by `cli: noo <version>`. On a node-only box it also lists which
groups work here (`cluster status`, `health`, `chat`) and which do not
(`stack`, `offboard`, `controller`). `--json` gives
`{controller, node, label, cli_version}`.

### Set up a controller

```sh
noo onboard                 # interactive wizard
noo onboard --tui           # same wizard, full-screen (needs a TTY)
noo onboard --web           # same wizard in a browser (--port to move it)
noo onboard --ci            # accept defaults and env; never blocks
noo onboard --ci --root-ok  # also the root steps, via sudo -n (passwordless sudo; never probed)
```

The wizard runs eleven steps in dependency order — prerequisites,
environment, secrets and admin account, Tailscale, PKI and cluster
enrollment, storage, services, first model, channels, add-ons, summary —
and writes: `.env`, the secret store `secrets/env.sops` (the seven minted
secrets: jwt, agent review key, controller secret, cluster secret, redis,
node-agent token, postgres; each NATS principal's password is minted
separately), the cluster CA and gateway cert under `pki/`,
`noomesh.yaml` seeded from `noomesh.yaml.example`, and the storage
subdirectories under `NOO_DATA_ROOT`. It ends with `setup complete`, a
summary block, the endpoints (dashboard, Grafana) and
`You're all set. Welcome to Noomesh!`.

Exit code: `0` only when the wizard completed (or you declined a question
that was yours to answer, such as a LAN-only install). A missing
prerequisite, a failed step or an abort exits `1` with
`onboarding did NOT complete` above it, in `--ci` and interactive runs
alike, so a wrapper can trust the status.

With no repo checkout on the box it switches itself to standalone mode
(`no repo checkout found — onboarding in STANDALONE mode`), materialising
the embedded deploy slice under `~/.noo`; `--standalone` asks for that
explicitly and `--standalone --bundle <url|path>` uses a fetched bundle
(`noo bundle export` makes one) instead of the embedded copy. See
[standalone-controller.md](../getting-started/standalone-controller.md).

Re-running on a configured host is safe: the wizard detects the install,
prints `This machine appears to be already onboarded:` and asks
`Reconfigure this installation?` (default no). `--reconfigure` skips the
question; `--only env,channels` redoes just those sections (valid names:
`prereqs env secrets tailscale enrollment storage services model channels
addons`); `--dry-run` writes nothing and ends `dry run complete — nothing
was changed`. In `--ci` mode, existing postgres/redis/nats data makes the
wizard **refuse** (exit 2) rather than onboard on top of it.

Two skips leave security work undone, and the closing summary lists what
was not applied. `--skip-security` forgoes secret minting, the admin
account and the PKI/mTLS enrollment. `--skip-services` forgoes the stack
start, the service keys and the hardened posture profile. `noo security
scan` reports what each left behind.

### Check the host after setup

```sh
noo health          # the gateway and its dependencies; exit 5 if degraded
noo doctor docker   # the Docker daemon itself; read-only
```

`noo health` calls `GET /health`, prints `status` and a dependencies table
(`✓ ok`, `✗ down`, `⚠ not reported`) and exits 0 only when the gateway
reports `healthy`/`ok` — otherwise 5, with a guide (`noo stack status`,
`noo stack logs <dep>`). `noo doctor docker` looks for the unclean-shutdown
damage signature (ghost container records, empty names, `Exited (255)`
rows); a clean daemon prints `No unclean-shutdown damage signature` and
exits 0, a damaged one prints the recovery recipe and exits 1. It never
changes anything.

### Join this machine to a fleet

On the controller, mint a token bound to the node's name:

```sh
noo cluster bootstrap-token create --node gpu-2
```

It prints a one-liner. Paste that on the node — it is the only `sudo` the
node needs to enrol. Later node-side actions (`noo node workloads …`,
de-enrolment) use `sudo` too. The three forms `noo enroll` accepts are the blob the
one-liner carries (`noo enroll noo1.<base64>`), an explicit
`--url <controller> --token <t>`, and `--via-tailnet <https://controller>`
(no token: identity is proved by Tailscale `whois` plus a dial-back). The
command installs Tailscale if needed, registers with `POST
/api/cluster/bootstrap`, prints `admitted as gpu-2`, installs the
host prep (fetch timer, CA anchor at `/etc/noo/pki/ca.crt`; there is no
`noo-node-agent` unit yet, it arrives with the first bundle; no
controller SSH key goes in, and a gate-pinned key line or SSH-lane sudoers
drop-in left by an older enrollment is removed), and ends `enrollment complete`. Then on
the controller run `noo cluster provision gpu-2 --wait` — see
[fleet.md](fleet.md#enroll-a-node-end-to-end).

`noo enroll` checks first and spends the token only when it can finish.
Before the tailnet join it checks that sudo can run (a terminal to ask the
password at, which it asks once up front with `sudo -v`; or root; or
`--root-ok`, the owner's word that sudo needs no password on an unattended
run) and that `/var/lib` and the data root's disk are not plainly full (at
least 2 GB free); after the join, that the controller answers. A failed check stops
the run, says what is missing and what to do, and says the token was NOT
used: run the same paste again once it is fixed. Codes: `enroll_needs_sudo`
(exit 6), `enroll_low_disk` (exit 6), `enroll_controller_unreachable` (exit
3). Host prep's own check (`prep-check:` lines: systemd, Docker's repository
for this release) also runs before the token is spent.

A machine already anchored to a **different** mesh is refused before the
token is burned (`this machine is already enrolled in a DIFFERENT mesh`,
exit 78). On macOS the agent arrives through the `net.noomesh.fetch`
LaunchDaemon, which runs `noo node fetch` every minute; `noo enroll
--resume` re-runs only that arming step. `noo node fetch` refuses to run on
Linux (nodes there use the systemd `noo-fetch` timer: a bundle transfer gives
up after 120 s below 1 KiB/s or 60 minutes in all, the unit after 2 hours, and
the next tick tries again; a node enrolled before that bound gets it from its
applier as `noo-fetch.service.d/10-timeout.conf`, with a reload and no restart). The daemon's copy is
`/usr/local/bin/noo`, maintained by the rail: a bundle that carries a different
CLI installs it (verified against the signed manifest, never an older applier
generation) and re-runs the apply under it before judging any kind or env key,
so a Mac is never stranded by a bundle its own CLI predates. `noo upgrade` in
a shell updates only the shell's copy (usually `~/.local/bin/noo`).

### Upgrade

```sh
noo upgrade --check          # report current vs latest; change nothing
noo upgrade                  # swap the binary (verifies the .sha256 and the release signature)
noo upgrade --stack          # then move a standalone controller's stack to the paired release tag
noo upgrade --nodes          # then restage every pull-enrolled node's agent bundle
noo upgrade --all            # binary + stack + nodes, waiting for gateway health in between
noo upgrade --stack --recreate   # the roll, recreating every stack container (the escape)
```

**The "newer release" line.** On a **controller** and on a **standalone CLI**
(a laptop), a command run at a terminal that succeeds can end with one line on
stderr, at most once per 24 h per release:

| Machine | Asks the release host | Line |
|---|---|---|
| Controller install | yes, once a day | `noo 0.6.33 is available (this is 0.6.32): noo upgrade --all` |
| Standalone CLI (a laptop) | yes, once a day | `noo 0.6.33 is available (this is 0.6.32): noo upgrade` |
| Node, seat | never | nothing: its CLI comes from the controller's bundle and updates with the node's next bundle |
| A binary with no login and no controller URL (a container, a CI job) | never | nothing |

A standalone CLI is one with a stored login or a configured controller URL
(`CONTROLLER_URL` / `NOO_GATEWAY_URL`) and none of the controller, node or seat
markers; a node or seat that also has a login stays silent. The line is read
from a cache (`update_check.json`, mode 0600, next to `cli.json` in
`~/.config/mesh`) and is printed only when the cache could record that it was
said. At most once a day, after the command's output is complete, the CLI
refreshes the cache with one request; that request can hold the shell prompt
for up to 2 s, once a day. The request is an unauthenticated HEAD of the
`releases/latest` page `noo upgrade --check` reads, sent with the generic
User-Agent `noo` (no version) and, as with any request, your IP address;
nothing about the install or the user is sent. Any failure is silent and waits
a day. It never appears with `--json` or `--quiet`, when stdout or stderr is
not a terminal, or inside `noo upgrade`. A final never names a release
candidate; a release candidate is told about its final. "Controller" means the
install's own marker (`~/.noo`, or `$NOO_HOME`, with `.noo-standalone` and
`docker-compose.cluster.yml`), never the directory you stand in; a
checkout-only developer tree is not a controller. On a laptop the bare `noo
upgrade` swaps the binary and nothing else. The check is on by default,
because it is the question `noo upgrade --check` already asks the same host,
asked for you; turn it off with `noo config set cli '{"update_check":false}'`.

The binary swap prints `noo upgraded 0.3.9 → 0.3.11` (or `no change: noo
… is already current`), then re-execs the **new** binary for anything
after it, so `--stack` always uses the new release's assets and its baked
stack tag (`--tag vX.Y.Z` overrides the pairing). `--stack` manages
standalone installs only; on a checkout use `noo stack start`/`rebuild`.
The roll recreates only the containers that are out of line, the same
way a plain `noo stack start` does: every first-party service (its image
carries the stack tag), and any service whose image, env, secret or
mounted config file changed. The rest keep running, so nats, redis,
model-cache and the monitoring set stay up when the release did not move
them, and the nodes keep their bus link. The roll says what it did:
`12 recreated (gateway, …), 7 kept (nats, redis, …); --recreate restarts
everything`, after the launcher's own `recreated <service>: its inputs
changed (…)` lines. A re-apply of the tag already running
(`noo upgrade --stack --tag <current>`) works the same way and recreates
nothing when nothing changed. A stack that comes up without its GPU (the driver
lost the card, or the GPU did not answer) does not stop the roll: it ends with a
warning that names the services and the reason, not with a clean success, and
`--json` prints a line with `gpu_degraded`; `noo stack gpu-recover` puts them
back once the GPU answers. `--recreate` (with `--stack` or `--all`)
recreates every container; a container started by noo 0.6.28 or earlier
carries no input label, so the first roll from it recreates everything
once. The flag is new in 0.6.30: an older `noo` refuses it as an unknown
argument, so upgrade the binary first (`noo upgrade`), then run
`noo upgrade --stack --recreate`.
`--nodes` ends `bundles staged for all N node(s) — each applies on its next
fetch tick`. Nodes that callers fail over between (the candidates of one
model class, the pool of one embedding space) are never all upgrading at
once: before staging a node, the roll checks that each of its groups keeps
one other serving candidate (two for a group of four or more), and otherwise
waits, saying what it waits for. Backends move to the new image when it is
ready on each node, not in this order, so a class can be unanswered for a
few seconds during a roll; a retry succeeds. Serving is what the router itself needs:
the candidate is placed or available, healthy (a fresh heartbeat, the
controller reaches its agent, the engine answers) and its lane serving or
on demand, as `noo cluster class list` shows it; being listed in the class
is not enough. A node staged earlier counts again once it has applied, serves
in every class it served before, and the controller's reachability probe has
reached it since it restarted. The wait is bounded: 10 min for that node to
apply, then 15 min for it to serve, unless
[`roll_timing`](../reference/config.md#roll_timing--how-long-a-node-roll-waits-cli)
in `noomesh.yaml` sets other bounds (the roll then says so when it starts; `--json`:
a `roll_timing` line). A bound that runs out does not stop the roll,
whatever keeps the other node away (it never came back from its restart, its GPU is
held, it dropped out): the waiting node is staged, and no later node waits for the
same absent one until it is back or is staged itself. The end of the node phase says
so, naming each group and the nodes not back in service: a `bound` row of `stagger`,
with `blocked` and `missing` (`group`, `node`, and `seen_serving`: whether the node
phase saw it serve that group). A group left with no candidate gets a closing line of
its own, like the only server's below: how many seconds it had none and which node
was seen serving it again (`group_served`), or that no member was back in service yet
(`group_unserved`). None of this changes the exit code.

With `--keep-served` the node phase stops when a bound runs out: the node and every
node after it are not staged (the nodes already staged are still waited for), the
roll names who is not serving what and exits 1, and `noo upgrade --nodes
--keep-served` resumes once it serves again.

Before staging a node the roll reads its enrollment from the gateway. If that read
fails, the node is reported as not staged, the roll goes on with the next one and
exits 1 at the end. When the gateway refuses the sign-in (401) for two nodes in a
row, no further node is staged: the staged ones are waited for, the summary is
printed, and the roll exits 1 with the sign-in step (`noo auth login`) and the
command that resumes.

A node that is the only server of a class or embedding space cannot be covered
while it restarts. `--nodes` and `--all` roll it all the same, after every other
node (the controller's own node last of all): the roll names it and its groups
up front (`--all`: before the stack), and at the end says how many seconds those
groups had no candidate (from its staging until it was seen serving again), or
that it was not yet seen serving them. The gap does not change the exit code, and
nothing asks for confirmation, so an unattended roll goes through it. The serving
views are read before the stack stage (`--all`) and again before the first node;
with `--json` the notice is one stdout line per read that names something new,
with `sole_servers` (`node`, `groups`), and the gap is a `sole_gap` or
`sole_unserved` row of `stagger`. When the gateway cannot say who serves what,
the roll goes on and says so once (`unread` in the JSON line). A node that was
named before the stack and is staged when the read before the first node does not
show it as the only server of those groups has no gap to measure: the end of the
node phase says so (a `sole_unmeasured` row, with `node` and `groups`).

A gateway that has just restarted answers before it sees its nodes serving, and
they come back one by one. After the stack stage (`--all`), the roll therefore
reads again, for up to 120 s in all, before it stages anything:

- When no class or space shows a serving candidate, and the roll has other nodes or
  named a node before the stack. If still nobody is seen serving, it says so once
  (`none_serving` in the JSON line) and goes on, with nothing it can hold a node
  back for.
- When a class or space shows fewer servers than before the stack stage, and a node
  of this roll is the one missing (a node skipped as offline is not waited for). If
  it is still missing, the roll says which groups are short and of which nodes
  (`short_groups` in the JSON line, with `group` and `missing`) and goes on, counting
  the missing node as a server of each group it shares. It is staged first, unless it
  is the only server of another group or the controller's own node, which keep their
  place at the end. The node that is left is not named as the only server.
- When the read before the stack stage could not be made or showed nobody serving:
  until two reads in a row agree.

If the last of these reads cannot be read, the roll says so and starts from the last
answer it had.

A node that a short group cannot spare waits for the missing one, within the bounds
above, and is staged when they run out (with `--keep-served`, the node phase stops
there). A missing node whose staging fails is not waited for. With
`--allow-unserved` there is no wait for a missing node, unless it has been seen
serving during the node phase.

A class or space that nobody serves, with none of its nodes on its way back, holds no
node back, and neither does a class that the new release no longer lists.

`--nodes` alone does not restart the gateway and takes one read; when that shows
nobody serving, the roll says so and goes on.

`--keep-served` refuses instead: exit 6, naming each such node and its groups,
with `noo cluster class list` to find the model to place on a second node. The
check is made before anything is staged (the stack included) and again before the
first node is staged. A refusal at the second check says so: with `--all` the
stack stage has already run, and no node was staged. `--json` prints one error
object on stderr with `code: "sole_server"`, `sole_servers` (`node`, `groups`)
and `next`; the code is `serving_unknown`, with `unread`, when a view could not be
read (an expired login reads the same as a gateway that does not answer). The
same code, with `none_serving: true` and an empty `unread`, refuses the roll when
nobody is seen serving: at the first check, before the stack stage, when the roll
has other nodes, and at the second once the 120 s have passed (`--nodes`: at once).
A class or space that is short of a node after the stack stage is judged by the
servers it had before it, so a node that has not come back yet does not cause a
refusal. The
commands the roll prints to resume carry the flag. The flag is about models only:
`--all` still restarts the gateway, so it does not mean no downtime. It applies to
the node roll only (`--nodes` or `--all`) and cannot be combined with
`--allow-unserved` or `--allow-sole-server`. `--allow-sole-server` is accepted in
this release and does nothing; a later release removes it.

A roll with `--version` set to an older release is run by that release, by its
own rules: `--allow-sole-server` is not passed on to it, and `--keep-served` with
a `--version` older than the CLI is a usage error. (A `--version` that does not
read as a version number is not judged by this check.)

Before it changes anything, `--stack`/`--nodes`/`--all` stat every network mount
(NFS, SMB, sshfs) under `NOO_DATA_ROOT`, `MODELS_DIR` and `HF_CACHE_DIR`, and ask
docker about the gateway, each with a deadline (5 s, 30 s); a hung mount stops the
upgrade with one line naming it (the `network mount` row of `noo cluster verify`
says the same), and the fix is to bring the storage back, never to force-unmount
it: see [data root recovery](../operating/runbooks/data-root-recovery.md). An enrolled node upgrades its own binary from the controller's
mirror (`/bootstrap/cli`), so nodes need no GitHub access. From the mirror it
downloads only when the mirror's signed manifest names a different version or
binary than the one running; an unverified manifest never counts as current. Private release
assets are fetched via `NOO_CLI_BASE_URL` (a mirror), `gh` on `PATH`, or a
`GH_TOKEN`/`GITHUB_TOKEN` token, in that order; if the install directory is
root-owned, re-run with `sudo` or set `NOO_INSTALL_DIR`.

`noo upgrade --controller` is for a checkout: it rebuilds the controller's
own host daemons (node-agent, hostd) and installs only what changed.

### Switch an add-on on

```sh
noo addons list
noo security entitlement install <token>     # licensed add-ons only
noo addons enable evolve
noo stack restart --force                    # applies it (a plain restart keeps the old env)
```

An add-on's switch is the `addons:` map in `noomesh.yaml`, never an env
flag. `noo addons enable <name>` does the whole job in order: plans the
add-on's gateway key, mints its absent credentials into the sops store,
issues the key if none is active, and only then declares it ON, so a
refusal leaves `noomesh.yaml` untouched; nothing restarts until you do.
`addons disable` declares it OFF. `noo systems` is the lower-level half:
the `systems:` block of `noomesh.yaml` declares which database-extending
systems exist (trellion, mandatory; evolve, which follows `addons.evolve`
and needs a licence). `systems status` shows each system's state, gate and
whether its credentials exist in `secrets/env.sops`; `systems enable
<name>` only mints the **absent** credentials (an existing role is never
rewritten; a licensed system without an installed entitlement is refused
with `noo security entitlement install <token>`) and does **not** switch an
add-on on; `--dry-run` previews both verbs. `systems disable` clears intent
only — role, schema and rows stay. The gateway provisions the role and
schema on its next boot. See [add-ons.md](../getting-started/add-ons.md).

`noo addons after-boot` runs from `noo-addons-after-boot.service`, the oneshot
`noo onboard` installs on a controller. The unit gives up after an hour
(`TimeoutStartSec=3600`) and sets `DefaultDependencies=no`, so
`multi-user.target` does not wait for it. A controller onboarded before those
bounds gets them from its applier as
`noo-addons-after-boot.service.d/10-bounds.conf`, with a reload and no
restart; nobody has to run `noo onboard --only addons` for it.

### Move the controller to another device

On the old box:

```sh
noo migrate export -o noo-migrate.tar.gz.enc
```

Needs a running postgres container (it takes a fresh `pg_dump`) and the
age key. The archive carries `.env`, `.sops.yaml`, `noomesh.yaml`,
`secrets/`, the full `pki/` including `ca.key`, the age key, the dump and a
manifest — not models, caches, images or the tailnet device identity. It is
AES-256 encrypted with a passphrase (`--passphrase-file`, or a hidden
double prompt), self-verified, and ends `migration archive sealed (N MB)`
with the reminder that workers stay trusted because the CA travels.

On the new box, with the binary installed:

```sh
noo migrate import noo-migrate.tar.gz.enc --passphrase-file pass.txt
```

`import` hands over to `noo onboard --from-archive`, which opens the
archive before touching anything, installs the age key (refusing if a
different one is already there), pre-fills secrets, config and PKI where
nothing exists yet — live files always beat the archive — and restores the
database during the services step. `--data-root` seeds the storage step.
See [backup-restore-secrets.md](../operating/runbooks/backup-restore-secrets.md).

### Fail over to a warm standby

The failover mechanism is the stable Tailscale role name `noo-controller`:
nodes are pinned to it, so whichever host holds the name is the controller.
On the standby (which must already be an install):

```sh
noo controller promote --restage-nodes
```

It claims the name (`sudo tailscale set --hostname=noo-controller`; if the
old controller still holds it you get `could not claim … — is the OLD
controller still holding it?`), re-issues the gateway cert for the new
MagicDNS name and IP, rewrites the gateway URL in `.env` and
`noomesh.yaml`, rebinds `tailscale serve`, restarts the gateway and — with
`--restage-nodes` — re-provisions each inventory node; without it, nodes
reconverge on their own because they follow the role name. On the old
controller, `noo controller demote` releases the name back to the
hostname, resets `tailscale serve`, and leaves the stack running as the new
warm standby.

### Leave the fleet or retire a controller

```sh
noo offboard --check     # read-only audit: exit 0 fresh, 1 leftovers
noo offboard             # confirms each step
noo offboard -y --purge-secrets --uninstall
```

`offboard` works on standalone installs (a checkout's controller state is
retired to a dated `~/noo-backups` directory instead). It warns if the
gateway still lists worker nodes, then walks: stop the self-heal daemons;
remove the stack (containers **and volumes — all data**), pulled images,
host daemons and `/etc/noo/pki`, the storage root, the CA from the OS
trust store, the Tailscale serve config and identity, and the standalone
home. `-y` does not reach the secrets: the age key and `~/.config/mesh`
(the CLI's login and model cache) go only with `--purge-secrets`, or a yes
at their own prompt. The binary and shell completion stay unless
`--uninstall`, and `--keep-tailnet` leaves the machine on the tailnet. It
ends with a silent re-audit and `offboard complete`. The whole path, with
the other nodes first: [Start over](../getting-started/start-over.md).

## Related guides

- [../getting-started/install.md](../getting-started/install.md) — install the binary, first run
- [../getting-started/standalone-controller.md](../getting-started/standalone-controller.md) — a controller from the binary and Docker alone
- [../getting-started/add-ons.md](../getting-started/add-ons.md) — the optional systems `noo systems` switches on
- [../getting-started/multi-instance.md](../getting-started/multi-instance.md) — several stacks on one host
- [../operating/runbooks/backup-restore-secrets.md](../operating/runbooks/backup-restore-secrets.md) — what `noo migrate export` seals and how to restore it
- [../operating/operator-manual.md](../operating/operator-manual.md) — day-to-day operation and troubleshooting

## Command reference

<!-- BEGIN GENERATED: cli-reference section="Setup & host" — do not edit; regenerate with scripts/gen-cli-docs.py -->
### `noo whoami` — What this box is: controller, node, both, or client-only
| Command | Arguments | What it does |
|---|---|---|
| `noo whoami` | — | Report what this box is: controller, node, both, or client-only |

### `noo onboard` — Setup wizard
| Command | Arguments | What it does |
|---|---|---|
| `noo onboard` | `[--tui\|--web [--port <n>]] [--non-interactive\|--ci] [--root-ok] [--dry-run] [--reconfigure] [--standalone [--bundle <url\|path>]] [--from-archive <f> [--passphrase-file <f>]] [--only <sections>] [--min-free-gb <n>] [--skip-tailscale] [--skip-security] [--skip-storage] [--skip-services] [--skip-trellion] [--skip-model] [--skip-channels] [--mcp-door\|--no-mcp-door] [--monitoring-full\|--no-monitoring-full] [--skip-addons] [--secrets-backend sops]` | Run the setup wizard to bootstrap a controller (secrets, PKI, .env, compose, model) |

### `noo enroll` — Join this machine to a noomesh fleet as a worker
| Command | Arguments | What it does |
|---|---|---|
| `noo enroll` | `<noo1.blob> \| --url <u> --token <t> \| --via-tailnet <u> [--ca-sha256 <hex>] [--ts-authkey <k>] [--node <name>] [--skip-tailscale] [--skip-prep] [--data-root <dir>] [--controller-approvals] [--root-ok] [--resume]` | Enroll this machine as a worker of the given controller |

### `noo offboard` — Tear a standalone controller down to bare machine prep (confirms each step)
| Command | Arguments | What it does |
|---|---|---|
| `noo offboard` | `[--check] [-y\|--yes] [--keep-tailnet] [--purge-secrets] [--uninstall]` | Tear a standalone controller down to bare prep; destructive, confirms each step (-y) |

### `noo upgrade` — Self-update the CLI; --stack/--nodes/--controller roll the rest
| Command | Arguments | What it does |
|---|---|---|
| `noo upgrade` | `[--check] [--version <X.Y.Z>] [--stack] [--nodes] [--seats\|--no-seats] [--all] [--tag <vX.Y.Z>] [--controller] [--allow-unsigned] [--force] [--skip-gateway-key-check] [--allow-downgrade] [--recreate] [--allow-unserved] [--keep-served] [--stage2] [--channel <public\|rollback\|custom>] [--release-repo <owner/repo>] [--image-prefix <registry/path>] [--base-registry <registry/path>] [--yes]` | Self-update noo, optionally stack, nodes and kiosk seats; --channel moves release channel |

### `noo doctor` — Host-plane health checks with guided recovery
| Command | Arguments | What it does |
|---|---|---|
| `noo doctor docker` | — | Detect unclean-shutdown docker damage (ghosts, empty names) and print recovery |
| `noo doctor privileges` | — | Report standing power on this box: sudoers drop-ins, gate binaries, SSH keys |
| `noo doctor orphans` | — | Report containers compose still runs that no compose file declares |
| `noo doctor secrets` | — | Report containers running a secret value that .env has moved past |
| `noo doctor exposure` | — | Report which published ports are reachable from outside the tailnet |
| `noo doctor strangers` | `[--minutes N]` | Gateway callers the tailnet does not account for, and any caller in a refusal storm |

### `noo health` — Gateway health probe
| Command | Arguments | What it does |
|---|---|---|
| `noo health` | — | Probe gateway /health and report per-dependency state; exit 5 if degraded |

### `noo migrate` — Move this controller to another device (export/import; NOT schema migrations)
| Command | Arguments | What it does |
|---|---|---|
| `noo migrate export` | `[-o <file>] [--passphrase-file <f>]` | Seal controller state (secrets, age key, PKI, env, pg_dump) into one archive |
| `noo migrate import` | `<archive> [--passphrase-file <f>] [--data-root <dir>]` | Forward to `noo onboard --from-archive <f>` to restore a controller from an archive |

### `noo controller` — Warm-standby failover: promote/demote via the stable role name
| Command | Arguments | What it does |
|---|---|---|
| `noo controller promote` | `[--name <n>] [--restage-nodes] [-y\|--yes]` | Claim the controller role name on the tailnet, re-issue cert and restart gateway |
| `noo controller demote` | `[--name <hostname>] [-y\|--yes]` | Release the controller role name back to the machine hostname and reset serve |

### `noo bundle` — Signed bundle inspection
| Command | Arguments | What it does |
|---|---|---|
| `noo bundle export` | `<out.tar.gz>` | Write the embedded standalone deploy slice as a bundle plus .sha256 sidecar |

### `noo systems` — Enable/disable optional systems (mints their secrets into sops)
| Command | Arguments | What it does |
|---|---|---|
| `noo systems status` | — | Show each manifest system's enabled state and whether its credentials exist |
| `noo systems enable` | `<name> [--dry-run]` | Enable a database-extending system and mint its credentials if absent |
| `noo systems disable` | `<name> [--dry-run]` | Clear a system's enable intent; keeps its role, schema and data |

### `noo addons` — Which add-ons this install runs — the `addons:` map, without opening the file
| Command | Arguments | What it does |
|---|---|---|
| `noo addons list` | — | Show every add-on: declared, effective and whether the licence grants it |
| `noo addons show` | `<name>` | Show one add-on's switch, pin, bundle declarations, and who may use each feature |
| `noo addons enable` | `<name> [--force] [--lock <path\|https-url>] [--provision-only] [--accept-suggested\|--no-grants]` | Pin an add-on's signed lock, mint credentials, declare it ON (--provision-only: DB only) |
| `noo addons check` | `<bundle-dir> [--name <addon>]` | Enable's guard, resources and routes.json checks on a bundle dir; not signature/key/image |
| `noo addons features` | `<name>` | Show an add-on's features, who each is set on or off for, and the super admins |
| `noo addons set-access` | `<name> <feature>... on\|off\|inherit --role <r>\|--team <t>\|--user <u>\|--key <k> [--reason <text>]` | Turn add-on features on or off for a role, team, user or key; inherit clears it (admin) |
| `noo addons accept-suggestions` | `<name> [--yes]` | Turn on each feature for the audience its add-on suggests; asks once (--yes for scripts) |
| `noo addons access` | `<user>` | Show what one account may use in each add-on, and the setting that decided it |
| `noo addons trust-key` | `<name> <pubkey> [--registry <host/path>] [--dev] [--expires <dur>]` | Trust a third-party add-on's signing key; --dev --expires (max 30d): a temporary dev key |
| `noo addons untrust-key` | `<name> [<pubkey>] [--dev]` | Stop trusting a third-party add-on's signing key; --dev removes its dev key(s) |
| `noo addons registry-login` | `<addon> [--registry <root>] [--from-file <path>] [--clear]` | Set a third-party add-on's private-registry pull token (stdin or file); --clear drops it |
| `noo addons set` | `<name> --delegate tasks\|off` | Let an add-on act on a person's tasks (needs its manifest to declare it too) |
| `noo addons setup` | `<name> [--plan] [--key <pubkey> --registry <root>] [--node <node>] [--set <slot>=<id>@<rev>]...` | Set an add-on up: run the to-do steps, stop at every decision; --plan only reads |
| `noo addons disable` | `<name>` | Declare an add-on OFF in noomesh.yaml; restart applies it |
| `noo addons upgrade` | `[<name>...] [--check] [--allow-downgrade] [--lock <path\|https-url>]` | Re-resolve add-ons' signed locks for this stack, pull by digest and re-pin |
| `noo addons verify` | — | Re-verify add-on locks offline and compare local and running images with the pins |
| `noo addons launch-pins` | `[--root <dir>] <tag> [<name>...]` | Hidden: print verified add-on image pins for the launcher (internal) |
| `noo addons launch-resources` | `--root <d> --tag <t> --project <p> --network <n> <name>...` | Hidden: write add-ons' declared runtime inputs for the launcher (internal) |
| `noo addons after-boot` | — | Hidden: once per boot, start each enabled add-on that is down and report it (systemd) |
| `noo addons rotate-secret` | `<name> <resource>` | Give an add-on's declared shared secret a new value; restart the add-on to apply |

### `noo kiosk` — The unattended display's host seat: cage + Chromium showing /kiosk.html
| Command | Arguments | What it does |
|---|---|---|
| `noo kiosk enroll` | `<blob> [--controller <https://…>] [--dry-run]` | Enroll this display as a kiosk seat (never a node); its CLI + assets then ride the rail |
| `noo kiosk invite` | `<display-name> [--expiry-minutes <n>] [--url <https://…ts.net>]` | Controller: tag:kiosk, its two rules, a tagged auth key, the display's commands |
| `noo kiosk labels` | `on\|off\|status` | Controller: entity names on the kiosk graph (kiosk.graph_labels; audited, no restart) |
| `noo kiosk reload` | — | Reload the page on the display and report the console build either side |
| `noo kiosk seat-sync` | `[--migrate [--print]]` | Hidden: the seat's sync tick (internal); --migrate moves an old root seat, run once |
| `noo kiosk seat-token` | `<seat-name> [--ttl <1h\|30m\|secs>] [--controller <https://…>]` | Controller: mint a one-time role=seat token; prints the seat's `noo kiosk enroll <blob>` |
| `noo kiosk seats` | `[set <seat> <quality\|view\|rotate\|poll> <value> \| bind <seat> <tailnet-device> \| revoke <seat> --yes]` | Controller: enrolled displays; set one's display, bind its device, revoke it |
| `noo kiosk serve` | `[--port <n>]` | Hidden: the display's local proxy, run by kiosk-serve.service (internal) |
| `noo kiosk set` | `quality lean\|full\|auto [--dry-run]` | Change one seat setting (graph drawing quality), keep the rest; restarts the display |
| `noo kiosk setup` | `--mode dedicated\|shared --url <https://…ts.net> [--vt <n>] [--user <name>] [--view health\|graph] [--rotate <secs>] [--poll <secs>] [--quality lean\|full] [--browser <bin>] [--dry-run] [-y\|--yes]` | Install the display seat: kiosk user, cage + Chromium unit, token launcher, watchdog |
| `noo kiosk status` | — | Report the seat: units, mint, expiry, heartbeat, graph labels (no privilege needed) |
| `noo kiosk teardown` | `[-y\|--yes]` | Remove the seat's units and files; keeps the kiosk user; asks for confirmation (-y) |

### `noo backups` — Where backups go — and whether anyone has decided
| Command | Arguments | What it does |
|---|---|---|
| `noo backups status` | — | Where backups go, how many there are, and whether an off-site copy was ever decided |
| `noo backups setup` | `[--set <ssh:…\|dir:…\|s3:…\|portable\|none>]` | Decide where a copy of each backup goes; asks unless --set is given |

### `noo node` — This node's own say: add-on workload approvals (run on the node, with sudo)
| Command | Arguments | What it does |
|---|---|---|
| `noo node workloads approve` | `<addon> <digest>` | On this node, as root: consent to run an add-on's node workload at one image digest |
| `noo node workloads revoke` | `<addon> <digest>` | On this node, as root: withdraw one add-on digest's approval |
| `noo node workloads list` | — | On this node, as root: show the add-on node workloads approved here, and the policy |
| `noo node workloads controller allow` | — | On this node, as root: take add-on workload approvals the controller signs (opt in) |
| `noo node workloads controller deny` | — | On this node, as root: stop taking the controller's approvals; local ones still count |
| `noo node workloads controller status` | — | On this node: opted in or not, the policy, and the controller set the agent holds |
| `noo node mcp-secret set` | `<NAME> (--from-file <path> \| --stdin) [--prefix <text>]` | On this node, as root: store an MCP secret; running servers use it from their next call |
| `noo node mcp-secret list` | — | On this node, as root: list the MCP secret names stored here (never the values) |
| `noo node mcp-secret unset` | `<NAME>` | On this node, as root: remove an MCP secret; servers using it refuse their next call |
<!-- END GENERATED -->
