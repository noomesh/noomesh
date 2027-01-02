# Operator manual

The controller is a Docker Compose stack driven entirely by `noo stack`;
the fleet of nodes around it is driven by `noo cluster`. This page is the
day-two reference for the stack: what runs where, how to start, stop,
rebuild and reset it, how add-ons and profiles switch services on, how to
upgrade, and what to check when something is wrong. Prove the stack is up:

```sh
noo stack status && noo health      # every container, then per-dependency gateway health (exit 5 = degraded)
```

Setup itself is [getting-started/install.md](../getting-started/install.md)
and the wizard is `noo onboard`. Adding machines is `noo enroll` (see `noo --help`).

## What runs where

`noo stack start` reads `docker-compose.cluster.yml` (project name
`noomesh`, containers named `noo-<service>`) and brings up the
`controller` profile:

| Service | Container | Published port | What it is |
|---|---|---|---|
| `gateway` | `noo-gateway` | `8080` (HTTPS API, dashboard, WebSocket, both MCP doors) | the Rust gateway: coordinator, inference routing, channels, jobs, heartbeat, autonomy, both MCP doors |
| `worker` | `noo-worker` | — | the slim Python runtime: generic tools, approvals, proactive loop, CRUD stores. Always on |
| `postgres` | `noo-postgres` | `127.0.0.1:5433` | pgvector; the system of record (conversations, knowledge base, node registry, config). Data at `NOO_DATA_ROOT/postgres` |
| `redis` | `noo-redis` | — | job queue, session cache, rate limits, autonomy counters. Reachable only on the internal `noo-db` network |
| `nats` | `noo-nats` | `4222` (clients), `6222` (routes), `127.0.0.1:8222` (monitor) | JetStream bus: node registry KV, gossip, job dispatch, worker subjects |
| `sandbox` | `noo-sandbox` | — | the air-gapped `python_exec` executor; on the `noo-sandbox` network only, no egress |
| `model-cache` | `noo-model-cache` | `8443` (mTLS only) | nginx serving cached model weights to nodes by their own certificate |
| `prometheus` | `noo-prometheus` | `127.0.0.1:9090` | scrapes gateway, node-exporter, nvidia-exporter and node-agents over mTLS |
| `alertmanager` | `noo-alertmanager` | `127.0.0.1:9093` | receives the bundled alert rules (no-op receiver until you configure one) |
| `grafana` | `noo-grafana` | `127.0.0.1:3000` (HTTPS; `NOO_GRAFANA_BIND_ADDR` moves it) | dashboards; open from the console (**Open Grafana**) — noomesh accounts are its only login |
| `loki` | `noo-loki` | — | the log store; every node's agent (the controller's own host agent included) ships container and journal lines through the gateway's ingest route — no container holds the Docker socket |
| `tempo` | `noo-tempo` | — | the request-trace store (i359): the gateway sends a span per request over mTLS; Grafana reads it through the gateway, operators only. 30 days |
| `node-exporter` | `noo-node-exporter` | `9100` | host metrics |
| `nvidia-exporter` | `noo-nvidia-exporter` | `9400` | GPU metrics; scaled to 0 automatically when the host has no NVIDIA runtime or when the driver has lost its card |
| `node-agent` | — | — | not in the `controller` profile (only the `node-agent-compose` profile): the controller's own agent runs on the host as a systemd service (`noo onboard --only services` installs it), never as a container |

Monitoring is part of the `controller` **and** the `standalone` profile:
every controller runs Prometheus, Alertmanager and node-exporter. Grafana,
Loki and Tempo run unless noomesh.yaml says `cluster.monitoring: lean`
(unset means full; a new install is lean unless the wizard was told yes);
`noo stack monitoring on|off|status` changes it
([monitoring.md](monitoring.md)). Ports bind to `NOO_BIND_ADDR` (default
`0.0.0.0`) unless listed as `127.0.0.1`; a named instance offsets them
(see [multi-instance](../getting-started/multi-instance.md)).

Three Docker networks separate the planes: `noo-cluster` (everything that
talks to the gateway; created by the launcher, `external` to compose),
`noo-db` (internal; the only network Postgres and Redis answer on, and
only their clients join it: the gateway, the worker, trellion and the
add-ons that use the database) and `noo-sandbox` (internal; the executor's
only link). Postgres also sits on `noo-pg-host`, a bridge that exists only
so Docker can publish its host port. See
[networks-and-containers.md](../security/networks-and-containers.md).

Inference backends (`noo-vllm`, `noo-ollama`, `noo-llamacpp`) are **not**
started by the stack. They are started by a node-agent
when you declare a placement — on the controller host
as much as on a worker.

### Add-ons and opt-in services

| Switch | Where | Adds |
|---|---|---|
| `addons.trellion: true` (default 1) | `noomesh.yaml` | the overlay `docker-compose.trellion.yml` → `noo-trellion`, the knowledge add-on (RAG, memory, graph, recall); composed as a file, no profile. Off: the container is not started and knowledge routes answer 503 with an explanation; `noo health` shows `addons.trellion=disabled` |
| `addons.trellion_intel: true` (default 0) | `noomesh.yaml` | the add-on's own overlay from its signed bundle, `addons/trellion_intel/docker-compose.yml` → `noo-trellion-intel` (extends the trellion service; composed as a file, no profile). `noo addons enable` / `noo addons upgrade` put it there |
| `addons.voice: true` (default 0) | `noomesh.yaml` | the overlay `docker-compose.voice.yml` → `noo-whisper` (STT) and `noo-piper` (TTS); composed as a file, no profile |
| `addons.evolve: true` (default 0) | `noomesh.yaml` | the evolve overlay — `addons/evolve/docker-compose.yml` from evolve's signed bundle, or the dev overlay in a `NOO_EVOLVE_PATH` checkout — composed as a file; no profile |
| `noo stack start --profile <p>` | one-off | an extra compose profile on top of the base: `vllm-secondary`, `ollama`, `llamacpp`, `gpu-tier2`, `monitoring` are additive; any other name *replaces* the base profile |

How the add-ons are licensed and switched on is
[getting-started/add-ons.md](../getting-started/add-ons.md). `sensors` (a second, tier-5
node-agent container) exists in the compose file but no launcher flag
selects it. Embeddings resolve through Ollama or a node-agent, and the
reranker is the llama.cpp GGUF reranker (the TEI embedders and reranker
profile was removed in 0.6.30).

### Where configuration lives

Three planes, one home each. Details: [reference/config.md](../reference/config.md)
and [reference/env.md](../reference/env.md).

| Plane | File | Holds |
|---|---|---|
| secrets | `secrets/env.sops` | passwords, API keys, tokens — decrypted by the launcher, never in `.env` |
| config | `noomesh.yaml` (`~/.noo/noomesh.yaml` on a standalone controller — its install root, not `~/.config/noo`) | everything else, including the `addons:` map; `compose_env:` is exported for compose interpolation |
| posture | `noo_security_posture` table | the security gates (`noo security posture …`), restart to apply |
| bootstrap | `.env` | only the flags the launcher must read before secrets exist: `NOO_SECRETS_BACKEND`, `NOO_INSTALL_MODE`, `NOO_DEFAULT_PROFILE`, `NOO_INSTANCE` / `NOO_PORT_OFFSET`, `NOO_IMAGE_TAG`. Add-ons are never `.env` flags — an `NOO_*_ENABLED` var is refused |

`docker compose config` reads `.env`, not what the launcher injects, so it
misleads. Check a container instead:

```sh
docker inspect noo-gateway --format '{{range .Config.Env}}{{println .}}{{end}}' | grep '^NOO_TLS'
```

(The gateway image has no shell, so `docker exec noo-gateway printenv`
prints nothing and looks exactly like "unset".)

## Start, stop, restart

```sh
noo stack start                     # build if needed (dev) or pull (dist), then up -d: recreates only what changed
noo stack start --recreate          # the same, recreating every container
noo stack stop                      # down --remove-orphans, plus any node-agent-started backends
noo stack stop --volumes            # also remove volumes
noo stack restart                   # compose restart
noo stack restart --force gateway   # recreate: needed after an env or secret change
noo stack status                    # docker ps for noo-* containers
noo stack logs gateway -f           # one container's logs
```

`start` refuses to run with an empty or placeholder (`changeme`, `admin`, …)
`POSTGRES_PASSWORD`, `NOO_JWT_SECRET`, `REDIS_PASSWORD` or `GRAFANA_PASSWORD`
(the gateway itself refuses to boot without its cluster and controller secrets), checks the
published ports are free, creates the `noo-cluster` network, regenerates
`docker-compose.override.yml` from the `watched_folders` and workspace
sections of `noomesh.yaml`, and — if `noo-ollama` is running — pulls
`OLLAMA_MODEL`. A folder that does not follow
[the rule for a folder entry](../reference/config.md#the-rule-for-a-folder-entry)
stops the start with a sentence that names it, before a container changes. A folder
in use that is not in
[`allowed_folders`](../reference/config.md#allowed_folders--the-folders-the-mesh-may-use)
is a `WARNING:` line with the command that adds it, and the start goes on. On a GPU host it appends `gpu-tier1` (≥10 GB VRAM) or
`gpu-tier2` (4–10 GB) automatically.

Before any `up`, `start`, `restart --force` and `rebuild` check every
bind-mount source of the services they are about to start. A source that
is missing, or a directory where a file is expected, stops the start
before anything is recreated. Docker would otherwise create each missing
path as an empty root-owned directory, and a container expecting a file
dies with `… is a directory`. The refusal prints one line per path: the
service, the mount target, the host path, what is wrong and the command
that fixes it. The launcher creates nothing itself, except its own
`.*-placeholder` scratch directories.

A plain `restart` keeps the old container environment. Anything that
changes env or secrets (`noo security secrets rotate`, editing
`compose_env`, a new `.env` flag) needs `restart --force` or a fresh
`start`. Do not recreate the gateway by hand with `docker compose`: a
container started outside the launcher runs without the injected secrets.

Do not drive `docker compose` directly for lifecycle: the launcher sets a
`NOO_LAUNCHED` sentinel, layers the right files, and decrypts secrets. A
bare `docker compose up` bakes empty secrets into the containers.

## Dev mode and dist mode

| Mode | `NOO_INSTALL_MODE` | `noo stack start` does |
|---|---|---|
| dev (repo checkout) | absent or `dev` | builds images from `docker/Dockerfile.*` (`--build` forces a rebuild, `--pull` refreshes third-party images) |
| dist | `dist` | layers `docker-compose.dist.yml` last, sets `NOO_IMAGE_PREFIX=ghcr.io/noomesh` (unless already set), pulls the tag (up to three attempts) and never builds |

`noo stack start --dist [--tag vX.Y.Z]` forces one dist run from a
checkout; `--dev` forces a source run on a dist install. The tag ladder is
`--tag` → `NOO_IMAGE_TAG` in the environment → `.env` → the newest local
`stack-v*` git tag; an explicit `--tag` is persisted into `noomesh.yaml`.
A `stack.lock` beside the compose file pins image digests for that tag,
including the harrier embedder artifact, which the CLI pulls only by that
digest ([node-agent.md](../security/node-agent.md#the-harrier-embedder-artifact)).

## Rebuild after a code change (dev mode)

```sh
noo stack rebuild                    # deps-core → deps-base → sandbox-base → gateway, node-agent, postgres, trellion (+ voice), recreate, prune
noo stack rebuild gateway            # one service
noo stack rebuild --quick            # just `compose restart gateway` (no image build)
noo stack rebuild --no-cache
noo stack rebuild --background       # hand the build to noo-hostd; follow with rebuild-status
noo stack rebuild-status --follow
```

`--background` needs noo-hostd, the controller-mode user unit `noo
onboard` installs at a terminal or with `--ci --root-ok` (plain `--ci` skips it) (`systemctl --user status noo-hostd`; reinstall with
`noo onboard --only services`). The same executor runs scheduled
backups, certificate rotation and disk reclaim from the spool, and
restores the stack after a reboot. A user unit starts at boot only when
its user lingers: onboard turns linger on (`loginctl enable-linger`, through
its sudo), and `noo cluster verify`'s `hostd at boot` row WARNs with
`sudo loginctl enable-linger <user>` when it is off. A
background rebuild logs to `.noo-host-spool/<name>.rebuild.log` and refuses `--profile`
and the engine flags. On a dist install `rebuild` builds but refuses to
recreate — upgrade instead.

The gateway needs no host Rust toolchain: in a checkout,
`scripts/cargo-docker.sh check` type-checks it in a container without a
full image build (a development tool; see
[development/developer-guide.md](../development/developer-guide.md)).

## Upgrade

**Standalone controller (no checkout):**

```sh
noo upgrade --check                 # what is newer
noo upgrade                         # the CLI binary itself (GitHub release, checksum-verified)
noo upgrade --stack [--tag vX.Y.Z]  # materialise the paired assets, write stack.lock, noo stack start --dist
noo upgrade --nodes                 # re-provision every pull-capable node with the new agent
noo upgrade --all                   # both
```

Every form but `--check` and `--controller` first looks at the install's
`.env`, and refuses (exit 1, `env_reading_differs`) while a key there would
change its value because the CLI reads the file by docker compose's rules
([env.md](../reference/env.md)). The stack has not been changed at that
point; when the CLI you started has no such check, the new binary it
installed makes it, before the stack stage. It names each key, never a value, and why: a trailing comment,
quotes, two lines for this key, or an export prefix. Edit the file so that
each named key has one line, without `export`, holding exactly the intended
value: remove the trailing comment, or put a value that contains ` #` or a
quote in one pair of quotes. Then run the upgrade again. No flag skips this.
With `--json` the keys and reasons are in `keys`.

The same forms then look at the install's `noomesh.yaml`, and refuse (exit 1,
`folder_entry_refused`) while a folder the next start would mount does not follow
[the rule for a folder entry](../reference/config.md#the-rule-for-a-folder-entry).
The release pin and the stack have not been changed at that point; when the CLI
you started has no such check, the new binary it installed makes it, before the
stack stage. It names each entry with the field and the rule. Correct the `host`
or `mount` of each named entry in `noomesh.yaml`, under
`watched_folders.folders` or `workspace`, then run the upgrade again. No flag
skips this. With `--json` the entries and reasons are in `entries`.

At the same point it prints, on stderr, a `WARNING:` line for each folder in use
that is not in
[`allowed_folders`](../reference/config.md#allowed_folders--the-folders-the-mesh-may-use).
Nothing is refused for it. Such a folder stops being used in the next release, so
add the ones you want to keep: `noo folders review` asks about each.

The node phase restarts nodes that share a model class or embedding space
one at a time, and stages the next only once the previous one serves again
(placed, healthy, lane serving, as `noo cluster class list` shows it). If it
does not within 10 min to apply plus 15 min to serve (the defaults of
[`roll_timing`](../reference/config.md#roll_timing--how-long-a-node-roll-waits-cli)),
the next node is upgraded
anyway and the roll goes on: the end of the phase names the node that is not back,
and says for how long a class had no candidate. With `--keep-served` the phase stops
there instead, and `noo upgrade --nodes --keep-served` resumes
([details](../cli/setup-and-host.md)). So with the default, a release whose agents do
not serve again is rolled through the fleet with a bounded wait at each held node;
`--keep-served` stops at the first. A node that is the only server of a class
or embedding space rolls last: the roll names it up front and says at the end how
long that class had no candidate. After the stack stage the gateway has just
restarted: while it shows nobody serving, or fewer servers of a class than before,
the roll reads again for up to 120 s, then says so and goes on. A node still missing
counts as a server of its class, so the last node serving that class waits for it, up
to the same limits and with the same outcome; `--allow-unserved` skips that wait.
With `--keep-served`, nobody serving refuses the roll instead, before the stack
stage or at the node phase. An unattended `noo upgrade --all` restarts a class's
only server without asking. To have it refuse instead (exit 6, naming the node and
its groups; checked before the stack stage and again before the first node), pass
`--keep-served`, and place the model on a second node. A full roll still restarts
the gateway, with or without the flag.

Once the nodes have reported their applies, each is checked against its
invariants from the moment its own apply was reported: a heartbeat (or
registration) from the new build that arrived before the check got to the
node counts at once, and the record it had before the restart is never
judged. The nodes' checks run together, and print in node order; a node with
no heartbeat after its apply within 75 s is judged on its last record, with a
warning. Enrolled kiosk seats are staged before the first node, so they apply
while the nodes roll, and are reported after them.

After any of the above rolls a node or the stack, `noo cluster verify` is
the post-upgrade health view: it checks every node and the controller
against their invariants (version paired with the release, certificate
state, bus principal, harness state) and names the first thing that does
not hold, rather than leaving you to read `noo cluster status` for a
verdict it does not give.

**Repo checkout:** `git pull`, then `noo stack rebuild` (dev) or
`noo stack start --dist --tag vX.Y.Z` (released images). `noo upgrade
--stack` refuses on a checkout and says so.

After the stack is up, schema migrations run inside the gateway on start;
`noo db status` shows every stamp, `noo db upgrade` applies anything
pending (mesh via the gateway's runner, then trellion's Alembic step).

Roll node agents without touching the stack: `noo cluster upgrade-agents`
(serial `noo cluster provision <node> --wait` — each node's signed bundle
over the pull rail, applied with a health-checked restart). Its old
gateway-signed binary swap is retired.

Old images: a roll removes the ones it superseded, after a preview, and
nothing else in a roll removes images (since 0.6.25, below); see
[disk-and-images.md](disk-and-images.md).

A container still running from a compose profile this stack no longer runs
(for example `noo-stunnel-ollama` after the controller stopped running its own
chat Ollama) is not a stale stack image: no roll stops it, and `noo upgrade
--stack` cannot. The roll prints `! <name> is from a profile this stack does
not run …`, and verify shows it in a `stack leftovers` WARN with the exact
`docker stop <name> && docker rm <name>`. It blocks no cleanup, and its own
image stays while it runs.

### Breaking changes to expect on upgrade

Newest first. Anything here changes behaviour on an install that already
works, so read it before you pull.

#### A roll no longer removes images by itself (0.6.25)

Up to 0.6.24 every `noo upgrade --stack` also removed noomesh images no
container used, whatever `cluster.image_retention` said, the previous
release's included. That step is gone: image retention ([disk-and-images.md](disk-and-images.md)) is the only
remover. So the first 0.6.25 roll removes nothing; it lists what the next
one would (`.noo-host-spool/image-retention-report.json`, and the
`image retention` row of `noo cluster verify --controller`). Until that next
roll, the previous release's images stay on disk.

#### A 0.6.9 Mac node and the 0.6.10 bundle (2026-10-23)

A Mac node still on 0.6.9 cannot take a bundle staged by a 0.6.10 controller:
its applier checks `agent-env` before it hands over to the CLI the bundle
carries, and refuses the two keys 0.6.10 added
(`REFUSED agent-env -- line N sets 'NODE_AGENT_BIND', which is not a key
agent-env is rendered with`, exit 65). The node keeps its previous state, and
`noo cluster verify` keeps saying `host agent v0.6.9`. From 0.6.11 the
controller withholds `NODE_AGENT_BIND` from a Mac
that reports a CLI older than 0.6.10 (or none), and the Mac applier installs
the CLI a bundle carries before it judges any kind or env key; run
`noo cluster provision <node>` once the node reports 0.6.10 to apply the
key. (`NOO_CLUSTER_TOKEN_V1`, the second key 0.6.10 added, is retired and no
longer rendered; an applier still accepts the line from an older controller.)

If your controller is already on 0.6.10, update the daemon's copy of the CLI
on the Mac by hand, then restage. `noo upgrade` in a shell updates only the
shell's copy (`~/.local/bin/noo`); the applier is root's `/usr/local/bin/noo`:

```sh
noo upgrade                                                    # on the Mac: the shell's copy
sudo install -m 755 -o root -g wheel ~/.local/bin/noo /usr/local/bin/noo
/usr/local/bin/noo --version                                   # 0.6.10
noo cluster provision <node> --wait                            # on the controller
```

#### Add-on flags moved out of `.env` (2026-09-04)

**`noo stack start` refuses to run** while `.env` still contains
`NOO_PRO_ENABLED`, `NOO_TRELLION_ENABLED`, `NOO_TRELLION_INTEL_ENABLED` or
`NOO_VOICE_ENABLED`. It prints the block to write and exits 1.

Which add-ons run is now declared once, in `noomesh.yaml`:

```yaml
addons:
  trellion: true
  evolve: true          # if you had NOO_PRO_ENABLED=1
  trellion_intel: true  # if you had NOO_TRELLION_INTEL_ENABLED=1
  voice: true           # if you had NOO_VOICE_ENABLED=1
```

Then delete those lines from `.env`. `noo onboard --only addons` does both
for you and is the shorter path.

**Why a refusal and not a fallback.** Reading the old flag as a default would
leave it in the file as dead text while the map silently decided something
else. For a licensed add-on that means it changing state on an
upgrade, with no message. The one-time stop is the smaller cost.

Two things this fixes:

- The same boolean lived in several places and they could disagree, so an
  add-on could be on in one place and silently unprovisioned in another.
  There is one declaration now.
- `addons: {trellion: false}` was not bootable on a fresh install, because
  the gateway's start-up check required tables that only trellion's
  migrations create. It asks for them only when trellion is enabled now.

A name left out of the map is **not** the same as `false`: it means "not
stated", and resolves to that add-on's own default (trellion on, the licensed
ones off).

## Reset

```sh
noo stack reset                     # clean --deep → noo onboard --skip-services → start
noo stack reset --dist --tag vX.Y.Z # the same, from released images (a fresh-install rehearsal)
noo stack reset --ci --keep-env -y  # non-interactive
```

Reset is destructive and asks you to type `reset`. It ends with the
wizard, so have your answers ready or pass `--keep-env` to keep the
current `.env`.

## Clean

```sh
noo stack clean                     # down, remove project containers, builder cache, dangling images
noo stack clean --volumes           # + named volumes (keeps hf-cache, and postgres/redis unless --deep)
noo stack clean --images            # + the built noomesh/* images (and any legacy-namespace layers still on disk)
noo stack clean --hf-cache          # + the Windows-side HuggingFace cache (/mnt/c/Users/$USER/.cache/huggingface/hub); the hf-cache volume and data-root copy stay
noo stack clean --deep -y           # everything above, wipes postgres/redis/nats under the data root, removes pki/ (after untrust-ca) and the Mesh secret files
```

`--deep` is the only clean that touches Postgres data, the PKI and
secrets. Every enrolled node will be stranded on the old CA afterwards;
plan to re-enroll them.

## Backups

Postgres is the system of record; Redis is deliberately not backed up.
The `database_backup` heartbeat task dumps it every six hours through
noo-hostd's `backup` op, and the age key that unlocks `secrets/env.sops` is backed up
alongside it under a separate passphrase. The full procedure — what is
backed up, where it should live, the restore drill, restoring onto a fresh
machine, and `noo migrate export/import` — is
[runbooks/backup-restore-secrets.md](runbooks/backup-restore-secrets.md).
A backup that never ran is an alert too, not only one that ran and failed: when the
newest success is older than the task's schedule plus two hours, the scheduler
says so as soon as it is back (before the catch-up run), and again when a
success lands. `noo backups status` and `noo cluster verify --controller` show
the age of the last good backup (files and task history, and when they
disagree), and whether the newest dump has left the machine
(`NOO_BACKUP_OFFSITE`, recorded in `.env`, read by the backup script itself so a
hostd-run backup sees it). Undecided off-site is a WARN and a weekly alert;
`noo backups setup` decides it, and `none` is an accepted answer.

Run the drill monthly:

```sh
~/.noo/scripts/restore-drill.sh     # restores the newest dump into a throwaway container
```

The script ships in the standalone deploy slice under `~/.noo`; from a
checkout, run `scripts/restore-drill.sh` there instead.

## Sharing interactive chat capacity

Set `inference.chat_slots` in `noomesh.yaml` to the number of concurrent
interactive chats **per gateway process**. Omit it or set it to zero to
disable admission control (the default). Size it for the combined concurrency
your backends sustain. Each gateway reads its settings at startup.

```yaml
inference:
  chat_slots: 4
  chat_weights:
    "user/example": 3
```

A single caller can use every free slot. When callers queue together, the
gateway grants slots in weighted round robin order, oldest request first
within each caller. In this example, with two continuously queued callers,
`user/example` receives three starts for each start by an unlisted caller.
Shares count requests, so long generations can use more GPU time. Existing
answers keep running, including streams until they finish or disconnect.

Use the authenticated actor kind and subject from request traces joined by
`/`. Machine keys bound to one user share that user's queue. Give workloads
distinct principals to schedule them independently. Weights default to one
and are clamped to 1–8. Requests without a recorded principal share one
default queue. Request labels cannot select a weight.

The limit covers interactive external, v1 and API chat through the shared
gateway failover path, including pinned requests. It excludes background
turns and other inference paths. Each caller can queue 16 requests, up to
128 total. Overflow or a wait of 15 seconds returns HTTP 429 with
`Retry-After: 1`. Backend availability checks still apply after admission.

### Lanes of one node

A class candidate `node/vllm` covers the default lane and the named vLLM lanes
of that node that serve the same model; `node/vllm:b` names a single lane, and
a lane the class names that way is that entry alone. Each lane is
its own candidate with its own slots, requests in flight, stall memory and GPU
hold, so a pool or a class that already lists the node spreads over a second
card as soon as its lane serves the same model (`noo cluster place <node> vllm
<model> --lane b --gpu 1`), with no class edit. A node-wide GPU hold or drain
takes every vLLM lane of the node out of the dynamic `chat-default` and the
derived classes; a declared class keeps its lanes listed and the held node
refuses at its own admission, so the request moves to the next candidate. A
stalled lane stands behind its sibling for five minutes. `noo cluster class list` prints one row per lane. A gateway that
predates this routes only the default lane, and an agent that predates lanes
reports none, so nothing changes until both are current.

### Lending one card of a node

A GPU hold can name cards: `noo cluster gpu hold <node> --gpu 1` lends card 1
and nothing else. Every engine whose cards touch the lent set is drained and
stopped the way a node-wide hold stops it, with the same lease, expiry and
refusal when a request is still running at the drain timeout; an engine on
another card keeps serving and keeps taking traffic, and only the lanes the
agent reports yielded leave routing. An engine started with no cards named
sits on cards `0..N-1` for `GPU_COUNT` N (default one), or on every card when
its GPU count is `all` (llama.cpp; ollama by default), so lending card 0
yields a count-one engine and lending card 1 of a node whose only engine is
that single-card one yields nothing: an engine that uses no GPU is never
held, and the hold still succeeds, and the card is marked held, so a
lane naming it does not start (`gpu_device_held`) and `noo cluster place` onto
it is refused (`gpu_held`). `noo cluster gpu release <node> --gpu 1` ends one
card's hold; a bare `release` (a force) ends everything held on the node. An
engine resumes only when none of its cards is held, and never while the whole
node is. While a card is lent the automatic yield judges the other cards
only, so a borrower on the lent card never stops an engine on another one,
and a card released without `--now` waits on its own memory before its
engines start and never moves the node to yielded. `noo cluster gpu status <node>` lists every card with its lane and
holder. The whole-node `gpu mode` stays per node. A node whose agent
predates single-card holds is refused (`gpu_card_hold_unsupported`), and a
gateway that predates them answers 404; neither widens the ask to the whole
node. Declared classes are unchanged: they rely on the held node's own
refusal and the next candidate.

### Caller affinity keeps a caller on one engine

A tool loop sends the same long prompt again each round, and the engine that
served the last round holds it in its prefix cache. A pool (or the several
lanes of one node's engine) picks by load, so the next round can land on an
engine that has to read the prompt again. A caller that sends the OpenAI
`user` field is remembered: after a request is served, the gateway keeps
which engine (url and backend key) answered; the next request from the same
caller is ranked as usual and the remembered engine is then moved to the
front, only when all of these hold:

- it is one of the class's own candidates (never the fallback tier) and stands
  no worse than the current first by the same notion the batch gate's lane
  steering uses: not degraded, healthy, available now (not stalled, not thermally
  hot, a free slot), serving, GPU not shared (the leading part of the pool's
  own ordering key, so it never lifts an engine the ranking puts behind for
  another reason than load);
- it has at most `inference.affinity_slack` (default 1, 0 to 8) more requests
  in flight than the current first, the slack applying only to an engine that
  takes concurrent requests (vLLM, or one reporting a free slot; any other
  engine must be no busier); where the quicker-replica order and the
  remembered engine differ, affinity wins only within that slack;
- the class is a pool, or the remembered engine and the first are lanes of one
  declared candidate (one node's `vllm` and `vllm:b`): the declared order of
  different candidates is never overridden.

A `node` pin keeps the node (affinity moves only among the pinned node's own
lanes), a named model keeps its class, and the batch gate's exact-lane steering
is not touched. The order behind the first candidate is unchanged, and a
request that fails over updates the memory to the engine that answered.

```yaml
inference:
  affinity_ttl_secs: 600   # 0 turns caller affinity off
  affinity_slack: 1
  affinity_min_prefix_bytes: 2048
```

A caller that sends no `user` is followed by the prompt itself: the mesh keeps
a caller's follow-up request on the engine that already read its prompt, by
`user` when sent and by the prompt's leading messages otherwise. The gateway
hashes the caller's identity, class, model, the leading system messages, the
`tools` and the reasoning settings, then each further message in turn (at most
64 messages and 256 KiB of content, nothing when the class has one candidate
of its own tier), and remembers the last two message boundaries against the
engine that answered; the next round of a tool loop contains the previous
round's whole request, so it reaches one. The system text and tools alone
never match, another caller's identical prompt does not, and a match must
cover `inference.affinity_min_prefix_bytes` (default 2048) of content. The
same bound, lifetime, slack and pin rules apply, a prompt match wins over a
`user` entry, and nothing of the prompt is stored or logged, only hashes.
Log lines carry `affinity_key=user|prefix|none`.

All three keys are read per request. The memory is per gateway process, so a
restart, or a second gateway, starts empty; it holds at most 50,000 entries (a
served request leaves up to three: its `user` key and two prompt boundaries;
the oldest goes first, across all callers) and forgets a caller after the TTL. The key is the
caller's identity (service key name or account, never a secret) with the
`user` string, the class and the model, kept as a 128-bit keyed hash; the
`user` value is not logged. Each `raw_chat_candidates` and `raw_chat_served`
line carries `affinity=hit|moved|none|skipped_standing|skipped_load`, and
`noo_chat_affinity_total{result,key}` counts the same for served requests (a
move another engine overrode, by failover or the expected-wait plan, says
`overridden`). `noo_chat_prompt_tokens_total` and
`noo_chat_cached_prompt_tokens_total{backend,node,result}` count the prompt
tokens and those the engine served from its prefix cache, per affinity result,
and a request's trace row carries the cached count (`cached_prompt_tokens`), so
same-engine routing can be judged by cache reuse. A `user` that is
absent, not a string, blank or over 128 bytes earns no `user` entry; with
`inference.affinity_ttl_secs: 0` every request is routed exactly as without the
feature. Batch items on the service-key lane may carry `user`;
a signed-in account's batch cannot choose one.

### Batch chat shares the same backends

`POST /api/inference/batches` (and `/api/external/inference/batches`) runs an
array of chat items through the same path as a single chat. Set
`inference.batch_slots` (default 8, `0` turns batches off, read at startup) to
the number of batch items that may run at once **per gateway process**, all
batches together:

```yaml
inference:
  batch_slots: 8
```

What keeps batch work off interactive callers:

- A batch item is not interactive: it skips chat admission and the expected-wait
  refusal, so it never takes a `chat_slots` place and is never sent an
  expected-wait answer.
- Each item goes to one lane (a node's backend) of its own class, taken in
  the order a single chat would try them; the fallback tier is not a lane. Each
  lane of a node's engine (`vllm`, `vllm:b`) is its own lane here, counted by its
  full backend key. The lane with the most room gets the item (ties by that
  order), and the item runs with a non-strict preference for that node so it can
  still fail over; when the node runs more than one lane of one engine in the
  class (`vllm` and `vllm:b`, not `vllm` and `ollama`), the item is also steered
  to the exact lane it was counted on (tried first among lanes that stand as
  well as it does, the rest stay as failover), so two cards on one node each
  carry at most their own cap. An item with no model hint, or with a strict
  node pin, is counted on its lane but placed by the chat path alone. A lane
  that is stalled, held, draining or not serving is not chosen while another
  lane is up. Nothing is released when no single lane has room. A lane's cap: a backend that reports its
  slots gives a batch all but one, so one slot stays free for interactive chat (a
  single-slot backend gives a batch that one); a backend that reports none counts
  as 8 for vLLM and 1 for Ollama and llama.cpp. Room is the cap minus the
  busiest of the backend's own count of open requests, this gateway's, and the
  items this gate has itself placed on the lane and not yet ended.
- The gate reads the class table once per pass, and the backend's own count as of
  that read; within a pass the placed items and this gateway's live count cover the
  difference.
- Items are released one at a time, and a released item is given a moment to
  reach its lane before the next, so a burst does not all land on one node.
- Each batch runs at most its `concurrency` (default 8, at most 16) items at
  once, and owners with queued items take turns in weighted round robin, so one
  caller's large batch does not hold up another's.
- A busy or restarting backend sends an item back to the queue (up to 3
  attempts, honouring `Retry-After` up to 30 s).
- Every item counts against its service key's per-minute request limit when
  it is released; a key at its limit waits. Before releasing, the gate re-checks at
  most every 30 seconds that the key or account is still allowed, and cancels the
  batch (`caller_no_longer_allowed`) when it is not.

A caller has at most 4 live batches and 256 items waiting or running; a batch
has at most 64 items (256 for an Operator or above on the account path). The
gate counts this gateway's own items and backend counts, so with several
gateway processes each applies `batch_slots` itself. A gateway that restarts
ends its batches: the items still queued or running fail with the code
`gateway_restarted` (safe to resubmit), finished items keep their results and
the batch ends `partial`. Results are kept for 24 hours after a batch ends.
A gateway process holds at most 256 MiB of running batches in memory (a submit over
it is `503` with `Retry-After`); the shared `defaults` of a batch are stored once.
Message text never reaches a log line, trace or metric; the gateway logs ids,
counts, codes and the reference of a refused item.

Decision items (`POST /api/inference/decisions`) are not interactive either. They
have their own bound, `inference.decision_slots` (default 4, `0` turns decisions
off, read at startup), per gateway process and all calls together. That bound is
the only one: an item goes to the same models as chat, does not pass chat
admission (`inference.chat_slots`), and counts toward the in-flight load those
models are ranked by. No slot is kept free for chat as the batch gate keeps one,
so set `decision_slots` below the slots of the engine that answers decisions, or
point the purpose at a model of its own (`noo cluster prefer decision <model>`,
or [place one for it](../cli/fleet.md#place-a-decision-model)).
When another model can be asked, a model that is silent for a third of a call's
remaining time (1 to 10 s) is left for the next one. If that time was 5 s or
more, the model also counts as stalled: later requests, chat included, try it
last for a while, and the backend failover alert is sent. A shorter silence moves
only that call on.

### A change on one gateway process reaches the others

A placement change (`place`, `unplace`, forgetting a node), a class or alias
edit and a job that becomes dispatchable (a submit, a cancel, a finished job,
`jobs resume`, `jobs undrain`) are announced on the gateways' change feed. The
process that handled the write acts at once, before the request returns; every
other gateway process drops its cached placement and class tables, or runs a
dispatch pass, as soon as the message arrives (a bus hop, then one read of the
database), instead of waiting out the 30 s cache or the 2 s tick. Those timers
stay as the fallback: with the bus down the write still takes effect on the
process that handled it, the other processes catch up when their copy expires,
and every process re-reads everything once when the bus reconnects.
`noo_feed_published_total`, `noo_feed_received_total`, `noo_feed_dropped_total`
and `noo_feed_resync_total` show it
([metrics](monitoring.md)).

## Multiple GPUs

A node with more than one NVIDIA card can run more than one vLLM engine, each
on the cards you give it, and every part of the stack reads the cards the same
way. This section ties them together; the commands are in `docs/cli/fleet.md`.

- **Cards reported.** The node agent lists each card (index, UUID, name, memory)
  in its heartbeat; `noo cluster show <node>` prints the **GPUs** table and
  `noo cluster gpu status <node>` the cards with the lane on each and who holds
  it. A node whose agent does not report cards has none to name.
- **Placing a lane on a card.** `noo cluster place <node> vllm <model> --lane b
  --gpu 1` starts a second vLLM, `vllm:b`, on card 1. The gateway stores the
  card's UUID, so reordering the node's cards does not move the lane.
- **Routing across lanes.** A class candidate `node/vllm` covers the default
  lane and every named lane serving the model; a pool spreads over the cards
  with no class edit (see "Lanes of one node"). `/api/inference` pinned to a
  node whose only running chat engine is a named lane serves from that lane:
  the default lane first, then the lanes in lane-name order.
- **Lending one card.** `noo cluster gpu hold <node> --gpu 1` lends card 1;
  engines on the other cards keep serving (see "Lending one card of a node").
- **Fit per card.** A placement bound to cards is judged against the memory of
  those cards, less what the other vLLM placements on them already claim: each
  claims `GPU_MEMORY_UTILIZATION` (default 0.9) of every card it holds. An
  engine bound to no card holds cards `0` to `N-1` for its count `N`
  (`GPU_COUNT`, set by `--gpus N`; default one; a vLLM count is a whole number,
  and a count of `all` is refused for vLLM). A pin naming a card the node does
  not report claims no card: it is judged in the pool and the report says so.
  A card that reports no memory is listed with its claims and not judged. A card
  claimed beyond its memory does not fit and the refusal names the card, for
  example `card 1 (GPU-1a2b3c4d, T4, 24.0 GB): vllm 21.6 GB + vllm:b 21.6 GB
  claim 43.2 GB of it: short by 19.2 GB`; a card claimed past its usable
  memory (memory less the GPU headroom) is tight. The shortfall is the larger of
  the pool's and the largest card's, not their sum, and the fit screen says
  which card it is. `--force` passes the verdict as it passes any other. `noo cluster fit <node>` prints one line per card
  when a placement is bound to cards. A node with no placement bound to cards
  is judged on its GPU pool alone, as before. Only vLLM is counted per card:
  `ollama` and `llamacpp` placements (which split a model across every card) are
  counted in the pool, and beside a card-bound placement the report notes that
  such an engine may load on any card.
- **Verify rows.** `noo cluster verify` has a `lane health` row for each named
  vLLM lane, whose detail begins with the lane's full key (`vllm:b=<model>:
  serving, routed`; in `--json` each row also carries `backend` and `lane`, and
  `id` stays `lane_health`): serving or on demand passes, a lane paused by a lent
  card says so and passes, and any other state warns with `noo cluster show
  <node>`. A named lane that is down is reported in its `lane health` row only,
  not again by the `lanes` row. A lane that is placed and not running warns with
  `noo cluster logs <node> --backend <lane key>`. The `gpu cards` row appears
  for any node with a card-pinned placement or a named lane. It counts an
  unpinned vLLM as holding cards `0` to `N-1`, as the fit does, and fails when
  two placements hold one card (unless both set `GPU_MEMORY_UTILIZATION` and the
  two sum to at most 1.0) or when a placement is bound to a card missing from a
  card list the node reports. It warns when the node reports no cards yet (a
  record between an agent restart and its first heartbeat) and for a named lane
  that names no card; each has a one-line remedy naming the placement's engine.
  The `vllm compute` and `backend doors` rows judge a lane as they judge the
  default lane. A node with no card-pinned placement and no named lane prints
  none of these rows.
- **Status.** `noo cluster status` prints a **gpu cards** section for a node
  with more than one card, or any named lane: one line per card with its index,
  short UUID, name, memory, the lane and model on it (or `free`, or `-` when the
  agent does not say) and a `held by` marker; `--json` adds a `cards` array to
  those nodes. A single-card node with no lane prints exactly what it did.
  The gateway's `/metrics` carries each lane's vLLM series under
  `backend="vllm:b"`, and a node agent with more than one card exports, one series per card,
  `noo_gpu_card_info{node_id,index,uuid,name} 1` (identity, never changing with
  a hold; the name is printable ASCII, at most 64 characters),
  `noo_gpu_card_held{node_id,index,uuid}` (1 while the card is lent) and
  `noo_gpu_card_memory_total_gb{node_id,index,uuid}`.

Limits: vLLM lanes are for Linux nodes with NVIDIA cards (not macOS); one model
cannot span the cards of different nodes; and a card is isolated only as far as
the container runtime honours the device request, so a process outside noomesh
that touches a card is not fenced off by it.

## Routine checks

```sh
noo health                          # gateway + postgres/nats/redis + add-ons; exit 5 if degraded
noo cluster status                  # every node: status, bus, load, running backends
noo heartbeat status                # scheduler ticking; noo heartbeat history for failed runs
noo autonomy status                 # self-healing locations enabled
noo logs errors -m 60               # warning/error lines across containers in the last hour
noo security pki status             # days left on every certificate
df -h "$NOO_DATA_ROOT"              # the disk_watermark location alerts at 85%
```

Operator alerts (node offline, quarantine, cert expiry, disk watermark,
failed heartbeat tasks) arrive on your configured channel; the
`noo autonomy locations` command lists every location. Dashboards and metrics: [monitoring.md](monitoring.md).

## Troubleshooting

| Symptom | Check | Fix |
|---|---|---|
| `noo stack start` refuses: "required secret empty" | `noo security secrets audit` | the secret store is missing a key; `noo onboard --only secrets` or `noo security secrets rotate <KEY>` |
| `start` refuses: "REFUSED: N bind-mount source(s) are missing or the wrong type" | the printed lines | run each line's `fix:`. A **missing** file or leaf gets its issuing command, e.g. `noo security pki issue-sso-key` or `noo security pki issue-service <svc>`, or `noo onboard --only enrollment` / `--only storage`. For a **directory where a file is expected** (a ghost from an earlier start), run `sudo rmdir <path>` first and then the issuing command. Start again. |
| a container dies with `read <path>: is a directory` | `ls -ld` the host source of that mount | an earlier start let Docker create the missing file as a directory. `sudo rmdir` it, produce the real file, then `noo stack start`. Since the bind-source check the launcher refuses this case before `up`. |
| `start` refuses: port in use | `ss -ltnp \| grep 8080` | another instance or stray container; `noo stack status`, or run this stack as a named instance with a port offset |
| gateway restarts in a loop | `docker logs noo-gateway --tail 200` | Postgres role password drift (`noo security secrets resync --all`), a missing cert (`noo security pki status`), or a migration failure (`noo db status`) |
| `noo health` exit 5, `nats` or `postgresql` down | `docker logs noo-nats` / `noo-postgres` | `noo stack restart nats`; for Postgres check disk and the data root permissions |
| every container `Exited (255)` after a reboot (WSL2) | `noo doctor docker` | follow the printed recovery, then `noo stack start` |
| knowledge commands answer 503 | `noo health` → `addons.trellion` | `addons.trellion: false` in `noomesh.yaml`, or `noo-trellion` crashed: `docker logs noo-trellion` |
| env change had no effect | `docker inspect <container> … Env` | `noo stack restart --force <service>` — a plain restart keeps the old env |
| a node stopped receiving jobs after NATS was recreated | `noo cluster status` bus column | `noo cluster restart-agent <node>` |
| "No backend available" | `noo cluster status` running column | nothing placed, or a backend in cooldown |
| `noo logs query` says Loki is not configured although `noo-loki` runs | `noomesh.yaml` `services.loki_url` | set it (`https://loki:3100`, the compose network name); the gateway reads `NOO_LOKI_URL` / that key, not the compose-level `LOKI_URL` |
| Grafana refuses the login, or Open Grafana answers 503 | `noo cluster verify --controller` (`grafana door`, `grafana sso`) | Grafana has no password login: open it from the console. A 503 means single sign-on is off — `noo upgrade --stack` fills `GRAFANA_ROOT_URL` |
| Open Grafana shows a certificate error (`ERR_CERT_AUTHORITY_INVALID`) on a tailnet controller | `noo cluster verify --controller` (`grafana door`) | Grafana is published straight on the tailnet IP, or nothing fronts its port. `noo upgrade --stack` adds the `tailscale serve` entry that presents the tailnet's certificate, then moves Grafana to loopback. If the roll warns that the entry could not be written, run the `tailscale serve --bg --https=3000 https://127.0.0.1:3000` line it prints (tailscaled up), then `noo upgrade --stack` again. If the row says the port carries another entry, that entry is yours: noo will not overwrite it |
| Open Grafana fails from another machine on a `local`/`all`/LAN controller | `noo cluster verify --controller` (`grafana door`) | Grafana is on the controller's loopback only. Tunnel first: `ssh -L 3000:127.0.0.1:3000 <you>@<controller>`, then Open Grafana |
| disk full | `noo logs errors`; alerts | [disk-and-images.md](disk-and-images.md) |

Emergency stop: `noo stack stop` (or, when the launcher itself cannot
run, `cd ~/.noo && docker compose -f docker-compose.cluster.yml kill` —
the compose file is in the standalone deploy slice; use the checkout
root instead on a dev box).
Crash recovery: check Docker is up, `noo doctor docker`, then
`noo stack start --recreate` — that start recreates every container.

## Reference: every `noo stack` verb

| Command | Does |
|---|---|
| `noo stack start [--profile <p>] [--pull] [--build] [--dist] [--dev] [--tag <t>]` | `scripts/noomesh-start.sh` |
| `noo stack stop [--volumes]` | `scripts/noomesh-stop.sh` |
| `noo stack restart [--profile <p>] [--force] [<service>...]` | compose restart; `--force` recreates (`--no-deps` when services are named) |
| `noo stack rebuild [<service>...] [--quick] [--no-cache] [--profile <p>] [--background]` | `scripts/noomesh-rebuild.sh`, or spool it to noo-hostd (`--background`) |
| `noo stack rebuild-status [--follow]` | the newest background rebuild result and log |
| `noo stack gpu-recover` | asks noo-hostd to put the recorded embedder and GPU exporter back on the GPU, and waits for the end |
| `noo stack status` | `docker ps -a` filtered to `noo-` |
| `noo stack logs [<service>...] [--follow] [--tail <n>]` | `docker logs` for one service, compose logs for several |
| `noo stack clean [--volumes] [--images] [--all] [--deep] [--cache] [--hf-cache] [-y]` | `scripts/noomesh-clean.sh` |
| `noo stack reset [--dist] [--tag <t>] [--ci] [--keep-env] [-y]` | `scripts/noomesh-reset.sh` |
| `noo stack install-watcher` | retired stub: the bash host watcher is gone; noo-hostd runs host commands (`noo onboard --only services`) |
| `noo stack sync-assets` | refresh the standalone deploy slice from the binary's embedded assets |
| `noo stack sandbox up [--fresh] \| status \| run <cmd>... \| rehearse \| down [--keep-data]` | a throwaway docker-in-docker stack, isolated from the live one |
| `noo stack ollama [--container <name>] [<ollama-args>...]` | `docker exec noo-ollama ollama <args>` (default `list`) |

The generated reference for the whole section, including `noo db`,
`noo logs`, `noo config` and `noo heartbeat`, is
[cli/stack-and-data.md](../cli/stack-and-data.md).
