# Stack & data

Covers: the Docker stack on THIS host — start/stop/restart/clean/status (`stack`), schema migrations (`db`), log aggregation (`logs`), runtime configuration (`config`), the folders the mesh may use (`folders`), the cron scheduler for automated tasks (`heartbeat`), token-usage summaries (`usage`), the test suite (`test`) and plugin management (`plugins`).

Does not cover: the fleet of nodes (`noo cluster`), or moving a controller between devices (`noo migrate` — `noo db upgrade` is schema migrations only).

## Disambiguation

- `noo stack` is the Docker stack on **this host** and talks to `docker` and the repo's `scripts/*.sh`, never to the gateway — so it keeps working when the gateway is broken. `noo cluster` (Fleet) is the **nodes**.
- `noo db upgrade` applies pending **schema** migrations (mesh via the gateway's native runner, memory via alembic inside trellion). `noo migrate` (Setup & host) exports and imports a whole **controller**.
- `noo config get`/`set` read and write the gateway's runtime config, which is `noomesh.yaml` on disk; `noo security posture set` (Security) is the separate allow-list of security gates in the database.
- `noo heartbeat` is the **cron** scheduler for user-facing tasks (briefings, reports, reindexes); `noo autonomy` (Fleet) is the self-healing engine; `noo proactive` (Agents & channels) is the rule-triggered notifier.
- `noo logs` reads container logs **through the gateway and node-agents** (and Loki, for `query`); `noo stack logs` reads `docker logs` on this host directly.
- `noo plugins list` finds executable `noo-<name>` shims on `PATH` (git-style); bare `noo plugins` prints its usage and exits 2. Nothing in `noo` hands off to a Python CLI: an unknown command or subcommand prints a usage error and exits 2, and Python-package plugins (`~/.noo/plugins`) are not served by this binary. `noo skills` (Fleet) runs sandboxed containers; `noo prompt-skills` (Memory & knowledge) are prompt templates.

## Recipes

### Start, watch and stop the stack

```sh
noo stack start                 # honours NOO_INSTALL_MODE: dev builds from source, dist runs released images
noo stack start --dist --tag stack-v0.2.2   # run a specific release (implies --pull)
noo stack start --recreate      # recreate every container, changed or not
noo stack status --watch 5
noo stack logs gateway --follow --tail 200
noo stack stop
```

`start` wraps `scripts/noomesh-start.sh`; `--dev` forces a one-off
source run, `--build` rebuilds first, `--profile <p>` adds a compose
profile (add-ons are not profiles you pass: the script reads the `addons:`
map in `noomesh.yaml` and composes each enabled add-on's overlay and
profile itself). `--dist` with `--dev` or `--build` is an error.

A plain `start` recreates only the containers that changed and leaves
the rest running: one whose compose config changed (image, `.env` value,
mounts), or whose secret or mounted config FILE changed (a rotated
secret, an edited `monitoring/prometheus.yml`, a new PKI leaf). Compose
does not see file contents itself, so the launcher puts a keyed digest of
each service's secret files and mounted config files (read-only config
directories under the install root or the PKI directory included, data
directories never) on the service as the label `noo.inputs`. A service is recreated when ITS inputs changed;
a service that depends on it is not, unless its own inputs changed too. (Compose 2.24.x also recreates a recreated service's dependents; newer Compose does not.) A
secret is an input of every service that mounts it, so a rotated secret
recreates all its readers. The start says what it did: `Containers: 13
running, 0 recreated`, or `recreated gateway: its inputs changed (secret
noo_jwt_secret)`; without its record of the last start it says `cannot
name what changed: no previous record` (and recreates nothing for that). `--recreate` recreates every
container, changed or not. `noo upgrade --stack` runs this same plain
start, so a roll keeps every container whose inputs did not move (nats,
redis, model-cache and the monitoring set, unless the release moved their
image or config); `noo upgrade --stack --recreate` recreates them all. A
config directory
over 16 MiB is not fingerprinted (the start says so), and a change there
needs `--recreate`. The digest key is `~/.config/noo/start-inputs.key`
(0600, made on first use). `noo stack restart --force` and `noo stack
rebuild` put the same labels on what they recreate, so the next plain
start does not recreate it again. `noo onboard` ends with this same plain start
(`Stack in line with what onboard wrote: N recreated (...)`), after its
last write (self-node certificate, NATS user, service keys, model), so the
first `noo stack start` after onboard recreates nothing. `status`
is native `docker ps` — `service | state | since | image | ports` for
every `noo-*` container, `N of M containers not running` when something
is down, and `no containers` with a hint when nothing is. It exits 1 when a
container is crash-looping (`restarting`), `dead`, or `exited` and not a
declared one-shot that exited 0, and it names each (`exited and not a
finished one-shot: ...`; `--json` lists them under `failed`). The declared
one-shots are `config/oneshot-services.txt` (the build-only base images and
the evolve add-on's route copier); the roll summary of `start`, `restart`
and `noo upgrade` reads the same list, so the two agree. `logs` with one
service is `docker logs`; with none or several it is compose logs.
`stop --volumes` also removes the volumes. See
[the operator manual](../operating/operator-manual.md).

### Pick up changed env or secrets

```sh
noo stack restart --force gateway trellion
```

A plain `restart` keeps the **old** container environment, so a rotated
secret or a changed `compose_env` value never reaches the process;
`--force` recreates the containers (`up -d --force-recreate`) instead.
Name services to limit the blast radius; without names the whole stack
recreates. With names, `restart` exits 1 and says `not running after the
restart: ...` unless each one is up right after it. A running service counts
as up, a one-shot still running included; a listed one-shot that has exited 0
counts as done, and any other exit code of one is shown (`exited 3`). The list
is `config/oneshot-services.txt`: it decides, not the restart policy, and an
add-on's one-shot needs a line there too.

### Rebuild images from source

```sh
noo stack rebuild                     # everything, in the foreground
noo stack rebuild gateway --quick     # one service
noo stack rebuild --background        # queue it for noo-hostd and get your terminal back
noo stack rebuild-status --follow
```

Foreground rebuilds run `scripts/noomesh-rebuild.sh` (`--no-cache`,
`--profile`, `--gateway-engine`/`--node-engine` are foreground-only).
`--background` needs noo-hostd running (the controller-mode user unit
`noo onboard` installs at a terminal or with `--ci --root-ok`; plain `--ci` skips it; `systemctl --user status noo-hostd`) — otherwise
it refuses and points at `noo onboard --only services` — and drops a
`stack-rebuild` job into `.noo-host-spool/` for hostd to run; the same
job shows in the dashboard under Self-Regulation → Host Operations.
`rebuild-status` prints `stack rebuild <status> at <ts> · rc <n>` and
the last lines of the log (`log_tail` with `--json`), or
[why the log is not read](../operating/runbooks/backup-restore-secrets.md#is-not-read-with-a-file-of-the-spool)
(`log_not_read`).

### Put services back on the GPU

```sh
noo stack gpu-recover
```

When the NVIDIA driver loses the card, or the GPU does not answer at a start,
the stack runs without it: the embedder on CPU or held, the GPU exporter left
out. Once the card answers again, the gateway puts those two back on it by itself,
when no chat or embed is in the way
([how it decides](../operating/runbooks/host-updates.md#how-the-gateway-moves-them-back)).
`gpu-recover` asks noo-hostd for it now, without a whole start and without
looking at chats, waits for the end, and says what became of
each: back on the GPU, still without it, not touched, on CPU again, or failed. It
exits 0 only when nothing is left without the GPU, or nothing was recorded. It
runs on the controller only and changes nothing while the card does not answer;
a driver that lost its card needs a reboot of the host, and then `noo stack
start`. `NOO_COMPOSE_GPU=0` keeps the embedder on CPU, so it is not recovered:
the command warns and exits 1. See
[host updates](../operating/runbooks/host-updates.md).

### Clean up, or start over

```sh
noo stack clean                  # containers, orphans, dangling images, build cache
noo stack clean --volumes -y     # also this project's volumes (keeps hf-cache, postgres, redis and noo-data)
noo stack clean --deep -y        # also postgres/redis/nats data, the PKI, the Mesh secret files, every unused image on the host
noo stack reset --dist           # deep clean → noo onboard → start from released images
```

Every flag that deletes something asks for confirmation (`-y` skips;
`--json` or a pipe refuses rather than blocks). `--volumes`, `--all` and
`--deep` stop the self-heal daemons first. `--deep` is not "everything": it
keeps `.env`, the model cache, the rest of the data root, the age key and
any non-Mesh file in `secrets/`. Its image prune is host-wide, not only
noomesh's images. With `noo` on PATH, `--deep` untrusts the old CA from the
OS store before it deletes the PKI dir, so a browser does not keep a stale
root. To return a machine to "never installed", see
[Start over](../getting-started/start-over.md). `reset`
chains a deep clean, `noo onboard --skip-services` (`--ci` for the
non-interactive wizard, `--keep-env` to keep `.env`) and `noo stack
start`; on a TTY the script asks you to type `reset`.

### Check and apply schema migrations

```sh
noo db status         # local: gateway container health + every migration stamp (exit 1 if one is missing)
noo db current        # via the gateway: mesh / memory / evolve stamps, pending count
noo db history        # the mesh chain with applied/pending markers
noo db upgrade        # apply the pending mesh chain, then trellion's memory step
```

`upgrade` posts `/api/db/migrations/apply` (admin role) and prints `mesh
migrated <a> → <b>` or `mesh up to date at <rev>`, then execs trellion's
migration step (`memory migrated by noo-trellion`, `both chains at
head`). It applies the **whole** pending chain — `upgrade <rev>` for a
partial upgrade is refused (exit 2), exactly like the gateway does at
boot. `db stamp` is always refused: version stamps are owned by the
runners, and the command prints the manual `psql` recipe for when you
really mean it. `db verify-plane` runs `scripts/verify-privilege-plane.sh`
against a database and needs the checkout.

### Read and change runtime config

```sh
noo config show                        # the local noomesh.yaml as the file declares it
noo config get autonomy                # one section from the running gateway
noo config set autonomy '{"enabled": true}'
noo config export-effective -o effective.yaml
```

A section is any top-level key of `noomesh.yaml`; `set` deep-merges an
object into it, writes the **file** under a lock and refreshes the
gateway's cache, and audits the changed keys (never the values). Scalars
and arrays overwrite; an unknown section is created. `config set cli
'{"color":"never"}'` is local and persists CLI preferences. `export-
effective` is a best-effort snapshot of the runtime state — autonomy
locations, KB rules and grants — meant for reading, not for seeding.
See [config.md](../reference/config.md); some settings are
[written only by an admin person](../reference/config.md#settings-only-an-admin-person-writes).

### Choose the folders the mesh may use

```sh
noo folders list                       # the list, and the folders in use that are not on it
noo folders review                     # a yes or no for each of those, then one write
noo folders allow /srv/notes           # read only
noo folders allow /srv/out --write     # an agent may write there without asking each time
noo folders remove notes               # by name or path; the files stay
```

The list is `allowed_folders` in `noomesh.yaml`. Run these on the controller,
signed in as an admin person. `allow` sets the entry as the command says, so
without `--write` a listed folder becomes read only. `--json` works for all but
`review`, which asks questions. What a listed folder may be, and where a folder
that is not listed is warned about, is in
[config.md](../reference/config.md#allowed_folders--the-folders-the-mesh-may-use).

### Schedule a recurring task

```sh
noo heartbeat add "Weekly research" "0 8 * * 1" --action research_report --prompt "…" --channel telegram --recipient 123456789
noo heartbeat list
noo heartbeat run weekly_research        # now, synchronously; prints the result text
noo heartbeat history --task-id weekly_research
noo heartbeat toggle weekly_research --off
noo heartbeat set-schedule weekly_research "0 9 * * 1"   # move it; channels, recipients and config stay
noo heartbeat export --output tasks.json # and import <file> on another controller
```

The schedule is a **cron** expression (five fields; the gateway prepends
seconds) in the scheduler's timezone (`NOO_HEARTBEAT_TZ`, else the
`heartbeat.tz` key). The id is derived from the name
(`weekly_research`). Re-adding the same name replaces the whole task, so to
change only when it runs use `noo heartbeat set-schedule <task-id> "<cron>"`.
Actions come from `GET /api/heartbeat/actions` — `daily_briefing`,
`cluster_health`, `rag_reindex`, `memory_cleanup`, `idle_scaledown`,
`cert_auto_rotate`, `research_report`, `custom_prompt` (the default) and
others; some need the trellion-intel add-on, and `import` warns about
any task whose action is unavailable on this install. `run` prints
`task <id>: success (<ms>ms)` and the task's result text for quick native
actions; LLM or delegated actions answer `task <id>: queued — run <id>` and
finish in the background (`history --run <id>`). A task that deletes data,
written by an agent or the MCP door, is filed as a proposal instead:
`heartbeat proposals [<id>]` lists them and `approve` / `reject` decide them
at a terminal (people only). `remove` asks for confirmation.

A scheduled summary or report action (`daily_briefing`, `chat_digest`,
`conversation_summarize`, `news_scan`, `goal_review`, `research_report`,
`research_and_send`) runs unattended, so its prompt says that nobody can
answer a question. If its answer opens by declining the task with no report after it (no heading or table; bullets do not count), or is short and
ends by asking leave ("Shall I proceed?"), the gateway retries once with a
corrective line. A second such answer is recorded as an `error` run with the
reason `unattended_non_answer: declined` or `unattended_non_answer: asked_to_proceed`
and is not delivered to any channel. For a scheduled run it raises the usual
failed-task operator alert (at most one per hour per task); a manual
`noo heartbeat run` returns the error to the caller instead. A long result
that merely ends with a courtesy question is delivered without that closing question.
The check is English-only and deliberately narrow. `channel_message` and
`custom_prompt` are not checked. A summary's operator alert record now follows
the task in the prompt and is written into the summary.

### Find errors across the stack

```sh
noo logs errors -m 30                         # warnings and errors, every container, last 30 min
noo logs tail noo-ollama -n gpu-2 -l 200 --grep "CUDA"
noo logs containers
noo logs status                               # is Loki reachable? (only `query` needs it)
noo logs query '{container="noo-gateway"} |= "401"'
```

`errors`, `tail` and `containers` fan out to the node-agents over Docker
and work with Loki down; `-n` on `tail` is the **node**, `-l` the line
count. `tail --grep <regex>` filters the lines. `search [<text>]`
searches the fleet's logs in Loki by node, name, level and time window
(`--since`, `--until`); with Loki down it fails with the gateway's 503 and
has no scan fallback. `query` is raw LogQL against Loki. `noo usage -m 2026-08 -g model`
is the other read-only report here: token totals for a month (or
`--all-time`) grouped by `node|model|backend|source|user|consumer|day` (`-g`).

### Run the test suite (checkout only)

```sh
noo test run -k "test_auth" --no-failfast
noo test run --integration
noo test coverage --html
```

Spawns the repo's pytest (`$VIRTUAL_ENV`, else `venv/bin/python`) at the
checkout root; failfast is on by default and integration tests are
skipped unless `--integration`. See [testing.md](../development/developer-guide.md).

## Related guides

- [../operating/operator-manual.md](../operating/operator-manual.md) — what runs where, compose profiles, daily operations and troubleshooting
- [../reference/config.md](../reference/config.md) — every `noomesh.yaml` key
- [../reference/env.md](../reference/env.md) — every environment variable
- [../operating/monitoring.md](../operating/monitoring.md) — Prometheus, Grafana, health endpoints
- [../operating/monitoring.md](../operating/monitoring.md) — metrics, Grafana and the gateway `/metrics` endpoint
- [../development/developer-guide.md](../development/developer-guide.md) — project structure, conventions, running and writing tests

## Command reference

<!-- BEGIN GENERATED: cli-reference section="Stack & data" — do not edit; regenerate with scripts/gen-cli-docs.py -->
### `noo stack` — The Docker stack on THIS host: start/stop/restart/clean/status (the fleet is `cluster`)
| Command | Arguments | What it does |
|---|---|---|
| `noo stack status` | `[-w\|--watch [<secs>]]` | Show stack container status (from docker ps) |
| `noo stack logs` | `[<service>...] [-f\|--follow] [--tail <n>]` | Show container logs for one service or compose logs for many |
| `noo stack restart` | `[--profile <p>] [--force] [<service>...]` | Restart services by status name or add-on key; --force recreates (reloads env, secrets) |
| `noo stack start` | `[--profile <p>] [--pull] [--build] [--dist] [--dev] [--tag <tag>] [--recreate]` | Start the stack; recreates only the containers whose inputs changed, --recreate all |
| `noo stack stop` | `[--volumes [-y\|--yes]]` | Stop the stack; --volumes deletes the database and every volume, after a typed confirm |
| `noo stack rebuild` | `[<service>...] [-q\|--quick] [--no-cache] [--profile <p>] [--gateway-engine <e>] [--node-engine <e>] [-b\|--background]` | Rebuild stack images in the foreground, or queue it for noo-hostd with --background |
| `noo stack rebuild-status` | `[--follow]` | Show the latest background stack-rebuild result and log |
| `noo stack gpu-recover` | — | Put the embedder and the GPU exporter back on the GPU after it was lost |
| `noo stack monitoring status` | — | Show whether Grafana, Loki and Tempo run (full or lean) and where that is set |
| `noo stack monitoring on` | — | Run Grafana, Loki and Tempo again, on their kept data; recreates gateway and worker |
| `noo stack monitoring off` | — | Stop and remove Grafana, Loki and Tempo; their data is kept; recreates gateway and worker |
| `noo stack clean` | `[--volumes] [--images] [--all] [--deep] [--cache] [--hf-cache] [-y]` | Remove Docker resources; asks for confirmation, -y answers every prompt too |
| `noo stack sync-assets` | — | Refresh the standalone deploy slice from this binary's embedded assets |
| `noo stack reset` | `[--dist] [--tag <tag>] [--ci] [--keep-env] [-y]` | Deep clean, onboard and restart the stack; destructive, confirms (-y) |
| `noo stack sandbox` | `<up [--fresh]\|status\|run <cmd>...\|rehearse\|down [--keep-data]>` | Manage a throwaway docker-in-docker Mesh stack isolated from live |
| `noo stack ollama` | `[--container <name>] [<ollama-args>...]` | Run an ollama command inside the noo-ollama container (default: list) |

### `noo db` — Schema migrations: mesh via the gateway's native runner, memory via alembic in trellion
| Command | Arguments | What it does |
|---|---|---|
| `noo db status` | — | Show gateway health and every migration stamp (mesh/trellion/evolve); --json supported |
| `noo db verify-plane` | `[<db>]` | Run scripts/verify-privilege-plane.sh against a database (default noo) |
| `noo db current` | — | Show the migration stamp of each system (mesh runner, trellion alembic, evolve) |
| `noo db history` | — | List the mesh runner's ported chain with applied/pending markers, plus other stamps |
| `noo db upgrade` | `[heads]` | Apply pending mesh migrations via the gateway, then trellion's memory step |

### `noo logs` — Log aggregation
| Command | Arguments | What it does |
|---|---|---|
| `noo logs errors` | `[-c\|--container <container>] [-m\|--minutes <min>] [-n\|--limit <limit>] [--node <id>] [--name <n>] [--source <s>] [--since <t>] [--until <t>]` | List recent warning/error lines across the fleet (Loki, else a container scan) |
| `noo logs tail` | `<container> \| -c\|--container <container> \| --name <n> [-l\|--lines <lines>] [-n\|--node <node>] [--source <s>] [--since <t>] [--until <t>] [--grep <regex>]` | Print the last N log lines of one container or unit, optionally on a given node |
| `noo logs search` | `[<text>] [-n\|--node <node>] [--name <n>] [-c\|--container <c>] [--source <s>] [--level <l>] [--since <t>] [--until <t>] [-l\|--limit <n>] [--newest] [-q\|--query <logql>]` | Search the fleet's logs in Loki by node, name, level, time window and text |
| `noo logs containers` | `[-n\|--node <node-id>]` | List Docker containers across cluster nodes via the node-agents |
| `noo logs query` | `<logql> [-l\|--limit <limit>]` | Run a raw LogQL query against Loki and print streams and lines |
| `noo logs status` | — | Report Loki connectivity and node-registry availability |

### `noo config` — Runtime configuration
| Command | Arguments | What it does |
|---|---|---|
| `noo config get` | `[<section>\|cli]` | Print gateway runtime config, whole or one section; `cli` reads this machine's prefs |
| `noo config set` | `<section> <updates-json>` | Update a gateway config section from JSON (no confirm); `cli` writes local prefs |
| `noo config launch-render` | `compose-env \| addons \| override \| systems \| monitoring \| postgres-memory [<file>]` | Hidden: render one noomesh.yaml section for the launcher scripts (internal) |
| `noo config launch-check` | `bind-sources [--data-root <dir>] [--no-deps] [--skip <service>]... [<service>...] \| system-credentials [<noomesh.yaml>] \| secrets-at-rest [<dir>] \| state-root [<dir>]` | Hidden: pre-start refusals: bind sources, credentials, plaintext secrets, closed volume |
| `noo config show` | `[--config <path>]` | Print noomesh.yaml: --config, $NOO_CONFIG, ./noomesh.yaml, ~/.config/mesh/config.yaml |
| `noo config export-effective` | `[-o <file>]` | Export the effective runtime config (autonomy + KB rules/grants) as YAML |

### `noo folders` — The folders of this controller the mesh may use: list, allow, remove, review
| Command | Arguments | What it does |
|---|---|---|
| `noo folders list` | — | List the allowed folders, and the folders in use that are not on the list |
| `noo folders allow` | `<path> [--write] [--name <name>]` | Put a folder on the list, read only unless --write; set again, it replaces the entry |
| `noo folders remove` | `<name\|path>` | Take a folder off the list; the files in it stay as they are |
| `noo folders review` | — | Ask about each folder in use that is not on the list, then write the list once |

### `noo heartbeat` — Cron scheduler for automated tasks
| Command | Arguments | What it does |
|---|---|---|
| `noo heartbeat status` | — | Show heartbeat scheduler state, task counts and last tick age |
| `noo heartbeat list` | — | List configured heartbeat tasks with schedule, action and next run |
| `noo heartbeat run` | `<task-id>` | Run a heartbeat task now; quick tasks print their result, slow ones are queued to history |
| `noo heartbeat history` | `[<task-id>] [--task-id <id>] [--run <run-id>] [--limit <n>]` | Show recent heartbeat task runs, optionally filtered by task or a run id prefix |
| `noo heartbeat export` | `[--output <file>]` | Export all heartbeat tasks as portable JSON, stripping run timestamps |
| `noo heartbeat toggle` | `<task-id> [--on\|--off]` | Flip or explicitly set a heartbeat task's enabled state |
| `noo heartbeat set-schedule` | `<task-id> "<cron>"` | Change only a heartbeat task's schedule; channels, recipients and config stay as they are |
| `noo heartbeat proposals` | `[<proposal-id>]` | List task proposals; with an id, every field and a diff against the live task |
| `noo heartbeat review-existing` | — | After an upgrade: approve existing tasks and saved recipients one by one (people only) |
| `noo heartbeat approve` | `<proposal-id>` | Approve a task proposal at a terminal (shows it all; type the task id; people only) |
| `noo heartbeat reject` | `<proposal-id> [--reason <text>]` | Reject a task proposal; nothing is created or changed |
| `noo heartbeat add` | `<name> <schedule> [--action <a>] [--prompt <p>] [--channel <c>] [--recipient <r>]` | Add a scheduled heartbeat task with an id derived from its name |
| `noo heartbeat import` | `<file>` | Import heartbeat tasks from an export file and reload the scheduler |
| `noo heartbeat remove` | `<task-id> [-y]` | Delete a heartbeat task; destructive, asks for confirmation (-y) |

### `noo usage` — Token-usage summary
| Command | Arguments | What it does |
|---|---|---|
| `noo usage` | `[-m <YYYY-MM> \| --all-time] [-g node\|model\|backend\|source\|user\|consumer\|day]` | Show token-usage totals for a month or all time, grouped by a dimension |
| `noo usage me` | `[-p\|--period day\|week\|month] [-u\|--user <user>]` | Show your token spend this period: node, cloud and harness apart, and your allowance |

### `noo plugins` — Plugin management
| Command | Arguments | What it does |
|---|---|---|
| `noo plugins list` | — | List executable noo-<name> shim plugins found on PATH and in the plugins dir |
<!-- END GENERATED -->
