# Configuration Reference

`noomesh.yaml` is the configuration file for everything that is not a
secret, not a security gate, and not needed before the stack can start.
The Rust gateway, the Python workers and the `noo` CLI all read the same
file. This page lists every section, then explains where a value belongs
when it is *not* a YAML key — secrets, posture
gates, bootstrap flags and compose interpolation.

See what your install is running with:

```bash
noo config show                 # the local file, resolved from --config / $NOO_CONFIG / search path
noo config get [section]        # what the gateway has loaded, as JSON
noo config export-effective     # effective runtime config (autonomy + KB rules/grants) as YAML
```

## Where the file is found

| Reader | Search order |
|---|---|
| Rust gateway (`gateway-rust/src/config.rs`) | `/app/noomesh.yaml` (the compose mount), then `noomesh.yaml` in the working directory; `NOO_CONFIG_PATH` overrides for the write path used by `noo config set` |
| `noo` CLI (`noo-cli/src/commands/config.rs`) | `--config <path>` → `$NOO_CONFIG` → `./noomesh.yaml` → `~/.config/mesh/config.yaml`; a missing explicit path is an error |
| Python workers (`src/noomesh/config.py`) | explicit path → `$NOO_CONFIG` → `./noomesh.yaml` → `~/.config/mesh/config.yaml` |
| launcher (`scripts/lib-config.sh`) | `$NOO_CONFIG_FILE` → `./noomesh.yaml` → `$HOME/.config/noo/noomesh.yaml` |

**The launcher's search path is not the same as the CLI's or the Python
workers'.** It uses a different environment variable (`NOO_CONFIG_FILE`,
not `NOO_CONFIG`) and a different fallback directory
(`~/.config/noo/noomesh.yaml`, not `~/.config/mesh/config.yaml`). In
practice both usually resolve to the same `./noomesh.yaml` in the working
directory, but an install relying on either fallback location, or on the
env var to point somewhere else, will see the launcher and the CLI/workers
read two different files. Do not assume they are interchangeable.

Every section has defaults; a missing key never breaks startup. If no file
is found the gateway logs `No noomesh.yaml found, using defaults`.

## Precedence

For any setting that exists both as an environment variable and as a YAML
key, the gateway resolves it with `config::env_or_yaml` (and the Python
side with the same rule):

1. the environment variable, if set and non-empty — the **override**
   (set in `.env`, by compose, or by the DB security posture at boot)
2. the YAML key — the documented **default** for this install
3. the compiled-in default

A handful of settings have one more layer in front: a row in the
`noo_settings` table (behavioural flags and `NOO_HEARTBEAT_TZ`), which the
gateway re-reads every 15 s. See [Behavioural flags](#behavioural-flags).

Security invariants — gateway auth and strict cluster-token verification —
are not configurable at all: always on, fail-closed.

## Change a value

```bash
noo config set services '{"loki_url": "https://loki:3100"}'
```

`noo config set <section> <json>` deep-merges the object into that section
of the gateway's `noomesh.yaml` and rewrites the file (`PUT
/api/config/{section}`, write scope). Values that readers capture at
process start — everything resolved through `env_or_yaml`, the watched
folders, the systems manifest — take effect after
`noo stack restart gateway`; the dashboard shows a restart banner when a
change needs one.

Do not put a security gate here: `noo config set` needs only write scope,
so a gate in the YAML could be flipped by the accounts it constrains. Gates
are posture (below).

### Settings only an admin person writes

Over the API these are written only by an **admin person**, signed in with
`noo auth login`, through `PUT /api/config/{section}` and `PUT /api/settings`
alike:

| Setting | What it decides |
|---|---|
| `tools.allowed_paths` | paths the file tools may read |
| `workspace.enabled`, `workspace.host`, `workspace.mount`, `workspace.path` | the directory the file tools may write |
| `watched_folders.enabled`, `watched_folders.folders` | folders the file tools may read, and write where `writable` is set |
| `security.high_risk_tools`, `security.medium_risk_tools` | what the worker's tool risk classifier reads |
| [`compose_env`](#compose_env--values-compose-interpolates), every key | what the stack's compose files are given |
| [`allowed_folders`](#allowed_folders--the-folders-the-mesh-may-use), the whole list | the folders the mesh may use |

A value that replaces one of these sections as a whole, `null` included, is a
write of the settings listed for it.

Any other role, a cluster credential, a service, an MCP door token and an
agent's run are refused `403` with the reason, which `noo config set` prints.
One such setting in a `PUT /api/settings` body refuses the whole body. A
`watched_folders` entry is also added or removed through
`/api/v1/settings/user-dirs`, by a person; a `writable` one by an admin person.

The body of either route is a JSON object; anything else is refused `400` and
nothing is written. `PUT /api/config/allowed_folders` takes a list instead.

### The gateway has to be able to write the file

`noomesh.yaml` is bind-mounted into the gateway, which runs as **uid 65532**.
The file is created by the operator, so it starts out `0644` owned by their
uid and the gateway cannot write it. `noomesh-start.sh` fixes that on every
start — group `65532`, mode `0660`, applied through a throwaway root container
because a host `chgrp` needs gid-65532 membership the operator usually lacks.
The operator keeps ownership and their own write access.

If it could not (the launcher says so, and `noo config set` answers a 500 that
names the command), run:

```bash
sudo chgrp 65532 noomesh.yaml && sudo chmod 660 noomesh.yaml
```

(The launcher does the same through its throwaway helper container: the
stack's own nginx image by digest, no network, only that one file mounted. It
never uses Docker Hub.)

**The write is not crash-atomic on a dist install, and this is deliberate.**
The gateway prefers a temp file plus `rename`, but `rename(2)` onto a *file*
bind-mount returns `EBUSY` regardless of permissions — so when `noomesh.yaml`
is mounted as a file, the gateway rewrites the inode in place instead and logs
once that it did. Concurrent writers are still serialized: the lock is an
`flock` on the **directory** holding `noomesh.yaml`, which needs only read and
execute permission, has a stable inode across any rename, and exists before the
config file does. (A lock on the config *file* would be wrong here — the write
path can replace that file, leaving the winner holding a lock on an orphaned
inode.) Only a crash *during* a write could truncate the file. To get atomicity
back, mount the directory that contains `noomesh.yaml` rather than the file.

## Sections

Types and defaults are what the Rust loader (`gateway-rust/src/config.rs`)
and the Python models (`src/noomesh/config.py`) declare; the *Read by*
column says which side actually consumes the key.

### `addons` and `addon_delegation` — which add-ons run, and what they may do (gateway + launcher)

`addons` is a map of add-on name to a boolean. The launcher composes each
enabled add-on's overlay from it; the gateway's add-on registry
(`gateway-rust/src/addon_registry.rs`) registers each enabled HTTP add-on at
startup from the route manifest its image delivers. Both read the same file.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `addons.<name>` | bool | the add-on's own polarity (trellion and identity on, the rest off) | Switch the add-on on or off. A name the stack does not ship is off until you set it `true`; set it with `noo addons enable <name>`. |
| `addon_delegation.<name>.tasks` | bool | `false` | Let the add-on create and steer a present person's tasks. Takes effect only if the add-on's manifest also declares `delegate: "tasks"`; both are required. |

An enabled add-on is registered only if its signed lock was verified for this
stack; one that is enabled with no verified lock is refused, with an error that
names `noo addons upgrade <name>` (see
[development/addons.md](../development/addons.md#registration)).

`addon_delegation` is a separate section on purpose: `addons` stays a plain
`name: bool` map that the launcher and older releases read, and a switch that
widens what an add-on may do for a person is its own admin-only entry (writing it
through `PUT /api/config/addon_delegation` needs an Admin login, never a cluster
credential). It is not a posture row: delegation is off by default, so no install
is stranded, and its keys are add-on names a fixed posture catalog cannot list.
The gateway reads the file at startup, so restart the gateway after editing.

```yaml
addons:
  yourthing: true
addon_delegation:
  yourthing:
    tasks: true
```

`addon_trust.<name>` (`registry`, `keys`) holds the signing keys you trust for an
add-on the stack does not ship; it is read by the CLI (`noo addons trust-key`,
`untrust-key`) and is an admin-only config section like `addon_delegation`.
`addon_trust.<name>.dev_keys` (`{key, dev: true, expires_at}` records, written by
`trust-key ... --dev --expires <dur>`) holds temporary development keys for that
add-on on this mesh only; each is refused after its UTC `expires_at`.
`noo addons set <name> --delegate tasks|off` writes `addon_delegation.<name>.tasks`.

### `services` — endpoints (gateway + workers)

Topology only — credentials stay in the secret store. Each key's env
override is listed.

| Key | Env override | Default | Purpose |
|---|---|---|---|
| `database_url` | `DATABASE_URL` | `postgresql://noo:noo@postgres:5432/noomesh` | gateway Postgres DSN (compose injects the `noo_app` credential); `sslmode=verify-full`, the cluster CA and the client certificate are added from `NOO_TLS_*` where the DSN does not name its own |
| `nats_url` | `NATS_URL` | `tls://nats:4222` | NATS server; the bus serves mTLS only (`state.rs`, `preflight.rs`) |
| `redis_url` | `REDIS_URL` | `rediss://redis:6379` | Redis (optional: without it, rate limiting and caching are disabled) |
| `ollama_url` | `OLLAMA_URL` | `https://stunnel-ollama:11434` | static Ollama fallback when no mesh backend answers; ollama has no TLS of its own, so its door is the stunnel sidecar (the old `http://localhost:11434` default was dead inside the container) |
| `gateway_url` | `NOO_GATEWAY_URL` | `https://localhost:8080` | the gateway's own advertised URL (agent cards, MCP proxies, bootstrap) |
| `prometheus_url` | `NOO_PROMETHEUS_URL` | `https://prometheus:9090` | metrics source for autonomy evaluators |
| `alertmanager_url` | `NOO_ALERTMANAGER_URL` | `https://alertmanager:9093` | Alertmanager for `noo_alerts_list` (read-only; same mTLS identity as Prometheus) |
| `loki_url` | `NOO_LOKI_URL` | `""` | the env wins; compose sets it to `https://loki:3100`, so this is the fallback for a gateway run outside compose. Empty in both = `noo logs status` "not configured" |
| `nvidia_exporter_url` | `NVIDIA_EXPORTER_URL` | `https://nvidia-exporter:9400/metrics` | GPU metrics |
| `embedding_url` | `PAGEINDEX_EMBEDDING_URL` | `""` → `https://stunnel-ollama:11434` (ollama-first; the stunnel-fronted door) | the one embedder every embed call uses |
| `embedding_backend` | `PAGEINDEX_EMBEDDING_BACKEND` | `ollama` | the wire format: `ollama` (`/api/embed`), `openai` (`/v1/embeddings`), `tei` (`/embed`, a legacy wire format only: no TEI engine ships since 0.6.30) |
| `embedding_model` | `PAGEINDEX_EMBEDDING_MODEL` | `""` | sent in the body for `ollama` / `openai`; `tei` pins its model server-side |
| `embedding_dim` | `EMBEDDING_DIM` | `0` | expected vector width. `0` means **unknown**, and the dimension-mismatch check is skipped entirely — leaving this key out of the YAML (or setting it to `0`) turns that check off. Set it to the real width to have preflight refuse embed writes that don't match the store's `vector(N)` columns |
| `embedding_extra_urls` | `PAGEINDEX_EMBEDDING_EXTRA_URLS` | `""` | comma-separated extra static embed endpoints, same model and format as `embedding_url`. The gateway spreads embeds (least in-flight, round-robin ties) over every healthy mesh node **and** every static endpoint; a target that fails is skipped for 30 s. Used to declare the optional CPU embedder |
| `stt_url`, `stt_backend`, `stt_model`, `stt_api_key_env` | `NOO_STT_URL`, `NOO_STT_BACKEND` (`openai` \| `whisper`), `NOO_STT_MODEL`, `NOO_STT_API_KEY_ENV` | — | speech-to-text provider (the voice add-on's `whisper` service by default) |
| `tts_url`, `tts_backend`, `tts_voice`, `tts_api_key_env` | `NOO_TTS_URL`, `NOO_TTS_BACKEND` (`openai` \| `piper`), `NOO_TTS_VOICE`, `NOO_TTS_API_KEY_ENV` | — | text-to-speech provider |

There is no mesh routing for embeddings (unlike rerank): `noo onboard`
writes the values that match the deployed profile.

### `worker` — Python worker limits

| Key | Env | Default | Purpose |
|---|---|---|---|
| `global_concurrency` | `NOO_WORKER_GLOBAL_CONCURRENCY` | `32` | total in-flight handler cap (Python) |
| `timeout_secs` | `NOO_WORKER_TIMEOUT_SECS` | `120` | NATS request timeout, both sides |
| `rss_limit_mb` | `NOO_WORKER_RSS_LIMIT_MB` | `0` | restart ceiling; `0` = disabled |

### `inference` — token budget (gateway agent loop)

| Key | Env | Default | Purpose |
|---|---|---|---|
| `vllm_max_model_len` | `VLLM_MAX_MODEL_LEN` | `16384` | context window the loop budgets against |
| `vllm_max_tokens` | `VLLM_MAX_TOKENS` | `4096` | output reserve; keep ≥ 256 for thinking models |
| `batch_slots` | — | `8` | batch chat items (`POST /api/inference/batches`) that may run at once on this gateway, all batches together; `0` turns batch inference off. Read at startup; see [Sharing interactive chat capacity](../operating/operator-manual.md#sharing-interactive-chat-capacity) |
| `decision_slots` | — | `4` | decision items (`POST /api/inference/decisions`, `/api/external/decisions`) that may be with a model at once on this gateway, all calls together; `0` turns decisions off. Items go to the chat models without chat admission (`chat_slots`) and count toward those models' in-flight load. Read at startup; see [Decisions](api.md#decisions-routesdecisionsrs) |
| `affinity_ttl_secs` | — | `600` | how long a caller (by its `user`, else by its prompt's leading messages) stays tied to the engine that last served it; `0` turns caller affinity off. Per gateway process, read per request; see [Caller affinity](../operating/operator-manual.md#caller-affinity-keeps-a-caller-on-one-engine) |
| `affinity_min_prefix_bytes` | — | `2048` | the least prompt content (system and tools included) a prompt-prefix match must cover to steer a request that sends no `user`. Read per request |
| `affinity_slack` | — | `1` | how many more requests in flight than the first candidate the remembered engine may carry and still be moved ahead of it (0 to 8). Read per request |

### `coordinator` — the agent loop (gateway)

| Key | Default | Purpose |
|---|---|---|
| `enabled` | `true` | |
| `system_prompt` | `"You are Mesh, a helpful AI assistant …"` | |
| `max_iterations` | `10` | tool-call rounds per turn |
| `max_iterations_limit` | `15` | the most rounds a request's `max_iterations` may ask for (larger values are clamped) |
| `api_turn_secs` | `240` | the longest one turn on the plain `POST /api/inference` may run before it answers `504` with `code: turn_deadline` (that route sends nothing until the turn ends; `/api/inference/chat` streams progress and is not bounded by this) |
| `max_session_messages` | `20` | |
| `max_context_tokens` | unset (12288 = 16K minus the 4K reserve) | input budget |

The retrieved-context block (knowledge base, memory, other channels, recall) is held to this budget as well: it takes what is left after the system prompt, the tool list, your question and recent history, and on a window with an input budget under 8,192 tokens at most 40% of it. A block that fits is sent unchanged. On a small window the lowest-priority material is left out first (video recall, other channels, companion devices, runtime skills, memory, cluster nodes, conversation recall, your facts, then the knowledge base), item by item from the end of each section; a cut knowledge-base section keeps only its first source, and only while its first passage is whole. When too little room remains the block is left out and the question is sent alone. The gateway log line `retrieved_data_budgeted` gives the token counts before and after.

### `alerts` — how long two alerts wait (gateway)

How long the seat-display alert and the stuck-placement alert wait before they
speak. Every default is the timing the gateway had before these were settings,
so an install with no `alerts` section behaves as it always did. A value is
clamped where it is read: one below the lowest reads as the lowest, one above
the highest as the highest, and a window is never shorter than the loop that
judges it. All four are read once at start, so a change needs
`noo stack restart gateway`. Writing the section needs only write scope: it
tunes how soon an alert is sent, and it is not a security gate.

```bash
noo config set alerts '{"seat_display_debounce_secs": 120}'
noo stack restart gateway
```

| Key | Default | Bounds | Purpose |
|---|---|---|---|
| `seat_watch_interval_secs` | `60` | 5 to 300 | how often every kiosk seat's last heartbeat is looked at; the loop's liveness check (`GET /api/agent/loops`) scales with it |
| `seat_display_debounce_secs` | `300` | 15 to 1800, and never below `seat_watch_interval_secs` | how long a seat's display must stay not running before `seat_display_down` pages |
| `placement_stuck_interval_secs` | `300` | 30 to 3600 | how often every placement meant to be running is compared with what its node reports |
| `placement_stuck_after_secs` | `900` | 60 to 7200, and never below `placement_stuck_interval_secs` | how long a placement must stay not running before `placement.stuck` pages |

The trade-off is the same for both windows. A short debounce pages for a
display that is only restarting: a roll or a bundle apply on a seat passes
through `activating` for seconds to minutes, so a debounce of 30 raises a
"display down" alert during routine rolls. A very long one silently turns the
alert off for that long; the ceilings keep it from being turned off in effect.
A short stuck window pages for a placement that is only pulling a large image
(the node agent reconciles every five minutes, so three missed rounds is the
default). The rest of the seat alert's timing is not a setting: a heartbeat
counts as fresh for 180 s, a seat counts as silent after 600 s, and the first
look after a start waits 90 s. Those mirror what `noo cluster verify` and the
seat's own 60-second heartbeat decide, so the alert and the verify row cannot
disagree. See [Monitoring](../operating/monitoring.md#alert-rules).

### `gpu_recovery` — moving GPU services back (gateway)

When a start left `nvidia-exporter` or `ollama-embed` on the controller without
the GPU, the gateway asks `noo-hostd` to move them back once the card answers
([how it decides](../operating/runbooks/host-updates.md#how-the-gateway-moves-them-back)).
These settings say how sure it must be and how often it tries. A value is clamped
to its bounds where it is read. They are read once at start, so a change needs
`noo stack restart gateway`.

```bash
noo config set gpu_recovery '{"good_readings": 10}'
noo stack restart gateway
```

| Key | Default | Bounds | Purpose |
|---|---|---|---|
| `interval_secs` | `60` | 10 to 300 | how often the state is looked at besides each heartbeat of the controller's node, which wakes the check at once; the loop's liveness check (`GET /api/agent/loops`) scales with it |
| `good_readings` | `4` | 1 to 20 | how many heartbeats in a row must report a card that answers and is not lent or yielded (a node sends one every 30 s by default) |
| `embed_idle_secs` | `60` | 10 to 3600 | when no other embed target answers: how long the embedder must have had no embed request from the gateway before its container is replaced |
| `retry_after_secs` | `60` | 10 to 3600 | the wait after the first try that did not work; 5 times this after the second and 15 times after each later one |
| `max_tries` | `3` | 1 to 10 | how many tries in a row may fail before the gateway stops and sends `gpu_services.not_moved`; twice as many in 24 hours also stop it, even when the card was lost in between |

To keep the embedder on CPU on purpose, set `NOO_COMPOSE_GPU: 0` under
`compose_env:` instead.

### `heartbeat` — cron scheduler (gateway)

| Key | Env | Default | Purpose |
|---|---|---|---|
| `tz` | `NOO_HEARTBEAT_TZ` | `America/New_York` | IANA zone for cron evaluation; a `noo_settings` row wins over both and is hot-reloaded (`POST /api/heartbeat/reload` forces it) |
| `gateway_url` | `NOO_HEARTBEAT_GATEWAY_URL` | — | retired, not read: heartbeat actions call the gateway in process (no loopback) |

### `search` — what `web_search` asks (gateway)

Changes apply to the next search without a restart: `noo config set search '{"provider":"tavily"}'` takes effect immediately. An env value (`NOO_SEARCH_PROVIDER`, `NOO_SEARCH_SEARXNG_URL`) still overrides the file.

| Key | Env | Default | Purpose |
|---|---|---|---|
| `provider` | `NOO_SEARCH_PROVIDER` | key-implied | `ddg`, `searxng`, `brave` or `tavily`; unset = `tavily` if TAVILY_API_KEY is stored, else `brave` if BRAVE_SEARCH_API_KEY is, else `ddg` |
| `searxng_url` | `NOO_SEARCH_SEARXNG_URL` | — | base URL of a SearXNG instance, e.g. `http://noo-searxng:8080` |

`ddg` scrapes the public DuckDuckGo HTML endpoint. It needs no credential and
is the default so nothing has to be configured, but it is best-effort: the
endpoint rate-limits and soft-blocks, answering a challenge page instead of
results. When that happens the tool now **fails** rather than reporting an
empty result set, so a model cannot write a report from nothing.

For search that reliably runs, pick another provider:

- **`searxng`** — an instance you host. No third-party key, which suits a
  self-hosted cluster. Enable `json` in the instance's `search.formats`; it is
  off by default, and without it the API answers HTML and the provider errors
  saying so.
- **`brave`** / **`tavily`** — set `BRAVE_SEARCH_API_KEY` or `TAVILY_API_KEY` in the secret store (`noo security secrets rotate TAVILY_API_KEY --set-from-stdin --yes`); the wizard asks for a Tavily key beside the cloud keys and sets the provider when one is given. DuckDuckGo needs no key and rate-limits scrapers at its own discretion, so a report can fail on it without anything being wrong on your side.
  A key is a secret, so it belongs in the secret store and is read from the
  environment; it must never be written into `noomesh.yaml`.

### `mcp` — the MCP doors and external servers

| Key | Env | Default | Purpose |
|---|---|---|---|
| `enabled` | — | — | **retired/unread**: `McpConfig` (`gateway-rust/src/config.rs`) has no `enabled` field at all — nothing parses or reads this key. The doors are controlled elsewhere: the operator door (`/mcp/operator`) is always on, and the user door (`/mcp/user`) is gated by the posture key `NOO_MCP_EXTERNAL_ENABLED` (see [posture gates](#where-does-a-value-go)), not by anything in this section |
| `port` | `NOO_MCP_PORT` | — | **retired** (stack-v0.2.40): the separate listener it bound is gone; the key is tolerated and unread |
| `timeout` | `NOO_MCP_TIMEOUT` | `120` | tool-call timeout (s) |
| `tools_filter` | `NOO_MCP_TOOLS` | `all` | comma list of tool names, or `all` |

### `mcp_files` — files a bridged server's tool returns (gateway)

A bridged server's tool can return a file (see
[Files a bridged tool returns](../channels/mcp-your-client.md#files-a-bridged-tool-returns)).
The gateway keeps each one for the account whose call produced it. Retention and
limits are settings; every default is what an install with no section gets.
Change one with `noo config set mcp_files '{"retention_hours": 24}'` (a key you
leave out keeps its default); a gateway restart applies it. A value outside its
bounds is clamped where it is read, not refused.

| Key | Default | Bounds | What it is |
|---|---|---|---|
| `retention_hours` | `168` (7 days) | 1 to 2160 (90 days) | how long a file is served and kept, counted from the call that made it. A file made before a change keeps the retention it was made with |
| `max_file_mib` | `1024` (1 GiB) | 1 to 65536 (64 GiB) | the largest one file. A file over it is refused, before any byte is stored when its length is declared |
| `max_account_gib` | `20` | 1 to 1024 (1 TiB), and never below one file | the most one account may hold at once, counting transfers still arriving |
| `max_transfers` | `2` | 1 to 8 | files one account may have arriving at once |

Four files at most come back from one tool result. Expired files are deleted by
a sweep every five minutes (the `mcp_files_janitor` loop); that period is fixed.

**Where the files are kept** is not in `noomesh.yaml`: it is the compose value
`MCP_FILES_DIR`, a host directory, set in the `compose_env` section (below) like
`MODELS_DIR`. Unset, the gateway keeps them under `/data/cache/mcp-files`, in its
own `noo-data` state. Set, `noo stack start` mounts that directory into the
gateway at `/mcp-files` and the gateway uses it; nothing else changes. See
[putting bridged-server files on network storage](../operating/runbooks/bridged-server-files-on-network-storage.md).

### `mcp_bridge` — the size of a bridged tool call, and calls in flight (gateway)

Every request to the MCP doors (`/mcp/user`, `/mcp/operator`) is limited to
256 KiB, except a `tools/call` to a bridged server's tool, which may be larger.
Two more keys set how much the gateway holds at once for bridged calls. Change
them with `noo config set mcp_bridge '{"max_call_mib": 8}'` (any of the keys,
together or alone); a gateway restart applies them. A value outside its range is
refused when written, naming the key (`mcp_bridge.max_call_mib out of range: 0
(allowed 1 to 16)`); a value already in the file outside it is clamped where it
is read.

| Key | Default | Range | What it is |
|---|---|---|---|
| `max_call_mib` | `16` | 1 to 16 | the largest bridged tool-call request, in MiB. 16 is the most the node agent accepts in this release (its limit is a constant, 16 MiB of arguments plus 1 MiB of envelope), so this is where an operator lowers it. A call over it is refused with `request_too_large`; see [Sizes](../development/bridged-servers.md#sizes) |
| `in_flight_mib` | `64` | 33 to 4096 | the most the gateway holds at once, in MiB, for bridged calls in flight across every caller: request bodies over 256 KiB while they are read and sent, and replies as they arrive. The lowest value holds one call at the largest request (16 MiB) with the largest reply the gateway reads (17 MiB), so one call always runs when nothing else is in flight. A request that would pass it is refused with `bridge_busy`; see [Calls in flight](../development/bridged-servers.md#calls-in-flight) |
| `calls_per_key` | `4` | 1 to 64 | the most bridged tool calls one service key has in flight at once, at either door. The next is refused with `bridge_busy` |

The reply a bridged server may return (16 MiB) is a constant in this release; a
longer one is refused with `reply_too_large`. `noo cluster verify` shows the
limits on its `MCP file store` row.

### `node_timing` — node agent timings, delivered to every node (gateway)

Set these once, on the controller. Every node agent reads them from the
controller with its desired state; nothing is edited on a node, and a node's
own file or environment cannot set them.

```bash
noo config set node_timing '{"leftover_grace_secs": 120, "reconcile_every_secs": 30}'
noo config set node_timing '{"leftover_grace_secs": null}'    # back to the default
noo cluster show <node>                                       # the values in force on that node
```

| Key | Default | Range | What it is |
|---|---|---|---|
| `leftover_grace_secs` | `600` | 120 to 86400 | how long a backend container the agent made stays replaced by the node's adopted runtime before the agent removes it. A removal also always needs three consecutive reconcile passes, so at the default tick a value under 600 still takes about 10 minutes. Shorter frees the container's GPU reservation sooner; longer leaves more time to go back. See [Removing a backend container an adopted runtime replaced](../security/node-agent.md#removing-a-backend-container-an-adopted-runtime-replaced) |
| `reconcile_every_secs` | `300` | 30 to 300 | how often a node runs a reconcile pass when no event asks for one. Shorter catches a lost event sooner, at the cost of more Docker and controller reads on every node. The default is also the longest |

- **When it applies.** `noo config set` asks every node for a pass at once, so
  a reachable node has the change within seconds; any other has it at its next
  pass, at most one tick later. No gateway restart and no agent restart. An
  edit made in the file by hand is read when the gateway starts
  (`noo stack restart gateway`). Writing the values already in force asks no
  node for a pass.
- **A shorter value acts on what a node has already seen.** The grace counts
  from when the agent first saw the leftover, not from the change, so lowering
  it can remove an eligible leftover on the next pass. So can a return from a
  longer grace to the default: `null`, a value out of range in the file, or a
  controller that predates the key. A shorter `reconcile_every_secs` also
  shortens the time between the two consecutive reads after which a container
  is removed on an [unplace record](../security/node-agent.md#removing-a-backend-after-an-unplace).
- **A value outside its range**, or not a whole number, is refused when
  written, naming the key (`node_timing.leftover_grace_secs out of range: 60
  (allowed 120 to 86400 whole seconds)`). One already in the file is named in
  the gateway log at start (`node_timing_refused`), the gateway starts, and
  nodes get that setting's default. The node checks the ranges again: a value
  it refuses changes nothing there and is logged once
  (`reconcile.node_timing_refused`).
- **A key that is not one of the two**, a misspelled one included, is refused
  when written, naming it and the two there are
  (`node_timing.leftover_grace_sec is not a setting (the settings are
  leftover_grace_secs and reconcile_every_secs)`). One already in the file is
  named in the same log line at start and not delivered; write it as `null` to
  take it out.
- **See it applied.** `noo cluster show <node>` has a `node timing` line with
  the values in force on the node, and names a delivered value the node has not
  applied. It reads `reconcile at least every N s`: a node whose
  [`NOO_OLLAMA_VERIFY_EVERY_S`](env.md) is under twice that runs a pass every
  half of it, which is sooner. In `--json`, `node_timing` is what the node reports and
  `desired.node_timing` what the controller delivers.
- **Releases can mix.** An agent that predates the section ignores it and keeps
  600 and 300; a controller that predates it sends nothing, and its nodes run
  on the same defaults. An agent that has just started runs on the defaults
  until its first read of the desired state, and no pass acts before that read.

Writing the section needs only write scope: it tunes timing and is not a
security gate. Only the two keys above are ever delivered, whatever else the
file's section holds.

### `roll_timing` — how long a node roll waits (CLI)

The node phase of `noo upgrade --nodes` and `--all` holds a node back while the
others of its model classes and embedding spaces are not back in service
([how it decides](../cli/setup-and-host.md)), and once every node is staged it
waits for them to report. These settings bound those waits.
`noo upgrade` reads them on the controller, once, when the roll starts: no
restart is needed, and a roll under way keeps the values it started with.

```bash
noo config set roll_timing '{"apply_wait_secs": 1200}'
noo config set roll_timing '{"apply_wait_secs": null}'    # back to the default
```

| Key | Default | Range | What it is |
|---|---|---|---|
| `apply_wait_secs` | `600` | 120 to 7200 | how long a node is held back until a node staged before it reports applying its bundle. Also how long it is held back for a member of its groups that stopped serving with nothing staged on it |
| `serve_wait_secs` | `900` | 180 to 7200 | how long it is held back after that report, until the group is served again |
| `report_wait_secs` | `600` | 180 to 7200 | how long the staged nodes have to fetch, apply and report, counted from when the last one was staged. The same again for the second round of nodes that first take a new applier, and for Macs staged a second time with their backend door leaves |

- **When `apply_wait_secs` or `serve_wait_secs` runs out**, the held node is staged
  and the roll goes on; with `--keep-served` the node phase stops there. Both apply
  either way.
- **When `report_wait_secs` runs out**, each node that has not reported counts as
  failed and the roll exits 1. The node still applies the bundle when it fetches it.
- **The trade-off.** A short wait to apply or serve gives up on a node that is only
  pulling a large image or loading a model: its partner then restarts too, and the
  class they share can be left with nothing serving. A long one holds the roll
  longer for a node that does not come back.
- **The lowest values** leave a node that is well the time to come back. The
  controller asks it to fetch as soon as its bundle is staged, and it counts as
  back only once the controller's reachability probe, which runs every 120 s, has
  reached it after its restart. A node that request does not reach fetches on its
  own timer, about every 5 minutes: a `report_wait_secs` under that can count it as
  failed.
- **A value outside its range**, one that is not a whole number, or a key that is
  not one of these is refused, naming it (`roll_timing.apply_wait_secs out of
  range: 60 (allowed 120 to 7200 whole seconds)`): by `noo config set` before
  anything is written, and by `noo upgrade` before the stack stage when the file
  already holds it.
- **See it applied.** A roll with a value that is not the default says so once,
  when it starts; `--json` prints one line with `roll_timing` (every wait in
  force, and `not_default`, the keys that differ). At the defaults nothing is
  printed.

The other waits of a roll are not settings here: the 120 s the serving views are
read again after the stack stage, the 90 s for heartbeats after a gateway restart,
and the 10 minutes the kiosk seats have to report. How long a roll waits for a Mac
to report the new CLI is
[`NOO_UPGRADE_MAC_LEAVES_WAIT_SECS`](env.md).

### `cluster` — backends and placement (gateway + workers)

| Key | Default | Purpose |
|---|---|---|
| `default_backend` | `vllm` | |
| `backends.<name>.enabled`, `.model` | — | per-backend defaults (`ollama`, `vllm`, `llamacpp`); vLLM also takes `quantization`, `gpu_memory_utilization`, `extra_args` (`tool_call_parser`, `tensor_parallel_size`) |
| `shard_key` | env `NOO_SHARD_KEY` → `NODE_ID` → `default` | tag written into every conversation's metadata |
| `auto_scale`, `idle_timeout_sec`, `pinned_backends[]` | `true`, `1800`, `[]` | placement policy (Python) |
| `image_retention` | unset | `live` \| `preview` \| `off`: superseded images after a roll ([disk-and-images.md](../operating/disk-and-images.md#for-agents)) |
| `monitoring` | unset (= `full`) | `full` \| `lean`: whether Grafana, Loki and Tempo run; `noo stack monitoring on\|off\|status` ([monitoring](../operating/monitoring.md)) |
| `postgres_memory` | unset (= `standard`) | `standard` \| `auto`: how much memory Postgres takes ([below](#postgres-memory)) |

#### Postgres memory

`standard` (also what unset means) keeps the sizes every install has run:
shared_buffers 512MB, effective_cache_size 2GB, work_mem 32MB,
maintenance_work_mem 256MB, /dev/shm 1g. `auto` sizes them to the memory
Docker gives containers on this machine:

| Memory | shared_buffers | effective_cache_size | work_mem | maintenance_work_mem | /dev/shm |
|---|---|---|---|---|---|
| below 6 GiB (a 4 GB machine) | 128MB | 512MB | 8MB | 64MB | 256m |
| 6 to below 12 GiB (an 8 GB machine) | 256MB | 1GB | 16MB | 128MB | 512m |
| 12 GiB and more (16 GB reports about 15.5) | 512MB | 2GB | 32MB | 256MB | 1g |

A `NOO_PG_*` value you set yourself ([env](env.md), Postgres sizing) always
wins over `auto`. The change takes effect when postgres is recreated: the
next `noo stack start` does it once. `noo cluster verify` shows the mode, the
sizes in effect and "recreate needed" until then.

### `security` — exec approval

> **`exec_approval_mode` is not a config key.** It is a posture gate
> (`NOO_EXEC_APPROVAL_MODE`) and only a posture gate. Setting it here is a
> **startup refusal** in both runtimes — the gateway exits 2
> (`posture::yaml_gate_refusal`) and `SecurityConfig` raises — rather than
> being silently ignored. Set it with
> `noo security posture set NOO_EXEC_APPROVAL_MODE approval`, then restart the
> gateway. Unset everywhere = `strict`. Why it moved: this file is writable
> over `PUT /api/config/security`, which the agent's own `noo_config_set` tool
> reaches, so the gate deciding whether the model may run HIGH-risk tools was
> writable by the model.

`PUT /api/config/security` — like `tls`, `tools`, `workspace` and
`watched_folders` — now requires an **Admin JWT** and refuses any
cluster-token caller: each of those sections feeds a security decision
(`FilePolicy`'s allowed and writable roots, the risk classifier's tool lists,
the TLS material). `noo_config_set` of **any** section is classified HIGH, so
the agent's own config tool gates under approval mode as well.

#### Tool risk tiers

Every tool call the model makes is classified before it runs
(`security.rs`, `middleware.rs`). **High** calls are gated by
`NOO_EXEC_APPROVAL_MODE`: `strict` (the default) refuses them, `approval`
holds them for a person's decision, `auto`/`disabled` run them. **Medium**
and **High** calls each write a `noo_security_audit` row (`tool_exec`: actor,
tool, risk, decision, conversation id), signed like every other audit row;
with no audit key the row is refused and logged, as elsewhere. Low-risk
calls are not audited per call.

| Tool | Tier |
|---|---|
| `noo_channel_send` | Medium to the chat that started the turn or to a recipient a person saved (in the dashboard, or `POST /api/channels/saved-recipients` with a login); **High** to any other destination |
| `noo_agent_send` / `noo_agent_message` | Medium to your own agents or an account of equal or lower role (and thread posts); **High** to a higher-tier account, or when either role cannot be read |
| `noo_rag_ingest` | Medium for `text` only; **High** with any `source`, path, URL, glob or directory |
| `noo_heartbeat_create_task`, `noo_heartbeat_run_task` | **High** |
| `noo_config_set` | **High**, every section |
| `noo_local_files` write, `noo_skill_execute`, camera and microphone capture, unknown tools | **High** (a `local_files` write inside the operator's writable roots is Medium) |

A recipient counts as saved only when a person created it; one an agent
saved does not. Recipients saved before `created_by` was stamped count after
a review (`noo heartbeat review-existing`).

An exec-approval decision is never a tool: `noo_approval_approve` and
`noo_approval_deny` are not in any manifest the model sees, and the decision
routes refuse every credential that is not a person's own login.

| Key | Env | Default | Purpose |
|---|---|---|---|
| `exec_approval_timeout` | — | `300` | decision-window seconds, read by the **Python worker's** approval manager. The Rust gate and `GET /api/exec-approval/status` use `NOO_EXEC_APPROVAL_TIMEOUT_SECS` (also `300`, clamped to 1–3600) and ignore this key |
| `high_risk_tools`, `medium_risk_tools` | — | see `config.py` | classifier inputs for the Python worker; [written only by an admin person](#settings-only-an-admin-person-writes) |
| `jwt_secret`, `cluster_secret` | `NOO_JWT_SECRET`, `NOO_CLUSTER_SECRET` | — | modelled for completeness; **keep them in the secret store, not here** |

### `tls`

`cert`, `key`, `ca` — paths, modelled for completeness. The switches that
actually enable TLS are the `NOO_TLS_*` environment variables written by
`noo onboard`.

### `watched_folders` and `watched_drives` — auto-ingest (gateway)

| Key | Default | Purpose |
|---|---|---|
| `enabled` | `false` | |
| `folders[]` | `[]` | `{host, mount, label, writable}`, or a container path that is mounted some other way; see [the rule for a folder entry](#the-rule-for-a-folder-entry) |
| `drives[]` | `[]` | `{drive_id, folder_id, label, recursive}` (Google Drive) |
| `patterns` | `*.pdf *.md *.txt *.html *.docx *.pptx *.xlsx *.csv` | |
| `poll_interval_seconds` | `60` (folders), `300` (drives) | |
| `recursive` | `true` | |
| `max_batch_size` | `10` | |
| `max_file_size_mb` | `25` | |
| `notify_channels`, `notify_recipients` | `[]` | where ingest reports go |

`watched_folders.enabled` and `watched_folders.folders` are [written only by an
admin person](#settings-only-an-admin-person-writes).

### `workspace` — writable agent output dir (gateway + workers)

`enabled` (`false`), `host` (the host folder the start mounts), `mount`
(container path, default `/workspace`). Both follow [the rule for a folder
entry](#the-rule-for-a-folder-entry). Distinct from watched folders: workspace
content is ingested only on request. These keys are [written only by an admin
person](#settings-only-an-admin-person-writes).

### The rule for a folder entry

One rule holds for the `host` and `mount` of each `watched_folders.folders`
entry and of `workspace`:

- both are absolute paths of at most 1024 bytes, with no white space at either
  end, no control character or line break, no `$`, no `:` and no `..` segment.
  Spaces, quotes and `#` inside a path are fine. A Windows folder is written as
  WSL sees it: `C:\Users\me` as `/mnt/c/Users/me`;
- a `mount` is `/user-dirs/<name>` or `/workspace`, or a folder below one of
  them. A folder added without a `mount` gets `/user-dirs/` and the last part
  of its host path.

An entry that does not follow it is refused with a sentence that names the
field and the rule:

| Where | Answer |
|---|---|
| `POST /api/v1/settings/user-dirs` | `400`, nothing written |
| `PUT /api/config/{section}`, `PUT /api/settings` (`noo config set`) | `422`, nothing written |
| `noo onboard` | the folder is not added; the wizard asks for the workspace again |
| `noo stack start` with such an entry in `noomesh.yaml` | the start stops before it changes anything, naming the entry; correct it and start again |
| `noo upgrade` with such an entry in `noomesh.yaml` | refused (`folder_entry_refused`) before the release pin moves, naming each entry ([upgrade](../operating/operator-manual.md#upgrade)) |

The start reads the entries of an enabled section and writes each mount to
`docker-compose.override.yml` as a quoted YAML scalar, `'host:mount:mode'`. A
folder added or removed through `/api/v1/settings/user-dirs` leaves a
`config_update` audit record (resource `config:watched_folders`) with who did
it, the `host`, the `mount` and whether it is `writable`. An entry that does not
follow the rule can be removed there.

### `allowed_folders` — the folders the mesh may use

One list of folders of the controller. A folder in use that is not on it is
still mounted and used, with a warning; it stops being used in the next release.

```yaml
allowed_folders:
  - {name: notes, path: /srv/notes}
  - {name: ai-workspace, path: /var/lib/noo/ai-workspace, write: true}
```

| Field | Rule |
|---|---|
| `name` | letters, digits, `.`, `_` and `-`; each entry has its own |
| `path` | a folder of the controller, as the rule below says; the folders inside it are covered with it |
| `write` | `true` when an agent may write there without asking each time; `false` when left out |

A `path` follows the rule for a `host` [above](#the-rule-for-a-folder-entry),
and is none of these, for reading or for writing:

- the whole filesystem, a system folder (`/etc`, `/usr`, `/var`, `/tmp`, …), or
  a hidden folder or one inside it;
- a whole home folder, the folder that holds them, or a whole Windows drive
  (`/mnt/c`): list the folders inside it;
- a network path: mount the share, and list the folder it is mounted at;
- a folder that is, holds or is inside one the product keeps for itself: the
  install, the state and service folders, the certificates, the backups, the
  secret store's key and Docker's data. Another folder under the data root, such
  as `ai-workspace`, is fine, and the data root itself is not.

`noo folders allow` follows symbolic links and lists the folder they lead to.
It checks all of the above on the controller's disk. The gateway sees only
what is mounted into it, so a write through the API is checked by the text of
the path; the next start and `noo cluster verify` check the rest.

`noo folders list`, `allow`, `remove` and `review` read and change the list
([recipes](../cli/stack-and-data.md#choose-the-folders-the-mesh-may-use)). A new
install starts with `ai-workspace` under the data root, for writing. An existing
install has no list until you add to it.

What is compared with the list: the `host` of each `watched_folders.folders`
entry and of `workspace`, when the section is enabled. A container path in
`tools.allowed_paths` or `watched_folders.folders` with no folder mounted there
has a warning of its own, as the list holds folders of the machine. The output
folders of scheduled tasks are not compared.

| Where the warning is | When |
|---|---|
| `noo stack start` | once, each start |
| `noo upgrade` | before the release pin moves; the upgrade goes on |
| `noo cluster verify` | the `allowed folders` row, WARN |
| `PUT /api/config/{section}`, `PUT /api/settings`, `POST /api/v1/settings/user-dirs` | the answer's `warnings`, for the folders the write is about; the write is stored |

The warning names the folder and the command that adds it, or why it cannot be
added. An entry that does not follow the rule is refused `422` by the two `PUT`
routes. In a file edited by hand it is a warning, and the list counts for
nothing until the entry is corrected.

### `tools` — the Python tool registry, plus `allowed_paths`

`enabled` (`[web_search, python_exec, local_files]`), `selection_mode`
(`smart` \| `all`), `max_selected`, `min_score`, `selection_scoring`
(`jaccard` \| `bm25`), `always_include`, and `allowed_paths` — the read
allow-list for the native `local_files` tool (merged with watched-folder
mounts and the workspace by the gateway). It is also the list of
directories a `source` path given to `rag/ingest` or the `noo_rag_ingest`
tool may name: the worker resolves the path (symlinks followed) and
refuses anything outside these directories, the watched-folder staging
area, and anything under the service's own secrets, PKI, config or home
(`/run/secrets`, `/app`, `/tls`, `/etc`, `/proc`, `/sys`, `/root`) even if
such a directory is listed here. To allow another directory, an admin signed
in with `noo` adds it to `allowed_paths` and restarts; or send the content as
`text`. `allowed_paths` is [written only by an admin
person](#settings-only-an-admin-person-writes).

How the native `local_files` tool treats links:

- a path is resolved first, and the resolved path must be inside an allowed
  directory and outside the gateway's own config, PKI and secrets. A link that
  ends at such a path can be read, and can be a folder on the way to a file;
- a write never goes through a link at the file itself;
- a link that does not resolve is refused for every action;
- a file written to the top of the workspace goes to `requested/` there, and
  that path follows the same rules;
- the resolved path is opened without following any link, so what is opened is
  the path that was checked.

### `memory`

`enabled`, `min_score`, `session_top_k`, `global_top_k` and the Python
`MemoryConfig` fields (`include_session`, `include_global`,
`retrieval_scoring`, `max_chars`, `pgvector.*`). The gateway reads only the
two `top_k` values.

### `kb` — knowledge-base role tagging (workers)

`source_roles[]` of `{match: <glob>, roles: [...]}` — ingests with **no
uploader identity** (watched folders, Drive, internal loops) inherit audience
roles from their provenance, first glob match wins. A signed-in person's
upload never takes a source rule: it is theirs until they share it.
`default_roles` (`[]`) is the fallback for no-uploader ingests that match no
rule; empty means admin-only. Read by
`src/noomesh/gateway/kb_roles.py`.

**Audience rules.** Every document is stored with an audience; there is no
untagged document.

1. Roles given on the ingest call (`noo rag ingest --audience
   <role>[,<role>]`, or the console's audience selector). A non-admin may
   only tag `user:<own name>`, `company` and `team:<name>` they were granted;
   `admin` and `system` are never writable by a non-admin. A request outside
   that falls back to the uploader's own tier.
2. A signed-in account, from the CLI login or the console session, admin
   or not: `user:<account>`. An upload is yours until you share it with a
   team or the org; neither a source rule nor `default_roles` widens it.
3. No uploader identity: a matching `source_roles` rule (or
   `noo_kb_source_rules` row), else `default_roles`, else the explicit tag
   `admin`.

Documents ingested before this rule, and carrying no audience, stay visible
only to admins (unchanged). Make that explicit with the backfill below.

Listing and graph obey the same audience as retrieval: `GET /api/v1/docs`,
the entity, neighbour, overview and cluster routes show a non-admin only what
`rag query` would read (their own `user:<account>`, `company`, `system` and
granted `team:*`), and the gateway asks the worker for that set rather than
keeping its own copy of the rules.

The Intelligent-tier graph routes (`navigate`, `traverse`, `explain-path`,
`semantic-search`, `search-clusters`, `recall-traversals`, `extract-relations`)
and the snapshot curriculum obey it too: the gateway hands the caller's audience
to the worker as `roles` and the Intelligent tier filters while it walks, so a path
never passes through, and a count never includes, something the caller cannot
read. A cluster with an unreadable member is shown with its readable members
only and a label built from their names, never the stored one (it was written
from all of them). `extract-relations` runs only over a page the caller can
read. Stored traversals are re-filtered on read: the path must be readable, and
a traversal's query text is shown only to the user who ran it. A user's saved
graph threads (`kind='thread'`) are not served by `recall-traversals` at all:
they come back through `GET /api/v1/walks`, which revalidates every step, edge
and evidence document against the current graph for the caller (see
[Recallable walks](#walks--recallable-walks-saved-graph-threads)). The curriculum
is built from the temporal graph, so there a concept is readable when the
caller owns, or a readable document supports, a fact it was built from.
`classify-intent` reads only the query string and stays open. The Intelligent-tier
image is not pinned by the stack tag, so a restricted caller is answered only
when the worker confirms it filtered (`audience_filtered`); an older worker or
intel gives a 503, never an unfiltered answer. `GET /rag/status`,
`/graph/stats` (counts) and the kiosk graph (structure only, unless the
operator's `kiosk.graph_labels` is on) are unscoped by design.

The snapshot routes obey it as well: for a restricted caller `POST /api/snapshots/diff` diffs only the concepts they can read, and `GET /api/snapshots` and `/{id}` show a neutral label (`<kind> snapshot <date>`), no slice spec and their own readable concept and edge counts instead of the stored label and whole-graph stats.

Both apply **at ingest only**. A document already in the store keeps the
audience it was given, so adding a rule does not reach the documents that
prompted it — leaving `default_roles` empty is therefore a decision about
every document ingested from an unmatched source until someone notices.
`noo rag retag` is how an audience changes afterwards, for a backfill or a
relabel:

```sh
noo rag retag --match 'gdrive://*' --role team:founders          # dry run
noo rag retag --match 'gdrive://*' --role team:founders --apply
noo rag retag --match 'gdrive://*' --role team:research --relabel --apply
```

Backfill for documents that predate the audience rule (untagged → `admin`,
which is what their visibility already was). `--match` is a glob on
`source_uri`; a document stored with no `source_uri` needs `--doc-id`:

```sh
noo rag retag --match '*' --role admin           # dry run, untagged only
noo rag retag --match '*' --role admin --apply
```

Dry-run unless `--apply`, and untagged-only unless `--relabel`: backfilling
an unclassified document and overwriting a classification somebody chose are
separate acts. A document always has an audience, so `--role` is required
and there is no way back to untagged: `--clear` is refused (to make a
document admin-only, `--role admin`). Target roles are clamped to what the caller could write to itself, so an operator cannot
publish someone's private documents into a team they do not belong to, and
a `team:` role must exist (`noo security team create <name>`) before anyone
holds it.

**Reviewing document audiences.** After an upgrade, or whenever the corpus
has grown, an operator can go through every document, decide whether its
audience is right, and change it. The tools are `noo rag docs`, `noo rag doc`
and `noo rag retag` (and the MCP tools `noo_docs_list`, `noo_doc_detail`,
`noo_rag_retag`, operator door only). Chat answers draw only on your own, `company`, `system` and team
documents; `admin`-only documents are reached by `noo rag query` or by a tool
the assistant calls, never by chat's automatic context.

1. **Backfill** anything untagged to `admin`, which is what its visibility
   already was (the two commands above, ending in `--apply`).
2. **List what to review.** The last line is the summary, taken over the
   filtered set: `269 documents · 0 untagged · admin 150 · user:* 80 · company 39`.

   ```sh
   noo rag docs                              # every document, paged
   noo rag docs --audience admin             # the ones the backfill made admin-only
   noo rag docs --untagged                   # should be none after step 1
   noo rag docs --audience 'user:*'          # every personal tier
   noo rag docs --match 'gdrive://*' --title budget
   ```

   `AUDIENCE` shows the real tags (`user:alice`, not `user:*`), `INGESTED` is
   the path and account that created the document (`cli/alice`, `heartbeat`,
   `drive`; `unknown` for documents from before provenance was recorded) and
   `EDITS` counts audience changes.
3. **Inspect** one: audience, provenance, every past audience change
   (`at`, `by`, `from → to`, last 20) and the first ~1000 characters.

   ```sh
   noo rag doc <id>
   ```
4. **Retag.** A dry run prints each document's `from → to`; `--apply`
   writes. Documents that already carry an audience (all of them, after the
   backfill) need `--relabel`.

   ```sh
   noo rag retag --doc-id <id> --role user:alice --relabel
   noo rag retag --doc-id <id> --role user:alice,team:ops --relabel --apply
   noo rag retag --match 'gdrive://*' --role company --relabel --apply
   ```
5. **Verify** with the summary line (`noo rag docs --audience admin` should
   shrink by what you moved) and `noo rag doc <id>`, whose history now ends
   with your change.

Each applied retag is traceable twice: on the document (`audience_history`,
the last 20 changes) and in the security audit log (`kb_retag`: who, the
selector, the target roles, the document ids; `GET /api/security/audit-history`). A
refused apply is logged too. `provenance` is written once, by the ingest
that creates the document, and a re-ingest of the same content never
overwrites it. `via` is a coarse label read from the request: `cli`
(a `file://` source), `upload` (console upload), `mcp` (the MCP door; user
and operator doors are not told apart), `api` (any other signed-in call),
`folder` / `drive` (the ingest loop), `heartbeat`, `research`, `internal`.

### `walks` — recallable walks: saved graph threads

A signed-in account's `navigate`, `traverse` and `rag` walks are saved after
the reply as `kind='thread'` rows (`workers/walks.py`) and come back through
`GET /api/v1/walks`, `noo walks` and the `noo_walks_recall` tool: only the
caller's **own**, verbatim, **re-checked against the current graph for their
audience** (an unreadable step, a removed edge, a deleted document, a
superseded fact or a rejected verification drops a walk; nothing stale is
served). Internal and heartbeat walks are not threads.

**Saving is a per-account switch, on by default**: `noo walks settings --save
off` (or `PUT /api/v1/walks/settings {"save_threads": false}`) stops NEW saves
and deletes nothing. It is stored per account in `noo_user_settings` under
`walks.save_threads` and is erased with the account. A setting the worker
cannot read is treated as OFF.

Who may read what: an account its own threads; an operator **counts only**
(`GET /api/v1/walks/stats`, `noo walks stats`); an admin a user's threads
through `GET /api/v1/admin/walks?user=` (`noo walks view`), which writes one
`noo_security_audit` row (`walks_admin_view`) per view.

Install-wide tuning (`noomesh.yaml`, `walks:`; read by the worker at start):

| key | default | |
|---|---|---|
| `soft_gating` | `false` | Filter recall on the soft gates below. **Off = log first**: every candidate's `walk_recall_verdict` line carries `U` and each gate, and nothing is filtered on them. Turn on after reading the distribution. |
| `min_relevance` | `0.55` | soft gate: minimum query similarity |
| `min_usefulness` | `0.5` | soft gate: minimum `U` |
| `min_confidence` | `0.5` | soft gate: minimum current edge confidence on any step |
| `freshness_half_life_days` | `90` | half-life of the freshness term |
| `thread_ttl_days` | `180` | a thread expires this long after it is saved |
| `max_threads_per_user` | `500` | over it, the least-recalled (then oldest) active threads are **staged** out of recall, not skipped |

`U = 0.35·accuracy + 0.25·freshness + 0.40·relevance`: accuracy from the walk's
edges' current confidence (weakest link) and, for a rag walk, its verification;
freshness `0.5^(age/half-life)` of the newest evidence; relevance the query
similarity. The **hard** gates always apply regardless of `soft_gating`.

### `edge` and `companion` — removed

These sections were read by nothing. Companion gating is
**per-node desired state**, not configuration: `noo cluster set-config
<node> --min-battery <pct> --require-wifi <bool> --block-thermal <s,s>`,
`--policy-default` to clear, or `companion_policy:` under a node in the seed
file. The agent loop's placement policy is the same kind of thing:
`harness_policy: auto|manual|off` under a node, or
`noo cluster provision <node> --harness …` / `set-config --harness …`. `noo cluster desired <node>` shows what applies.
A node's **harness profile** (first-byte wait, stream idle bound, thinking
default, ollama context, Claude Code launch variant, foreign kinds) is the same
kind of thing: tier defaults declared in `config/harness-profiles.json` (built
into the gateway and the CLI, not a `noomesh.yaml` section), per-node overrides
with `noo cluster profile <node> --set k=v`, see
[Harness profiles](../getting-started/supported-agent-harnesses.md#harness-profiles).

### `systems` — the per-system database manifest (gateway broker)

Declares which systems extend the database and who owns what. The gateway
reads it on every boot and provisions each declared system: its schema, a
DDL role that owns the schema, and a runtime role that reads and writes
without `CREATE`. Passwords come from the named env vars (generated by
`noo onboard`). Without this section nothing is provisioned and preflight
fails closed on a fresh install.

```yaml
systems:
  trellion:
    role: noo_trellion
    ddl_role: noo_trellion_ddl
    schema: trellion
    password_env: NOO_TRELLION_DB_PASSWORD
    ddl_password_env: NOO_TRELLION_DDL_PASSWORD
    extensions: [vector, pg_trgm]     # installed by the broker (need superuser)
  example_system:
    role: noo_example_system
    ddl_role: noo_example_system_ddl
    schema: example_system
    password_env: NOO_EXAMPLE_SYSTEM_DB_PASSWORD
    ddl_password_env: NOO_EXAMPLE_SYSTEM_DDL_PASSWORD
    enabled_when: NOO_EXAMPLE_SYSTEM_ENABLED
    # A system named after a built-in add-on (evolve) has no
    # enabled_when: it follows the `addons:` map. A third-party add-on's
    # system is never written here: its signed bundle declares it (below).
```

`enabled_when` names the env flag that decides whether the system is
provisioned; it is deliberately not "is the password set", because the CLI
generates every role password unconditionally.

**How a system's flag and passwords reach the gateway.** trellion and evolve
are named in `docker-compose.cluster.yml`, so each of their role passwords has
its own secret file. Any other system you declare here needs nothing in
compose. `noo systems enable <name>` mints its two passwords into
`secrets/env.sops`, sets its `enabled_when` flag in `.env`, and names the
gateway as the container to recreate. On the next
`noo stack start` the launcher writes them into the gateway's one
`noo_systems_secrets` file. The flag is always written; the passwords are
written only while the system is enabled (see
[Secrets](../security/secrets.md#how-secrets-reach-a-container)). The broker
reads a name from the gateway's environment first, then from that file.

**A missing password does not stop the gateway** for a system core does not
name. The broker logs an ERROR that names the system and the variable, skips
that system, and keeps booting. Both passwords are checked before either role is
created, so a skipped system is left with no role and no schema, never a
migration role on its own. Authenticated `/health`
then shows `dependencies.systems` as `healthy: false, optional: true`, with an
`unprovisioned` map of each skipped system and its reason. `noo health`
lists it as a down dependency, and `noo systems status` shows the credential
missing from the store. trellion and evolve keep the old rule: without their
passwords the gateway refuses to start, and the launcher refuses before `up`
(`noo config launch-check system-credentials`).

**Systems an add-on's bundle declares.** The `systems:` manifest is not the
only source. An add-on declares its own database in its signed bundle
(`system.json`, see
[Declaring a database](../development/addons.md#declaring-a-database)), never
in `noomesh.yaml`. The gateway provisions it exactly like a `systems:` entry,
and only while the add-on is registered: switched on in `addons:`, its signed
lock verified by the launcher for this stack, and its declarations valid. Its
names are fixed by the add-on name (`<id>` = the name with `-` as `_`):
schema `<id>`, roles `noo_<id>` and `noo_<id>_ddl`, passwords
`NOO_<ID>_DB_PASSWORD` and `NOO_<ID>_DDL_PASSWORD`. `noo addons enable` (and
`noo upgrade --stack`) mint the two passwords into `secrets/env.sops` when
absent, and they reach the gateway through the same `noo_systems_secrets`
file; there is no flag. A missing password follows the rule above (skipped,
reported, the gateway keeps booting). A bundle's `system.json` may also declare
`verify_callers: true`, which lets the add-on's runtime role read the
`noo_addon_caller_keys` view; a `systems:` entry in `noomesh.yaml` cannot
(the field is read from signed bundles only).

If `noomesh.yaml` also has a `systems:` entry with the bundle's system name,
the `noomesh.yaml` entry wins and the gateway logs a warning naming it: that
entry is what the database was provisioned from so far, and keeping it changes
nothing that runs. Remove the entry to let the bundle declare the system.

`noo addons show <name>` prints the system (and workloads) an add-on's bundle
declares.

### Other sections

| Section | Read by | Keys |
|---|---|---|
| `ollama`, `agent`, `context`, `web_search`, `sandbox` | Python reference CLI / tools | `base_url`, `model`, `options`; `system_prompt`, `max_tool_loops`, `tool_mode`; `files`; `provider`, `max_results`; `url` (`NOO_SANDBOX_URL`) |
| `cache` | workers | `enabled`, `ttl` |
| `video_memory` / `recall_memory` (recall memory). Keep `video_memory:` until the evolve add-on's update ships; `recall_memory:` is accepted. The old key warns once at boot, loses to `recall_memory` when both are set, and is removed in the release after 0.6.0. `GET /api/config` also shows a `recall_memory` section under `video_memory` (read-only alias) until then | workers (recall) | `enabled` |
| `terminal` | workers | `default_backend`, `default_model`, `context_length`, `auto_create_variants` |
| `self_identity` | workers | `focus` |
| `ocr` | workers | `enabled`, `model`, `min_text_length`, `dpi`, `prompt` |

### `compose_env` — values compose interpolates

Compose substitutes `${VAR}` from the process environment or `.env` and
from nothing else; it cannot read this file. `scripts/lib-config.sh`
(`load_config`, run by every launcher) exports this flat section before
compose runs. That is what lets deployment values live here instead of in
`.env`:

```yaml
compose_env:
  NODE_ID: noo-controller
  NODE_IP: 100.64.0.1
  NODE_TIER: 1
  CLUSTER_MODE: controller
  VLLM_MODEL: google/gemma-4-12B-it-qat-w4a16-ct
```

Over the API, `compose_env` is [written only by an admin
person](#settings-only-an-admin-person-writes).

An already-set environment variable always wins (`NODE_ID=other noo stack
start` still overrides). A key present in **both** `.env` and
`compose_env` is reported loudly at every launch — two sources with a
silent winner is the failure this split exists to remove.

## Where does a value go

Three planes, one home each. A value in two of them creates a silent
winner.

| Plane | Home | Holds | Applied by |
|---|---|---|---|
| **Secrets** | `secrets/env.sops` (`NOO_SECRETS_BACKEND=sops`) | passwords, API keys, tokens, passphrases | `scripts/lib-secrets.sh` (`load_secrets`) before compose; `noo security secrets …` to edit |
| **Config** | `noomesh.yaml` | everything else — nested sections for the application, `compose_env` for compose | `env_or_yaml` at runtime; `load_config` before compose |
| **Posture** | `noo_security_posture` table | a short allow-list of security gates | `noo security posture …`; restart to apply |
| *(bootstrap)* | `.env` | the flags read before the secret store or the YAML can load | the launcher shell |

Decide in this order:

1. **Would leaking it hurt?** → the secret store. Never also in `.env`.
2. **Is it one of the posture gates?** → posture. The list is an allow-list
   in `gateway-rust/src/posture.rs` and `src/noomesh/posture.py`, pinned to
   each other by `tests/test_posture_key_parity.py`:

   | Gate | Meaning |
   |---|---|
   | `NOO_EXEC_APPROVAL_MODE` | `auto` \| `approval` \| `strict` tool-execution gating |
   | `NOO_NODE_AGENT_PRIVILEGED` | whether the node-agent **container** runs privileged (mirrored into `.env` for compose, and the container is recreated on change; `posture list` reports the container's actual state) — an opt-in compose profile the fleet does not deploy; every Linux node runs the host binary as `noo-agent` in the `docker` group (a Mac runs it as the enrolling user) ([node-agent.md](../security/node-agent.md)) |
   | `NOO_MCP_EXTERNAL_ENABLED` | opens the user MCP door (`/mcp/user`) |

   At boot the gateway (and the Python worker) read the table and set those
   keys in the process environment *before serving*, so the DB is
   authoritative and `.env` is only the bootstrap fallback.
   `POST /api/security/posture` is operator-only: an app-admin JWT is
   refused; the cluster credential is required.

   ```bash
   noo security posture list                 # running vs desired, pending_restart
   noo security posture set NOO_EXEC_APPROVAL_MODE approval
   noo security posture apply-profile hardened   # or: dev
   noo stack restart gateway
   ```

   Profiles: `hardened` = `approval` mode, unprivileged node-agent container;
   `dev` = `auto` mode, privileged node-agent container (the opt-in compose one; fleet node agents are host processes with the Docker socket). Neither changes what
   a node accepts from the controller — that is the node's own contract, not
   a posture key ([node-agent.md](../security/node-agent.md)).
   Tenant isolation is deliberately not a
   gate here: an unattributed data read resolves a scope (the sole account on
   a single-account install) or fails closed, on every install.
   Both leave the external MCP door **closed** — opening it is a decision
   about a specific person, made with a single-key `posture set`.
3. **Must it exist before the DB or the secret store can be read?** →
   `.env`. That is `NOO_SECRETS_BACKEND`, `NOO_INSTALL_MODE` (dev vs dist),
   `NOO_IMAGE_TAG`, the data-root trio (`NOO_DATA_ROOT` / `NOO_INSTANCE` /
   `NOO_PORT_OFFSET`) and `NOO_DEFAULT_PROFILE` — read by the launcher
   scripts straight from `.env` before compose files are even chosen.

   **The four add-on flags used to be on this list and are gone.** Which
   add-ons run is declared in `noomesh.yaml` under `addons:`; the launcher
   reads that map to compose each enabled add-on's overlay file and the gateway reads the same
   mounted file for routing and refusals. `noo stack start` refuses to run
   if it still finds `NOO_PRO_ENABLED`, `NOO_TRELLION_ENABLED`,
   `NOO_TRELLION_INTEL_ENABLED` or `NOO_VOICE_ENABLED` in `.env` — a stale
   flag beside a live declaration is how a licensed add-on silently changes
   state on upgrade. The TLS/mTLS family
   (`NOO_TLS_*`, `NOO_NATS_TLS`, `NOO_PG_SSLMODE`,
   `NOO_MTLS_*`) is also env-only for good: it must not be weakenable from
   a YAML edit and is needed to *connect* to the database.
4. **Everything else** → `noomesh.yaml`: a nested section if the
   application reads it at runtime, `compose_env` if compose interpolates
   it or a host script needs it.

Two rules that follow from this:

- **If the system already declares a fact, config must not restate it.**
  The embedding model of a placement, the vector dimension of a column, a
  channel's linked identity — a restatement becomes a stale override that
  silently wins.
- **Verify against the container, not `docker compose config`** (which
  reads `.env`, not what the launcher injects), and not with
  `docker exec … printenv` (the gateway image has no shell):

  ```bash
  docker inspect noo-gateway --format '{{range .Config.Env}}{{println .}}{{end}}' | grep '^VAR='
  ```

  Env changes need a container **recreate** (`noo stack restart --force`),
  not a restart.

## Asynchronous operations

The long routes (recluster, extract-relations, consolidate, navigate, traverse,
ingest) start an operation and wait a bounded time for it before answering with
the result (`200`) or a handle (`202`); see
[api.md](api.md#asynchronous-operations-routesopsrs). Settings, all resolved
`noo_settings` row → env var → default, and so hot-reloaded within ~15 s (they
are registered string settings, so an admin sets them with
`POST /api/settings/flags/set`):

| Key | Default | Meaning |
|---|---|---|
| `NOO_OPS_WAIT_GRAPH_RECLUSTER_SECS` | `0` | seconds the route holds a request before answering `202` (`0` = always a handle) |
| `NOO_OPS_WAIT_GRAPH_EXTRACT_RELATIONS_SECS` | `3` | same |
| `NOO_OPS_WAIT_GRAPH_ENTITY_CLEANUP_SECS` | `3` | same |
| `NOO_OPS_WAIT_SNAPSHOTS_CONSOLIDATE_SECS` | `3` | same |
| `NOO_OPS_WAIT_GRAPH_NAVIGATE_SECS` | `12` | same; comfortably above a navigation's usual runtime |
| `NOO_OPS_WAIT_GRAPH_TRAVERSE_SECS` | `12` | same |
| `NOO_OPS_WAIT_RAG_INGEST_SECS` | `3` | same |
| `NOO_OPS_WAIT_DOCS_INGEST_SECS` | `3` | same |
| `NOO_OPS_RESULT_TTL_SECS` | `86400` | seconds a finished operation's result is kept (60 to 2592000) |

Every wait is capped at 25 s, whatever is set. `?wait=<s>` on a request
overrides it for that request. Read from the environment only (no admin
setting): `NOO_OPS_MAX_ACTIVE_PER_OWNER` (default 8, live ops per account) and
`NOO_GATEWAY_INSTANCE` (the runner id; default the hostname). If one gateway
instance's container is recreated its old rows are failed by the heartbeat
sweep rather than at boot.

## Behavioural flags

Feature toggles an admin may flip from the dashboard without a restart.
Resolution at every read: `noo_settings` row → env var → registered
default, cached and refreshed every 15 s. The registry
(`gateway-rust/src/routes/settings.rs`, mirrored in
`src/noomesh/settings.py`):

| Flag | Category | Default |
|---|---|---|
| `CLOUD_PROVIDERS_ENABLED` | features | off |
| `NOO_EVOLVE_HOFSTADTER_ENABLED` | features | on (with the evolve add-on) |
| `kiosk.graph_labels` | kiosk | off — **DB only** (see below) |
| `at_rest.unencrypted_accepted` | security | off — **DB only, person only** (see below) |
| `at_rest.recovery_key_acknowledged` | security | off — **DB only, person only** (see below) |
| `NOO_HEARTBEAT_TZ` (string) | heartbeat | `America/New_York` |
| `NOO_REPORTS_DRIVE_FOLDER_ID` (string) | heartbeat | empty (reports are sent inline) |
| `NOO_OPS_WAIT_<TYPE>_SECS`, `NOO_OPS_RESULT_TTL_SECS` (strings) | ops | see [Asynchronous operations](#asynchronous-operations) |

`CLOUD_PROVIDERS_ENABLED` gates every `claude-*`, `gpt-*` and `gemini-*`
model. With it on and the provider's key in the secret store
(`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY` or
`GOOGLE_API_KEY`), such a model runs the same agent loop as a node model —
tools, memory, retrieved context, session — on the controller, calling the
provider directly. A provider that fails is reported as that provider's
error; the turn never falls back to a node model, and a failing node never
falls back to a cloud provider.

`NOO_SELF_MODIFY_ENABLED` (category `selfdev`) was also removed: the
state-changing self-admin MCP tools it gated are gone, so the model can no
longer restart or rebuild its own stack and the flag had nothing left to
switch. The `/api/mesh/restart` and `/api/mesh/rebuild` endpoints it used to
gate now require the **Admin** role instead — the gate was replaced before the
flag was deleted, since dropping a default-off flag on its own would have
opened those endpoints.

The `NOO_AGENT_*` gates and `NOO_SELF_DEVELOP_AUTO_RESTART` are not in this
registry. The add-on that owns them reads them from its own container
environment; a row here would be a switch on another process's behaviour that
this one cannot honour.

At-rest encryption (i10a) is opt-in, not yet validated on real hardware (decision 2026-10-26).
`at_rest.unencrypted_accepted` records that a person has accepted this
controller's data being stored unencrypted on disk (i10a). It has no env
layer and can be set only by a person's own credential: the cluster
credential and service keys get 403, so `updated_by` and `updated_at` (and
the `setting_flag_set` audit event) always name who decided and when. While
it is on, `noo cluster verify` shows the at-rest rows as accepted risk and
still states that the data is not encrypted. Switch it with
`noo security at-rest opt-out|opt-in|status`.

`at_rest.recovery_key_acknowledged` records that a person was shown the
encrypted state volume's recovery key (once, on a terminal, never stored) and
confirmed storing it off the machine by retyping its first and last groups
(i10a). Person-only and DB-only like the opt-out; `noo cluster verify` shows
the `at-rest recovery key` row as a warning until it is set. Written by
`noo security at-rest create-volume` and by `noo onboard`.

`kiosk.graph_labels` decides whether `/api/kiosk/graph` sends the kiosk
display entity names and relation types. It has **no env layer**: it is the
`noo_settings` row or the default (off), so who switched names on and when
is always on record (`updated_by`, `updated_at`, and a `setting_flag_set`
audit event). It replaces the gateway env var `NOO_KIOSK_GRAPH_LABELS`,
which is retired and ignored — there was no one-release overlap, because
the page never asked for names under the old two-party rule, so no display
was showing them. Switch it from the controller with
`noo kiosk labels on|off|status`, or from the console's admin panel. The
gateway that handles the write applies it at once; any other gateway
instance within the 15 s reload. The kiosk credential cannot write it
(refused before dispatch, and again in the handler), and nothing the
display sends can turn it on. While it is on the display shows
`LABELS ON`, `noo kiosk status` on the display says so, and
`noo cluster verify --controller` reports a WARN (`kiosk labels`: entity
names are shown on the kiosk display) — never a FAIL.

`GET /api/settings/flags` lists them with the winning source (`db` / `env`
/ `default`) and, for a `db` row, `updated_by` and `updated_at`;
`POST /api/settings/flags/set {key, value}` is Operator/Admin-only (never a
kiosk credential) and audited. Add-ons are not in this registry either: a DB toggle cannot affect
what the launcher deploys, because the launcher runs before the database
does. They live in `addons:` — see above.

## Related

- [env.md](env.md) — every environment variable each component reads
