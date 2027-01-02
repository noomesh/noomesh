# Environment Variable Reference

Every variable listed here is read by code in this tree — the Rust gateway,
the `noo` CLI and launcher scripts, the Go node-agent and host daemon, the
Python workers, or `docker-compose.cluster.yml`. Variables nothing reads
are not listed. Most values do **not** belong in `.env`: read
[config.md — Where does a value go](config.md#where-does-a-value-go) first.
Secrets go in the secret store; topology goes in `noomesh.yaml` (each
`services.*` key names its env override); only the bootstrap flags and the
TLS switches live in `.env`.

Two repo-wide indirections apply to the tier-1 secrets below (the stack's
own trust fabric: `NOO_JWT_SECRET`, `NOO_CLUSTER_SECRET`,
`NOO_CONTROLLER_SECRET`, `NOO_NODE_AGENT_TOKEN`, `REDIS_PASSWORD`,
`NOO_AUDIT_HMAC_KEY`, the `NATS_*_PASSWORD`s, the
`NOO_*_DB_PASSWORD`s, the agent/JWKS/entitlement keys), read in ONE place
per language (`gateway-rust/src/secret_env.rs`, `noomesh.secret_env`), in
this order:

1. **`<NAME>_FILE`** (e.g. `NOO_JWT_SECRET_FILE=/run/secrets/noo_jwt_secret`)
   — the value is the file's content, minus one trailing newline. A named
   file that is unreadable or empty is a **refusal**, not "unset". This is
   what lets a multi-line PEM (`NOO_JWT_SIGNING_KEY_FILE`) arrive as
   `openssl` wrote it instead of base64 on a dotenv line.
2. **`NOO_SECRET_<NAME>`** (e.g. `NOO_SECRET_NOO_JWT_SECRET`) — the older
   prefix convention, still honoured.
3. **`<NAME>`** — the plain variable. noomesh's own containers no longer
   receive this form: compose delivers every tier-1 secret to the gateway,
   worker, redis, postgres, grafana and browser as a `/run/secrets` file
   with a `<NAME>_FILE` pointer (and `PGPASSFILE` for database passwords).
   The add-on containers still receive the plain variable until their
   images read `_FILE`. See
   [secrets.md — How secrets reach a container](../security/secrets.md#how-secrets-reach-a-container).

Setting both `<NAME>` and `<NAME>_FILE` is a compose/launcher skew, and
the gateway (preflight `secret_files`), the worker and the redis
entrypoint refuse to start on it rather than pick one. See
[secrets.md — How a service reads a secret](../security/secrets.md#how-a-service-reads-a-secret).
There is no `PAI_SECRET_*` any more — that prefix predates the `noomesh`
rename and is gone from this tree.

Check what a container actually received (the gateway image has no shell,
so `printenv` is not an option):

```bash
docker inspect noo-gateway --format '{{range .Config.Env}}{{println .}}{{end}}' | grep '^NOO_'
docker inspect noo-gateway --format '{{range .Mounts}}{{println .Destination}}{{end}}' | grep /run/secrets     # which secret files it was given (names only)
```

## Bootstrap flags (`.env`, read by the launcher before anything else)

When the `noo` CLI loads this file for a command, it reads each line by
docker compose's rules: without quotes a value ends at the first ` #` (the
rest is a comment), in single or double quotes a `#` is part of it, and of
two lines for one key the last counts. A variable already set in the
environment wins over the file. Unlike compose, the CLI does not expand
`${VAR}`: the value is that text. The launcher scripts, and a few CLI checks
that look up one key themselves (`NOO_SECRETS_BACKEND`, `NOO_IMAGE_TAG`,
`NOO_INSTALL_MODE` and `NOO_BASE_REGISTRY` among them), keep their own
simpler reading. So write a plain `KEY=value` line, one for each key, with no comment
after the value: every reader agrees on that. `noo upgrade` refuses a file
with a key whose value depends on the reading
([upgrade](../operating/operator-manual.md#upgrade)).

> **Add-ons are not here.** Which add-ons run is declared in `noomesh.yaml`
> under `addons:` — one map, read by the launcher to compose each enabled
> add-on's overlay file (add-ons have no compose profiles) and by
> the gateway for routing and refusals. The four flags that used to sit in
> this table (`NOO_PRO_ENABLED`, `NOO_TRELLION_ENABLED`,
> `NOO_TRELLION_INTEL_ENABLED`, `NOO_VOICE_ENABLED`) are **retired**, and
> `noo stack start` refuses to run while any of them is still in `.env`.
> See [add-ons](../getting-started/add-ons.md).

| Variable | Default | Read by | Purpose |
|---|---|---|---|
| `NOO_SECRETS_BACKEND` | `env` when unset (onboarding always writes `sops`) | `scripts/lib-secrets.sh` | `sops` decrypts `secrets/env.sops` into the launcher environment; `env` (plaintext `.env`) is retired — the launcher refuses to start it, and verify, scan and upgrade fail it ([secrets](../security/secrets.md#noo_secrets_backend)) |
| `NOO_SECRET_RUNDIR` | unset: `/run/noo/secrets` as root, `/dev/shm/noo-secrets-<uid>` otherwise | `scripts/lib-secrets.sh` | the tmpfs directory the launcher writes the compose `file:` secrets to (0700, must be RAM-backed or the launch is refused); exported to compose, which has a nonexistent default so a launch that skipped the launcher fails instead of starting without credentials ([secrets](../security/secrets.md#where-the-files-live)) |
| `NOO_SECRET_CHOWN_IMAGE` | the helper image: `ghcr.io/noomesh/nginx:<tag>@sha256:…` from the compose `model-cache` line and the lock's `nginx` row (`scripts/lib-helper-image.sh`) | `scripts/lib-secrets.sh` | the image of the throwaway container that hands the secret files to their containers' uids when the launcher is not root (no network, read-only root, `CAP_CHOWN` and `CAP_DAC_READ_SEARCH` only) |
| `NOO_INSTALL_MODE` | `dev` | `scripts/noomesh-start.sh` | `dist` starts from published images (`docker-compose.dist.yml`); `dev` builds from source |
| `NOO_INSTANCE`, `NOO_PORT_OFFSET` | unset, `0` | `scripts/lib-instance.sh` | a second stack on one host: compose project `noo-<instance>`, container prefix, network, and every host port shifted by the offset ([multi-instance](../getting-started/multi-instance.md)) |
| `NOO_IMAGE_PREFIX`, `NOO_IMAGE_TAG` | `ghcr.io/<owner>`, newest `stack-v*` tag | launcher, compose | which images dist mode pulls; `NOO_IMAGE_DIGEST_<IMAGE>` pins are exported from `stack.lock`. The lock pins the first-party images AND the third-party runtime images (nats, nginx, redis, loki, prometheus, alertmanager, grafana, node-exporter, vLLM, ollama), and the harrier embedder artifact (`harrier@sha256:`, which no compose service reads: the CLI pulls it by that digest); a dist start refuses to pull one of those by tag or at a digest the lock does not name (an override such as `VLLM_IMAGE` of a locked repository must name its digest, or be unset). The first line of the lock, `# stack <tag>`, is inside the signed bytes: `noo upgrade --stack` refuses a lock signed for another tag, and a lock from before that line existed (stack tags up to v0.6.5) is accepted without it, with a warning. |
| `NOO_<NAME>_PATH` | `../noo-<name>` (`_` in the add-on name becomes `-`) | `scripts/lib-addons.sh` `addon_overlay`, `noo security secrets` | a development checkout of a licensed add-on (`<NAME>` is its `addons:` key upper-cased, e.g. NOO_EVOLVE_PATH): its own `docker-compose.<name>.yml` is composed instead of the overlay from its signed bundle, `addons/<name>/docker-compose.yml` |
| `NOO_PULL_POLICY` | `build` in dev, `missing` in dist | launcher exports it; the trellion overlay's `pull_policy:` | whether compose builds or pulls the add-on images. Set by `NOO_INSTALL_MODE`, not by hand |
| `NOO_DATA_ROOT` | — | compose, `lib-instance.sh` | host root for every stateful volume; instances must use `<root>/instances/<name>` |
| `NOO_STATE_ROOT` | `$NOO_DATA_ROOT` | compose (`${NOO_STATE_ROOT:-${NOO_DATA_ROOT}}`), `lib-instance.sh` `noo_state_root`, `noo cluster verify` at-rest rows, onboard's storage step, `noo stack clean --deep` | host root for the sensitive state set only: postgres (unless `NOO_PG_DATA` is set, which still wins), redis, nats, prometheus, grafana, loki and noo-data. Unset, every path is exactly what it was under `NOO_DATA_ROOT`. Models, hf-cache, ollama and images always stay under `NOO_DATA_ROOT`. i10a points it at the encrypted (LUKS2, TPM-unlocked) volume: a fresh `noo onboard` that says yes sets it to `<data root>/state` (and `NOO_PKI_DIR` to `<data root>/state/pki`), and every launcher then refuses to start while that volume is not open (`noo config launch-check state-root`, `scripts/lib-state-volume.sh`); setting it by hand to a directory that does not hold your current state starts those services empty, so move the data first. A named instance must scope it like the data root (`<root>/instances/<name>`). `claude-config` and `alertmanager-data` are plain Docker volumes and join the state set at migration, not through this variable |
| `NOO_CLAUDE_CONFIG_VOLUME` | `claude-config` | compose (`docker-compose.cluster.yml`, the gateway's `/root/.claude` mount) | which volume holds the gateway's Claude config. Unset, the plain named volume it has always been. `noo security at-rest migrate` sets it to `claude-config-state`, a bind under `NOO_STATE_ROOT`, after copying the data; `--rollback` restores `.env`. Do not set it by hand: the bind starts empty |
| `NOO_ALERTMANAGER_VOLUME` | `alertmanager-data` | compose (alertmanager's `/alertmanager` mount) | the same switch for alertmanager's silences and notification log (`alertmanager-data-state` under `NOO_STATE_ROOT`) |
| `NOO_BIND_MODE` | unset (loopback) | `scripts/lib-bind-addr.sh`, `noo cluster verify` | where the published ports bind: `tailnet` (auto-detect this box's 100.64.0.0/10 address — recommended for a controller), `local` (`127.0.0.1`), `all` (`0.0.0.0`) or a literal IP. Sets `NOO_BIND_ADDR`, `NOO_GRAFANA_BIND_ADDR` and `GRAFANA_ROOT_URL`; apply with `noo stack restart --force` |
| `COMPOSE_PROFILES` | unset | the launcher (start, restart, rebuild), which passes each as `--profile` | profiles enabled beside the launcher's own `--profile` flags (compose alone ignores this variable once a flag is given). Declare it in `noomesh.yaml` `compose_env`, not `.env`. Set in both (or exported in the shell) with different profiles, the environment's is used and the launcher prints one `WARN: COMPOSE_PROFILES is set in this launch's environment (…) and in .env (…)` line. Today's one operator use is `embed-cpu` (the optional CPU-only embedder `ollama-embed-cpu` + its mTLS sidecar; the launcher derives its door for `PAGEINDEX_EMBEDDING_EXTRA_URLS`, so never type it; embed-capacity runbook); `sensors` is the other. Keep any profiles already listed. A profile only gates a compose service — it is not an add-on (add-ons are the `addons:` map) |
| `NOO_COMPOSE_GPU` | unset: ask the card | the launcher (start, restart, rebuild), `scripts/lib-compose.sh` | whether `ollama-embed` gets the GPU. Unset, `nvidia-smi` decides. `1` gives it the GPU without asking; `0` runs it on CPU, which is a choice and is not recorded in `.noo-gpu-degraded`; declared in `compose_env`, it also keeps `gpu-recover` from moving the embedder. `nvidia-exporter` follows the card, not `0`. In the environment it applies to that one launch; to keep it, declare it in `noomesh.yaml` `compose_env`, not `.env` ([host updates runbook](../operating/runbooks/host-updates.md)) |
| `NOO_DOCKER_REPROBE_SECS` | `30` | the launcher (start, restart, rebuild), `scripts/lib-stuck-container.sh` | the longer bound, in whole seconds, on a question to Docker. A container that did not answer `docker inspect` within `NOO_DOCKER_PROBE_SECS` (10) is asked again with it, and left out of the launch when it does not answer then either. A whole start, `noo stack restart --force` and a rebuild that starts the stack also ask `docker info` for the NVIDIA runtime with it; without an answer the launcher says that Docker is slow and asks once more with three times the bound (90 s by default), then exits 1 with every container as it was ([host updates runbook](../operating/runbooks/host-updates.md)) |
| `NOO_NVIDIA_SMI_PATHS` | `/usr/lib/wsl/lib/nvidia-smi /usr/bin/nvidia-smi /usr/local/bin/nvidia-smi /opt/nvidia/bin/nvidia-smi` | the launcher (start, restart, rebuild), `scripts/lib-compose.sh`; `noo-hostd` for `gpu-recover`, through the launcher's own lookup | the files tried, in order, when `nvidia-smi` is not on `PATH`: a space-separated list that replaces the default one. Set but empty means `PATH` only. The node agent and the `noo` CLI do not read it: the agent looks on `PATH` and then in the four default places, the CLI on `PATH` alone (so also for the controller profile's GPU tier). On a host whose `nvidia-smi` is somewhere else, link it to `/usr/local/bin/nvidia-smi`, which is one of the four places and normally on `PATH`, so that every component finds it. To keep the setting, declare it in `noomesh.yaml` `compose_env`, not `.env` |

## Transport security (`.env`, written by `noo onboard`)

| Variable | Read by | Purpose |
|---|---|---|
| `NOO_TLS_CA`, `NOO_TLS_CERT`, `NOO_TLS_KEY` | gateway (`tls.rs`, `state.rs`), node-agent (`internal/config`), `noo` CLI (`http.rs`), workers | certificate material. **The gateway requires all three**: it serves HTTPS only and refuses to start (naming each unset, missing or unreadable file, and `noo onboard --only enrollment` as the remedy) when any is unusable — there is no plaintext listener (`tests/test_gateway_refuses_plaintext.py`). The gateway's bus, Redis and Postgres connections use the same three files: the cluster CA as the only root and the client certificate, with `sslmode=verify-full` added to a Postgres DSN that names no `sslmode`; a file that cannot be used is an error naming the setting, and no connection is made. Its calls to itself and its `--health` probe trust `NOO_TLS_CA` only. **A set-but-unusable `NOO_TLS_CA` is fatal everywhere**: the gateway and a node's harness refuse to start when a cluster client (CA, node pin, client certificate) cannot be built from the files these settings name, and a certificate without its key, or a pair without `NOO_TLS_CA`, counts as unusable; the agent refuses to start, the CLI refuses the request (exit 3, `tls_untrusted`), and a `tls://` NATS URL whose config cannot be built is a hard error rather than a plaintext connect. With `NOO_TLS_CA` unset the CLI falls back to the cluster CA at `$NOO_PKI_DIR/ca.crt` or `/etc/noo/pki/ca.crt`, then the platform verifier — never to an unverified connection |
| `NOO_TLS_PG_DIR` | gateway (`state.rs` `pg_role_leaf`) | directory of the Postgres role leaves (`<role>.crt`/`.key`, compose sets `/app/pki/gateway/pg`). A Postgres DSN that names no `sslcert` presents the leaf for its user from here, because `pg_hba.conf` requires the certificate's CN to be the role; unset, or no leaf for that user, it presents `NOO_TLS_CERT` as before and a role with a `verify-full` rule refuses it. Every compose DSN names its own leaf |
| `NOO_REPO_ROOT` | `noo` CLI (`envfile.rs`) | declares which checkout is this box's install. On an **enrolled** box (`/etc/noo/controller-url` exists) `NOO_GATEWAY_URL`, `CONTROLLER_URL`, `NOO_TLS_CA`, `NOO_TLS_CERT` and `NOO_TLS_KEY` are read from a config file only when the repo root was declared this way (or is the standalone install home) — not from whichever checkout the cwd happens to be inside. `noo auth status` names any file whose keys were dropped |
| `NOO_MTLS_GATEWAY` | gateway | **Enforced by default.** Unset or empty means ON whenever `NOO_TLS_CA` names an existing file (and the gateway boots with a loud warning if there is no usable CA). Enforcing means: a cluster token whose actor disagrees with the presented client certificate is refused, and so is a fleet-secret token that arrives with NO node certificate (only this host's own loopback is exempt), so a node cannot name another node by leaving its certificate out; the refusals are counted as `fleet_secret_off_node_refused` / `fleet_token_no_cert_refused`. A client with no certificate still connects — the dashboard, CLI and MCP doors share this listener, and they do not use the fleet token — but a certificate that is not signed by the cluster CA is rejected at the handshake. `true/1/yes/on` is the same as unset but the gateway refuses to start if `NOO_TLS_CA` is unset or missing. `false/0/no/off` is the explicit opt-out: the gateway logs a warning at every boot that a node can then present a fleet token naming another node; `noo cluster verify` warns too (remedy: remove `NOO_MTLS_GATEWAY=false` from `.env` and recreate the gateway). Anything else is read as unset |
| `NOO_MTLS_NODES` | node-agent | **retired**. :8081 is mTLS-only — a cluster-CA client certificate is required at the handshake, and an agent without `NOO_TLS_CA`/`NOO_TLS_CERT`/`NOO_TLS_KEY` refuses to start (no plaintext listener). A stale `false`/`0`/`no`/`off` line is a startup **refusal** naming the line to remove; any other value is inert. Remove it from `/etc/noo-node-agent.env` / `.env` |
| `NOO_NATS_TLS` | workers, compose | transport encryption on the Python side and for the service containers. (`NOO_REDIS_TLS` is retired: the Redis service is TLS-only and nothing reads it; a `redis://` URL is refused with the reason. A value left in an old `.env` is ignored.) |
| `NATS_GATEWAY_USER` / `NATS_GATEWAY_PASSWORD` | gateway (`state.rs`) | the gateway's own bus credential. Unset ⇒ the gateway **refuses to connect** |
| `NATS_WORKER_USER` / `NATS_WORKER_PASSWORD` | noo-worker; trellion and trellion-intel only as the one-release fallback (`cluster/messaging.py`) | the worker bus credential. Unset ⇒ the pool **refuses to connect** |
| `NATS_ADDON_USER` / `NATS_ADDON_PASSWORD` (`_FILE`) | trellion (`trellion`), trellion-intel (`trellion_intel`) | an add-on's OWN bus principal: subscribe on exactly its subjects, reply on `_INBOX_gw.<name>.>`. The user is a literal in the add-on's overlay; the password file is delivered only when the store holds `NATS_TRELLION_PASSWORD` / `NATS_TRELLION_INTEL_PASSWORD`. No password (or a user naming another add-on), the pool presents the worker pair and logs `nats_addon_principal_fallback` |
| `NATS_NODE_USER` / `NATS_NODE_PASSWORD` | node-agent (`internal/messaging`), node harness | that node's bus credential, delivered over the rail. Unset ⇒ the agent **refuses to connect** |
| `NATS_USER` / `NATS_PASSWORD` | **retired** — nothing reads them, no compose service is handed them, the server no longer defines the shared user | the shared fleet credential, retired. A client whose own pair is unset refuses and names the verb that mints it; a still-set `NATS_USER` only makes that refusal say "retired". Remove the stored values by hand (`noo security scan` / `secrets audit` name them) |
| `NOO_NATS_LEGACY_SHARED_CREDS` | **retired** | was the posture bridge to the shared pair. Not in the posture catalog, not read by any process; `noo cluster verify --controller` FAILs while it is set on anywhere (WARN for a stale closed value) |
| `NOO_NATS_ALLOW_ANONYMOUS` | all three | `1` → connect with no credential at all. Without it a process with neither pair set **refuses to connect**: an empty user is not "no auth", it is an anonymous connection the server accepts, which removes bus authentication silently. Local dev against a password-less NATS only |
| `NOO_PG_SSLMODE`, `NOO_PG_SSLROOTCERT`, `NOO_PG_TLS_REQUIRED` | workers | Postgres transport fallbacks for a DSN that names none; the compose DSNs carry `sslmode=verify-full` and the client certificate themselves, and the server accepts nothing else |
| `NOO_PKI_DIR` | gateway, workers, compose | the PKI directory mounted for stunnel sidecars and cert-expiry checks |
| `NOO_VLLM_TLS`, `NOO_LLAMACPP_TLS`, `NOO_OLLAMA_TLS`, `NOO_RERANKER_TLS` | **retired** | per-backend TLS switches. Every backend door is mTLS unconditionally (vLLM natively, the rest behind a `noo-stunnel-<x>` sidecar), so there is nothing to switch. The node env template renders them empty and inert; a leftover `false`/`0`/`no`/`off` is a node-agent **refusal to start** naming the line ([node-agent.md](../security/node-agent.md)) |
| `NOO_NODE_CERT_ORG`, `NOO_SERVICE_CERT_ORG`, `NOO_CONTROLLER_CERT_ORG` | **retired** | certificate-organisation overrides. The orgs are fixed by the PKI; a value still set is a node-agent **refusal to start** naming the variable (`internal/auth/principal.go`) |

The three per-principal NATS pairs above are **minted**, not hand-written:
`noo onboard` mints the gateway's and the workers' on a fresh install and
renders `monitoring/nats/users.conf` before the stack starts, and each node's
own pair rides its provision bundle. The server verifies a bcrypt digest from
that file, so changing one of these values without re-rendering it leaves the
holder looping on `Authorization Violation` — `noo cluster nats-users render
--rotate` is the rotation, and `noo security secrets rotate` refuses these
keys for that reason. `noo cluster nats-users render` also writes
`NATS_GATEWAY_USER` / `NATS_WORKER_USER` into `.env` when they are absent,
so one command is a whole migration.

## Posture gates (DB-authoritative; `.env` is the fallback)

Set with `noo security posture set`; the gateway copies the DB values into
its environment at boot. See [config.md](config.md#where-does-a-value-go).

| Variable | Default | Read by |
|---|---|---|
| `NOO_EXEC_APPROVAL_MODE` | `strict` | `middleware.rs`, workers. Posture-only: a `noomesh.yaml` `security.exec_approval_mode` is a startup refusal, not an override |
| `NOO_NODE_AGENT_PRIVILEGED` | `false` | compose (`privileged:` on the node-agent service). A posture gate: `noo security posture set` / `apply-profile` mirror it into `.env` as `true`/`false` and recreate the node-agent container when its actual state differs; `posture list` and `cluster verify` read `docker inspect` |
| `NOO_MCP_EXTERNAL_ENABLED` | off | `mcp_external.rs`, compose |
| `NOO_APPROVAL_BREAK_GLASS` | **retired** | approval decisions always take a named operator login. A posture row or gateway env value still open (`1`, `true`, `yes`, `on`) makes the gateway **refuse to start**, naming it; clear it with `noo security posture set NOO_APPROVAL_BREAK_GLASS 0` (a closed row is deleted at the next start) |
| `NOO_SELF_CALL_SHARED_SECRET` | **retired** | nothing reads it. A shared secret never buys inference: the fleet door refuses `/v1/*` and `/api/external/*` (counted as `self_call_shared_secret_refused`) and the controller door admits nothing. A leftover posture row is deleted at boot when closed, and warned about while set on (`noo security posture set NOO_SELF_CALL_SHARED_SECRET 0` closes it); it is not a boot refusal. A leftover `.env` or `secrets/env.sops` line draws a launcher WARN (`scripts/retired-env-keys`). `NOO_CONTROLLER_SECRET` stays: its one remaining job is the gateway's boot guard (no controller secret, no start) |
| `NOO_BUS_PRINCIPAL` | **retired** | workers always require a verified `Noo-Principal` on `worker.*`. A posture row or gateway env value still at `optional` makes the gateway **refuse to start**, naming it; clear it with `noo security posture set NOO_BUS_PRINCIPAL required` |

## Gateway (Rust)

Service endpoints have a YAML home (`services.*`); the env name is the
override. Everything else below is env-only.

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_URL`, `NATS_URL`, `REDIS_URL`, `OLLAMA_URL`, `NOO_GATEWAY_URL`, `NOO_PROMETHEUS_URL`, `NOO_LOKI_URL`, `NVIDIA_EXPORTER_URL` | see [config.md](config.md#services--endpoints-gateway--workers) | overrides for `services.*` |
| `PAGEINDEX_EMBEDDING_URL`, `PAGEINDEX_EMBEDDING_BACKEND` | ollama-first | the static embed endpoint and its wire format (`embedding_client.rs`) |
| `PAGEINDEX_EMBEDDING_MODEL`, `EMBEDDING_MODEL`, `EMBEDDING_DIM` | — | **seed only** (i145): on the first boot with no embedding space recorded, they name the `knowledge` space's model and width (after the model the role=embed placements declare). After that the space record in the DB decides (`noo cluster embedding-space`), and a value that disagrees is logged once at boot (`embedding_env_ignored`) |
| `PAGEINDEX_EMBEDDING_EXTRA_URLS` | empty | comma-separated extra static embed endpoints (same model and wire format as `PAGEINDEX_EMBEDDING_URL`), balanced with the mesh nodes and the primary — e.g. the optional CPU embedder, `https://noo-stunnel-ollama-embed-cpu:11434` (runbook) |
| `OLLAMA_EMBED_NUM_PARALLEL`, `OLLAMA_EMBED_CPU_NUM_PARALLEL` | `4`, `4` | compose-only: `OLLAMA_NUM_PARALLEL` for `ollama-embed` / `ollama-embed-cpu` (concurrent requests per loaded model; container-wide) |
| `OLLAMA_EMBED_NUM_PARALLEL` on a CPU-only box | `1` on a new CPU-only install | One slot prefills about 3x faster on a 4-core CPU (~370 against ~125 tok/s) and saves cache, with no embedding loss (measured, i802). `noo onboard` writes it to noomesh.yaml `compose_env` on a NEW CPU-only install; on an existing CPU-only controller where nothing set it, `noo upgrade` sets it and says so, with the command that puts 4 back; any value set is left alone. |
| decided chat context (placement `OLLAMA_CONTEXT_LENGTH`, else the tier profile's context) | the profile's context | not a variable: the one context the gateway decides per Ollama chat model (capped by the model's ceiling, then by memory; i802) and sends as `options.num_ctx` on every chat call to that Ollama, including one the controller dials itself (its `OLLAMA_URL` or `noo-stunnel-ollama`, as on a box whose agent is loopback-only), which counts as the controller's own node; an off-box `OLLAMA_URL` that names no enrolled node gets none; the node agent sends the same value on its own Ollama jobs (desired-config `chat_contexts`). `noo cluster show <node>` prints it beside the context the daemon runs now and why it was capped |
| `NOO_REFUSAL_STORM_PER_MIN` | `120` | `middleware.rs` request logger: refusals (401/403/429) one peer may collect in a minute before the gateway pages `auth.refusal_storm` (one page per peer per hour). `0` disables. A caller retrying a rejected credential is an outage that reads as traffic — 17k refused calls/hour went unread for ten hours on 2026-09-22; `noo doctor strangers` shows the same as a `refused … STORM` row |
| `NOO_LOGS_INGEST_BYTES_PER_MIN`, `NOO_LOGS_INGEST_REQUESTS_PER_MIN` | `8388608`, `120` | `routes/logs_ingest.rs`: what one node may push to `POST /api/cluster/nodes/{node_id}/logs` in a minute (decoded bytes, pushes) before the gateway answers 429 with `Retry-After`. Zero or garbage keeps the default; the body cap (4 MB) is fixed |
| `NOO_STT_URL`, `NOO_STT_BACKEND`, `NOO_STT_MODEL`, `NOO_STT_API_KEY_ENV`, `NOO_TTS_URL`, `NOO_TTS_BACKEND`, `NOO_TTS_VOICE`, `NOO_TTS_API_KEY_ENV` | `https://noo-whisper:8000`, `https://noo-piper:8000` | voice providers (`stt_client.rs`, `tts_client.rs`). https only: an `http://` URL is refused, never dialled. The voice add-on's `noo-whisper`/`noo-piper` require a cluster-CA client certificate, and an https URL on the cluster's own names (`noo-whisper`, `whisper`, `noo-piper`, `piper`, `localhost`) is dialled with the gateway's leaf; any other https host (a cloud provider) with the public roots and no client certificate (`noo cluster verify --controller` → `voice listeners`) |
| `TEI_MODEL`, `TEI_URL`, `TEI_IMAGE`, `NOO_TEI_TLS` | — | **retired** (0.6.30, TEI removed): nothing reads them, and `noo` warns if one is still in `.env` (`scripts/retired-env-keys` names the replacement). The embedding model is a property of the embedding space; an Ollama embedder serves it (`noo cluster place <node> ollama <model> --role embed`) |
| `VLLM_IMAGE`, `VLLM2_IMAGE`, `LLAMACPP_IMAGE`, `OLLAMA_IMAGE` | — | **not compose-only**: `routes/cluster.rs` reads these directly at runtime when starting a backend on a node, pinning that node's image tag to the controller's own rather than letting it fall through to the node's local `.env` |
| `NOO_KIOSK_TAILNET_MINT`, `NOO_KIOSK_TAILNET_TAG` | on, — | `routes/kiosk.rs`. `NOO_KIOSK_TAILNET_MINT=0` is the kill switch for the keyless kiosk mint; `NOO_KIOSK_TAILNET_TAG` is the tailnet tag a mint's `whois` must carry |
| `NOO_KIOSK_GRAPH_LABELS` | — | **Retired and ignored** (2026-10). Kiosk graph labels are the controller setting `kiosk.graph_labels` now — a `noo_settings` row, default off, switched with `noo kiosk labels on\|off\|status` (Operator/Admin, audited, no restart; see [config.md](config.md#behavioural-flags)). The setting has no env layer, so this variable cannot stand in for it; a gateway that still has it set logs a warning once |
| `NOO_CONTROLLER_HOSTNAME` | `controller` | `self_node.rs`. Middle fallback in the controller's own node-id precedence: `NOO_CONTROLLER_NODE_ID` → `NOO_CONTROLLER_HOSTNAME` → `NODE_ID` |
| `NOO_SELF_AGENT_URL` | derived from the controller's own tailnet URL, port 8081 | `routes/bootstrap.rs`. Overrides where the gateway dials the controller's self-agent (tailnet whois/dialback) for node enrollment and the keyless kiosk mint |
| `NOO_NATS_MONITOR_URL` | derived from `NATS_URL`'s scheme | `preflight.rs`. Overrides the whole base URL for NATS subject-monitoring reads, for an operator who moved or closed that endpoint |
| `NOO_ARTIFACT_DIGEST_CACHE` | `/data/cache/artifact-digests.json` | `routes/artifacts.rs`. Path to the artifact-rail digest cache file |
| `NOO_SKILL_CORPUS_REQUIRED` | unset | `prompt_skills.rs`. CI-only: set so a missing `prompts/skills` corpus mount panics the differential test rather than silently reporting a skip as a pass |
| `NOO_JWT_SECRET` (or `NOO_SECRET_NOO_JWT_SECRET`) | insecure well-known default → auth fails closed | JWT signing secret; **secret store** |
| `NOO_CSP` | unset (built-in policy **sent**) | the Content-Security-Policy. Unset, empty or `1` sends the built-in policy (`default-src 'self'`, `script-src 'self'` with no inline script, `connect-src 'self'` for fetch and the `/ws/*` sockets, inline styles allowed for the console's dialogs, `frame-ancestors 'none'`; it fits the shipped console). A literal policy string is sent as-is (an invalid one falls back to the built-in). `0`, `off`, `false` or `none` turns it off. The other security headers are always on |
| `NOO_APPROVAL_CHAT_SENDERS` | unset | **retired and unread.** It used to make a channel id equivalent to the operator role. Approving from chat now requires a LINKED account with the operator role, and nothing else |
| `NOO_MCP_REMOTE` | **retired, unread** (stack-v0.2.40) | declared that the plain-HTTP operator-door listener was published beyond loopback. That listener no longer exists; the door is `/mcp/operator` on the gateway port with a credential on every request. Nothing reads this key; the old text: it made `NOO_MCP_TOKEN` mandatory because the loopback binding was the boundary |
| `NOO_MCP_BIND_ADDR` | **retired, unread** (stack-v0.2.40) | host address the dedicated plain-HTTP operator door on 3100 was published on. There is no such listener any more; the door is served over HTTPS at `/mcp/operator` on the gateway port |
| `NOO_CLUSTER_SECRET` | — | the fleet secret, every node's credential: among the controller's services only the gateway (it verifies node tokens) and the containerised node agents hold it; **secret store** |
| `NOO_CONTROLLER_SECRET` | unset → the gateway **refuses to start** | the gateway's own secret; while set, `NOO_CLUSTER_SECRET` tokens reach only the node rail. Held by the gateway ALONE: it signs nothing, and an HMAC signed with it is refused from every caller; never pushed to nodes; **secret store** |
| `NOO_BUS_KEY_WORKER`, `NOO_BUS_KEY_TRELLION`, `NOO_BUS_KEY_TRELLION_INTEL` | unset → that audience's worker refuses every `worker.*` message | the bus-principal keys, one per audience: the gateway holds all three and MACs every message once per audience; minted by onboard and `noo upgrade --stack`; **secret store** |
| `NOO_BROWSER_KEY` | unset → the browser container answers 503 | the browser door's own key: the gateway and noo-worker sign with it, noo-browser verifies with it, and the gateway hands it to the browser containers it starts on nodes; **secret store** |
| `NOO_BUS_KEY` + `NOO_BUS_AUDIENCE` | unset → the container refuses every `worker.*` message | in noo-worker, noo-trellion and noo-trellion-intel: this container's OWN bus key (a file) and the audience it is (`worker` / `trellion` / `trellion-intel`, plain) |
| `NOO_CLUSTER_LEGACY_FULL_ACCESS` | **retired** | the bridge that kept every fleet-secret token an operator's is gone: a fleet token is only ever a node. A posture row or env value still truthy makes the gateway **refuse to start**, naming it; clear it with `noo security posture set NOO_CLUSTER_LEGACY_FULL_ACCESS 0` |
| `NOO_BOOTSTRAP_ACCEPT_UNSIGNED_FETCH` | **retired** | the provisioning pull lane always requires a birth-key proof (or, on the apply report, the fleet credential); an unsigned `fetched_at` / apply-report write is refused and the public bundle GET stamps nothing. A posture row or env value still open (anything but `0`) makes the gateway **refuse to start**; clear it with `noo security posture set NOO_BOOTSTRAP_ACCEPT_UNSIGNED_FETCH 0` |
| `NOO_NODE_AGENT_TOKEN` | — | bearer the gateway presents to node-agents; **secret store** |
| `NOO_AGENT_REVIEW_KEY` | unset (bodies travel in plaintext, boot log warns) | seals agent-to-agent message bodies; rotating it makes older sealed messages unreadable (`agent_crypto.rs`) |
| `NOO_AGENT_SIGNING_KEY` | unset (signatures derive from the review key) | optional second secret: when set, agent-message signatures derive from it and the review key becomes decrypt-only, so reading history no longer implies being able to forge it |
| `NOO_AUDIT_HMAC_KEY` | — (minted by `noo onboard`) | the security audit log's signing key — the only one. **Unset, the gateway refuses to start** (every audit row would be refused); `noo upgrade --stack` and `noo stack start|restart|rebuild` mint it into the encrypted store when absent, `noo security scan` reports it CRITICAL and `noo cluster verify` fails its `audit key` row. Secret store, delivered as a file ([secrets.md](../security/secrets.md#the-audit-key)) |
| `NOO_ADMIN_USER`, `NOO_ADMIN_PASSWORD`, `NOO_OPERATOR_USER` | `admin`, —, — | bootstrap admin login before users exist; the operator identity for posture writes. The password reaches the **gateway only** (`routes/core.rs`); the Python images receive `NOO_ADMIN_USER` alone (`heartbeat.py`) |
| `NOO_TOKEN_EXPIRE_MINUTES`, `NOO_REFRESH_TOKEN_DAYS` | `15`, `30` | access / refresh token lifetimes (`auth_refresh.rs`) |
| `NOO_REFRESH_GRACE_SECS` | `10` | how long after a rotation a re-presentation of the OLD refresh token reads as a benign double-refresh (two tabs) rather than a stolen chain: `409`, no sweep, no audit row, only while the successor is still live and unused. `0` disables the window — every re-presentation is a replay (`auth_refresh.rs`) |
| `NOO_EXEC_APPROVAL_TIMEOUT_SECS` | `300` (clamped 1–3600) | the Rust exec-approval gate and `GET /api/exec-approval/status`. The YAML `security.exec_approval_timeout` is a **separate** key read only by the Python worker's approval manager — the two do not override each other ([config.md](config.md#security--exec-approval)) |
| `NOO_TRUSTED_PROXIES` | — (loopback only; in tailnet mode the launcher adds this node's own tailnet address, which is where Tailscale Serve connects from: the serve backend is `https://<tailnet IP>:8080`, not loopback, so a local hop is sourced from that address. The residual is that any process on that host can also connect from it and choose its own rate-limit key and audit IP) | comma list of proxies whose `X-Forwarded-For` is honoured (`middleware.rs`); the client is the rightmost entry that is not itself a trusted proxy — never the leftmost, which the caller writes. **Exact container addresses of proxies on the gateway's own docker network** — never the bridge itself: on a published port every remote client arrives FROM the bridge, so a bridge entry lets each one pick its own rate-limit bucket and audit IP. The gateway refuses to start on an entry covering a network it is attached to |
| `NOO_MCP_TOKEN`, `NOO_MCP_TOKEN_PREVIOUS` | **retired, ignored** (2026-09-30) | were the shared bearer for the operator MCP door `/mcp/operator` and its rotation grace value. The door now takes only a per-admin `mcp:operator` service key (`noo security service-key issue <you>-mcp --scopes mcp:operator --user <admin>`). A gateway that still finds either set logs one boot WARN and never compares a bearer against it; compose no longer delivers it. Remove it with `noo security secrets tidy` (`secrets audit` and `security scan` report it as retired). `NOO_MCP_HOST` / `NOO_MCP_PORT` are **retired, unread** since stack-v0.2.40 — they addressed the removed plain-HTTP listener |
| `NOO_MCP_KEY` | — | **client side** (`noo mcp tools`): your personal `mcp:operator` service key, sent as the bearer on `/mcp/operator` |
| `NOO_MCP_EXTRA_MANIFEST` | — | path to an add-on's extra tool manifest fragment merged into the local door |
| `NOO_PORT`, `NOO_SELF_URL` | `8080`, — | the port and URL at which the MCP door calls the gateway's own API (`mcp_external.rs`). An `https://` URL must answer with a certificate the cluster CA (`NOO_TLS_CA`) signed; leave it unset for the loopback default |
| `GATEWAY_PORT` | `8080` | loopback port for operator alerts |
| `NOO_TOOL_TIMEOUT_SECS` | `120` | tool execution timeout (RAG queries can take 30–60 s) |
| `NOO_BACKEND_TIMEOUT_SECS` | `300` | whole-request bound on every gateway → node-agent / backend call whose answer is read whole, so on a non-streaming completion it caps the entire generation. Raise it on CPU-only boxes, where a 12B model can outrun 300 s and the caller sees `502 backend_unreachable` — and raise the node's `NOO_BACKEND_FIRST_BYTE_TIMEOUT_SECS` with it, because the lower of the two is the one that fires. It does **not** apply to a streamed answer (see `NOO_BACKEND_STREAM_IDLE_SECS`) |
| `NOO_BACKEND_STREAM_IDLE_SECS` | `300` | on a node harness, the harness profile's `stream_idle_secs` is the default under this: process env > placement env > profile > `300` ([Harness profiles](../getting-started/supported-agent-harnesses.md#harness-profiles)). How long a **streamed** model answer (SSE: the agent loop, a harness's model calls and its wire translator, the streaming inference proxy, a cloud provider's stream) may go without a byte before it counts as cut. A stream has no total bound: a slow node that keeps sending tokens for ten minutes is not cut, one that goes silent this long is, and the turn reports `the model stream was cut after Ns: <cause>` as an error instead of an empty answer. The silence before the FIRST byte counts too (model load + prompt prefill), so raise it on a node whose prefill is slower than this. Read by the gateway and by `noo-gateway harness`; blank or unparseable keeps the default |
| `NOO_SESSION_CACHE_MAX_COUNT` | `1000` | coordinator session cache size |
| `NOO_SANDBOX_URL` | `https://sandbox:9000` | the airgapped executor for `python_exec` (also `sandbox.url`). mTLS only: the sandbox requires a cluster-CA client certificate, and an `http://` value is refused, never dialled (`noo cluster verify --controller` → `sandbox listener`) |
| `NOO_SANDBOX_ISOLATION` | `bwrap` | per-call isolation inside the sandbox container: `bwrap` (own root, PID space, no network per call) or `process` (container isolation only, chosen by name — the executor refuses to run code rather than fall back). In both modes the code runs as an executor uid (`sandbox-exec`, one of 64 from 65600), never as the server (`sandbox-server`, uid 65590, which no other service shares), so it cannot read the sandbox's leaf key or signal the server. `/health` reports the active mode and the executor |
| `NOO_SANDBOX_APPARMOR` | `docker-default` | AppArmor profile for the sandbox container. On hosts whose AppArmor blocks unprivileged user namespaces or mounts in a container (Ubuntu 24.04+), Bubblewrap fails under `docker-default` with "No permissions to create new namespace" / "Failed to make / slave": `noo onboard` installs and loads the shipped profile and sets `noo-sandbox` when the host's active LSM is AppArmor (`/sys/kernel/security/lsm`), and fails loudly when it cannot; by hand, install it once (`sudo install -m 0644 docker/apparmor-noo-sandbox /etc/apparmor.d/noo-sandbox && sudo apparmor_parser -r /etc/apparmor.d/noo-sandbox`, from the install root) and set `noo-sandbox`; it is `docker-default` plus the user-namespace and mount rules Bubblewrap needs and nothing else. `unconfined` only where that profile cannot load (an AppArmor parser older than 4.0). `noo cluster verify`'s `sandbox executor` row says when the sandbox cannot run its isolation |
| `NOO_SANDBOX_EXEC_MEM_MB` | `384` | per-call data-segment limit (`RLIMIT_DATA`) inside the sandbox; CPU is capped at the call's timeout |
| `NOO_WORKER_TIMEOUT_SECS` | `120` | `worker.*` request timeout (also `worker.timeout_secs`) |
| `NOO_SEARCH_PROVIDER`, `NOO_SEARCH_SEARXNG_URL` | key-implied (`ddg` with no key), — | which backend `web_search` asks (YAML `search.*`) |
| `BRAVE_SEARCH_API_KEY`, `TAVILY_API_KEY` | — | search provider keys; **secret store**, never `noomesh.yaml`; add one with `noo security secrets rotate <KEY> --prompt --restart`, and it picks the provider when NOO_SEARCH_PROVIDER is unset |
| `NOO_HEARTBEAT_TZ` | `America/New_York` | heartbeat scheduler (YAML `heartbeat.tz`; also has a `noo_settings` override). `NOO_HEARTBEAT_GATEWAY_URL` is retired: heartbeat actions call the gateway in process and read no URL |
| `NOO_OPS_WAIT_<TYPE>_SECS` | `0`/`3`/`12` per type | seconds a long route holds a request before answering `202` with an operation handle (`GRAPH_RECLUSTER` 0, `GRAPH_EXTRACT_RELATIONS`/`GRAPH_ENTITY_CLEANUP`/`SNAPSHOTS_CONSOLIDATE`/`RAG_INGEST`/`DOCS_INGEST` 3, `GRAPH_NAVIGATE`/`GRAPH_TRAVERSE` 12; at most 25). Also a `noo_settings` override, hot-reloaded — [config.md](config.md#asynchronous-operations) |
| `NOO_OPS_RESULT_TTL_SECS` | `86400` | how long a finished operation's result is kept (60 to 2592000); `noo_settings` override |
| `NOO_OPS_MAX_ACTIVE_PER_OWNER` | `8` | live operations one account may have at once (`429` beyond) |
| `NOO_GATEWAY_INSTANCE` | the hostname | which gateway owns an operation's run: boot fails that instance's orphans, the sweeper fails runs whose instance stopped heartbeating |
| `NOO_HEARTBEAT_LLM_CONCURRENCY`, `NOO_HEARTBEAT_LLM_TIMEOUT_SECS`, `NOO_HEARTBEAT_DISPATCH_DEADLINE_SECS`, `NOO_HEARTBEAT_BOOT_GRACE_SECS` | — | heartbeat action tuning |
| `NOO_REPORTS_DRIVE_FOLDER_ID` | — | Google Drive folder heartbeat reports are uploaded to (also a `noo_settings` override via `POST /api/settings/flags/set`, applied within ~15s; a task's `config.drive_folder_id` wins) |
| `NOO_TASK_APPROVE_REQUIRE_CERT_BOUND` | off | `routes/users.rs`. `1` → approving a scheduled destructive task needs a token bound to the operator's client certificate, so a password or a stolen login token on a shared shell is not enough. Off by default because not every install issues client certificates |
| `NOO_CLI_REPO` | `noomesh/noomesh` | `routes/bootstrap.rs`, `noo upgrade`, `install-noo.sh`. The release repo a fresh node installs the `noo` CLI from; the one setting that moves a release |
| `NOO_GRAFANA_DS_VIA_GATEWAY` | set by compose (`1`) | `auth.rs`. Marks that Grafana's datasources reach Prometheus and Loki through the gateway's authenticated proxy; compose sets it, an operator does not |
| `NOO_CODING_TASK_ENABLED` | off | Python `gateway/coding_tool.py`. Enables the `coding_task` tool's Claude Code subprocess; default OFF so code execution is an explicit opt-in |
| `NOO_SANDBOX_EXEC_NPROC`, `NOO_SANDBOX_EXEC_FILE_MB` | `96`, `32` | `sandbox/app.py`. Per-call process-count (`RLIMIT_NPROC`) and file-size limits inside the sandbox, beside `NOO_SANDBOX_EXEC_MEM_MB` |
| `NOO_AGENT_ALERT_CHANNEL`, `NOO_AGENT_ALERT_RECIPIENT` | — | where operator alerts go (`operator_alert.rs`). The recipient is **required**; for `google_chat` it must be a space resource name (`spaces/<id>`). Unset, alerts are refused rather than sent. |
| `NOO_AGENT_MAIL_NOTICE` | on | whether an MCP tool result may end with a [mail notice](../channels/mcp-your-client.md#the-mail-notice): counts of unread agent mail, never message text (`mail_notice.rs`). `0`, `false`, `no` or `off` turns it off; unset or empty is on. Overridable in `noo_settings` |
| `NOO_APPROVAL_TELEGRAM_CHAT`, `NOO_APPROVAL_GCHAT_SPACE` | — | where exec-approval prompts are posted |
| `TELEGRAM_BOT_TOKEN` | — | Telegram channel ([channels/telegram.md](../channels/telegram.md)); **token = secret store** |
| `TELEGRAM_ALLOWED_USERS` | — | **retired.** It admits nobody and confers no approval authority; chat ingress is default-deny on `noo_user_channel_links` (`noo security user link <username> telegram <id>`). Compose no longer delivers it; the launcher warns while `.env` still carries it, and the gateway logs one WARN if it reaches it anyway |
| `GOOGLE_CHAT_CREDENTIALS`, `GOOGLE_CHAT_PUBSUB_SUBSCRIPTION` | — | Google Chat channel ([channels/google-chat.md](../channels/google-chat.md)) |
| `WHATSAPP_TOKEN`, `WHATSAPP_PHONE_ID` | — | outbound WhatsApp send (`routes/communication.rs`). `WHATSAPP_VERIFY_TOKEN` / `WHATSAPP_APP_SECRET` are **not delivered**: they would authenticate an inbound webhook, and no such route exists |
| `NGROK_DOMAIN` | — | public hostname for webhook-style channels |
| `NOO_DISK_WATERMARK_PERCENT`, `NOO_DISK_WATCH_PATHS` | `85`, — | the `disk_watermark` autonomy location |
| `NOO_CONTROLLER_NODE_ID`, `NODE_ID` | — | the controller's own node id (autonomy, shard key) |
| `NOO_SHARD_KEY` | `NODE_ID` → `default` | conversation shard tag |
| `NOO_HOST_SPOOL_DIR`, `NOO_RESTART_FLAG` | `/var/run/noo-spool`, `/tmp/noo-restart-needed` | the host spool and the restart-needed marker. (`NOO_HOSTFS_ROOT` and the `/host-fs` mount are gone: nothing reads them, and the settings browser lists only declared roots) |
| `NOO_DATA_DIR` | `/data` | persistent data dir inside the container (Python `settings_store.py`, research pipeline) |
| `NOO_SKILLS_DIR`, `NOO_SKILLS_HOST_DIR`, `NOO_PROMPT_SKILLS_ROOT` | — | skill registry dirs (container / host view) and the prompt-skill root |
| `NOO_ARTIFACT_GGUF_DIR`, `NOO_ARTIFACT_IMAGE_DIR` | `/artifacts/models`, `/artifacts/images` | the artifact rail the nodes pull from |
| `NOO_ARTIFACT_BIN_DIR` | — | retired with the gateway-signed agent swap: the gateway serves no `binary` manifest, so nothing reads it |
| `NOO_CLUSTER_INVENTORY`, `NOO_BOOTSTRAP_SCRIPT_URL` | — | fleet provisioning inputs. (`NOO_CONTROLLER_SSH_PUBKEY` is retired: the controller serves no SSH key to enrolling nodes, and nothing in this repo dials one; the controller→node SSH lane was REMOVED 2026-09-11 and the `noo-gate` entry with it) |
| `NOO_ENROLL_TAILNET`, `NOO_ENROLL_TAILNET_TAG`, `NOO_TAILSCALE_API_KEY`, `NOO_TAILSCALE_TAILNET`, `NOO_TAILSCALE_OAUTH_CLIENT_ID`, `NOO_TAILSCALE_OAUTH_CLIENT_SECRET` | — | tailnet enrollment; **keys = secret store**. The OAuth client is read by `routes/cluster.rs` alone and is delivered to the gateway only |
| `NOO_EVOLVE_URL` | `https://noo-evolve:8090` | the evolve container the proxy forwards to. **Must be `https://`**: the gateway refuses a plaintext override (503, `state: misconfigured`) because every add-on call carries its bearer |
| `NOO_EVOLVE_TLS_CERT`, `NOO_EVOLVE_TLS_KEY`, `NOO_EVOLVE_TLS_CLIENT_CA` | set by the evolve overlay | evolve's listener: its `services/evolve` leaf and the cluster CA it requires callers' certificates to chain to. All three required — evolve serves HTTPS only and refuses to start without them |
| `NOO_TRELLION_DB_PASSWORD`, `NOO_TRELLION_DDL_PASSWORD`, `NOO_EVOLVE_DB_PASSWORD`, `NOO_EVOLVE_DDL_PASSWORD`, `NOO_APP_DB_PASSWORD` | — | role passwords the broker uses when it must *create* a role (`system_provision.rs` reads the name the systems manifest gives as `password_env` / `ddl_password_env`); **secret store**, delivered to the gateway as `/run/secrets` files (`<NAME>_FILE`). The gateway's and worker's DSNs carry no password — `PGPASSFILE` does; the add-on containers still get theirs inside the DSN until their images read `_FILE` |
| `NOO_SYSTEMS_SECRETS` | — | derived by the launcher (`lib-secrets.sh` `_systems_secrets_body`), never set by hand: `KEY=VALUE` lines holding the `enabled_when` flag of every declared system that no compose line names, and both role passwords of each such system that is enabled. Delivered to the gateway as one file (`NOO_SYSTEMS_SECRETS_FILE`); the broker reads a system's variable from its own env first, then from this file. See [Secrets](../security/secrets.md#how-secrets-reach-a-container) |
| `NOO_MESH_MIGRATOR`, `NOO_DB_AUTOHEAL` | — | migration runner selection; dependency-watchdog repair switch |
| `NOO_LOCAL_AGENT_URL`, `NOO_DEFAULT_AGENT_URL` | — | agent URLs for the dashboard and log proxy |
| `NOO_SELF_MODIFY_AUDIT_PATH` | `/data/noo_self_modify_audit.jsonl` | JSONL audit trail for stack restart/rebuild + other self-modifying actions |
| `NOO_LAUNCHED` | — | set by the launcher; the gateway warns when started any other way |
| `NOO_CONFIG_PATH` | resolved | write path for `noo config set` |
| `VLLM_MAX_MODEL_LEN`, `VLLM_MAX_TOKENS` | `16384`, `4096` | token budget (`inference.*`). `4096` is the one default (`DEFAULT_VLLM_MAX_TOKENS` in `agent_loop.rs`), used both to size the request and as the output reserve the context budget subtracts from `VLLM_MAX_MODEL_LEN` |
| `CLOUD_PROVIDERS_ENABLED` | off | behavioural flag — prefer the dashboard / `noo_settings` ([config.md](config.md#behavioural-flags)). Gates `claude-*` / `gpt-*` / `gemini-*` models, which run the full agent loop (tools, memory, context) on the controller against the provider |
| `NOO_EVOLVE_HOFSTADTER_ENABLED` | on (with the evolve add-on) | behavioural flags — prefer the dashboard / `noo_settings` ([config.md](config.md#behavioural-flags)) |
| `NOO_AGENT_AUTORETRY`, `NOO_AGENT_ESCALATE_NOTIFY`, `NOO_AGENT_AUTODISABLE`, `NOO_AGENT_ACTIVITY_*` | off | add-on gates — read by the **evolve** container, not the gateway; set them in its compose environment |
| `RUST_LOG` | — | tracing filter |

## `noo` CLI

The CLI reads `.env`/`noomesh.yaml` only through the rules in
[config.md](config.md#where-does-a-value-go); these are the variables it reads
from its own process environment (`noo-cli/src`).

| Variable | Default | Purpose |
|---|---|---|
| `NOO_GATEWAY_URL`, `NOO_TOKEN`, `NOO_CONFIG`, `NOO_REPO_ROOT` | see [transport security](#transport-security-env-written-by-noo-onboard) and [config.md](config.md#where-the-file-is-found) | which gateway, with which bearer, which `noomesh.yaml`, which checkout |
| `NOO_HOME` | `~/.noo` | the CLI's state root (`envfile.rs`) |
| `NOO_CREDENTIALS_FILE` | `$XDG_CONFIG_HOME/mesh/credentials.json`, else `~/.config/mesh/credentials.json` (`mesh/<instance>/` for a non-default instance) | where `noo auth login` stores the login |
| `NOO_OPERATOR`, `NOO_OPERATOR_CERT_DIR` | the stored login's subject; `operator/` beside the credentials file | the account posture writes act as, and the directory holding that operator's client certificate |
| `NOO_AUTH_QUIET` | off | `1` silences the one-time "credentials withheld from this URL" warning |
| `NOO_TLS_INSECURE` | **refused** | there is no unverified-TLS lane: any value other than empty/`0` makes the CLI exit naming the fix (`NOO_TLS_CA` or `noo security trust-ca`) |
| `NOO_COLOR`, `NO_COLOR`, `CLICOLOR_FORCE`, `NOO_PAGER` / `PAGER` | auto, `less -R -F -X` | output styling (`NOO_COLOR=always\|never` wins, then `NO_COLOR`, then `CLICOLOR_FORCE`, then a terminal probe) and the pager (`cat` or empty = none) |
| `NOO_ALLOW_UNSIGNED` | off | `1` lets `noo upgrade` deploy by tag when the release signature cannot be fetched |
| `NOO_CLI_BASE_URL`, `NOO_CLI_REPO`, `NOO_CLI_CACERT` | the GitHub release of `noomesh/noomesh` | where `noo upgrade` and `install.sh` fetch the CLI: a mirror serving `noo-<target>` + `.sha256`, or another release repo |
| `NOO_UPGRADE_MAC_LEAVES_WAIT_SECS` | `600` | how long `noo upgrade --nodes` waits for a macOS node to report the new CLI before restaging it (`0` = do not wait) |
| `NOO_TAILSCALE_API_BASE` | `https://api.tailscale.com/api/v2` | Tailscale API base for `mint-join-key` / `set-primary` (a test seam) |
| `NOO_MODEL_ORIGINS` | all | `noo models` catalog scope: comma list of `us`, `eu`, `cn` … filters model families by lab origin; a scope matching nothing is ignored |
| `HF_ENDPOINT` | `https://huggingface.co` | the Hugging Face API base the catalog and pulls use (the standard `huggingface_hub` variable). It must be `https://`, or `http://` to this machine only (127.0.0.1, ::1, localhost). Anything else is refused before any request, because the HF token and the sha256 a download is checked against would travel unencrypted. A redirect from https down to http is refused too. |
| `NOO_CONTROLLER_DNS` | the controller's MagicDNS name | the floating service name nodes are told to phone home to (`cluster provision`); HA operators set it to their mesh's name, so a promoted standby takes over without re-provisioning |
| `NOO_CONTROLLER_IP` | detected | the LAN address `noo onboard` records for the controller |
| `NOO_ONBOARD_ADOPT_DATA` | unset | `1` lets a non-interactive `noo onboard` adopt data directories that already hold a live install; without it that is a refusal |
| `NOO_ONBOARD` | unset | **internal, not a switch.** `noo onboard` sets it to `1` on its own process, so every script and child it runs inherits it (`onboard/mod.rs` `ONBOARD_ENV`). Under it the notes written for a person running a script by hand are not printed, because onboard does those steps itself: the SOPS switch-over how-to (`noo-secrets-sops-init.sh`), the launcher's endpoint and verb guide and its "pick a model" note (`noomesh-start.sh`), the unset-location line (`lib-bind-addr.sh`), and the per-backend first-issue door-leaf lines (`provision.rs`). A line that reports an error is never gated |
| `NOO_USER_DIRS`, `NOO_WORKSPACE_DIR` | — | non-interactive onboard: colon-separated read-only ingest directories, and the writable workspace. Each follows [the rule for a folder entry](config.md#the-rule-for-a-folder-entry); one that does not is named and not added |
| `NOO_KIOSK_URL` | derived from this machine's tailnet DNS name | the controller URL `noo kiosk` hands a display (`--url` wins) |
| `SOPS_AGE_KEY`, `SOPS_AGE_KEY_FILE` | — / `~/.config/sops/age/keys.txt` | the age key `sops` decrypts `secrets/env.sops` with (a key file path or the key itself) |
| `GH_TOKEN`, `GITHUB_TOKEN` | — | optional GitHub token for `noo upgrade` release downloads when `gh` is not installed: the `noomesh/noomesh` releases are public, so this only lifts the anonymous rate limit or reads a private `NOO_CLI_REPO` fork |

## Node-agent and host daemon (Go)

The agent does not read `noomesh.yaml`; `noo cluster provision` renders
`/etc/noo-node-agent.env` from `node-agent-go/deploy/noo-node-agent.env.tmpl`.
Every bundle that carries `agent-env` replaces that file whole, so it holds
only the rendered keys. A node's own override goes in its local declarations
file, `/etc/noo-node-agent.local.env` (Linux and Mac; root's, mode 644),
which no apply touches; the agent reads it
itself and takes only the node-local keys, each held to its own rule
([the node's own declarations](../security/node-agent.md#the-nodes-own-declarations)).
A node-local key from a systemd drop-in still works, held to the same rules;
the local file wins when both set it, and `noo cluster verify` WARNs on a
trust declaration that is not in the local file.

| Variable | Default | Purpose |
|---|---|---|
| `NODE_ID` | `auto` (hostname) | node identity |
| `NODE_TIER` | `3` | 1 GPU-high, 2 GPU-mid, 3 CPU, 4 edge, 5 companion, 6 monitor |
| `NODE_IP` | auto-detect | LAN / tailnet address to register |
| `NODE_LOCATION` | — | site label |
| `NODE_AGENT_PORT` | `8081` | control API port |
| `NODE_AGENT_BIND` | derived (see purpose) | where the control API listens. Unset: the address the controller reaches the node on (`NODE_IP`, else the source address of the route to the controller) plus loopback; no usable address known: every interface, logged. `all` / `0.0.0.0`: every interface, on purpose. A comma list of IPs binds exactly those. Anything else is a refusal to start. A derived address that changes is followed within a minute. On a provisioned node the key is the controller's: `noo cluster provision` renders the controller's own `NODE_AGENT_BIND` (`.env` / `compose_env`, one value for the fleet; only `all`, an address or a comma list of addresses is accepted, anything else stops the provision with the fix named) into `/etc/noo-node-agent.env` on every bundle, and the applier allow-lists it. Unset on the controller renders empty, so the derived default stands. A hand-added line on a node does not survive the next apply. A Mac whose `noo` predates 0.6.10 is sent a bundle without this line (its applier would refuse the whole `agent-env`), and the next restage carries it |
| `NOO_CLUSTER_TOKEN_V1` | **retired** | nothing reads it. A v1 cluster token (`<actor>:<time>:<hmac>`, replayable for five minutes) is always refused by the gateway (`401 cluster_token_v1_refused`) and by every node agent, and counted as `cluster_hmac_v1_refused`; request-bound v2 tokens are the only form admitted. `noo cluster provision` no longer renders the line into a node's `/etc/noo-node-agent.env`; a bundle from an older controller that still carries it is accepted and the line is ignored. A leftover posture row is deleted at boot when closed, and warned about while set on (`noo security posture set NOO_CLUSTER_TOKEN_V1 0` closes it); a leftover `.env` line draws a launcher WARN (`scripts/retired-env-keys`). It is not a boot refusal |
| `NOO_CLUSTER_TOKEN_SIGN` | **retired** | nothing reads it. Node agents and `noo-fetch.sh` sign v2 only; a leftover `=v1` line is ignored |
| `CONTROLLER_URL` | `https://gateway:8080` | the gateway |
| `NATS_URL` | `nats://nats:4222` | with `NATS_NODE_USER` / `NATS_NODE_PASSWORD`; unset is a refusal to connect unless `NOO_NATS_ALLOW_ANONYMOUS=1`. There is no shared fallback (retired) |
| `HEARTBEAT_INTERVAL` | `30` | seconds. The agent also sends a beat at once (at least 2 s after the previous one) on registration, on a tunnel change, and after a reconcile pass that started or stopped a backend, so `running_backends` follows a change in about a second; an Ollama start is reported when its door answers. The interval beat stays as the fallback |
| `GPU_MODEL`, `VRAM_GB` | detected | manual overrides |
| `NOO_FORCE_GPU`, `NOO_NO_GPU` | — | `1` forces the GPU probe result either way |
| `NOO_OLLAMA_GPU_COUNT` | — | GPUs reserved for the Ollama container |
| `NOO_NODE_AGENT_TOKEN`, `NOO_CLUSTER_SECRET` | — | accepted credentials on :8081 (at least one required) |
| `NOO_TLS_CA`, `NOO_TLS_CERT`, `NOO_TLS_KEY`, `NOO_MTLS_NODES` | — | see transport security |
| `NOO_COMPOSE_PROJECT` | `pai-assistant` | the `com.docker.compose.project` label the node agent stamps on backends it starts and filters its container stats by (`node-agent-go/internal/docker/backends.go`, `stats.go`). It is a label of the agent's own containers, not the controller's compose project (`noomesh`); the legacy default value is kept for compatibility with existing installs, since changing it drops running backends from stats until they are recreated |
| `NOO_AGENT_STATE` | `/var/lib/noo-node-agent` | the agent's writable state directory (log shipper spill and tail offsets) |
| `NOO_LOG_SHIP`, `NOO_LOG_SHIP_UNITS` | on, built-in unit list | `0`/`off` switches this node's log shipping to the controller's Loki off (it also needs the agent's TLS material); `NOO_LOG_SHIP_UNITS` is a comma list of journal units to request — `noo-hostd` still refuses any outside its own allowlist. Operator overrides go in the node's local declarations file (`/etc/noo-node-agent.local.env`; [node-local declarations](../security/node-agent.md#the-nodes-own-declarations)). Not `/etc/noo-node-agent.env`: every bundle that carries `agent-env` replaces that file whole from a fixed key list (`node_fetch.rs` `AGENT_ENV_KEYS`), so a line added there by hand is gone at the next roll; see [monitoring](../operating/monitoring.md) |
| `NOO_DATA_ROOT_POLICY`, `NOO_DATA_ROOT_OWNER` | `warn`, — | `internal/dataroots`. `enforce` makes the agent refuse backend starts and controller-supplied host paths until the data root passes the shape-and-ownership rule (not under a system prefix, owned by the agent's account or root, not group/world-writable); `warn` only reports it in the heartbeat as `data_roots.policy`. In both modes the agent refuses backend starts, host paths and model-fetch directories under a root that is not on its recorded filesystem, whose boot-time mount (fstab or a systemd mount unit) is not there, or that does not answer within 5 s, and clears by itself when the mount is back; there is no setting for this ([data-root-recovery.md](../operating/runbooks/data-root-recovery.md#nodes-the-agents-own-check-0630)) `NOO_DATA_ROOT_OWNER` names one more uid allowed to own the root (a controller's self-agent sharing the operator's root); only the node's own environment can set it. When it is unset, the root-owned file `/etc/noo/data-root-owner` (one uid, written by onboard on the controller's own host) does the same |
| `NOO_SELF_NODE` | off | marks the node on the controller's own device; reported in the heartbeat as `self_node` and branched on by fleet views and node verbs. It is also what the node reports as `controller_host` for add-on node workloads (see `NOO_ADDON_WORKLOADS_ON_CONTROLLER`) |
| `NOO_ADDON_WORKLOADS` | `approve` | this node's consent to run an add-on's node workloads ([node workloads](node-workloads.md)): `approve` (the default; nothing runs until the node's owner approves one) runs one only when its add-on and image digest are approved on this node with `sudo "$(command -v noo)" node workloads approve <addon> <digest>` (`consent_unapproved` otherwise; approvals are kept in `addon-workload-approvals.json` under `NOO_AGENT_STATE`), `none` is the owner's kill switch and refuses every one, approved or not (`consent_none`), `auto` runs whatever the controller places. A value that is none of these is `none`. Reported in the heartbeat as `addon_workloads_policy`. Only the node's own environment sets it |
| `NOO_ADDON_WORKLOADS_ON_CONTROLLER` | off | `1` lets the controller's own host (`NOO_SELF_NODE`) run add-on node workloads, for a single-box install; off, such a node refuses them with `controller_host` |
| `NOO_AGENT_HOST_MODE` | auto | `1`/`0` forces the "agent runs on the host, not in a container" decision that is otherwise taken from `/.dockerenv` and systemd's `INVOCATION_ID` (`internal/containerdial`) |
| `NOO_SKILL_RUN_USER`, `NOO_SKILL_BIND_ROOTS` | `65534:65534`, `NOO_SKILLS_HOST_DIR` + `NOO_DATA_ROOT` | the user a skill container runs as (`""` restores the image's own), and the roots a skill bind-mount source may live under. Node-local on purpose: no request field widens either |
| `NOO_CONF_DIR`, `NOO_FETCH_PLIST` | `/etc/noo`, `/Library/LaunchDaemons/<fetch label>.plist` | host-daemon paths `noo-fetch.sh` reads config from and (macOS) finds the fetch job definition at. Overridden only by tests |
| `NOO_AGENT_SECRET_DIR`, `NOO_AGENT_ENV_FILE` | — | retired with hostd's `swap-agent`, the only reader of these test overrides; no longer read |
| `NOO_APPLY_ACCEPT_CA_SIGNED` | **retired** | `noo node fetch`/apply (`node_fetch.rs`, `noo-apply.sh`). The CA-signed compatibility lane it gated is gone: a CA-signed bundle that is not a signing-key rollover is refused (77) whatever this says, and a set value is reported as ignored. The controller no longer renders it into the agent env |
| `NOO_HOSTD_SIGNER_ORG` | — | retired: it named the gateway certificate organisation hostd accepted on a signed agent-swap manifest; the swap is refused, so nothing reads it |
| `STUNNEL_IMAGE` | `$NOO_IMAGE_PREFIX/stunnel:$NOO_IMAGE_TAG`, else a plain alpine fallback | overrides the image of the `noo-stunnel-<x>` sidecar the agent starts in front of a backend |
| `NOO_IMAGE_REGISTRY_FALLBACK` | `public` | node agent (`internal/docker/image_source.go`). Where a container image may come from when the controller has NOT staged it on the artifact rail. `public`: a public third-party image (vLLM, the alpine sidecar fallback, a no-release-pin box's upstream llama.cpp or ollama; never our llamacpp or ollama, which are refused when not staged) may be pulled from its registry, logged at WARN and reported as `image_sources[].source = "registry"`; `off`: rail-only, the start is refused with the staging command. Our own images (`ghcr.io/noomesh/*`, `$NOO_IMAGE_PREFIX/*`, local build names) are rail-only under every value — a node holds no registry credential. Any other value means `off`. See [weight-cache.md](../models/weight-cache.md#container-images) |
| `RERANK_N_CTX` | `8192` | context size of the llama.cpp reranker backend the agent starts |
| `OLLAMA_KEEP_ALIVE`, `OLLAMA_MAX_LOADED_MODELS`, `OLLAMA_NUM_PARALLEL`, `OLLAMA_CONTEXT_LENGTH`, `OLLAMA_FLASH_ATTENTION`, `OLLAMA_KV_CACHE_TYPE`, `N_GPU_LAYERS`, `N_CTX`, `N_THREADS`, `N_BATCH`, `N_PARALLEL`, `GPU_MEMORY_UTILIZATION`, `TENSOR_PARALLEL_SIZE`, `GPU_COUNT` (vLLM GPUs, `noo cluster place --gpus`), `MODEL_PATH`, `LOG_LEVEL`, `VLLM_*` … | backend defaults | an allowlist, not a list of agent settings: the only environment keys a desired-state placement (`node_config.placements`) may set on a backend container (`internal/reconcile`, `placementEnvExact` / `placementEnvPrefixes`). `NOO_*`, `NATS_*`, `PYTHON*`, `LD_*`, credentials and `NVIDIA_*` are refused |
| `NOO_BIND_ADDR` | `0.0.0.0` | bind address for the published ports (compose) |
| `MODELS_DIR`, `LLAMACPP_IMAGE`, `LLAMACPP_CUDA_IMAGE`, `LLAMACPP_PORT`, `RERANK_IMAGE` | — | backend container spec inputs (`RERANK_ENGINE` is retired: the reranker is always llama.cpp). `LLAMACPP_IMAGE` is the CPU llama.cpp image, `LLAMACPP_CUDA_IMAGE` the one a GPU start takes (an NVIDIA GPU of compute 6.1+ with the NVIDIA runtime) |
| `MCP_FILES_DIR`, `NOO_MCP_FILES_DIR` | unset | where the gateway keeps files a bridged MCP server's tool returns. `MCP_FILES_DIR` is a host directory set under `compose_env`; compose mounts it at `/mcp-files` and sets `NOO_MCP_FILES_DIR` to that mount point for the gateway (empty when `MCP_FILES_DIR` is unset, which means `/data/cache/mcp-files`). Set the first, never the second ([the runbook](../operating/runbooks/bridged-server-files-on-network-storage.md)) |
| `MODELS_DIR`, `NOO_DATA_ROOT`, `HF_CACHE_DIR` (an **HF_HOME** — see [models/weight-cache.md](../models/weight-cache.md)), `OLLAMA_DATA_DIR`, `NOO_SKILLS_HOST_DIR`, `NOO_HOST_ROOTS` | — | the host roots this node **declares**. A controller-chosen path (`node_config.models_dir`) must resolve under one of them or the placement is refused ([node-agent.md](../security/node-agent.md)) |
| `NOO_BACKEND_CAP_ADD` | `CHOWN,DAC_OVERRIDE,FOWNER,SETGID,SETUID` | capabilities a backend container keeps after `CapDrop ALL`; `none` keeps nothing. Only these may be named: `CHOWN DAC_OVERRIDE FOWNER FSETID SETGID SETUID KILL NET_BIND_SERVICE SYS_NICE IPC_LOCK SYS_RESOURCE AUDIT_WRITE`. Any other (`SYS_ADMIN`, `SYS_PTRACE`, `DAC_READ_SEARCH`, `NET_ADMIN`, `ALL`, …) is refused and logged, because each lets a container reach the host |
| `NOO_CONTAINER_IMAGE_ALLOW`, `NOO_CONTAINER_RUN_USER` | `noo-browser` + the release namespace, `65534:65534` | what `POST /api/containers/start` **and a node-local MCP server** may run, and as whom |
| `NOO_MCP_STDIO_FILE` | `/etc/noo/mcp-servers.json` | the **root-owned** file declaring this node's MCP servers. The controller cannot place one; absent = this node runs none. Each entry needs an `image` — the server runs in a container under the skills sandbox floor, and an entry without one is refused ([node-agent.md](../security/node-agent.md)) |
| `NOO_MCP_SECRETS_FILE` | `/etc/noo/mcp-secrets.env` | the node-local `KEY=VALUE` file MCP `$NAME` references resolve against — never the agent's own environment. Write it with `noo node mcp-secret set` on the node, as root; the agent re-reads it when it changes, with no restart, and a running server that uses a changed name is restarted before its next call ([node-agent.md](../security/node-agent.md)) |
| `NOO_ALLOW_OLLAMA_REGISTRY_PULL` | — | node agent: `1` lets a placed node `ollama pull` a registry tag the controller has not staged; unset, such a tag is refused (`ollama_registry_pull_refused`) and the remedy is `noo models fetch ollama:<tag>` on the controller ([models/weight-cache.md](../models/weight-cache.md)) |
| `NOO_OLLAMA_REGISTRY` | `https://registry.ollama.ai` | the CLI on the controller: where `noo models fetch ollama:<tag>` reads manifests and blobs; for a mirror |
| `NOO_MODEL_CACHE_URL` | — | the LAN weight cache to preseed from ([models/weight-cache.md](../models/weight-cache.md)); also the rail the helper image itself arrives on |
| `NOO_HELPER_IMAGE` | `$NOO_IMAGE_PREFIX/node-agent:$NOO_IMAGE_TAG` | the image host operations (models dir, weight preseed) run in. Absent locally, it is fetched over the artifact rail; unfetchable, it is a refusal ([node-agent.md](../security/node-agent.md)) |
| `NOO_LOCAL_EMBED_URL`, `NOO_LOCAL_RERANK_URL` | — | where the embed / rerank proxies forward (`NOO_LOCAL_RERANK_ENGINE` is retired) |
| `NOO_BACKEND_FIRST_BYTE_TIMEOUT_SECS` | `290` | **the node's harness profile sets this first:** its `first_byte_secs` (tier default, measured by `noo cluster profile <node> --bench`, or overridden with `--set first_byte_secs=<secs>`; see [Harness profiles](../getting-started/supported-agent-harnesses.md#harness-profiles)) arrives in the desired config and is applied live. This variable is the value on a box whose desired config carries no profile (a gateway that predates profiles). How long the inference proxy waits for the backend's response headers. A cold model load and a whole non-streaming completion both happen before those headers arrive, so this is the bound a slow node hits first. Keep it just under the gateway's `NOO_BACKEND_TIMEOUT_SECS` so the gateway stays the decider; an unparseable or non-positive value keeps the default rather than removing the bound |
| `NOO_GPU_YIELD`, `NOO_GPU_YIELD_FOREIGN_MB`, `NOO_GPU_YIELD_AFTER_S`, `NOO_GPU_RESUME_AFTER_S`, `NOO_GPU_TIMEOUT_GRACE_S` | on, `2048`, `60`, `120`, `300` | the shared-GPU yield (`internal/gpuyield`): pause this node's GPU backends while work outside noomesh holds the GPU, and resume them once it frees. `NOO_GPU_YIELD=off` never yields. Operator overrides go in the node's local declarations file (`/etc/noo-node-agent.local.env`; [node-local declarations](../security/node-agent.md#the-nodes-own-declarations)). Not `/etc/noo-node-agent.env`: every bundle that carries `agent-env` replaces that file whole from a fixed key list (`node_fetch.rs` `AGENT_ENV_KEYS`), so a line added there by hand is gone at the next roll; see [Shared GPU nodes](../cli/fleet.md#shared-gpu-nodes) |
| `NOO_OLLAMA_VERIFY_EVERY_S` | `600` | node agent tuning: how often a served Ollama model is re-verified against the controller's store, in whole seconds from `30` to `3600`. A shorter value notices a damaged or replaced model file sooner at the cost of more disk reads (hashing a large model is heavy, hence the floor); a longer one reads less and notices later. Out of range or not a number: refused, the default stands and `noo cluster verify`'s `node-local` row names it. The reconcile pass ticks every 5 minutes (or the controller's shorter [`node_timing.reconcile_every_secs`](config.md#node_timing--node-agent-timings-delivered-to-every-node-gateway)), or every half of this value when that is shorter. Declare it in `/etc/noo-node-agent.local.env` (not the rendered `/etc/noo-node-agent.env`) and restart the agent; see [Ollama models are verified against the controller](../security/node-agent.md#ollama-models-are-verified-against-the-controller) |
| `NOO_NETWORK_TYPE` | detected | force the reported network type (companions) |
| `NOO_THERMAL_FAIR_C`, `NOO_THERMAL_SERIOUS_C`, `NOO_THERMAL_CRITICAL_C` | — | thermal-state thresholds |
| `NOO_SENSOR_CAMERA_DEVICE`, `NOO_SENSOR_CAMERA_DISABLE`, `NOO_SENSOR_GPS_DEVICE`, `NOO_DEVICE_LAT`, `NOO_DEVICE_LON`, `NOO_DEVICE_ADDRESS` | detected | companion sensor overrides |
| `GATEWAY_PORT` | `8080` | controller port hint |
| `LOG_LEVEL` | info | agent log level |
| `NOO_HOSTD_MODE` | `controller` | `controller` \| `worker` op table for `noo-hostd` |
| `NOO_HOSTD_HEALTH_INTERVAL`, `NOO_HOSTD_HEALTH_TIMEOUT`, `NOO_HOSTD_HEALTH_WAKE` | — | hostd health polling (controller-mode recreate). `NOO_HOSTD_CA`, `NOO_HOSTD_ALLOW_UNSIGNED` and `NOO_HOSTD_COMPANION_CONTAINERS` served only the worker `swap-agent` op and were removed with it; setting them changes nothing — a swap is refused either way |
| `NOO_HOST_SPOOL_DIR_HOST`, `NOO_PROJECT_ROOT`, `NOO_AGENT_BIN`, `NOO_AGENT_UNIT`, `NOO_AGENT_STAGING_DIR`, `NOO_CLI_BIN`, `NOO_HELPER_IMAGE`, `COMPOSE_LOCK_FILE`, `DOCKER_HOST` | sensible per-host defaults | hostd paths and the docker endpoint |
| `NOO_FETCH_UNIT` | `noo-fetch.service` | **node-agent side, not gateway.** `internal/hostd/worker_ops.go`: the systemd oneshot unit `prep-host` installs beside its 60s timer, run immediately on demand instead of waiting for the next tick |

## Python workers

| Variable | Default | Purpose |
|---|---|---|
| `NOO_WORKER_SURFACES` | `all` when unset (a typo falls back to `all` with a warning) | `core` \| `ml` \| `ml-intel` — which handler set this container registers (`workers/__init__.py`). The images bake it: `noo-worker` runs `core`, `noo-trellion` `ml`, `noo-trellion-intel` `ml-intel`; it is not an operator knob, and it is not an add-on switch (add-ons are the `addons:` map) |
| `NOOMESH_ADDON_PACKAGES` | — | comma list of add-on package names noomesh should read extensions from where the package is mounted rather than installed (an installed add-on registers itself through the `noomesh.addons` entry point and needs no entry here). Each package declares what it contributes (CLI groups, MCP tool definitions) in `NOOMESH_EXTENSIONS`; noomesh names no package (`addon_roles.py`) |
| `NOO_WORKER_GLOBAL_CONCURRENCY`, `NOO_WORKER_TIMEOUT_SECS`, `NOO_WORKER_RSS_LIMIT_MB` | `32`, `120`, `0` | limits (`worker.*` in YAML) |
| `NOO_WORKER_SUPERVISOR`, `NOO_WORKER_MEM_LIMIT` | — | compose-side supervision |
| `NOO_HARNESS_DEFAULT_POLICY` | `manual` | the harness policy a node is born with (`auto`, `manual`, `off`) — stamped on its config row when provisioning or a first placement creates it, and applied to a node with no row; per node: `noo cluster provision <node> --harness …` / `noo cluster set-config <node> --harness …`. Overridable in `noo_settings` |
| `NOO_TASK_STALE_SECS` | 2 × `NOO_HARNESS_TURN_TIMEOUT_SECS` | how long a live task may go without a checkpoint before it is reported stale (`task.stale` operator alert, `stale` in `noo tasks list`); never acted on automatically |
| `NOO_TASK_QUEUE_RECHECK_SECS` | 600 (at least 60) | how long a task queued for a busy node harness (`open` on that node) waits before the gateway offers it again: taken, still queued (the wait starts over), or, when the harness does not answer at all, run in process as a flagged fallback. Checked by the five-minute task sweep |
| `NOO_TASK_LOOP_BUDGET` | `20` | the loop budget a task gets when neither the request nor the node it lands on says otherwise (`noo cluster set-config <node> --loop-budget <n>`); 1..=500. Overridable in `noo_settings` |
| `NOO_COLLAB_WAIT_SECS` | `300` | how long `POST /api/agents/collaborate` waits for its role tasks before answering with whatever has settled (`wait: 0` in the body returns the task ids at once) |
| `NOO_HARNESS_DISPATCH` | `1` | the operator's brake on node-hosted turns: `0` keeps every turn on the controller even where a harness is placed (`coordinator/dispatch.rs`) |
| `NOO_CONTROL_OVER_BUS` | `1` | the operator's brake on control over the bus (i131 phase 1): `0`/`false`/`off` sends every controller-to-node control call over HTTPS :8081 again, whatever nodes advertise. Read by the gateway (`node_rpc.rs`); nodes keep their subscription and keep advertising `nats_rpc`, so unsetting it resumes the bus with no node change |
| `NOO_NODE_TUNNEL` | `1` | the operator's brake on the node-held tunnel (i131 phase 2), set in the controller's `.env`/secret store and passed to the gateway by compose (`test_tunnel_brake_reaches_the_gateway`), read by `tunnel.rs`: `0`/`false`/`off` makes `GET /api/node/tunnel` answer `404` (as an older gateway does) and sends every streaming and bulk node call over HTTPS :8081 again, whatever nodes advertise. Nodes keep retrying at the long interval, so unsetting it resumes tunnels with no node change |
| `NOO_ALLOW_OLLAMA_REGISTRY_PULL` | `0` | a placed node (one with `NOO_MODEL_CACHE_URL`) refuses `ollama pull` from the public registry (`ollama_registry_pull_refused`): its models come from the controller's store. `1` lets this node pull registry tags itself (a Mac running Ollama natively, for example). A trust declaration: set it in the node's local declarations file ([node-local declarations](../security/node-agent.md#the-nodes-own-declarations)) |
| `NOO_AGENT_TUNNEL` | `1` | read by the node agent: `off`/`0`/`false`/`no` keeps this node from dialing the controller's tunnel (it stays on the HTTPS listener and the bus). It is set in the agent's own process environment — the node's local declarations file (`/etc/noo-node-agent.local.env`; [node-local declarations](../security/node-agent.md#the-nodes-own-declarations)) — NOT in `/etc/noo-node-agent.env`: that file is rendered from a fixed key list on every provision and a line added by hand is gone at the next restage (`node_fetch.rs` AGENT_ENV_KEYS). The controller-side brake `NOO_NODE_TUNNEL=0` needs no node change and is the one to reach for first |
| `NOO_HARNESS_TURN_TIMEOUT_SECS` | `900` | how long a turn handed to a node's harness may take end to end before the gateway reports it failed. The loop itself (on a node, and in process on the controller) stops before it: it does not start another model call when less than one call's budget (2 × `NOO_BACKEND_STREAM_IDLE_SECS`, at most 300 s) is left, ends a call still streaming at the deadline, and saves the user's message (saved at the turn's start), the answer so far or a "did not finish within the turn deadline" note, while a harness's turn token (valid for this + 60 s) still works |
| `NOO_HARNESS_THINKING` | `auto` | on a node harness, the harness profile's `thinking` is the default under this: process env > placement env > profile > `auto` (tier 1 `auto`, the others `off`; [Harness profiles](../getting-started/supported-agent-harnesses.md#harness-profiles)). Reasoning control for the agent loop's model calls: `off` makes every call ask the model not to reason (`think: false` on Ollama's `/api/chat`; `chat_template_kwargs.enable_thinking: false` plus `reasoning: {effort: none}` on the OpenAI-compatible surface, which vLLM, llama.cpp and Ollama each honour one of), `on` makes every call reason, `auto` keeps the caller's choice (today's behaviour). Anything else is `auto`. Use `off` on a slow node where a reasoning model spends minutes per call. On a node harness: `noo cluster place <node> harness <model> --env NOO_HARNESS_THINKING=off` (the placement's env, re-read every minute; the harness process env wins when set), and a foreign kind's wire translator sets the same field on every request it forwards. On the controller's in-process loop: the gateway setting of the same name (`noo_settings`, else the env). `on` also applies to unattended turns that ask for no reasoning (heartbeats), so prefer `auto` there |
| `NOO_HARNESS_MODEL_URL`, `NOO_HARNESS_MODEL`, `NOO_HARNESS_BACKEND`, `NOO_HARNESS_MAX_TURNS` | — | read by `noo-gateway harness` (the loop on a node); the node agent sets them from the harness placement — never by hand |
| `NOO_SANDBOX_EXTRA` | `0` | extra anonymous sandbox replicas (`sandbox-extra`, same image and hardening as `noo-sandbox`); they share the `sandbox` DNS name, which Docker rotates across them, so `python_exec` calls spread without a client change |
| `NOO_WORKER_EXTRA` | `0` | extra anonymous worker replicas (`worker-extra`, same image/env as `noo-worker`); they share the `workers` NATS queue group so each request runs once. Measure with `scripts/bench-sessions.py` before raising it |
| `NOO_TRELLION_DATABASE_URL` | compose-injected (`noo_trellion@postgres/noomesh`) | trellion's own DSN |
| `NOO_TRELLION_EMBEDDING_URL`, `NOO_TRELLION_GATEWAY_URL` | compose (both default to the gateway) | trellion's view of the embedder and the gateway (`NOO_TRELLION_LLM_URL` is retired, i145: its LLM calls use the gateway address). Trellion never dials a backend directly: its embeddings and its LLM calls (graph extraction, answer synthesis, image descriptions) go through the gateway, which routes them over the mesh like any chat |
| `DATABASE_URL`, `PAGEINDEX_DSN`, `PGVECTOR_URL` | — | DSN, resolved in that order for the Python side. No password in the URL on the gateway or worker: libpq/sqlx take it from `PGPASSFILE` |
| `PGPASSFILE` | `/run/secrets/pgpass` when the store holds a role password | the pgpass file compose delivers (0400). The launcher derives its body — `noo` + `noo_app` for the gateway, `noo_app` for the worker (`derive_file_secrets`, `scripts/lib-secrets.sh`) |
| `NOO_PGPASS_GATEWAY`, `NOO_PGPASS_WORKER` | derived | **launcher-process only** — the two pgpass bodies compose copies into the containers; never in `.env`, the store, or any container's environment |
| `PAGEINDEX_EMBEDDING_URL`, `PAGEINDEX_EMBEDDING_BACKEND`, `PAGEINDEX_EMBEDDING_MODEL`, `EMBEDDING_DIM`, `EMBEDDING_MODEL` | — | embedding (same client rules as the gateway) |
| `PAGEINDEX_LLM_URL`, `PAGEINDEX_LLM_MODEL` | — | **retired** (the launcher warns about a leftover line). The worker and trellion call the gateway as a purpose (`knowledge`, `graph`); which model serves it is a preference in the DB: `noo cluster class set <class> <node>/<backend> --alias knowledge`. Undeclared, a purpose is any live chat node |
| `NOO_EMBEDDING_BACKPRESSURE_THRESHOLD` | `5000` | pause ingest when the embed queue is deep |
| `NOO_MIGRATIONS_ENVS` | — | which Alembic envs the migration step runs |
| `NOO_CONFIG`, `NOO_SETTINGS_FILE` | — | config file path; settings snapshot path |
| `NOO_GATEWAY_URL`, `CONTROLLER_URL`, `PIPELINE_GATEWAY_URL` | — | the gateway, for handlers that call back over HTTP |
| `NOO_JWT_SECRET`, `NOO_CLUSTER_SECRET`, `NOO_NODE_AGENT_TOKEN`, `NOO_AUDIT_HMAC_KEY`, `NOO_ENCRYPTION_KEY` | — | shared credentials; **secret store** |
| `NOO_EXEC_APPROVAL_MODE` | posture (unset → `strict`) | same gates as the gateway |
| `NOO_ALLOW_LOCAL_PYTHON_EXEC` | off | run `python_exec` in-process instead of the sandbox. Honoured only from a source checkout; **ignored (and logged) inside a container or under the launcher** (`/.dockerenv`, `/run/.containerenv`, `NOO_LAUNCHED=1`). `noo security scan` reports it set as HIGH |
| `NOO_PROACTIVE_ENABLED` | — | the proactive loop |
| `NOO_MODEL_VENDORS`, `NOO_MODEL_TASKS`, `NOO_MODEL_PUBLISHERS`, `NOO_MODEL_PUBLISHER_MODE`, `NOO_MODEL_FILTER_MODE` | — | model catalog filters |
| `RESEARCH_MAP_MODEL`, `RESEARCH_REDUCE_MODEL` | — | research pipeline |
| `RETRIEVAL_TRACKER_PATH`, `RETRIEVAL_BANDIT_PATH` | compose sets `/data/retrieval_tracker.json`, `/data/retrieval_bandit.json` | retrieval state persisted as JSON on the shared `noo-data` volume, written and read by add-on containers; `RETRIEVAL_TRACKER_FLUSH_*` and `RETRIEVAL_TRACKER_MAX_RECORDS` are add-on-only tuning |
| `BROWSER_PORT`, `BROWSER_IDLE_TIMEOUT`, `BROWSER_MAX_SESSION`, `BROWSER_URL_ALLOWLIST`, `BROWSER_URL_BLOCKLIST`, `BROWSER_VIEWPORT_WIDTH`, `BROWSER_VIEWPORT_HEIGHT` | — | the browser tool |
| `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `GOOGLE_API_KEY`, `CLOUD_DEFAULT_PROVIDER` | — | cloud providers (needs `CLOUD_PROVIDERS_ENABLED`); **keys = secret store** |
| `NOO_PLUGIN_DIR` | `~/.noo/plugins` | plugin discovery |
| `NOO_SKILLS_DIR`, `NOO_SKILLS_HOST_DIR` | `~/.noo/skills` | skill registry |
| `NOO_HOST_SPOOL_DIR`, `NOO_DATA_DIR`, `NOO_DATA_ROOT`, `NOO_PKI_DIR` | — | paths |
| `NOO_TOKEN`, `NOO_JWT_TOKEN` | — | a bearer for the reference CLI |

### Add-on containers

The add-on workers read most of the variables in this file (`NATS_*`,
`NOO_TLS_*`, `PAGEINDEX_*`, `EMBEDDING_DIM`, `NOO_WORKER_*`,
`RETRIEVAL_TRACKER_PATH`), and compose hands them in from the stack
environment; which add-ons run is the `addons:` map, never a variable. Tuning
that only an add-on reads is documented with the add-on, because that code
lives in its own repository.

Variables the stack sets for them:

- **trellion** (`docker-compose.trellion.yml`): `NOO_TRELLION_EMBEDDING_URL`,
  `NOO_TRELLION_GATEWAY_URL`, `NOO_WORKER_MEM_LIMIT`,
  `NOO_PROACTIVE_ENABLED`, `CLOUD_DEFAULT_PROVIDER`, `OPENAI_BASE_URL`,
  `TRELLION_EMBED_MAX_INFLIGHT` (requests in flight per
  process, default 1) and `TRELLION_EMBED_BATCH_MAX` (largest batch, default
  32), the last two set in `noomesh.yaml` `compose_env`. The
  knowledge-disposition pass (shadow mode, below) takes
  `TRELLION_DECISION_URL`, `TRELLION_DECISION_MODEL`,
  `TRELLION_DECISION_ENDPOINT_LOCAL`, `TRELLION_DECISION_MAX_PAGES_PER_HOUR`
  and `TRELLION_DECISION_INTERVAL_S` from `compose_env`, and
  `TRELLION_DECISION_API_KEY` from the secret store, delivered as the file
  `TRELLION_DECISION_API_KEY_FILE` points at. Other `TRELLION_*`
  variables (`TRELLION_ENTITY_QUALITY`, `TRELLION_ENTITY_QUALITY_CONFIG`,
  `NOO_TRELLION_SCHEMA`, the rest of `TRELLION_EMBED_*`) are not passed
  through by compose; setting one means adding it to the service's
  `environment:`. The recall-memory directory is `NOO_RECALL_MEMORY_PATH`
  (default `/data/video_memory`; the directory keeps its historical name), and
  the deprecated `NOO_VIDEO_MEMORY_PATH` is still honoured with a warning
  (the new name wins when both differ).
- **Knowledge disposition, shadow mode** (the `trellion` service only). The
  pass asks a decision endpoint what it would do
  with each knowledge page: embed it, graph it, or hold it out. It records
  the answer beside what the page actually gets and changes nothing about
  indexing; page text is sent to the endpoint and is not stored by the pass.
  **Off unless `TRELLION_DECISION_URL` is set.** Run the endpoint on your own
  machines, reachable only inside the mesh: page titles, headers and text are
  sent to it. Each empty value keeps trellion's own default; their meanings
  and bounds are in trellion's `docs/configuration.md`.

  | Variable | Where | Effect |
  |---|---|---|
  | `TRELLION_DECISION_URL` | `compose_env` | the endpoint; unset, the pass does not run |
  | `TRELLION_DECISION_MODEL` | `compose_env` | the model name sent with each request |
  | `TRELLION_DECISION_ENDPOINT_LOCAL` | `compose_env` | `true` is your statement that the endpoint runs on your own hardware and makes no outside calls; only then are documents of restricted audiences (personal, team) asked too |
  | `TRELLION_DECISION_MAX_PAGES_PER_HOUR` | `compose_env` | the most pages asked per hour |
  | `TRELLION_DECISION_INTERVAL_S` | `compose_env` | the pause between passes when there is nothing to ask |
  | `TRELLION_DECISION_API_KEY` | secret store | the endpoint's bearer key: `noo security secrets rotate TRELLION_DECISION_API_KEY --set-from-stdin`, then recreate `noo-trellion` |
- **Intelligent tier** (its bundled overlay, `addons/trellion_intel/docker-compose.yml`): reads
  `RETRIEVAL_TRACKER_PATH` / `RETRIEVAL_BANDIT_PATH` plus the trellion
  variables above.
- **evolve** (its bundled overlay, `addons/evolve/docker-compose.yml`): the `NOO_EVOLVE_*` variables
  and the `NOO_AGENT_*` gates above are read by the evolve container from its
  compose environment, not by the gateway.

## Compose-only (interpolated into service definitions)

These never reach application code as config; compose substitutes them
into image names, ports, mounts and backend command lines. Put them in
`compose_env:` in `noomesh.yaml`.

| Group | Variables |
|---|---|
| Node identity | `NODE_ID`, `NODE_IP`, `NODE_TIER`, `NODE_LOCATION`, `CLUSTER_MODE`, `CONTROLLER_IP`, `CONTROLLER_URL`, `GPU_MODEL`, `VRAM_GB`, `GPU_COUNT`, `NOO_AGENT_NVIDIA_VISIBLE` |
| Postgres init | `POSTGRES_DB` (`noomesh`), `POSTGRES_USER` (`noo`), `POSTGRES_PASSWORD`, `POSTGRES_PORT` (`5433` on the host), `POSTGRES_BIND`, `NOO_PG_DATA` |
| Postgres sizing | `NOO_PG_WORK_MEM` (`32MB`, per sort/hash node per query), `NOO_PG_SHARED_BUFFERS` (`512MB`), `NOO_PG_MAINTENANCE_WORK_MEM` (`256MB`), `NOO_PG_EFFECTIVE_CACHE_SIZE` (`2GB`, planner hint only), `NOO_PG_LOG_TEMP_FILES` (`64MB`; temp files at least this big are logged with their statement in `docker logs noo-postgres`, `0` logs all, `-1` off), `NOO_PG_TEMP_FILE_LIMIT` (`4GB` per session; a runaway query errors instead of filling the disk, `-1` removes the cap), `NOO_PG_SHM_SIZE` (`1g`, the container's `/dev/shm` for parallel hash/sort), `NOO_PG_MAX_CONNECTIONS` (`200`; every service's pool ceilings are summed against it, `tests/test_pg_pool_budget.py`). Changing one needs a postgres recreate. `cluster.postgres_memory: auto` in noomesh.yaml sizes the first four and `NOO_PG_SHM_SIZE` to the machine's memory; a value set here wins ([config](config.md#postgres-memory)) |
| Redis / NATS | `REDIS_PASSWORD` (env only — never a `command:` argument; `docker/redis-entrypoint.sh` reads it and refuses to start on an empty value), `NATS_GATEWAY_USER`, `NATS_GATEWAY_PASSWORD`, `NATS_WORKER_USER`, `NATS_WORKER_PASSWORD`, `NATS_NODE_USER`, `NATS_NODE_PASSWORD`, `NOO_NATS_ALLOW_ANONYMOUS`, `NATS_IMAGE` (the nats service carries no `environment:` at all — its users are the digests in `monitoring/nats/users.conf`; `NATS_USER` / `NATS_PASSWORD` / `NOO_NATS_LEGACY_SHARED_CREDS` are retired) (`NOO_NATS_CONFIG` is retired: NATS runs `nats-tls.conf` only, and `scripts/noomesh-start.sh` refuses a `.env` that still sets it) |
| Host ports | `NOO_BIND_ADDR`, `NOO_PORT_GATEWAY`, `NOO_PORT_MCP` (trellion's parked mapping), `NOO_PORT_NODE_AGENT`, `NOO_PORT_NATS`, `NOO_PORT_NATS_CLUSTER`, `NOO_PORT_NATS_MON`, `NOO_PORT_PROMETHEUS`, `NOO_PORT_ALERTMANAGER`, `NOO_PORT_GRAFANA`, `NOO_PORT_NODE_EXPORTER`, `NOO_PORT_NVIDIA_EXPORTER`, `NOO_MODEL_CACHE_PORT`, `NOO_SENSOR_AGENT_PORT` |
| vLLM | `VLLM_IMAGE`, `VLLM_MODEL`, `VLLM_QUANTIZATION`, `QUANTIZATION`, `GPU_MEM_UTIL`, `TENSOR_PARALLEL_SIZE`, `VLLM_TOOL_PARSER`, `VLLM_MAX_MODEL_LEN`, `VLLM_MAX_NUM_BATCHED_TOKENS` (see below), `VLLM_USE_V2_MODEL_RUNNER`, `VLLM_WSL2_ENABLE_PIN_MEMORY`; the secondary instance: `VLLM2_IMAGE`, `VLLM2_MODEL`, `VLLM2_GPU_MEM_UTIL`, `VLLM2_MAX_MODEL_LEN`, `VLLM2_TOOL_PARSER` |
| llama.cpp | `LLAMACPP_MODEL`, `LLAMACPP_PORT`, `N_GPU_LAYERS`, `N_CTX`, `N_THREADS`, `MODELS_DIR` |
| Ollama | `OLLAMA_IMAGE`, `OLLAMA_MODEL`, `OLLAMA_DATA_DIR`, `OLLAMA_URL` |
| AirLLM | `AIRLLM_MODEL`, `MAX_VRAM_GB`, `COMPRESSION` |
| Embedding / rerank | `EMBEDDING_MODEL`, `EMBEDDING_DIM`, `RERANK_MODEL`, `HF_TOKEN`, `HF_CACHE_DIR` (an **HF_HOME** — see below) |
| Voice | `WHISPER_MODEL`, `WHISPER_DEVICE`, `PIPER_VOICE`, `PIPER_USE_CUDA` |
| Monitoring | `GRAFANA_PASSWORD`, `NOO_GRAFANA_BIND_ADDR`, `GRAFANA_ROOT_URL`, `NOO_GRAFANA_CONSOLE_URL`, `NOO_GRAFANA_SESSION_TTL`, `NOO_GRAFANA_SSO_KEY`, `GF_SERVER_PROTOCOL`, `LOKI_PUSH_URL`, `NOO_PROMETHEUS_URL`, `NOO_LOKI_URL`, `NOO_LOKI_RETENTION`, `NOO_TEMPO_OTLP_URL`, `NOO_TEMPO_URL`, `NOO_TEMPO_RETENTION` |
| Images | `NOO_IMAGE_PREFIX`, `NOO_IMAGE_TAG`, `NOO_IMAGE_DIGEST_*`, `NOO_BASE_REGISTRY`, `NOO_ADDON_IMAGE_*` (set only by the launcher from verified add-on pins), `NOO_ADDONS_VERIFIED` (set only by the launcher: `name=version@stack,...` for the add-ons whose signed lock it verified offline, `none`, or `dev` in a source checkout; the gateway's add-on registry registers an HTTP add-on only if it is named there, and an empty value means a launcher that predates it), `NOO_ADDONS_DEV` (set only by the launcher beside it: `name=<unix expiry>,...` for the verified add-ons only a temporary development key vouches for; the gateway reports them in `/health` `addons_dev` and refuses them once the instant passes), `NOO_ADDONS_REFUSED` (set only by the launcher: `name,...` for the add-ons it left out of this start because their pin does not verify for the running stack; the systems broker provisions no system of that name), `NOO_STACK_TAG` (the stack tag the gateway was started for, from `NOO_IMAGE_TAG`; the registry holds a verified lock to it), `DEV_MODE`, `NOO_SRC_OVERLAY*`, `NOO_UI_STATIC_OVERLAY*`, `TRELLION_PATH`, `TRELLION_INTEL_PATH` (**retired**, inert: intel builds from its own repository now; an operator may still have it set), `TRELLION_SRC*` |
| Channels | `TELEGRAM_BOT_TOKEN`, `GOOGLE_CHAT_KEY_FILE`, `GOOGLE_CHAT_CREDENTIALS`, `GOOGLE_CHAT_BEARER_TOKEN`, `GOOGLE_CHAT_PROJECT_ID`, `GOOGLE_CHAT_PUBSUB_SUBSCRIPTION`, `NOO_GCHAT_PUBSUB_ENGINE` (obsolete selector, warn-and-ignore — see below), `NOO_TELEGRAM_ENGINE` (same), `WHATSAPP_TOKEN`, `WHATSAPP_PHONE_ID`, `NGROK_DOMAIN` (also read directly, see the Gateway table above) — **retired/unread, compose passthrough only, no reader anywhere in this tree**: `TELEGRAM_ALLOWED_USERS` (no longer admits anyone — see the Gateway table above), `TELEGRAM_WEBHOOK_URL`, `NOO_GENERIC_WEBHOOK_CHANNELS`, `CHANNEL_HISTORY_LIMIT`. **Retired and no longer passed through either** (a credential nothing reads is plaintext for nothing — `tests/test_secret_env_has_a_reader.py`): `TELEGRAM_SECRET_TOKEN`, `SLACK_BOT_TOKEN`, `WHATSAPP_VERIFY_TOKEN`, `WHATSAPP_APP_SECRET` |
| Misc | `NOO_ENTITLEMENT`, `NOO_HOST_GID` (the host group added to the gateway, `1000` when unset or empty, and the group of `.noo-host-spool`; `noo` writes it into `.env` when the install owner's primary group is another and nobody else is in that group, and leaves a value you set; the spool is given write for a group others are in only when you name that group here, and one that has it already keeps it with a warning; with `0` or a name, an upgrade and any start that includes the gateway refuse, and a run of other services warns), `NOO_ARTIFACT_DIR`, `NOO_AUDIT_LOG_FILE`, `NOO_ENROLL_*`, `NOO_TAILSCALE_*`, `NOO_SENSOR_AGENT_PRIVILEGED`, `HOME`, `PWD` |

`NOO_BASE_REGISTRY` (default `ghcr.io/noomesh/dhi`) is where the seven third-party runtime images come from: redis, loki, prometheus, alertmanager, grafana, node-exporter and tempo, as `${NOO_BASE_REGISTRY}/<name>:<tag>`. The default is the DHI mirror family. Every service key and data volume is handed to uid 65532: the DHI runtime images' `nonroot`, and the compose `user:` of the two `-dev` variants (redis, grafana), which do not run as root. `ghcr.io/noomesh` without `dhi/` publishes the upstream official images under the same names and tags. Those run as other uids (nobody, 10001, 472), and pointed there the monitoring containers restart-loop on `permission denied`. noo 0.6.0 and 0.6.1 wrote that value when switching to the public channel. From 0.6.2, `noo upgrade` on a public-channel install corrects exactly `ghcr.io/noomesh` to `ghcr.io/noomesh/dhi` in `~/.noo/.env`, prints one line saying so, and never touches any other value. The `image family` row of `noo cluster verify --controller` fails when a running container's image or uid is not the family its key is handed to.

Add-on images (`trellion-intel`, `evolve`) are licensed and released from the add-ons' own repositories, each with its own signed lock (docs/development/addons.md). The controller pins them by digest in `addons.lock`, beside `stack.lock`. The pins are written by `noo addons enable|upgrade` and `noo upgrade --stack`, which pull the images with the store's `NOO_ADDON_REGISTRY_TOKEN` when it is set (the vendor override, from GHCR), and otherwise from the entitlement's `pull` location (the vendor's add-on registry, with the entitlement as the credential). A `--dist` start exports `NOO_ADDON_IMAGE_<NAME>` (for example `NOO_ADDON_IMAGE_TRELLION_INTEL`, `NOO_ADDON_IMAGE_EVOLVE`) only from a pin that re-verifies offline for the running tag and whose image is local. Otherwise it leaves that add-on out of the start (`REFUSED add-on <name>: <why>`, naming `noo addons upgrade <name>`) and starts the rest. The launcher never pulls an add-on, and any `NOO_ADDON_IMAGE_*` already in the environment is dropped. `NOO_INTEL_IMAGE`, `NOO_EVOLVE_IMAGE` and their `*_PREFIX` twins are **retired** and ignored; the launcher warns when `.env` still sets one.

### vLLM prefill: `VLLM_MAX_NUM_BATCHED_TOKENS`

Unset or empty (the default), the vLLM command line is unchanged and vLLM picks its own `--max-num-batched-tokens` (chunked prefill; on a 16 GiB card the startup log reads "Raising max_num_batched_tokens from 2048 to 2496"). Set to a positive integer, the entrypoint adds `--max-num-batched-tokens <n>`. Anything else (`0`, `abc`, `8k`, a negative number) is logged as `Ignoring VLLM_MAX_NUM_BATCHED_TOKENS=...` in `docker logs noo-vllm` and not passed on. Set it on a placement (`noo cluster place ... -e VLLM_MAX_NUM_BATCHED_TOKENS=8192`; the `VLLM_` family is allowed) or in the compose `.env`; the container is recreated on the next reconcile.

Tradeoff: one engine step prefills at most this many prompt tokens across all requests, and on a single GPU prefill is compute-bound. 8192 lets one step take a whole 4k prompt, but the gain is modest. The costs are extra activation memory (lower `GPU_MEM_UTIL` if it no longer fits) and slightly worse inter-token latency for streams that are decoding while a prefill runs. Two concurrent 4k prompts taking about twice as long as one is expected behaviour at the default, not a mesh fault.

Measure before and after:

1. TTFT vs decode through the mesh. Send the client's prompt with `"stream": true` and record `time_starttransfer` (TTFT) and `time_total` per request (`curl -s -N -o /dev/null -w ...`); decode time is total minus TTFT, tokens/s from `usage.completion_tokens`. Run once alone, then two in parallel (`curl ... &` twice, then `wait`). If TTFT roughly doubles while per-request decode drops only about 15%, prefill is the limit. If request 2's TTFT is about request 1's total, something is serialising: check `docker logs noo-vllm` for that minute (`Running: 1`, `Waiting: 0` points upstream of vLLM).
2. Direct to the door, bypassing gateway and agent (operator-run; it needs the node key). Same streaming body, two curls in the background then one alone. If the door alone shows the same 2x TTFT, the mesh adds nothing.

Prefix caching is on: put the stable prompt prefix (system prompt, instructions) first and variable data last, so that part of prefill is skipped.

### vLLM prompt token details

Every vLLM engine the node agent starts (and the compose `vllm` services) carries `--enable-prompt-tokens-details`, so its answers include `usage.prompt_tokens_details.cached_tokens`, the prompt tokens it served from its prefix cache (a streamed answer needs `stream_options.include_usage`, which the gateway sets upstream). There is no switch. The gateway records the count on the request trace row (`cached_prompt_tokens`) and in `noo_chat_cached_prompt_tokens_total`; an engine that does not report it leaves both absent. The flag is part of the engine's command line, so a node that takes this version recreates each placed vLLM engine once (`BackendEnvGeneration` 2): a cold model load per engine.

### Model weights

| Variable | Default | Notes |
|---|---|---|
| `HF_CACHE_DIR` | `$NOO_DATA_ROOT/hf-cache` | An **HF_HOME**, not a hub directory: the path that *contains* `hub/`. Compose binds it to `/root/.cache/huggingface` for the vLLM-family backends and to `/hf-store` for the weight cache, whose nginx `location /hf/` aliases `/hf-store/hub/`. Point it at a bare hub archive (`models--*` at the top level) and the stack still starts: `/hf/` answers `404`, every node's preseed fails, and nothing says "wrong layout". Verify with `ls "$HF_CACHE_DIR/hub" \| grep '^models--'` — see [models/weight-cache.md](../models/weight-cache.md) |
| `MODELS_DIR` | `$NOO_DATA_ROOT/models` | Bare `*.gguf` files, served at `/gguf/`. Flat, no `hub/`. |

### Monitoring

| Variable | Default | Notes |
|---|---|---|
| `GRAFANA_PASSWORD` | *(none)* | Seeds Grafana's OWN admin account so it is never admin/admin — not `NOO_ADMIN_PASSWORD`, and not a login anywhere (`grafana.ini` disables Grafana's password login and basic auth). `noo onboard` mints it into the secret store. `.env.example` ships it **empty on purpose**: it used to read `changeme`, and the launcher guard only refused blank, so the placeholder booted. The launcher now refuses `changeme`/`admin`/`password`/… too, and `noo security scan` reports one as CRITICAL. Grafana copies this into its own DB on FIRST boot only — changing the var later does not change the login. |
| `NOO_GRAFANA_BIND_ADDR` | `127.0.0.1` | Where Grafana's port is published: loopback. On a `NOO_BIND_MODE=tailnet` controller, `tailscale serve --https=<3000+offset>` fronts that port on the tailnet name with the tailnet's certificate, and Grafana moves from the tailnet IP to loopback only once that entry is confirmed. If it cannot be written, Grafana stays on the tailnet IP, where browsers refuse the cluster-CA certificate. `noo onboard` writes it with `GRAFANA_ROOT_URL`. `noo upgrade --stack` fills it and moves a wider value (`0.0.0.0`, a LAN IP) back. Deliberately **not** `NOO_BIND_ADDR`, whose default is `0.0.0.0`. |
| `GRAFANA_ROOT_URL` | written by `noo onboard` | The URL the **browser** uses for Grafana: `https://localhost:<3000+offset>`, or `https://<tailnet-name>:<3000+offset>` on a tailnet controller (answered by `tailscale serve`, which `noo onboard` and `noo upgrade --stack` configure). The gateway receives it as `NOO_GRAFANA_URL` and sends people there from the console's "Open Grafana" with a short token for their noomesh account; empty = Grafana single sign-on is off (that route answers 503, `noo cluster verify` FAILs `grafana door`). `noo upgrade --stack` fills an empty one. An operator-set value is kept. |
| `NOO_GRAFANA_CONSOLE_URL` | written by `noo onboard` on a tailnet controller | Where a bookmark of Grafana is sent: `https://<tailnet-name>[/<instance>]/#/observability?open=grafana`, the console's Observe panel, which opens Grafana after the console's own login. Grafana gets it as `[auth] signout_redirect_url`, and `tailscale serve` maps `/login` on Grafana's port to Grafana's `/logout`, which redirects there. Empty (the loopback door) = a bookmark shows Grafana's bare welcome page. `noo upgrade --stack` fills an empty one; an operator-set value is kept. |
| `NOO_GRAFANA_SESSION_TTL` | `5` | Grafana session length in minutes, clamped to 1–60. Grafana JWT auth is stateless, so this is exactly how long a disabled noomesh account's open Grafana tab keeps working — and, because the token rides the URL (`url_login`; a browser navigation cannot set a header), how long a copy left in history or a log works. |
| `NOO_LOKI_URL` | `https://loki:3100` (compose) | Where the gateway (and the worker's security-audit task) reach Loki; the gateway dials it with its own leaf over mTLS. Compose set the unread name `LOKI_URL` until 2026-09-28, so `noo logs status` answered "not configured" on every install. `services.loki_url` in `noomesh.yaml` is the fallback when the env is empty. |
| `NOO_ALERTMANAGER_URL` | `https://alertmanager:9093` (compose) | Where the gateway reads Alertmanager for `noo_alerts_list` (`GET /api/alerts/list`), over the same cluster-CA mTLS as Prometheus; read-only. `services.alertmanager_url` in `noomesh.yaml` is the fallback. |
| `NOO_LOKI_RETENTION` | `720h` | How long Loki keeps log lines AND the oldest line it accepts (`reject_old_samples_max_age` is the same value, so a node replaying a buffered window is not refused). A multiple of 24h. `720h` ≈ 0.9 GB on disk fleet-wide, `2160h` ≈ 2.7 GB — see [monitoring.md](../operating/monitoring.md#retention-and-disk). Change it, then `noo stack restart --force loki`. |
| `NOO_TEMPO_OTLP_URL` | unset | Tempo's OTLP HTTP base (`https://tempo:4318`), where the gateway, and the worker for each `worker.*` subject it handles, send their spans, each with its own leaf over mTLS. Unset: no spans are exported, and the per-request summary in Postgres (`noo_request_trace`) is still written. Only `https://` is accepted; anything else is refused with a warning at boot. See [monitoring.md](../operating/monitoring.md#request-tracing). |
| `NOO_TEMPO_URL` | `https://tempo:3200` (compose) | Tempo's query API, which the gateway dials with its own leaf for the `tempo` row of `noo cluster verify --controller` (`GET /api/traces/status`) and for Grafana's Tempo data source (`/api/grafana-ds/tempo`, operators and admins only). Unset: both answer "not configured". |
| `NOO_TEMPO_RETENTION` | `720h` | How long Tempo keeps request spans (`compactor.compaction.block_retention`), 30 days by the operator's choice. The Postgres summary (`noo_request_trace`) keeps its own 30 days regardless. Change it, then `noo stack restart --force tempo`. |
| `NOO_GRAFANA_SSO_KEY` | `/app/pki/sso/grafana.key` (compose) | Gateway-side path of the P-256 private key that signs Grafana session tokens (`noo security pki issue-sso-key`; onboard issues it). Grafana mounts only the public half. |
| `NOO_MODEL_CACHE_TLS_PORT` | `8443` | The model-weight store's host port (mTLS: a node or gateway leaf is required), published on `NOO_BIND_ADDR`. `NOO_MODEL_CACHE_PORT` (the plaintext 8083 listener) was removed with the plaintext listener (2026-09-29) and is no longer read by compose. See `docker/model-cache.nginx.conf`. |

`NOO_GCHAT_PUBSUB_ENGINE` and `NOO_TELEGRAM_ENGINE` are accepted but
ignored — both pipelines are Rust and in-process; the gateway warns on any
other value.

## Host scripts only (backups)

Read by `scripts/backup-controller.sh`, `scripts/restore-drill.sh` and
`scripts/noo-backup-rotate-passphrase.sh`. They never reach a container.

| Variable | Default | Meaning |
|---|---|---|
| `NOO_BACKUP_PASSPHRASE` / `NOO_BACKUP_PASSPHRASE_FILE` | unset | AES-256 passphrase for the Postgres dump. **Required** — with no value the backup refuses to run rather than write plaintext. `noo onboard` generates it. |
| `NOO_AGE_BACKUP_PASSPHRASE` / `NOO_AGE_BACKUP_PASSPHRASE_FILE` | unset | AES-256 passphrase for the age-key backup. **Required** whenever an age key is present, and must DIFFER from the above or recovery is circular. Keep a copy OFF the machine — it is the key to the key. |
| `NOO_BACKUP_DIR` | `~/noo-backups` | output directory, forced to mode 0700 |
| `NOO_BACKUP_RETAIN_DAYS` | `7` | age-based retention for pg dumps |
| `NOO_BACKUP_KEEP_MIN` | `3` | newest dumps kept regardless of age |
| `NOO_SECRETS_KEEP_BACKUPS` | `3` | copies of `secrets/env.sops` kept beside it; every commit takes one, and each is readable with the same age key, so the pile is bounded. Floored at 1 — the newest copy is the only rollback from a bad rotation. |
| `NOO_SECRETS_MAX_AGE_DAYS` | `90` | credential review interval; `security secrets audit` reports keys older than this against `secrets/rotations.json` |
| `NOO_BACKUP_OFFSITE` | unset | where a copy of each backup goes: `ssh:user@host:/path`, `dir:/path`, `s3:s3://bucket/prefix`, `portable`, `none`. **Unset is not "no"** — it means nobody has decided, and `noo backups status` says so. Set it with `noo backups setup`. |
| `SOPS_AGE_KEY_FILE` | `~/.config/sops/age/keys.txt` | which age key is backed up |

`NOO_BACKUP_ENCRYPT_REQUIRED` was removed on 2026-09-11. Encryption is not
optional, so there is nothing to opt in to.
