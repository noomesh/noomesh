# Fleet

Covers: node management, provisioning (bootstrap-token + pull rail) and teardown (`cluster`), the model catalog and pulls (`models`), the cluster tool registry (`tools`), running prompts on the GPU cluster (`inference`), the job queue and scheduler (`jobs`), the autonomy engine (`autonomy`), containerized skills (`skills`) and browser automation (`browser`).

Does not cover: the Docker stack on THIS host (`noo stack`), or memory and the knowledge base (`noo memory`, `noo rag`).

## Disambiguation

- `noo cluster` is the **fleet**: nodes, their desired state, enrollment and teardown. `noo stack` (Stack & data) is the Docker stack on **this host** — start, stop, rebuild, clean.
- `noo cluster place` **declares** that a node should run a backend with a model and lets the node-agent converge to it; `noo cluster down` is the older **imperative** stop call and is not remembered across an agent restart.
- `noo cluster place` takes the engines it accepts from the gateway (`GET /api/cluster/engines`), once per run, so an engine the gateway learns needs no new CLI. A gateway that does not answer or is older than the route gives the CLI's built-in list (`vllm`, `vllm-secondary`, `ollama`, `llamacpp`, `airllm`, `reranker`, `harness`) without an error; `-v` says which list was used. An engine in neither is refused with the engines it could have been.
- `noo inference run` sends one prompt to the gateway (a plain model call with `--raw`); `noo inference agent` runs the coordinator's full agentic loop (plan, tools, reflect); `noo jobs run` queues the prompt through the scheduler and polls the job. `noo inference batch` runs a file of many prompts as one batch, in parallel, and prints every answer. `noo chat` (Agents & channels) is the streaming conversation.
- `noo models` is the **catalog** (search, info, recommendations, pull through the gateway's Ollama proxy); getting a model onto a **specific node** is `noo cluster ship-model`, `sync-model-files` or a placement.
- `noo autonomy` is the self-healing engine (condition → action patrols); `noo heartbeat` (Stack & data) is the cron scheduler for user-facing tasks.
- `noo skills` runs **containerized code** in a sandbox on a node; `noo prompt-skills` (Memory & knowledge) are prompt templates; `noo tools` is the gateway's registry of the tools an agent may call.
- `noo cluster clean-node` is retired: it reported success while doing nothing on a pull-enrolled node, then de-registered it. Use `noo cluster teardown-node <node>` to dismantle, `noo cluster forget <node>` for a dead node, or `sudo noo-deenroll` on an orphaned node. `noo cluster add-node` was removed (2026-09-03) — it drove Ansible playbooks that no longer ship; enrol with a bootstrap token and finish with `noo cluster provision`. 

Retired in 0.6.12 (each still answers with its successor instead of "unknown command" for one release, and is hidden from help):

| Retired | Use instead |
|---|---|
| `noo cluster up`, `noo cluster scale` | `noo cluster place <node> <backend> <model>` and `noo cluster unplace <node> <backend>` |
| `noo cluster place-model`, `auto-place`, `reconcile-models` | `noo cluster place`, then `noo cluster prefer` or `noo cluster class set` to steer which model is tried first |
| `noo cluster mint-join-key` | `noo cluster invite` |
| `noo cluster assign` | `noo jobs run <prompt> --node <node>` |
| `noo cluster add-companion`, `add-monitor` | `noo enroll` on the device; the agent registers itself on its first heartbeat |
| `noo cluster stage-images [--lock] [-i IMG]… [--arch a,b] [--all-images]` | `noo cluster sync-images --stage-only` with the same flags (`sync-images` is now the one image verb: without `--stage-only` the named nodes then pull) |
| `noo proactive history` | `noo proactive status` (nothing records proactive firings) |

`noo cluster desired <node>` is an alias of `noo cluster show <node>`; `show` ends with the desired config and placements.

`noo cluster show <node>` prints a **Chat context** line per chat model on an Ollama: `running` is the context the daemon runs the model at now (`?` when the node does not report it), `decided` is the one context every chat call to that Ollama asks for (the placement's `OLLAMA_CONTEXT_LENGTH`, else the tier profile's context, capped by the model's ceiling), and `capped` says why memory took it below that, with the numbers. `--json` carries the rows as `chat_contexts`.

`noo cluster show <node>` has a **node timing** line: the leftover grace and the reconcile setting in force on the node (`reconcile at least every N s`: a short Ollama re-verify interval makes a node run passes sooner), and the value the controller delivers when the node has not applied it yet (set them with `noo config set node_timing`; see [`node_timing`](../reference/config.md#node_timing--node-agent-timings-delivered-to-every-node-gateway)). `--json` carries `node_timing` (in force) and `desired.node_timing` (delivered).

`noo cluster show <node>` also prints a **GPUs** table (index, name, memory, shortened uuid) when the node reports its cards, and `--json` carries them as `gpus` with each full `uuid`. An NVIDIA agent sends `gpus` in its heartbeats, read from one `nvidia-smi` query at most once a minute (a probe that errors keeps the last list for up to five minutes; one that answers with no valid list clears it at once) (`index, uuid, name, memory.total`); the list is all or nothing, so a card whose uuid or memory `nvidia-smi` cannot print leaves the node with no list. The gateway keeps the list only when it is well formed (at most 16 cards, each a uuid of the form `GPU-<hex and dashes>`, a name of at most 128 characters and a finite memory), and a heartbeat without `gpus` clears it. A beat sends the held list even when the model or memory probe of that beat failed, and a re-registration of the same node (an agent restart) keeps the stored list until its first heartbeat replaces or clears it. A node on an older agent, a Mac, or a host without `nvidia-smi` shows no GPUs table.

Both the tuned context and the decided one are sized on a **declared basis**: the node's RAM less a 10% headroom, less 2.5 GB for the stack on the controller's own box, less every declared model at its weights' file size plus its cache and overhead. A live memory reading is never used, because Ollama's resident figure leaves out the memory-mapped weights and so reads the box emptier the moment a model loads. The same box with the same placements therefore always gets the same context, loaded or not. On the controller's own box, when the chat model runs in the stack's own Ollama (the agent manages no Ollama there, as on a one-box), the slots counted are the stack's `compose_env` `OLLAMA_EMBED_NUM_PARALLEL`, whatever the placement says, because that daemon never takes a placement's env. The cache per token comes from one table: where config/model-capabilities.json has a row (every model the install wizard offers has one, derived from the model's own layers, KV heads and head size at full attention, or measured), else the architecture the node reports for the model (the agent reads it from Ollama), else an estimate from the weights. The reason line says which. `noo cluster place` prints the context it chose and why; a placement keeps its context when it is placed again with the same model and target, including on upgrade. To re-run the tuner deliberately: `noo cluster place <node> ollama <model> --retune`.

## Recipes

### Enroll a node end to end

On the controller, mint a single-use token bound to the node's name:

```sh
noo cluster bootstrap-token create --node gpu-2 --ttl 1h
```

By default this also mints a tagged Tailscale auth key and prints a
self-contained paste:

```
run AS YOUR USER on the node (the enroll command runs sudo; a person types the password unless that machine has passwordless sudo)
step 1 — make sure the noo CLI is on the node (skip if `noo --version` already works):
  command -v noo >/dev/null || { curl -fsSL https://github.com/noomesh/noomesh/releases/latest/download/install.sh -o install.sh && sh install.sh; }
step 2 — enroll (joins the tailnet, runs host prep, installs the agent):
  noo enroll noo1.<blob>
bound to node: gpu-2. When the paste finishes: noo cluster provision gpu-2 --wait
```

The paste runs several `sudo` commands; you type your password once while
sudo's credential cache holds.

The raw token is shown once and never stored; `--no-tailscale` prints the
same paste without a tailnet key, for a node already on the network; `--cidr`
restricts where it can be redeemed. `noo cluster bootstrap-token list`
shows `id | status | created by | expires | used by | role`;
`revoke <id>` is idempotent.

Paste the one-liner on the node (it ends `enrollment complete`), then back
on the controller:

```sh
noo cluster provision gpu-2 --wait
```

`--wait` (default 1800 s) polls until the node's token shows as redeemed,
settles 20 s for host prep, records the node's address and user from the
redemption record, derives the tier from the node's live facts once it has
heartbeated, else from the hardware facts it reported at enrollment (SBC or bare ARM → 4, GPU → 2, else 3; unified
memory goes by usable GPU memory — CUDA ≥ 10 GB → 1, ≥ 4 GB → 2, else 4;
pass a tier argument to override; a node with no facts on record must
re-enroll), issues the node cert, and builds **one bundle signed by the fleet signing key**
(agent env with the credentials, systemd unit, agent binary, certs). On a
pull-enrolled node the bundle is encrypted to the node's birth cert and
staged at the gateway; the node's fetcher collects it and reports back:

```
staged — waiting for gpu-2 to pull, apply and report (up to 10 min; an idle node polls about every 5)
gpu-2 fetched the bundle — waiting for decrypt + apply
gpu-2 reported: applied (exit 0)
gpu-2: provisioned via pull (tier 2, amd64)
```

A node enrolled before the pull rail existed has no birth cert on record
and cannot collect a staged bundle; re-enroll it rather than reaching in.
The SSH gate lane is retired. `--local` provisions this controller's own
self-node. Then confirm:

```sh
noo cluster status
```

Columns are `node | status | bus | load | running | can-run` (`running` =
backends live now, `can-run` = backends the node is able to host); a node
off the NATS bus gets a warning line. `--watch 5` redraws on a TTY.

A node whose tunnel to the controller closes, and whose agent then answers
neither an immediate dial nor a second one 5 s later, reads `unknown` with
the reason `disconnected` and leaves routing within a few seconds. That
says the controller has no path to the agent, not that the host is down (an
agent restart shows it briefly). A heartbeat or a new tunnel clears it. A
host that vanishes without closing its connection (power lost, cable
pulled) is noticed by the tunnel's keepalive first, about 45 s; a node that
holds no tunnel reads `offline` once its heartbeat is 120 s old, as before.
Alerts keep their own timings.

The tailnet-native
alternative is `noo cluster invite`, which prints
`noo enroll --via-tailnet https://<controller> --ts-authkey <key>` (needs
`tailscale serve` on :8080).

### Declare what a node should run

On a node other than the controller's own, stage an Ollama tag first: the
node refuses a tag the controller has not staged (`ollama_registry_pull_refused`).
`noo cluster place` refuses such a tag up front (409, with
`noo models fetch ollama:<tag>` as its next step) when the store does not
hold it, the node does not hold it, and the node does not declare
`NOO_ALLOW_OLLAMA_REGISTRY_PULL`; when one of those is unknown (a node
whose Ollama lists no tags yet counts as unknown) it places with a
warning. `--force` places it anyway.

```sh
noo models fetch ollama:qwen2.5:7b-instruct
noo cluster place gpu-2 ollama qwen2.5:7b-instruct
noo cluster desired gpu-2
noo cluster unplace gpu-2 ollama
```

**Remove what a node runs.** `noo cluster unplace` records the unplace with
the placement's removal, and the node agent stops and removes the backend's
container (and its door) once it has read that record on two consecutive
reconcile passes and no placement of the backend remains, within about 10
minutes; its model files are never touched. `unplace` prints one line saying
so, with `noo cluster stop-backend <node> <backend>` to stop it now (in
`--json`, the `note` field). A controller that does not advertise
`reap_unplaced_backends` (an older one) does not have the container stopped:
the line says so, and `noo cluster stop-backend` is how to stop it. The record is shipped to that node only and only for 24 hours, so a
placement made again after it always wins. The agent never removes a
container because a placement is simply absent: a backend container it owns
that no placement wants and no unplace names is reported by `noo cluster
verify` (the `unplaced backends` row: "`<backend>` is running on `<node>`
with no placement"), and stays running until you stop it or place it:

```sh
noo cluster stop-backend gpu-2 reranker     # stop and remove it (asks first; -y skips)
noo cluster place gpu-2 reranker <file>.gguf # or declare it
```

A container the agent made for a backend that the node's adopted runtime now
serves (the controller's own node uses the stack's Ollama) is left over from an
earlier placement. The agent removes it and its door itself, about 10 minutes
after it first sees it (three reconcile passes; the controller's
[`node_timing`](../reference/config.md#node_timing--node-agent-timings-delivered-to-every-node-gateway)
settings set the wait), and never removes the adopted
runtime; `noo cluster verify` names it in the `leftover backends` row until
then, with its age. To remove it at once:

```sh
noo cluster stop-backend ctrl ollama        # removes the agent's old container and door; the stack's ollama keeps serving
```

An ollama unloads an idle model after its keep_alive (5 minutes by
default) and loads it again, cold, on the next request. `--keep-warm`
declares an ollama chat or decision model warm on any ollama runtime (agent-run,
brew, Ollama.app, the controller's own): the agent preloads it and keeps
it loaded; `--no-keep-warm` hands it back to the daemon's expiry. Only
that model is pinned, a GPU yield or hold unloads it, and `noo cluster
show` marks it `warm (declared)`.

### Run it on CPU or GPU

`--on cpu|gpu` declares the hardware a placement runs on, and is stored
with it:

```sh
noo cluster place gpu-2 llamacpp gemma-3-27b-it-Q4_K_M.gguf --on cpu
noo cluster place gpu-2 ollama harrier --role embed --on cpu
noo cluster fit gpu-2 --with llamacpp gemma-3-27b-it-Q4_K_M.gguf --on cpu
```

| backend | `--on cpu` means |
|---|---|
| llamacpp | `N_GPU_LAYERS=0` in the placement env; the container gets no GPU device |
| ollama | the container gets no GPU device (`CUDA_VISIBLE_DEVICES` emptied). One ollama serves every role on a node, so it runs on CPU only when every role asks for cpu |
| vllm | refused: vLLM runs on a GPU only |

With no `--on`, a placement keeps the target it already has; otherwise
`N_GPU_LAYERS=0` means cpu, and a node with a GPU defaults to gpu. `--on
gpu` on a node that reports no GPU is refused.

**The TEI engine was removed in 0.6.30.** New placements of it are
refused: a new `embedding` placement is refused, so place an
Ollama embedder instead, `noo cluster place <node> ollama <model> --role
embed`. The model is an embedding-space decision, so it is not mapped for you.
A `reranker` placement whose model is a Hugging Face id (not a `.gguf` file),
or that names the TEI image, is refused too: place a GGUF cross-encoder,
`noo cluster place <node> reranker <file>.gguf` (for example
`bge-reranker-v2-m3-Q8_0.gguf`, shipped with `noo cluster sync-model-files
<node> -m <file>`). A `.gguf` reranker is unchanged.

A `reranker` placement serves the rerank role and nothing else: the bare
`noo cluster place <node> reranker <file>.gguf` is placed for rerank, so it
needs no `--role`, and `--role chat` or `--role embed` on it is refused.
Placing another backend with `--role rerank` is accepted as before. A
reranker placed on a 0.6.30 release candidate before rc.6 was stored with
the chat role: after the upgrade, place it again, `noo cluster place <node>
reranker <file>.gguf`, and the placement is corrected in place (its env and
target are kept).

**Upgrading a node that had a TEI placement.** The placement stays in the
node's desired state but runs nothing: on its first reconcile pass after the
upgrade the agent stops and removes the leftover TEI containers (and their
TLS doors), and logs one line per container with the replacement command.
`noo cluster verify` shows the placement in the `unsupported engine` row,
with the command that replaces it, then `noo cluster unplace <node> <backend>`
clears the old one. An embedding space whose model was a TEI model keeps
serving searches over its existing vectors and refuses embed writes until a
node serves that model or the space is migrated
(`noo cluster embedding-space migrate <space> <model>`); verify shows it in the
`unsupported engine space` row.

llamacpp on gpu runs the CUDA build of llama.cpp (`llamacpp-cuda`, CUDA
12.9, amd64) with every layer on the GPU, on a node with an NVIDIA GPU of
compute capability 6.1 or newer (GTX 10xx and later) and the NVIDIA
container runtime, as its heartbeat reports them. On any other node, a GPU
too old, no runtime, or not reported yet, `place` puts it on cpu instead and
says why, and the fit and the node agent do the same, so `show` and `verify`
never call a CPU-bound placement GPU. Only a node that runs llamacpp on its
GPU downloads the CUDA image: about 3 GB the first time, then only the
layers a release changed. `verify`'s `llamacpp offload` row shows how many
layers llama-server put on the GPU; 0 offloaded or a CUDA failure is a WARN
naming the NVIDIA driver (too old for CUDA 12.9) or a missing CUDA device. A llama.cpp build that prints no offload
line is not a CPU run: the row says NOT CHECKED, or OK when the weights sit in a
CUDA buffer.

A vLLM placement can spread one model over more than one GPU on its node:
`noo cluster place <node> vllm <model> --gpus 2` (vLLM only, a whole number of
1 or more, default 1). The agent gives the container that many cards and runs
vLLM tensor-parallel across them (`TENSOR_PARALLEL_SIZE` is set to the same
number; one you set yourself that differs is refused). `--gpus` is stored as
the placement env `GPU_COUNT` and shown in `noo cluster desired` as `2 GPUs`.
You choose how many cards, not which: with as many as the node has it does
not matter, and with fewer the NVIDIA runtime picks them (a count of 1 on a
two-card node was given card 0). `place` refuses a count above the cards the
node's last heartbeat shows (`--force` places it anyway), and the agent will
not start a backend asked for more cards than the node has: the start failure
says `gpu_count_refused` and the backend is not started on fewer. A placement
that does not pass `--gpus` is unchanged. An agent older than this feature
ignores the count and starts vLLM on one card as before, so update the node
before relying on it.

A vLLM placement can run on cards you name, as a **lane**. A lane is a
second vLLM engine on one node, with its own container and its own door, bound
to the cards you give it, so two models serve side by side from one box:

```
noo cluster show <node>                              # the cards: index, name, memory, uuid
noo cluster place <node> vllm <model> --lane b --gpu 1
noo cluster place <node> vllm <model> --lane c --gpu 2,3 --env GPU_MEMORY_UTILIZATION=0.5
noo cluster unplace <node> vllm:b                    # or: unplace <node> vllm --lane b
```

`--lane <name>` is 1 to 12 lowercase letters or digits (not `secondary`) and is
for vLLM only; the placement's backend is `vllm:<name>`, and `vllm` alone stays
the default lane. `--gpu` takes card indices, GPU UUIDs, or both (`--gpu 0,1`,
`--gpu 0 --gpu GPU-...`); the gateway turns each index into that card's UUID
once, when you place, and stores the UUIDs, so a later reordering of the node's
cards does not move a lane. A named lane must name its cards. The default lane
may take `--gpu` too, which pins `vllm` to those cards. `--gpus N` asks for a count and lets the node pick; `--gpu` names the cards
(its length is the count). They are different asks, and passing both is
refused. A re-place that omits `--gpu` keeps the stored cards.

Lanes are for **vLLM on a Linux node with NVIDIA cards that reports them** in its
heartbeat (the **GPUs** table of `noo cluster show`; an agent from this
release on). `noo cluster show` also prints a **Lanes and cards** table, each
placement bound to cards with its lane and its cards (index and shortened
UUID, resolved against the node's list; `--json` carries the full UUIDs in each
placement's `gpu_devices`, and `lane`).

The place is refused with a code and a sentence, before anything is stored,
and `--force` does not pass any of them (it passes fit verdicts only):

| code | why |
|---|---|
| `node_reports_no_cards` | the node's latest heartbeat lists no cards (an older agent, or no NVIDIA card) |
| `gpu_not_on_node` | an index or UUID the node's card list does not hold |
| `gpu_duplicate` | the same card named twice (an index and its UUID are one card) |
| `gpu_selector_invalid` | a `gpu` entry that is not a card index or a `GPU-...` UUID |
| `lane_not_vllm` | a lane on a backend that is not `vllm` |
| `lane_needs_gpu` | a named lane with no cards |
| `gpu_not_for_backend` | `--gpu` on a backend other than `vllm` |
| `gpu_with_cpu_target` | `--gpu` with a cpu target (`--on cpu`) |
| `gpu_count_mismatch` | `GPU_COUNT` or `TENSOR_PARALLEL_SIZE` in the env disagrees with the number of cards; leave both unset and the node derives them from the list |
| `gpu_in_use` | a card another vLLM placement on the node already uses; the message names it. Two share a card only when both set `GPU_MEMORY_UTILIZATION` and the two sum to at most 1.0 (unset counts as 0.9). A vLLM placement with no `--gpu` holds cards `0` to `N-1` (`N` is its `GPU_COUNT`, default 1) |
| `gpu_unpinned_multi` | a vLLM placement with no `--gpu` that uses more than one GPU, beside a placement bound to named cards (or the reverse): its cards are implicit and could overlap, so name them |
| `backend_key_invalid` | a backend key that is not `<kind>` or `<kind>:<lane>` |

A backend that is not an engine the gateway knows (`vllm`, `vllm-secondary`,
`ollama`, `llamacpp`, `airllm`, `reranker` or `harness`) is refused too, with the
code `engine_unknown` and a message that names those engines; a mistyped name is
refused and never placed.

A model larger than the cards you name (weights known, against
`GPU_MEMORY_UTILIZATION` times those cards' memory) is a does-not-fit 409
that `--force` passes, like any fit verdict. The fit also keeps a ledger per
card when any placement on the node is bound to cards: each vLLM placement
claims `GPU_MEMORY_UTILIZATION` (default 0.9) of every card it holds (the
cards it names; with none named, cards `0` to `N-1` for `--gpus N`, default one;
a vLLM count is a whole number and `all` is refused), and a card claimed beyond
its memory does not fit. A pin naming a card the node does not report claims no
card and is judged in the pool. Only vLLM is counted per card: beside a
card-bound placement, an `ollama` or `llamacpp` placement on the GPU is noted as
able to load on any card. The refusal names the card and the placements on it, and `noo cluster
fit <node>` prints one line per card (`--json` adds `cards`). A node with no
placement bound to cards is budgeted on its GPU pool alone, as before.

The node agent stays the judge. It reads its own live card list and refuses what
it cannot honour: a refusal is recorded as a start refusal whose text begins
`backend_lane_refused:`, `gpu_device_refused:`, `gpu_count_refused:` or
`gpu_device_busy:`, and the engine is not started on other cards. The gateway
refuses a placement that overlaps any stored one, so it is never more permissive
than the node on overlap; it cannot see a node workload pinned to a card, or a
card list that changed since the last heartbeat, which the node does.

**Class routing reaches every lane.** A class candidate `node/vllm` covers
the default lane and the named vLLM lanes of that node that serve the same
model; `node/vllm:b` names that one lane (see "Declare what consumers may ask
for" below). A pool, or a class that already lists the node, spreads over the
node's second card with no class edit once that lane serves the pool's model. A node is handed a lane row only while its
latest heartbeat lists cards; if the node goes back to an agent that does not
report them, the stored rows stay and are withheld from that node until it
reports cards again, and `unplace` removes them. A lane row that carries no
cards is never handed to a node, and the node agent refuses a named lane with
no cards (`backend_lane_refused: a named lane names its cards`), so a lane never
starts unpinned; a lane already running when its row loses its cards keeps
running on the cards it started with and the refusal is recorded. A CLI placing
a lane on a gateway that predates lanes says so and asks for an upgrade.

`noo cluster status` adds a **gpu cards** section for a node with more than one
card or a named lane: one line per card (index, short UUID, name, memory, the
lane and model on it or `free`, and `held by <owner>` while it is lent); `--json`
adds a `cards` array to those nodes, and a single-card node with no lane is
unchanged. `noo cluster verify` has a `lane health` row for each named lane
(its detail begins with the full key, `vllm:b=<model>: serving, routed`) and a
`gpu cards` row that fails when one card is held by two placements (an unpinned
vLLM holds cards `0` to `N-1`) or a placement's card is missing from the cards
the node reports, and warns when the node reports no cards yet or a named lane
has no card. `lane health` appears only for a node with a named vLLM lane; `gpu
cards` for any node with a card-pinned placement or a named lane. A named lane
that is down is reported once, in `lane health`. See "Multiple GPUs" in the operator manual.

`noo cluster fit` budgets each placement against its own pool: a gpu
placement against GPU memory (`vram`, or the `unified` GPU share on Apple
Silicon), a cpu placement against RAM (on a unified-memory node, the RAM
the GPU share leaves). On a node with several GPUs, an `ollama` or
`llamacpp` placement (both split a model across GPUs) is budgeted against
every card, with the headroom reserved on each card (`across 2 GPUs (24.0 +
24.0 GB, 2.4 GB reserved each, 43.2 GB usable)`); a vLLM placement gets one
card unless it asks for more (`--gpus N`, below; `fit --with vllm <model>
--gpus N` budgets it the same way). An agent that
does not report its cards (`gpu_vram_gb`) is budgeted one card, as before.
A model is sized from, in order: what the node
reports, the GGUF in the controller model store (`MODELS_DIR`, else
`<NOO_DATA_ROOT>/models`, read by the CLI), what another node reports for
the same model, the registry, and the parameter count in its name. When
none of those answers, `fit` says **can't judge** rather than guessing.

`place` also tunes the runtime from the node's reported hardware
(`cpu_cores`, `ram_gb`, `vram_gb`) and its **usage profile**, and prints
each value with the reason:

| key | `shared` | `dedicated` |
|---|---|---|
| `N_THREADS` (llamacpp on cpu) | about 25% of the cores, at least 2 | cores minus 2 |
| `N_PARALLEL` / `OLLAMA_NUM_PARALLEL` | 1 | chat: 2 on gpu, 1 on cpu; embed: 4 |
| `N_BATCH` (llamacpp) | 256 cpu / 512 gpu | 512 cpu / 2048 gpu |
| `N_CTX` (llamacpp chat) | sized so the KV cache takes at most half the memory left after the model, a power of two from 2048 to 32768 | same |
| GPU headroom in `fit` | `max(20%, 2 GB)` | `max(10%, 1 GB)` |

A llama.cpp placement also gets a container **memory limit** from the same
estimate `fit` makes (weights + KV cache + overhead, rounded up to 0.5 GB),
capped at half the node's RAM when `shared` and RAM minus 4 GB when
`dedicated`. A gpu placement never gets less than the agent's old 8 GiB (the
host side of a GPU model is not in the estimate); an unknown size keeps
that default. `place` prints the limit and `noo cluster desired` shows it
in the `mem` column. The CPU quota follows `N_THREADS`.

An explicit `--env KEY=VALUE` always wins, and a key the placement
already carries for the same model is kept; changing `--on` re-tunes.
Every key is on the node agent's placement allow-list
([node agent security](../security/node-agent.md#placement-env-allow-list)).

The usage profile is per node:

```sh
noo cluster set-config gpu-2 --usage shared      # someone also uses this box
noo cluster set-config gpu-2 --usage dedicated   # it exists to serve models
noo cluster set-config gpu-2 --usage default     # back to the default
```

Unset, the controller's own node is `dedicated` (it was built to run the
stack) and every other node is `shared` (a worker is often someone's
desktop or laptop). `noo cluster show` and `noo cluster desired` print the
profile and where it came from, and each placement's target.

### Place a decision model

A decision call ([Decisions](../reference/api.md#decisions-routesdecisionsrs))
is answered by a chat model until you place one for it:

```sh
noo cluster place gpu-2 ollama <model> --role decision
noo cluster verify                     # the `decision model` row
```

Place it on an engine that can hold an answer to a list of choices: `vllm`,
`vllm-secondary`, `ollama` or `llamacpp` (`constrained_choice` in `GET
/api/cluster/engines`). Any other engine is refused, and the message names those.
The model must be able to follow a chat prompt.

On `ollama`, add `--keep-warm` (see
[Declare what a node should run](#declare-what-a-node-should-run)): the agent
then keeps the model loaded. Without it the next decision call loads an idle
model again. When that call moves on after 5 s or more of waiting, the whole
`ollama`, its chat models included, counts as stalled for a while.

- While it serves, it is asked first for every decision call that names no
  model, and its answers say `served.class: decision` and `served.fallback:
  false`.
- While none serves (none placed, its model loading, its GPU in use, its node
  away), or it fails or gives no usable answer, a chat model answers: the one `noo cluster
  prefer decision` names, else any live one, labelled `served.fallback: true`.
- One that stalled a moment ago is asked after the chat models for a while.
- It takes no ordinary chat: it is in no model class and not in `chat-default`.
  To use one model for both, place it for both roles on `ollama`, which serves
  several placements.

On one `ollama`, each role is its own placement: `noo cluster unplace gpu-2
ollama --role decision` removes this one and leaves the others. `vllm` and
`llamacpp` run one model each: a node with a chat placement on the same backend
keeps running the chat model, so use another node or a vLLM lane.

### Place the harness

`place` also places the **harness** — the agent loop itself — next to a
node's chat backend:

```sh
noo cluster place gpu-2 harness auto          # point at whichever chat backend gpu-2 runs
noo cluster place gpu-2 harness qwen-7b.gguf  # point at that model's backend on gpu-2
```

### Declare what consumers may ask for

```sh
noo cluster class list
noo cluster class set chat-default node-1/vllm mac-1/ollama=gemma4:12b --degraded controller-1/ollama
noo cluster class set chat-default node-1/vllm mac-1/ollama=gemma4:12b --pool
noo cluster class unset chat-default
noo cluster class set chat-default node-1/vllm            # every vLLM lane on node-1
noo cluster class set chat-default node-1/vllm:b          # that one lane only
```

A **model class** is a name a consumer sends as `model` on
`/v1/chat/completions` or `/api/external/chat/completions`, and the ordered
list of `node/backend[=model]` candidates the gateway tries first.
`node/backend` with no `=model` means the placement's model (a class never
restates a placement); `--degraded` candidates come after the others. A
class named after a model is advertised under the spelling its nodes serve
(`/v1/models` and `class list` show that one spelling, whatever case you
typed; the first candidate that reports the model decides, else the `=model`
text, else the name as typed). `class set` prints one note line when the
advertised spelling differs from the name you gave only by case; requests
match the name in any case. **Lanes.** A candidate backend is an engine kind or `<kind>:<lane>`. `node-1/vllm`
means every vLLM lane running on `node-1` (the default lane first, then the
named lanes by name), each one its own candidate with its own placed model,
slots, stall and hold state. Without `=model` the candidate covers the default
lane and the named lanes serving the same model as the default lane (with no
default lane running, as the first running lane); `=model` covers every lane
serving that model. A lane serving another model is reached by naming it. `node-1/vllm:b`
names exactly that lane, running or not when you declare it, and a lane the
class names this way is that entry alone (its `=model` and `degraded`, at its
own place in the order), whichever side of `node-1/vllm` it stands on; a malformed key
(`vllm:`, `vllm:B`, `vllm:secondary`) is refused with
`class_backend_key_invalid`. The lanes of one node share load: in a `--pool`
class they are peers like any others (fewest requests in flight, then load); in
a class without `--pool` the lanes one candidate stands for share that
candidate's place in the order and take requests by fewest in flight, then lane
order, while different candidates keep the order you declared; in a derived
class or the dynamic `chat-default`, lanes of one node and model rank equal and
the same rule breaks the tie; among lanes of one candidate, a lane its agent
reports full stands after a sibling with room. A GPU hold or drain of a node
takes every vLLM lane of the node out of the dynamic `chat-default` and of the
derived classes at once. A declared class keeps its lanes listed through a hold:
the held node refuses at its own admission and the request moves to the next
candidate. A stalled lane stands behind its sibling for five minutes.
`noo cluster class list` shows each lane as its own row (`node-1/vllm:b=<model>`)
with the requests the gateway has open to it when there are any. A class is a preference, not a fence: when none of its candidates can
answer, every other live chat node follows in the dynamic ranking below,
and a model nothing serves is answered by `chat-default`. With nothing declared, every served model is its own class and
`chat-default` is **dynamic**: every live chat node in the mesh, whatever
model it serves, ranked per request — healthy before not (a backend its
node reports as not serving counts as not healthy), a node that
stalled in the last 5 minutes after one that did not, thermal
`serious`/`critical` after cooler, a GPU shared with another workload
after a free one, vLLM then a GPU runtime then CPU, the larger model first,
then fewest requests in flight and the lowest load. A quarantined or
thermal-`critical` node is left out unless nothing else is. Nodes come and
go: a busy, hot or offline node drops out and rejoins on its own. The
yaml's `cluster.backends.<x>.model` (what onboarding put on the local
backend) is a placement hint and does not narrow this. With no live chat
lane yet (right after a placement, until the node reports it), unpinned chat falls back to the
static Ollama (`services.ollama_url`), which is sent the placed chat model
when it holds it and the yaml's model only when no chat model is placed.
A placement change (`place` or `unplace`) takes effect in routing at once, in every gateway process: the one that handled it forgets its cached tables before it answers, and it announces the change on the gateways' change feed so the others forget theirs. With the bus down the other processes catch up when their 30 s copy expires.
Declaring `chat-default` puts your list ahead of the dynamic pool; `class list`
prints `chat-default: dynamic (all live chat nodes)` or `declared`, and
`noo cluster verify --controller` has a `default chat` row listing the live
candidates in order (`!` when only CPU candidates or one node remain, `x`
when none). A fleet with no GPU node, or of one node, can have nothing
better: there the row is OK and listed under "Worth doing later" (`tier:
"later"` in `--json`), saying what a GPU node or a second node would add.
A fleet that could not be read keeps the `!`.
A chat lane still loading (right after a roll or a placement) is not a
candidate yet: when the row fails it names those lanes, and `noo cluster
verify --wait` waits for every lane still loading, as it does for a backend
still starting, up to its cap of 310 s, then judges. A lane that is down or
missing is judged at once.

**Purposes.** Stack services name a purpose instead of a model:
trellion's answers and ingestion send `knowledge`, conversation
extraction sends `graph`, a decision call that names no model `decision`.
`class list` shows them as `(purpose)` aliases. Undeclared, a purpose means
`chat-default` (any live chat node) and is not a fallback (a decision's own
answer does label it one). A model [placed for
decisions](#place-a-decision-model) is asked before what `decision` points at.
To prefer a model for one, point the purpose at it; the mesh
still answers behind it when that model cannot:

```sh
noo cluster prefer                          # every purpose and what it prefers
noo cluster prefer knowledge gemma4:26b     # a served model (or a class) first
noo cluster prefer knowledge --clear        # back to any live chat node
```

To prefer one node for a request, name it: a `node` field in the body or an
`X-Noo-Node` header on `/v1/chat/completions`,
`/api/external/chat/completions` or `/api/inference` (`noo inference run
-n`). It is tried first; when it cannot answer, the pool does and the answer
says `fallback: true`. A name that is no node of this mesh is refused with
422. Add `node_strict: true` / `X-Noo-Node-Strict: 1` (`--strict-node`) to
keep the request on that node alone: a node serving no chat is then refused
with 422, one that does not serve the model you named with 409, and nothing
ever goes elsewhere. The `legacy lanes` row of
`noo cluster verify --controller` shows `cluster_hmac_v1_refused`: the callers
(a node by name, from the gateway's counters and from each agent's heartbeat)
still signing the old, replayable cluster token, which is now always refused
(see the node-agent security page); it warns while any count is non-zero and
names the callers, and `noo upgrade --nodes` fixes them. `noo cluster
verify --controller` has a `model classes` row for candidates that are neither
running nor pulled where they are declared.

`--pool` spreads work across healthy peers. It normally uses the fewest
open requests, then the lowest load. Among otherwise equivalent replicas
of one model on the same engine, an idle peer still beats a busy one.
Within each group the gateway favors shorter median response times,
weighted by open requests plus the new one. It caps the advantage at 2×.

Each replica needs eight successful answers with token counts in ten
minutes, including one in the last two minutes. The medians must differ
by at least 20% with comparable input and output sizes (within 2×).
The gateway refreshes this evidence every minute. Without fresh evidence
it uses the usual ordering. Pins, failover and `--degraded` still apply.

Once the agent has started it, every turn whose model resolves to gpu-2
runs there: the loop calls the model next door and reaches the cluster
only through the gateway, as the person whose turn it is. Nothing changes
for the person; `noo cluster show gpu-2` lists `harness` with the rest.
No harness on a node, or one that does not answer, and the controller
runs the turn as before. `NOO_HARNESS_DISPATCH=0` on the controller is
the brake.

The controller's own node is no exception. The controller box also runs a
node agent for its own node (see
[../security/node-agent.md](../security/node-agent.md)), so
`noo cluster place <controller-node> harness auto` places a harness there
like anywhere else, and a turn for a model served on that node goes to it
once the agent reports the harness `running`. Until then, with no harness
placed or one placed but not running, the controller runs those turns in
process, and a task's `why` names which it was.

The harness can also follow a node's chat backend on its own:

```sh
noo cluster set-config gpu-2 --harness auto     # a harness wherever a chat backend runs
noo cluster set-config gpu-2 --harness manual   # the default: only an explicit placement
noo cluster set-config gpu-2 --harness off      # never on this node
```

With `auto`, the node's desired config carries a harness placement
whenever a chat backend is running there, and turns for that node's
model run on it. `off` keeps a declared harness stopped.

How many loops a task may spend resolves in three layers: what the
request named, else the node's default (`noo cluster set-config <node>
--loop-budget <n>`, `default` to clear), else the cluster's
(`NOO_TASK_LOOP_BUDGET`, 20 unless set). A node with a slow model gets a
smaller number; the task record shows which applied.

Which harness runs on a node is part of the placement: `--kind noo`
(the default, this gateway's own loop), `claude-code`, `copilot` or
`codex` (declared in `config/harness-kinds.json`). The
node agent checks the kind against the node's chat backend before
starting anything — Claude Code, Copilot CLI and Codex CLI run on every
node backend (the harness translates their wire to the node's), as does
our own loop — and refuses a foreign kind until its vendor CLI is
installed on the node
(the runner is the same `noo-gateway` for every kind), so the placement
reports compatibility at once.

A node can be born with its policy, so it is ready for a chat model
before it has one: `noo cluster provision <node> --harness auto`, or
`harness_policy: auto` under the node in the seed file. Nodes that say
nothing get the cluster default, `NOO_HARNESS_DEFAULT_POLICY` (manual
unless set) — set it to `auto` once and every node provisioned after
that follows its chat backend.

`place` writes a placement to the node's desired config
(`gpu-2: ollama → qwen2.5:7b-instruct (running) — agent reconciles within
5 min`; the gateway also nudges the agent at once, so a reachable node
converges within seconds and 5 min is the fallback; for an ollama placement
the agent also re-runs as soon as the container it started answers and again
when a model import finishes, so `noo cluster verify`'s `ollama models` row
reads verified about a minute after `place`, plus the import and its first
byte check; after that the node re-verifies each model every 10 minutes unless
its `NOO_OLLAMA_VERIFY_EVERY_S`, 30 to 3600 seconds in the node's local file,
says otherwise, see [Ollama models are verified against the controller](../security/node-agent.md#ollama-models-are-verified-against-the-controller)); `--stopped` records it without starting, `--port`/`--tls`/`--image`
pin the container. `desired` shows the node's config row (ip, tier, ssh
user, data root, models dir, GPU override) and its placements
(`backend | model | port | tls | desired`). `unplace` removes the record,
and the node agent then stops and removes the backend's container (see
"Remove what a node runs" above). Node facts that the agent cannot detect
go in with `noo cluster set-config gpu-2 --tier 2 --gpu-model "RTX 4090"
--vram-gb 24` (the GPU override is inactive until **both** fields are set).

To declare the whole fleet at once, keep a seed file:

```sh
cp config/cluster-seed.yaml.example config/cluster-seed.yaml
noo cluster seed --dry-run
noo cluster seed
noo cluster seed --export > cluster-snapshot.yaml   # snapshot a live cluster in seed shape
```

Name the node yourself with `noo cluster place`; to steer which model a stack
purpose tries first use `noo cluster prefer`, and to let several nodes share
one model name use `noo cluster class set <class> ... --pool`. The old
planner verbs (`place-model`, `auto-place`, `reconcile-models`) are retired.

### Embedding spaces: one model per purpose

```sh
noo cluster embedding-space list
noo cluster embedding-space set code nomic-embed-code
noo cluster place gpu-2 ollama nomic-embed-code --role embed
```

Vectors from two embedding models cannot be compared, so embeddings never
fall back across models the way chat falls back across the mesh. The unit
is an **embedding space**: a purpose bound to one model. `knowledge`
(documents, memory, recall) exists from the first start, seeded with the
model the fleet already serves; add others, such as a `code` space with a
code embedder, beside it. A space's pool is every node whose role=embed
placement serves its model: the gateway spreads that space's requests across
the pool and never sends them to a node on another model, and a reply that
names another model is discarded and the next node tried. Callers send the
space as `model` on `/api/external/embeddings` (`knowledge` when absent).
An embed placement on a model no space uses is refused; a space's model does
not change by setting: that is a re-embed (below), or declare a new space.
A node may serve several spaces: place each model as its own embed row
(`noo cluster place gpu-2 ollama harrier --role embed`, then the code model
the same way) and the node joins each space's pool. Placing a second embed
model on ollama adds a row; chat and rerank placements still replace the
role's one row, and a backend other than ollama (llama.cpp) holds one
embed model, so a second replaces the first. Remove one embed model with
`noo cluster unplace gpu-2 ollama --role embed --model nomic-embed-code`.

**Re-embedding a space into a new model.** `noo cluster embedding-space migrate
knowledge bge-m3` starts it. The gateway first probes the new model (one short
text, over the nodes that run it) and refuses if the vector width differs from
the space's: trellion's vector columns are `vector(1024)`,
and a model of a different width needs the columns retyped, which is not
built. While the migration is `filling`, nothing changes for readers or
writers: trellion embeds every stored row again with the new model
(`knowledge@next`) into a second column beside the live one, and reports
progress, which `embedding-space list` and `noo cluster verify` show. If no node serves
the model yet the migration is `pending` (the command answers 202): place the
model with `noo cluster place <node> ollama <model> --role embed` (allowed
because a migration names it) and the gateway re-probes about every 15 seconds
and starts the migration by itself; a width mismatch found then keeps it
pending and is shown as the reason. trellion acts only on `filling` and
`cutover`.
When every table reports done == total (and trellion has reported in the last
10 minutes), `migrate knowledge --complete` begins the cutover: trellion swaps
the new vectors into place table by table and reports `cutover_done`, and only
then does the space's model change, in one step. Rows trellion cannot embed
again (no stored source text, e.g. concept centroids, or a row the embedder
rejects on its own) are counted as `unsourced` and get no new vector at the
cutover, and `embedding-space list` says how many. Text chunks and episodes
keep their old vector, still labelled with the old model so no search under
the new model reads it, until trellion's stale sweep re-embeds them (episodes
copy from their healed record); entities are removed and cluster centroids
cleared, and whatever owns them regenerates them on its next run. Rows
written under an old model later (a writer racing the cutover) are found and
re-embedded by trellion's stale sweep. `migrate knowledge --cancel`
abandons a `pending` or `filling` migration and leaves the live vectors untouched; once the
cutover has begun it cannot be cancelled. A space with a migration cannot be unset until it is cancelled.

### Get a model onto the fleet

```sh
noo models recommended                      # per detected tier; prefers LAN-cached models
noo models info Qwen/Qwen2.5-7B-Instruct    # gating, licence, formats
noo models pull qwen2.5:7b-instruct         # through the gateway's Ollama proxy, streamed progress; records the pull in the controller store
noo models cached                           # what running backends have loaded
noo models fetch <org>/<repo> <file.gguf>   # GGUF from Hugging Face into the controller store (resumable, sha256-verified)
```

To convert a Hugging Face model to GGUF and install it on one node:

```sh
noo cluster ship-model Qwen/Qwen2.5-7B-Instruct gpu-2 --quant Q4_K_M --place
```

That runs `scripts/noo-model-convert.sh` on the controller, publishes the
GGUF and Modelfile to the controller's artifact store and asks the node's
agent to fetch them and `ollama create` (no SSH or scp); `-b <backend>`
(default `embedding`) and `--name` shape the import, and `--place` also
records a placement. `noo cluster sync-model-files gpu-2 -m model.gguf`
dispatches a job per node that pulls existing GGUF files from the
controller's model store (`$MODELS_DIR`, else `$NOO_DATA_ROOT/models`) and
verifies them; `--dry-run` only plans. `--user` is refused.
Catalog reads (`list`, `search`, `ollama`, `huggingface`) use a 24-hour
`noo cluster import-model <node> <model>` imports a staged model into the
node's **already-running** Ollama: the noo-ollama container, or the native
Ollama on a Mac. It never starts a backend; if that Ollama is down the import
fails and says how to start it (on Linux, `noo cluster place <node> ollama
<model>`). With `--place`, the placement is sent only after the import
succeeds.
local cache with offline fallback; `noo models refresh` rebuilds it.
See [weight-cache.md](../models/weight-cache.md).

### Run a prompt or a job

```sh
noo inference run "Summarise this in one line: …" -m qwen2.5:7b-instruct
noo inference agent "Which nodes are idle and why?"
noo jobs run "…" --priority 8            # queue it; waits on the gateway until terminal
noo jobs run "…" --async                 # print the id and return
noo jobs status <job-id> --wait
noo jobs list --watch
```

`inference run` posts to `/api/inference` and prints the response. Without
`--raw` the gateway runs its full pipeline first (RAG, memory, skills, tool
schemas); `--raw` sends `context: false` for a plain model call.
`-n <node>` names the node to try first: when it cannot answer, the pool
does and the CLI says so (`! answered by <model> — <node> could not:
…`). `--strict-node` keeps the prompt on that node alone and fails
when it cannot answer — for locality or privacy, or a liveness check;
`inference agent` runs the coordinator loop with tools and waits up to
300 s for the answer (`--timeout` changes that). A job that ends in any state other than `completed` exits
1. A submitted job is dispatched without waiting for the scheduler tick (a
resume, an undrain or a finished job also wakes it, on every gateway process
through the change feed; the 2 s tick remains the fallback when the bus is
down). `jobs scheduler` shows dispatch counters; `jobs pause`/`resume` stop and
restart dispatch; `jobs drain <node>` stops sending a node work while
its running jobs finish, `undrain` reverses it. `jobs cancel` asks for
confirmation.

### Run many prompts as one batch

`noo inference batch` takes a JSONL file, one chat item per line, and runs the
items in parallel across the mesh under the gateway's own limits (see
[Batch chat inference](../reference/api.md#batch-chat-inference-routesinference_batchrs)).
A line is a JSON object: `id` (optional; the line number when absent), `prompt`
or `messages`, and per-item `system`, `model`, `max_tokens`, `temperature`.
`-` reads standard input; with `--text` each non-blank line is one prompt.

```jsonl
{"id": "security", "system": "You review code for security flaws.", "prompt": "Review: def f(x): return eval(x)"}
{"id": "style", "system": "You review code for style.", "prompt": "Review: def f(x): return eval(x)"}
{"prompt": "Review: def f(x): return eval(x)", "max_tokens": 64}
```

```sh
noo inference batch review.jsonl -m qwen2.5:7b-instruct --max-tokens 256
noo --json inference batch review.jsonl > answers.json
printf 'one\ntwo\nthree\n' | noo inference batch - --text --system "Answer in one word."
```

The flags fill the batch's `defaults` (`-m`, `--system`, `--max-tokens`,
`--temperature`); an item's own fields win. `--concurrency <n>` (1-16, default 8)
is how many items run at once and `--deadline <secs>` (default 1800) is when
items not yet started end failed. Without `--no-wait` the command submits,
and when the batch has not ended follows it with long-polls until it does,
printing one progress line per change on stderr. Then it prints one block per
item in input order: the id, its state, which node and model served it and how
long it took, then the text; a failed item shows its error code and message.
`--json` prints the route's final answer as one document on stdout, with every
item (the CLI pages through `next` until the list is whole) and nothing else.

`--no-wait` prints the batch id and returns at once. Pick it up later, or stop it:

```sh
noo inference batch status <batch_id> --wait    # follow it to its end, print every item
noo inference batch status <batch_id>           # one read, whatever has finished so far
noo inference batch cancel <batch_id>           # running items stop, finished results are kept
```

Ctrl-C while following prints the batch id and these two commands; it does not
cancel the batch. `--idempotency-key <key>` sends the `Idempotency-Key` header:
the same key from the same account within 24 hours returns the same batch and
starts nothing, which also makes a refused submit (`429`, `503`, with
`Retry-After`) safe to retry; the CLI retries those up to three times when a
key is set and never otherwise (it says when to retry). A gateway that answers
`404` for the route needs an upgrade. The CLI checks the item count (256), one
item's size (256 KiB) and the body (2 MiB) before it sends; a User-tier account
takes 64 items, and the gateway says so when a file has more.

| Exit code | Meaning |
|---|---|
| 0 | every item done |
| 7 | the batch ended `partial`: some item failed or was cancelled (the finished results are printed) |
| 8 | the batch ended `cancelled` or `expired` |
| 2 | bad input: an unreadable file, a line that is not JSON (named by line number, never echoed), a limit exceeded |
| 3, 4, 5 | gateway unreachable, not signed in or not allowed for your account tier, the gateway refused the call |

`status` and `cancel` use the same codes for a batch that has ended (`cancel`
itself exits 0 once the request is accepted).

### Upgrade the fleet's agents

```sh
noo cluster upgrade-hostd gpu-2 gpu-3      # the root helper, named nodes only
noo cluster upgrade-agents                 # every online remote worker, serially
```

Both travel the pull rail in bundles signed by the fleet signing key — no
SSH. `upgrade-hostd` ships the release's own `noo-hostd-<arch>` (the asset
provision verifies against the release's signed list, which rides with it)
in a signed `hostd-binary` bundle (`collected — node-side apply is the verdict from
here`); the applier keeps `.prev` and reverts a hostd that produces no fresh
heartbeat. `upgrade-agents` restages each node's provision bundle (the
agent binary rides in it) with `noo cluster provision <node> --wait`, one
node at a time, and reports each node's apply verdict; a failed node keeps
its previous state and the roll moves on. Pass node names to limit it.
It used to drive a separate swap — the agent pulled a binary
whose manifest the **gateway** signed, and hostd installed it as root — so a
compromised gateway could reach every node. That lane is retired: the
gateway refuses the manifest, the agent refuses `/pull kind=binary` (410),
hostd refuses `swap-agent`, and `--skip-build`, `--drain-grace` and
`--health-timeout` are accepted and ignored with a note.
`noo cluster upgrade-applier <node>...` refreshes
the node-side `noo-apply`; `noo cluster restart-backends gpu-2 noo-ollama`
restarts named `noo-*` containers through the same rail. `noo upgrade
--nodes` (Setup & host) restages the whole bundle instead.

### Check each node's Docker Engine

Each agent reports its Docker Engine in the heartbeat (`docker_engine`: the
version and the kind, `dockerd`, `docker-desktop` or `podman`; `none` when
Docker is not installed; `down` when Docker is installed (a `dockerd` binary,
a `docker.service` or `docker.socket` unit file, or Docker Desktop on a Mac)
but its daemon's socket is gone, as a cleanly stopped `dockerd` leaves it;
`unreadable` with the error when Docker is there but its version could not be
read). `noo cluster show <node>` prints it, and `noo cluster
verify` has a `docker engine` row:

- below **28**, the oldest Docker Engine noomesh supports: WARN, with the
  upgrade as the remedy (Docker's apt repository, or Docker's convenience
  script; Docker Desktop: update it). Nothing refuses an older engine. CI
  still runs `docker:27-dind` as a canary below the floor. Known consequence:
  a container-lane Ollama import fails on an engine below 28 with an agent
  before 0.6.28;
- `unreadable`: WARN, `cannot be checked`, with the error;
- `down` on Linux: WARN, "Docker is installed on the node but its daemon is
  not answering", naming what showed it installed. The remedy runs on that
  node, with sudo: `sudo systemctl start docker`; then, from the controller,
  `noo cluster verify <node>`. FAIL instead when the node has a container-lane
  backend placed or running (its `lanes` or `running_backends`, less any
  `backend_runtimes` calls native): those containers cannot run without the
  daemon. On a Mac, `down` is ok: Docker Desktop is not needed there, its
  backends are native;
- `none` (Docker not installed, a native-only node) and 28 or newer: ok.
  Podman is shown, not compared;
- an agent that predates the report: no row.

The minimum is the operator's decision. It is declared once, as
`MIN_DOCKER_ENGINE_MAJOR` in `noo-cli/src/commands/cluster_verify.rs`.

### Push a rotated fleet secret

```sh
noo cluster push-secrets --explain
noo cluster push-secrets --dry-run
```

One direction only: it moves each node toward the value the controller
already runs (`NOO_CLUSTER_SECRET`, `NOO_NODE_AGENT_TOKEN` — the fixed
fleet-key set; there is no `--key` flag. The shared `NATS_USER` /
`NATS_PASSWORD` pair left it when the shared bus user was retired: a node's bus credential is
its own, delivered by `noo cluster nats-creds rotate <node>`). It
reads the controller value from `secrets/env.sops`, checks it against the
live gateway's env, and for every key the gateway agrees with, stages a
`fleet-secrets` bundle signed by the fleet signing key — a dotenv fragment, end-to-end encrypted
to each node's birth cert — on the pull rail. Each node's applier merges
the fragment into `/etc/noo-node-agent.env` and restarts the agent, which
reconnects presenting the controller's value. A key the gateway disagrees
with, cannot confirm, or does not hold is refused and reported rather than
guessed at. `--dry-run` shows what would be staged without writing
anything; `--explain` prints why an online rotation isn't possible today,
with no network call. Change the controller side first: `noo security secrets rotate`
refuses these keys, so mint a value with `noo security generate-secret
cluster`, set it with `sops secrets/env.sops` and restart the stack
([security.md](security.md#rotate-a-secret)).

### Tear a node down

```sh
noo cluster teardown-node gpu-2 -y                 # dismantle the agent, log it out of Tailscale, delete its tailnet device record; keep its data
noo cluster teardown-node gpu-2 --factory -y       # also purge its data and remove Tailscale (if noomesh installed it)
noo cluster teardown-node gpu-2 -y --keep-tailnet-record   # keep the device record (the next enroll registers as gpu-2-1)
```

The command confirms, stages a `teardown` bundle signed by the fleet signing key on the pull
rail — there is no fallback lane; a node with no birth cert on record
predates the rail and must be re-enrolled first — waits up to four
minutes for the node to fetch it, then **verifies silence** — polls until
the node stops heartbeating
(`gpu-2 stopped heartbeating: dismantle confirmed`). A node still
heartbeating after that is reported loudly with the node-side recovery
(`sudo noo-deenroll`). Finally it removes the node's certs and inventory
line and deletes the node's tailnet device record: teardown is a full
cleanup, the same with or without a terminal. `--keep-tailnet-record`
keeps it. The record is never deleted for this box's own node (its
tailnet identity is the controller's) or before the node has collected
its teardown. For a node that is already gone (hardware dead, never
coming back), skip the bundle:

```sh
noo cluster forget gpu-2
```

`gpu-2 forgotten — node row + mesh entry removed; registration is
first-contact again`. Forgetting a **live** node does nothing useful — it
re-registers on its next heartbeat.

### Watch the engine that runs the fleet

```sh
noo autonomy status          # engine state and every configured location
noo autonomy audit -n 50     # what it decided recently
noo autonomy disable         # stop the patrols (re-enable with enable)
```

Locations, conditions and actions are listed by `noo autonomy locations`.
Two rules can delete or change things, `disk_watermark` (reclaims Docker
space) and `cert_auto_rotate` (re-issues certificates). They preview by
default, and `cert_auto_rotate` is switched off until you take it live.
`noo autonomy live <rule>` (or Go live in the console) arms one and takes it
out of preview, and switches it on if it is off; it asks first and says which.
`noo autonomy preview <rule>` puts it back into preview. If a backend keeps
refusing to start after an outage, `noo cluster clear-cooldowns` resets
the auto-start backoff (the gateway clears every node regardless of the
argument).

### Run and write a sandboxed skill

```sh
noo skills list
noo skills run text_summarizer '{"text":"…","style":"bullet_points"}' -n gpu-2
noo skills scaffold my-skill
```

`list`/`info` scan `skills/builtins/` in the checkout and your user dir
(`$NOO_SKILLS_DIR`, else `~/.noo/skills`, which overrides builtins by
name) — no gateway call. `run` goes through the gateway
(`/api/skills/{name}/run`): the gateway builds the container spec from the
manifest (image, command, `SKILL_INPUT`, memory/network/GPU limits) and
posts it to a node agent's `/api/skills/run` with the controller's
certificate. It runs skills from the gateway's own registry, so a skill
that exists only in your user dir is not found there. `-g` is still
accepted and changes nothing.
`scaffold` writes `manifest.yml` + `run.py` with the tightest defaults (no
network, no filesystem, no shell) — the sanctioned way to add code an
agent may execute.

### Shared GPU nodes

A node can be a person's machine as well as a mesh node: the same box plays
VR, trains models, or runs a realtime voice stack. When something **outside
noomesh** needs the GPU, the node agent does not stop. It stays online, gives
the GPU back, says so, and takes it again on its own once the GPU is free.

**What counts as foreign.** A GPU process is noomesh's when it runs in a
any noomesh container on the host: the agent's backends, the compose-managed
controller stack (`noo-ollama-embed`, ...) and older leftovers.
Containers are recognised by their labels (compose project `noomesh` or
`pai-assistant`, `noo.managed-by`), with the `noo-` name as the fallback; a
container recognised only by name is reported as `orphan`. Everything else
(another compose stack, a game, a training script) is foreign. The agent only
measures foreign work. It never signals, stops or reconfigures it. Memory it
cannot attribute (docker unreachable, a process gone) is `unknown_mb`, is never
counted as foreign and never yields; the method then reads
`nvidia-smi-unattributed` and `reason` says so.

**How it measures.** Every 15 s it reads `nvidia-smi` (`memory.used`,
`memory.total` and the compute processes). When the process IDs resolve, each
one is matched to a managed container through its cgroup (method
`nvidia-smi`). Under WSL2 the process rows read `[Not Found]`, so the agent
falls back to accounting: foreign = memory used − the expected footprint of
the GPU backends it is running (vLLM: `GPU_MEMORY_UTILIZATION` × total)
(method `memory-accounting`). A Mac or a node without an NVIDIA GPU reports
`not-measured` and never yields. The report's `unmeasured` key says why:
`unified-memory` (Mac), `no-nvidia` (no `nvidia-smi`), `probe-timeout`
(`nvidia-smi` missed its deadline on a busy GPU), or `driver-lost` (`nvidia-smi`
is there but fails or prints "Unknown Error": the driver lost the GPU, Xid 79).
`noo cluster verify` fails the `gpu` row for `driver-lost`.

**When it yields.** The GPU is under pressure when foreign use is above
`NOO_GPU_YIELD_FOREIGN_MB`, or when what is left after foreign use is less
than the placed GPU backends need. Once the pressure has lasted 60 s, the
agent **stops** (does not remove) its GPU backend containers and marks them
`paused: gpu_in_use_by_other`. The reconciler does not start a paused backend
again. Once the GPU has stayed clear for `NOO_GPU_RESUME_AFTER_S`, the agent
starts the same containers again. A short spike does not pause anything, and
a relapse during the clear window starts the window over. A drained stack's
idle residue (pai-voice leaves about 113 MiB) counts as free.

**What routing sees.** The node keeps heartbeating, so it stays in the mesh.
The paused backend is simply not running, so default chat goes to other
nodes. When the backend resumes, the node rejoins.

**Hand the GPU over on purpose.** With automatic yielding alone, whichever
side starts first keeps the GPU, and a stack that refuses to start on a busy
GPU never gets it. An operator hold settles that:

```bash
noo cluster gpu hold host3 --reason voice   # drains, then pauses host3's GPU backends; no auto-resume
#   ✓ host3: GPU held (voice) — vllm paused; it stays paused until you release it
#   lease: operation 7c1e…, generation 4, drained first
pai-voice-gpu enable                        # on host3: the voice stack now finds the GPU free
# ... later
pai-voice-gpu disable                       # the voice stack drains and frees the GPU
noo cluster gpu release host3 --operation 7c1e… --generation 4   # back to automatic: vLLM resumes once the GPU stays free
```

`hold` and `release` are operator-only and audited (`node_gpu_hold`,
`node_gpu_release`). A hold survives an agent restart. Nothing flows in the
other direction: the other stack never calls noomesh.

**A hold drains first.** From the moment the gateway accepts the hold the
node's lanes get no new request; the agent closes admission on its GPU
backends (a request that still arrives is answered `503 backend_draining`
at once and the gateway serves it elsewhere) and waits for every request in
flight on them to finish, up to `--timeout` (default 120 s, max 900). Only
then are the backends stopped. If something is still running at the
timeout the hold is **not** applied: admission reopens, nothing was
stopped, and the command fails with `drain_timeout` naming the backends and
counts still busy. Nothing in flight is ever cut by a drain hold.
`--immediate` is the old behaviour (stop after a 30 s grace, requests in
flight included): for emergencies, and the output says what it did.

**A hold is an owned lease.** Every hold carries an operation id (yours
with `--operation`, else a fresh UUID) and is given the node's next
`generation`; the output prints both and the exact `release` line. A
release quotes them (compare-and-set): a release with the wrong pair, a
stale retry, or a release of a node held by another operation is refused
(`held_by_other`, naming the current lease) and changes nothing; the
refusal says since when the lease has been held and, when it has one, until
when (`held for 12 min (since 2026-12-13T10:00:00Z); expires in 53 min (...)`,
or `no expiry`). A hold on
a node another operation holds is refused the same way. `--force` on either
takes over or ends any hold and is audited as a force; a bare
`noo cluster gpu release <node>` is a force too (the operator's hand). One
hold or release runs per node at a time (`transition_in_progress`).
`release --now` restarts the paused backends at once instead of waiting
for the GPU to stay clear for `NOO_GPU_RESUME_AFTER_S`.

An older CLI's bare `hold` (no operation id) still works for an operator:
it is immediate and a force, and the audit row says `legacy`.

**Lend one card, not the node.** On a node with several cards, `--gpu` (the
selectors of `noo cluster place --gpu`: card indices or `GPU-...` UUIDs, a
comma list or repeated) lends only those cards:

```bash
noo cluster gpu hold node-a --gpu 1 --reason render   # drains and stops only the engines on card 1
#   ✓ node-a: card 1 held (render) — vllm:b paused; the other cards keep serving
#   lease: operation 7c1e…, generation 4, drained first
noo cluster gpu status node-a                         # each card: index, short uuid, name, lane(s), held or free
noo cluster gpu release node-a --gpu 1                # ends card 1's hold; vllm:b resumes once none of its cards is held
noo cluster gpu release node-a                        # a force release ends everything held on the node
```

Every engine whose cards touch the held set yields exactly as a node-wide
hold yields it (drain first unless `--immediate`, the same stop, the same
lease, the same `held_by_other`, `drain_timeout` and `transition_in_progress`
refusals); an engine on other cards keeps serving and keeps taking traffic,
and the gateway takes only the lanes the agent reports yielded out of
routing. An engine that uses no GPU is never held, gated or refused by a card hold.
A GPU engine started with no cards named sits on cards `0..N-1` for vLLM's
`GPU_COUNT` N (default one), and on every card when its GPU count is `all`
(llama.cpp, and ollama unless `NOO_OLLAMA_GPU_COUNT` is a number): holding
card 0 yields a count-one engine, and holding card 1 of a node whose only
engine is that one-card engine yields nothing and still succeeds. A held card is marked held, so a lane naming it is refused to start
(`gpu_device_held: <uuid>`, a start refusal like `gpu_device_busy`) and
`noo cluster place` onto it is refused (`gpu_held`, no bypass: `--force` never
passes a card). A node-wide hold and per-card holds compose (the node-wide hold
is all cards); an engine resumes only when none of its cards is held, and
never while the node-wide hold is. Holding a card the same operation already
holds keeps the lease, and moves the expiry of a user hold, as a node-wide
hold does; another operation needs `--force`. A card's lease expires on its
own (per card). While a card is lent, the automatic yield judges the other
cards only, by each card's own memory: a borrower on the lent card never
stops an engine on another one (without per-card figures it judges nothing
until the hold ends). A card released or expired without `--now` does not move the node to
`yielded`: its engines wait, as a yielded node waits, until that card has
stayed free of foreign use for `NOO_GPU_RESUME_AFTER_S`, then start. Without per-card figures that wait is judged on the node-wide reading, as on a node without card support. While a card is
lent, a stalled GPU probe (`probe-timeout`) is not counted as pressure either, since it cannot say which card the work is on; with no card lent it is judged as ever. `release --gpu` quotes `--operation`
and `--generation` like a node-wide release (a repeat hold that added a card
prints one release line per generation), or is a force without them; a held card
that has left the node can still be released by its full UUID;
`--now` resumes at once. A lane paused by a lent card is paused on purpose: `noo cluster verify`
does not warn that it is not routed, the `gpu` row reads `1 of 2 cards held
(card 1, until ...)`, and the stuck-placement alert stays quiet until the hold
expires. `noo cluster status` reads `1 of 2 GPU cards held`
for a node whose cards are lent one by one; `gpu mode` stays per node and has no
`--gpu`.

Refusals: `gpu_not_on_node`, `node_reports_no_cards`, `gpu_selector_invalid`
and `gpu_duplicate` (as for `place --gpu`, 400), and `gpu_card_hold_unsupported`
(409) when the node's agent does not advertise single-card holds (an older
agent, and every Mac): the ask is never widened to the whole node. A gateway
that predates single-card holds has no `/gpu/cards/hold` route, answers 404, and
holds nothing.

**One verb for who has the GPU: `gpu mode`.** On a one-GPU node,
`noo cluster gpu mode <node> [user|mesh]` switches between your own use of
the GPU and the mesh's, without lease ids to copy:

```bash
noo cluster gpu mode node-a              # the current mode, and how long a hold has lasted
noo cluster gpu mode node-a user         # drain, hold with purpose "user", wait until the GPU is free
noo cluster gpu mode node-a mesh         # check the GPU is free, release with resume-now, wait until the engines it paused are back
noo cluster gpu mode node-a user --for 2h  # the same, and the node hands the GPU back after 2 hours
```

`mesh` waits for the engines the hold paused (the node's `paused_backends`),
until each is running and healthy, and for vLLM to be warm. When the node sends
no such list, it waits for its vLLM container if it reports one. A node that
paused nothing and runs no vLLM is released, and the verb says it waited for
nothing.

The mode is read from the node's GPU lease, never stored: no lease is `mesh`; a hold whose `purpose` is `user` is `user`; a hold for an
add-on workload is shown as `workload <addon>/<name>`; any other hold is
`held (manual)`. `noo cluster status` and the `gpu` row of `noo cluster
verify` name the mode, and for `user` the row adds how long the hold has
lasted and how much of the GPU other work still uses.

- `user` is `gpu hold` with `purpose: user` and `--timeout <secs>` (default
  120, max 900) for the drain; `--immediate` cuts what runs (emergency). It
  then waits up to 60 s for noomesh's own GPU memory to read 0 and prints
  `free_mb`; if it does not, the hold stays on and the output says the GPU
  is not confirmed free (`gpu_free_confirmed: false` in `--json`).
- `user --for <duration>` (`30m`, `2h`, `1d`; 1 minute to 7 days) puts an
  expiry on the lease. The expiry is kept by the node, so it holds across
  an agent restart and a controller outage: at the deadline the node ends
  the hold and returns to the automatic policy, which is **not** a
  resume-now. vLLM starts only once the GPU has stayed free, so if your own
  work is still on the GPU the node stays out of the mesh. An agent that
  starts after the deadline ends the hold on its first tick. Without
  `--for`, `user` is indefinite. Running `user --for` again on a node that is
  already in `user` moves the expiry to that long from now, with no new
  drain. `mesh` ends the hold and the timer with it, and `--for` on `mesh` or
  on no mode exits 2. The show line and the `gpu` row of `verify` read
  `until 17:40 UTC (in 80 min)`; `--json` carries `lease.expires_at`. An
  agent older than `--for` ignores it and the output warns that the hold is
  indefinite.
- `mesh` first reads the node while vLLM is stopped, so `foreign_mb` and
  `free_mb` are clean readings of your own work. It refuses
  (`gpu_busy_by_other_work`, exit 1, hold left as it is) when `free_mb` is
  below what vLLM needs or foreign use is above 2 GB, since vLLM would start
  into it and be paused again after a minute. `--wait <secs>` looks again
  every 10 s until the GPU is clear before it releases. It then releases
  with resume-now and waits (default 600 s, or `--wait <secs>`) until vLLM is
  running, healthy and warm; `--no-wait` returns once the release is
  accepted. A wait that runs out is `needs_attention` (exit 1): the mode is
  `mesh` either way and nothing is rolled back.
- Asking for the mode a node is already in changes nothing (exit 0). `mesh`
  while vLLM is still warming only waits. A node held by someone else, or
  reserved for an add-on workload, is refused with the line that ends that
  hold; the mode verb does not end another operator's hold.
- The time from release to a warm vLLM on node-a is measured live, not by the
  unit tests; see the measured figure when it is recorded here.

### Reservations: a feature takes a GPU, the pool gets it back

A feature that must continuously consume a piece of the mesh (voice while
voice is on; an image or video worker with its model loaded) **reserves** a
GPU. The workload is what an add-on's verified bundle declares
(`<addon>/<workload>`: its container, whether it takes the GPU and how much,
its own drain route); core never names one. `noo cluster gpu hold|release`
stay as the low-level emergency tools underneath.

```bash
noo cluster workloads                              # what the installed add-ons declare
noo cluster reserve pai-voice/voice-worker         # the mesh picks a node: any live node with enough free GPU memory
noo cluster reserve pai-voice/voice-worker --node node-a   # or pin one
noo cluster reservations                           # id, workload, holder, node, state, since
noo cluster release <reservation-id>               # the GPU returns to the pool
```

Taking a reservation: an owned GPU hold in mode drain (the pool's requests
in flight on that GPU finish, nothing is cut; its backends pause), then the
node agent starts the declared container, then the command waits for it to
run (and pass its healthcheck when it has one). A start that fails gives the
GPU back at once; a container that is not ready in time keeps the
reservation and the command says `needs_attention`. Releasing: the add-on's
declared drain route runs first (its sessions end on its own terms), the
container stops, and the hold is released by compare-and-set with an
immediate resume. Only the holder releases, or an operator with `--force`
(audited). `--hand-over <reservation-id>` moves a GPU from one workload to
the next on the same node without the pool getting it in between.

The reservation **is** the node's GPU lease: its id is the lease's operation
id, so nothing is stored twice and `reservations` reads the nodes'
heartbeats. While a workload is reserved, its add-on reaches it through
`/api/addon-workloads/<addon>/<workload>/proxy/<path>` (requests and
WebSockets; the add-on's own token for its own workloads, or an operator):
the gateway resolves the reservation's node, the node agent proxies to the
container's published loopback port. A relayed WebSocket closes with code
4001 when the reservation ends. Nothing else on the node is reachable that
way, and a workload that is not reserved answers 409.

**Knobs** (operator overrides; set them in the node's local declarations file,
`/etc/noo-node-agent.local.env` (Linux and Mac; root's, mode 644), and restart the agent, see
[the node's own declarations](../security/node-agent.md#the-nodes-own-declarations). Not in `/etc/noo-node-agent.env`:
every roll replaces that file whole and a hand-added line is gone):

| Variable | Default | Meaning |
|---|---|---|
| `NOO_GPU_YIELD` | on | `off` never yields automatically (always run). An operator hold still works |
| `NOO_GPU_YIELD_FOREIGN_MB` | `2048` | foreign GPU use above this is pressure |
| `NOO_GPU_YIELD_AFTER_S` | `60` | how long pressure must last before the agent yields |
| `NOO_GPU_RESUME_AFTER_S` | `120` | how long the GPU must stay clear before the agent resumes |
| `NOO_GPU_TIMEOUT_GRACE_S` | `300` | for this long after one of noomesh's own GPU backends starts or resumes, an `nvidia-smi` timeout is that backend warming up, not pressure (on WSL2 a loading vLLM stalls `nvidia-smi` itself). Measured foreign use is never graced. `0` turns the grace off |

**What the operator sees.** The heartbeat carries `gpu_contention`:

```json
{"state": "yielded", "foreign_mb": 11468, "noomesh_mb": 3754, "unknown_mb": 0, "total_mb": 16376, "free_mb": 4908,
 "method": "memory-accounting", "since": "2026-10-17T12:00:00Z",
 "paused_backends": ["vllm"], "need_mb": 14738,
 "reason": "foreign GPU use 11.2 GB > 2.0 GB threshold", "policy": "auto"}
```

`state` is one of `free`, `shared` (foreign work beside running backends),
`yielded`, `draining` (a hold waiting for requests in flight) or `held`.
`generation` counts the node's accepted holds; while draining or held,
`lease` carries `{owner, operation_id, generation, mode, reason, since,
drain_started, drained_at}`, plus `workload` for a reservation and
`purpose: "user"` for a hold marking the operator's own use of the GPU, with
`expires_at` when it was given a duration (`gpu mode user --for`).

- `noo cluster status` prints `! host3: GPU in use by other work — vllm paused since <t> (foreign 11.2 GB)`.
- `noo cluster verify host3` has a `control over bus` row: one `health` round
  trip over NATS. It is a warning reading `NOT CHECKED` (never ok) for a node
  that does not advertise `nats_rpc`, which keeps taking control calls over
  HTTPS :8081; a node that advertises it and does not answer FAILS, with
  `noo cluster nats-users render` as the first remedy. See
  [Control over the bus](../security/node-agent.md#control-over-the-bus).
- `noo cluster verify` has a `nats node users` row: every node holding a bus
  credential (issued by `noo cluster provision`, or registered) must have its
  user in `monitoring/nats/users.conf`. It FAILS naming the node when one is
  missing, with `noo cluster nats-users render` as the remedy; a credential
  issued in the last five minutes and not yet rendered is a provision in
  flight and is not counted. When the registry cannot be read the row says so.
  The row also checks, for each such node, that the password the controller
  stores for it hashes to the digest in `users.conf` (bcrypt, at most 16
  nodes per run, the rest counted as not checked, no password printed). A
  mismatch FAILS naming the node, with `noo cluster nats-users render` and,
  if the node still cannot connect, `noo cluster nats-creds rotate <node>`
  (mints a new password, delivers it and renders it) as the remedies. A user
  with no stored password is a warning, not a failure: it cannot be verified
  here, and the node keeps working until its password is next rotated. A node
  whose password is being rotated (stored ahead of delivery) is excused for 15
  minutes or until the next render.
- Every writer of the secrets store (`secrets/env.sops`) takes one lock
  beside it (`secrets/.env.sops.lock`, 120 s bounded wait) across its whole
  load, change and commit, so two writers never lose each other's keys. The lock file is always empty
  (nothing is written to it), owner-only and owned like the store; the verify
  row `secrets not in env` accepts it as exactly that and names it as plaintext
  if it is non-empty, a symlink, or wider than the store. A
  node's bus password is minted, stored and recorded as issued under the bus
  lock; the bus lock is the outer lock and the store lock the inner one. A
  render never mints a new password for a node it did not issue: it keeps the
  digest already in the file, or leaves the node out and prints `bus password
  for <node> is missing from the store: re-provision it`; the roll and add-on
  re-renders print it too. The absorb script (`noo-secrets-absorb-files.sh`)
  takes the same lock.
- A caller made to wait on a lock is told who holds it. The holder of the
  secrets store lock, the bus users lock or the credential refresh lock writes
  a small record to a sidecar file beside the lock (pid, the `noo` subcommand
  words, start time; never arguments or values; mode 0600) and removes it on
  release; the store's is `secrets/.env.sops.holder`, which the verify row
  `secrets not in env` judges: it passes only as a regular, owner-only file of
  at most 256 bytes holding exactly the three `pid=`, `start=`, `cmd=` lines
  (`cmd` is `noo` and plain subcommand words); anything else under that name
  fails the row and is named (the lock file itself stays empty). A
  waiter prints one line, `waiting for `noo security secrets rotate` (pid 4121,
  running 38 s)`, then waits as before, and the timeout text names the holder
  too. The flock stays the only authority: a record whose process is gone, or
  that sits beside a free lock, is ignored and replaced; with no readable
  record the text is the plain one. The add-on pins lock and the model cache
  lock wait as they always did and print the same line after 2 s. The compose
  lock (`/tmp/noo-compose.lock`, shared by the launcher scripts and
  `noo-hostd`) keeps its record in `<lock>.holder` (written through a fresh
  temporary file and a rename, so a link pre-placed in the shared directory is
  replaced, never followed; read only from a regular file, a few hundred bytes,
  control characters dropped), prints it when waiting
  and when giving up, and falls back to a `fuser`/`lsof` lookup only when no
  record is readable.
- The bus users file is written by one process at a time. Every render takes
  the install's bus lock (`monitoring/nats/.users.lock`), reads the registry
  and the issued-credential ledger (`monitoring/nats/issued-nodes`) under it,
  builds the whole file, and writes it only when it differs: the previous
  bytes are kept in `users.conf.bak`, the new bytes go into the same inode
  (compose bind-mounts that one file), the result is read back, and on any
  failure the previous users are restored. The bus reload runs under the same
  lock, once, after the verified write. When the registry cannot be read, the
  render keeps every user the file has and prints `registry unreadable: kept
  N existing node users, none added or removed from the registry`.
- `noo cluster forget <node>` (and `teardown-node` once the node has
  dismantled) also revokes the node on the bus: its ledger entry and bus user
  go, noo-nats is reloaded, and its password leaves the secrets store, so a
  later provision of the same name issues a new credential. A node that was
  provisioned but never registered can be forgotten the same way. If the bus
  revoke does not complete, `forget` exits 1 and says which part is left (the
  bus user still present, or the user gone with its stored password still
  held); running `noo cluster forget <node>` again finishes it, even though
  the gateway row is already gone. The roll re-renders read the users file
  under the same lock, so a forget never gets undone by a render that
  started before it.
- `noo cluster verify host3` has a `streaming over tunnel` row: one stream
  round trip over the node's outbound tunnel, with the per-node counts of
  streams carried by the tunnel and by HTTPS. It is a warning reading
  `NOT CHECKED` (never ok) for a node that does not advertise a tunnel, which
  keeps taking streaming calls over HTTPS :8081; a node that advertises one
  while the gateway holds none, or gets no answer, FAILS (not inside the
  first 75 s after a gateway start: the node is still redialing). `noo onboard`'s
  closing verify first waits up to 15 s for its own node's tunnel to report in;
  `noo cluster verify` itself never waits. See
  [The node-held tunnel](../security/node-agent.md#the-node-held-tunnel).
- `noo cluster verify host3` has a `gpu` row: `+ free`, or
  `! yielded: vllm paused (foreign 11.2 GB, memory-accounting)`. Yielded and
  held are warnings, not failures, because the node is working as designed.
- The console's node card shows "GPU in use by other work — vllm paused since …".
- `noo cluster verify host3` has a `harness tasks` row: what the node's harness
  holds, from the gateway's `tasks` summary on `/api/cluster/nodes`:
  `2 running (oldest progress 5m ago), 1 queued (oldest waiting 45s)`, or
  `none held`. A running task with no progress past the harness's stall bound
  (`NOO_HARNESS_TASK_STALL_SECS`, 45 minutes by default) or a task queued past
  30 minutes is a warning with `noo tasks list` as the remedy, never a failure:
  the harness releases a stalled task itself, and a queue is capacity, not a
  fault. Child tasks count; parked ones do not.
- Every FAIL and WARN row of a node section prints its remedy under that
  section, FAILs first, as the controller section does; a WARN remedy that is
  the same on several nodes (such as `noo tasks list`) prints once after the
  node sections, naming each node and row (not in `--brief`).

## Related guides

- [../models/weight-cache.md](../models/weight-cache.md) — the LAN model-weight cache

## Command reference

<!-- BEGIN GENERATED: cli-reference section="Fleet" — do not edit; regenerate with scripts/gen-cli-docs.py -->
### `noo cluster` — Node management, provisioning (bootstrap-token + pull rail), teardown
| Command | Arguments | What it does |
|---|---|---|
| `noo cluster status` | — | List nodes: tier, status, RUNNING backends, CAPABILITIES by role, CAN-RUN |
| `noo cluster verify` | `[<node>...] [--controller] [--wait] [--timings] [--brief]` | Assert node and controller invariants; exit 1 with the remedy (--brief: failures first) |
| `noo cluster invite` | — | Mint a tagged tailscale auth key and print the `noo enroll --via-tailnet <url>` line |
| `noo cluster down` | `<backend> [--node <node>] [-y\|--yes]` | Stop a backend on one node or all nodes; destructive, asks for confirmation (-y) |
| `noo cluster stop-backend` | `<node> <backend> [-y\|--yes]` | Stop a backend's container on a node, e.g. one running with no placement; asks first (-y) |
| `noo cluster desired` | `<node>` | Alias of show: the node in full, with its desired config and every placement |
| `noo cluster proposals` | `[--status <s>] [--limit <n>]` | List the enrollment proposals agents filed, with each host in full |
| `noo cluster show` | `<node>` | Show one node in full: hardware, agent version, tier drift, bus principal, roles |
| `noo cluster forget` | `<node> [--purge-tailscale] [-y\|--yes]` | Remove a dead node's row, KV entry and enrollments; --purge-tailscale drops its device |
| `noo cluster place` | `<node> <backend\|harness> <model\|auto> [--on cpu\|gpu] [--keep-warm\|--no-keep-warm] [--env KEY=VALUE]... [--kind noo\|claude-code\|copilot\|codex] [--role chat\|embed\|rerank\|decision] [--gpus <n>] [--lane <name>] [--gpu <index\|uuid>[,...]]... [--port <port>] [--tls] [--image <image>] [--stopped] [--force] [--retune]` | Declare a backend and model on a node (cpu or gpu), auto-tuned; model auto: harness only |
| `noo cluster unplace` | `<node> <backend> [--lane <name>] [--role chat\|embed\|rerank\|decision] [--model <model>]` | Remove a placement or one embed model; the agent then stops and removes what it ran |
| `noo cluster fit` | `<node> [--with <backend> <model> [--on cpu\|gpu] [--role <role>] [--gpus <n>] [--env KEY=VALUE]...]` | Show whether placements fit a node's GPU memory and RAM, with or without one more |
| `noo cluster class list` | — | Show the model classes consumers may send as `model`, with candidate placement and health |
| `noo cluster class set` | `<class> <node>/<backend>[=<model>]... [--degraded <node>/<backend>[=<model>]]... [--alias <name>]... [--pool]` | Declare a model class: failover order, or --pool to share the load; --degraded ones last |
| `noo cluster class unset` | `<class>` | Forget a declared model class and its aliases; the derived class of its model takes over |
| `noo cluster prefer` | `[<purpose> <model\|class> \| <purpose> --clear]` | Show or set which model a stack purpose (knowledge, graph, decision) tries first |
| `noo cluster embedding-space list` | — | Show each embedding space, its model and the nodes serving it |
| `noo cluster embedding-space set` | `<space> <model> [--dims <n>]` | Declare an embedding space: a purpose bound to one embedding model |
| `noo cluster embedding-space unset` | `<space>` | Forget an embedding space; the default (knowledge) cannot be removed |
| `noo cluster embedding-space migrate` | `<space> <model> \| <space> --complete \| <space> --cancel` | Re-embed a space into a new model: start, complete or cancel |
| `noo cluster logs` | `[<node>] [<service>] [-b\|--backend <backend>] [-n\|--tail <n>]` | Tail logs for a noo-* container or host service (harness, agent) on one node or all |
| `noo cluster restart-agent` | `<node>` | Ask the gateway to restart a node's node-agent |
| `noo cluster maintenance` | `<node> on --reason <text> [--until <duration>] \| <node> off \| list` | Mute a known-down node's operator alerts (operator-only); the daily summary still lists it |
| `noo cluster gpu hold` | `<node> [--gpu <index\|UUID>[,..]] [--reason <text>] [--operation <id>] [--timeout <secs>] [--immediate] [--force]` | Drain, then pause a node's GPU backends (or those on --gpu cards), held as an owned lease |
| `noo cluster gpu mode` | `<node> [user\|mesh] [--timeout <secs>] [--immediate] [--for <time>] [--wait <secs>] [--no-wait]` | Show a node's GPU mode, or switch it: user (GPU yours; --for times it) or mesh (vLLM back) |
| `noo cluster gpu release` | `<node> [--gpu <index\|UUID>[,..]] [--operation <id> --generation <n>] [--force] [--now]` | End a GPU hold by lease (or any with --force), whole or per --gpu card; resume when free |
| `noo cluster gpu status` | `<node>` | Show each GPU card of a node with its lane, and whether it is held, by whom and until when |
| `noo cluster reserve` | `<addon>/<workload> [--node <node>] [--hand-over <reservation-id>] [--timeout <secs>]` | Reserve a GPU for an add-on workload: drain the pool there, pause it, start the workload |
| `noo cluster reservations` | — | List the GPU reservations the nodes hold: id, workload, holder, node, state |
| `noo cluster release` | `<reservation-id> [--force]` | Release a reservation: drain and stop the workload, give the GPU back (holder or --force) |
| `noo cluster workloads place` | `<node> <addon>/<workload> [--profile <profile>] [--set <slot>=<id>@<rev>]... [--env <K=V>]... [--on-controller]` | Place an add-on's node workload on one node: image, model sets, env (operator) |
| `noo cluster workloads show` | `<node> [<addon>/<workload>]` | Show the node workloads placed on a node, or one of them |
| `noo cluster workloads unplace` | `<node> <addon>/<workload>` | Remove an add-on's node workload placement from a node (operator) |
| `noo cluster workloads retry` | `<node> [<set-id>@<rev>]` | End a refused model-set backoff on a node; it fetches again at its next reconcile |
| `noo cluster workloads` | — | List the workloads the installed add-ons declare (container, GPU need, drain route) |
| `noo cluster profile` | `<node> [--set <key=value>]... [--clear <key>]... [--clear-all] [--bench]` | Show a node's harness profile with each value's source; set overrides; bench its model |
| `noo cluster init-secret` | — | Generate and print a fresh random cluster secret locally (no gateway call) |
| `noo cluster set-config` | `<node> [--usage shared\|dedicated\|default] [--harness auto\|manual\|off] [--loop-budget <n>\|default] [--data-root <path>] [--models-dir <path>] [--ip <ip>] [--tier <n>] [--gpu-model <model>] [--vram-gb <n>] [--min-battery <pct>] [--require-wifi <bool>] [--block-thermal <s,s>] [--policy-default] [--vendor-kinds <kind,kind>\|none]` | Update a node's stored config row with only the given fields |
| `noo cluster clear-cooldowns` | — | Clear backend auto-start cooldown backoff on every node |
| `noo cluster teardown-node` | `<node> \| --all [--purge-data] [--purge-tailscale] [--factory] [--keep-tailnet-record] [-y\|--yes]` | Dismantle a node or --all, verify silence, forget it and delete its tailnet record |
| `noo cluster provision` | `<node> [<tier>] [--harness auto\|manual\|off] [--wait [<secs>]] [--stage-only] [--move-data] [--root-ok]` | Stage a node's signed bundle; --wait blocks until enrolled, --stage-only skips the apply |
| `noo cluster sync-model-files` | `[<node>...] [-m\|--model <file>]... [--dry-run]` | Dispatch a job per node to pull GGUF weights from the controller store and verify them |
| `noo cluster bootstrap-token create` | `[--ttl <1h\|30m\|24h\|secs>] [--role <role>] [--cidr <cidr>] [--node <name>] [--with-tailscale\|--no-tailscale] [--controller-approvals]` | Mint a single-use enrollment token and print the node enrollment one-liner |
| `noo cluster bootstrap-token list` | — | List bootstrap tokens with status, creator, expiry and redeeming IP |
| `noo cluster bootstrap-token revoke` | `<id>` | Revoke a bootstrap token by id (idempotent) |
| `noo cluster bootstrap-token` | — | Print bootstrap-token subcommand usage (create, list, revoke) |
| `noo cluster set-primary` | `[--to <target>] --promoted [-y\|--yes]` | Move the primary-controller role; promote Postgres on the target first, then --promoted |
| `noo cluster sync-images` | `[<node>...] [-i\|--image <img>]... [--images <a,b>] [--restart\|--no-restart] [--all] [--stage-only] [--lock] [--arch <a,b>] [--all-images]` | Stage images on the artifact rail, then nodes pull them (--stage-only: stage, no pull) |
| `noo cluster upgrade-agents` | `[<node>...] [-y\|--yes]` | Restage node agents serially in signed bundles over the pull rail; asks to confirm (-y) |
| `noo cluster upgrade-hostd` | `<node>... [-y\|--yes\|--force]` | Roll noo-hostd to the named nodes over the pull rail as a signed bundle |
| `noo cluster upgrade-applier` | `<node>... [-y\|--yes\|--force]` | Ship the current noo-apply to nodes over the rail; asks for confirmation (-y) |
| `noo cluster restart-backends` | `<node> <noo-svc>... [-y\|--yes\|--force]` | Restart noo-* backend containers on a node via a rail-delivered bundle |
| `noo cluster host-telemetry apply` | `[<node>...] [--all] [--include-controller] [-y\|--yes]` | Switch off tailscaled's log upload on nodes over the pull rail, one at a time |
| `noo cluster host-telemetry` | — | Print host-telemetry subcommand usage (apply) |
| `noo cluster vendor stage` | `[<kind> [--fleet] \| --all] [--os linux\|macos] [--arch x86_64\|aarch64]` | Fetch the vendor CLIs the nodes need on the controller, checked against their pins |
| `noo cluster vendor status` | — | List staged vendor CLIs per platform, and which nodes need which |
| `noo cluster vendor install` | `<node> <kind>...` | Carry these vendor CLIs on a node whatever its placement names; restage to deliver |
| `noo cluster vendor` | — | Print vendor subcommand usage (stage, status, install) |
| `noo cluster push-secrets` | `[<node>...] [--dry-run] [--explain] [--gateway-container <name>] [--sops-file <path>] [-y\|--yes]` | Stage fleet-wide secrets from env.sops as a bundle each node collects |
| `noo cluster nats-users render` | `[--rotate] [--drop-legacy] [--dry-run] [-y\|--yes]` | Mint per-principal NATS passwords from the gateway registry and render users.conf |
| `noo cluster nats-creds rotate` | `<node\|gateway\|worker\|trellion\|trellion_intel>... [--mint-only] [--restart] [-y\|--yes]` | Rotate a bus credential: nodes deliver over the rail; others re-render + recreate |
| `noo cluster import-model` | `<node> <name> [--place] [--role chat\|embed\|rerank\|decision] [-b\|--backend <backend>]` | Import into the node's running ollama (container; Mac: native); --place only after success |
| `noo cluster ship-model` | `<hf_id> <node> [--name <name>] [--quant <quant>] [--place] [-b\|--backend <backend>]` | Convert an HF model to GGUF and have a node import it; needs a source checkout |
| `noo cluster clean` | `<node>\|all [--deep] [-y\|--yes]` | Remove this stack's containers on node(s) through their agents; --deep removes images too |
| `noo cluster seed` | `[-f\|--file <path>] [--export] [--dry-run]` | Apply (or export) the cluster desired state from config/cluster-seed.yaml |

### `noo models` — Model catalog, search, pull, recommended
| Command | Arguments | What it does |
|---|---|---|
| `noo models cached` | — | List models currently loaded on running node backends |
| `noo models pull` | `<model> [--backend <b>]` | Pull onto the gateway's Ollama; whisper:<size> / piper:<voice> stage a voice model |
| `noo models fetch` | `<hf_repo> <file.gguf> [--revision <rev>] [--force]` | Download a GGUF from Hugging Face, or stage ollama:<tag> from the registry, into the store |
| `noo models stage` | `<hf:repo@sha> --kind <kind> --id <id> --modality <m> --runtime <r>... --needs <file.json> [--license <id>] [--license-url <url>] [--license-additional <id>=<url>[,<notice>]]... [--file <path>...] [--extract <archive>[:<glob>]] [--fits-model <id> [--fits-revision <rev>] \| --fits-runtime <r>] [--accept-license]` | Stage a model set from a pinned Hugging Face commit into the store, signed |
| `noo models accept` | `<id> \| hf:<org>/<name>@<commit>` | Record a licence acceptance: one set, or every set from a gated repo at that commit |
| `noo models rm` | `<id>[@<rev>] [--force] [-y\|--yes]` | Remove a staged model set; refuses unless --force until placements can be checked |
| `noo models list` | `[--backend <b>] [--tier <n>] [--limit <n>] [--refresh] [--kind <kind>]` | List popular models from the HF catalog cache; --kind lists staged model sets |
| `noo models search` | `<query> [--backend <b>] [--limit <n>]` | Search HuggingFace for models, with cached offline fallback |
| `noo models info` | `<model>` | Show detailed HuggingFace info for a model, including gating hints |
| `noo models recommended` | `[--tier <n>] [--arch <a>] [--refresh]` | Recommend models for a hardware tier, auto-detected from the cluster |
| `noo models ollama` | `[--limit <n>] [--refresh]` | List popular Ollama-compatible models from the catalog |
| `noo models huggingface` | `[<query>] [--limit <n>]` | Search HuggingFace models (default query "mistral instruct awq") |
| `noo models switch` | `<model> [--backend <b>] [-y\|--yes]` | Switch the active model: rewrites .env/noomesh.yaml, restarts; asks (-y) |
| `noo models refresh` | `[--backend <b>] [--llm]` | Rebuild the model catalog cache from HuggingFace, bypassing the TTL |

### `noo tools` — Cluster tool registry
| Command | Arguments | What it does |
|---|---|---|
| `noo tools list` | `[--node <node-id>]` | List registered cluster tools (base/specialized shown only when reported), or one node's |
| `noo tools select` | `<prompt>` | Hidden: retired, it previewed a matcher the agent does not use |
| `noo tools info` | `<tool-name>` | Show one tool's registry entry |
| `noo tools export` | `[-o <path>] [--check] [--force]` | Write the full tool registry to config/tools.json; --check diffs without writing |

### `noo inference` — Run prompts on the GPU cluster
| Command | Arguments | What it does |
|---|---|---|
| `noo inference run` | `<prompt> [-m\|--model <model>] [-n\|--node <node> [--strict-node]] [--raw] [-u\|--user <user>] [--max-tokens <n>] [-t\|--temperature <temperature>]` | Run one prompt; --raw skips mesh context (RAG, memory, skills) |
| `noo inference agent` | `<prompt>` | Run a prompt through the gateway agent runner and print the response |
| `noo inference batch` | `<file\|-> [-m\|--model <model>] [--system <text>] [--max-tokens <n>] [-t\|--temperature <t>] [--concurrency <n>] [--deadline <secs>] [--text] [--wait \| --no-wait] [--idempotency-key <key>]` | Run a JSONL file of chat items as one batch; exit 0 all done, 7 some failed, 8 cancelled |
| `noo inference batch status` | `<batch_id> [--wait]` | Show a batch with every item; --wait follows it to its end (same exit codes as batch) |
| `noo inference batch cancel` | `<batch_id>` | Cancel a batch: running items stop, finished results are kept |

### `noo jobs` — Job queue & scheduler management
| Command | Arguments | What it does |
|---|---|---|
| `noo jobs list` | `[--limit <n>] [--status <s>] [--node <id>] [-w\|--watch [<secs>]]` | List queued and running jobs from the gateway job queue |
| `noo jobs run` | `<prompt> [--async] [--priority <n>] [--backend <b>] [--node <id>] [-t <secs>] [--type <type>]` | Submit an inference job and poll until it finishes unless --async |
| `noo jobs status` | `<job-id> [--wait]` | Show one job record; --wait blocks until it finishes |
| `noo jobs submit` | `[--type <t>] [--priority <n>] [--backend <b>] [--payload <json>]` | Submit a job with a raw JSON payload and print its id (a prompt: jobs run --async) |
| `noo jobs history` | `[--limit <n>]` | Show recently completed jobs with status and duration |
| `noo jobs cancel` | `<job-id> [-y]` | Cancel a job; destructive, asks for confirmation (-y) |
| `noo jobs reprioritize` | `<job-id> <priority>` | Change a queued job's priority |
| `noo jobs scheduler` | — | Show job scheduler status and counters |
| `noo jobs pause` | — | Pause the job scheduler |
| `noo jobs resume` | — | Resume the job scheduler |
| `noo jobs drain` | `<node-id>` | Drain a node so the scheduler stops sending it jobs |
| `noo jobs undrain` | `<node-id>` | Undrain a node so the scheduler sends it jobs again |

### `noo autonomy` — Autonomy engine monitoring & control
| Command | Arguments | What it does |
|---|---|---|
| `noo autonomy status` | — | Show autonomy engine state and its configured locations |
| `noo autonomy locations` | — | Hidden: same as autonomy status |
| `noo autonomy audit` | `[-n\|--limit <n>]` | List recent autonomy audit entries (default 20) |
| `noo autonomy decisions` | `[-n\|--limit <n>] [-l\|--location <name>]` | What the disarmed autonomy locations would have done — the evidence for arming one |
| `noo autonomy enable` | — | Enable the autonomy engine |
| `noo autonomy disable` | — | Disable the autonomy engine |
| `noo autonomy live` | `<rule> [-y\|--yes]` | Switch on and arm a gated rule, ending its preview: it acts; asks first; operator or admin |
| `noo autonomy preview` | `<rule>` | Put a gated rule back into preview: it records what it would do; its arm state stays |

### `noo skills` — Containerized skill management
| Command | Arguments | What it does |
|---|---|---|
| `noo skills list` | — | List containerized skills from the local registry dirs (no gateway) |
| `noo skills info` | `<name>` | Show one skill's full manifest from the local registry scan |
| `noo skills run` | `<name> <input-json> [-n <node>]` | Run a skill in its sandbox container through the gateway, on the node it picks or -n |
| `noo skills scaffold` | `<name> [-d <dir>]` | Generate a skill skeleton (manifest.yml + run.py) in the user skills dir |

### `noo browser` — Browser automation
| Command | Arguments | What it does |
|---|---|---|
| `noo browser status` | — | List active browser-automation sessions |
| `noo browser open` | `<url> [-n <node>]` | Navigate a browser-automation session to a URL and print title plus text preview |
| `noo browser stop` | `[<session-id>]` | Stop one browser session, or every session when no id is given |
<!-- END GENERATED -->
